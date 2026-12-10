//! Standalone RFC 8785 JSON Canonicalization Scheme (JCS) and domain-separated BLAKE3 commitments.
//!
//! Uses `serde_json_canonicalizer` for UTF-16 code-unit key sorting and ES2015 IEEE-754 float
//! serialization, fronted by a strict admission validator that rejects:
//! - Duplicate object keys
//! - Non-finite floats (`NaN`, `Infinity`, `-Infinity`)
//! - Negative zero (`-0.0`)
//! - Integers outside exact IEEE-754 safe range `[-(2^53 - 1), 2^53 - 1]`
//! - Excessive nesting depth (`> MAX_JCS_DEPTH`)

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;

use crate::error::{ContextBundlerError, Result};

/// 1-byte domain separation tags (`0x01`–`0x06`) per Part 2 §1.
pub const DOMAIN_UAST_BODY: u8 = 0x01;
pub const DOMAIN_UAST_INTERFACE: u8 = 0x02;
pub const DOMAIN_HIN_GRAPH: u8 = 0x03;
pub const DOMAIN_CLUSTER_DISTILL_KEY: u8 = 0x04;
pub const DOMAIN_SPINE_SYNTHESIS_KEY: u8 = 0x05;
pub const DOMAIN_ARTIFACT_MANIFEST: u8 = 0x06;

/// Maximum JSON nesting depth allowed during JCS admission.
pub const MAX_JCS_DEPTH: usize = 128;

const MAX_SAFE_INT_I64: i64 = 9_007_199_254_740_991;
const MIN_SAFE_INT_I64: i64 = -9_007_199_254_740_991;
const MAX_SAFE_INT_U64: u64 = 9_007_199_254_740_991;

/// Admitted JSON tree validated against duplicate keys, `-0.0`, `NaN`/`Inf`, safe int bounds, and depth.
struct AdmittedJson {
    value: serde_json::Value,
}

fn admit_with_depth<'de, D: Deserializer<'de>>(
    deserializer: D,
    depth: usize,
) -> std::result::Result<serde_json::Value, D::Error> {
    if depth > MAX_JCS_DEPTH {
        return Err(de::Error::custom(format!(
            "RFC 8785 JCS nesting depth exceeds maximum {MAX_JCS_DEPTH}"
        )));
    }

    struct AdmitVisitor {
        depth: usize,
    }

    impl<'de> Visitor<'de> for AdmitVisitor {
        type Value = serde_json::Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a valid RFC 8785 JSON value without duplicate keys, NaN/Inf, or -0.0")
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Bool(v))
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            if !(MIN_SAFE_INT_I64..=MAX_SAFE_INT_I64).contains(&v) {
                return Err(E::custom(format!(
                    "RFC 8785 integer {v} outside IEEE-754 safe range"
                )));
            }
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            if v > MAX_SAFE_INT_U64 {
                return Err(E::custom(format!(
                    "RFC 8785 integer {v} outside IEEE-754 safe range"
                )));
            }
            Ok(serde_json::Value::Number(v.into()))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            if !v.is_finite() {
                return Err(E::custom("RFC 8785 forbids NaN and Infinity floats"));
            }
            if v == 0.0 && v.is_sign_negative() {
                return Err(E::custom("RFC 8785 admission rejects negative zero (-0.0)"));
            }
            serde_json::Number::from_f64(v)
                .map(serde_json::Value::Number)
                .ok_or_else(|| E::custom("non-representable IEEE-754 float"))
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::String(v.to_owned()))
        }

        fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::String(v))
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(elem) = seq.next_element_seed(AdmitSeed {
                depth: self.depth + 1,
            })? {
                items.push(elem);
            }
            Ok(serde_json::Value::Array(items))
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut seen = HashSet::new();
            let mut obj = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key.clone()) {
                    return Err(de::Error::custom(format!(
                        "RFC 8785 duplicate object key rejected: {key}"
                    )));
                }
                let val = map.next_value_seed(AdmitSeed {
                    depth: self.depth + 1,
                })?;
                obj.insert(key, val);
            }
            Ok(serde_json::Value::Object(obj))
        }
    }

    deserializer.deserialize_any(AdmitVisitor { depth })
}

struct AdmitSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for AdmitSeed {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        admit_with_depth(deserializer, self.depth)
    }
}

impl<'de> serde::Deserialize<'de> for AdmittedJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = admit_with_depth(deserializer, 0)?;
        Ok(Self { value })
    }
}

/// Canonicalize a JSON string strictly according to RFC 8785 (JCS).
///
/// Rejects duplicate keys, `NaN`/`Infinity`, `-0.0`, unsafe integers, and excessive nesting depth.
pub fn jcs_canonicalize_str(json_str: &str) -> Result<String> {
    let admitted: AdmittedJson = serde_json::from_str(json_str)
        .map_err(|e| ContextBundlerError::Crypto(format!("RFC 8785 JCS admission error: {e}")))?;
    serde_json_canonicalizer::to_string(&admitted.value).map_err(|e| {
        ContextBundlerError::Crypto(format!("RFC 8785 JCS canonicalization error: {e}"))
    })
}

/// Canonicalize any `Serialize` Rust value via RFC 8785 JCS.
pub fn jcs_canonicalize_value<T: Serialize>(value: &T) -> Result<String> {
    // First validate directly via serde_json_canonicalizer so NaN/Inf floats are rejected
    // (serde_json::to_string silently turns NaN/Inf into `null`).
    let _ = serde_json_canonicalizer::to_string(value)
        .map_err(|e| ContextBundlerError::Crypto(format!("RFC 8785 JCS value error: {e}")))?;
    // Then serialize via serde_json (which preserves `-0.0` and duplicate map keys) and run admission.
    let raw = serde_json::to_string(value)
        .map_err(|e| ContextBundlerError::Crypto(format!("JSON serialization error: {e}")))?;
    jcs_canonicalize_str(&raw)
}

/// Compute a 1-byte domain-separated BLAKE3 hex digest: `BLAKE3(domain_tag || payload)`.
pub fn domain_blake3_hex(domain_tag: u8, payload: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[domain_tag]);
    hasher.update(payload);
    hasher.finalize().to_hex().to_string()
}

/// Compute `BLAKE3(domain_tag || JCS(json_str))`.
pub fn commit_jcs_json(domain_tag: u8, json_str: &str) -> Result<String> {
    let canon = jcs_canonicalize_str(json_str)?;
    Ok(domain_blake3_hex(domain_tag, canon.as_bytes()))
}

/// Compute `BLAKE3(domain_tag || JCS(value))`.
pub fn commit_jcs_value<T: Serialize>(domain_tag: u8, value: &T) -> Result<String> {
    let canon = jcs_canonicalize_value(value)?;
    Ok(domain_blake3_hex(domain_tag, canon.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8785_utf16_key_ordering() {
        // RFC 8785 §3.2.3 official vector:
        // U+1F600 ("😀" -> UTF-16 0xD83D 0xDE00) MUST sort BEFORE U+E000 (0xE000),
        // even though in UTF-8 U+E000 (0xEE 0x80 0x80) < U+1F600 (0xF0 0x9F 0x98 0x80).
        let input = "{\"\\uE000\":2,\"😀\":1,\"\\r\":3,\"1\":4,\"\\u0080\":5,\"\\u20AC\":6}";
        let canon = jcs_canonicalize_str(input).unwrap();
        assert_eq!(
            canon,
            "{\"\\r\":3,\"1\":4,\"\u{0080}\":5,\"\u{20AC}\":6,\"😀\":1,\"\u{E000}\":2}"
        );
    }

    #[test]
    fn rfc8785_float_vectors() {
        assert_eq!(jcs_canonicalize_str("0.0").unwrap(), "0");
        assert_eq!(jcs_canonicalize_str("1.0").unwrap(), "1");
        assert_eq!(jcs_canonicalize_str("4.50").unwrap(), "4.5");
        assert_eq!(jcs_canonicalize_str("2e-3").unwrap(), "0.002");
        assert_eq!(jcs_canonicalize_str("1e-6").unwrap(), "0.000001");
        assert_eq!(jcs_canonicalize_str("1e-7").unwrap(), "1e-7");
        assert_eq!(
            jcs_canonicalize_str("1e20").unwrap(),
            "100000000000000000000"
        );
        assert_eq!(jcs_canonicalize_str("1e21").unwrap(), "1e+21");
        assert_eq!(jcs_canonicalize_str("1e30").unwrap(), "1e+30");
    }

    #[test]
    fn rejects_nan_inf_neg_zero_and_duplicate_keys() {
        assert!(jcs_canonicalize_str("NaN").is_err());
        assert!(jcs_canonicalize_str("Infinity").is_err());
        assert!(jcs_canonicalize_str("-0.0").is_err());
        assert!(jcs_canonicalize_str(r#"{"a":1,"a":2}"#).is_err());
        assert!(jcs_canonicalize_str(r#"{"nested":{"x":1,"x":2}}"#).is_err());
        assert!(jcs_canonicalize_value(&f64::NAN).is_err());
        assert!(jcs_canonicalize_value(&f64::INFINITY).is_err());
        assert!(jcs_canonicalize_value(&-0.0_f64).is_err());
    }

    #[test]
    fn domain_separation_tags_produce_distinct_digests() {
        let tags = [
            DOMAIN_UAST_BODY,
            DOMAIN_UAST_INTERFACE,
            DOMAIN_HIN_GRAPH,
            DOMAIN_CLUSTER_DISTILL_KEY,
            DOMAIN_SPINE_SYNTHESIS_KEY,
            DOMAIN_ARTIFACT_MANIFEST,
        ];
        let mut seen = HashSet::new();
        for tag in tags {
            let h = commit_jcs_json(tag, r#"{"b":2,"a":1}"#).unwrap();
            assert_eq!(h.len(), 64);
            assert!(seen.insert(h), "domain tag {tag:#04x} collided");
        }
        // Whitespace and key-order invariance
        let h_a = commit_jcs_json(DOMAIN_UAST_BODY, r#"{ "z" : 1 , "a" : 2 }"#).unwrap();
        let h_b = commit_jcs_json(DOMAIN_UAST_BODY, r#"{"a":2,"z":1}"#).unwrap();
        assert_eq!(h_a, h_b);
    }
}
