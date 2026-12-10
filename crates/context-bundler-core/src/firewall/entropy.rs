//! Gate 4 of the Fail-Closed Firewall: Tier-1 regex secret redactor + Tier-2 keyword-gated
//! Shannon entropy scrubber.

use std::sync::LazyLock;

use regex::Regex;

/// Compute exact Shannon entropy H(s) = -sum_c p(c) log2(p(c)) in bits/char.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let bytes = s.as_bytes();
    let len = bytes.len() as f64;
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn is_pure_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
});

static TIER1_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        // PEM private keys
        Regex::new(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap(),
        Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
        // AWS Access Key IDs
        Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        // OpenAI / DeepSeek / Anthropic / Stripe sk- keys
        Regex::new(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b").unwrap(),
        // GitHub tokens
        Regex::new(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b").unwrap(),
        // Google API keys
        Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap(),
        // Slack tokens
        Regex::new(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b").unwrap(),
        // Bearer JWTs
        Regex::new(r"\bBearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
            .unwrap(),
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap(),
        // URI credentials ://user:pass@host
        Regex::new(r#"://[^/\s:@]{1,64}:[^/\s@]{4,128}@[^\s'"`<>]+"#).unwrap(),
    ]
});

const SECRET_KEYWORDS: &[&str] = &[
    "key",
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "auth",
    "bearer",
    "credential",
    "private",
    "api_key",
    "signing",
];

const HASH_ALLOWLIST_KEYWORDS: &[&str] = &[
    "hash",
    "digest",
    "blake3",
    "sha256",
    "sha1",
    "md5",
    "checksum",
    "commit",
    "etag",
    "example",
    "placeholder",
    "uuid",
];

fn has_secret_keyword(ctx_name: &str) -> bool {
    let lower = ctx_name.to_ascii_lowercase();
    SECRET_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn has_allowlist_keyword(ctx_name: &str) -> bool {
    let lower = ctx_name.to_ascii_lowercase();
    HASH_ALLOWLIST_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Scrub arbitrary text (docstrings, comments, default expressions) using Tier-1 regexes.
/// Returns `(scrubbed_text, redaction_count)`.
pub fn scrub_text_tier1(text: &str) -> (String, u32) {
    let mut out = text.to_owned();
    let mut count = 0u32;
    for pat in TIER1_PATTERNS.iter() {
        let mut matched_any = false;
        let replaced = pat.replace_all(&out, |caps: &regex::Captures<'_>| {
            matched_any = true;
            count += 1;
            let len = caps.get(0).map_or(0, |m| m.as_str().len());
            format!("<REDACTED_SECRET:len={len}>")
        });
        if matched_any {
            out = replaced.into_owned();
        }
    }
    (out, count)
}

/// Scrub an AST string literal with optional enclosing variable/parameter/key name.
/// Applies Tier-1 regexes first, then Tier-2 keyword-gated Shannon entropy rules (Part 1 §A.3).
pub fn scrub_string_literal(literal: &str, enclosing_name: Option<&str>) -> (String, u32) {
    let (tier1_out, tier1_count) = scrub_text_tier1(literal);
    if tier1_count > 0 {
        return (tier1_out, tier1_count);
    }

    let trimmed = literal.trim();
    if trimmed.len() < 16 {
        return (tier1_out, 0);
    }

    // Allowlist UUIDs
    if UUID_RE.is_match(trimmed) {
        return (tier1_out, 0);
    }

    let ctx = enclosing_name.unwrap_or("");
    let h = shannon_entropy(trimmed);
    let pure_hex = is_pure_hex(trimmed);

    // Rule (a): enclosing variable/param/key has a secret keyword
    if !ctx.is_empty() && has_secret_keyword(ctx) && !has_allowlist_keyword(ctx) {
        let threshold = if pure_hex { 3.5 } else { 4.2 };
        if h >= threshold {
            return (format!("<REDACTED_SECRET:len={}>", trimmed.len()), 1);
        }
    }

    // Rule (b): unconditional high-entropy non-whitespace, non-path literal >= 32 chars
    if trimmed.len() >= 32
        && h >= 4.7
        && !trimmed.chars().any(char::is_whitespace)
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !has_allowlist_keyword(ctx)
        && !pure_hex
    {
        return (format!("<REDACTED_SECRET:len={}>", trimmed.len()), 1);
    }

    (tier1_out, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_synthetic_secrets_without_false_positives() {
        // AWS Access Key
        let (s, c) = scrub_string_literal("AKIAIOSFODNN7EXAMPLE", None);
        assert_eq!(c, 1);
        assert!(s.starts_with("<REDACTED_SECRET:len="));

        // OpenAI / DeepSeek key
        let (s, c) = scrub_string_literal("sk-proj-abc123XYZ7890def456GHI890jkl123MNO456", None);
        assert_eq!(c, 1);
        assert!(s.starts_with("<REDACTED_SECRET:len="));

        // PEM header
        let (s, c) = scrub_text_tier1(
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
        );
        assert_eq!(c, 1);
        assert!(s.contains("<REDACTED_SECRET:len="));

        // Keyword-gated AWS secret key (high entropy base64)
        let (s, c) = scrub_string_literal(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("aws_secret_access_key"),
        );
        assert_eq!(c, 1);
        assert!(s.starts_with("<REDACTED_SECRET:len="));

        // Benign BLAKE3 64-hex digest MUST NOT be redacted
        let blake3_hex = "a7f3c9d1e2b4056891a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708";
        let (s, c) = scrub_string_literal(blake3_hex, Some("file_body_blake3"));
        assert_eq!(c, 0);
        assert_eq!(s, blake3_hex);

        // Benign UUIDv4 MUST NOT be redacted
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let (s, c) = scrub_string_literal(uuid, Some("token_id"));
        assert_eq!(c, 0);
        assert_eq!(s, uuid);

        // Benign API route MUST NOT be redacted
        let route = "/api/v1/context/artifact/{job_id}";
        let (s, c) = scrub_string_literal(route, None);
        assert_eq!(c, 0);
        assert_eq!(s, route);
    }
}
