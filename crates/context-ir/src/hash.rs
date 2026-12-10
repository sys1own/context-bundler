//! Domain-separated commitment registry for `cbir.v1` (tags `0x07..=0x0D`) and bundle sealing.

use serde::Serialize;

use crate::jcs::{DOMAIN_UAST_BODY, commit_jcs_value, domain_blake3_hex};
use crate::schema::*;

/// `0x01` digest over exact bytes (used for file restoration identity and oracle test files).
pub fn bytes_blake3_0x01(bytes: &[u8]) -> String {
    domain_blake3_hex(DOMAIN_UAST_BODY, bytes)
}

pub fn text_blake3_0x01(text: &str) -> String {
    bytes_blake3_0x01(text.as_bytes())
}

/// Deterministic persistent uid: `u_` + first 5 bytes (10 hex chars) of `BLAKE3(0x07 || path "::" qualname)`.
pub fn unit_uid_for(initial_posix_path: &str, initial_qualname: &str) -> UnitUid {
    let payload = format!("{initial_posix_path}::{initial_qualname}");
    let hex = domain_blake3_hex(DOMAIN_CBIR_UNIT_IFACE, payload.as_bytes());
    UnitUid(format!("u_{}", &hex[..10]))
}

/// Canonical whitespace/punctuation normalization of a declaration header so that formatter-only
/// differences (line wrapping, trailing commas, spacing) do not change the `0x07` interface hash.
pub fn normalize_signature(sig: &str) -> String {
    let mut collapsed = String::with_capacity(sig.len());
    let mut prev_space = true;
    for ch in sig.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    let chars: Vec<char> = collapsed.trim().chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == ' ' {
            let next = chars.get(i + 1).copied();
            let prev = out.chars().last();
            if matches!(next, Some(')' | ']' | ',' | '>' | ';' | ':'))
                || matches!(prev, Some('(' | '[' | '<'))
            {
                i += 1;
                continue;
            }
            out.push(' ');
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j] == ' ' {
                j += 1;
            }
            if matches!(chars.get(j), Some(')' | ']' | '>') | None) {
                i = j;
                continue;
            }
            out.push(',');
            out.push(' ');
            i = j;
            continue;
        }
        if c == ':'
            && chars.get(i + 1).is_some_and(|n| *n != ':' && *n != ' ')
            && !out.ends_with(':')
        {
            // `a:T` and `a : T` both normalize to `a: T`
            out.push(':');
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out.trim().to_owned()
}

#[derive(Serialize)]
struct IfaceView<'a> {
    qualname: &'a str,
    kind: &'a str,
    visibility: &'a str,
    attrs: &'a [String],
    signature: String,
}

/// Split `path::qualname` into the qualname (symbols may contain `::` after the first separator).
pub fn qualname_of(symbol: &str) -> &str {
    symbol.split_once("::").map(|(_, q)| q).unwrap_or(symbol)
}

/// `0x07` interface commitment for a unit.
pub fn iface_hash(
    symbol: &str,
    kind: &str,
    visibility: &str,
    attrs: &[String],
    signature: &str,
) -> String {
    let attrs_norm: Vec<String> = attrs.iter().map(|a| normalize_signature(a)).collect();
    let view = IfaceView {
        qualname: qualname_of(symbol),
        kind,
        visibility,
        attrs: &attrs_norm,
        signature: normalize_signature(signature),
    };
    commit_jcs_value(DOMAIN_CBIR_UNIT_IFACE, &view).unwrap_or_default()
}

#[derive(Serialize)]
struct BluBodyView<'a> {
    preconditions: &'a [String],
    postconditions: &'a [String],
    errors_panics: &'a [String],
    state_mutations: &'a [String],
    constants_used: &'a [String],
    calls: &'a [UnitUid],
    invariants: &'a [String],
    logic: &'a str,
}

/// `0x08` commitment over the behavioral specification of a BLU.
pub fn blu_body_spec_hash(blu: &BehavioralLogicUnit) -> String {
    let view = BluBodyView {
        preconditions: &blu.preconditions,
        postconditions: &blu.postconditions,
        errors_panics: &blu.errors_panics,
        state_mutations: &blu.state_mutations,
        constants_used: &blu.constants_used,
        calls: &blu.calls,
        invariants: &blu.invariants,
        logic: &blu.logic,
    };
    commit_jcs_value(DOMAIN_CBIR_UNIT_BODY_SPEC, &view).unwrap_or_default()
}

/// Normalization applied before hashing/comparing verbatim code: LF endings, trailing whitespace trimmed.
pub fn normalize_code(raw: &str) -> String {
    raw.replace("\r\n", "\n").trim_end().to_owned()
}

/// `0x08` digest over normalized verbatim code.
pub fn verbatim_body_hash(raw: &str) -> String {
    domain_blake3_hex(DOMAIN_CBIR_UNIT_BODY_SPEC, normalize_code(raw).as_bytes())
}

#[derive(Serialize)]
struct ModuleView<'a> {
    rel_path: &'a str,
    language: &'a str,
    imports: &'a [String],
    types_verbatim: &'a str,
    tail_verbatim: &'a str,
    containers: &'a [ContainerShell],
    units: Vec<(&'a str, &'a str, &'a str, &'a str, &'a str)>,
}

/// `0x09` module Merkle commitment (changes on any content edit of the module).
pub fn module_merkle(m: &CbirModule) -> String {
    let units: Vec<(&str, &str, &str, &str, &str)> = m
        .units
        .iter()
        .map(|u| {
            let body = match u {
                CbirUnitItem::Blu(b) => b.body_spec_hash.as_str(),
                CbirUnitItem::Verbatim(v) => v.body_blake3.as_str(),
            };
            (
                u.uid().0.as_str(),
                u.symbol(),
                u.container(),
                u.iface_hash(),
                body,
            )
        })
        .collect();
    let view = ModuleView {
        rel_path: &m.rel_path,
        language: &m.language,
        imports: &m.imports,
        types_verbatim: &m.types_verbatim,
        tail_verbatim: &m.tail_verbatim,
        containers: &m.containers,
        units,
    };
    commit_jcs_value(DOMAIN_CBIR_MODULE_MERKLE, &view).unwrap_or_default()
}

/// `0x0A` commitment over the boundary contract ledger (excluding its own digest field).
pub fn contract_ledger_hash(ledger: &BoundaryContractLedger) -> String {
    let mut clone = ledger.clone();
    clone.ledger_blake3 = String::new();
    commit_jcs_value(DOMAIN_CBIR_CONTRACT_LEDGER, &clone).unwrap_or_default()
}

#[derive(Serialize)]
struct OracleLockView<'a> {
    files: Vec<(&'a str, &'a str, &'a str, &'a str)>,
    vectors: Vec<(&'a str, &'a str, &'a str)>,
}

/// `0x0B` lock over every locked test file and golden vector.
pub fn oracle_lock_hash(oracle: &VerificationOracle) -> String {
    let mut files: Vec<(&str, &str, &str, &str)> = oracle
        .test_files
        .iter()
        .map(|f| {
            (
                f.rel_path.as_str(),
                f.blake3.as_str(),
                f.kind.as_str(),
                f.append_to.as_str(),
            )
        })
        .collect();
    files.sort();
    let mut vectors: Vec<(&str, &str, &str)> = oracle
        .golden_vectors
        .iter()
        .map(|v| (v.test_id.as_str(), v.input.as_str(), v.expected.as_str()))
        .collect();
    vectors.sort();
    commit_jcs_value(DOMAIN_CBIR_ORACLE_LOCK, &OracleLockView { files, vectors })
        .unwrap_or_default()
}

#[derive(Serialize)]
struct RootView<'a> {
    schema_version: &'a str,
    repo_name: &'a str,
    manifests: Vec<(&'a str, &'a str)>,
    schemas: Vec<(&'a str, &'a str)>,
    ledger: &'a str,
    oracle_lock: &'a str,
    assets: Vec<(&'a str, &'a str)>,
    modules: Vec<(&'a str, &'a str, &'a str)>,
}

/// `0x0C` bundle root over every component commitment.
pub fn bundle_root_hash(b: &CbirBundle) -> String {
    let view = RootView {
        schema_version: &b.header.schema_version,
        repo_name: &b.header.repo_name,
        manifests: b
            .manifests
            .iter()
            .map(|m| (m.rel_path.as_str(), m.content_blake3.as_str()))
            .collect(),
        schemas: b
            .schemas
            .iter()
            .map(|m| (m.rel_path.as_str(), m.content_blake3.as_str()))
            .collect(),
        ledger: &b.contracts.ledger_blake3,
        oracle_lock: &b.oracle.oracle_lock_blake3,
        assets: b
            .assets
            .iter()
            .map(|a| (a.rel_path.as_str(), a.blake3.as_str()))
            .collect(),
        modules: b
            .modules
            .iter()
            .map(|m| {
                (
                    m.rel_path.as_str(),
                    m.language.as_str(),
                    m.module_merkle_blake3.as_str(),
                )
            })
            .collect(),
    };
    commit_jcs_value(DOMAIN_CBIR_BUNDLE_ROOT, &view).unwrap_or_default()
}

/// Recompute every derived commitment from content (units, modules, ledger, oracle, root).
pub fn seal_bundle(b: &mut CbirBundle) {
    for m in &mut b.manifests {
        m.content_blake3 = text_blake3_0x01(&m.raw_text);
    }
    for s in &mut b.schemas {
        s.content_blake3 = text_blake3_0x01(&s.raw_text);
    }
    for f in &mut b.oracle.test_files {
        if !f.content.is_empty() {
            f.blake3 = text_blake3_0x01(&f.content);
            f.bytes = f.content.len() as u64;
        }
    }
    b.oracle.oracle_lock_blake3 = oracle_lock_hash(&b.oracle);
    b.header.oracle_lock_blake3 = b.oracle.oracle_lock_blake3.clone();
    b.contracts.ledger_blake3 = contract_ledger_hash(&b.contracts);
    for m in &mut b.modules {
        seal_module(m);
    }
    let mut features: Vec<String> = b.header.required_features.clone();
    let mut need = |name: &str, cond: bool| {
        if cond && !features.iter().any(|f| f == name) {
            features.push(name.to_owned());
        }
    };
    need(
        "containers",
        b.modules.iter().any(|m| !m.containers.is_empty()),
    );
    need(
        "inline_oracle",
        b.oracle.test_files.iter().any(|f| !f.content.is_empty()),
    );
    need(
        "tail_verbatim",
        b.modules.iter().any(|m| !m.tail_verbatim.is_empty()),
    );
    features.sort();
    b.header.required_features = features;
    b.header.bundle_root_blake3 = bundle_root_hash(b);
}

/// Recompute unit hashes and the module Merkle.
pub fn seal_module(m: &mut CbirModule) {
    for u in &mut m.units {
        match u {
            CbirUnitItem::Blu(b) => {
                b.iface_hash =
                    iface_hash(&b.symbol, &b.kind, &b.visibility, &b.attrs, &b.signature);
                b.body_spec_hash = blu_body_spec_hash(b);
            }
            CbirUnitItem::Verbatim(v) => {
                if !v.signature.is_empty() {
                    v.iface_hash =
                        iface_hash(&v.symbol, &v.kind, &v.visibility, &v.attrs, &v.signature);
                }
                v.body_blake3 = verbatim_body_hash(&v.raw_code);
            }
        }
    }
    m.module_merkle_blake3 = module_merkle(m);
}
