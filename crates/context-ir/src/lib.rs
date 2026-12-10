//! `context-ir` — `cbir.v1`, the bidirectional Compilable Context Intermediate Representation.
//!
//! This is the Layer-0 crate of the workspace. It owns:
//! * the `cbir.v1` wire AST ([`schema`]),
//! * a linear-time anti-collision parser with line-numbered diagnostics ([`parser`]),
//! * a canonical emitter with dynamic fence lengthening and sharded layout ([`emit`]),
//! * a structural validator and `UnitUid` reconciliation ([`validate`]),
//! * the RFC 8785 JCS + domain-separated BLAKE3 registry (tags `0x01..=0x0D`, [`jcs`], [`hash`]),
//! * the `BuildCertificate` schema ([`certificate`]).

pub mod certificate;
pub mod emit;
pub mod error;
pub mod hash;
pub mod jcs;
pub mod parser;
pub mod schema;
pub mod validate;

pub use certificate::{BuildCertificate, BuildTelemetry, GateVerdict, GateVerdicts, RtceMetrics};
pub use emit::{EmittedLayout, ShardedBundle, emit_auto, emit_sharded, emit_single};
pub use error::{CbirError, CryptoError};
pub use hash::{
    blu_body_spec_hash, bundle_root_hash, bytes_blake3_0x01, contract_ledger_hash, iface_hash,
    module_merkle, normalize_code, normalize_signature, oracle_lock_hash, qualname_of, seal_bundle,
    seal_module, text_blake3_0x01, unit_uid_for, verbatim_body_hash,
};
pub use jcs::{
    DOMAIN_ARTIFACT_MANIFEST, DOMAIN_CLUSTER_DISTILL_KEY, DOMAIN_HIN_GRAPH,
    DOMAIN_SPINE_SYNTHESIS_KEY, DOMAIN_UAST_BODY, DOMAIN_UAST_INTERFACE, commit_jcs_json,
    commit_jcs_value, domain_blake3_hex, jcs_canonicalize_str, jcs_canonicalize_value,
};
pub use parser::{ParseOutcome, parse_bundle, parse_bundle_lossy, parse_shard_set};
pub use schema::*;
pub use validate::{
    UidReconciliation, ValidationIssue, ValidationReport, path_escapes_root, reconcile_uids,
    validate_bundle,
};

/// Crate version (workspace version).
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Load a bundle from a single `.cbir.md` file or a sharded directory containing `index.cbir.toml`.
pub fn load_bundle_from_path(
    path: &std::path::Path,
) -> Result<CbirBundle, Vec<CbirParseDiagnostic>> {
    let io_diag = |file: &str, e: std::io::Error| {
        vec![CbirParseDiagnostic {
            file: file.to_owned(),
            line: 1,
            column: 1,
            code: "CBIR_E000_IO".to_owned(),
            message: format!("cannot read bundle: {e}"),
            hint: "check the path to the .cbir.md file or sharded bundle directory".to_owned(),
        }]
    };
    let display = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "bundle".to_owned());
    if path.is_dir() {
        let index_path = path.join("index.cbir.toml");
        let index =
            std::fs::read_to_string(&index_path).map_err(|e| io_diag("index.cbir.toml", e))?;
        let mut shards = Vec::new();
        let layers = path.join("layers");
        if let Ok(rd) = std::fs::read_dir(&layers) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "md") {
                    let rel = format!("layers/{}", entry.file_name().to_string_lossy());
                    let text = std::fs::read_to_string(&p).map_err(|e| io_diag(&rel, e))?;
                    shards.push((rel, text));
                }
            }
        }
        parse_shard_set(&index, &shards, "index.cbir.toml")
    } else {
        let text = std::fs::read_to_string(path).map_err(|e| io_diag(&display, e))?;
        parse_bundle(&text, &display)
    }
}
