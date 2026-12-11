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
pub mod package;
pub mod parser;
pub mod schema;
pub mod v2;
pub mod validate;

pub use certificate::{BuildCertificate, BuildTelemetry, GateVerdict, GateVerdicts, RtceMetrics};
pub use emit::{
    EmittedLayout, ShardedBundle, emit_auto, emit_sharded, emit_single, without_inline_oracle,
};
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
pub use package::{
    DEFAULT_EMBEDDED_BASE, DEFAULT_EMBEDDED_ORACLE, DEFAULT_SHARDED_ENTRY, DEFAULT_SINGLE_ENTRY,
    IrPackage, IrSourceKind, MAX_ZIP_DECOMPRESSION_RATIO, MAX_ZIP_ENTRIES,
    MAX_ZIP_UNCOMPRESSED_BYTES, PACKAGE_FORMAT_VERSION, PACKAGE_MANIFEST_NAME, PackageError,
    PackageManifest, dev_document_bundle, dev_state_for, is_zip_path, validate_archive_entry_path,
    verify_bundle_root_seal, write_atomic,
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

/// Load a bundle from a single `.cbir.md` file, a sharded directory (or `index.cbir.toml`),
/// or a portable `.cbir.zip` archive.
pub fn load_bundle_from_path(
    path: &std::path::Path,
) -> Result<CbirBundle, Vec<CbirParseDiagnostic>> {
    match IrPackage::load(path) {
        Ok(pkg) => Ok(pkg.bundle),
        Err(PackageError::Parse(diags)) => Err(diags),
        Err(other) => Err(vec![CbirParseDiagnostic {
            file: path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "bundle".to_owned()),
            line: 1,
            column: 1,
            code: "CBIR_E000_PACKAGE".to_owned(),
            message: other.to_string(),
            hint: "check the path, archive integrity, and bundle format".to_owned(),
        }]),
    }
}
