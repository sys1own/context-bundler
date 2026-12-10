//! Cryptographic commitments. The RFC 8785 JCS implementation and the `0x01..=0x0D` domain-tag
//! registry are centralized in `context-ir`; `0x01..=0x06` are frozen and re-exported verbatim here.

pub use context_ir::jcs;
pub use context_ir::jcs::{
    DOMAIN_ARTIFACT_MANIFEST, DOMAIN_CLUSTER_DISTILL_KEY, DOMAIN_HIN_GRAPH,
    DOMAIN_SPINE_SYNTHESIS_KEY, DOMAIN_UAST_BODY, DOMAIN_UAST_INTERFACE, MAX_JCS_DEPTH,
    commit_jcs_json, commit_jcs_value, domain_blake3_hex, jcs_canonicalize_str,
    jcs_canonicalize_value,
};
