//! `cbir.v2` Dev-Mode: a language-agnostic, hashless, fault-tolerant editing surface over the `cbir.v1` compiler IR.
#![allow(clippy::large_enum_variant, clippy::collapsible_match)]

pub mod bridge;
pub mod emitter;
pub mod heal;
pub mod loader;
pub mod overlay;
pub mod parser;
pub mod patch;
pub mod reconcile;
pub mod schema;
pub mod security;
pub mod state;
pub mod text;
pub mod types;

pub use bridge::{
    BridgeOutput, FromBundleOptions, ToBundleOptions, from_bundle, to_bundle, v1_to_v2,
    v2_to_v1_bridge,
};
pub use emitter::{
    DevShards, PRIMER, emit_dev, emit_dev_sharded, emit_patch_overlay, emit_unit_text,
};
pub use heal::{HealOutput, fmt_text, heal_text, line_diff};
pub use loader::{DevLoadOptions, DevPackage, load_dev_text, state_path_for_file};
pub use overlay::{
    Fingerprints, SyncReport, fingerprints_of_bundle, fingerprints_of_doc, fingerprints_of_state,
    merge_overlay, sync_documents,
};
pub use parser::tolerant::{
    ErrorClass, ParseResult, RecoveryDiagnostic, RecoveryReport, parse_dev, parse_patch,
};
pub use patch::{PatchOutcome, apply_overlay, fold_patches};
pub use reconcile::{
    BaselineIndex, MatchHow, ReconcileResult, UnitClass, UnitMatch, apply_uid_remap, reconcile,
};
pub use schema::*;
pub use state::{DevState, STATE_ENTRY_NAME};
pub use types::{CanonicalType, parse_canonical};

/// True when `text` is a `cbir.v2` document (header line or v2-only first directive).
pub fn is_v2_text(text: &str) -> bool {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with("@@cbir") || t.starts_with("@@module") || t.starts_with("@@unit") {
        return false;
    }
    t.starts_with("#!cbir")
}
