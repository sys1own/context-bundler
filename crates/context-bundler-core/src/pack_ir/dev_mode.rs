//! `pack-ir --dev`: emit the hashless, compact `cbir.v2` document instead of the sealed `cbir.v1` bundle.
//!
//! Dev mode never prunes units. Compression comes from stripping hashes and TOML framing, eliding
//! `@defaults`, compact syntax, and moving the oracle and the exact-bytes baseline out of band.

use std::path::{Path, PathBuf};

use context_ir::v2::{
    BundleMode, DevIrDocument, DevState, ErrorClass, FromBundleOptions, IrProfile, from_bundle,
    merge_overlay, parse_dev,
};
use context_ir::{CbirBundle, seal_bundle};

use crate::error::{ContextBundlerError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevFormat {
    Cbir2,
    Cbir1,
}

#[derive(Debug, Clone)]
pub struct DevPackOptions {
    pub format: DevFormat,
    /// Execution profile recorded as `@profile <name>`.
    pub profile: Option<String>,
    pub include_primer: bool,
    /// For `cbir1` output: blank the per-unit hash fields (they are recomputed on load).
    pub strip_hashes: bool,
    /// Human-authored overlay (`@policy`, `@glossary`, `@inv`, `@profile`, `@target`, `@ext`) merged in.
    pub overlay: Option<PathBuf>,
}

impl Default for DevPackOptions {
    fn default() -> Self {
        Self {
            format: DevFormat::Cbir2,
            profile: None,
            include_primer: true,
            strip_hashes: true,
            overlay: None,
        }
    }
}

/// Document plus the state sidecar for a freshly planned bundle.
pub fn build_dev_document(
    bundle: &CbirBundle,
    opts: &DevPackOptions,
    inline_oracle: bool,
    base_blake3: Option<String>,
) -> Result<(DevIrDocument, DevState)> {
    let mut sealed = bundle.clone();
    seal_bundle(&mut sealed);
    let mut doc = from_bundle(
        &sealed,
        &FromBundleOptions {
            mode: BundleMode::Dev,
            primer: opts.include_primer,
            lift_defaults: true,
            inline_oracle,
        },
    );
    if let Some(name) = &opts.profile {
        if !doc.profiles.iter().any(|p| &p.name == name) {
            doc.profiles.push(IrProfile {
                name: name.clone(),
                entries: Vec::new(),
            });
        }
    }
    if let Some(p) = &opts.overlay {
        let text = std::fs::read_to_string(p)?;
        let pr = parse_dev(&text);
        if pr
            .report
            .diagnostics
            .iter()
            .any(|d| d.class == ErrorClass::FailClosed)
        {
            return Err(ContextBundlerError::InvalidConfig(format!(
                "overlay `{}` was refused: {}",
                display_name(p),
                pr.report
                    .diagnostics
                    .iter()
                    .filter(|d| d.class == ErrorClass::FailClosed)
                    .map(|d| d.message.clone())
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
        merge_overlay(&mut doc, &pr.doc);
    }
    let state = DevState::from_bundle(&sealed, BundleMode::Dev, base_blake3);
    Ok((doc, state))
}

fn display_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Blank per-unit hashes of a v1 bundle so the emitted text carries no derived values.
pub fn strip_unit_hashes(b: &CbirBundle) -> CbirBundle {
    use context_ir::CbirUnitItem;
    let mut b = b.clone();
    for m in &mut b.modules {
        m.module_merkle_blake3.clear();
        for u in &mut m.units {
            match u {
                CbirUnitItem::Blu(x) => {
                    x.iface_hash.clear();
                    x.body_spec_hash.clear();
                }
                CbirUnitItem::Verbatim(x) => {
                    x.iface_hash.clear();
                    x.body_blake3.clear();
                }
            }
        }
    }
    b
}
