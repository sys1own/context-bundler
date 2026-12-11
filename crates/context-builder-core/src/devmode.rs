//! `cbir.v2` dev-mode operations: `heal`, `fmt`, `seal`, patch loading and uid reconciliation.

use std::path::{Path, PathBuf};

use context_ir::v2::{
    BaselineIndex, BundleMode, DevIrDocument, DevLoadOptions, DevState, ErrorClass, HealOutput,
    PatchOutcome, ReconcileResult, RecoveryDiagnostic, apply_overlay, apply_uid_remap,
    emit_dev_sharded, heal_text, parse_dev, reconcile,
};
use context_ir::{
    CbirBundle, DEFAULT_SHARDED_ENTRY, DEFAULT_SINGLE_ENTRY, IrPackage, IrSourceKind,
    bytes_blake3_0x01, seal_bundle, write_atomic,
};

use crate::compile::{attach_and_verify_oracle_from_package, map_package_err};
use crate::error::{BuilderError, Result};

/// Load an IR for editing, accepting documents that still carry unresolved `ConfirmRequired` blocks.
pub fn load_dev_for_edit(path: &Path, allow_confirm: bool) -> Result<IrPackage> {
    IrPackage::load_with_dev_options(
        path,
        false,
        DevLoadOptions {
            verify_sealed: true,
            allow_confirm,
        },
    )
    .map_err(map_package_err)
}

/// Counts of how the units of an edited document relate to the baseline.
#[derive(Debug, Clone, Default)]
pub struct ReconcileSummary {
    pub untouched: usize,
    pub dirty: usize,
    pub added: usize,
    pub removed: usize,
    /// Units whose identity was recovered across a rename or move (`old -> new`).
    pub renamed: Vec<(String, String)>,
}

/// Reconcile `new` against `old` (hashless 3-pass matching) and rewrite `new`'s uids to the baseline ones.
pub fn reconcile_into(
    old: &CbirBundle,
    new: &mut CbirBundle,
) -> (ReconcileResult, ReconcileSummary) {
    use context_ir::v2::UnitClass;
    let r = reconcile(&BaselineIndex::from_bundle(old), new);
    let remap = r.uid_remap();
    apply_uid_remap(new, &remap);
    seal_bundle(new);
    let mut s = ReconcileSummary {
        untouched: r.count(UnitClass::Untouched),
        dirty: r.count(UnitClass::Dirty),
        added: r.count(UnitClass::Added),
        removed: r.count(UnitClass::Removed),
        renamed: Vec::new(),
    };
    for m in &r.matches {
        if let (Some(bn), Some(bm)) = (&m.baseline_name, &m.baseline_module) {
            if bn != &m.name || bm != &m.module {
                s.renamed
                    .push((format!("{bm}::{bn}"), format!("{}::{}", m.module, m.name)));
            }
        }
    }
    (r, s)
}

fn diag_line(d: &RecoveryDiagnostic) -> String {
    format!("{}:{} {}: {}", d.line, d.column, d.code, d.message)
}

/// Apply a `@patch` file onto the loaded dev document.
///
/// Strict by default: any recovery beyond the fast path is refused. With `heal`, the tolerant parser's repairs
/// are accepted and blocks that need a human decision are skipped and reported. Security findings always refuse.
pub fn apply_patch_to_package(
    pkg: &mut IrPackage,
    patch_text: &str,
    heal: bool,
) -> Result<(PatchOutcome, context_ir::v2::RecoveryReport)> {
    let dev = pkg.dev.as_mut().ok_or_else(|| {
        BuilderError::IrValidationFailed(
            "--patch needs a cbir.v2 IR (create one with `pack-ir --dev`)".to_owned(),
        )
    })?;
    let (overlays, report) = context_ir::v2::parse_patch(patch_text);
    if report.fail_closed {
        let msgs: Vec<String> = report
            .diagnostics
            .iter()
            .filter(|d| d.class == ErrorClass::FailClosed)
            .map(diag_line)
            .collect();
        return Err(BuilderError::IrValidationFailed(format!(
            "patch refused (fail-closed): {}",
            msgs.join("; ")
        )));
    }
    if !heal && !report.diagnostics.is_empty() {
        let msgs: Vec<String> = report.diagnostics.iter().take(8).map(diag_line).collect();
        return Err(BuilderError::IrValidationFailed(format!(
            "patch is not in canonical form ({} issue(s): {}); run `context-builder heal` or pass --heal",
            report.diagnostics.len(),
            msgs.join("; ")
        )));
    }
    let mut total = PatchOutcome::default();
    for o in &overlays {
        let r = apply_overlay(&mut dev.doc, o);
        total.applied += r.applied;
        total.skipped += r.skipped;
        total.diagnostics.extend(r.diagnostics);
    }
    let unresolved: Vec<String> = total
        .diagnostics
        .iter()
        .filter(|d| d.class != ErrorClass::AutoHealed)
        .map(diag_line)
        .collect();
    if !unresolved.is_empty() && !heal {
        return Err(BuilderError::IrValidationFailed(format!(
            "patch could not be applied cleanly: {}",
            unresolved.join("; ")
        )));
    }
    Ok((total, report))
}

// ------------------------------------------------------------------------------------------------ heal / fmt

enum DevSource {
    File(PathBuf),
    SingleDir(PathBuf),
    ShardedDir { dir: PathBuf, shards: Vec<PathBuf> },
}

fn read_dev_source(path: &Path) -> Result<(String, DevSource)> {
    match IrPackage::detect_source(path).map_err(map_package_err)? {
        IrSourceKind::SingleFile(p) => Ok((std::fs::read_to_string(&p)?, DevSource::File(p))),
        IrSourceKind::UnpackedSingleDir { dir, bundle_path } => Ok((
            std::fs::read_to_string(&bundle_path)?,
            DevSource::SingleDir(dir),
        )),
        IrSourceKind::ShardedDir { dir, index_path } => {
            let idx = std::fs::read_to_string(&index_path)?;
            let mut text = String::new();
            let mut shards = Vec::new();
            #[derive(serde::Deserialize)]
            struct Idx {
                #[serde(default)]
                shards: Vec<S>,
            }
            #[derive(serde::Deserialize)]
            struct S {
                path: String,
            }
            let parsed: Idx = toml::from_str(&idx)
                .map_err(|e| BuilderError::IrValidationFailed(format!("invalid index: {e}")))?;
            for s in parsed.shards {
                context_ir::validate_archive_entry_path(&s.path).map_err(map_package_err)?;
                let p = dir.join(&s.path);
                text.push_str(&std::fs::read_to_string(&p)?);
                shards.push(p);
            }
            Ok((text, DevSource::ShardedDir { dir, shards }))
        }
        IrSourceKind::ZipArchive(_) => Err(BuilderError::IrValidationFailed(
            "heal/fmt operate on text IR; unpack the .cbir.zip first (`context-builder unpack`)"
                .to_owned(),
        )),
    }
}

/// `heal` (tolerant canonicalization, `write` rewrites the file) and `fmt` (same, but refuses fail-closed input).
pub fn heal_path(path: &Path, write: bool, fmt_only: bool) -> Result<HealOutput> {
    let (text, source) = read_dev_source(path)?;
    let out = heal_text(&text);
    if out.report.fail_closed {
        return if fmt_only || write {
            Err(BuilderError::IrValidationFailed(format!(
                "refusing to rewrite: fail-closed finding(s): {}",
                out.report
                    .diagnostics
                    .iter()
                    .filter(|d| d.class == ErrorClass::FailClosed)
                    .map(diag_line)
                    .collect::<Vec<_>>()
                    .join("; ")
            )))
        } else {
            Ok(out)
        };
    }
    if write && out.changed {
        match source {
            DevSource::File(p) => write_atomic(&p, out.text.as_bytes()).map_err(map_package_err)?,
            DevSource::SingleDir(d) => {
                write_atomic(&d.join(DEFAULT_SINGLE_ENTRY), out.text.as_bytes())
                    .map_err(map_package_err)?
            }
            DevSource::ShardedDir { dir, shards } => {
                let doc = parse_dev(&out.text).doc;
                let sh = emit_dev_sharded(&doc);
                write_atomic(&dir.join(DEFAULT_SHARDED_ENTRY), sh.index_toml.as_bytes())
                    .map_err(map_package_err)?;
                for (rel, t) in &sh.shards {
                    write_atomic(&dir.join(rel), t.as_bytes()).map_err(map_package_err)?;
                }
                for old in shards {
                    let keep = sh.shards.iter().any(|(rel, _)| dir.join(rel) == old);
                    if !keep {
                        let _ = std::fs::remove_file(old);
                    }
                }
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------------ seal

#[derive(Debug, Clone)]
pub struct SealSummary {
    pub out: PathBuf,
    pub units: usize,
    pub bundle_root: String,
    pub oracle_lock: String,
}

/// Seal a dev document: record every commitment in `.cbir-state` and flip the header to `mode=sealed`.
pub fn seal_ir(
    ir: &Path,
    out: &Path,
    oracle: Option<&Path>,
    base: Option<&Path>,
) -> Result<SealSummary> {
    let mut pkg = load_dev_for_edit(ir, false)?;
    if pkg.dev.is_none() {
        return Err(BuilderError::IrValidationFailed(
            "seal needs a cbir.v2 document; the input is a cbir.v1 bundle".to_owned(),
        ));
    }
    attach_and_verify_oracle_from_package(&mut pkg, oracle)?;
    let mut bundle = pkg.bundle.clone();
    seal_bundle(&mut bundle);

    let oracle_bytes: Option<Vec<u8>> = match (&pkg.embedded_oracle, oracle, &pkg.oracle_path) {
        (Some(b), _, _) => Some(b.clone()),
        (None, Some(p), _) => Some(std::fs::read(p)?),
        (None, None, Some(p)) => Some(std::fs::read(p)?),
        _ => None,
    };
    let base_bytes: Option<Vec<u8>> = match (&pkg.embedded_base, base, &pkg.base_path) {
        (_, Some(p), _) => Some(std::fs::read(p)?),
        (Some(b), None, _) => Some(b.clone()),
        (None, None, Some(p)) => Some(std::fs::read(p)?),
        _ => None,
    };
    let base_hash = base_bytes.as_deref().map(bytes_blake3_0x01);
    let state = DevState::from_bundle(&bundle, BundleMode::Sealed, base_hash);
    let layout = pkg.layout;
    let mut doc: DevIrDocument = pkg.dev.as_ref().map(|d| d.doc.clone()).unwrap_or_default();
    doc.mode = BundleMode::Sealed;
    doc.patches.clear();

    IrPackage::write_dev_auto(
        &doc,
        Some(&state),
        out,
        layout,
        oracle_bytes.as_deref(),
        base_bytes.as_deref(),
    )
    .map_err(map_package_err)?;
    Ok(SealSummary {
        out: out.to_path_buf(),
        units: bundle.modules.iter().map(|m| m.units.len()).sum(),
        bundle_root: bundle.header.bundle_root_blake3.clone(),
        oracle_lock: bundle.oracle.oracle_lock_blake3.clone(),
    })
}
