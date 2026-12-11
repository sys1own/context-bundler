//! Loading of `cbir.v2` documents into the shared `CbirBundle` model (used by `IrPackage`).

use std::path::{Path, PathBuf};

use crate::hash::seal_bundle;
use crate::package::PackageError;
use crate::schema::{CbirBundle, CbirParseDiagnostic};
use crate::v2::bridge::{ToBundleOptions, to_bundle};
use crate::v2::parser::tolerant::{ErrorClass, RecoveryDiagnostic, RecoveryReport, parse_dev};
use crate::v2::schema::{BundleMode, DevIrDocument};
use crate::v2::state::DevState;

/// A loaded `cbir.v2` document: the editable document, its state sidecar and the recovery report.
#[derive(Debug, Clone)]
pub struct DevPackage {
    pub doc: DevIrDocument,
    pub state: Option<DevState>,
    /// Where the `.cbir-state` sidecar was (or would be) stored.
    pub state_path: Option<PathBuf>,
    /// Parser and patch-fold diagnostics (auto-heals, confirmations).
    pub report: RecoveryReport,
    /// Diagnostics of the document-to-bundle bridge (unresolved calls, missing signatures).
    pub bridge_diags: Vec<RecoveryDiagnostic>,
    /// The exact text that was parsed (shards concatenated).
    pub text: String,
}

#[derive(Debug, Clone, Copy)]
pub struct DevLoadOptions {
    /// Verify the `.cbir-state` commitments of `mode=sealed` documents.
    pub verify_sealed: bool,
    /// Accept documents that still carry unresolved `ConfirmRequired` blocks (they are skipped).
    pub allow_confirm: bool,
}

impl Default for DevLoadOptions {
    fn default() -> Self {
        Self {
            verify_sealed: true,
            allow_confirm: false,
        }
    }
}

impl DevPackage {
    /// Every diagnostic (parser, patch fold, bridge) in report order.
    pub fn all_diagnostics(&self) -> Vec<&RecoveryDiagnostic> {
        self.report
            .diagnostics
            .iter()
            .chain(self.bridge_diags.iter())
            .collect()
    }
}

/// Sidecar path of a single-file document: `x.cbir.md` -> `x.cbir-state`.
pub fn state_path_for_file(file: &Path) -> PathBuf {
    let name = file
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name
        .strip_suffix(".cbir.md")
        .or_else(|| name.strip_suffix(".md"))
        .map(str::to_owned)
        .unwrap_or_else(|| match name.rsplit_once('.') {
            Some((s, _)) => s.to_owned(),
            None => name.clone(),
        });
    file.with_file_name(format!("{stem}.cbir-state"))
}

fn diag_to_parse(file: &str, d: &RecoveryDiagnostic) -> CbirParseDiagnostic {
    CbirParseDiagnostic {
        file: file.to_owned(),
        line: d.line,
        column: d.column,
        code: d.code.clone(),
        message: d.message.clone(),
        hint: if d.action.is_empty() {
            "fix the block".to_owned()
        } else {
            d.action.clone()
        },
    }
}

fn describe(ds: &[&RecoveryDiagnostic]) -> String {
    ds.iter()
        .take(8)
        .map(|d| format!("{}:{} {}: {}", d.line, d.column, d.code, d.message))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Parse, bridge and (for sealed documents) verify one `cbir.v2` text.
pub fn load_dev_text(
    text: &str,
    file_label: &str,
    state_json: Option<&str>,
    state_path: Option<PathBuf>,
    opts: DevLoadOptions,
) -> Result<(CbirBundle, DevPackage), PackageError> {
    let pr = parse_dev(text);
    let mut report = pr.report;
    let mut doc = pr.doc;
    // embedded `@patch` overlays are folded into the document before bridging
    let folded = crate::v2::patch::fold_patches(&mut doc);
    report.diagnostics.extend(folded.diagnostics);
    for d in &report.diagnostics {
        if d.class == ErrorClass::ConfirmRequired {
            report.confirm_required = true;
        }
    }

    let state = match state_json {
        Some(j) => Some(
            DevState::from_json(j)
                .map_err(|e| PackageError::Security(format!("invalid .cbir-state sidecar: {e}")))?,
        ),
        None => None,
    };

    let out = to_bundle(
        &doc,
        &ToBundleOptions {
            state: state.as_ref(),
            baseline: None,
        },
    );
    let bridge_diags = out.diagnostics;
    for d in &bridge_diags {
        match d.class {
            ErrorClass::FailClosed => report.fail_closed = true,
            ErrorClass::ConfirmRequired => report.confirm_required = true,
            ErrorClass::AutoHealed => {}
        }
    }

    if report.fail_closed {
        let fc: Vec<&RecoveryDiagnostic> = report
            .diagnostics
            .iter()
            .chain(bridge_diags.iter())
            .filter(|d| d.class == ErrorClass::FailClosed)
            .collect();
        return Err(PackageError::Security(format!(
            "cbir.v2 fail-closed ({}): {}",
            fc.len(),
            describe(&fc)
        )));
    }
    if report.confirm_required && !opts.allow_confirm {
        let diags: Vec<CbirParseDiagnostic> = report
            .diagnostics
            .iter()
            .chain(bridge_diags.iter())
            .filter(|d| d.class == ErrorClass::ConfirmRequired)
            .map(|d| diag_to_parse(file_label, d))
            .collect();
        return Err(PackageError::Parse(diags));
    }

    let mut bundle = out.bundle;
    seal_bundle(&mut bundle);

    if doc.mode == BundleMode::Sealed && opts.verify_sealed {
        match &state {
            None => {
                return Err(PackageError::Security(
                    "mode=sealed document has no .cbir-state sidecar (cannot verify integrity)"
                        .to_owned(),
                ));
            }
            Some(st) => {
                st.verify_sealed(&bundle).map_err(PackageError::Security)?;
            }
        }
    }

    Ok((
        bundle,
        DevPackage {
            doc,
            state,
            state_path,
            report,
            bridge_diags,
            text: text.to_owned(),
        },
    ))
}
