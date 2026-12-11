//! `@patch` overlay engine: applies `@add` / `@edit` / `@remove` / `@rename` ops to a [`DevIrDocument`].
//!
//! Hashless by design: a rename pins the unit's old uid (`id:`) so reconciliation still sees one unit.

use crate::hash::unit_uid_for;
use crate::v2::parser::tolerant::{ErrorClass, RecoveryDiagnostic};
use crate::v2::schema::*;

#[derive(Debug, Clone, Default)]
pub struct PatchOutcome {
    pub applied: usize,
    pub skipped: usize,
    pub diagnostics: Vec<RecoveryDiagnostic>,
}

fn diag(class: ErrorClass, code: &str, msg: String, action: &str) -> RecoveryDiagnostic {
    RecoveryDiagnostic {
        tier: if class == ErrorClass::AutoHealed {
            2
        } else {
            3
        },
        class,
        code: code.to_owned(),
        line: 0,
        column: 1,
        message: msg,
        action: action.to_owned(),
    }
}

fn norm_path(p: &str) -> String {
    let mut s = p.trim().replace('\\', "/");
    while let Some(r) = s.strip_prefix("./") {
        s = r.to_owned();
    }
    s
}

/// Resolve a module reference: exact path, normalized path, then a unique path-suffix match.
fn find_module(doc: &DevIrDocument, path: &str, out: &mut PatchOutcome) -> Option<usize> {
    if let Some(i) = doc.modules.iter().position(|m| m.path == path) {
        return Some(i);
    }
    let np = norm_path(path);
    if let Some(i) = doc.modules.iter().position(|m| m.path == np) {
        return Some(i);
    }
    let hits: Vec<usize> = doc
        .modules
        .iter()
        .enumerate()
        .filter(|(_, m)| {
            m.path.ends_with(&format!("/{np}")) || np.ends_with(&format!("/{}", m.path))
        })
        .map(|(i, _)| i)
        .collect();
    if hits.len() == 1 {
        out.diagnostics.push(diag(
            ErrorClass::AutoHealed,
            "R520_PATCH_MODULE_SUFFIX",
            format!(
                "module `{path}` resolved to `{}`",
                doc.modules[hits[0]].path
            ),
            "unique path-suffix match",
        ));
        return Some(hits[0]);
    }
    None
}

fn unit_index(m: &DevModule, name: &str) -> Option<usize> {
    m.units.iter().position(|u| match u {
        DevUnit::Fn(f) => f.name == name,
        DevUnit::Verbatim(v) => v.name == name,
        _ => false,
    })
}

/// Look a unit up by exact qualified name, then by unique last-segment match inside the module.
fn find_unit(m: &DevModule, name: &str, out: &mut PatchOutcome) -> Option<usize> {
    if let Some(i) = unit_index(m, name) {
        return Some(i);
    }
    let tail = name.rsplit([':', '.']).next().unwrap_or(name);
    let hits: Vec<usize> = m
        .units
        .iter()
        .enumerate()
        .filter(|(_, u)| {
            let n = u.name();
            n == tail || n.rsplit([':', '.']).next() == Some(tail)
        })
        .map(|(i, _)| i)
        .collect();
    if hits.len() == 1 {
        out.diagnostics.push(diag(
            ErrorClass::AutoHealed,
            "R521_PATCH_UNIT_FUZZY",
            format!("unit `{name}` resolved to `{}`", m.units[hits[0]].name()),
            "unique last-segment match",
        ));
        return Some(hits[0]);
    }
    None
}

fn apply_fn_patch(f: &mut DevFn, p: &FnPatch) {
    if let Some(c) = &p.canon {
        f.canon = Some(c.clone());
        // a new canonical signature supersedes a stale native override
        if p.sig.is_none() {
            f.sig = None;
        }
    }
    if let Some(s) = &p.sig {
        f.sig = Some(s.clone());
    }
    if let Some(fl) = &p.flags {
        f.flags = *fl;
    }
    if let Some(v) = &p.vis {
        f.vis = Some(v.clone());
    }
    if let Some(v) = &p.attrs {
        f.attrs = v.clone();
    }
    if let Some(v) = &p.pre {
        f.pre = v.clone();
    }
    if let Some(v) = &p.post {
        f.post = v.clone();
    }
    if let Some(v) = &p.errs {
        f.errs = v.clone();
    }
    if let Some(v) = &p.muts {
        f.muts = v.clone();
    }
    if let Some(v) = &p.uses {
        f.uses = v.clone();
    }
    if let Some(v) = &p.calls {
        f.calls = v.clone();
    }
    if let Some(v) = &p.inv {
        f.inv = v.clone();
    }
    if let Some(v) = &p.do_ {
        f.do_ = v.clone();
    }
    if let Some(v) = &p.intent {
        f.intent = Some(v.clone());
    }
}

fn rewrite_calls(doc: &mut DevIrDocument, module: &str, old: &str, new: &str) {
    for m in &mut doc.modules {
        for u in &mut m.units {
            if let DevUnit::Fn(f) = u {
                for c in &mut f.calls {
                    if m.path == module && c == old {
                        *c = new.to_owned();
                    } else if *c == format!("{module}::{old}") {
                        *c = format!("{module}::{new}");
                    }
                }
            }
        }
    }
}

/// Apply every op of `overlay` to `doc`. Ops that cannot be applied are skipped with a
/// `ConfirmRequired` diagnostic; nothing is guessed silently.
pub fn apply_overlay(doc: &mut DevIrDocument, overlay: &PatchOverlay) -> PatchOutcome {
    let mut out = PatchOutcome::default();
    for op in &overlay.ops {
        let ok = match op {
            PatchOp::Add { module, unit, .. } => {
                let mi = match find_module(doc, module, &mut out) {
                    Some(i) => i,
                    None => {
                        let layer = doc.modules.iter().map(|m| m.layer).max().unwrap_or(0);
                        doc.modules.push(DevModule {
                            path: norm_path(module),
                            lang: None,
                            layer,
                            scc: "none".to_owned(),
                            ..Default::default()
                        });
                        out.diagnostics.push(diag(
                            ErrorClass::AutoHealed,
                            "R522_PATCH_MODULE_CREATED",
                            format!("module `{module}` did not exist"),
                            "created an empty module for the added unit",
                        ));
                        doc.modules.len() - 1
                    }
                };
                let name = unit.name().to_owned();
                if name.is_empty() {
                    out.diagnostics.push(diag(
                        ErrorClass::ConfirmRequired,
                        "R523_PATCH_ADD_UNNAMED",
                        "@add without a unit name".to_owned(),
                        "op skipped",
                    ));
                    false
                } else if unit_index(&doc.modules[mi], &name).is_some() {
                    out.diagnostics.push(diag(
                        ErrorClass::ConfirmRequired,
                        "R524_PATCH_ADD_EXISTS",
                        format!(
                            "`{name}` already exists in `{}`; use @edit",
                            doc.modules[mi].path
                        ),
                        "op skipped",
                    ));
                    false
                } else {
                    doc.modules[mi].units.push(unit.clone());
                    true
                }
            }
            PatchOp::Edit {
                module,
                name,
                fields,
                ..
            } => match find_module(doc, module, &mut out) {
                None => {
                    out.diagnostics.push(diag(
                        ErrorClass::ConfirmRequired,
                        "R525_PATCH_NO_MODULE",
                        format!("@edit: module `{module}` not found"),
                        "op skipped",
                    ));
                    false
                }
                Some(mi) => match find_unit(&doc.modules[mi], name, &mut out) {
                    None => {
                        out.diagnostics.push(diag(
                            ErrorClass::ConfirmRequired,
                            "R526_PATCH_NO_UNIT",
                            format!(
                                "@edit: unit `{name}` not found in `{}`",
                                doc.modules[mi].path
                            ),
                            "op skipped",
                        ));
                        false
                    }
                    Some(ui) => match &mut doc.modules[mi].units[ui] {
                        DevUnit::Fn(f) => {
                            apply_fn_patch(f, fields);
                            true
                        }
                        DevUnit::Verbatim(v) => {
                            if let Some(c) = &fields.code {
                                v.code = c.clone();
                                true
                            } else {
                                out.diagnostics.push(diag(
                                    ErrorClass::ConfirmRequired,
                                    "R527_PATCH_VERBATIM_FIELDS",
                                    format!("`{name}` is @verbatim: only `code:` can be edited"),
                                    "op skipped",
                                ));
                                false
                            }
                        }
                        _ => false,
                    },
                },
            },
            PatchOp::Remove { module, name, .. } => match find_module(doc, module, &mut out) {
                None => {
                    out.diagnostics.push(diag(
                        ErrorClass::ConfirmRequired,
                        "R525_PATCH_NO_MODULE",
                        format!("@remove: module `{module}` not found"),
                        "op skipped",
                    ));
                    false
                }
                Some(mi) => match find_unit(&doc.modules[mi], name, &mut out) {
                    None => {
                        out.diagnostics.push(diag(
                            ErrorClass::ConfirmRequired,
                            "R526_PATCH_NO_UNIT",
                            format!(
                                "@remove: unit `{name}` not found in `{}`",
                                doc.modules[mi].path
                            ),
                            "op skipped",
                        ));
                        false
                    }
                    Some(ui) => {
                        doc.modules[mi].units.remove(ui);
                        true
                    }
                },
            },
            PatchOp::Rename {
                module, old, new, ..
            } => match find_module(doc, module, &mut out) {
                None => {
                    out.diagnostics.push(diag(
                        ErrorClass::ConfirmRequired,
                        "R525_PATCH_NO_MODULE",
                        format!("@rename: module `{module}` not found"),
                        "op skipped",
                    ));
                    false
                }
                Some(mi) => {
                    let mpath = doc.modules[mi].path.clone();
                    match find_unit(&doc.modules[mi], old, &mut out) {
                        None => {
                            out.diagnostics.push(diag(
                                ErrorClass::ConfirmRequired,
                                "R526_PATCH_NO_UNIT",
                                format!("@rename: unit `{old}` not found in `{mpath}`"),
                                "op skipped",
                            ));
                            false
                        }
                        Some(ui) => {
                            if unit_index(&doc.modules[mi], new).is_some() {
                                out.diagnostics.push(diag(
                                    ErrorClass::ConfirmRequired,
                                    "R528_PATCH_RENAME_CLASH",
                                    format!("@rename: `{new}` already exists in `{mpath}`"),
                                    "op skipped",
                                ));
                                false
                            } else {
                                let old_name = doc.modules[mi].units[ui].name().to_owned();
                                match &mut doc.modules[mi].units[ui] {
                                    DevUnit::Fn(f) => {
                                        if f.id.is_none() {
                                            f.id = Some(unit_uid_for(&mpath, &old_name));
                                        }
                                        f.name = new.clone();
                                    }
                                    DevUnit::Verbatim(v) => {
                                        if v.id.is_none() {
                                            v.id = Some(unit_uid_for(&mpath, &old_name));
                                        }
                                        v.name = new.clone();
                                    }
                                    _ => {}
                                }
                                rewrite_calls(doc, &mpath, &old_name, new);
                                true
                            }
                        }
                    }
                }
            },
        };
        if ok {
            out.applied += 1;
        } else {
            out.skipped += 1;
        }
    }
    out
}

/// Apply and drop every `@patch` block carried by `doc` (in file order).
pub fn fold_patches(doc: &mut DevIrDocument) -> PatchOutcome {
    let patches = std::mem::take(&mut doc.patches);
    let mut total = PatchOutcome::default();
    for p in &patches {
        let r = apply_overlay(doc, p);
        total.applied += r.applied;
        total.skipped += r.skipped;
        total.diagnostics.extend(r.diagnostics);
    }
    total
}
