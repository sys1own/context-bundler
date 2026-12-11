//! Two-tier Merkle IR diff (`0x09` module, `0x07` interface, `0x08` body/spec) and forward-cone computation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use serde::Serialize;

use context_ir::schema::*;
use context_ir::seal_bundle;

use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitChange {
    Added,
    Removed,
    InterfaceChanged,
    BodyChanged,
    VerbatimChanged,
}

#[derive(Debug, Clone, Default)]
pub struct IrDiff {
    /// Keyed by the uid of the unit in the *new* bundle (old uid for removals).
    pub changes: BTreeMap<String, UnitChange>,
    /// new uid -> old uid for matched units (matched by uid, else by path and qualname).
    pub old_of: HashMap<String, String>,
    /// BLUs whose callee interface changed: body regenerated, signature unchanged.
    pub cone_body: BTreeSet<String>,
    /// Verbatim units that call an interface-changed unit (cannot be regenerated).
    pub verbatim_in_cone: Vec<String>,
    pub modules_added: Vec<String>,
    pub modules_removed: Vec<String>,
    /// Modules whose non-unit content (imports, types, tail, container shells) or unit set changed.
    pub structural_modules: BTreeSet<String>,
    pub dirty_modules: BTreeSet<String>,
    pub manifests_changed: Vec<String>,
    pub schemas_changed: Vec<String>,
    pub oracle_changed: bool,
    pub contracts_changed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffReport {
    pub dirty_units: Vec<String>,
    pub interface_dirty: Vec<String>,
    pub body_dirty: Vec<String>,
    pub verbatim_dirty: Vec<String>,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub dirty_modules: Vec<String>,
    pub cone_units: Vec<String>,
    pub cone_modules: Vec<String>,
    pub layers: Vec<u32>,
    pub projected_llm_units: usize,
    pub oracle_changed: bool,
    pub manifests_changed: Vec<String>,
    pub warnings: Vec<String>,
}

fn unit_map(b: &CbirBundle) -> HashMap<String, (usize, &CbirUnitItem)> {
    let mut m = HashMap::new();
    for (i, md) in b.modules.iter().enumerate() {
        for u in &md.units {
            m.insert(u.uid().0.clone(), (i, u));
        }
    }
    m
}

/// Diff two *sealed* bundles.
pub fn diff_bundles(old: &CbirBundle, new: &CbirBundle) -> IrDiff {
    let mut d = IrDiff::default();
    let old_units = unit_map(old);
    let new_units = unit_map(new);
    let by_path_qual: HashMap<(String, String), String> = old
        .modules
        .iter()
        .flat_map(|m| {
            m.units.iter().map(move |u| {
                (
                    (
                        m.rel_path.clone(),
                        context_ir::qualname_of(u.symbol()).to_owned(),
                    ),
                    u.uid().0.clone(),
                )
            })
        })
        .collect();
    let mut matched_old: BTreeSet<String> = BTreeSet::new();
    for (nuid, (nmi, nu)) in &new_units {
        let path = &new.modules[*nmi].rel_path;
        let old_uid = if old_units.contains_key(nuid) {
            Some(nuid.clone())
        } else {
            by_path_qual
                .get(&(
                    path.clone(),
                    context_ir::qualname_of(nu.symbol()).to_owned(),
                ))
                .cloned()
        };
        let Some(ouid) = old_uid else {
            d.changes.insert(nuid.clone(), UnitChange::Added);
            d.dirty_modules.insert(path.clone());
            d.structural_modules.insert(path.clone());
            continue;
        };
        matched_old.insert(ouid.clone());
        d.old_of.insert(nuid.clone(), ouid.clone());
        let (_, ou) = old_units[&ouid];
        let (omi, _) = old_units[&ouid];
        let moved = old.modules[omi].rel_path != *path;
        let iface_changed = ou.iface_hash() != nu.iface_hash()
            || ou.is_verbatim() != nu.is_verbatim()
            || moved
            || ou.container() != nu.container();
        if iface_changed {
            d.changes.insert(nuid.clone(), UnitChange::InterfaceChanged);
            d.dirty_modules.insert(path.clone());
            d.structural_modules.insert(path.clone());
            continue;
        }
        match (ou, nu) {
            (CbirUnitItem::Blu(a), CbirUnitItem::Blu(b)) => {
                if a.body_spec_hash != b.body_spec_hash {
                    d.changes.insert(nuid.clone(), UnitChange::BodyChanged);
                    d.dirty_modules.insert(path.clone());
                }
            }
            (CbirUnitItem::Verbatim(a), CbirUnitItem::Verbatim(b))
                if a.body_blake3 != b.body_blake3 =>
            {
                d.changes.insert(nuid.clone(), UnitChange::VerbatimChanged);
                d.dirty_modules.insert(path.clone());
            }
            _ => {}
        }
    }
    for (ouid, (omi, _)) in &old_units {
        if !matched_old.contains(ouid) {
            d.changes.insert(ouid.clone(), UnitChange::Removed);
            let p = old.modules[*omi].rel_path.clone();
            d.dirty_modules.insert(p.clone());
            d.structural_modules.insert(p);
        }
    }
    let old_paths: BTreeSet<&str> = old.modules.iter().map(|m| m.rel_path.as_str()).collect();
    let new_paths: BTreeSet<&str> = new.modules.iter().map(|m| m.rel_path.as_str()).collect();
    d.modules_added = new_paths
        .difference(&old_paths)
        .map(|s| (*s).to_owned())
        .collect();
    d.modules_removed = old_paths
        .difference(&new_paths)
        .map(|s| (*s).to_owned())
        .collect();
    for p in d.modules_added.iter().chain(d.modules_removed.iter()) {
        d.dirty_modules.insert(p.clone());
        d.structural_modules.insert(p.clone());
    }
    for nm in &new.modules {
        if let Some(om) = old.modules.iter().find(|m| m.rel_path == nm.rel_path) {
            let shells_old: Vec<(&str, &str)> = om
                .containers
                .iter()
                .map(|c| (c.id.as_str(), c.shell.as_str()))
                .collect();
            let shells_new: Vec<(&str, &str)> = nm
                .containers
                .iter()
                .map(|c| (c.id.as_str(), c.shell.as_str()))
                .collect();
            if om.imports != nm.imports
                || om.types_verbatim != nm.types_verbatim
                || om.tail_verbatim != nm.tail_verbatim
                || shells_old != shells_new
            {
                d.structural_modules.insert(nm.rel_path.clone());
                d.dirty_modules.insert(nm.rel_path.clone());
            }
        }
    }
    // forward cone: direct callers of interface-changed units
    let changed_iface: BTreeSet<&String> = d
        .changes
        .iter()
        .filter(|(_, c)| **c == UnitChange::InterfaceChanged)
        .map(|(u, _)| u)
        .collect();
    if !changed_iface.is_empty() {
        for m in new.modules.iter() {
            for u in &m.units {
                if let CbirUnitItem::Blu(b) = u {
                    if b.calls.iter().any(|c| changed_iface.contains(&c.0))
                        && !d.changes.contains_key(&b.uid.0)
                    {
                        d.cone_body.insert(b.uid.0.clone());
                        d.dirty_modules.insert(m.rel_path.clone());
                    }
                }
            }
        }
        // verbatim units cannot be regenerated; list those that mention a changed callee by name
        let names: Vec<(String, String)> = changed_iface
            .iter()
            .filter_map(|u| {
                new_units.get(*u).map(|(_, x)| {
                    (
                        context_ir::qualname_of(x.symbol())
                            .rsplit("::")
                            .next()
                            .unwrap_or("")
                            .to_owned(),
                        (*u).clone(),
                    )
                })
            })
            .collect();
        for m in &new.modules {
            for u in &m.units {
                if let CbirUnitItem::Verbatim(v) = u {
                    if names
                        .iter()
                        .any(|(n, _)| !n.is_empty() && v.raw_code.contains(n.as_str()))
                        && !d.changes.contains_key(&v.uid.0)
                    {
                        d.verbatim_in_cone.push(v.symbol.clone());
                    }
                }
            }
        }
    }
    let old_man: HashMap<&str, &str> = old
        .manifests
        .iter()
        .map(|m| (m.rel_path.as_str(), m.raw_text.as_str()))
        .collect();
    for m in &new.manifests {
        if old_man
            .get(m.rel_path.as_str())
            .is_none_or(|t| *t != m.raw_text)
        {
            d.manifests_changed.push(m.rel_path.clone());
        }
    }
    for m in &old.manifests {
        if !new.manifests.iter().any(|n| n.rel_path == m.rel_path) {
            d.manifests_changed.push(m.rel_path.clone());
        }
    }
    let old_sch: HashMap<&str, &str> = old
        .schemas
        .iter()
        .map(|m| (m.rel_path.as_str(), m.raw_text.as_str()))
        .collect();
    for m in &new.schemas {
        if old_sch
            .get(m.rel_path.as_str())
            .is_none_or(|t| *t != m.raw_text)
        {
            d.schemas_changed.push(m.rel_path.clone());
        }
    }
    d.oracle_changed = old.oracle.oracle_lock_blake3 != new.oracle.oracle_lock_blake3;
    d.contracts_changed = old.contracts.ledger_blake3 != new.contracts.ledger_blake3;
    d
}

pub fn summarize(old: &CbirBundle, new: &CbirBundle, d: &IrDiff) -> DiffReport {
    let sym = |uid: &str| -> String {
        new.modules
            .iter()
            .flat_map(|m| m.units.iter())
            .chain(old.modules.iter().flat_map(|m| m.units.iter()))
            .find(|u| u.uid().0 == uid)
            .map(|u| u.symbol().to_owned())
            .unwrap_or_else(|| uid.to_owned())
    };
    let pick = |c: UnitChange| -> Vec<String> {
        d.changes
            .iter()
            .filter(|(_, x)| **x == c)
            .map(|(u, _)| sym(u))
            .collect()
    };
    let interface_dirty = pick(UnitChange::InterfaceChanged);
    let body_dirty = pick(UnitChange::BodyChanged);
    let verbatim_dirty = pick(UnitChange::VerbatimChanged);
    let added = pick(UnitChange::Added);
    let removed = pick(UnitChange::Removed);
    let mut dirty_units: Vec<String> = Vec::new();
    for v in [
        &interface_dirty,
        &body_dirty,
        &verbatim_dirty,
        &added,
        &removed,
    ] {
        dirty_units.extend(v.iter().cloned());
    }
    dirty_units.sort();
    let cone_units: Vec<String> = d.cone_body.iter().map(|u| sym(u)).collect();
    let cone_modules: BTreeSet<String> = new
        .modules
        .iter()
        .filter(|m| m.units.iter().any(|u| d.cone_body.contains(&u.uid().0)))
        .map(|m| m.rel_path.clone())
        .collect();
    let mut layers: BTreeSet<u32> = BTreeSet::new();
    for m in &new.modules {
        if d.dirty_modules.contains(&m.rel_path) {
            layers.insert(m.kahn_layer);
        }
    }
    let llm = d
        .changes
        .iter()
        .filter(|(u, c)| {
            let is_blu = new
                .modules
                .iter()
                .flat_map(|m| m.units.iter())
                .any(|x| x.uid().0 == **u && !x.is_verbatim());
            is_blu
                && matches!(
                    c,
                    UnitChange::Added | UnitChange::InterfaceChanged | UnitChange::BodyChanged
                )
        })
        .count()
        + d.cone_body.len();
    let mut warnings = Vec::new();
    for v in &d.verbatim_in_cone {
        warnings.push(format!("verbatim unit {v} references a callee whose interface changed and cannot be regenerated"));
    }
    DiffReport {
        dirty_units,
        interface_dirty,
        body_dirty,
        verbatim_dirty,
        added,
        removed,
        dirty_modules: d.dirty_modules.iter().cloned().collect(),
        cone_units,
        cone_modules: cone_modules.into_iter().collect(),
        layers: layers.into_iter().collect(),
        projected_llm_units: llm,
        oracle_changed: d.oracle_changed,
        manifests_changed: d.manifests_changed.clone(),
        warnings,
    }
}

/// `context-builder diff`: zero-LLM, zero-network.
pub fn diff_paths(old_ir: &Path, new_ir: &Path) -> Result<DiffReport> {
    let old_pkg = crate::devmode::load_dev_for_edit(old_ir, true)?;
    let new_pkg = crate::devmode::load_dev_for_edit(new_ir, true)?;
    let mut old = old_pkg.bundle;
    let mut new = new_pkg.bundle;
    seal_bundle(&mut old);
    seal_bundle(&mut new);
    if new_pkg.dev.is_some() {
        // hashless edits: recover unit identity across renames and moves before diffing
        crate::devmode::reconcile_into(&old, &mut new);
    }
    let d = diff_bundles(&old, &new);
    Ok(summarize(&old, &new, &d))
}
