//! Human-authored overlay merging and the 3-way `sync-ir` merge.
//!
//! The repository is the truth for code-derived facts (signatures, bodies, imports, types, topology).
//! People own the intent layer: `@policy`, `@glossary`, `@inv`, `@profile`, `@target`, `@ext`,
//! `@tests(draft)`, `@defaults` extras and every unit-level `intent:`.

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::seal_bundle;
use crate::schema::CbirBundle;
use crate::v2::bridge::{ToBundleOptions, to_bundle};
use crate::v2::reconcile::BaselineIndex;
use crate::v2::schema::*;
use crate::v2::state::DevState;

/// Merge the human sections of `ov` into `doc` (existing entries of `doc` win on key clashes
/// only for glossary/policies; profiles, targets and ext slots are replaced by name).
pub fn merge_overlay(doc: &mut DevIrDocument, ov: &DevIrDocument) {
    for p in &ov.policies {
        if !doc
            .policies
            .iter()
            .any(|q| q.category == p.category && q.rule == p.rule)
        {
            doc.policies.push(p.clone());
        }
    }
    for (k, v) in &ov.glossary.0 {
        doc.glossary.0.insert(k.clone(), v.clone());
    }
    for i in &ov.invariants {
        if !doc.invariants.iter().any(|q| q.text == i.text) {
            let mut n = i.clone();
            if doc.invariants.iter().any(|q| q.id == n.id) {
                n.id = next_invariant_id(&doc.invariants);
            }
            doc.invariants.push(n);
        }
    }
    for p in &ov.profiles {
        match doc.profiles.iter_mut().find(|q| q.name == p.name) {
            Some(q) => *q = p.clone(),
            None => doc.profiles.push(p.clone()),
        }
    }
    for t in &ov.targets {
        match doc.targets.iter_mut().find(|q| q.name == t.name) {
            Some(q) => *q = t.clone(),
            None => doc.targets.push(t.clone()),
        }
    }
    for e in &ov.ext {
        match doc.ext.iter_mut().find(|q| q.namespace == e.namespace) {
            Some(q) => *q = e.clone(),
            None => doc.ext.push(e.clone()),
        }
    }
    for (k, v) in &ov.defaults.extra {
        doc.defaults.extra.insert(k.clone(), v.clone());
    }
    for d in &ov.drafts {
        if !doc.drafts.contains(d) {
            doc.drafts.push(d.clone());
        }
    }
    doc.patches.extend(ov.patches.iter().cloned());
}

fn next_invariant_id(existing: &[IrInvariant]) -> String {
    let mut n = existing.len() + 1;
    loop {
        let id = format!("i{n}");
        if !existing.iter().any(|q| q.id == id) {
            return id;
        }
        n += 1;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Units taken from the repository because they changed there.
    pub refreshed: Vec<String>,
    /// Units new in the repository.
    pub added: Vec<String>,
    /// Units that disappeared from the repository.
    pub removed: Vec<String>,
    /// Units where the IR edit was kept because the repository did not change them.
    pub kept_edits: Vec<String>,
    /// Units edited on both sides; the repository version won and the IR `intent:` was kept.
    pub conflicts: Vec<String>,
    /// IR-only units (added in the IR, not yet applied) that were kept.
    pub pending: Vec<String>,
}

fn key(module: &str, name: &str) -> String {
    format!("{module}::{name}")
}

/// `module::name -> (interface fingerprint, body fingerprint)`.
pub type Fingerprints = BTreeMap<String, (String, String)>;

pub fn fingerprints_of_bundle(b: &CbirBundle) -> Fingerprints {
    let mut bb = b.clone();
    seal_bundle(&mut bb);
    BaselineIndex::from_bundle(&bb)
        .units
        .into_iter()
        .map(|u| (key(&u.module, &u.name), (u.iface, u.body)))
        .collect()
}

pub fn fingerprints_of_state(s: &DevState) -> Fingerprints {
    s.units
        .iter()
        .map(|u| (key(&u.module, &u.name), (u.iface.clone(), u.body.clone())))
        .collect()
}

pub fn fingerprints_of_doc(d: &DevIrDocument) -> Fingerprints {
    let out = to_bundle(d, &ToBundleOptions::default());
    fingerprints_of_bundle(&out.bundle)
}

fn find_unit<'a>(doc: &'a DevIrDocument, module: &str, name: &str) -> Option<&'a DevUnit> {
    doc.module(module)?.units.iter().find(|u| u.name() == name)
}

fn carry_intent(from: &DevUnit, to: &mut DevUnit) {
    if let (DevUnit::Fn(a), DevUnit::Fn(b)) = (from, to) {
        if a.intent.is_some() {
            b.intent = a.intent.clone();
        }
    }
}

/// 3-way merge. `base` holds the fingerprints of the last sync, `prev` is the (possibly hand-edited) IR,
/// `fresh` a new scan of the repository. Returns the merged document and what happened to each unit.
pub fn sync_documents(
    base: &Fingerprints,
    prev: &DevIrDocument,
    fresh: &DevIrDocument,
) -> (DevIrDocument, SyncReport) {
    let prev_fp = fingerprints_of_doc(prev);
    let fresh_fp = fingerprints_of_doc(fresh);
    let mut rep = SyncReport::default();
    let mut out = fresh.clone();
    out.mode = prev.mode;
    out.primer = prev.primer;
    // human-owned sections come from the IR
    out.policies = prev.policies.clone();
    out.glossary = prev.glossary.clone();
    for (k, v) in &fresh.glossary.0 {
        out.glossary.0.entry(k.clone()).or_insert_with(|| v.clone());
    }
    out.invariants = prev.invariants.clone();
    out.profiles = prev.profiles.clone();
    out.targets = prev.targets.clone();
    out.ext = prev.ext.clone();
    out.drafts = prev.drafts.clone();
    for (k, v) in &prev.defaults.extra {
        out.defaults.extra.insert(k.clone(), v.clone());
    }
    out.patches = prev.patches.clone();

    let mut handled: BTreeSet<String> = BTreeSet::new();
    for m in &mut out.modules {
        let path = m.path.clone();
        let mut merged: Vec<DevUnit> = Vec::new();
        for u in &m.units {
            let k = key(&path, u.name());
            handled.insert(k.clone());
            let in_base = base.get(&k);
            let in_prev = find_unit(prev, &path, u.name());
            let (fr, pr) = (fresh_fp.get(&k), prev_fp.get(&k));
            match (in_base, in_prev) {
                (Some(b), Some(p)) => {
                    let repo_changed = fr != Some(b);
                    let ir_changed = pr != Some(b);
                    match (repo_changed, ir_changed) {
                        (false, true) => {
                            rep.kept_edits.push(k);
                            merged.push(p.clone());
                        }
                        (true, true) if pr != fr => {
                            rep.conflicts.push(k);
                            let mut n = u.clone();
                            carry_intent(p, &mut n);
                            merged.push(n);
                        }
                        (true, _) => {
                            rep.refreshed.push(k);
                            let mut n = u.clone();
                            carry_intent(p, &mut n);
                            merged.push(n);
                        }
                        (false, false) => {
                            // identical on every side: keep the IR's text (it may carry hand-written detail)
                            merged.push(p.clone());
                        }
                    }
                }
                (None, Some(p)) => {
                    if pr == fr {
                        merged.push(p.clone());
                    } else {
                        rep.added.push(k);
                        let mut n = u.clone();
                        carry_intent(p, &mut n);
                        merged.push(n);
                    }
                }
                (Some(_), None) => {
                    // the user deleted it in the IR; if the repo still has it unchanged keep the deletion pending
                    if fr == in_base {
                        rep.removed.push(k);
                    } else {
                        rep.conflicts.push(k);
                        merged.push(u.clone());
                    }
                }
                (None, None) => {
                    rep.added.push(k);
                    merged.push(u.clone());
                }
            }
        }
        // IR-only units of this module
        if let Some(pm) = prev.module(&path) {
            for pu in &pm.units {
                let k = key(&path, pu.name());
                if handled.contains(&k) {
                    continue;
                }
                if base.contains_key(&k) {
                    rep.removed.push(k);
                } else {
                    rep.pending.push(k);
                    merged.push(pu.clone());
                }
            }
        }
        m.units = merged;
    }
    // IR-only modules
    for pm in &prev.modules {
        if out.module(&pm.path).is_none() {
            let in_base = pm
                .units
                .iter()
                .any(|u| base.contains_key(&key(&pm.path, u.name())));
            if in_base {
                for u in &pm.units {
                    rep.removed.push(key(&pm.path, u.name()));
                }
            } else {
                for u in &pm.units {
                    rep.pending.push(key(&pm.path, u.name()));
                }
                out.modules.push(pm.clone());
            }
        }
    }
    (out, rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fnu(name: &str, body: &str) -> DevUnit {
        DevUnit::Fn(DevFn {
            name: name.to_owned(),
            canon: Some(CanonSig {
                recv: None,
                params: vec![],
                ret: None,
            }),
            do_: body.to_owned(),
            ..Default::default()
        })
    }
    fn doc(units: Vec<DevUnit>) -> DevIrDocument {
        let defaults = IrDefaults {
            lang: Some("rust".into()),
            ..Default::default()
        };
        DevIrDocument {
            defaults,
            modules: vec![DevModule {
                path: "a.rs".into(),
                units,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn human_sections_and_edits_survive_a_resync() {
        let base = doc(vec![fnu("f", "one"), fnu("g", "two")]);
        let mut prev = base.clone();
        prev.policies.push(IrPolicy {
            category: "sec".into(),
            rule: "no unsafe".into(),
        });
        prev.invariants.push(IrInvariant {
            id: "i1".into(),
            text: "never panic".into(),
        });
        prev.modules[0].units[0] = fnu("f", "edited in the IR");
        let mut fresh = doc(vec![
            fnu("f", "one"),
            fnu("g", "changed in repo"),
            fnu("h", "new"),
        ]);
        fresh.glossary.0.insert("X".into(), "y".into());
        let (merged, rep) = sync_documents(&fingerprints_of_doc(&base), &prev, &fresh);
        assert_eq!(merged.policies.len(), 1);
        assert_eq!(merged.invariants.len(), 1);
        assert_eq!(rep.kept_edits, vec!["a.rs::f".to_owned()]);
        assert_eq!(rep.refreshed, vec!["a.rs::g".to_owned()]);
        assert_eq!(rep.added, vec!["a.rs::h".to_owned()]);
        match &merged.modules[0].units[0] {
            DevUnit::Fn(f) => assert_eq!(f.do_, "edited in the IR"),
            _ => panic!(),
        }
        assert_eq!(merged.glossary.0.get("X").map(String::as_str), Some("y"));
    }
}
