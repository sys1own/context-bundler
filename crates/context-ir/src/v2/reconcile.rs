//! `ReconcileEngine`: 3-pass deterministic unit matching between a baseline and an edited, hashless dev document.
//!
//! 1. Exact anchor: pinned `@id` or `(module path, qualified name)`.
//! 2. Similarity: normalized signature (name-stripped) + `calls:` + body-token Jaccard (`>= 0.80`): rename / move.
//! 3. Classification: `Untouched`, `Dirty`, `Added`, `Removed`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::hash::{normalize_signature, qualname_of};
use crate::jcs::domain_blake3_hex;
use crate::schema::*;

pub const SIMILARITY_THRESHOLD: f64 = 0.80;
const TOKEN_CAP: usize = 128;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitProfile {
    /// Normalized signature with the unit's own name replaced by `_`.
    pub sig: String,
    /// One-hop call targets as `module::qualname`.
    pub calls: BTreeSet<String>,
    /// Capped, hashed lowercase body tokens.
    pub tokens: BTreeSet<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineUnit {
    pub uid: UnitUid,
    pub module: String,
    pub name: String,
    pub iface: String,
    pub body: String,
    pub profile: UnitProfile,
}

#[derive(Debug, Clone, Default)]
pub struct BaselineIndex {
    pub units: Vec<BaselineUnit>,
}

fn token_hash(t: &str) -> u32 {
    let h = domain_blake3_hex(DOMAIN_CBIR_DIAG_FINGERPRINT, t.as_bytes());
    u32::from_str_radix(&h[..8], 16).unwrap_or(0)
}

pub fn body_tokens(text: &str) -> BTreeSet<u32> {
    let mut all: BTreeSet<u32> = BTreeSet::new();
    for w in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if w.len() >= 2 {
            all.insert(token_hash(&w.to_ascii_lowercase()));
        }
    }
    all.into_iter().take(TOKEN_CAP).collect()
}

pub fn strip_name(sig: &str, name: &str) -> String {
    let n = normalize_signature(sig);
    let leaf = name.rsplit([':', '.']).next().unwrap_or(name);
    if leaf.is_empty() {
        return n;
    }
    let pat = format!("{leaf}(");
    match n.find(&pat) {
        Some(i)
            if i == 0
                || !n.as_bytes()[i - 1].is_ascii_alphanumeric() && n.as_bytes()[i - 1] != b'_' =>
        {
            format!("{}_({}", &n[..i], &n[i + pat.len()..])
        }
        _ => n,
    }
}

/// Profile of a unit given a resolver for call uids.
pub fn profile_of(
    item: &CbirUnitItem,
    module: &str,
    uid_to_key: &BTreeMap<UnitUid, String>,
) -> UnitProfile {
    let name = qualname_of(item.symbol());
    let sig = strip_name(item.signature(), name);
    let _ = module;
    match item {
        CbirUnitItem::Blu(b) => {
            let mut text = String::new();
            text.push_str(&b.logic);
            for l in b
                .preconditions
                .iter()
                .chain(&b.postconditions)
                .chain(&b.invariants)
            {
                text.push(' ');
                text.push_str(l);
            }
            UnitProfile {
                sig,
                calls: b
                    .calls
                    .iter()
                    .filter_map(|c| uid_to_key.get(c).cloned())
                    .collect(),
                tokens: body_tokens(&text),
            }
        }
        CbirUnitItem::Verbatim(v) => UnitProfile {
            sig,
            calls: BTreeSet::new(),
            tokens: body_tokens(&v.raw_code),
        },
    }
}

/// `uid -> "module::qualname"` for a whole bundle.
pub fn uid_keys(b: &CbirBundle) -> BTreeMap<UnitUid, String> {
    let mut m = BTreeMap::new();
    for md in &b.modules {
        for u in &md.units {
            m.insert(
                u.uid().clone(),
                format!("{}::{}", md.rel_path, qualname_of(u.symbol())),
            );
        }
    }
    m
}

impl BaselineIndex {
    /// Build from a sealed bundle (hashes present).
    pub fn from_bundle(b: &CbirBundle) -> Self {
        let keys = uid_keys(b);
        let mut units = Vec::new();
        for m in &b.modules {
            for u in &m.units {
                let body = match u {
                    CbirUnitItem::Blu(x) => x.body_spec_hash.clone(),
                    CbirUnitItem::Verbatim(v) => v.body_blake3.clone(),
                };
                units.push(BaselineUnit {
                    uid: u.uid().clone(),
                    module: m.rel_path.clone(),
                    name: qualname_of(u.symbol()).to_owned(),
                    iface: u.iface_hash().to_owned(),
                    body,
                    profile: profile_of(u, &m.rel_path, &keys),
                });
            }
        }
        Self { units }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnitClass {
    Untouched,
    Dirty,
    Added,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum MatchHow {
    Id,
    Anchor,
    Similarity(f64),
    None,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitMatch {
    pub module: String,
    pub name: String,
    /// Uid the edited document currently carries (pinned or derived).
    pub provisional_uid: UnitUid,
    /// Matched baseline uid.
    pub baseline_uid: Option<UnitUid>,
    pub baseline_module: Option<String>,
    pub baseline_name: Option<String>,
    pub how: MatchHow,
    pub class: UnitClass,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconcileResult {
    pub matches: Vec<UnitMatch>,
    pub removed: Vec<BaselineUnit>,
}

impl ReconcileResult {
    pub fn count(&self, c: UnitClass) -> usize {
        self.matches.iter().filter(|m| m.class == c).count()
            + if c == UnitClass::Removed {
                self.removed.len()
            } else {
                0
            }
    }
    /// Map `provisional uid -> baseline uid` for units whose identity was recovered by similarity or by id/anchor.
    pub fn uid_remap(&self) -> BTreeMap<UnitUid, UnitUid> {
        self.matches
            .iter()
            .filter_map(|m| {
                m.baseline_uid
                    .as_ref()
                    .filter(|b| **b != m.provisional_uid)
                    .map(|b| (m.provisional_uid.clone(), b.clone()))
            })
            .collect()
    }
}

fn jaccard<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f64;
    let uni = a.union(b).count() as f64;
    inter / uni
}

fn sig_similarity(a: &str, b: &str) -> f64 {
    if a == b {
        return 1.0;
    }
    let ta: BTreeSet<&str> = a
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    let tb: BTreeSet<&str> = b
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .collect();
    jaccard(&ta, &tb)
}

pub fn similarity(a: &UnitProfile, b: &UnitProfile) -> f64 {
    0.4 * sig_similarity(&a.sig, &b.sig)
        + 0.2 * jaccard(&a.calls, &b.calls)
        + 0.4 * jaccard(&a.tokens, &b.tokens)
}

/// Reconcile an edited (provisional-uid, sealed) bundle against a baseline.
pub fn reconcile(baseline: &BaselineIndex, new: &CbirBundle) -> ReconcileResult {
    let new_keys = uid_keys(new);
    struct NewUnit<'a> {
        module: &'a str,
        name: String,
        uid: UnitUid,
        iface: String,
        body: String,
        profile: UnitProfile,
    }
    let mut news: Vec<NewUnit> = Vec::new();
    for m in &new.modules {
        for u in &m.units {
            let body = match u {
                CbirUnitItem::Blu(x) => x.body_spec_hash.clone(),
                CbirUnitItem::Verbatim(v) => v.body_blake3.clone(),
            };
            news.push(NewUnit {
                module: &m.rel_path,
                name: qualname_of(u.symbol()).to_owned(),
                uid: u.uid().clone(),
                iface: u.iface_hash().to_owned(),
                body,
                profile: profile_of(u, &m.rel_path, &new_keys),
            });
        }
    }
    let mut old_by_uid: BTreeMap<&UnitUid, usize> = BTreeMap::new();
    let mut old_by_key: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for (i, o) in baseline.units.iter().enumerate() {
        old_by_uid.insert(&o.uid, i);
        old_by_key.insert((o.module.as_str(), o.name.as_str()), i);
    }
    let mut claimed: BTreeSet<usize> = BTreeSet::new();
    let mut assigned: Vec<Option<(usize, MatchHow)>> = vec![None; news.len()];

    // Pass 1: exact anchors (pinned id, then (module, qualname))
    for (ni, n) in news.iter().enumerate() {
        if let Some(&oi) = old_by_uid.get(&n.uid) {
            if claimed.insert(oi) {
                assigned[ni] = Some((oi, MatchHow::Id));
            }
        }
    }
    for (ni, n) in news.iter().enumerate() {
        if assigned[ni].is_some() {
            continue;
        }
        if let Some(&oi) = old_by_key.get(&(n.module, n.name.as_str())) {
            if claimed.insert(oi) {
                assigned[ni] = Some((oi, MatchHow::Anchor));
            }
        }
    }
    // Pass 2: similarity for the rest
    let mut cands: Vec<(f64, usize, usize)> = Vec::new();
    for (ni, n) in news.iter().enumerate() {
        if assigned[ni].is_some() {
            continue;
        }
        for (oi, o) in baseline.units.iter().enumerate() {
            if claimed.contains(&oi) {
                continue;
            }
            let s = similarity(&n.profile, &o.profile);
            let sig_ok = sig_similarity(&n.profile.sig, &o.profile.sig) >= 0.8;
            if s >= SIMILARITY_THRESHOLD && sig_ok {
                cands.push((s, ni, oi));
            }
        }
    }
    cands.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.cmp(&b.1))
            .then(a.2.cmp(&b.2))
    });
    for (s, ni, oi) in cands {
        if assigned[ni].is_none() && !claimed.contains(&oi) {
            claimed.insert(oi);
            assigned[ni] = Some((oi, MatchHow::Similarity(s)));
        }
    }
    // Pass 3: classification
    let mut matches = Vec::new();
    for (ni, n) in news.iter().enumerate() {
        match assigned[ni] {
            Some((oi, how)) => {
                let o = &baseline.units[oi];
                let same = o.iface == n.iface
                    && o.body == n.body
                    && o.module == n.module
                    && o.name == n.name;
                matches.push(UnitMatch {
                    module: n.module.to_owned(),
                    name: n.name.clone(),
                    provisional_uid: n.uid.clone(),
                    baseline_uid: Some(o.uid.clone()),
                    baseline_module: Some(o.module.clone()),
                    baseline_name: Some(o.name.clone()),
                    how,
                    class: if same {
                        UnitClass::Untouched
                    } else {
                        UnitClass::Dirty
                    },
                });
            }
            None => matches.push(UnitMatch {
                module: n.module.to_owned(),
                name: n.name.clone(),
                provisional_uid: n.uid.clone(),
                baseline_uid: None,
                baseline_module: None,
                baseline_name: None,
                how: MatchHow::None,
                class: UnitClass::Added,
            }),
        }
    }
    let removed = baseline
        .units
        .iter()
        .enumerate()
        .filter(|(i, _)| !claimed.contains(i))
        .map(|(_, u)| u.clone())
        .collect();
    ReconcileResult { matches, removed }
}

/// Rewrite provisional uids in `bundle` (units, `calls`, ledger producers) to the baseline identities.
pub fn apply_uid_remap(bundle: &mut CbirBundle, remap: &BTreeMap<UnitUid, UnitUid>) {
    if remap.is_empty() {
        return;
    }
    // a baseline uid may already be taken by an unmatched new unit with a colliding derived uid: leave those alone
    let taken: BTreeSet<UnitUid> = bundle
        .modules
        .iter()
        .flat_map(|m| m.units.iter().map(|u| u.uid().clone()))
        .collect();
    let mut effective: BTreeMap<UnitUid, UnitUid> = BTreeMap::new();
    for (from, to) in remap {
        if !taken.contains(to) || remap.contains_key(to) {
            effective.insert(from.clone(), to.clone());
        }
    }
    let rewrite = |u: &mut UnitUid| {
        if let Some(t) = effective.get(u) {
            *u = t.clone();
        }
    };
    for m in &mut bundle.modules {
        for u in &mut m.units {
            match u {
                CbirUnitItem::Blu(b) => {
                    rewrite(&mut b.uid);
                    for c in &mut b.calls {
                        rewrite(c);
                    }
                }
                CbirUnitItem::Verbatim(v) => rewrite(&mut v.uid),
            }
        }
    }
    for c in &mut bundle.contracts.http_sse_ws {
        if let Some(t) = effective.get(&UnitUid(c.producer_uid.clone())) {
            c.producer_uid = t.0.clone();
        }
    }
    for c in &mut bundle.contracts.ffi {
        if let Some(t) = effective.get(&UnitUid(c.producer_uid.clone())) {
            c.producer_uid = t.0.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_stripped_from_signatures() {
        assert_eq!(
            strip_name("pub fn spread(v: &[i32]) -> Option<i32>", "spread"),
            "pub fn _(v: &[i32]) -> Option<i32>"
        );
    }

    #[test]
    fn jaccard_basics() {
        let a: BTreeSet<u32> = [1, 2, 3].into_iter().collect();
        let b: BTreeSet<u32> = [2, 3, 4].into_iter().collect();
        assert!((jaccard(&a, &b) - 0.5).abs() < 1e-9);
    }
}
