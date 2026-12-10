//! Bounded surgical repair finite-state machine: attempt caps, duplicate-fingerprint and diverging-error circuit
//! breakers, immutability locks and diagnostic-to-unit mapping.

use std::collections::{BTreeMap, HashMap, HashSet};

use regex::Regex;

use context_bundler_core::pack_ir::structure::{extract_structure, language_from_tag};
use context_ir::schema::*;
use context_ir::{DOMAIN_CBIR_DIAG_FINGERPRINT, commit_jcs_value};

use crate::error::{BuilderError, Result};
use crate::toolchain::Diagnostic;

pub const MAX_UNIT_ATTEMPTS: u32 = 3;
pub const MAX_MODULE_ATTEMPTS: u32 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    Continue,
    CircuitBrokenDuplicateFingerprint,
    Diverging,
    Exhausted(String),
}

#[derive(Debug, Default)]
pub struct RepairFsm {
    unit_attempts: HashMap<String, u32>,
    module_attempts: HashMap<String, u32>,
    fingerprints: HashSet<String>,
    last_error_count: Option<usize>,
    worse_streak: u32,
    pub total_attempts: u32,
}

/// Remove volatile tokens (numbers, hex addresses, durations, absolute path prefixes) from evidence text.
pub fn normalize_evidence(s: &str) -> String {
    let num = Regex::new(r"0x[0-9a-fA-F]+|\d+(?:\.\d+)?").unwrap();
    let path = Regex::new(r"[A-Za-z]:[\\/][^\s:]*|/(?:tmp|var|home|Users)/[^\s:]*").unwrap();
    let t = path.replace_all(s, "<path>");
    let t = num.replace_all(&t, "#");
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `0x0D` fingerprint over the normalized failure and the exact bodies that produced it.
pub fn fingerprint_0x0d(
    evidence: &str,
    candidates: &[String],
    bodies: &BTreeMap<String, String>,
) -> String {
    let body_view: Vec<(&String, &String)> = candidates
        .iter()
        .filter_map(|u| bodies.get_key_value(u))
        .collect();
    let view = serde_json::json!({ "evidence": normalize_evidence(evidence), "uids": candidates, "bodies": body_view });
    commit_jcs_value(DOMAIN_CBIR_DIAG_FINGERPRINT, &view).unwrap_or_default()
}

impl RepairFsm {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register one repair round before the model is called.
    pub fn begin_round(
        &mut self,
        fingerprint: &str,
        targets: &[(String, String)], // (module path, uid)
        error_count: usize,
    ) -> RepairOutcome {
        if !self.fingerprints.insert(fingerprint.to_owned()) {
            return RepairOutcome::CircuitBrokenDuplicateFingerprint;
        }
        match self.last_error_count {
            Some(prev) if error_count > prev => self.worse_streak += 1,
            _ => self.worse_streak = 0,
        }
        self.last_error_count = Some(error_count);
        if self.worse_streak >= 2 {
            return RepairOutcome::Diverging;
        }
        for (m, u) in targets {
            if self.unit_attempts.get(u).copied().unwrap_or(0) >= MAX_UNIT_ATTEMPTS {
                return RepairOutcome::Exhausted(format!(
                    "unit {u} exhausted {MAX_UNIT_ATTEMPTS} repair attempts"
                ));
            }
            if self.module_attempts.get(m).copied().unwrap_or(0) >= MAX_MODULE_ATTEMPTS {
                return RepairOutcome::Exhausted(format!(
                    "module {m} exhausted {MAX_MODULE_ATTEMPTS} repair attempts"
                ));
            }
        }
        for (m, u) in targets {
            *self.unit_attempts.entry(u.clone()).or_default() += 1;
            *self.module_attempts.entry(m.clone()).or_default() += 0;
        }
        let mut seen: HashSet<&String> = HashSet::new();
        for (m, _) in targets {
            if seen.insert(m) {
                *self.module_attempts.entry(m.clone()).or_default() += 1;
            }
        }
        self.total_attempts += 1;
        RepairOutcome::Continue
    }
}

/// Immutability lock: repair patches may only touch BLU bodies.
pub struct ImmutabilityLockGuard<'a> {
    bundle: &'a CbirBundle,
}

impl<'a> ImmutabilityLockGuard<'a> {
    pub fn new(bundle: &'a CbirBundle) -> Self {
        Self { bundle }
    }

    /// Reject any patch to a verbatim unit, a unit outside the module, an oracle path or a manifest.
    pub fn check_patch(&self, module_idx: usize, uid: &str) -> Result<()> {
        let m = &self.bundle.modules[module_idx];
        match m.units.iter().find(|u| u.uid().0 == uid) {
            Some(CbirUnitItem::Blu(_)) => Ok(()),
            Some(CbirUnitItem::Verbatim(v)) => Err(BuilderError::OracleOrLockViolation {
                what: format!("repair attempted to modify @verbatim unit {}", v.symbol),
            }),
            None => Err(BuilderError::OracleOrLockViolation {
                what: format!(
                    "repair patch targets `{uid}`, which is not an implementable unit of {}",
                    m.rel_path
                ),
            }),
        }
    }

    pub fn is_locked_path(&self, rel: &str) -> bool {
        self.bundle.manifests.iter().any(|m| m.rel_path == rel)
            || self.bundle.schemas.iter().any(|m| m.rel_path == rel)
            || self
                .bundle
                .oracle
                .test_files
                .iter()
                .any(|t| t.kind == "file" && t.rel_path == rel)
    }
}

fn line_of(text: &str, byte: usize) -> u32 {
    text[..byte.min(text.len())]
        .bytes()
        .filter(|b| *b == b'\n')
        .count() as u32
        + 1
}

fn idents(text: &str) -> HashSet<String> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Map diagnostics and failing tests to `(module index -> BLU uids)` repair candidates.
pub fn map_candidates(
    bundle: &CbirBundle,
    diags: &[Diagnostic],
    failed_tests: &[String],
    texts: &HashMap<String, String>,
) -> BTreeMap<usize, Vec<String>> {
    let out: std::cell::RefCell<BTreeMap<usize, Vec<String>>> =
        std::cell::RefCell::new(BTreeMap::new());
    let all_blus = |mi: usize| -> Vec<String> {
        bundle.modules[mi]
            .units
            .iter()
            .filter_map(|u| {
                if let CbirUnitItem::Blu(b) = u {
                    Some(b.uid.0.clone())
                } else {
                    None
                }
            })
            .collect()
    };
    let add = |mi: usize, uid: String| {
        let mut o = out.borrow_mut();
        let v = o.entry(mi).or_default();
        if !v.contains(&uid) {
            v.push(uid);
        }
    };
    let by_path: HashMap<&str, usize> = bundle
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (m.rel_path.as_str(), i))
        .collect();
    let uid_by_qual = |mi: usize| -> HashMap<String, (String, bool)> {
        bundle.modules[mi]
            .units
            .iter()
            .map(|u| {
                (
                    context_ir::qualname_of(u.symbol()).to_owned(),
                    (u.uid().0.clone(), !u.is_verbatim()),
                )
            })
            .collect()
    };
    let mut test_related = false;
    for d in diags {
        if let Some(&mi) = by_path.get(d.file.as_str()) {
            let m = &bundle.modules[mi];
            let mut mapped = false;
            if let (Some(text), Some(lang)) =
                (texts.get(&m.rel_path), language_from_tag(&m.language))
            {
                if let Some(st) = extract_structure(lang, text) {
                    let map = uid_by_qual(mi);
                    for u in &st.units {
                        let (s, e) = (line_of(text, u.range.0), line_of(text, u.range.1));
                        if d.line >= s && d.line <= e {
                            if let Some((uid, is_blu)) = map.get(&u.qualname) {
                                if *is_blu {
                                    add(mi, uid.clone());
                                    mapped = true;
                                }
                            }
                        }
                    }
                }
            }
            if !mapped {
                for u in all_blus(mi) {
                    add(mi, u);
                }
            }
        } else if bundle
            .oracle
            .test_files
            .iter()
            .any(|t| t.rel_path == d.file)
        {
            test_related = true;
        }
    }
    if !failed_tests.is_empty() || test_related {
        let mut ident_sets: Vec<HashSet<String>> = Vec::new();
        for t in &bundle.oracle.test_files {
            let leaf = failed_tests
                .iter()
                .map(|n| n.rsplit("::").next().unwrap_or(n))
                .any(|n| {
                    t.content.contains(&format!("fn {n}"))
                        || t.content.contains(&format!("def {n}"))
                        || t.content.contains(n)
                });
            if leaf || test_related {
                ident_sets.push(idents(&t.content));
                if t.kind == "fragment" {
                    if let Some(&mi) = by_path.get(t.append_to.as_str()) {
                        for u in all_blus(mi) {
                            add(mi, u);
                        }
                    }
                }
            }
        }
        for (mi, m) in bundle.modules.iter().enumerate() {
            for u in &m.units {
                if let CbirUnitItem::Blu(b) = u {
                    let leaf = context_ir::qualname_of(&b.symbol)
                        .rsplit("::")
                        .next()
                        .unwrap_or("");
                    if ident_sets.iter().any(|s| s.contains(leaf)) {
                        add(mi, b.uid.0.clone());
                    }
                }
            }
        }
    }
    if out.borrow().is_empty() {
        for mi in 0..bundle.modules.len() {
            for u in all_blus(mi) {
                add(mi, u);
            }
        }
    }
    out.into_inner()
}
