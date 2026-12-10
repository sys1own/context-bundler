//! Stage-1 structural validation and `UnitUid` reconciliation for `cbir.v1`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::hash::*;
use crate::schema::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub code: String,
    pub message: String,
    pub subject: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    pub errors: Vec<ValidationIssue>,
    pub warnings: Vec<ValidationIssue>,
}

impl ValidationReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }
    fn err(&mut self, code: &str, subject: &str, msg: impl Into<String>) {
        self.errors.push(ValidationIssue {
            code: code.to_owned(),
            message: msg.into(),
            subject: subject.to_owned(),
        });
    }
    fn warn(&mut self, code: &str, subject: &str, msg: impl Into<String>) {
        self.warnings.push(ValidationIssue {
            code: code.to_owned(),
            message: msg.into(),
            subject: subject.to_owned(),
        });
    }
}

/// True when a repo-relative path is absolute, drive-qualified, UNC, or escapes via `..`.
pub fn path_escapes_root(p: &str) -> bool {
    let norm = p.replace('\\', "/");
    norm.is_empty()
        || norm.starts_with('/')
        || norm.starts_with("//")
        || norm.as_bytes().get(1) == Some(&b':')
        || norm.split('/').any(|seg| seg == "..")
}

/// Fail-closed cross-reference and digest integrity validation.
pub fn validate_bundle(b: &CbirBundle) -> ValidationReport {
    let mut r = ValidationReport::default();

    if b.header.schema_version != CBIR_SCHEMA_V1 {
        r.err(
            "V000_SCHEMA",
            "header",
            format!("unsupported schema_version `{}`", b.header.schema_version),
        );
    }
    for f in &b.header.required_features {
        if !SUPPORTED_REQUIRED_FEATURES.contains(&f.as_str()) {
            r.err(
                "V000_FEATURE",
                "header",
                format!("unsupported required feature `{f}`"),
            );
        }
    }

    // paths
    let mut seen_paths: HashSet<&str> = HashSet::new();
    let all_paths = b
        .manifests
        .iter()
        .map(|m| m.rel_path.as_str())
        .chain(b.schemas.iter().map(|m| m.rel_path.as_str()))
        .chain(b.modules.iter().map(|m| m.rel_path.as_str()))
        .chain(b.assets.iter().map(|m| m.rel_path.as_str()))
        .chain(
            b.oracle
                .test_files
                .iter()
                .filter(|t| t.kind != "fragment")
                .map(|t| t.rel_path.as_str()),
        );
    for p in all_paths {
        if path_escapes_root(p) {
            r.err(
                "V004_PATH_ESCAPE",
                p,
                "path escapes the workspace root or is absolute",
            );
        }
        if !seen_paths.insert(p) {
            r.err("V006_DUP_PATH", p, "path declared more than once");
        }
    }

    // uids
    let mut uids: HashMap<&str, &str> = HashMap::new(); // uid -> module path
    for m in &b.modules {
        let mut container_ids: HashSet<&str> = HashSet::new();
        for c in &m.containers {
            if !container_ids.insert(c.id.as_str()) {
                r.err(
                    "V007_DUP_CONTAINER",
                    &m.rel_path,
                    format!("duplicate container id `{}`", c.id),
                );
            }
            if !c.shell.contains(MEMBERS_MARKER) {
                r.err(
                    "V007_CONTAINER_MARKER",
                    &m.rel_path,
                    format!(
                        "container `{}` shell lacks the `{MEMBERS_MARKER}` member marker",
                        c.id
                    ),
                );
            }
        }
        for u in &m.units {
            let uid = u.uid();
            if !uid.is_well_formed() {
                r.err("V002_BAD_UID", &uid.0, "uid must be u_<10 lowercase hex>");
            }
            if let Some(prev) = uids.insert(uid.0.as_str(), m.rel_path.as_str()) {
                r.err(
                    "V002_DUP_UID",
                    &uid.0,
                    format!("duplicate UnitUid (also declared in `{prev}`)"),
                );
            }
            if !u.container().is_empty() && !container_ids.contains(u.container()) {
                r.err(
                    "V007_UNKNOWN_CONTAINER",
                    &uid.0,
                    format!("unit references unknown container `{}`", u.container()),
                );
            }
            match u {
                CbirUnitItem::Verbatim(v) => {
                    let want = verbatim_body_hash(&v.raw_code);
                    if !v.body_blake3.is_empty() && v.body_blake3 != want {
                        r.err(
                            "V003_VERBATIM_DIGEST",
                            &uid.0,
                            "@verbatim block does not match its 0x08 digest (edit the block and re-pack, or fix the digest)",
                        );
                    }
                }
                CbirUnitItem::Blu(blu) => {
                    let want = blu_body_spec_hash(blu);
                    if !blu.body_spec_hash.is_empty() && blu.body_spec_hash != want {
                        r.warn(
                            "V003_STALE_BODY_HASH",
                            &uid.0,
                            "BLU spec edited since sealing (0x08 recomputed)",
                        );
                    }
                    let wi = iface_hash(
                        &blu.symbol,
                        &blu.kind,
                        &blu.visibility,
                        &blu.attrs,
                        &blu.signature,
                    );
                    if !blu.iface_hash.is_empty() && blu.iface_hash != wi {
                        r.warn(
                            "V003_STALE_IFACE_HASH",
                            &uid.0,
                            "interface edited since sealing (0x07 recomputed)",
                        );
                    }
                }
            }
        }
    }
    // call targets
    for m in &b.modules {
        for u in &m.units {
            if let CbirUnitItem::Blu(blu) = u {
                for c in &blu.calls {
                    if !uids.contains_key(c.0.as_str()) {
                        r.err(
                            "V001_UNRESOLVED_CALL",
                            &blu.uid.0,
                            format!("calls[] references unknown UnitUid `{}`", c.0),
                        );
                    }
                }
            }
        }
    }
    // ledger
    let mod_paths: BTreeSet<&str> = b.modules.iter().map(|m| m.rel_path.as_str()).collect();
    let mut check_producer = |id: &str, producer_uid: &str, external: bool| {
        if !producer_uid.is_empty() && !external && !uids.contains_key(producer_uid) {
            r.err(
                "V008_LEDGER_PRODUCER",
                id,
                format!("producer_uid `{producer_uid}` does not exist (mark external = true if outside this bundle)"),
            );
        }
    };
    for c in &b.contracts.http_sse_ws {
        check_producer(&c.id, &c.producer_uid, c.external);
    }
    for c in &b.contracts.ffi {
        check_producer(&c.id, &c.producer_uid, c.external);
    }
    let _ = &mod_paths;
    if !b.contracts.ledger_blake3.is_empty()
        && b.contracts.ledger_blake3 != contract_ledger_hash(&b.contracts)
    {
        r.warn(
            "V009_STALE_LEDGER",
            "contracts",
            "contract ledger edited since sealing (0x0A recomputed)",
        );
    }
    // oracle
    for t in &b.oracle.test_files {
        if !t.content.is_empty() && t.blake3 != text_blake3_0x01(&t.content) {
            r.err(
                "V005_ORACLE_FILE_DIGEST",
                &t.rel_path,
                "inline oracle test file content does not match its recorded BLAKE3 (oracle lock violation)",
            );
        }
    }
    let declared = if b.header.oracle_lock_blake3.is_empty() {
        &b.oracle.oracle_lock_blake3
    } else {
        &b.header.oracle_lock_blake3
    };
    if !declared.is_empty() && *declared != oracle_lock_hash(&b.oracle) {
        r.err(
            "V005_ORACLE_LOCK",
            "oracle",
            "oracle lock (0x0B) does not match the declared header.oracle_lock_blake3",
        );
    }
    // manifests / schemas digests
    for m in &b.manifests {
        if !m.content_blake3.is_empty() && m.content_blake3 != text_blake3_0x01(&m.raw_text) {
            r.warn(
                "V010_MANIFEST_EDITED",
                &m.rel_path,
                "manifest content differs from its recorded digest",
            );
        }
    }
    for m in &b.schemas {
        if !m.content_blake3.is_empty() && m.content_blake3 != text_blake3_0x01(&m.raw_text) {
            r.warn(
                "V010_SCHEMA_EDITED",
                &m.rel_path,
                "schema content differs from its recorded digest",
            );
        }
    }
    r
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidReconciliation {
    /// Pass 1: same uid in both bundles.
    pub matched_by_uid: Vec<UnitUid>,
    /// Pass 2: `(new_uid, old_uid)` matched on `(rel_path, qualname)`.
    pub matched_by_path_qualname: Vec<(UnitUid, UnitUid)>,
    pub added: Vec<UnitUid>,
    pub removed: Vec<UnitUid>,
    /// Pass 3: fail-closed duplicates in the new bundle.
    pub duplicate_uids: Vec<UnitUid>,
}

/// Three-pass reconciliation of unit identity between a baseline and an edited bundle.
pub fn reconcile_uids(old: &CbirBundle, new: &CbirBundle) -> UidReconciliation {
    let mut out = UidReconciliation::default();
    let mut old_by_uid: BTreeMap<&UnitUid, (&str, &str)> = BTreeMap::new();
    let mut old_by_key: BTreeMap<(String, String), &UnitUid> = BTreeMap::new();
    for m in &old.modules {
        for u in &m.units {
            old_by_uid.insert(u.uid(), (m.rel_path.as_str(), u.symbol()));
            old_by_key.insert(
                (m.rel_path.clone(), qualname_of(u.symbol()).to_owned()),
                u.uid(),
            );
        }
    }
    let mut seen: BTreeSet<&UnitUid> = BTreeSet::new();
    let mut claimed_old: BTreeSet<&UnitUid> = BTreeSet::new();
    let mut unmatched_new: Vec<(&UnitUid, &str, &str)> = Vec::new();
    for m in &new.modules {
        for u in &m.units {
            let uid = u.uid();
            if !seen.insert(uid) {
                out.duplicate_uids.push(uid.clone());
                continue;
            }
            if old_by_uid.contains_key(uid) {
                out.matched_by_uid.push(uid.clone());
                claimed_old.insert(uid);
            } else {
                unmatched_new.push((uid, m.rel_path.as_str(), u.symbol()));
            }
        }
    }
    for (uid, path, symbol) in unmatched_new {
        let key = (path.to_owned(), qualname_of(symbol).to_owned());
        match old_by_key.get(&key) {
            Some(old_uid) if !claimed_old.contains(old_uid) => {
                claimed_old.insert(old_uid);
                out.matched_by_path_qualname
                    .push((uid.clone(), (*old_uid).clone()));
            }
            _ => out.added.push(uid.clone()),
        }
    }
    for uid in old_by_uid.keys() {
        if !claimed_old.contains(*uid) {
            out.removed.push((*uid).clone());
        }
    }
    out
}
