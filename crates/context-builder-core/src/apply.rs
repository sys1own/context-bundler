//! Mode 2 differential compilation: restore untouched files byte-for-byte, splice only dirty units into their
//! baseline files, propagate interface edits through the forward cone, and re-verify with Gates 1-5.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use context_bundler_core::pack_ir::structure::language_from_tag;
use context_ir::schema::*;
use context_ir::{
    BuildCertificate, BuildTelemetry, RtceMetrics, bytes_blake3_0x01, oracle_lock_hash, seal_bundle,
};

use crate::assemble::SENTINEL;
use crate::compile::{
    LlmSettings, LoopParams, attach_oracle_from_package, gate_repair_loop, module_file,
};
use crate::devmode::{ReconcileSummary, apply_patch_to_package, load_dev_for_edit, reconcile_into};
use crate::diff::{DiffReport, UnitChange, diff_bundles, summarize};
use crate::error::{BuilderError, Result};
use crate::sandbox::{SandboxMode, resolve_backend};
use crate::splice::{body_text_of, replace_body, replace_unit};
use crate::stage1::{stage1, stale_lock_entries};
use crate::synth::*;
use crate::verify::{module_texts, topology_jaccard, verdicts};
use crate::workspace::{BaseSource, StagedWorkspace, load_baseline, read_tree, tree_merkle};

#[derive(Clone, Default)]
pub struct ApplyOptions {
    pub ir: PathBuf,
    pub base: Option<PathBuf>,
    pub out: PathBuf,
    pub oracle: Option<PathBuf>,
    pub sandbox: Option<SandboxMode>,
    pub allow_host_exec: bool,
    pub allow_lockfile_refresh: bool,
    pub skip_gates: Vec<String>,
    pub cert_out: Option<PathBuf>,
    pub force: bool,
    pub in_place: bool,
    pub emit_patch: Option<PathBuf>,
    pub dry_run: bool,
    pub llm: Option<LlmSettings>,
    pub timeout_secs: u64,
    /// `@patch` overlay file applied to a `cbir.v2` IR before reconciliation.
    pub patch: Option<PathBuf>,
    /// Accept tolerant-parser repairs and skip blocks that need confirmation instead of refusing.
    pub heal: bool,
}

#[derive(Default)]
pub struct ApplyOutcome {
    pub dirty_units: usize,
    pub dirty_modules: usize,
    pub cone_units: usize,
    pub regenerated_files: usize,
    pub untouched_files: usize,
    pub untouched_byte_identity: f64,
    pub projected_llm_units: usize,
    pub certificate: Option<BuildCertificate>,
    pub warnings: Vec<String>,
    pub report: Option<DiffReport>,
    /// Hashless reconciliation counts for `cbir.v2` edits.
    pub reconcile: Option<ReconcileSummary>,
}

/// `context-builder diff`.
pub fn diff_report(old_ir: &Path, new_ir: &Path) -> Result<DiffReport> {
    crate::diff::diff_paths(old_ir, new_ir)
}

fn load_base_tree(base: &BaseSource) -> BTreeMap<String, Vec<u8>> {
    match base {
        BaseSource::Dir(d) => read_tree(d),
        BaseSource::Sidecar(s) => {
            let mut m = BTreeMap::new();
            for (p, h) in s.file_index() {
                if let Ok(Some(b)) = s.blob(&h) {
                    m.insert(p, b);
                }
            }
            m
        }
    }
}

fn unified_diff(path: &str, old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf]
    {
        suf += 1;
    }
    let ctx = 3usize;
    let start = pre.saturating_sub(ctx);
    let a_end = (a.len() - suf + ctx).min(a.len());
    let b_end = (b.len() - suf + ctx).min(b.len());
    let mut out = format!(
        "--- a/{path}\n+++ b/{path}\n@@ -{},{} +{},{} @@\n",
        start + 1,
        a_end - start,
        start + 1,
        b_end - start
    );
    for l in &a[start..pre] {
        out.push_str(&format!(" {l}\n"));
    }
    for l in &a[pre..a.len() - suf] {
        out.push_str(&format!("-{l}\n"));
    }
    for l in &b[pre..b.len() - suf] {
        out.push_str(&format!("+{l}\n"));
    }
    for l in &a[a.len() - suf..a_end.min(a.len())] {
        out.push_str(&format!(" {l}\n"));
    }
    out
}

struct TempFileGuard(Option<PathBuf>);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

pub async fn apply(opts: ApplyOptions) -> Result<ApplyOutcome> {
    let t0 = Instant::now();
    let mut warnings: Vec<String> = Vec::new();
    let mut pkg = load_dev_for_edit(&opts.ir, true)?;
    if let Some(pp) = &opts.patch {
        let ptext = std::fs::read_to_string(pp)?;
        let (po, prep) = apply_patch_to_package(&mut pkg, &ptext, opts.heal)?;
        warnings.push(format!(
            "patch applied: {} op(s), {} skipped, {} repair(s)",
            po.applied,
            po.skipped,
            prep.healed_nodes + po.diagnostics.len()
        ));
        for d in prep.diagnostics.iter().chain(po.diagnostics.iter()) {
            warnings.push(format!("patch: {d}"));
        }
    }
    if pkg.dev.is_none() && opts.patch.is_some() {
        return Err(BuilderError::IrValidationFailed(
            "--patch needs a cbir.v2 IR".to_owned(),
        ));
    }
    if let Some(dev) = pkg.dev.as_deref() {
        // rebuild the compiler bundle from the (possibly patched) document
        let out = context_ir::v2::to_bundle(
            &dev.doc,
            &context_ir::v2::ToBundleOptions {
                state: dev.state.as_ref(),
                baseline: None,
            },
        );
        if out
            .diagnostics
            .iter()
            .any(|d| d.class == context_ir::v2::ErrorClass::FailClosed)
        {
            return Err(BuilderError::IrValidationFailed(format!(
                "IR refused (fail-closed): {}",
                out.diagnostics
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
        pkg.bundle = out.bundle;
    }
    attach_oracle_from_package(&mut pkg, opts.oracle.as_deref())?;
    let is_dev = pkg.dev.is_some();
    let mut new = pkg.bundle;
    let stored_lock = new.oracle.oracle_lock_blake3.clone();
    for f in &new.oracle.test_files {
        if f.content.is_empty() {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!(
                    "oracle content for `{}` is missing; pass --oracle <FILE>",
                    f.rel_path
                ),
            });
        }
    }
    let recomputed_lock = {
        let mut probe = new.oracle.clone();
        for f in &mut probe.test_files {
            f.blake3 = context_ir::text_blake3_0x01(&f.content);
            f.bytes = f.content.len() as u64;
        }
        oracle_lock_hash(&probe)
    };
    seal_bundle(&mut new);

    let mut _temp_base_guard = TempFileGuard(None);
    let base_path_resolved: PathBuf = if let Some(ref p) = opts.base {
        p.clone()
    } else if let Some(ref p) = pkg.base_path {
        p.clone()
    } else if let Some(ref bytes) = pkg.embedded_base {
        let tmp = std::env::temp_dir().join(format!(
            "cbir-apply-base-{}-{}.cbir-base",
            std::process::id(),
            t0.elapsed().as_nanos()
        ));
        std::fs::write(&tmp, bytes)?;
        _temp_base_guard = TempFileGuard(Some(tmp.clone()));
        tmp
    } else {
        return Err(BuilderError::IrValidationFailed(
            "--base is required when the IR package does not contain an embedded base.cbir-base"
                .to_owned(),
        ));
    };
    let base = BaseSource::open(&base_path_resolved)?;
    let base_tree = load_base_tree(&base);
    let merkle = tree_merkle(&base_tree);
    let baseline_text = base
        .baseline_ir()
        .or_else(|| load_baseline(&merkle))
        .ok_or_else(|| {
            BuilderError::DriftOrStale(
                "no baseline IR matches --base (its tree Merkle was not produced by `compile`, and it is not a .cbir-base sidecar); \
                 the base was modified or never compiled from an IR"
                    .to_owned(),
            )
        })?;
    let mut old = context_ir::parse_bundle(&baseline_text, "baseline").map_err(|d| {
        BuilderError::IrValidationFailed(
            d.iter()
                .take(8)
                .map(|x| format!("{}:{} {}", x.file, x.line, x.message))
                .collect::<Vec<_>>()
                .join("; "),
        )
    })?;
    seal_bundle(&mut old);
    let mut reconcile_summary: Option<ReconcileSummary> = None;
    if is_dev {
        let dev = pkg.dev.as_deref().expect("dev package");
        let rebuilt = context_ir::v2::to_bundle(
            &dev.doc,
            &context_ir::v2::ToBundleOptions {
                state: dev.state.as_ref(),
                baseline: Some(&old),
            },
        );
        let fmt_diags = |c: context_ir::v2::ErrorClass| -> Vec<String> {
            dev.report
                .diagnostics
                .iter()
                .chain(rebuilt.diagnostics.iter())
                .filter(|d| d.class == c)
                .map(|d| d.to_string())
                .collect()
        };
        let failed = fmt_diags(context_ir::v2::ErrorClass::FailClosed);
        if !failed.is_empty() {
            return Err(BuilderError::IrValidationFailed(format!(
                "IR refused (fail-closed): {}",
                failed.join("; ")
            )));
        }
        let confirm = fmt_diags(context_ir::v2::ErrorClass::ConfirmRequired);
        if !confirm.is_empty() {
            if !opts.heal {
                return Err(BuilderError::IrValidationFailed(format!(
                    "IR needs confirmation ({} block(s)): {}; fix them, or pass --heal to skip them",
                    confirm.len(),
                    confirm
                        .iter()
                        .take(8)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ")
                )));
            }
            for c in confirm {
                warnings.push(format!("skipped: {c}"));
            }
        }
        for d in dev
            .report
            .diagnostics
            .iter()
            .chain(rebuilt.diagnostics.iter())
            .filter(|d| d.class == context_ir::v2::ErrorClass::AutoHealed)
        {
            warnings.push(format!("healed: {d}"));
        }
        // keep the oracle content attached from the sidecar
        let attached = new.oracle.test_files.clone();
        let mut nb = rebuilt.bundle;
        for f in &mut nb.oracle.test_files {
            if let Some(a) = attached.iter().find(|a| a.rel_path == f.rel_path) {
                f.content = a.content.clone();
                f.blake3 = a.blake3.clone();
                f.bytes = a.bytes;
            }
        }
        new = nb;
        seal_bundle(&mut new);
        let (_r, summary) = reconcile_into(&old, &mut new);
        reconcile_summary = Some(summary);
    }
    // oracle policy: an unsealed edit of the locked oracle is re-locked; a re-sealed or forged lock is refused
    if recomputed_lock != old.oracle.oracle_lock_blake3 {
        if is_dev {
            return Err(BuilderError::OracleOrLockViolation {
                what: "the locked oracle differs from the baseline; cbir.v2 documents may not modify @oracle(locked)".to_owned(),
            });
        }
        if !stored_lock.is_empty() && stored_lock != old.oracle.oracle_lock_blake3 {
            return Err(BuilderError::OracleOrLockViolation {
                what: "the oracle was changed and the header lock was altered; only unsealed oracle edits are accepted by apply".to_owned(),
            });
        }
        warnings.push(
            "oracle edited relative to the baseline; tests are re-locked and re-run".to_owned(),
        );
    }
    let s1 = stage1(&new)?;
    warnings.extend(s1.warnings.clone());
    let stale = stale_lock_entries(&new, &|p| {
        base_tree.get(p).cloned().or_else(|| base.read(p))
    });
    if !stale.is_empty() {
        if opts.allow_lockfile_refresh {
            warnings.push(format!("lockfile refresh allowed: {}", stale.join("; ")));
        } else {
            return Err(BuilderError::DriftOrStale(format!(
                "lockfile_stale: {}; pass --allow-lockfile-refresh to regenerate it",
                stale.join("; ")
            )));
        }
    }

    let d = diff_bundles(&old, &new);
    let report = summarize(&old, &new, &d);
    let mut out = ApplyOutcome {
        dirty_units: report.dirty_units.len(),
        dirty_modules: report.dirty_modules.len(),
        cone_units: report.cone_units.len(),
        projected_llm_units: report.projected_llm_units,
        warnings: warnings.clone(),
        reconcile: reconcile_summary.clone(),
        report: Some(report.clone()),
        untouched_byte_identity: 1.0,
        ..Default::default()
    };
    out.warnings.extend(report.warnings.clone());
    if opts.dry_run {
        return Ok(out);
    }
    if report.projected_llm_units > 0 && opts.llm.is_none() {
        return Err(BuilderError::IrValidationFailed(
            "Mode 2 needs a compiler provider for the dirty units".to_owned(),
        ));
    }
    let backend = resolve_backend(
        opts.sandbox.unwrap_or(SandboxMode::Auto),
        opts.allow_host_exec,
    )?;

    // ---- plan file contents ----
    let mut files: BTreeMap<String, Vec<u8>> = base_tree.clone();
    let mut regenerated: BTreeSet<String> = BTreeSet::new();
    for p in &d.modules_removed {
        files.remove(p);
        regenerated.insert(p.clone());
    }
    for m in &old.manifests {
        if !new.manifests.iter().any(|n| n.rel_path == m.rel_path) {
            files.remove(&m.rel_path);
            regenerated.insert(m.rel_path.clone());
        }
    }
    // Unchanged-versus-the-baseline-IR content keeps the baseline's exact bytes: the IR may hold scrubbed text
    // (redacted secrets or host paths), so comparing against raw base bytes would needlessly rewrite files.
    let old_text: HashMap<&str, &str> = old
        .manifests
        .iter()
        .map(|m| (m.rel_path.as_str(), m.raw_text.as_str()))
        .chain(
            old.schemas
                .iter()
                .map(|m| (m.rel_path.as_str(), m.raw_text.as_str())),
        )
        .collect();
    for m in new
        .manifests
        .iter()
        .map(|m| (&m.rel_path, &m.raw_text))
        .chain(new.schemas.iter().map(|m| (&m.rel_path, &m.raw_text)))
    {
        let unchanged = old_text
            .get(m.0.as_str())
            .is_some_and(|t| *t == m.1.as_str());
        if !(unchanged && files.contains_key(m.0)) {
            files.insert(m.0.clone(), m.1.clone().into_bytes());
            regenerated.insert(m.0.clone());
        }
    }
    for t in &old.oracle.test_files {
        if t.kind == "file"
            && !new
                .oracle
                .test_files
                .iter()
                .any(|n| n.rel_path == t.rel_path)
        {
            files.remove(&t.rel_path);
            regenerated.insert(t.rel_path.clone());
        }
    }
    for t in &new.oracle.test_files {
        if t.kind != "file" {
            continue;
        }
        let new_hash = context_ir::text_blake3_0x01(&t.content);
        let unchanged = old
            .oracle
            .test_files
            .iter()
            .any(|o| o.kind == "file" && o.rel_path == t.rel_path && o.blake3 == new_hash);
        if !(unchanged && files.contains_key(&t.rel_path)) {
            files.insert(t.rel_path.clone(), t.content.clone().into_bytes());
            regenerated.insert(t.rel_path.clone());
        }
    }
    for a in &new.assets {
        if !files.contains_key(&a.rel_path) {
            match base.read(&a.rel_path) {
                Some(b) if bytes_blake3_0x01(&b) == a.blake3 => {
                    files.insert(a.rel_path.clone(), b);
                    regenerated.insert(a.rel_path.clone());
                }
                _ => out.warnings.push(format!(
                    "asset `{}` could not be restored from the baseline",
                    a.rel_path
                )),
            }
        }
    }

    // ---- LLM engine for dirty units ----
    let engine: Option<SynthEngine> = opts.llm.as_ref().map(|l| {
        SynthEngine::new(
            l.router.clone(),
            Arc::new(CostGovernor::new(l.max_cost_usd)),
            context_bundler_core::llm::distill::DistillOptions::default(),
        )
    });
    let a_block = block_a(&new);
    let mut dirty_uids: HashSet<String> = HashSet::new();
    for (uid, c) in &d.changes {
        if matches!(
            c,
            UnitChange::Added | UnitChange::InterfaceChanged | UnitChange::BodyChanged
        ) {
            dirty_uids.insert(uid.clone());
        }
    }
    dirty_uids.extend(d.cone_body.iter().cloned());
    let old_sym: HashMap<String, String> = old
        .modules
        .iter()
        .flat_map(|m| {
            m.units.iter().map(|u| {
                (
                    u.uid().0.clone(),
                    context_ir::qualname_of(u.symbol()).to_owned(),
                )
            })
        })
        .collect();

    let mut module_extras: HashMap<String, Vec<String>> = HashMap::new();
    let mut all_bodies: HashMap<String, String> = HashMap::new();
    for (mi, m) in new.modules.iter().enumerate() {
        let path = m.rel_path.clone();
        let is_added = d.modules_added.contains(&path);
        if !d.dirty_modules.contains(&path) && !is_added && files.contains_key(&path) {
            continue;
        }
        let base_text: Option<String> = base_tree
            .get(&path)
            .map(|b| String::from_utf8_lossy(b).into_owned());
        let blus: Vec<&BehavioralLogicUnit> = m
            .units
            .iter()
            .filter_map(|u| {
                if let CbirUnitItem::Blu(b) = u {
                    Some(b)
                } else {
                    None
                }
            })
            .collect();
        // baseline bodies of every BLU that existed before
        let mut baseline_bodies: BTreeMap<String, String> = BTreeMap::new();
        if let Some(bt) = &base_text {
            for b in &blus {
                if let Some(old_uid) = d.old_of.get(&b.uid.0) {
                    if let Some(q) = old_sym.get(old_uid) {
                        if let Some(body) = body_text_of(&m.language, bt, q) {
                            baseline_bodies.insert(b.uid.0.clone(), body);
                        }
                    }
                }
            }
        }
        let needs: HashSet<String> = blus
            .iter()
            .filter(|b| {
                dirty_uids.contains(&b.uid.0)
                    || (!baseline_bodies.contains_key(&b.uid.0) && base_text.is_some() && !is_added)
                    || is_added
            })
            .map(|b| b.uid.0.clone())
            .collect();
        let mut new_bodies: HashMap<String, String> = HashMap::new();
        let mut extras: Vec<String> = Vec::new();
        if !needs.is_empty() {
            let eng = engine.as_ref().ok_or_else(|| {
                BuilderError::IrValidationFailed("no compiler provider for dirty units".to_owned())
            })?;
            let mut feedback: Option<String> = None;
            let mut done = false;
            for _ in 0..3 {
                let user = block_b_ex(
                    &new,
                    mi,
                    feedback.as_deref(),
                    Some(&needs),
                    Some(&baseline_bodies),
                );
                let r = eng
                    .call::<ModuleSynthesisResponse>(
                        Task::Synthesis,
                        &a_block,
                        user,
                        "module_synthesis",
                        8192,
                    )
                    .await?;
                match r {
                    Ok(resp) => match validate_response(m, resp, &needs, &needs) {
                        Ok(b) => {
                            new_bodies = b.bodies;
                            extras = b.extra_imports;
                            done = true;
                            break;
                        }
                        Err(e) => feedback = Some(e),
                    },
                    Err(e) => feedback = Some(e),
                }
            }
            if !done {
                return Err(BuilderError::VerificationFailed(format!(
                    "dirty units of {path} could not be synthesized: {}",
                    feedback.unwrap_or_default()
                )));
            }
        }
        // fragments whose content changed need exact in-file replacement
        let mut fragment_swaps: Vec<(String, String)> = Vec::new();
        let mut fragments_ok = true;
        for nf in new
            .oracle
            .test_files
            .iter()
            .filter(|f| f.kind == "fragment" && f.append_to == path)
        {
            match old
                .oracle
                .test_files
                .iter()
                .find(|o| o.kind == "fragment" && o.append_to == path && o.rel_path == nf.rel_path)
            {
                Some(of) if of.content != nf.content => fragment_swaps.push((
                    of.content.trim_end().to_owned(),
                    nf.content.trim_end().to_owned(),
                )),
                Some(_) => {}
                None => fragments_ok = false,
            }
        }
        let structural = d.structural_modules.contains(&path)
            || base_text.is_none()
            || !extras.is_empty()
            || !fragments_ok;
        let mut final_text: Option<String> = None;
        if !structural {
            let mut text = base_text.clone().unwrap_or_default();
            let mut ok = true;
            for u in &m.units {
                let uid = &u.uid().0;
                let change = d.changes.get(uid).copied();
                let qual = d
                    .old_of
                    .get(uid)
                    .and_then(|o| old_sym.get(o))
                    .cloned()
                    .unwrap_or_else(|| context_ir::qualname_of(u.symbol()).to_owned());
                let patched = match (u, change) {
                    (CbirUnitItem::Blu(_), Some(UnitChange::BodyChanged)) => new_bodies
                        .get(uid)
                        .and_then(|nb| replace_body(&m.language, &text, &qual, nb)),
                    (CbirUnitItem::Blu(_), None) if d.cone_body.contains(uid) => new_bodies
                        .get(uid)
                        .and_then(|nb| replace_body(&m.language, &text, &qual, nb)),
                    (CbirUnitItem::Verbatim(v), Some(UnitChange::VerbatimChanged)) => {
                        replace_unit(&m.language, &text, &qual, &v.raw_code)
                    }
                    _ => Some(text.clone()),
                };
                match patched {
                    Some(t) => text = t,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                for (o, n) in &fragment_swaps {
                    if text.matches(o.as_str()).count() == 1 {
                        text = text.replacen(o.as_str(), n, 1);
                    } else {
                        ok = false;
                    }
                }
            }
            if ok {
                final_text = Some(text);
            }
        }
        let text = match final_text {
            Some(t) => t,
            None => {
                // structural path: deterministic shells from the IR, baseline bodies for untouched units
                let mut bodies: HashMap<String, String> = baseline_bodies
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                bodies.extend(new_bodies.clone());
                for b in &blus {
                    if !bodies.contains_key(&b.uid.0) {
                        return Err(BuilderError::VerificationFailed(format!(
                            "no baseline body for unit {} and no synthesis result; the base does not match the baseline IR",
                            b.symbol
                        )));
                    }
                }
                let mut ex = HashMap::new();
                ex.insert(path.clone(), extras.clone());
                module_file(&new, mi, &bodies, &ex)
            }
        };
        all_bodies.extend(new_bodies);
        module_extras.insert(path.clone(), extras);
        files.insert(path.clone(), text.into_bytes());
        regenerated.insert(path);
    }
    // a changed oracle file inside a base that lacks `.env.example` etc. needs no extra handling here

    // ---- stage ----
    let out_dir = if opts.in_place {
        opts.base.clone().ok_or_else(|| {
            BuilderError::IrValidationFailed(
                "--in-place requires an explicit --base directory".into(),
            )
        })?
    } else {
        opts.out.clone()
    };
    let run_id =
        bytes_blake3_0x01(format!("{}:{}", std::process::id(), t0.elapsed().as_nanos()).as_bytes())
            [..12]
            .to_owned();
    let ws = StagedWorkspace::begin(&out_dir, &run_id, opts.force || opts.in_place, false)?;
    let parent = ws
        .stage_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let scratch = parent.join(format!(".cbir-scratch.{run_id}"));
    let target_dir = parent.join(format!(".cbir-target.{run_id}"));
    std::fs::create_dir_all(&scratch)?;
    let result = async {
        for (p, b) in &files {
            ws.write(p, b)?;
        }
        let skip: HashSet<String> = opts
            .skip_gates
            .iter()
            .flat_map(|s| s.split(','))
            .map(|s| s.trim().to_owned())
            .collect();
        let timeout = Duration::from_secs(if opts.timeout_secs == 0 {
            900
        } else {
            opts.timeout_secs
        });
        let repairable: HashSet<String> = dirty_uids.clone();
        let params = LoopParams {
            bundle: &new,
            stage: &ws.stage_dir,
            scratch: &scratch,
            target_dir: &target_dir,
            backend: Some(&backend),
            skip: &skip,
            timeout,
            engine: engine.as_ref(),
            max_rounds: opts.llm.as_ref().map(|l| l.max_repairs).unwrap_or(3) * 2,
            scaffold_only: false,
            repairable: Some(&repairable),
            waves: &s1.waves.waves,
            mode: "mode2_apply",
            run_id: &run_id,
        };
        let stage_dir = ws.stage_dir.clone();
        let new_ref = &new;
        let mut warns: Vec<String> = Vec::new();
        let (rep, attempts) = gate_repair_loop(
            &params,
            &mut |mi| {
                let m = &new_ref.modules[mi];
                let text = std::fs::read_to_string(stage_dir.join(&m.rel_path)).unwrap_or_default();
                let mut out = BTreeMap::new();
                for u in &m.units {
                    if let CbirUnitItem::Blu(b) = u {
                        if let Some(body) =
                            body_text_of(&m.language, &text, context_ir::qualname_of(&b.symbol))
                        {
                            out.insert(b.uid.0.clone(), body);
                        }
                    }
                }
                out
            },
            &mut |mi, b| {
                let m = &new_ref.modules[mi];
                let p = stage_dir.join(&m.rel_path);
                let mut text = std::fs::read_to_string(&p).map_err(BuilderError::from)?;
                for (uid, body) in &b.bodies {
                    if let Some(u) = m.units.iter().find(|u| &u.uid().0 == uid) {
                        let q = context_ir::qualname_of(u.symbol());
                        text = replace_body(&m.language, &text, q, body).ok_or_else(|| {
                            BuilderError::VerificationFailed(format!(
                                "could not splice repaired body of {q}"
                            ))
                        })?;
                    }
                }
                std::fs::write(&p, text)?;
                Ok(())
            },
            &mut warns,
        )
        .await?;
        out.warnings.extend(warns);
        Ok::<_, BuilderError>((rep, attempts, skip))
    }
    .await;
    let _ = std::fs::remove_dir_all(&target_dir);
    let (rep, attempts, skip) = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&scratch);
            if let (Some(path), Some(mut rep)) = (&opts.cert_out, e.failure_report()) {
                if rep.run_id.is_empty() {
                    rep.run_id = run_id.clone();
                }
                if rep.mode.is_empty() {
                    rep.mode = "mode2_apply".to_owned();
                }
                if rep.input_bundle_root_0c.is_empty() {
                    rep.input_bundle_root_0c = new.header.bundle_root_blake3.clone();
                }
                crate::compile::write_failure_report(path, &rep);
            }
            ws.abort();
            return Err(e);
        }
    };

    // ---- metrics ----
    let final_tree = read_tree(&ws.stage_dir);
    let untouched: Vec<&String> = base_tree
        .keys()
        .filter(|p| !regenerated.contains(*p))
        .collect();
    let identical = untouched
        .iter()
        .filter(|p| final_tree.get(**p) == base_tree.get(**p))
        .count();
    out.untouched_files = untouched.len();
    out.regenerated_files = regenerated.len();
    out.untouched_byte_identity = if untouched.is_empty() {
        1.0
    } else {
        identical as f64 / untouched.len() as f64
    };
    if let Some(p) = &opts.emit_patch {
        let mut patch = String::new();
        for (path, nb) in &final_tree {
            let ob = base_tree.get(path);
            if ob != Some(nb) {
                let (o, n) = (
                    ob.map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default(),
                    String::from_utf8_lossy(nb).into_owned(),
                );
                patch.push_str(&unified_diff(path, &o, &n));
            }
        }
        std::fs::write(p, patch)?;
    }
    let jacc = if skip.contains("5") {
        1.0
    } else {
        topology_jaccard(&new, &ws.stage_dir, &scratch)
    };
    let _ = std::fs::remove_dir_all(&scratch);
    let snap = match &engine {
        Some(e) => e.governor.snapshot().await,
        None => GovernorSnapshot::default(),
    };
    let mut rtce_rep = rep.clone();
    let _ = &mut rtce_rep;
    let rtce = RtceMetrics {
        interface_parity: rep.gate1.parity(),
        boundary_recall: rep.gate2.recall(),
        topology_jaccard: jacc,
        oracle_fidelity: rep.tests.as_ref().map(|t| t.fidelity()).unwrap_or(1.0),
        untouched_byte_identity: out.untouched_byte_identity,
    };
    let (passed, total) = rep
        .tests
        .as_ref()
        .map(|t| (t.stats.passed, t.stats.total().max(t.expected_total)))
        .unwrap_or((0, 0));
    let telemetry = BuildTelemetry {
        llm_calls: snap.calls,
        prompt_tokens: snap.prompt_tokens,
        cached_tokens: snap.cached_tokens,
        completion_tokens: snap.completion_tokens,
        usd_spent: (snap.spent * 1e6).round() / 1e6,
        repair_attempts: attempts,
        modules_total: new.modules.len() as u32,
        modules_synthesized: regenerated
            .iter()
            .filter(|p| new.modules.iter().any(|m| &m.rel_path == *p))
            .count() as u32,
        units_synthesized: all_bodies.len() as u32,
        tests_passed: passed,
        tests_total: total,
        sandbox_backend: backend.name(),
        wall_ms: t0.elapsed().as_millis() as u64,
    };
    let v = verdicts(&rep, false, &skip);
    let _ = (
        SENTINEL,
        language_from_tag("RUST"),
        module_texts(&new, &final_tree),
    );
    let cert = BuildCertificate::new(
        "mode2_apply",
        new.header.bundle_root_blake3.clone(),
        tree_merkle(&final_tree),
        true,
        v,
        rtce,
        telemetry,
    );
    if let Some(p) = &opts.cert_out {
        if let Some(dd) = p.parent() {
            std::fs::create_dir_all(dd)?;
        }
        std::fs::write(p, cert.to_json())?;
        std::fs::write(p.with_extension("md"), cert.to_markdown())?;
    }
    let merkle_out = cert.output_tree_merkle.clone();
    ws.commit()?;
    let _ = crate::workspace::store_baseline(&merkle_out, &context_ir::emit_single(&new));
    out.certificate = Some(cert);
    Ok(out)
}
