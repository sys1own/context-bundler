//! `compile` (Mode 1 clean-room build, Mode 3 scaffold) and `verify` orchestration.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use redb::{Database, TableDefinition};
use serde::{Deserialize, Serialize};

use context_bundler_core::packer::count_tokens;
use context_ir::schema::*;
use context_ir::{
    BuildCertificate, BuildTelemetry, IrPackage, PackageError, RtceMetrics, bytes_blake3_0x01,
    oracle_lock_hash, text_blake3_0x01,
};

use crate::assemble::{OutFile, append_fragments, render_module, render_workspace};
use crate::error::{BuilderError, Result};
use crate::repair::{
    ImmutabilityLockGuard, RepairFsm, RepairOutcome, fingerprint_0x0d, map_candidates,
};
use crate::sandbox::{Backend, SandboxMode, resolve_backend};
use crate::stage1::{Stage1Report, stage1, stale_lock_entries};
use crate::synth::*;
use crate::verify::*;
use crate::workspace::{BaseSource, StagedWorkspace, read_tree, tree_merkle};

const CKPT: TableDefinition<&str, &[u8]> = TableDefinition::new("module_bodies");

#[derive(Clone)]
pub struct LlmSettings {
    pub router: ModelRouter,
    pub max_cost_usd: f64,
    pub max_concurrency: usize,
    pub max_repairs: u32,
    pub compiler_model: String,
}

#[derive(Clone, Default)]
pub struct CompileOptions {
    pub ir: PathBuf,
    pub out: PathBuf,
    pub scaffold_only: bool,
    pub dry_run: bool,
    pub oracle: Option<PathBuf>,
    pub base: Option<PathBuf>,
    pub sandbox: Option<SandboxMode>,
    pub allow_host_exec: bool,
    pub allow_lockfile_refresh: bool,
    pub skip_gates: Vec<String>,
    pub cert_out: Option<PathBuf>,
    pub force: bool,
    pub format_code: bool,
    pub resume: Option<String>,
    pub llm: Option<LlmSettings>,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Default)]
pub struct DryRunReport {
    pub modules: usize,
    pub units_blu: usize,
    pub units_verbatim: usize,
    pub waves: usize,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub estimated_cost_usd: f64,
}

pub struct CompileOutcome {
    pub run_id: String,
    pub certificate: Option<BuildCertificate>,
    pub report: GateReport,
    pub dry_run: Option<DryRunReport>,
    pub warnings: Vec<String>,
}

pub fn map_package_err(e: PackageError) -> BuilderError {
    match e {
        PackageError::Security(msg) => BuilderError::IrValidationFailed(msg),
        PackageError::InvalidManifest(msg) => BuilderError::IrValidationFailed(msg),
        PackageError::Parse(_) => BuilderError::IrValidationFailed(e.format_diagnostics()),
        PackageError::Io(io) => BuilderError::RuntimeIo(io.to_string()),
    }
}

pub fn load_package(path: &Path) -> Result<IrPackage> {
    IrPackage::load(path).map_err(map_package_err)
}

pub fn load_package_for_edit(path: &Path) -> Result<IrPackage> {
    IrPackage::load_for_edit(path).map_err(map_package_err)
}

pub fn load_ir(path: &Path) -> Result<CbirBundle> {
    Ok(load_package(path)?.bundle)
}

fn fill_oracle_from_sidecar(
    bundle: &mut CbirBundle,
    sc: &context_bundler_core::pack_ir::sidecar::OracleSidecar,
) -> Result<()> {
    if !bundle.oracle.oracle_lock_blake3.is_empty()
        && !sc.oracle_lock_blake3.is_empty()
        && sc.oracle_lock_blake3 != bundle.oracle.oracle_lock_blake3
    {
        return Err(BuilderError::OracleOrLockViolation {
            what: format!(
                "oracle sidecar 0x0B lock `{}` does not match bundle `{}`",
                sc.oracle_lock_blake3, bundle.oracle.oracle_lock_blake3
            ),
        });
    }
    for s in &sc.files {
        if !s.blake3.is_empty() && text_blake3_0x01(&s.content) != s.blake3 {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!(
                    "oracle sidecar file `{}` does not match its recorded 0x01 digest",
                    s.rel_path
                ),
            });
        }
    }
    for f in &mut bundle.oracle.test_files {
        if let Some(s) = sc.files.iter().find(|s| s.rel_path == f.rel_path) {
            if !f.blake3.is_empty() && text_blake3_0x01(&s.content) != f.blake3 {
                return Err(BuilderError::OracleOrLockViolation {
                    what: format!(
                        "oracle sidecar file `{}` does not match bundle 0x01 digest",
                        f.rel_path
                    ),
                });
            }
            if f.content.is_empty() {
                f.content = s.content.clone();
            }
        }
    }
    Ok(())
}

/// Fill sidecar-held oracle content (no verification).
pub fn attach_oracle_content(bundle: &mut CbirBundle, sidecar: Option<&Path>) -> Result<()> {
    if let Some(p) = sidecar {
        let sc = context_bundler_core::pack_ir::sidecar::OracleSidecar::read(p)?;
        fill_oracle_from_sidecar(bundle, &sc)?;
    }
    Ok(())
}

/// Fill oracle content from an explicit `--oracle` path, or auto-discovered embedded/directory oracle.
pub fn attach_oracle_from_package(
    pkg: &mut IrPackage,
    explicit_oracle: Option<&Path>,
) -> Result<()> {
    if let Some(p) = explicit_oracle {
        attach_oracle_content(&mut pkg.bundle, Some(p))?;
    } else if let Some(ref bytes) = pkg.embedded_oracle {
        let sc = context_bundler_core::pack_ir::sidecar::OracleSidecar::from_bytes(bytes).map_err(
            |e| BuilderError::OracleOrLockViolation {
                what: format!("invalid embedded oracle sidecar: {e}"),
            },
        )?;
        fill_oracle_from_sidecar(&mut pkg.bundle, &sc)?;
    } else if let Some(ref p) = pkg.oracle_path {
        attach_oracle_content(&mut pkg.bundle, Some(p))?;
    }
    Ok(())
}

/// Fill sidecar-held oracle content, then verify every file hash and the `0x0B` lock. Fail closed on mismatch.
pub fn attach_and_verify_oracle(bundle: &mut CbirBundle, sidecar: Option<&Path>) -> Result<()> {
    attach_oracle_content(bundle, sidecar)?;
    verify_oracle_locks(bundle)
}

/// Auto-load oracle from `pkg` (unless overridden by `explicit_oracle`) and verify `0x01` + `0x0B` locks.
pub fn attach_and_verify_oracle_from_package(
    pkg: &mut IrPackage,
    explicit_oracle: Option<&Path>,
) -> Result<()> {
    attach_oracle_from_package(pkg, explicit_oracle)?;
    verify_oracle_locks(&pkg.bundle)
}

fn verify_oracle_locks(bundle: &CbirBundle) -> Result<()> {
    for f in &bundle.oracle.test_files {
        if f.content.is_empty() {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!(
                    "oracle content for `{}` is missing; pass --oracle <FILE>",
                    f.rel_path
                ),
            });
        }
        if text_blake3_0x01(&f.content) != f.blake3 {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!(
                    "oracle file `{}` does not match its recorded 0x01 digest",
                    f.rel_path
                ),
            });
        }
    }
    let recomputed = oracle_lock_hash(&bundle.oracle);
    if !bundle.oracle.oracle_lock_blake3.is_empty()
        && recomputed != bundle.oracle.oracle_lock_blake3
    {
        return Err(BuilderError::OracleOrLockViolation {
            what: "the verification oracle was modified after sealing (0x0B lock mismatch)"
                .to_owned(),
        });
    }
    if !bundle.header.oracle_lock_blake3.is_empty()
        && bundle.header.oracle_lock_blake3 != recomputed
    {
        return Err(BuilderError::OracleOrLockViolation {
            what: "header oracle lock does not match the recomputed 0x0B digest".to_owned(),
        });
    }
    Ok(())
}

struct Checkpoint {
    db: Database,
}

#[derive(Serialize, Deserialize)]
struct CkptEntry {
    bodies: BTreeMap<String, String>,
    extra_imports: Vec<String>,
}

impl Checkpoint {
    fn open(path: &Path) -> Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let db = Database::create(path).map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        {
            let _ = tx
                .open_table(CKPT)
                .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        Ok(Self { db })
    }
    fn get(&self, key: &str) -> Option<CkptEntry> {
        let tx = self.db.begin_read().ok()?;
        let t = tx.open_table(CKPT).ok()?;
        let v = t.get(key).ok()??;
        serde_json::from_slice(v.value()).ok()
    }
    fn put(&self, key: &str, e: &CkptEntry) -> Result<()> {
        let tx = self
            .db
            .begin_write()
            .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        {
            let mut t = tx
                .open_table(CKPT)
                .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
            let raw = serde_json::to_vec(e)?;
            t.insert(key, raw.as_slice())
                .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?;
        Ok(())
    }
}

fn new_run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let h = bytes_blake3_0x01(format!("{nanos}:{}", std::process::id()).as_bytes());
    h[..12].to_owned()
}

fn skip_set(v: &[String]) -> HashSet<String> {
    v.iter()
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().trim_start_matches("gate").trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Rendered module file with synthesized bodies and extra imports applied.
pub fn module_file(
    bundle: &CbirBundle,
    mi: usize,
    bodies: &HashMap<String, String>,
    extras: &HashMap<String, Vec<String>>,
) -> String {
    let mut m = bundle.modules[mi].clone();
    if let Some(e) = extras.get(&m.rel_path) {
        for i in e {
            if !m.imports.contains(i) {
                m.imports.push(i.clone());
            }
        }
    }
    let mut text = render_module(&m, bodies);
    append_fragments(bundle, &m.rel_path, &mut text);
    text
}

fn dry_run_report(
    bundle: &CbirBundle,
    s1: &Stage1Report,
    llm: Option<&LlmSettings>,
) -> DryRunReport {
    let a = block_a(bundle);
    let mut prompt = 0usize;
    let mut completion = 0usize;
    let mut blu = 0usize;
    let mut verb = 0usize;
    for (mi, m) in bundle.modules.iter().enumerate() {
        let n = blu_uids(m).len();
        blu += n;
        verb += m.units.len() - n;
        if n > 0 {
            prompt += count_tokens(&a) + count_tokens(&block_b(bundle, mi, None));
            completion += 120 * n + 60;
        }
    }
    let (ir, or) = llm
        .map(|l| {
            (
                l.router.compiler.in_rate_per_1m,
                l.router.compiler.out_rate_per_1m,
            )
        })
        .unwrap_or((0.27, 1.10));
    DryRunReport {
        modules: bundle.modules.len(),
        units_blu: blu,
        units_verbatim: verb,
        waves: s1.waves.waves.len(),
        prompt_tokens: prompt,
        completion_tokens: completion,
        estimated_cost_usd: prompt as f64 / 1e6 * ir + completion as f64 / 1e6 * or,
    }
}

struct Ctx<'a> {
    bundle: &'a CbirBundle,
    bodies: HashMap<String, String>,
    extras: HashMap<String, Vec<String>>,
}

impl Ctx<'_> {
    fn write_module(&self, ws: &StagedWorkspace, mi: usize) -> Result<()> {
        let text = module_file(self.bundle, mi, &self.bodies, &self.extras);
        ws.write(&self.bundle.modules[mi].rel_path, text.as_bytes())
    }
    fn current_bodies_of(&self, m: &CbirModule) -> BTreeMap<String, String> {
        m.units
            .iter()
            .filter_map(|u| {
                self.bodies
                    .get(&u.uid().0)
                    .map(|b| (u.uid().0.clone(), b.clone()))
            })
            .collect()
    }
}

/// Mode 1 / Mode 3 compilation.
pub async fn compile(opts: CompileOptions) -> Result<CompileOutcome> {
    let t0 = Instant::now();
    let mut pkg = load_package(&opts.ir)?;
    attach_and_verify_oracle_from_package(&mut pkg, opts.oracle.as_deref())?;
    let mut bundle = pkg.bundle;
    context_ir::seal_bundle(&mut bundle);
    let s1 = stage1(&bundle)?;
    let base = match &opts.base {
        Some(p) => Some(BaseSource::open(p)?),
        None => None,
    };
    let mut warnings = s1.warnings.clone();
    if let Some(b) = &base {
        let stale = stale_lock_entries(&bundle, &|p| b.read(p));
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
    }
    let has_blu = bundle.modules.iter().any(|m| !blu_uids(m).is_empty());
    if opts.dry_run {
        let r = dry_run_report(&bundle, &s1, opts.llm.as_ref());
        return Ok(CompileOutcome {
            run_id: String::new(),
            certificate: None,
            report: GateReport::default(),
            dry_run: Some(r),
            warnings,
        });
    }
    if !opts.scaffold_only && has_blu && opts.llm.is_none() {
        return Err(BuilderError::IrValidationFailed(
            "Mode 1 needs a compiler provider for BLU synthesis; configure one or use --scaffold-only".to_owned(),
        ));
    }
    let backend: Option<Backend> = if opts.scaffold_only {
        None
    } else {
        Some(resolve_backend(
            opts.sandbox.unwrap_or(SandboxMode::Auto),
            opts.allow_host_exec,
        )?)
    };

    let resume = opts.resume.is_some();
    let run_id = opts.resume.clone().unwrap_or_else(new_run_id);
    let ws = StagedWorkspace::begin(&opts.out, &run_id, opts.force, resume)?;
    let parent = ws
        .stage_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let scratch = parent.join(format!(".cbir-scratch.{run_id}"));
    let target_dir = parent.join(format!(".cbir-target.{run_id}"));
    std::fs::create_dir_all(&scratch)?;

    let result = compile_inner(
        &opts,
        &bundle,
        &s1,
        base.as_ref(),
        backend.as_ref(),
        &ws,
        &scratch,
        &target_dir,
        &run_id,
        t0,
        &mut warnings,
    )
    .await;

    let _ = std::fs::remove_dir_all(&target_dir);
    let _ = std::fs::remove_dir_all(&scratch);
    match result {
        Ok((cert, rep)) => {
            if let Some(p) = &opts.cert_out {
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d)?;
                }
                std::fs::write(p, cert.to_json())?;
                std::fs::write(p.with_extension("md"), cert.to_markdown())?;
            }
            ws.commit()?;
            if !opts.scaffold_only {
                // lets `apply --base <this output>` find the IR this tree was compiled from
                let _ = crate::workspace::store_baseline(
                    &cert.output_tree_merkle,
                    &context_ir::emit_single(&bundle),
                );
            }
            Ok(CompileOutcome {
                run_id,
                certificate: Some(cert),
                report: rep,
                dry_run: None,
                warnings,
            })
        }
        Err(e) => {
            match &e {
                BuilderError::CostCapExceeded { .. } | BuilderError::InterruptedCheckpointed(_) => {
                    // keep the stage and checkpoint so `--resume <RUN_ID>` re-uses completed modules
                }
                _ => ws.abort(),
            }
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn compile_inner(
    opts: &CompileOptions,
    bundle: &CbirBundle,
    s1: &Stage1Report,
    base: Option<&BaseSource>,
    backend: Option<&Backend>,
    ws: &StagedWorkspace,
    scratch: &Path,
    target_dir: &PathBuf,
    run_id: &str,
    t0: Instant,
    warnings: &mut Vec<String>,
) -> Result<(BuildCertificate, GateReport)> {
    let skip = skip_set(&opts.skip_gates);
    // deterministic Stage 2: everything except function bodies
    let oracle_content = |_: &OracleTestFileRef| -> Option<String> { None };
    let mut ctx = Ctx {
        bundle,
        bodies: HashMap::new(),
        extras: HashMap::new(),
    };
    ws.write_all(&render_workspace(bundle, &ctx.bodies, &oracle_content))?;
    for a in &bundle.assets {
        match base.and_then(|b| b.read(&a.rel_path)) {
            Some(bytes) => {
                if bytes_blake3_0x01(&bytes) != a.blake3 {
                    return Err(BuilderError::DriftOrStale(format!(
                        "asset `{}` does not match its recorded digest",
                        a.rel_path
                    )));
                }
                ws.write(&a.rel_path, &bytes)?;
            }
            None => warnings.push(format!(
                "asset `{}` ({}) could not be restored; supply --base",
                a.rel_path, a.kind
            )),
        }
    }

    let mut governor_snapshot = GovernorSnapshot::default();
    let mut engine: Option<SynthEngine> = None;

    if !opts.scaffold_only {
        if let Some(llm) = &opts.llm {
            let gov = Arc::new(CostGovernor::new(llm.max_cost_usd));
            let e = SynthEngine::new(
                llm.router.clone(),
                gov,
                context_bundler_core::llm::distill::DistillOptions::default(),
            );
            engine = Some(e);
        }
        if let Some(e) = &engine {
            let ckpt = Checkpoint::open(&ws.stage_dir.join(".cbir-run").join("ckpt.redb"))?;
            let a = block_a(bundle);
            let conc = opts
                .llm
                .as_ref()
                .map(|l| l.max_concurrency)
                .unwrap_or(4)
                .clamp(1, 16);
            let model = opts
                .llm
                .as_ref()
                .map(|l| l.compiler_model.clone())
                .unwrap_or_default();
            let mut warmed = false;
            for wave in &s1.waves.waves {
                let key_of = |mi: usize| {
                    format!(
                        "{}|{}|{}|{}",
                        bundle.modules[mi].rel_path,
                        bundle.modules[mi].module_merkle_blake3,
                        SYNTH_PROMPT_VERSION,
                        model
                    )
                };
                let mut todo: Vec<usize> = Vec::new();
                for &mi in wave {
                    if blu_uids(&bundle.modules[mi]).is_empty() {
                        continue;
                    }
                    if let Some(hit) = ckpt.get(&key_of(mi)) {
                        ctx.bodies.extend(hit.bodies);
                        ctx.extras
                            .insert(bundle.modules[mi].rel_path.clone(), hit.extra_imports);
                        ctx.write_module(ws, mi)?;
                        continue;
                    }
                    todo.push(mi);
                }
                if todo.is_empty() {
                    continue;
                }
                let in_scc = |mi: usize| s1.waves.sccs.iter().any(|c| c.contains(&mi));
                let mut results: Vec<(usize, Result<ModuleBodies>)> = Vec::new();
                if !warmed {
                    // warm-up barrier: the first request primes the provider's KV prefix cache (Block A)
                    let first = todo.remove(0);
                    results.push((first, synthesize_module(e, bundle, first, &a).await));
                    warmed = true;
                }
                let (seq, par): (Vec<usize>, Vec<usize>) =
                    todo.into_iter().partition(|m| in_scc(*m));
                let mut par_res: Vec<(usize, Result<ModuleBodies>)> =
                    stream::iter(par.into_iter().map(|mi| {
                        let a = &a;
                        async move { (mi, synthesize_module(e, bundle, mi, a).await) }
                    }))
                    .buffer_unordered(conc)
                    .collect()
                    .await;
                results.append(&mut par_res);
                for mi in seq {
                    results.push((mi, synthesize_module(e, bundle, mi, &a).await));
                }
                results.sort_by_key(|(mi, _)| *mi);
                let mut first_err: Option<BuilderError> = None;
                for (mi, r) in results {
                    match r {
                        Ok(b) => {
                            ckpt.put(
                                &key_of(mi),
                                &CkptEntry {
                                    bodies: b
                                        .bodies
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.clone()))
                                        .collect(),
                                    extra_imports: b.extra_imports.clone(),
                                },
                            )?;
                            ctx.bodies.extend(b.bodies);
                            ctx.extras
                                .insert(bundle.modules[mi].rel_path.clone(), b.extra_imports);
                            ctx.write_module(ws, mi)?;
                        }
                        Err(err) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                    }
                }
                if let Some(err) = first_err {
                    return Err(match err {
                        BuilderError::CostCapExceeded { .. } => {
                            let snap = e.governor.snapshot().await;
                            BuilderError::CostCapExceeded {
                                spent: snap.spent,
                                cap: e.governor.cap(),
                            }
                        }
                        other => other,
                    });
                }
            }
        }
    }

    // Gates 1, 2, leak scan, then 3 and 4 inside a bounded repair loop.
    let max_rounds = opts.llm.as_ref().map(|l| l.max_repairs).unwrap_or(3) * 2;
    let timeout = Duration::from_secs(if opts.timeout_secs == 0 {
        900
    } else {
        opts.timeout_secs
    });
    if opts.format_code && !opts.scaffold_only {
        if let Some(b) = backend {
            let _ = crate::sandbox::run_command_line(
                b,
                &ws.stage_dir,
                "cargo fmt",
                timeout,
                Some(target_dir),
            );
        }
    }
    let (report, attempts) = {
        let params = LoopParams {
            bundle,
            stage: &ws.stage_dir,
            scratch,
            target_dir,
            backend: if opts.scaffold_only { None } else { backend },
            skip: &skip,
            timeout,
            engine: engine.as_ref(),
            max_rounds,
            scaffold_only: opts.scaffold_only,
            repairable: None,
        };
        let cell = std::cell::RefCell::new(&mut ctx);
        gate_repair_loop(
            &params,
            &mut |mi| cell.borrow().current_bodies_of(&bundle.modules[mi]),
            &mut |mi, b| {
                let mut c = cell.borrow_mut();
                c.bodies.extend(b.bodies);
                let e = c
                    .extras
                    .entry(bundle.modules[mi].rel_path.clone())
                    .or_default();
                for i in b.extra_imports {
                    if !e.contains(&i) {
                        e.push(i);
                    }
                }
                c.write_module(ws, mi)
            },
            warnings,
        )
        .await?
    };
    let repair_attempts = attempts;
    if let Some(e) = &engine {
        governor_snapshot = e.governor.snapshot().await;
    }

    let tree = read_tree(&ws.stage_dir);
    let merkle = tree_merkle(&tree);
    let verdicts = verdicts(&report, opts.scaffold_only, &skip);
    let jacc = if opts.scaffold_only || skip.contains("5") {
        1.0
    } else {
        topology_jaccard(bundle, &ws.stage_dir, scratch)
    };
    let rtce = RtceMetrics {
        interface_parity: report.gate1.parity(),
        boundary_recall: report.gate2.recall(),
        topology_jaccard: jacc,
        oracle_fidelity: report
            .tests
            .as_ref()
            .map(|t| t.fidelity())
            .unwrap_or(if opts.scaffold_only { 0.0 } else { 1.0 }),
        untouched_byte_identity: 1.0,
    };
    let (passed, total) = report
        .tests
        .as_ref()
        .map(|t| (t.stats.passed, t.stats.total().max(t.expected_total)))
        .unwrap_or((0, 0));
    let telemetry = BuildTelemetry {
        llm_calls: governor_snapshot.calls,
        prompt_tokens: governor_snapshot.prompt_tokens,
        cached_tokens: governor_snapshot.cached_tokens,
        completion_tokens: governor_snapshot.completion_tokens,
        usd_spent: (governor_snapshot.spent * 1e6).round() / 1e6,
        repair_attempts,
        modules_total: bundle.modules.len() as u32,
        modules_synthesized: bundle
            .modules
            .iter()
            .filter(|m| !blu_uids(m).is_empty())
            .count() as u32,
        units_synthesized: ctx.bodies.len() as u32,
        tests_passed: passed,
        tests_total: total,
        sandbox_backend: backend
            .map(|b| b.name())
            .unwrap_or_else(|| "none (scaffold)".to_owned()),
        wall_ms: t0.elapsed().as_millis() as u64,
    };
    let mode = if opts.scaffold_only {
        "mode3_scaffold"
    } else {
        "mode1_compile"
    };
    let cert = BuildCertificate::new(
        mode,
        bundle.header.bundle_root_blake3.clone(),
        merkle,
        true,
        verdicts,
        rtce,
        telemetry,
    );
    let _ = run_id;
    Ok((cert, report))
}

fn truncate_evidence(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let cut = s
        .char_indices()
        .map(|(i, _)| i)
        .take_while(|i| *i <= max)
        .last()
        .unwrap_or(0);
    format!("{}\n...[truncated]", &s[..cut])
}

/// `verify`: Gates 1-5 on an existing workspace, zero LLM. The workspace is copied to scratch first so the
/// caller's tree is never modified by native tooling.
#[derive(Default)]
pub struct VerifyOptions {
    pub ir: PathBuf,
    pub target: PathBuf,
    pub oracle: Option<PathBuf>,
    pub sandbox: Option<SandboxMode>,
    pub allow_host_exec: bool,
    pub skip_gates: Vec<String>,
    pub cert_out: Option<PathBuf>,
    pub static_only: bool,
    pub timeout_secs: u64,
}

pub fn verify(opts: &VerifyOptions) -> Result<(BuildCertificate, GateReport)> {
    let t0 = Instant::now();
    let mut pkg = load_package(&opts.ir)?;
    attach_and_verify_oracle_from_package(&mut pkg, opts.oracle.as_deref())?;
    let mut bundle = pkg.bundle;
    context_ir::seal_bundle(&mut bundle);
    stage1(&bundle)?;
    let skip = skip_set(&opts.skip_gates);
    let backend = if opts.static_only {
        None
    } else {
        Some(resolve_backend(
            opts.sandbox.unwrap_or(SandboxMode::Auto),
            opts.allow_host_exec,
        )?)
    };
    let id = new_run_id();
    let scratch = std::env::temp_dir().join(format!("cbir-verify-{id}"));
    let work = scratch.join("work");
    let target_dir = scratch.join("target");
    std::fs::create_dir_all(&work)?;
    let tree = read_tree(&opts.target);
    for (rel, bytes) in &tree {
        let p = work.join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, bytes)?;
    }
    let timeout = Duration::from_secs(if opts.timeout_secs == 0 {
        900
    } else {
        opts.timeout_secs
    });
    // a static-only audit of a Mode 3 scaffold (sentinel bodies still present) defers body-borne endpoints
    let scaffold = opts.static_only
        && tree
            .values()
            .any(|b| String::from_utf8_lossy(b).contains(crate::assemble::SENTINEL));
    let gctx = GateCtx {
        bundle: &bundle,
        root: &work,
        scratch: &scratch,
        backend: backend.as_ref(),
        skip: &skip,
        timeout,
        target_dir: &target_dir,
        scaffold,
        generated: None,
    };
    let run = (|| -> Result<(BuildCertificate, GateReport)> {
        let mut rep = run_static_gates(&gctx)?;
        if rep.leaks.is_empty() && rep.gate1.passed() && rep.gate2.passed() && !opts.static_only {
            run_native_gates(&gctx, &mut rep)?;
        }
        let jacc = if opts.static_only || skip.contains("5") {
            1.0
        } else {
            topology_jaccard(&bundle, &work, &scratch)
        };
        let verdicts = verdicts(&rep, opts.static_only, &skip);
        let rtce = RtceMetrics {
            interface_parity: rep.gate1.parity(),
            boundary_recall: rep.gate2.recall(),
            topology_jaccard: jacc,
            oracle_fidelity: rep
                .tests
                .as_ref()
                .map(|t| t.fidelity())
                .unwrap_or(if opts.static_only { 0.0 } else { 1.0 }),
            untouched_byte_identity: 1.0,
        };
        let (passed, total) = rep
            .tests
            .as_ref()
            .map(|t| (t.stats.passed, t.stats.total().max(t.expected_total)))
            .unwrap_or((0, 0));
        let telemetry = BuildTelemetry {
            modules_total: bundle.modules.len() as u32,
            tests_passed: passed,
            tests_total: total,
            sandbox_backend: backend
                .as_ref()
                .map(|b| b.name())
                .unwrap_or_else(|| "none".to_owned()),
            wall_ms: t0.elapsed().as_millis() as u64,
            ..Default::default()
        };
        let cert = BuildCertificate::new(
            "verify",
            bundle.header.bundle_root_blake3.clone(),
            tree_merkle(&tree),
            true,
            verdicts,
            rtce,
            telemetry,
        );
        Ok((cert, rep))
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    let (cert, rep) = run?;
    if let Some(p) = &opts.cert_out {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, cert.to_json())?;
        std::fs::write(p.with_extension("md"), cert.to_markdown())?;
    }
    if !rep.leaks.is_empty() {
        return Err(BuilderError::OutboundLeakDetected(rep.leaks.join("; ")));
    }
    if !rep.gate1.passed() || !rep.gate2.passed() {
        return Err(BuilderError::DriftOrStale(format!(
            "RTCE drift: interface_parity={:.3} boundary_recall={:.3}; {}",
            rep.gate1.parity(),
            rep.gate2.recall(),
            rep.gate1
                .violations
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    if rep.build.as_ref().is_some_and(|b| !b.ok) || rep.tests.as_ref().is_some_and(|t| !t.ok) {
        return Err(BuilderError::VerificationFailed(
            "native build or oracle tests failed".to_owned(),
        ));
    }
    Ok((cert, rep))
}

#[allow(dead_code)]
fn unused(_: OutFile) {}

pub(crate) struct LoopParams<'a> {
    pub bundle: &'a CbirBundle,
    pub stage: &'a Path,
    pub scratch: &'a Path,
    pub target_dir: &'a PathBuf,
    pub backend: Option<&'a Backend>,
    pub skip: &'a HashSet<String>,
    pub timeout: Duration,
    pub engine: Option<&'a SynthEngine>,
    pub max_rounds: u32,
    pub scaffold_only: bool,
    /// When set, only these BLU uids may be patched by the repair model (Mode 2 dirty set).
    pub repairable: Option<&'a HashSet<String>>,
}

/// Gates 1-5 with the bounded surgical repair FSM. `current` returns the present bodies of a module's BLUs and
/// `patch` applies validated bodies to the staged tree.
pub(crate) async fn gate_repair_loop(
    p: &LoopParams<'_>,
    current: &mut dyn FnMut(usize) -> BTreeMap<String, String>,
    patch: &mut dyn FnMut(usize, ModuleBodies) -> Result<()>,
    warnings: &mut Vec<String>,
) -> Result<(GateReport, u32)> {
    let bundle = p.bundle;
    let mut fsm = RepairFsm::new();
    let guard = ImmutabilityLockGuard::new(bundle);
    let mut rounds = 0u32;
    loop {
        let generated: Option<Vec<String>> = p.repairable.map(|only| {
            let mut v = Vec::new();
            for mi in 0..bundle.modules.len() {
                for (uid, body) in current(mi) {
                    if only.contains(&uid) {
                        v.push(body);
                    }
                }
            }
            v
        });
        let gctx = GateCtx {
            bundle,
            root: p.stage,
            scratch: p.scratch,
            backend: if p.scaffold_only { None } else { p.backend },
            skip: p.skip,
            timeout: p.timeout,
            target_dir: p.target_dir,
            scaffold: p.scaffold_only,
            generated: generated.as_deref(),
        };
        let mut rep = run_static_gates(&gctx)?;
        if !rep.leaks.is_empty() {
            return Err(BuilderError::OutboundLeakDetected(rep.leaks.join("; ")));
        }
        let mut failure: Option<(String, Vec<crate::toolchain::Diagnostic>, Vec<String>)> = None;
        if !rep.gate1.passed() {
            let ev = rep.gate1.violations.join("\n");
            let diags: Vec<crate::toolchain::Diagnostic> = bundle
                .modules
                .iter()
                .filter(|m| {
                    rep.gate1
                        .violations
                        .iter()
                        .any(|v| v.starts_with(&m.rel_path))
                })
                .map(|m| crate::toolchain::Diagnostic {
                    file: m.rel_path.clone(),
                    line: 0,
                    message: "interface or syntax drift".to_owned(),
                })
                .collect();
            failure = Some((ev, diags, vec![]));
        } else if !rep.gate2.passed() {
            return Err(BuilderError::VerificationFailed(format!(
                "Gate 2 boundary recall {:.3}: missing endpoints {}",
                rep.gate2.recall(),
                rep.gate2.missing.join(", ")
            )));
        } else if !p.scaffold_only {
            run_native_gates(&gctx, &mut rep)?;
            if let Some(b) = &rep.build {
                if !b.ok {
                    failure = Some((b.output.clone(), b.diags.clone(), vec![]));
                }
            }
            if failure.is_none() {
                if let Some(t) = &rep.tests {
                    if !t.ok {
                        failure = Some((t.output.clone(), t.diags.clone(), t.failed_tests.clone()));
                    }
                }
            }
        }
        let Some((evidence, diags, failed_tests)) = failure else {
            return Ok((rep, fsm.total_attempts));
        };
        let Some(engine) = p.engine else {
            return Err(BuilderError::VerificationFailed(format!(
                "verification failed without a repair model:\n{}",
                truncate_evidence(&evidence, 1500)
            )));
        };
        rounds += 1;
        if rounds > p.max_rounds.max(1) {
            return Err(BuilderError::VerificationFailed(
                "repair budget exhausted".to_owned(),
            ));
        }
        let tree = read_tree(p.stage);
        let texts = module_texts(bundle, &tree);
        let mut cands = map_candidates(bundle, &diags, &failed_tests, &texts);
        if let Some(only) = p.repairable {
            for v in cands.values_mut() {
                v.retain(|u| only.contains(u));
            }
            cands.retain(|_, v| !v.is_empty());
        }
        if cands.is_empty() {
            return Err(BuilderError::VerificationFailed(format!(
                "failure is outside the repairable set:\n{}",
                truncate_evidence(&evidence, 1500)
            )));
        }
        let targets: Vec<(String, String)> = cands
            .iter()
            .flat_map(|(mi, uids)| {
                uids.iter()
                    .map(move |u| (bundle.modules[*mi].rel_path.clone(), u.clone()))
            })
            .collect();
        let all_uids: Vec<String> = targets.iter().map(|(_, u)| u.clone()).collect();
        let mut cur_all: BTreeMap<String, String> = BTreeMap::new();
        for mi in cands.keys() {
            cur_all.extend(current(*mi));
        }
        let fp = fingerprint_0x0d(&evidence, &all_uids, &cur_all);
        let err_count = diags.len().max(failed_tests.len()).max(1);
        match fsm.begin_round(&fp, &targets, err_count) {
            RepairOutcome::Continue => {}
            RepairOutcome::CircuitBrokenDuplicateFingerprint => {
                return Err(BuilderError::VerificationFailed(
                    "CircuitBrokenDuplicateFingerprint: the identical failure re-appeared after a repair".to_owned(),
                ));
            }
            RepairOutcome::Diverging => {
                return Err(BuilderError::VerificationFailed(
                    "repair circuit breaker: error count diverging".to_owned(),
                ));
            }
            RepairOutcome::Exhausted(m) => {
                return Err(BuilderError::VerificationFailed(format!(
                    "repair exhausted: {m}"
                )));
            }
        }
        let a = block_a(bundle);
        for (mi, uids) in &cands {
            let m = &bundle.modules[*mi];
            let user = repair_prompt(
                bundle,
                *mi,
                uids,
                &current(*mi),
                &truncate_evidence(&evidence, 6000),
            );
            let resp = engine
                .call::<ModuleSynthesisResponse>(Task::Repair, &a, user, "module_repair", 8192)
                .await?;
            let resp = match resp {
                Ok(r) => r,
                Err(_) => continue,
            };
            for u in &resp.units {
                guard.check_patch(*mi, &u.uid)?;
                if let Some(only) = p.repairable {
                    if !only.contains(&u.uid) {
                        return Err(BuilderError::OracleOrLockViolation {
                            what: format!(
                                "repair patch targets `{}`, which is outside the Mode 2 dirty set",
                                u.uid
                            ),
                        });
                    }
                }
            }
            let allowed = blu_uids(m);
            match validate_response(m, resp, &HashSet::new(), &allowed) {
                Ok(b) => patch(*mi, b)?,
                Err(msg) => warnings.push(format!(
                    "repair response for {} rejected: {msg}",
                    m.rel_path
                )),
            }
        }
    }
}
