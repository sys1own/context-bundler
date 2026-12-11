//! Shared gate runner (Gates 1-5) used by `compile`, `apply`, `verify` and the MCP server.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use regex::Regex;

use context_bundler_core::pack_ir::commands::normalize_commands;
use context_bundler_core::pack_ir::{PackIrOptions, plan_pack_ir};
use context_ir::schema::*;
use context_ir::{GateVerdict, GateVerdicts};

use crate::error::{BuilderError, Result};
use crate::gates::{Gate1Result, Gate2Result, gate1_uast_parity, gate2_boundary_recall, leak_scan};
use crate::sandbox::{Backend, ExecResult, run_command_line, run_command_line_ex};
use crate::stage1::module_edges;
use crate::toolchain::{
    Diagnostic, TestStats, count_oracle_tests, parse_diagnostics, parse_test_stats,
};
use crate::workspace::{ARTIFACT_DIRS, read_tree};

#[derive(Debug, Clone, Default)]
pub struct BuildOutcome {
    pub ok: bool,
    pub output: String,
    pub diags: Vec<Diagnostic>,
    pub skipped: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TestOutcome {
    pub ok: bool,
    pub output: String,
    pub stats: TestStats,
    pub expected_total: u32,
    pub diags: Vec<Diagnostic>,
    pub failed_tests: Vec<String>,
    pub skipped: bool,
    /// `(executed, declared)` when every command succeeded but fewer tests ran than the locked oracle declares.
    /// No function body causes that: the oracle command does not cover the whole project.
    pub shortfall: Option<(u32, u32)>,
}

impl TestOutcome {
    /// Passed tests over the larger of the statically counted oracle and the executed total.
    pub fn fidelity(&self) -> f64 {
        let denom = self.expected_total.max(self.stats.total());
        if denom == 0 {
            return 1.0;
        }
        f64::from(self.stats.passed) / f64::from(denom)
    }
}

/// Build and test commands of the oracle. Commands sealed into an older IR are normalized to the project layout
/// (a bare `cargo test` in a workspace covers the root package only; a `pytest` run that collects nothing fails).
pub fn default_commands(b: &CbirBundle) -> (Vec<String>, Vec<String>) {
    let mut build = b.oracle.build_commands.clone();
    let mut test = b.oracle.test_commands.clone();
    let has = |k: &str| b.manifests.iter().any(|m| m.kind == k);
    let has_lang = |l: &str| b.modules.iter().any(|m| m.language.eq_ignore_ascii_case(l));
    if build.is_empty() {
        if has("cargo") {
            build.push("cargo build --offline".to_owned());
        } else if has("go_mod") {
            build.push("go build ./...".to_owned());
        } else if has_lang("python") {
            build.push("python -m compileall -q .".to_owned());
        }
    }
    if test.is_empty() {
        if has("cargo") {
            test.push("cargo test --offline".to_owned());
        } else if has("go_mod") {
            test.push("go test ./...".to_owned());
        } else if has_lang("python") {
            test.push("python -m pytest -q".to_owned());
        }
    }
    (normalize_commands(b, &build), normalize_commands(b, &test))
}

/// Network-enabled dependency prefetch commands. They download but never execute project code (`cargo fetch`,
/// `go mod download`, `npm ... --ignore-scripts`), and run before the offline build so a cold package cache never
/// surfaces as an opaque Gate 3 failure. Set `CBIR_NO_PREFETCH=1` to forbid them (air-gapped runs).
pub fn prefetch_commands(b: &CbirBundle, root: &Path) -> Vec<String> {
    if std::env::var_os("CBIR_NO_PREFETCH").is_some_and(|v| !v.is_empty() && v != "0") {
        return vec![];
    }
    let has = |k: &str| b.manifests.iter().any(|m| m.kind == k);
    let mut v = Vec::new();
    if has("cargo") {
        v.push("cargo fetch".to_owned());
    }
    if has("go_mod") {
        v.push("go mod download".to_owned());
    }
    if has("package_json") {
        if root.join("package-lock.json").is_file() {
            v.push("npm ci --ignore-scripts".to_owned());
        } else {
            v.push("npm install --ignore-scripts".to_owned());
        }
    }
    v
}

/// Run the prefetch once per scratch directory. `Some(outcome)` is a failed Gate 3 (no network, bad manifest).
fn run_prefetch(ctx: &GateCtx, backend: &Backend) -> Result<Option<BuildOutcome>> {
    let marker = ctx.scratch.join(".prefetched");
    if marker.exists() {
        return Ok(None);
    }
    let cmds = prefetch_commands(ctx.bundle, ctx.root);
    let mut all = String::new();
    for c in &cmds {
        let r = run_command_line_ex(
            backend,
            ctx.root,
            c,
            ctx.timeout,
            Some(ctx.target_dir),
            true,
        )?;
        all.push_str(&format!("$ {c}\n{}\n", r.combined()));
        if !r.ok() {
            let diags = parse_diagnostics(&all);
            return Ok(Some(BuildOutcome {
                ok: false,
                output: all,
                diags,
                skipped: false,
            }));
        }
    }
    let _ = std::fs::create_dir_all(ctx.scratch);
    let _ = std::fs::write(&marker, b"ok");
    Ok(None)
}

pub fn run_build(
    backend: &Backend,
    root: &Path,
    commands: &[String],
    timeout: Duration,
    target_dir: &PathBuf,
) -> Result<BuildOutcome> {
    if commands.is_empty() {
        return Ok(BuildOutcome {
            ok: true,
            skipped: true,
            ..Default::default()
        });
    }
    let mut all = String::new();
    for c in commands {
        let r: ExecResult = run_command_line(backend, root, c, timeout, Some(target_dir))?;
        all.push_str(&format!("$ {c}\n{}\n", r.combined()));
        if !r.ok() {
            let diags = parse_diagnostics(&all);
            return Ok(BuildOutcome {
                ok: false,
                output: all,
                diags,
                skipped: false,
            });
        }
    }
    Ok(BuildOutcome {
        ok: true,
        output: all,
        diags: vec![],
        skipped: false,
    })
}

fn failed_test_names(output: &str) -> Vec<String> {
    let mut v = Vec::new();
    let rust = Regex::new(r"(?m)^test (\S+) \.\.\. FAILED").unwrap();
    for c in rust.captures_iter(output) {
        v.push(c[1].to_owned());
    }
    let py = Regex::new(r"(?m)^FAILED (\S+)").unwrap();
    for c in py.captures_iter(output) {
        v.push(c[1].to_owned());
    }
    let go = Regex::new(r"(?m)^--- FAIL: (\S+)").unwrap();
    for c in go.captures_iter(output) {
        v.push(c[1].to_owned());
    }
    v.sort();
    v.dedup();
    v
}

pub fn run_tests(
    backend: &Backend,
    root: &Path,
    commands: &[String],
    timeout: Duration,
    target_dir: &PathBuf,
    bundle: &CbirBundle,
) -> Result<TestOutcome> {
    let expected = count_oracle_tests(bundle);
    if commands.is_empty() {
        return Ok(TestOutcome {
            ok: true,
            skipped: true,
            expected_total: expected,
            ..Default::default()
        });
    }
    let mut all = String::new();
    let mut ok = true;
    for c in commands {
        let r = run_command_line(backend, root, c, timeout, Some(target_dir))?;
        all.push_str(&format!("$ {c}\n{}\n", r.combined()));
        if !r.ok() {
            ok = false;
            break;
        }
    }
    let stats = parse_test_stats(&all);
    let failed_tests = failed_test_names(&all);
    let diags = parse_diagnostics(&all);
    // a green exit with fewer tests than the locked oracle declares is a fidelity failure, not a pass
    let complete = stats.total() >= expected && stats.failed == 0;
    let shortfall =
        (ok && stats.failed == 0 && stats.total() < expected).then(|| (stats.total(), expected));
    if let Some((ran, declared)) = shortfall {
        all.push_str(&format!(
            "oracle fidelity shortfall: the test commands executed {ran} tests but the locked oracle declares {declared}; \
             the oracle commands do not cover the whole project (workspace members, ignored or feature-gated tests)\n"
        ));
    }
    Ok(TestOutcome {
        ok: ok && complete,
        output: all,
        stats,
        expected_total: expected,
        diags,
        failed_tests,
        skipped: false,
        shortfall,
    })
}

#[derive(Debug, Clone, Default)]
pub struct GateReport {
    pub gate1: Gate1Result,
    pub gate2: Gate2Result,
    pub leaks: Vec<String>,
    pub build: Option<BuildOutcome>,
    pub tests: Option<TestOutcome>,
    pub topology_jaccard: f64,
}

/// Module texts of `root` keyed by repo-relative path.
pub fn module_texts(
    bundle: &CbirBundle,
    tree: &BTreeMap<String, Vec<u8>>,
) -> HashMap<String, String> {
    bundle
        .modules
        .iter()
        .filter_map(|m| {
            tree.get(&m.rel_path)
                .map(|b| (m.rel_path.clone(), String::from_utf8_lossy(b).into_owned()))
        })
        .collect()
}

/// Jaccard similarity between the module dependency edge sets of the IR and a freshly re-encoded workspace.
pub fn topology_jaccard(bundle: &CbirBundle, root: &Path, scratch: &Path) -> f64 {
    let Ok(plan) = plan_pack_ir(&PackIrOptions {
        target_path: root.to_path_buf(),
        cache_dir: Some(scratch.to_path_buf()),
        ..Default::default()
    }) else {
        return 0.0;
    };
    let names = |b: &CbirBundle| -> HashSet<(String, String)> {
        module_edges(b)
            .into_iter()
            .map(|(i, j)| (b.modules[i].rel_path.clone(), b.modules[j].rel_path.clone()))
            .collect()
    };
    let (a, c) = (names(bundle), names(&plan.bundle));
    if a.is_empty() && c.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(&c).count() as f64;
    let union = a.union(&c).count() as f64;
    inter / union
}

pub struct GateCtx<'a> {
    pub bundle: &'a CbirBundle,
    pub root: &'a Path,
    pub scratch: &'a Path,
    pub backend: Option<&'a Backend>,
    pub skip: &'a HashSet<String>,
    pub timeout: Duration,
    pub target_dir: &'a PathBuf,
    /// Mode 3: bodies are sentinels, so endpoints that can only live in a body are deferred, not missing.
    pub scaffold: bool,
    /// When set (Mode 2), the outbound scan covers exactly these freshly generated bodies.
    pub generated: Option<&'a [String]>,
}

impl GateCtx<'_> {
    fn skipped(&self, n: &str) -> bool {
        self.skip.contains(n)
    }
}

/// Gates 1, 2 and the outbound leak scan (no toolchain required).
pub fn run_static_gates(ctx: &GateCtx) -> Result<GateReport> {
    let tree = read_tree(ctx.root);
    let texts = module_texts(ctx.bundle, &tree);
    let mut rep = GateReport::default();
    if !ctx.skipped("1") {
        rep.gate1 = gate1_uast_parity(ctx.bundle, &texts);
    }
    if !ctx.skipped("2") {
        rep.gate2 = gate2_boundary_recall(
            ctx.bundle,
            ctx.root,
            &ctx.scratch.join("g2cache"),
            ctx.scaffold,
        )
        .map_err(BuilderError::RuntimeIo)?;
    }
    // The outbound scan targets what generation can introduce. Everything the IR provides (oracle, manifests,
    // verbatim units, imports, types, container shells) is hash-bound and was already vetted by the inbound
    // firewall, so it is excluded: fixtures such as the tests of a path sanitizer legitimately contain example paths.
    rep.leaks = if ctx.skipped("5") {
        vec![]
    } else if let Some(texts) = ctx.generated {
        let files: Vec<(String, String)> = texts
            .iter()
            .enumerate()
            .map(|(i, t)| (format!("generated body #{i}"), t.clone()))
            .collect();
        leak_scan(&files)
    } else {
        let mut excluded: HashSet<&str> = HashSet::new();
        for f in ctx
            .bundle
            .oracle
            .test_files
            .iter()
            .filter(|f| f.kind == "file")
        {
            excluded.insert(f.rel_path.as_str());
        }
        for m in &ctx.bundle.manifests {
            excluded.insert(m.rel_path.as_str());
        }
        for m in &ctx.bundle.schemas {
            excluded.insert(m.rel_path.as_str());
        }
        for a in &ctx.bundle.assets {
            excluded.insert(a.rel_path.as_str());
        }
        let mut text_files: Vec<(String, String)> = Vec::new();
        for (p, b) in &tree {
            if ARTIFACT_DIRS
                .iter()
                .any(|d| p.starts_with(&format!("{d}/")))
                || excluded.contains(p.as_str())
                || p == ".env.example"
            {
                continue;
            }
            let Ok(mut t) = String::from_utf8(b.clone()) else {
                continue;
            };
            for f in ctx
                .bundle
                .oracle
                .test_files
                .iter()
                .filter(|f| f.kind == "fragment" && &f.append_to == p)
            {
                t = t.replace(f.content.trim_end(), "");
            }
            if let Some(m) = ctx.bundle.modules.iter().find(|m| &m.rel_path == p) {
                let mut regions: Vec<&str> = m.imports.iter().map(String::as_str).collect();
                regions.push(&m.types_verbatim);
                regions.push(&m.tail_verbatim);
                for c in &m.containers {
                    regions.extend(c.shell.split(context_ir::schema::MEMBERS_MARKER));
                }
                for u in &m.units {
                    if let CbirUnitItem::Verbatim(v) = u {
                        regions.push(&v.raw_code);
                    }
                }
                for r in regions {
                    let r = r.trim();
                    if !r.is_empty() {
                        t = t.replace(r, "");
                    }
                }
            }
            text_files.push((p.clone(), t));
        }
        leak_scan(&text_files)
    };
    Ok(rep)
}

/// Gates 3 and 4 under the sandbox backend.
pub fn run_native_gates(ctx: &GateCtx, rep: &mut GateReport) -> Result<()> {
    let Some(backend) = ctx.backend else {
        return Ok(());
    };
    let (build_cmds, test_cmds) = default_commands(ctx.bundle);
    if !ctx.skipped("3") || !ctx.skipped("4") {
        if let Some(failed) = run_prefetch(ctx, backend)? {
            rep.build = Some(failed);
            return Ok(());
        }
    }
    if !ctx.skipped("3") {
        rep.build = Some(run_build(
            backend,
            ctx.root,
            &build_cmds,
            ctx.timeout,
            ctx.target_dir,
        )?);
    }
    let build_ok = rep.build.as_ref().map(|b| b.ok).unwrap_or(true);
    if !ctx.skipped("4") && build_ok {
        rep.tests = Some(run_tests(
            backend,
            ctx.root,
            &test_cmds,
            ctx.timeout,
            ctx.target_dir,
            ctx.bundle,
        )?);
    }
    Ok(())
}

pub fn verdicts(rep: &GateReport, scaffold_only: bool, skip: &HashSet<String>) -> GateVerdicts {
    let g1 = if skip.contains("1") {
        GateVerdict::skipped("skipped by --skip-gates")
    } else if rep.gate1.passed() {
        GateVerdict::pass(format!(
            "{}/{} units match the 0x07 interface hash",
            rep.gate1.matched, rep.gate1.checked
        ))
    } else {
        GateVerdict::fail(
            rep.gate1
                .violations
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("; "),
            rep.gate1.violations.len() as u32,
        )
    };
    let g2 = if skip.contains("2") {
        GateVerdict::skipped("skipped by --skip-gates")
    } else if rep.gate2.passed() {
        GateVerdict::pass(format!(
            "{}/{} ledger endpoints recalled",
            rep.gate2.recalled, rep.gate2.expected
        ))
    } else {
        GateVerdict::fail(
            format!("missing endpoints: {}", rep.gate2.missing.join(", ")),
            rep.gate2.missing.len() as u32,
        )
    };
    let g3 = match (&rep.build, scaffold_only || skip.contains("3")) {
        (_, true) => GateVerdict::skipped(if scaffold_only {
            "scaffold-only (Mode 3)"
        } else {
            "skipped by --skip-gates"
        }),
        (Some(b), _) if b.skipped => GateVerdict::skipped("no build command"),
        (Some(b), _) if b.ok => GateVerdict::pass("native build succeeded"),
        (Some(b), _) => GateVerdict::fail(
            b.diags
                .iter()
                .take(3)
                .map(|d| format!("{}:{} {}", d.file, d.line, d.message))
                .collect::<Vec<_>>()
                .join("; "),
            b.diags.len().max(1) as u32,
        ),
        (None, _) => GateVerdict::skipped("not executed"),
    };
    let g4 = match (&rep.tests, scaffold_only || skip.contains("4")) {
        (_, true) => GateVerdict::skipped(if scaffold_only {
            "scaffold-only (Mode 3)"
        } else {
            "skipped by --skip-gates"
        }),
        (Some(t), _) if t.skipped => GateVerdict::skipped("no test command"),
        (Some(t), _) if t.ok => GateVerdict::pass(format!(
            "{}/{} oracle tests passed",
            t.stats.passed,
            t.stats.total().max(t.expected_total)
        )),
        (Some(t), _) => GateVerdict::fail(
            format!(
                "{} passed, {} failed, {} expected",
                t.stats.passed, t.stats.failed, t.expected_total
            ),
            t.stats.failed.max(1),
        ),
        (None, _) => GateVerdict::skipped("not executed"),
    };
    let g5 = if scaffold_only || skip.contains("5") {
        GateVerdict::skipped(if scaffold_only {
            "scaffold-only (Mode 3)"
        } else {
            "skipped by --skip-gates"
        })
    } else if !rep.leaks.is_empty() {
        GateVerdict::fail(rep.leaks.join("; "), rep.leaks.len() as u32)
    } else {
        let fid = rep.tests.as_ref().map(|t| t.fidelity()).unwrap_or(0.0);
        if rep.tests.as_ref().map(|t| t.skipped).unwrap_or(true) {
            GateVerdict::skipped("no executed oracle")
        } else if (fid - 1.0).abs() < 1e-9 && rep.gate1.passed() && rep.gate2.passed() {
            GateVerdict::pass(format!(
                "Fidelity_oracle={fid:.3}; interface_parity=1.000; boundary_recall=1.000; no outbound leaks"
            ))
        } else {
            GateVerdict::fail(format!("Fidelity_oracle={fid:.3}"), 1)
        }
    };
    GateVerdicts {
        gate1_uast_parity: g1,
        gate2_boundary_parity: g2,
        gate3_toolchain: g3,
        gate4_oracle: g4,
        gate5_rtce: g5,
    }
}
