//! Regression tests for the opaque Exit 4 observed on a multi-crate Rust + PyO3 workspace
//! (`repair exhausted: unit u_a69f0fe4d2 exhausted 3 repair attempts`).
//!
//! Root causes locked here:
//! 1. the oracle commands derived by the encoder (`cargo test --offline`) covered only the root package of a
//!    workspace, so Gate 4 failed its fidelity check with zero diagnostics;
//! 2. a failure with no source location was blamed on every unit of every module, and the first unit of the first
//!    module was named when its three attempts ran out;
//! 3. the failure report carried neither gate, symbol, attempts nor diagnostics.

mod common;

use common::*;
use context_builder_core::compile::{CompileOptions, compile, load_ir};
use context_builder_core::error::BuilderError;
use context_builder_core::failure::FailureReport;
use context_builder_core::repair::attribute;
use context_builder_core::toolchain::{Diagnostic, classify_fault, summarize_failure};
use context_builder_core::verify::default_commands;
use context_bundler_core::pack_ir::commands::{
    adapt_cargo_command, cargo_plan, normalize_commands, pytest_applicable,
};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer};

async fn setup() -> (
    TempDir,
    TempDir,
    Packed,
    std::collections::HashMap<String, String>,
) {
    let repo = TempDir::new().unwrap();
    write_workspace(repo.path());
    let work = TempDir::new().unwrap();
    let packed = pack(repo.path(), &work.path().join("ir")).await;
    let bodies = original_bodies(&packed.ir, repo.path());
    (repo, work, packed, bodies)
}

fn opts(
    p: &Packed,
    out: std::path::PathBuf,
    llm: Option<context_builder_core::compile::LlmSettings>,
) -> CompileOptions {
    CompileOptions {
        ir: p.ir.clone(),
        out,
        oracle: Some(p.oracle.clone()),
        sandbox: sandbox(),
        allow_host_exec: true,
        llm,
        force: true,
        ..Default::default()
    }
}

async fn serve(m: MockLlm) -> (MockServer, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let calls = m.calls.clone();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(m)
        .mount(&server)
        .await;
    (server, calls)
}

fn calls_of(c: &std::sync::atomic::AtomicUsize) -> usize {
    c.load(std::sync::atomic::Ordering::SeqCst)
}

// ---- encoder: workspace-wide oracle commands --------------------------------------------------------------

const PYO3_WORKSPACE: &str = r#"
[package]
name = "root"
version = "0.1.0"
edition = "2021"

[workspace]
members = ["crates/a", "bindings/py"]

[workspace.dependencies]
pyo3 = { version = "0.20", features = ["extension-module", "abi3-py310"] }
"#;

const PYO3_MEMBER: &str = r#"
[package]
name = "shbt-power-py"
version = "0.1.0"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
pyo3 = { workspace = true }
"#;

fn manifest(rel: &str, text: &str) -> context_ir::schema::CbirManifest {
    context_ir::schema::CbirManifest {
        rel_path: rel.into(),
        kind: "cargo".into(),
        raw_text: text.into(),
        content_blake3: String::new(),
    }
}

#[test]
fn bare_cargo_commands_are_widened_to_the_workspace_and_skip_pyo3_extension_modules() {
    let ms = vec![
        manifest("Cargo.toml", PYO3_WORKSPACE),
        manifest("bindings/py/Cargo.toml", PYO3_MEMBER),
        manifest(
            "crates/a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\n",
        ),
    ];
    let plan = cargo_plan(&ms);
    assert!(plan.workspace);
    assert_eq!(plan.exclude_from_tests, vec!["shbt-power-py".to_owned()]);
    assert_eq!(
        adapt_cargo_command("cargo build --offline", &plan),
        "cargo build --offline --workspace"
    );
    assert_eq!(
        adapt_cargo_command("cargo test --offline", &plan),
        "cargo test --offline --workspace --exclude shbt-power-py --no-fail-fast"
    );
    // idempotent, and commands that already scope themselves are left alone
    let once = adapt_cargo_command("cargo test --offline", &plan);
    assert_eq!(adapt_cargo_command(&once, &plan), once);
    assert_eq!(
        adapt_cargo_command("cargo test --offline -p a", &plan),
        "cargo test --offline -p a"
    );
    // forwarded harness arguments stay after `--`
    assert_eq!(
        adapt_cargo_command("cargo test --offline -- --nocapture", &plan),
        "cargo test --offline --workspace --exclude shbt-power-py --no-fail-fast -- --nocapture"
    );
    // a plain package is untouched
    let single = cargo_plan(&[manifest(
        "Cargo.toml",
        "[package]\nname = \"x\"\nversion = \"0.1.0\"\n",
    )]);
    assert_eq!(
        adapt_cargo_command("cargo test --offline", &single),
        "cargo test --offline"
    );
}

fn oracle_file(rel: &str, content: &str) -> context_ir::schema::OracleTestFileRef {
    context_ir::schema::OracleTestFileRef {
        rel_path: rel.into(),
        blake3: String::new(),
        bytes: content.len() as u64,
        kind: "file".into(),
        append_to: String::new(),
        content: content.into(),
    }
}

#[test]
fn pytest_is_only_run_when_it_can_collect_something() {
    let mut b = context_ir::schema::CbirBundle::default();
    b.oracle
        .test_files
        .push(oracle_file("tests/run_all_tests.py", "print('runner')"));
    assert!(
        !pytest_applicable(&b),
        "a runner script is not collected by pytest"
    );
    let cmds = vec![
        "cargo test --offline".to_owned(),
        "python -m pytest -q".to_owned(),
    ];
    assert_eq!(
        normalize_commands(&b, &cmds),
        vec!["cargo test --offline".to_owned()]
    );
    b.oracle
        .test_files
        .push(oracle_file("tests/test_twin.py", "def test_x(): pass"));
    assert!(pytest_applicable(&b));
    assert_eq!(normalize_commands(&b, &cmds).len(), 2);
}

#[tokio::test]
async fn encoder_derives_workspace_wide_commands_and_the_builder_widens_legacy_ones() {
    let (_repo, _work, p, _bodies) = setup().await;
    let mut b = load_ir(&p.ir).unwrap();
    assert!(
        b.oracle
            .test_commands
            .iter()
            .any(|c| c.contains("--workspace")),
        "pack-ir must cover every workspace member: {:?}",
        b.oracle.test_commands
    );
    // an IR sealed by an older encoder carries the bare commands; the builder normalizes them
    b.oracle.build_commands = vec!["cargo build --offline".to_owned()];
    b.oracle.test_commands = vec!["cargo test --offline".to_owned()];
    let (build, test) = default_commands(&b);
    assert_eq!(build, vec!["cargo build --offline --workspace".to_owned()]);
    assert_eq!(
        test,
        vec!["cargo test --offline --workspace --no-fail-fast".to_owned()]
    );
}

/// The exact Gate 4 failure class: every command succeeds but runs fewer tests than the locked oracle declares.
/// It carries no diagnostic, and no function body can have caused it, so it is reported as such at once.
#[tokio::test]
async fn root_only_test_command_is_reported_as_oracle_incomplete_without_blaming_any_unit() {
    let (_repo, work, p, bodies) = setup().await;
    let mut b = load_ir(&p.ir).unwrap();
    // `-p ws` scopes the command to the root package: it is not widened, like a hand-written oracle command
    b.oracle.test_commands = vec!["cargo test --offline -p ws".to_owned()];
    std::fs::write(&p.ir, context_ir::emit_single(&b)).unwrap();
    let (server, calls) = serve(MockLlm::new(bodies, Script::default())).await;
    let cert = work.path().join("cert.json");
    let mut o = opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    );
    o.cert_out = Some(cert.clone());
    let e = compile(o).await.err().expect("must fail");
    assert_eq!(e.exit_code(), 4, "{e}");
    let BuilderError::GateFailure(r) = &e else {
        panic!("expected a structured failure, got {e}");
    };
    assert_eq!(r.reason, "oracle_incomplete");
    assert_eq!(r.gate, "Gate 4");
    assert!(r.units.is_empty(), "no unit may be blamed: {:?}", r.units);
    assert!(
        r.message.contains("locked oracle declares"),
        "{}",
        r.message
    );
    // synthesis only (two modules), never a repair call for a failure no body caused
    assert_eq!(
        calls_of(&calls),
        2,
        "one synthesis call per module with a BLU, no repairs"
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cert).unwrap()).unwrap();
    assert_eq!(doc["passed"], false);
    assert_eq!(doc["reason"], "oracle_incomplete");
}

#[tokio::test]
async fn legacy_bare_cargo_commands_now_cover_the_whole_workspace_and_compile_passes() {
    let (_repo, work, p, bodies) = setup().await;
    let mut b = load_ir(&p.ir).unwrap();
    b.oracle.build_commands = vec!["cargo build --offline".to_owned()];
    b.oracle.test_commands = vec!["cargo test --offline".to_owned()];
    std::fs::write(&p.ir, context_ir::emit_single(&b)).unwrap();
    let (server, calls) = serve(MockLlm::new(bodies, Script::default())).await;
    let r = compile(opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .expect("a correct compile must not fail on oracle scope");
    let cert = r.certificate.unwrap();
    assert_eq!(cert.rtce.oracle_fidelity, 1.0);
    assert!(
        cert.telemetry.tests_total >= 5,
        "every member's tests ran: {}",
        cert.telemetry.tests_total
    );
    assert_eq!(cert.telemetry.repair_attempts, 0);
    assert_eq!(calls_of(&calls), 2);
}

// ---- repair loop: exhaustion produces a structured, attributable report -------------------------------------

#[tokio::test]
async fn three_exhausted_repairs_name_gate_unit_symbol_attempts_and_the_compiler_error() {
    let (_repo, work, p, bodies) = setup().await;
    let by_sym = uids_by_symbol(&p.ir);
    let broken = by_sym["Matrix::gate_high"].clone();
    // the first synthesized unit of the first module in IR order: the unit the old router named for every
    // failure it could not attribute
    let first_blu = load_ir(&p.ir)
        .unwrap()
        .modules
        .iter()
        .flat_map(|m| m.units.iter())
        .find(|u| !u.is_verbatim())
        .map(|u| u.uid().0.clone())
        .unwrap();
    let script = Script::default();
    // a different wrong body every time, so the duplicate-fingerprint breaker does not end the run early
    script.sequence.lock().unwrap().insert(
        broken.clone(),
        (1..=4)
            .map(|n| {
                format!("let value: i32 = \"attempt-{n}\";\n    let _ = value;\n    Status::Passed")
            })
            .collect(),
    );
    let (server, calls) = serve(MockLlm::new(bodies, script)).await;
    let out = work.path().join("out");
    let cert_path = work.path().join("cert").join("failure.json");
    let mut o = opts(&p, out.clone(), Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)));
    o.cert_out = Some(cert_path.clone());
    let e = compile(o).await.err().expect("must fail");
    assert_eq!(e.exit_code(), 4, "{e}");
    let BuilderError::GateFailure(r) = &e else {
        panic!("expected a structured failure, got {e}");
    };
    assert_eq!(r.reason, "repair_exhausted");
    assert_eq!(r.gate, "Gate 3");
    // the unit that actually failed is named, not the first unit of the module
    assert_eq!(r.units[0].unit_id, broken);
    assert_ne!(r.units[0].unit_id, first_blu);
    assert_eq!(r.units[0].module_path, "crates/audit/src/gates.rs");
    assert_eq!(r.units[0].symbol_name, "Matrix::gate_high");
    assert!(r.units[0].wave.is_some());
    assert!(
        r.units.iter().all(|u| u.unit_id != first_blu),
        "units that did not fail must not be blamed: {:?}",
        r.units
    );
    // attempts 1..=3 repaired, attempt 4 is the refused final check; each carries a 0x0D fingerprint
    assert!(r.attempts.len() >= 3);
    for (i, a) in r.attempts.iter().enumerate() {
        assert_eq!(a.attempt, i as u32 + 1);
        assert_eq!(a.fingerprint_0x0d.len(), 64, "{:?}", a.fingerprint_0x0d);
        assert!(
            a.diagnostics.iter().any(|d| d.contains("mismatched types")),
            "{:?}",
            a.diagnostics
        );
    }
    let fps: std::collections::HashSet<_> = r
        .attempts
        .iter()
        .map(|a| a.fingerprint_0x0d.clone())
        .collect();
    assert_eq!(
        fps.len(),
        r.attempts.len(),
        "retries must not repeat the same failure"
    );
    assert!(r.diagnostics.len() <= 5);
    assert!(r.spend.llm_calls >= 5);
    assert_eq!(r.spend.llm_calls as usize, calls_of(&calls));
    // the stage is kept as evidence and resumable
    let stage = std::path::PathBuf::from(r.stage_dir.clone().expect("stage kept"));
    assert!(stage.join("crates/audit/src/gates.rs").exists());
    assert!(!stage.join("target").exists());
    assert_eq!(r.resume_run_id.as_deref(), Some(r.run_id.as_str()));

    // human report
    let text = r.render();
    for needle in [
        "Gate 3",
        "repair_exhausted",
        "crates/audit/src/gates.rs",
        "Matrix::gate_high",
        &broken,
        "fingerprint_0x0d=",
        "mismatched types",
        "llm_calls=",
        "cost_usd=",
        "--resume",
    ] {
        assert!(
            text.contains(needle),
            "report is missing `{needle}`:\n{text}"
        );
    }
    assert!(
        text.lines().count() < 120,
        "the report is capped, not a raw log:\n{text}"
    );
    assert!(e.to_string().contains("Matrix::gate_high"), "{e}");

    // --cert-out holds the same facts as JSON
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cert_path).unwrap()).unwrap();
    assert_eq!(doc["schema_version"], "cbir.failure.v1");
    assert_eq!(doc["passed"], false);
    assert_eq!(doc["gate"], "Gate 3");
    assert_eq!(doc["reason"], "repair_exhausted");
    assert_eq!(doc["units"][0]["unit_id"], broken.as_str());
    assert_eq!(doc["units"][0]["module_path"], "crates/audit/src/gates.rs");
    assert_eq!(doc["units"][0]["symbol_name"], "Matrix::gate_high");
    assert!(doc["attempts"].as_array().unwrap().len() >= 3);
    assert!(doc["spend"]["llm_calls"].as_u64().unwrap() >= 5);
    assert!(
        doc["diagnostics"][0]
            .as_str()
            .unwrap()
            .contains("mismatched types")
    );
    let parsed: FailureReport =
        serde_json::from_str(&std::fs::read_to_string(&cert_path).unwrap()).unwrap();
    assert!(!parsed.passed);
    assert!(cert_path.with_extension("md").exists());
}

#[tokio::test]
async fn repair_prompts_escalate_with_locations_and_attempt_history() {
    let (_repo, work, p, bodies) = setup().await;
    let by_sym = uids_by_symbol(&p.ir);
    let broken = by_sym["Matrix::gate_high"].clone();
    let script = Script::default();
    script.sequence.lock().unwrap().insert(
        broken.clone(),
        vec!["let value: i32 = \"attempt-1\";\n    let _ = value;\n    Status::Passed".to_owned()],
    );
    let m = MockLlm::new(bodies, script);
    let prompts = m.prompts.clone();
    let (server, _calls) = serve(m).await;
    compile(opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .expect("the second repair body is the original and converges");
    let repairs: Vec<String> = prompts
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.contains("REPAIR TASK"))
        .cloned()
        .collect();
    assert_eq!(
        repairs.len(),
        1,
        "one repair round converges: {}",
        repairs.len()
    );
    let r = &repairs[0];
    assert!(r.contains("at Gate 3 (repair attempt 1 of 3)"), "{r}");
    assert!(r.contains("FAILURE LOCATIONS IN THIS MODULE"), "{r}");
    assert!(r.contains("crates/audit/src/gates.rs:"), "{r}");
    assert!(r.contains("mismatched types"), "{r}");
    // only the unit that failed is a candidate
    assert!(r.contains(&format!("CANDIDATE UNITS: {broken}\n")), "{r}");
}

// ---- attribution --------------------------------------------------------------------------------------------

#[tokio::test]
async fn failures_that_no_body_controls_are_not_pinned_on_an_arbitrary_unit() {
    let (_repo, _work, p, _bodies) = setup().await;
    let b = load_ir(&p.ir).unwrap();
    let texts = std::collections::HashMap::new();
    // no diagnostic and no failing test: nothing to repair (the old router blamed every unit of every module)
    let a = attribute(&b, &[], &[], &texts);
    assert!(a.cands.is_empty());
    // a diagnostic in a manifest is foreign: a body cannot fix it
    let a = attribute(
        &b,
        &[Diagnostic {
            file: "Cargo.toml".into(),
            line: 3,
            message: "failed to parse manifest".into(),
        }],
        &[],
        &texts,
    );
    assert!(a.cands.is_empty());
    assert_eq!(a.foreign.len(), 1);
}

#[test]
fn toolchain_faults_are_classified_without_a_source_location() {
    let cold = "error: no matching package named `serde` found\nlocation searched: crates.io index\nrequired by package `ws v0.1.0`\nnote: offline mode (via `--offline`) can sometimes cause surprising resolution failures\n";
    let f = classify_fault(cold).expect("fault");
    assert_eq!(f.kind, "dependency_resolution");
    let dl = "error: failed to download `heck v0.4.1`\nCaused by:\n  attempting to make an HTTP request, but --offline was specified\n";
    assert_eq!(classify_fault(dl).unwrap().kind, "dependency_resolution");
    assert_eq!(
        classify_fault("error: linking with `cc` failed: exit status: 1\n")
            .unwrap()
            .kind,
        "linker"
    );
    assert_eq!(
        classify_fault("python: command not found").unwrap().kind,
        "python_interpreter"
    );
    assert!(classify_fault("error[E0308]: mismatched types\n --> src/a.rs:3:5\n").is_none());
}

#[test]
fn failure_summaries_are_capped_blocks_not_raw_logs() {
    let mut log = String::new();
    for i in 0..40 {
        log.push_str(&format!(
            "error[E0425]: cannot find value `v{i}` in this scope\n --> src/a.rs:{}:5\n  |\n{} |     v{i}\n  |     ^^ not found\n\n",
            i + 1,
            i + 1
        ));
    }
    log.push_str("error: could not compile `ws` due to 40 previous errors\n");
    let s = summarize_failure(&log, 5, 30);
    assert_eq!(s.len(), 5);
    assert!(s.iter().map(|x| x.lines().count()).sum::<usize>() <= 30);
    assert!(s[0].starts_with("error[E0425]: cannot find value `v0`"));
    assert!(s[0].contains("src/a.rs:1:5"));
    assert!(!s.iter().any(|x| x.contains("could not compile")));
}
