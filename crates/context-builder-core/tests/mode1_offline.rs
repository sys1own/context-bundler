mod common;

use common::*;
use context_builder_core::compile::{CompileOptions, compile};
use context_builder_core::error::BuilderError;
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
    write_tiny(repo.path());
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

#[tokio::test]
async fn mode1_happy_path_passes_all_gates_with_exact_call_count() {
    let (_repo, work, p, bodies) = setup().await;
    assert!(
        bodies.len() >= 3,
        "fixture must contain at least 3 BLUs, got {}",
        bodies.len()
    );
    let (server, calls) = serve(MockLlm::new(bodies, Script::default())).await;
    let out = work.path().join("out");
    let r = compile(opts(
        &p,
        out.clone(),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .unwrap();
    let cert = r.certificate.unwrap();
    assert_eq!(cert.rtce.interface_parity, 1.0);
    assert_eq!(cert.rtce.oracle_fidelity, 1.0);
    assert_eq!(cert.telemetry.repair_attempts, 0);
    // one request per module that owns at least one BLU (two modules here), nothing else
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(cert.telemetry.tests_total >= 3);
    for g in [
        &cert.gate_verdicts.gate1_uast_parity,
        &cert.gate_verdicts.gate3_toolchain,
        &cert.gate_verdicts.gate4_oracle,
        &cert.gate_verdicts.gate5_rtce,
    ] {
        assert_eq!(g.status, "pass");
    }
    // no transient directories leak into or beside the output
    for e in std::fs::read_dir(&out).unwrap().flatten() {
        assert!(
            !e.file_name().to_string_lossy().starts_with(".cbir-"),
            "leaked {:?}",
            e.file_name()
        );
    }
}

#[tokio::test]
async fn relative_output_path_never_places_build_artifacts_inside_the_output() {
    let (_repo, work, p, bodies) = setup().await;
    let (server, _) = serve(MockLlm::new(bodies, Script::default())).await;
    let cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(work.path()).unwrap();
    let r = compile(opts(
        &p,
        std::path::PathBuf::from("rel-out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await;
    std::env::set_current_dir(cwd).unwrap();
    r.unwrap();
    for e in std::fs::read_dir(work.path().join("rel-out"))
        .unwrap()
        .flatten()
    {
        assert!(
            !e.file_name().to_string_lossy().starts_with(".cbir-"),
            "leaked {:?}",
            e.file_name()
        );
    }
}

#[tokio::test]
async fn repair_converges_after_a_broken_first_synthesis() {
    let (_repo, work, p, bodies) = setup().await;
    let by_sym = uids_by_symbol(&p.ir);
    let mean_uid = by_sym["mean"].clone();
    let script = Script::default();
    script
        .first_only
        .lock()
        .unwrap()
        .insert(mean_uid, "let x: i32 = \"not an integer\";\n    x".into());
    let (server, calls) = serve(MockLlm::new(bodies, script)).await;
    let r = compile(opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .unwrap();
    let cert = r.certificate.unwrap();
    assert!(cert.telemetry.repair_attempts >= 1);
    assert_eq!(cert.rtce.oracle_fidelity, 1.0);
    assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 3);
}

#[tokio::test]
async fn identical_broken_body_trips_the_circuit_breaker_with_exit_4_and_keeps_the_old_output() {
    let (_repo, work, p, bodies) = setup().await;
    let by_sym = uids_by_symbol(&p.ir);
    let mut script = Script::default();
    script.always.insert(
        by_sym["mean"].clone(),
        "let x: i32 = \"broken\";\n    x".into(),
    );
    let (server, calls) = serve(MockLlm::new(bodies, script)).await;
    let out = work.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("KEEP_ME.txt"), "precious").unwrap();
    let e = compile(opts(
        &p,
        out.clone(),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .err()
    .expect("must fail");
    assert_eq!(e.exit_code(), 4, "{e}");
    assert_eq!(
        std::fs::read_to_string(out.join("KEEP_ME.txt")).unwrap(),
        "precious"
    );
    // initial synthesis (2 modules) + at most one repair round before the duplicate fingerprint stops it
    assert!(
        calls.load(std::sync::atomic::Ordering::SeqCst) <= 5,
        "calls={}",
        calls.load(std::sync::atomic::Ordering::SeqCst)
    );
}

#[tokio::test]
async fn repair_patch_against_a_verbatim_unit_is_refused_with_exit_3() {
    let (_repo, work, p, bodies) = setup().await;
    let b = context_builder_core::compile::load_ir(&p.ir).unwrap();
    let verbatim_uid = b
        .modules
        .iter()
        .flat_map(|m| m.units.iter())
        .find(|u| u.is_verbatim())
        .map(|u| u.uid().0.clone())
        .expect("fixture has verbatim units");
    let by_sym = uids_by_symbol(&p.ir);
    let mut script = Script::default();
    script.always.insert(
        by_sym["mean"].clone(),
        "let x: i32 = \"broken\";\n    x".into(),
    );
    script.repair_extra = Some((verbatim_uid, "unreachable!()".into()));
    let (server, _) = serve(MockLlm::new(bodies, script)).await;
    let e = compile(opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .err()
    .expect("must fail");
    assert!(
        matches!(e, BuilderError::OracleOrLockViolation { .. }),
        "{e}"
    );
    assert_eq!(e.exit_code(), 3);
}

#[tokio::test]
async fn cost_cap_halts_before_overspend_with_exit_6() {
    let (_repo, work, p, bodies) = setup().await;
    let (server, calls) = serve(MockLlm::new(bodies, Script::default())).await;
    // absurd per-token price so that the reservation for the very first call already exceeds the cap
    let e = compile(opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 0.01, 1.0e6, 1.0e6)),
    ))
    .await
    .err()
    .expect("must fail");
    assert_eq!(e.exit_code(), 6, "{e}");
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no request may be sent once the cap is reserved away"
    );
}

#[tokio::test]
async fn dry_run_makes_zero_http_calls_and_projects_cost() {
    let (_repo, work, p, bodies) = setup().await;
    let (server, calls) = serve(MockLlm::new(bodies, Script::default())).await;
    let mut o = opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.5, 1.5)),
    );
    o.dry_run = true;
    let r = compile(o).await.unwrap();
    let d = r.dry_run.unwrap();
    assert!(d.units_blu >= 3 && d.prompt_tokens > 0 && d.estimated_cost_usd > 0.0);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(!work.path().join("out").exists());
}

#[tokio::test]
async fn scaffold_only_uses_zero_llm_calls_and_leaves_sentinels() {
    let (_repo, work, p, _bodies) = setup().await;
    let mut o = opts(&p, work.path().join("out"), None);
    o.scaffold_only = true;
    let r = compile(o).await.unwrap();
    let c = r.certificate.unwrap();
    assert_eq!(c.telemetry.llm_calls, 0);
    let text = std::fs::read_to_string(work.path().join("out/src/num.rs")).unwrap();
    assert!(text.contains("cbir: unimplemented"));
    assert_eq!(c.gate_verdicts.gate1_uast_parity.status, "pass");
    assert_eq!(c.gate_verdicts.gate2_boundary_parity.status, "pass");
    assert_eq!(c.gate_verdicts.gate3_toolchain.status, "skipped");
}

#[tokio::test]
async fn tampered_oracle_content_fails_closed_with_exit_3() {
    let (_repo, work, p, bodies) = setup().await;
    let (server, calls) = serve(MockLlm::new(bodies, Script::default())).await;
    // flip an assertion inside the IR's inline oracle without re-sealing
    let text = std::fs::read_to_string(&p.ir).unwrap();
    assert!(text.contains("assert_eq!(clamp_add(2, 3), 5);"));
    std::fs::write(
        &p.ir,
        text.replace(
            "assert_eq!(clamp_add(2, 3), 5);",
            "assert_eq!(clamp_add(2, 3), 6);",
        ),
    )
    .unwrap();
    let e = compile(opts(
        &p,
        work.path().join("out"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .err()
    .expect("must fail");
    assert_eq!(e.exit_code(), 3, "{e}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn resume_after_cost_cap_reuses_checkpointed_modules_with_zero_duplicate_calls() {
    let (_repo, work, p, bodies) = setup().await;
    // run 1: the first module costs far more than the cap allows for a second request
    let mut m = MockLlm::new(bodies.clone(), Script::default());
    m.usage_prompt_tokens = 100_000;
    let (server1, calls1) = serve(m).await;
    let out = work.path().join("out");
    let e = compile(opts(
        &p,
        out.clone(),
        Some(llm_for(&server1.uri(), 5.0, 1000.0, 0.0)),
    ))
    .await
    .err()
    .expect("cap");
    assert_eq!(e.exit_code(), 6, "{e}");
    assert_eq!(
        calls1.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly one module was paid for before the cap"
    );
    // the stage is kept for --resume
    let stage = std::fs::read_dir(work.path())
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with(".cbir-stage."))
        .expect("stage kept");
    let run_id = stage
        .file_name()
        .to_string_lossy()
        .trim_start_matches(".cbir-stage.")
        .to_owned();
    assert!(
        !out.join("src").exists(),
        "nothing is swapped into place before verification"
    );

    // run 2: resume with a fresh server; only the remaining module may be requested
    let (server2, calls2) = serve(MockLlm::new(bodies, Script::default())).await;
    let mut o = opts(
        &p,
        out.clone(),
        Some(llm_for(&server2.uri(), 5.0, 0.0, 0.0)),
    );
    o.resume = Some(run_id);
    let r = compile(o).await.unwrap();
    assert_eq!(
        calls2.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "completed modules are never re-requested"
    );
    assert_eq!(r.certificate.unwrap().rtce.oracle_fidelity, 1.0);
    assert!(out.join("src/num.rs").exists());
}

#[tokio::test]
async fn failed_run_with_a_missing_provider_key_never_creates_the_output_directory() {
    let (_repo, work, p, _bodies) = setup().await;
    let e = compile(opts(&p, work.path().join("out"), None))
        .await
        .err()
        .expect("needs provider");
    assert_eq!(e.exit_code(), 3);
    assert!(!work.path().join("out").exists());
}

/// Regression: fixtures inside the locked oracle may legitimately contain example host paths (for instance the
/// tests of a path sanitizer); the outbound leak scan covers generated code, not hash-locked oracle content.
#[tokio::test]
async fn example_paths_inside_oracle_tests_do_not_trip_the_outbound_leak_scan() {
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let num = std::fs::read_to_string(repo.path().join("src/num.rs")).unwrap();
    std::fs::write(
        repo.path().join("src/num.rs"),
        num.replace(
            "fn mean_and_spread() {",
            "fn mean_and_spread() {\n        let _fixture = \"/home/alice/project/main.rs\";",
        ),
    )
    .unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let mut o = opts(&p, work.path().join("out"), None);
    o.scaffold_only = true;
    let r = compile(o).await.expect("oracle fixtures are not leaks");
    assert_eq!(
        r.certificate
            .unwrap()
            .gate_verdicts
            .gate1_uast_parity
            .status,
        "pass"
    );
}

/// Regression: boundary endpoints that exist only inside function bodies (an environment variable read) cannot be
/// observed in a body-less scaffold; they are deferred rather than reported as missing, and are enforced in Mode 1.
#[tokio::test]
async fn scaffold_defers_body_borne_endpoints_but_mode1_enforces_them() {
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let stats = std::fs::read_to_string(repo.path().join("src/stats.rs")).unwrap();
    std::fs::write(
        repo.path().join("src/stats.rs"),
        stats.replace("    let m = mean(values);", "    let verbose = std::env::var(\"TINY_VERBOSE\").is_ok();\n    let _ = verbose;\n    let m = mean(values);"),
    )
    .unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let b = context_builder_core::compile::load_ir(&p.ir).unwrap();
    assert!(
        b.contracts
            .env_vars
            .iter()
            .any(|e| e.name == "TINY_VERBOSE"),
        "fixture must record the env contract"
    );
    let mut o = opts(&p, work.path().join("scaf"), None);
    o.scaffold_only = true;
    let r = compile(o)
        .await
        .expect("scaffold must not fail Gate 2 on body-borne endpoints");
    assert!(r.report.gate2.missing.is_empty());
    assert_eq!(r.report.gate2.deferred.len(), 1);
    // Mode 1 with real bodies observes the endpoint
    let bodies = original_bodies(&p.ir, repo.path());
    let (server, _) = serve(MockLlm::new(bodies, Script::default())).await;
    let r = compile(opts(
        &p,
        work.path().join("full"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .unwrap();
    assert!(r.report.gate2.deferred.is_empty() && r.report.gate2.passed());
    assert_eq!(r.certificate.unwrap().rtce.boundary_recall, 1.0);
}

/// Regression: IR-provided regions (here a regex literal that merely looks like a Windows path) are not leaks,
/// while a host path introduced by a generated body is refused with exit 3.
#[tokio::test]
async fn outbound_scan_ignores_ir_content_but_blocks_generated_host_paths() {
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let num = std::fs::read_to_string(repo.path().join("src/num.rs")).unwrap();
    std::fs::write(repo.path().join("src/num.rs"), num.replace("pub const LIMIT: i32 = 1000;", "pub const LIMIT: i32 = 1000;\npub const SCRUB: &str = r\"C:\\\\Users\\\\[^\\\\]+\\\\AppData\";")).unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let bodies = original_bodies(&p.ir, repo.path());
    let (server, _) = serve(MockLlm::new(bodies.clone(), Script::default())).await;
    compile(opts(
        &p,
        work.path().join("ok"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .expect("IR-provided pattern literal is not a leak");

    let by_sym = uids_by_symbol(&p.ir);
    let mut script = Script::default();
    script.always.insert(
        by_sym["mean"].clone(),
        "let _p = \"/home/mallory/.ssh/id_rsa\";\n    None".into(),
    );
    let (server2, _) = serve(MockLlm::new(bodies, script)).await;
    let e = compile(opts(
        &p,
        work.path().join("bad"),
        Some(llm_for(&server2.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .err()
    .expect("leak must be refused");
    assert_eq!(e.exit_code(), 3, "{e}");
    assert!(!work.path().join("bad").exists());
}

/// Regression: a `where` clause whose last line carries a `//` comment must not swallow the opening brace.
#[tokio::test]
async fn trailing_line_comment_in_a_signature_does_not_swallow_the_body_brace() {
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let num = std::fs::read_to_string(repo.path().join("src/num.rs")).unwrap();
    std::fs::write(
        repo.path().join("src/num.rs"),
        num.replace(
            "pub fn mean(values: &[i32]) -> Option<i32> {",
            "pub fn mean<P>(values: &[i32], _p: &P) -> Option<i32>\nwhere\n    P: Fn(i32) -> i32, // trailing note {\n{",
        )
        .replace("assert_eq!(mean(&[]), None);", "assert_eq!(mean(&[], &|x| x), None);")
        .replace("assert_eq!(mean(&[2, 4, 9]), Some(5));", "assert_eq!(mean(&[2, 4, 9], &|x| x), Some(5));"),
    )
    .unwrap();
    let stats = std::fs::read_to_string(repo.path().join("src/stats.rs")).unwrap();
    std::fs::write(
        repo.path().join("src/stats.rs"),
        stats.replace("let m = mean(values);", "let m = mean(values, &|x| x);"),
    )
    .unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let mut o = opts(&p, work.path().join("scaf"), None);
    o.scaffold_only = true;
    let r = compile(o).await.expect("scaffold must parse cleanly");
    assert_eq!(r.certificate.unwrap().rtce.interface_parity, 1.0);
}

/// Regression: an endpoint whose only evidence is a file the IR does not carry (a front-end HTML page) cannot be
/// observed by any rebuild; it is reported as outside the IR instead of failing Gate 2.
#[tokio::test]
async fn endpoints_evidenced_only_outside_the_ir_do_not_fail_gate_2() {
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let mut b = context_builder_core::compile::load_ir(&p.ir).unwrap();
    b.contracts
        .http_sse_ws
        .push(context_ir::schema::HttpContract {
            id: "http::GET:/api/ui-only".into(),
            protocol: "http".into(),
            method: "GET".into(),
            path: "/api/ui-only".into(),
            producer_uid: String::new(),
            producer_module: String::new(),
            consumer_modules: vec!["static/index.html".into()],
            external: false,
        });
    context_ir::seal_bundle(&mut b);
    std::fs::write(&p.ir, context_ir::emit_single(&b)).unwrap();
    let mut o = opts(&p, work.path().join("scaf"), None);
    o.scaffold_only = true;
    let r = compile(o).await.unwrap();
    assert_eq!(
        r.report.gate2.outside_ir,
        vec!["http::GET:/api/ui-only".to_owned()]
    );
    assert!(r.report.gate2.passed());
}
