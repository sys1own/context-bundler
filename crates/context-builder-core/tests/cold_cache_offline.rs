//! A cold package cache with the network prefetch disabled must end Gate 3 with a structured
//! `toolchain_failure / dependency_resolution` report and zero repair calls, never with a unit id.
//!
//! This binary holds exactly one test because it sets process-wide environment variables.

mod common;

use common::*;
use context_builder_core::compile::{CompileOptions, compile};
use context_builder_core::error::BuilderError;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer};

#[tokio::test]
async fn cold_cache_without_prefetch_reports_dependency_resolution_and_makes_no_repair_call() {
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let cargo = std::fs::read_to_string(repo.path().join("Cargo.toml")).unwrap();
    std::fs::write(
        repo.path().join("Cargo.toml"),
        format!("{cargo}\n[dependencies]\nserde = \"1\"\n"),
    )
    .unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let bodies = original_bodies(&p.ir, repo.path());

    let cold_home = TempDir::new().unwrap();
    // SAFETY: this test binary contains a single test, so no other thread reads the environment concurrently
    unsafe {
        std::env::set_var("CARGO_HOME", cold_home.path());
        std::env::set_var("CBIR_NO_PREFETCH", "1");
    }

    let m = MockLlm::new(bodies, Script::default());
    let calls = m.calls.clone();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(m)
        .mount(&server)
        .await;
    let cert = work.path().join("cert.json");
    let e = compile(CompileOptions {
        ir: p.ir.clone(),
        out: work.path().join("out"),
        oracle: Some(p.oracle.clone()),
        sandbox: sandbox(),
        allow_host_exec: true,
        llm: Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
        force: true,
        cert_out: Some(cert.clone()),
        ..Default::default()
    })
    .await
    .err()
    .expect("a cold offline cache cannot build");
    assert_eq!(e.exit_code(), 4, "{e}");
    let BuilderError::GateFailure(r) = &e else {
        panic!("expected a structured failure, got {e}");
    };
    assert_eq!(r.reason, "toolchain_failure");
    assert_eq!(r.gate, "Gate 3");
    assert!(
        r.toolchain_fault
            .as_deref()
            .unwrap_or("")
            .starts_with("dependency_resolution"),
        "{:?}",
        r.toolchain_fault
    );
    assert!(
        r.units.is_empty(),
        "no unit may be blamed for a missing package: {:?}",
        r.units
    );
    assert!(
        r.diagnostics.iter().any(|d| d.contains("serde")),
        "the missing package is named: {:?}",
        r.diagnostics
    );
    // two modules synthesized, no repair round spent on a failure no body can fix
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert!(r.attempts.is_empty());
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cert).unwrap()).unwrap();
    assert_eq!(doc["passed"], false);
    assert_eq!(doc["reason"], "toolchain_failure");
}
