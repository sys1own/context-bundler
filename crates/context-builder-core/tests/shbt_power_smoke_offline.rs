//! Zero-LLM smoke test on a real checkout: `pack-ir --no-llm --embed-base --embed-oracle` into a `.cbir.zip`,
//! `compile --scaffold-only`, then `verify --static-only`.
//!
//! The repository is not vendored. Point `CBIR_SMOKE_REPO` at a clone of `https://github.com/sys1own/shbt-power`
//! (or any multi-crate Rust + PyO3 workspace); the test is skipped when the variable is not set.

mod common;

use context_builder_core::compile::{CompileOptions, VerifyOptions, compile, load_ir, verify};
use context_bundler_core::llm::providers::ProviderKind;
use context_bundler_core::pack_ir::PackIrOptions;
use context_bundler_core::pack_ir::distill::EncoderConfig;
use context_bundler_core::pack_ir::driver::{LayoutChoice, PackIrRun, run_pack_ir};
use tempfile::TempDir;

#[tokio::test]
async fn zero_llm_pack_scaffold_and_static_verify_pass_on_a_real_workspace() {
    let Ok(repo) = std::env::var("CBIR_SMOKE_REPO") else {
        eprintln!("CBIR_SMOKE_REPO is not set; skipping the real-workspace smoke test");
        return;
    };
    let work = TempDir::new().unwrap();
    let zip = work.path().join("repo.cbir.zip");
    run_pack_ir(PackIrRun {
        opts: PackIrOptions {
            target_path: repo.into(),
            cache_dir: Some(work.path().join("cache")),
            ..Default::default()
        },
        out: zip.clone(),
        layout: LayoutChoice::Zip,
        with_base: None,
        oracle_out: None,
        embed_base: true,
        embed_oracle: true,
        shard_threshold_tokens: None,
        no_llm: true,
        dry_run: false,
        provider: None,
        model_id: "none".into(),
        encoder: EncoderConfig::for_provider(ProviderKind::Custom, 1.0, 2),
        dev: None,
        blu_cache_path: Some(work.path().join("blu.redb")),
    })
    .await
    .expect("pack-ir --no-llm");
    let b = load_ir(&zip).unwrap();
    assert!(!b.modules.is_empty());

    let out = work.path().join("scaffold");
    let r = compile(CompileOptions {
        ir: zip.clone(),
        out: out.clone(),
        scaffold_only: true,
        force: true,
        ..Default::default()
    })
    .await
    .expect("compile --scaffold-only");
    let cert = r.certificate.unwrap();
    assert_eq!(cert.rtce.interface_parity, 1.0);
    // lockfiles come from the embedded baseline: no `--base` needed
    assert!(
        r.warnings
            .iter()
            .all(|w| !w.contains("could not be restored") || !w.contains("Cargo.lock")),
        "{:?}",
        r.warnings
    );

    let (vcert, _rep) = verify(&VerifyOptions {
        ir: zip,
        target: out,
        static_only: true,
        ..Default::default()
    })
    .expect("verify --static-only");
    assert_eq!(vcert.gate_verdicts.gate1_uast_parity.status, "pass");
    assert_eq!(vcert.gate_verdicts.gate2_boundary_parity.status, "pass");
}
