mod common;

use std::sync::atomic::Ordering;

use common::*;
use context_builder_core::apply::{ApplyOptions, apply};
use context_builder_core::compile::{CompileOptions, compile, load_ir};
use context_builder_core::diff::{UnitChange, diff_bundles};
use context_ir::schema::CbirUnitItem;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer};

const MEAN_VARIANT: &str = "if values.is_empty() {\n        return None;\n    }\n    let n = values.len() as i64;\n    let total: i64 = values.iter().map(|v| *v as i64).sum();\n    Some((total / n) as i32)";

fn set_baseline_dir() {
    static DIR: std::sync::OnceLock<TempDir> = std::sync::OnceLock::new();
    let d = DIR.get_or_init(|| TempDir::new().unwrap());
    // SAFETY: tests only ever set this variable to the same value.
    unsafe { std::env::set_var("CBIR_BASELINE_DIR", d.path()) };
}

async fn setup() -> (
    TempDir,
    TempDir,
    Packed,
    std::collections::HashMap<String, String>,
) {
    set_baseline_dir();
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let work = TempDir::new().unwrap();
    let packed = pack(repo.path(), &work.path().join("ir")).await;
    let bodies = original_bodies(&packed.ir, repo.path());
    (repo, work, packed, bodies)
}

fn edit_ir(p: &Packed, f: impl FnOnce(&mut context_ir::schema::CbirBundle)) {
    let mut b = load_ir(&p.ir).unwrap();
    f(&mut b);
    context_ir::seal_bundle(&mut b);
    std::fs::write(&p.ir, context_ir::emit_single(&b)).unwrap();
}

fn edit_mean_logic(p: &Packed) {
    edit_ir(p, |b| {
        for m in &mut b.modules {
            for u in &mut m.units {
                if let CbirUnitItem::Blu(blu) = u {
                    if blu.symbol.ends_with("::mean") {
                        blu.logic.push_str(" Use a single pass with iterator sum.");
                    }
                }
            }
        }
    });
}

async fn serve(
    m: MockLlm,
) -> (
    MockServer,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let calls = m.calls.clone();
    let prompts = m.prompts.clone();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(m)
        .mount(&server)
        .await;
    (server, calls, prompts)
}

fn aopts(
    p: &Packed,
    base: &std::path::Path,
    out: std::path::PathBuf,
    llm: Option<context_builder_core::compile::LlmSettings>,
) -> ApplyOptions {
    ApplyOptions {
        ir: p.ir.clone(),
        base: Some(base.to_path_buf()),
        out,
        oracle: Some(p.oracle.clone()),
        sandbox: sandbox(),
        allow_host_exec: true,
        force: true,
        llm,
        ..Default::default()
    }
}

#[tokio::test]
async fn zero_edit_apply_is_a_byte_exact_noop_with_zero_llm_calls() {
    let (repo, work, p, bodies) = setup().await;
    let (server, calls, _) = serve(MockLlm::new(bodies, Script::default())).await;
    let out = work.path().join("patched");
    let r = apply(aopts(
        &p,
        &p.base,
        out.clone(),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .unwrap();
    assert_eq!(r.dirty_units, 0);
    assert_eq!(r.untouched_byte_identity, 1.0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let orig = tree(repo.path());
    let got = tree(&out);
    for (k, v) in &orig {
        assert_eq!(got.get(k), Some(v), "{k} differs");
    }
}

#[tokio::test]
async fn single_body_edit_regenerates_only_that_unit_and_preserves_every_other_byte() {
    let (repo, work, p, bodies) = setup().await;
    edit_mean_logic(&p);
    let by_sym = uids_by_symbol(&p.ir);
    let mut script = Script::default();
    script
        .always
        .insert(by_sym["mean"].clone(), MEAN_VARIANT.into());
    let (server, calls, prompts) = serve(MockLlm::new(bodies, script)).await;
    let out = work.path().join("patched");
    let patch = work.path().join("changes.diff");
    let mut o = aopts(
        &p,
        &p.base,
        out.clone(),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    );
    o.emit_patch = Some(patch.clone());
    let r = apply(o).await.unwrap();
    assert_eq!(r.dirty_units, 1);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "exactly one LLM call for one dirty unit"
    );
    {
        let ps = prompts.lock().unwrap();
        assert!(
            ps[0].contains("::mean") && !ps[0].contains("::clamp_add\""),
            "only the dirty spec may be sent"
        );
        assert!(
            ps[0].contains("current_implementation"),
            "the baseline body is shown for surgical edits"
        );
    }
    let orig = tree(repo.path());
    let got = tree(&out);
    for (k, v) in &orig {
        if k != "src/num.rs" {
            assert_eq!(got.get(k), Some(v), "{k} must be byte-identical");
        }
    }
    let new_num = String::from_utf8(got["src/num.rs"].clone()).unwrap();
    let start = NUM_RS.find("pub fn mean").unwrap();
    let body_open = NUM_RS[start..].find('{').unwrap() + start;
    let spread_at = NUM_RS.find("pub fn spread").unwrap();
    assert!(
        new_num.starts_with(&NUM_RS[..=body_open]),
        "everything up to the mean body is bit-identical"
    );
    assert!(
        new_num.ends_with(&NUM_RS[spread_at - 2..]),
        "sibling functions, tests and trailing bytes are bit-identical"
    );
    assert!(
        new_num.contains("values.iter().map"),
        "the new body was spliced in"
    );
    let cert = r.certificate.unwrap();
    assert_eq!(cert.gate_verdicts.gate3_toolchain.status, "pass");
    assert_eq!(cert.gate_verdicts.gate4_oracle.status, "pass");
    assert_eq!(cert.rtce.oracle_fidelity, 1.0);
    let diff = std::fs::read_to_string(&patch).unwrap();
    assert!(diff.contains("src/num.rs") && !diff.contains("src/stats.rs"));
}

#[tokio::test]
async fn apply_against_a_directory_produced_by_compile_finds_its_baseline() {
    let (_repo, work, p, bodies) = setup().await;
    let (server, calls, _) = serve(MockLlm::new(bodies.clone(), Script::default())).await;
    let built = work.path().join("rebuilt");
    compile(CompileOptions {
        ir: p.ir.clone(),
        out: built.clone(),
        oracle: Some(p.oracle.clone()),
        sandbox: sandbox(),
        allow_host_exec: true,
        llm: Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
        force: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let after_compile = calls.load(Ordering::SeqCst);
    let r = apply(aopts(
        &p,
        &built,
        work.path().join("patched"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .unwrap();
    assert_eq!(r.dirty_units, 0);
    assert_eq!(calls.load(Ordering::SeqCst), after_compile);
}

#[tokio::test]
async fn apply_without_a_matching_baseline_fails_with_exit_2() {
    let (repo, work, p, _bodies) = setup().await;
    let e = apply(aopts(&p, repo.path(), work.path().join("patched"), None))
        .await
        .err()
        .expect("must fail");
    assert_eq!(e.exit_code(), 2, "{e}");
}

#[tokio::test]
async fn dependency_change_with_a_lockfile_is_stale_exit_2_unless_refresh_is_allowed() {
    set_baseline_dir();
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    std::fs::write(repo.path().join("Cargo.lock"), "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 3\n\n[[package]]\nname = \"tiny\"\nversion = \"0.1.0\"\n").unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    edit_ir(&p, |b| {
        for m in &mut b.manifests {
            if m.rel_path == "Cargo.toml" {
                m.raw_text.push_str("\n[dependencies]\nserde = \"1\"\n");
            }
        }
    });
    let e = apply(aopts(&p, &p.base, work.path().join("patched"), None))
        .await
        .err()
        .expect("stale lock");
    assert_eq!(e.exit_code(), 2, "{e}");
    assert!(e.to_string().contains("lockfile"));
}

#[tokio::test]
async fn forged_oracle_lock_is_refused_with_exit_3() {
    let (_repo, work, p, _bodies) = setup().await;
    edit_ir(&p, |b| {
        // an edited test assertion paired with a header lock that does not match the baseline
        for f in &mut b.oracle.test_files {
            f.content.push_str("\n// extra\n");
        }
    });
    let mut text = std::fs::read_to_string(&p.ir).unwrap();
    let key = "oracle_lock_blake3 = \"";
    let at = text.find(key).unwrap() + key.len();
    text.replace_range(at..at + 8, "deadbeef");
    std::fs::write(&p.ir, text).unwrap();
    let e = apply(aopts(&p, &p.base, work.path().join("patched"), None))
        .await
        .err()
        .expect("must fail");
    assert_eq!(e.exit_code(), 3, "{e}");
}

#[tokio::test]
async fn repair_may_only_patch_dirty_units_in_mode_2() {
    let (_repo, work, p, bodies) = setup().await;
    edit_mean_logic(&p);
    let by_sym = uids_by_symbol(&p.ir);
    let mut script = Script::default();
    script.always.insert(
        by_sym["mean"].clone(),
        "let x: i32 = \"broken\";\n    Some(x)".into(),
    );
    script.repair_extra = Some((by_sym["clamp_add"].clone(), "0".into()));
    let (server, _, _) = serve(MockLlm::new(bodies, script)).await;
    let e = apply(aopts(
        &p,
        &p.base,
        work.path().join("patched"),
        Some(llm_for(&server.uri(), 1.0, 0.0, 0.0)),
    ))
    .await
    .err()
    .expect("must fail");
    assert_eq!(e.exit_code(), 3, "{e}");
}

#[tokio::test]
async fn dry_run_reports_the_dirty_set_without_touching_the_network_or_disk() {
    let (_repo, work, p, _bodies) = setup().await;
    edit_mean_logic(&p);
    let mut o = aopts(&p, &p.base, work.path().join("patched"), None);
    o.dry_run = true;
    let r = apply(o).await.unwrap();
    assert_eq!(r.dirty_units, 1);
    assert_eq!(r.projected_llm_units, 1);
    assert!(!work.path().join("patched").exists());
}

#[tokio::test]
async fn interface_edit_propagates_to_direct_callers_only() {
    let (_repo, _work, p, _bodies) = setup().await;
    let old = {
        let mut b = load_ir(&p.ir).unwrap();
        context_ir::seal_bundle(&mut b);
        b
    };
    edit_ir(&p, |b| {
        for m in &mut b.modules {
            for u in &mut m.units {
                if let CbirUnitItem::Blu(blu) = u {
                    if blu.symbol.ends_with("::mean") {
                        blu.signature = blu.signature.replace("Option<i32>", "Option<i64>");
                    }
                }
            }
        }
    });
    let new = {
        let mut b = load_ir(&p.ir).unwrap();
        context_ir::seal_bundle(&mut b);
        b
    };
    let d = diff_bundles(&old, &new);
    let by_sym = uids_by_symbol(&p.ir);
    assert_eq!(
        d.changes.get(&by_sym["mean"]),
        Some(&UnitChange::InterfaceChanged)
    );
    assert!(
        d.cone_body.contains(&by_sym["summarize"]),
        "the direct caller is in the forward cone"
    );
    assert!(
        !d.cone_body.contains(&by_sym["clamp_add"]),
        "unrelated units stay out of the cone"
    );
    assert!(d.dirty_modules.contains("src/num.rs") && d.dirty_modules.contains("src/stats.rs"));
}

#[tokio::test]
async fn diff_of_identical_irs_is_empty_and_zero_cost() {
    let (_repo, _work, p, _bodies) = setup().await;
    let r = context_builder_core::apply::diff_report(&p.ir, &p.ir).unwrap();
    assert!(r.dirty_units.is_empty() && r.projected_llm_units == 0 && !r.oracle_changed);
}

/// Regression: oracle files whose IR text was scrubbed (a fake credential in a fixture) are restored from the
/// baseline byte-for-byte when unchanged, never regenerated from the scrubbed IR text.
#[tokio::test]
async fn zero_edit_apply_restores_scrubbed_oracle_fixtures_byte_exactly() {
    set_baseline_dir();
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    std::fs::create_dir_all(repo.path().join("tests")).unwrap();
    let fixture = "const KEY: &str = \"AKIAABCDEFGHIJKLMNOP\";\n\n#[test]\nfn key_has_the_documented_length() {\n    assert_eq!(KEY.len(), 20);\n}\n";
    std::fs::write(repo.path().join("tests/fixture.rs"), fixture).unwrap();
    let work = TempDir::new().unwrap();
    let p = pack(repo.path(), &work.path().join("ir")).await;
    let ir_text = std::fs::read_to_string(&p.ir).unwrap();
    assert!(
        !ir_text.contains("AKIAABCDEFGHIJKLMNOP"),
        "the IR must not carry the credential-shaped literal"
    );
    let out = work.path().join("patched");
    let r = apply(aopts(&p, &p.base, out.clone(), None)).await.unwrap();
    assert_eq!(r.untouched_byte_identity, 1.0);
    assert_eq!(
        std::fs::read_to_string(out.join("tests/fixture.rs")).unwrap(),
        fixture
    );
    assert_eq!(r.regenerated_files, 0);
}
