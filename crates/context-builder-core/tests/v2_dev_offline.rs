mod common;

use std::sync::atomic::Ordering;

use common::*;
use context_builder_core::apply::{ApplyOptions, apply};
use context_builder_core::compile::load_ir;
use context_builder_core::devmode::{heal_path, seal_ir};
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

async fn setup(oracle_external: bool) -> (TempDir, TempDir, Packed) {
    set_baseline_dir();
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let work = TempDir::new().unwrap();
    let packed = pack_dev(repo.path(), &work.path().join("ir"), oracle_external).await;
    (repo, work, packed)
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

fn opts(p: &Packed, out: std::path::PathBuf, oracle: bool) -> ApplyOptions {
    ApplyOptions {
        ir: p.ir.clone(),
        base: Some(p.base.clone()),
        out,
        oracle: oracle.then(|| p.oracle.clone()),
        sandbox: sandbox(),
        allow_host_exec: true,
        force: true,
        skip_gates: vec!["3".into(), "4".into(), "5".into()],
        ..Default::default()
    }
}

#[tokio::test]
async fn dev_pack_matches_v1_pack_unit_for_unit() {
    set_baseline_dir();
    let repo = TempDir::new().unwrap();
    write_tiny(repo.path());
    let work = TempDir::new().unwrap();
    let v1 = pack(repo.path(), &work.path().join("v1")).await;
    let v2 = pack_dev(repo.path(), &work.path().join("v2"), true).await;
    let a = load_ir(&v1.ir).unwrap();
    let mut b = load_ir(&v2.ir).unwrap();
    context_ir::seal_bundle(&mut b);
    let key = |bundle: &context_ir::schema::CbirBundle| {
        let mut v: Vec<(String, String, String, String)> = Vec::new();
        for m in &bundle.modules {
            for u in &m.units {
                let (body, iface) = match u {
                    CbirUnitItem::Blu(x) => (x.body_spec_hash.clone(), x.iface_hash.clone()),
                    CbirUnitItem::Verbatim(x) => (x.body_blake3.clone(), x.iface_hash.clone()),
                };
                v.push((m.rel_path.clone(), u.uid().0.clone(), iface, body));
            }
        }
        v.sort();
        v
    };
    assert_eq!(
        key(&a),
        key(&b),
        "v2 must carry every unit with identical commitments"
    );
    assert!(!key(&a).is_empty());
    // v2 text is much smaller than the sealed v1 text
    let v1_len = std::fs::metadata(&v1.ir).unwrap().len();
    let v2_len = std::fs::metadata(&v2.ir).unwrap().len();
    assert!(v2_len < v1_len, "v2 {v2_len} bytes vs v1 {v1_len} bytes");
}

#[tokio::test]
async fn zero_edit_apply_of_a_dev_ir_is_a_byte_exact_noop() {
    let (repo, work, p) = setup(true).await;
    let out = work.path().join("noop");
    let r = apply(opts(&p, out.clone(), true)).await.unwrap();
    assert_eq!(r.dirty_units, 0);
    assert_eq!(r.untouched_byte_identity, 1.0);
    let rc = r.reconcile.expect("v2 apply reports reconciliation");
    assert_eq!((rc.dirty, rc.added, rc.removed), (0, 0, 0));
    assert_eq!(tree(repo.path()), tree(&out));
}

#[tokio::test]
async fn hashless_logic_edit_dirties_exactly_that_unit() {
    let (repo, work, p) = setup(true).await;
    let text = std::fs::read_to_string(&p.ir).unwrap();
    let edited = edit_after(&text, "@fn mean(", "do:", |l| {
        format!("{l} Use a single pass with iterator sum.")
    });
    std::fs::write(&p.ir, edited).unwrap();
    let bodies = original_bodies(&p.ir, repo.path());
    let uids = uids_by_symbol(&p.ir);
    let mean_uid = uids
        .iter()
        .find(|(s, _)| s.as_str() == "mean")
        .map(|(_, u)| u.clone())
        .expect("mean uid");
    let mut script = Script::default();
    script.always.insert(mean_uid, MEAN_VARIANT.to_owned());
    let (server, calls) = serve(MockLlm::new(bodies, script)).await;
    let out = work.path().join("edited");
    let mut o = opts(&p, out.clone(), true);
    o.llm = Some(llm_for(&server.uri(), 5.0, 0.1, 0.2));
    let r = apply(o).await.unwrap();
    assert_eq!(r.dirty_units, 1);
    assert!(calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(r.untouched_byte_identity, 1.0);
    let before = tree(repo.path());
    let after = tree(&out);
    let changed: Vec<&String> = after
        .iter()
        .filter(|(k, v)| before.get(*k) != Some(*v))
        .map(|(k, _)| k)
        .collect();
    assert_eq!(
        changed,
        vec!["src/num.rs"],
        "only the edited unit's file may change"
    );
    let num = String::from_utf8(after["src/num.rs"].clone()).unwrap();
    assert!(num.contains("let n = values.len() as i64;"));
}

#[tokio::test]
async fn rename_is_recovered_without_hashes() {
    let (_repo, work, p) = setup(true).await;
    let text = std::fs::read_to_string(&p.ir).unwrap();
    assert!(text.contains("clamp_add"));
    let renamed = text.replace("clamp_add", "clamp_sum");
    std::fs::write(&p.ir, renamed).unwrap();
    let mut o = opts(&p, work.path().join("ren"), true);
    o.dry_run = true;
    let r = apply(o).await.unwrap();
    let rc = r.reconcile.unwrap();
    assert!(
        rc.renamed
            .iter()
            .any(|(a, b)| a.ends_with("::clamp_add") && b.ends_with("::clamp_sum")),
        "renames: {:?}",
        rc.renamed
    );
    assert_eq!(
        (rc.added, rc.removed),
        (0, 0),
        "a rename must not look like add+remove"
    );
    let rep = r.report.unwrap();
    assert_eq!(rep.interface_dirty.len(), 1, "{rep:?}");
    assert!(
        rep.dirty_units.iter().any(|u| u.contains("clamp_sum")),
        "{rep:?}"
    );
    // the caller `summarize` is regenerated because its callee interface changed
    assert!(
        rep.dirty_units.iter().any(|u| u.contains("summarize")),
        "{rep:?}"
    );
}

#[tokio::test]
async fn editing_the_locked_oracle_is_refused_with_exit_3() {
    let (_repo, work, p) = setup(false).await;
    let text = std::fs::read_to_string(&p.ir).unwrap();
    let edited = text.replacen(
        "assert_eq!(mean(&[2, 4, 9]), Some(5));",
        "assert_eq!(mean(&[2, 4, 9]), Some(6));",
        1,
    );
    assert_ne!(
        text, edited,
        "fixture must contain an inline oracle assertion"
    );
    std::fs::write(&p.ir, edited).unwrap();
    let err = match apply(opts(&p, work.path().join("o"), false)).await {
        Ok(_) => panic!("oracle edit must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), 3, "{err}");
}

#[tokio::test]
async fn sealed_ir_detects_any_tamper_with_exit_3() {
    let (_repo, work, p) = setup(true).await;
    let sealed = work.path().join("sealed.cbir.md");
    seal_ir(&p.ir, &sealed, Some(&p.oracle), Some(&p.base)).unwrap();
    // intact sealed IR loads and applies
    let ok = ApplyOptions {
        ir: sealed.clone(),
        base: Some(p.base.clone()),
        out: work.path().join("ok"),
        oracle: Some(p.oracle.clone()),
        sandbox: sandbox(),
        allow_host_exec: true,
        force: true,
        skip_gates: vec!["3".into(), "4".into(), "5".into()],
        ..Default::default()
    };
    assert_eq!(apply(ok.clone()).await.unwrap().dirty_units, 0);
    // one edited word in a unit body
    let text = std::fs::read_to_string(&sealed).unwrap();
    let t = edit_after(&text, "@fn mean(", "do:", |l| format!("{l} tampered"));
    std::fs::write(&sealed, t).unwrap();
    let err = match apply(ok).await {
        Ok(_) => panic!("tampered sealed IR must be refused"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), 3, "{err}");
    assert!(err.to_string().contains("modified after sealing"), "{err}");
}

const DAMAGED_PATCH: &str = "Sure! Here is the updated spec for `mean`:\n\n```cbir\n@patch\n  @edit fn src/num.rs::mean\n    preconditions: values may be empty\n    logic: Use a single pass with iterator sum and an i64 accumulator.\n```\nHope that helps.\n";

#[tokio::test]
async fn damaged_llm_patch_is_refused_strictly_and_applied_after_heal() {
    let (repo, work, p) = setup(true).await;
    let pf = work.path().join("feature.cbir.patch");
    std::fs::write(&pf, DAMAGED_PATCH).unwrap();

    // strict: refused
    let mut strict = opts(&p, work.path().join("s"), true);
    strict.patch = Some(pf.clone());
    strict.dry_run = true;
    let err = match apply(strict).await {
        Ok(_) => panic!("strict apply must refuse a damaged patch"),
        Err(e) => e,
    };
    assert_eq!(err.exit_code(), 3);

    // heal --json style report
    let h = heal_path(&pf, true, false).unwrap();
    assert!(h.changed && !h.report.fail_closed);
    assert!(h.report.healed_nodes >= 3, "{}", h.report.human());
    let healed = std::fs::read_to_string(&pf).unwrap();
    assert!(healed.starts_with("@patch"), "{healed}");
    assert!(healed.contains("pre: values may be empty"), "{healed}");
    assert!(!healed.contains("Sure!"));

    // the healed patch now applies strictly
    let bodies = original_bodies(&p.ir, repo.path());
    let uids = uids_by_symbol(&p.ir);
    let mean_uid = uids
        .iter()
        .find(|(s, _)| s.as_str() == "mean")
        .map(|(_, u)| u.clone())
        .unwrap();
    let mut script = Script::default();
    script.always.insert(mean_uid, MEAN_VARIANT.to_owned());
    let (server, calls) = serve(MockLlm::new(bodies, script)).await;
    let mut o = opts(&p, work.path().join("applied"), true);
    o.patch = Some(pf);
    o.llm = Some(llm_for(&server.uri(), 5.0, 0.1, 0.2));
    let r = apply(o).await.unwrap();
    assert_eq!(r.dirty_units, 1);
    assert!(calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(r.untouched_byte_identity, 1.0);
}
