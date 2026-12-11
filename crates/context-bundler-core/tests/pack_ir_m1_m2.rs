//! Offline acceptance and regression tests for `pack-ir` (M1 structure extraction, M2 BLU encoder and sidecars).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use context_bundler_core::llm::providers::{ProviderKind, build_provider};
use context_bundler_core::pack_ir::distill::EncoderConfig;
use context_bundler_core::pack_ir::driver::{LayoutChoice, PackIrOutcome, PackIrRun, run_pack_ir};
use context_bundler_core::pack_ir::sidecar::{BaseSidecar, OracleSidecar};
use context_bundler_core::pack_ir::{PackIrOptions, PackIrPlan, plan_pack_ir};
use context_ir::schema::CbirUnitItem;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn plan(root: &Path) -> PackIrPlan {
    let cache = TempDir::new().unwrap();
    plan_pack_ir(&PackIrOptions {
        target_path: root.to_path_buf(),
        cache_dir: Some(cache.path().to_path_buf()),
        ..Default::default()
    })
    .unwrap()
}

fn module<'a>(p: &'a PackIrPlan, rel: &str) -> &'a context_ir::schema::CbirModule {
    p.bundle
        .modules
        .iter()
        .find(|m| m.rel_path == rel)
        .unwrap_or_else(|| panic!("module {rel} missing"))
}

const MANIFEST: &str = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

/// Regression: bare-name fallback edges (`Vec::new()`, `.len()`) once collapsed unrelated modules into one SCC.
#[test]
fn std_method_names_do_not_create_false_sccs_or_flatten_layers() {
    let d = TempDir::new().unwrap();
    write(d.path(), "Cargo.toml", MANIFEST);
    write(
        d.path(),
        "src/lib.rs",
        "pub mod a;\npub mod b;\npub mod c;\n",
    );
    write(
        d.path(),
        "src/a.rs",
        "pub struct A { pub v: Vec<u8> }\nimpl A {\n    pub fn new() -> Self {\n        let mut v = Vec::new();\n        v.push(1);\n        v.push(2);\n        v.push(3);\n        A { v }\n    }\n    pub fn len(&self) -> usize {\n        let n = self.v.len();\n        n + 0\n    }\n}\n",
    );
    write(
        d.path(),
        "src/b.rs",
        "use crate::a::A;\npub struct B { pub a: A }\nimpl B {\n    pub fn new() -> Self {\n        let a = A::new();\n        let mut order = Vec::new();\n        order.push(a.len());\n        B { a }\n    }\n    pub fn len(&self) -> usize {\n        let l = self.a.len();\n        l + 1\n    }\n}\n",
    );
    write(
        d.path(),
        "src/c.rs",
        "use crate::b::B;\npub fn total() -> usize {\n    let b = B::new();\n    let mut acc = Vec::new();\n    acc.push(b.len());\n    acc.len() + b.len()\n}\n",
    );
    let p = plan(d.path());
    for m in &p.bundle.modules {
        assert_eq!(
            m.scc_id, "none",
            "{} must not be in a false SCC",
            m.rel_path
        );
    }
    let layer = |r: &str| module(&p, r).kahn_layer;
    assert!(
        layer("src/a.rs") < layer("src/b.rs") && layer("src/b.rs") < layer("src/c.rs"),
        "layers must be strictly ordered"
    );
}

/// Regression: BLU `calls` must only contain resolvable callees (no cross-module bare-name binding).
#[test]
fn blu_callees_are_precise() {
    let d = TempDir::new().unwrap();
    write(d.path(), "Cargo.toml", MANIFEST);
    write(d.path(), "src/lib.rs", "pub mod sum;\npub mod parse;\n");
    write(
        d.path(),
        "src/sum.rs",
        "pub fn crc(data: &[u8]) -> u16 {\n    let mut acc: u16 = 0xFFFF;\n    for b in data {\n        acc ^= (*b as u16) << 8;\n        acc = acc.rotate_left(1);\n    }\n    acc\n}\npub struct Bag { pub items: Vec<u8> }\nimpl Bag {\n    pub fn new() -> Self {\n        let items = Vec::new();\n        let more = items.len();\n        let _ = more;\n        Bag { items }\n    }\n    pub fn len(&self) -> usize {\n        let n = self.items.len();\n        n\n    }\n}\n",
    );
    write(
        d.path(),
        "src/parse.rs",
        "use crate::sum::crc;\npub fn parse(line: &str) -> Result<u16, String> {\n    let trimmed = line.trim();\n    let parts: Vec<&str> = trimmed.split('|').collect();\n    if parts.len() != 2 {\n        return Err(format!(\"bad field count {}\", parts.len()));\n    }\n    let c = crc(parts[0].as_bytes());\n    Ok(c)\n}\n",
    );
    let p = plan(d.path());
    let parse = module(&p, "src/parse.rs");
    let blu = parse
        .units
        .iter()
        .find_map(|u| {
            if let CbirUnitItem::Blu(b) = u {
                Some(b)
            } else {
                None
            }
        })
        .expect("parse is a BLU");
    let sum = module(&p, "src/sum.rs");
    let crc_uid = sum
        .units
        .iter()
        .find(|u| u.symbol().ends_with("::crc"))
        .unwrap()
        .uid()
        .clone();
    assert_eq!(
        blu.calls,
        vec![crc_uid],
        "only `crc` is a resolvable callee, not Vec::len or Bag::new"
    );
}

/// Regression: `//!` module docs survive the round trip and never create dependency edges.
#[test]
fn inner_doc_comments_are_preserved_and_never_count_as_imports() {
    let d = TempDir::new().unwrap();
    write(d.path(), "Cargo.toml", MANIFEST);
    write(d.path(), "src/lib.rs", "pub mod alpha;\npub mod beta;\n");
    write(
        d.path(),
        "src/alpha.rs",
        "//! Mentions beta only in prose.\n\npub fn one() -> u32 {\n    let a = 1;\n    let b = a + 1;\n    let c = b * 2;\n    c - 3\n}\n",
    );
    write(
        d.path(),
        "src/beta.rs",
        "//! Also mentions alpha.\n\npub fn two() -> u32 {\n    let a = 2;\n    let b = a + 1;\n    let c = b * 2;\n    c - 4\n}\n",
    );
    let p = plan(d.path());
    let a = module(&p, "src/alpha.rs");
    assert!(
        a.imports.iter().any(|i| i.starts_with("//! Mentions beta")),
        "inner doc comment must be kept"
    );
    assert_eq!(
        a.kahn_layer,
        module(&p, "src/beta.rs").kahn_layer,
        "prose is not a dependency"
    );
    assert_eq!(a.scc_id, "none");
    assert_eq!(
        context_ir::schema::dependency_imports(&a.imports).count(),
        0
    );
}

/// Section 0.3: Rust `#[test]` functions and `#[cfg(test)]` modules are oracle, never units.
#[test]
fn rust_tests_route_to_the_oracle_and_never_become_units() {
    let d = TempDir::new().unwrap();
    write(d.path(), "Cargo.toml", MANIFEST);
    write(
        d.path(),
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    let s = a + b;\n    let t = s * 1;\n    let u = t + 0;\n    u\n}\n\n#[test]\nfn top_level_test() {\n    assert_eq!(add(1, 2), 3);\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn nested() {\n        assert_eq!(add(2, 2), 4);\n    }\n}\n",
    );
    let p = plan(d.path());
    let m = module(&p, "src/lib.rs");
    assert!(
        m.units
            .iter()
            .all(|u| !u.symbol().contains("top_level_test") && !u.symbol().contains("nested"))
    );
    let frags: Vec<_> = p
        .bundle
        .oracle
        .test_files
        .iter()
        .filter(|f| f.kind == "fragment" && f.append_to == "src/lib.rs")
        .collect();
    assert!(!frags.is_empty());
    let all: String = p
        .oracle_files
        .iter()
        .map(|(_, t)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(all.contains("top_level_test") && all.contains("fn nested"));
}

/// Section 0.3: `src/bin/*.rs` importing the crate by its own name depends on the library modules.
#[test]
fn binary_targets_that_import_their_own_crate_depend_on_it() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "Cargo.toml",
        &format!("{MANIFEST}\n[lib]\npath = \"src/lib.rs\"\n"),
    );
    write(d.path(), "src/lib.rs", "pub mod engine;\n");
    write(
        d.path(),
        "src/engine.rs",
        "pub fn run(n: u32) -> u32 {\n    let a = n + 1;\n    let b = a * 2;\n    let c = b - 3;\n    c + n\n}\n",
    );
    write(
        d.path(),
        "src/bin/tool.rs",
        "use demo::engine::run;\n\nfn main() {\n    let r = run(4);\n    println!(\"{}\", r);\n}\n",
    );
    let p = plan(d.path());
    assert!(module(&p, "src/bin/tool.rs").kahn_layer > module(&p, "src/engine.rs").kahn_layer);
}

/// Section 0.3 / M2: secrets never enter the IR, the sidecars or prompts; every admitted file restores byte-exactly.
#[tokio::test]
async fn secrets_are_excluded_fail_closed_and_every_admitted_file_restores_byte_exactly() {
    let d = TempDir::new().unwrap();
    write(d.path(), "Cargo.toml", MANIFEST);
    write(
        d.path(),
        "src/lib.rs",
        "pub fn id(x: u32) -> u32 {\n    let a = x;\n    let b = a + 0;\n    let c = b * 1;\n    c\n}\n",
    );
    write(
        d.path(),
        ".env",
        "DEEPSEEK_API_KEY=sk-live-0123456789abcdef0123456789abcdef\n",
    );
    write(
        d.path(),
        "certs/server.pem",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
    );
    write(d.path(), "assets/logo.bin", "\u{1}\u{2}\u{3}binary-ish");
    let out = TempDir::new().unwrap();
    let run = base_run(d.path(), out.path(), true, None);
    let o = run_pack_ir(run).await.unwrap();
    let ir = std::fs::read_to_string(out.path().join("p.cbir.md")).unwrap();
    let side = std::fs::read(out.path().join("p.cbir-base")).unwrap();
    let base = BaseSidecar::open(&out.path().join("p.cbir-base")).unwrap();
    let idx = base.file_index();
    assert!(
        !idx.keys()
            .any(|k| k.ends_with(".env") || k.ends_with(".pem")),
        "secret paths must not be admitted: {idx:?}"
    );
    for rel in idx.keys() {
        let got = base.restore_file(rel).unwrap().expect("restorable");
        assert_eq!(
            got,
            std::fs::read(d.path().join(rel)).unwrap(),
            "{rel} must be byte-exact"
        );
    }
    assert!(
        !ir.contains("sk-live-0123456789")
            && !String::from_utf8_lossy(&side).contains("sk-live-0123456789")
    );
    assert!(!ir.contains("PRIVATE KEY"));
    assert!(
        o.plan
            .bundle
            .assets
            .iter()
            .all(|a| !a.rel_path.ends_with(".pem"))
    );
    // oracle sidecar verifies against the 0x0B lock
    let oc = OracleSidecar::read(&out.path().join("p.cbir.oracle")).unwrap();
    assert_eq!(oc.files.len(), o.plan.bundle.oracle.test_files.len());
}

fn base_run(
    root: &Path,
    out: &Path,
    no_llm: bool,
    provider: Option<Arc<dyn context_bundler_core::llm::providers::LlmProvider>>,
) -> PackIrRun {
    PackIrRun {
        opts: PackIrOptions {
            target_path: root.to_path_buf(),
            cache_dir: Some(out.join("cache")),
            ..Default::default()
        },
        out: out.join("p.cbir.md"),
        layout: LayoutChoice::Single,
        with_base: Some(out.join("p.cbir-base")),
        oracle_out: Some(out.join("p.cbir.oracle")),
        embed_base: false,
        embed_oracle: false,
        shard_threshold_tokens: None,
        no_llm,
        dry_run: false,
        provider,
        model_id: "mock".into(),
        encoder: EncoderConfig::for_provider(ProviderKind::Custom, 1.0, 2),
        dev: None,
        blu_cache_path: Some(out.join("blu.redb")),
    }
}

struct EncoderMock {
    calls: Arc<AtomicUsize>,
    good: bool,
}

impl Respond for EncoderMock {
    fn respond(&self, _r: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let logic = if self.good {
            "Accumulates the running value across the inputs, applies the one thousand cap constant 1000 and returns the clamped total to the caller."
        } else {
            "x"
        };
        let spec = serde_json::json!({"preconditions": [], "postconditions": ["returns a bounded total"], "errors_panics": [], "state_mutations": [], "constants_used": ["1000"], "logic": logic});
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{"message": {"content": spec.to_string()}}],
            "usage": {"prompt_tokens": 300, "completion_tokens": 60}
        }))
    }
}

fn encoder_repo(root: &Path) {
    write(root, "Cargo.toml", MANIFEST);
    write(
        root,
        "src/lib.rs",
        "pub fn cap(values: &[i32]) -> i32 {\n    let mut total = 0;\n    for v in values {\n        total += *v;\n    }\n    if total > 1000 {\n        return 1000;\n    }\n    total\n}\n",
    );
}

async fn encode(root: &Path, out: &Path, good: bool, calls: Arc<AtomicUsize>) -> PackIrOutcome {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(EncoderMock { calls, good })
        .mount(&server)
        .await;
    let p = build_provider(
        "custom",
        Some("mock".into()),
        Some(server.uri()),
        None,
        Some("k"),
        None,
        30,
    )
    .unwrap();
    let r = run_pack_ir(base_run(root, out, false, Some(p)))
        .await
        .unwrap();
    drop(server);
    r
}

#[tokio::test]
async fn encoder_distills_each_blu_once_and_the_warm_cache_makes_zero_calls() {
    let d = TempDir::new().unwrap();
    encoder_repo(d.path());
    let out = TempDir::new().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let first = encode(d.path(), out.path(), true, calls.clone()).await;
    let rep = first.report.unwrap();
    assert_eq!(rep.distilled, 1);
    assert_eq!(rep.llm_calls, 1);
    assert_eq!(rep.fallback_verbatim, 0);
    let n = calls.load(Ordering::SeqCst);
    let second = encode(d.path(), out.path(), true, calls.clone()).await;
    let rep2 = second.report.unwrap();
    assert_eq!(
        rep2.llm_calls, 0,
        "100% cache hit on an unchanged repository"
    );
    assert_eq!(rep2.cache_hits, 1);
    assert_eq!(calls.load(Ordering::SeqCst), n);
}

#[tokio::test]
async fn failed_self_check_retries_once_then_falls_back_to_verbatim_without_losing_the_body() {
    let d = TempDir::new().unwrap();
    encoder_repo(d.path());
    let out = TempDir::new().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let o = encode(d.path(), out.path(), false, calls.clone()).await;
    let rep = o.report.unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "one request plus exactly one targeted retry"
    );
    assert_eq!(rep.self_check_retries, 1);
    assert_eq!(rep.fallback_verbatim, 1);
    assert_eq!(rep.fallback_reasons.len(), 1);
    let ir = std::fs::read_to_string(out.path().join("p.cbir.md")).unwrap();
    assert!(
        ir.contains("total += *v;"),
        "the verbatim fallback keeps the exact original body"
    );
}

#[tokio::test]
async fn dry_run_projects_cost_with_zero_http_calls() {
    let d = TempDir::new().unwrap();
    encoder_repo(d.path());
    let out = TempDir::new().unwrap();
    let mut run = base_run(d.path(), out.path(), false, None);
    run.dry_run = true;
    let o = run_pack_ir(run).await.unwrap();
    let e = o.estimate.unwrap();
    assert_eq!(e.to_distill, 1);
    assert!(e.prompt_tokens > 0);
    assert!(
        !out.path().join("p.cbir.md").exists(),
        "a dry run writes nothing"
    );
}

/// M1 acceptance: a seven-language repository packs offline into a bundle that passes IR validation.
#[tokio::test]
async fn seven_language_repository_packs_offline_and_validates() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "rs/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    let s = a + b;\n    let t = s * 2;\n    let u = t - s;\n    let v = u + s;\n    let w = v - t;\n    let x = w * 3;\n    x + u\n}\n",
    );
    write(
        d.path(),
        "py/mod.py",
        "import os\n\n\ndef add(a, b):\n    s = a + b\n    t = s * 2\n    u = t - s\n    v = u + s\n    w = v - t\n    x = w * 3\n    return x + u\n",
    );
    write(
        d.path(),
        "ts/mod.ts",
        "export function add(a: number, b: number): number {\n  const s = a + b;\n  const t = s * 2;\n  const u = t - s;\n  const v = u + s;\n  const w = v - t;\n  const x = w * 3;\n  return x + u;\n}\n",
    );
    write(
        d.path(),
        "js/mod.js",
        "function add(a, b) {\n  const s = a + b;\n  const t = s * 2;\n  const u = t - s;\n  const v = u + s;\n  const w = v - t;\n  const x = w * 3;\n  return x + u;\n}\nmodule.exports = { add };\n",
    );
    write(
        d.path(),
        "go/main.go",
        "package main\n\nfunc Add(a int, b int) int {\n\ts := a + b\n\tt := s * 2\n\tu := t - s\n\tv := u + s\n\tw := v - t\n\tx := w * 3\n\treturn x + u\n}\n\nfunc main() {}\n",
    );
    write(
        d.path(),
        "c/add.c",
        "#include <stdio.h>\n\nint add(int a, int b) {\n    int s = a + b;\n    int t = s * 2;\n    int u = t - s;\n    int v = u + s;\n    int w = v - t;\n    int x = w * 3;\n    return x + u;\n}\n",
    );
    write(
        d.path(),
        "cpp/add.cpp",
        "#include <string>\n\nint add(int a, int b) {\n    int s = a + b;\n    int t = s * 2;\n    int u = t - s;\n    int v = u + s;\n    int w = v - t;\n    int x = w * 3;\n    return x + u;\n}\n",
    );
    let p = plan(d.path());
    let rep = context_ir::validate_bundle(&p.bundle);
    assert!(
        rep.errors.is_empty(),
        "bundle must validate: {:?}",
        rep.errors
    );
    for m in &p.bundle.modules {
        assert!(
            !m.units.is_empty(),
            "{} yielded no units (whole-file fallback means the parser failed)",
            m.rel_path
        );
    }
    let blu_langs: std::collections::BTreeSet<String> = p
        .bundle
        .modules
        .iter()
        .filter(|m| m.units.iter().any(|u| !u.is_verbatim()))
        .map(|m| m.language.to_ascii_lowercase())
        .collect();
    for l in [
        "rust",
        "python",
        "typescript",
        "javascript",
        "go",
        "c",
        "cpp",
    ] {
        assert!(blu_langs.contains(l), "{l} must yield a BLU: {blu_langs:?}");
    }
}

/// Regression: redacting host paths must keep the delimiters around them; a stripped opening quote used to
/// corrupt the syntax and push whole files into the lossless-but-useless whole-file fallback.
#[test]
fn host_path_redaction_never_breaks_source_syntax() {
    let d = TempDir::new().unwrap();
    write(d.path(), "Cargo.toml", MANIFEST);
    write(
        d.path(),
        "src/lib.rs",
        "pub fn probe(p: &str) -> bool {\n    let a = p.contains(r\"C:\\Users\\alice\\project\\main.rs\");\n    let b = p.contains(\"/home/bob/repo/lib.rs\");\n    let c = p.contains(\"file:///Users/alice/foo\");\n    a || b || c\n}\n",
    );
    let p = plan(d.path());
    let m = module(&p, "src/lib.rs");
    assert!(
        m.types_verbatim.trim().is_empty(),
        "whole-file fallback means the redaction broke the syntax:\n{}",
        m.types_verbatim
    );
    let code = match &m.units[0] {
        CbirUnitItem::Verbatim(v) => v.raw_code.clone(),
        CbirUnitItem::Blu(b) => b.logic.clone(),
    };
    assert!(
        !code.contains("alice") && !code.contains("/home/bob"),
        "{code}"
    );
    assert!(
        code.contains("r\"<REDACTED_HOST_PATH>\"") || code.contains("\"<REDACTED_HOST_PATH>\""),
        "{code}"
    );
}
