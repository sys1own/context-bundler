use context_bundler_core::firewall::FirewallReport;
use context_bundler_core::hin::analytics::analyze_graph;
use context_bundler_core::hin::build_code_hin;
use context_bundler_core::hin::leiden::partition_leiden_cpm;
use context_bundler_core::packer::render::{OutputFormat, RenderInputMetadata, render_bundle};
use context_bundler_core::packer::{FidelityLevel, count_tokens, render_file_block};
use context_bundler_core::uast::parse_file_uast;

#[test]
fn rust_inner_module_doc_comment_does_not_leak_bang_into_struct_doc() {
    let src = "//! Core dual-number engine.\n//! Handles forward-mode AD.\n\npub struct DualNum { pub val: f64 }\nimpl DualNum { pub fn new(v: f64) -> Self { Self { val: v } } }\n#[test]\nfn test_dual() {}\n";
    let uast = parse_file_uast("src/gum.rs", src.len() as u64, src);
    assert!(uast.module_docstring.contains("Core dual-number engine"));
    let dual = uast.symbols.iter().find(|s| s.name == "DualNum").unwrap();
    assert!(!dual.docstring.starts_with('!'));

    let block = render_file_block(&uast, FidelityLevel::InterfaceAndDocs);
    assert!(
        !block.contains("impl:DualNum"),
        "synthetic impl container should not clutter rendered output"
    );
    // Exported production struct must appear before #[test] function
    let pos_dual = block.find("DualNum").unwrap();
    let pos_test = block.find("test_dual").unwrap_or(usize::MAX);
    assert!(pos_dual < pos_test);
}

#[test]
fn json_format_strictly_obeys_token_budget_and_stays_valid_json() {
    let mut uasts = Vec::new();
    for i in 0..40 {
        let code = format!(
            "/// Module {i} handles critical data flow.\npub fn handler_{i}(x: i32) -> i32 {{ x + {i} }}\n"
        );
        uasts.push(parse_file_uast(
            &format!("src/m_{i:02}.rs"),
            code.len() as u64,
            &code,
        ));
    }
    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);
    let clusters = partition_leiden_cpm(&hin, &uasts, &analytics);
    let meta = RenderInputMetadata {
        repo_name: "json-budget-test".into(),
        repo_merkle_blake3: "a".repeat(64),
        graph_blake3: hin.graph_blake3.clone(),
        manifest_blake3: "b".repeat(64),
        budget_tokens: 2_500,
        mode: "deterministic".into(),
        focus: vec![],
        diff_ref: String::new(),
    };
    let rendered = render_bundle(
        &meta,
        &uasts,
        &hin,
        &analytics,
        &clusters,
        &FirewallReport::default(),
        None,
        OutputFormat::Json,
    )
    .unwrap();

    assert!(
        rendered.output_tokens <= 2_500,
        "JSON output {} exceeded budget 2500",
        rendered.output_tokens
    );
    let parsed: serde_json::Value = serde_json::from_str(&rendered.content).unwrap();
    assert_eq!(parsed["metadata"]["repo_name"], "json-budget-test");
    assert_eq!(count_tokens(&rendered.content), rendered.output_tokens);
}

#[test]
fn ci_yaml_does_not_outrank_production_code_and_tests_do_not_form_prod_scc() {
    let fixtures = [
        (
            ".github/workflows/ci.yml",
            "jobs:\n  test:\n    steps:\n      - run: cargo test\n",
        ),
        ("src/main.rs", "mod core;\npub fn main() { core::run(); }\n"),
        ("src/core.rs", "pub fn run() -> i32 { 1 }\n"),
        (
            "tests/core_test.rs",
            "use crate::core::run;\nfn test_run() { run(); }\n",
        ),
    ];
    let uasts: Vec<_> = fixtures
        .iter()
        .map(|(p, c)| parse_file_uast(p, c.len() as u64, c))
        .collect();
    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);

    assert!(analytics.scc_cycles.is_empty());
    let main_score = analytics.file_scores["src/main.rs"].centrality;
    let ci_score = analytics.file_scores[".github/workflows/ci.yml"].centrality;
    assert!(
        main_score > ci_score,
        "production entrypoint ({main_score}) should outrank CI yaml ({ci_score})"
    );
}

#[test]
fn micro_clusters_in_same_directory_coalesce() {
    let mut uasts = Vec::new();
    for i in 0..10 {
        let code = format!("// Small standalone file {i}\npub const K_{i}: i32 = {i};\n");
        uasts.push(parse_file_uast(
            &format!("docs/note_{i}.rs"),
            code.len() as u64,
            &code,
        ));
    }
    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);
    let clusters = partition_leiden_cpm(&hin, &uasts, &analytics);
    assert!(
        clusters.len() <= 2,
        "expected small same-dir files to coalesce, got {} clusters",
        clusters.len()
    );
}
