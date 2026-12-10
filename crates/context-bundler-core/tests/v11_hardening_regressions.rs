use std::sync::Arc;

use context_bundler_core::firewall::FirewallReport;
use context_bundler_core::hin::HinEdgeKind;
use context_bundler_core::hin::analytics::analyze_graph;
use context_bundler_core::hin::build_code_hin;
use context_bundler_core::hin::leiden::partition_leiden_cpm;
use context_bundler_core::llm::distill::{DistillOptions, distill_repository};
use context_bundler_core::llm::providers::{HttpLlmProvider, ProviderKind};
use context_bundler_core::packer::render::{
    LlmSemanticBundle, OutputFormat, RenderInputMetadata, render_bundle,
};
use context_bundler_core::packer::{FidelityLevel, render_file_block};
use context_bundler_core::pipeline::{BundleOptions, analyze_repository};
use context_bundler_core::uast::{FileRole, LanguageId, parse_file_uast};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn fix1_mckp_budget_floor_and_no_starvation_on_400_file_repo() {
    let mut uasts = Vec::new();
    // 250 production files, 100 test files, 50 doc files
    for i in 0..250 {
        let pkg = format!("pkg_{:02}", i / 10);
        let code = format!(
            "/// Core service module {i}.\npub fn service_{i}(x: i32) -> i32 {{ x + {i} }}\n"
        );
        uasts.push(parse_file_uast(
            &format!("src/{pkg}/mod_{i:03}.rs"),
            code.len() as u64,
            &code,
        ));
    }
    for i in 0..100 {
        let code = format!("def test_case_{i}():\n    assert True\n");
        uasts.push(parse_file_uast(
            &format!("tests/test_{i:03}.py"),
            code.len() as u64,
            &code,
        ));
    }
    for i in 0..50 {
        let md = format!("# Doc Section {i}\nDetailed documentation paragraph.\n");
        uasts.push(parse_file_uast(
            &format!("docs/doc_{i:03}.md"),
            md.len() as u64,
            &md,
        ));
    }

    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);
    let clusters = partition_leiden_cpm(&hin, &uasts, &analytics);

    // Simulate a large set of LLM cluster cards that previously starved MCKP to 0 files
    let fake_cards: Vec<serde_json::Value> = clusters
        .iter()
        .map(|c| {
            serde_json::json!({
                "cluster_id": c.cluster_id,
                "title": format!("Cluster {}", c.dominant_dir),
                "purpose": "Detailed multi-sentence architectural summary explaining core mechanisms, state transitions, and contracts across all member files in this subsystem.",
                "public_contracts_and_invariants": [
                    {"rule": "Must preserve deterministic ordering", "tier": "HARD_INVARIANT", "anchor_symbol": c.files[0]}
                ]
            })
        })
        .collect();
    let llm_bundle = LlmSemanticBundle {
        model_id: "deepseek-chat".into(),
        spine_json: Some(serde_json::json!({
            "repo_summary": "400-file synthetic polyglot workspace.",
            "architectural_layers": ["Layer 0..2"],
            "critical_data_flows": ["service_000 -> service_001"],
            "cross_boundary_contracts": [],
            "system_wide_invariants": ["Strict budget floor"],
            "top_modification_traps": []
        })),
        cluster_cards: fake_cards,
        grounding_fidelity_score: 0.98,
        emitted_anchor_purity: 1.0,
        pruned_references: 0,
        clusters_cache_hit: 0,
        clusters_llm_distilled: clusters.len(),
        clusters_fallback_deterministic: 0,
    };

    for budget in [4_000usize, 16_000, 24_000] {
        let meta = RenderInputMetadata {
            repo_name: "scale-400".into(),
            repo_merkle_blake3: "a".repeat(64),
            graph_blake3: hin.graph_blake3.clone(),
            manifest_blake3: "b".repeat(64),
            budget_tokens: budget,
            mode: "llm".into(),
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
            Some(&llm_bundle),
            OutputFormat::Md,
        )
        .unwrap();

        assert!(rendered.output_tokens <= budget);
        assert!(
            rendered.files_included >= 5,
            "MCKP starved at budget={budget}: only {} files included",
            rendered.files_included
        );
        assert!(
            rendered
                .content
                .contains("## MCKP-Packed Structural Module Map")
        );
        assert!(
            rendered
                .content
                .contains("LLM-DISTILLED | MODEL: deepseek-chat")
        );
    }
}

#[test]
fn fix2_cohesive_clustering_and_role_partitioning_excludes_tests_docs() {
    let mut uasts = Vec::new();
    for i in 0..30 {
        let pkg = format!("sub_{}", i / 6);
        let code = format!("pub fn op_{i}(x: i32) -> i32 {{ x + {i} }}\n");
        uasts.push(parse_file_uast(
            &format!("src/{pkg}/f_{i}.rs"),
            code.len() as u64,
            &code,
        ));
    }
    uasts.push(parse_file_uast(
        "README.md",
        30,
        "# MyRepo\nA concise tool.\n",
    ));
    uasts.push(parse_file_uast("paper/main.tex", 30, "\\section{Intro}\n"));
    uasts.push(parse_file_uast(
        "tests/test_ops.py",
        30,
        "def test_op():\n    assert True\n",
    ));

    assert_eq!(
        uasts
            .iter()
            .find(|f| f.rel_path == "README.md")
            .unwrap()
            .language,
        LanguageId::Markdown
    );
    assert_eq!(
        uasts
            .iter()
            .find(|f| f.rel_path == "paper/main.tex")
            .unwrap()
            .language,
        LanguageId::LaTeX
    );
    assert_eq!(
        uasts
            .iter()
            .find(|f| f.rel_path == "tests/test_ops.py")
            .unwrap()
            .role,
        FileRole::Test
    );

    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);
    let clusters = partition_leiden_cpm(&hin, &uasts, &analytics);

    // Cohesive clustering: 30 small files across 5 dirs should collapse into <= 8 clusters
    assert!(
        clusters.len() <= 8,
        "expected cohesive clustering, got {} clusters",
        clusters.len()
    );
    // Zero test/doc files in Leiden clusters
    for c in &clusters {
        assert!(
            !c.files
                .iter()
                .any(|f| f.starts_with("tests/") || f.ends_with(".md") || f.ends_with(".tex"))
        );
    }

    // Kahn layers in rendered Markdown must NOT contain tests/ files
    let meta = RenderInputMetadata {
        repo_name: "role-test".into(),
        repo_merkle_blake3: "a".repeat(64),
        graph_blake3: hin.graph_blake3.clone(),
        manifest_blake3: "b".repeat(64),
        budget_tokens: 16_000,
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
        OutputFormat::Md,
    )
    .unwrap();
    let kahn_start = rendered
        .content
        .find("## Kahn Architectural Layers")
        .unwrap();
    let kahn_end = rendered.content[kahn_start + 1..]
        .find("\n## ")
        .map_or(rendered.content.len(), |i| kahn_start + 1 + i);
    let kahn_block = &rendered.content[kahn_start..kahn_end];
    assert!(!kahn_block.contains("tests/test_ops.py"));
    assert!(
        rendered
            .content
            .contains("## Test & Documentation Footprint")
    );
}

#[test]
fn fix4_unidirectional_ffi_zero_false_scc_and_rust_crate_self_imports() {
    let fixtures = [
        (
            "crates/warp-audit/Cargo.toml",
            "[package]\nname = \"warp-audit\"\nversion = \"0.1.0\"\n",
        ),
        (
            "crates/warp-audit/src/lib.rs",
            "#[pyfunction]\npub fn seal_kernel(x: i32) -> i32 { helper_py_name(x) }\nfn helper_py_name(x: i32) -> i32 { x }\n",
        ),
        (
            "crates/warp-audit/src/main.rs",
            "use warp_audit::seal_kernel;\nfn main() { let _ = seal_kernel(1); }\n",
        ),
        (
            "python/app.py",
            "def run_app():\n    return seal_kernel(42)\ndef unique_py_only():\n    return 0\n",
        ),
    ];
    let uasts: Vec<_> = fixtures
        .iter()
        .map(|(p, c)| parse_file_uast(p, c.len() as u64, c))
        .collect();
    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);

    // Zero false Python<->Rust SCC cycles
    assert!(
        analytics.scc_cycles.is_empty(),
        "unexpected SCC cycles: {:?}",
        analytics.scc_cycles
    );

    // crates/warp-audit/src/main.rs MUST sit at a strictly higher Kahn layer than src/lib.rs
    let lib_layer = analytics.file_scores["crates/warp-audit/src/lib.rs"].kahn_layer;
    let main_layer = analytics.file_scores["crates/warp-audit/src/main.rs"].kahn_layer;
    assert!(
        main_layer > lib_layer,
        "expected main.rs (L{main_layer}) > lib.rs (L{lib_layer})"
    );
}

#[test]
fn fix5_protocol_stratified_contracts_html_script_linker_and_ffi_dedup() {
    let mut fixtures: Vec<(String, String)> = vec![
        (
            "backend/router.py".into(),
            "router = APIRouter(prefix='/api/v1')\n@router.get('/status')\ndef get_status():\n    return {}\n@router.get('/stream')\ndef stream_events() -> EventSourceResponse:\n    return None\n".into(),
        ),
        (
            "static/index.html".into(),
            "<html><body><script>\nfetch('/api/v1/status');\nconst es = new EventSource('/api/v1/stream');\n</script></body></html>\n".into(),
        ),
        // Duplicate PyO3 symbol in submodule and lib.rs -> should deduplicate to submodule
        (
            "native/src/hin_arena.rs".into(),
            "#[pyclass]\npub struct PyHinEngine {}\n".into(),
        ),
        (
            "native/src/lib.rs".into(),
            "#[pyclass]\npub struct PyHinEngine {}\n".into(),
        ),
    ];
    // Add 25 more FFI exports so a flat 25-row cap would have starved HTTP/SSE
    for i in 0..25 {
        fixtures.push((
            format!("native/src/ffi_{i:02}.rs"),
            format!("#[pyfunction]\npub fn ffi_fn_{i:02}() -> i32 {{ {i} }}\n"),
        ));
    }

    let uasts: Vec<_> = fixtures
        .iter()
        .map(|(p, c)| parse_file_uast(p, c.len() as u64, c))
        .collect();
    let hin = build_code_hin(&uasts);
    let analytics = analyze_graph(&hin, &uasts, &[]);
    let clusters = partition_leiden_cpm(&hin, &uasts, &analytics);

    // Check FFI deduplication preferred hin_arena.rs over lib.rs
    let py_hin_edges: Vec<_> = hin
        .cross_boundary_edges()
        .into_iter()
        .filter(|e| e.kind == HinEdgeKind::FfiBridge && e.src.contains("PyHinEngine"))
        .collect();
    assert_eq!(py_hin_edges.len(), 1);
    assert!(py_hin_edges[0].dst.contains("hin_arena.rs"));

    let meta = RenderInputMetadata {
        repo_name: "stratified-test".into(),
        repo_merkle_blake3: "a".repeat(64),
        graph_blake3: hin.graph_blake3.clone(),
        manifest_blake3: "b".repeat(64),
        budget_tokens: 24_000,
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
        OutputFormat::Md,
    )
    .unwrap();

    // Both HTTP/SSE (from HTML <script>) AND FFI MUST appear in the Cross-Boundary table!
    assert!(rendered.content.contains("HttpApiBridge"));
    assert!(rendered.content.contains("SseEventBridge"));
    assert!(rendered.content.contains("FfiBridge"));
    assert!(rendered.content.contains("static/index.html"));
}

#[test]
fn fix6_rust_pymethods_python_closures_const_cap_and_numbered_collapse() {
    let rust_src = r#"
pub const C1: u32 = 1;
pub const C2: u32 = 2;
pub const C3: u32 = 3;
pub const C4: u32 = 4;
pub const C5: u32 = 5;
pub const C6: u32 = 6;

#[pyclass]
pub struct FlightDynamicsEngine { pub mass: f64 }

#[pymethods]
impl FlightDynamicsEngine {
    #[new]
    fn new(mass: f64) -> Self { Self { mass } }
    fn propagate_step(&mut self, dt: f64) -> f64 { self.mass * dt }
}

pub fn run_all_gates() -> bool { true }
pub fn ext_01() {}
pub fn ext_02() {}
pub fn ext_03() {}
pub fn ext_04() {}
pub fn ext_05() {}
pub fn ext_06() {}

#[cfg(test)]
mod tests {
    #[test]
    fn test_internal_only() {}
}
"#;
    let rust_uast = parse_file_uast("src/flight.rs", rust_src.len() as u64, rust_src);
    assert!(
        rust_uast
            .symbols
            .iter()
            .any(|s| s.qualname == "FlightDynamicsEngine.propagate_step" && s.is_exported)
    );

    let block = render_file_block(&rust_uast, FidelityLevel::SignatureOnly);
    assert!(block.contains("FlightDynamicsEngine.propagate_step"));
    assert!(block.contains("run_all_gates"));
    assert!(block.contains("ext_01..ext_06"));
    assert!(!block.contains("test_internal_only"));
    // Constants capped at 3 when non-const symbols exist
    assert!(!block.contains("C5"));

    // Python nested closures suppressed while top-level functions preserved
    let py_src = "def _legacy_main():\n    def inner_check():\n        return True\n    return inner_check()\n\nasync def run_pipeline(x: int) -> int:\n    return x\n";
    let py_uast = parse_file_uast("python/cli.py", py_src.len() as u64, py_src);
    assert!(py_uast.symbols.iter().any(|s| s.name == "run_pipeline"));
    assert!(!py_uast.symbols.iter().any(|s| s.name == "inner_check"));
}

#[tokio::test]
async fn fix3_and_fix7_pass2_spine_provenance_rich_fallback_invariants_and_firewall_diag() {
    let server = MockServer::start().await;
    // Return invalid JSON on Pass-1 to force deterministic fallback, and valid JSON on Pass-2
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{ "message": { "content": "not json at all" } }],
            "usage": { "prompt_tokens": 20, "completion_tokens": 5 }
        })))
        .mount(&server)
        .await;

    let dir = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/engine.rs"),
        "//! Core verification engine.\n// INVARIANT: Never bypass gate validation.\npub fn verify_gate(x: u32) -> bool { x > 0 }\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join(".env"),
        "SECRET=sk-1234567890abcdef1234567890\n",
    )
    .unwrap();

    let opts = BundleOptions {
        target_path: dir.path().to_path_buf(),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        budget_tokens: 16_000,
        ..Default::default()
    };
    let (snap, mut cache) = analyze_repository(&opts).unwrap();
    let prov = Arc::new(
        HttpLlmProvider::new(
            ProviderKind::Custom,
            Some("mock-model".into()),
            Some(server.uri()),
            String::new(),
            15,
        )
        .unwrap(),
    );
    let d_opts = DistillOptions {
        max_retries: 0,
        base_backoff_ms: 5,
        ..Default::default()
    };
    let (llm_bundle, _) = distill_repository(&snap, &mut cache, prov, &d_opts)
        .await
        .unwrap();

    let meta = RenderInputMetadata {
        repo_name: snap.repo_name.clone(),
        repo_merkle_blake3: snap.repo_merkle_blake3.clone(),
        graph_blake3: snap.hin.graph_blake3.clone(),
        manifest_blake3: "c".repeat(64),
        budget_tokens: 16_000,
        mode: "llm".into(),
        focus: vec![],
        diff_ref: String::new(),
    };
    let rendered = render_bundle(
        &meta,
        &snap.files,
        &snap.hin,
        &snap.analytics,
        &snap.clusters,
        &snap.firewall,
        Some(&llm_bundle),
        OutputFormat::Md,
    )
    .unwrap();

    // Pass-2 ArchitecturalSpine + provenance header ALWAYS present
    assert!(
        rendered
            .content
            .contains("> [LLM-DISTILLED | MODEL: mock-model | GFS_raw:")
    );
    assert!(
        rendered
            .content
            .contains("## Architectural Spine (Pass-2 Synthesis)")
    );
    // Rich deterministic fallback card lists member file paths + symbols (never bare stub!)
    assert!(rendered.content.contains("**Files:** `src/engine.rs`"));
    assert!(rendered.content.contains("verify_gate"));
    assert!(
        !rendered
            .content
            .contains("Deterministic structural summary covering")
    );
    // Extracted Hard Invariants + Firewall & Parse Diagnostics present
    assert!(rendered.content.contains("## Extracted Hard Invariants"));
    assert!(rendered.content.contains("Never bypass gate validation"));
    assert!(rendered.content.contains("## Firewall & Parse Diagnostics"));
    assert!(rendered.content.contains("secrets/env=1"));
}
