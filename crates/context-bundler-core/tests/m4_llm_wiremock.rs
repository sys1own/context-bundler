use std::sync::Arc;

use context_bundler_core::cache::CacheStore;
use context_bundler_core::error::EXIT_DEGRADED_GROUNDING;
use context_bundler_core::llm::distill::{distill_repository, estimate_dry_run, DistillOptions};
use context_bundler_core::llm::providers::{HttpLlmProvider, ProviderKind};
use context_bundler_core::pipeline::{analyze_repository, BundleOptions};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn make_sample_repo() -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(
        dir.path().join("src/auth.rs"),
        "pub fn verify_token(token: &str) -> bool { !token.is_empty() }\n",
    )
    .unwrap();
    dir
}

#[tokio::test]
async fn wiremock_429_backoff_deepseek_u0020_keepalive_and_tier_d_repair() {
    let server = MockServer::start().await;
    let repo = make_sample_repo();
    let cache_dir = TempDir::new().unwrap();

    // 1st request: HTTP 429 rate limit
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(429).set_body_string("rate limited"))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // 2nd request: DeepSeek U+0020 whitespace-only keepalive stall
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{ "message": { "content": "        \n  " } }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 1 }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // 3rd request: Truncated fenced JSON with a hallucinated anchor (tests Tier-D repair + Anchor Pruner!)
    let truncated_card = r#"```json
{
  "cluster_id": "C_src__auth",
  "title": "Auth Module",
  "purpose": "Handles token verification.",
  "core_mechanisms": ["verify_token checks non-empty token"],
  "public_contracts_and_invariants": [
    {"rule": "Token must be non-empty", "tier": "HARD_INVARIANT", "anchor_symbol": "src/auth.rs::verify_token"},
    {"rule": "Hallucinated rule", "tier": "HARD_INVARIANT", "anchor_symbol": "src/ghost.rs::fake"}
  ],
  "state_and_side_effects": [],
  "key_flows": [],
  "modification_risks_and_traps": [],
  "symbol_annotations": [
    {"symbol_id": "src/auth.rs::verify_token", "one_line_role": "Validates auth token"
```"#;

    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{ "message": { "content": truncated_card } }],
            "usage": { "prompt_tokens": 120, "completion_tokens": 85, "prompt_cache_hit_tokens": 40 }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    // 4th request: Pass-2 ArchitecturalSpine
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{
                "message": {
                    "content": serde_json::json!({
                        "repo_summary": "Auth verification service",
                        "architectural_layers": ["Layer 0: src/auth.rs"],
                        "critical_data_flows": ["verify_token"],
                        "cross_boundary_contracts": [],
                        "system_wide_invariants": ["Non-empty tokens required"],
                        "top_modification_traps": []
                    }).to_string()
                }
            }],
            "usage": { "prompt_tokens": 90, "completion_tokens": 60 }
        })))
        .mount(&server)
        .await;

    let opts = BundleOptions {
        target_path: repo.path().to_path_buf(),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..Default::default()
    };
    let (snap, mut cache) = analyze_repository(&opts).unwrap();
    let provider = Arc::new(
        HttpLlmProvider::new(
            ProviderKind::DeepSeek,
            Some("deepseek-chat".into()),
            Some(server.uri()),
            "test-key".into(),
            30,
        )
        .unwrap(),
    );

    let d_opts = DistillOptions {
        max_concurrency: 2,
        strict: false,
        max_retries: 3,
        base_backoff_ms: 10,
        rpm_limit: 60,
    };

    let (bundle, tel) = distill_repository(&snap, &mut cache, provider, &d_opts)
        .await
        .unwrap();

    assert_eq!(bundle.emitted_anchor_purity, 1.0);
    assert_eq!(tel.pruned_references, 1);
    assert_eq!(tel.clusters_llm_distilled, 1);
    assert!(bundle.spine_json.is_some());
}

#[tokio::test]
async fn strict_mode_exits_with_code_4_on_degraded_grounding() {
    let server = MockServer::start().await;
    let repo = make_sample_repo();
    let cache_dir = TempDir::new().unwrap();

    // Return completely hallucinated anchors (GFS_raw = 0.0 -> deterministic fallback -> strict fails with exit 4)
    let bad_card = serde_json::json!({
        "cluster_id": "C_src__auth",
        "title": "Hallucinated",
        "purpose": "Fake",
        "core_mechanisms": [],
        "public_contracts_and_invariants": [
            {"rule": "r1", "tier": "HARD_INVARIANT", "anchor_symbol": "nope::a"},
            {"rule": "r2", "tier": "HARD_INVARIANT", "anchor_symbol": "nope::b"},
            {"rule": "r3", "tier": "HARD_INVARIANT", "anchor_symbol": "nope::c"}
        ],
        "state_and_side_effects": [],
        "key_flows": [],
        "modification_risks_and_traps": [],
        "symbol_annotations": []
    })
    .to_string();

    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{ "message": { "content": bad_card } }],
            "usage": { "prompt_tokens": 50, "completion_tokens": 50 }
        })))
        .mount(&server)
        .await;

    let opts = BundleOptions {
        target_path: repo.path().to_path_buf(),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..Default::default()
    };
    let (snap, mut cache) = analyze_repository(&opts).unwrap();
    let provider = Arc::new(
        HttpLlmProvider::new(
            ProviderKind::Custom,
            Some("local-model".into()),
            Some(server.uri()),
            String::new(), // Localhost keyless bypass!
            30,
        )
        .unwrap(),
    );

    let d_opts = DistillOptions {
        strict: true,
        base_backoff_ms: 10,
        ..Default::default()
    };
    let err = distill_repository(&snap, &mut cache, provider, &d_opts)
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), EXIT_DEGRADED_GROUNDING);
}

#[tokio::test]
async fn dry_run_makes_zero_network_calls() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let repo = make_sample_repo();
    let cache_dir = TempDir::new().unwrap();
    let opts = BundleOptions {
        target_path: repo.path().to_path_buf(),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..Default::default()
    };
    let (snap, _cache) = analyze_repository(&opts).unwrap();
    let store = CacheStore::open(cache_dir.path().join("cache.redb")).unwrap();
    let est = estimate_dry_run(&snap, &store, ProviderKind::DeepSeek, "deepseek-chat");
    assert_eq!(est.clusters_total, 1);
    assert!(est.estimated_prompt_tokens > 0);
    // Drop server -> verifies expect(0) received requests!
}
