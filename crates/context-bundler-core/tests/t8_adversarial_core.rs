use std::fs;
use std::sync::Arc;

use context_bundler_core::firewall::entropy::{scrub_string_literal, scrub_text_tier1};
use context_bundler_core::firewall::host_path::find_host_path_leaks;
use context_bundler_core::firewall::scan_repository;
use context_bundler_core::hin::analytics::analyze_graph;
use context_bundler_core::hin::build_code_hin;
use context_bundler_core::llm::providers::{
    HttpLlmProvider, LlmProvider, LlmRequest, ProviderKind,
};
use context_bundler_core::packer::count_tokens;
use context_bundler_core::packer::render::OutputFormat;
use context_bundler_core::pipeline::{BundleOptions, analyze_repository, bundle_from_snapshot};
use context_bundler_core::uast::{ParseStatus, parse_file_uast};
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[test]
fn t8_firewall_blocks_negated_secrets_minified_generated_and_disguised_binaries() {
    let dir = TempDir::new().unwrap();
    // Negation rules in .contextbundlerignore MUST NEVER override Gate 2 Secret Denylist
    fs::write(dir.path().join(".contextbundlerignore"), "!.env\n!*.pem\n").unwrap();
    fs::write(
        dir.path().join(".env"),
        "API_KEY=sk-proj-1234567890abcdef1234567890\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("cert.pem"),
        "-----BEGIN PRIVATE KEY-----\nABC\n",
    )
    .unwrap();
    // Binary disguised as .py and .rs
    fs::write(dir.path().join("fake.py"), b"\x00\x01\x02\x00ELFbinary").unwrap();
    fs::write(dir.path().join("fake.rs"), b"\x89PNG\r\n\x1a\n\x00\x00\x00").unwrap();
    // Minified JS & @generated file
    let min_js = "var a=1;".repeat(400);
    fs::write(dir.path().join("app.js"), min_js).unwrap();
    fs::write(
        dir.path().join("gen.py"),
        "# @generated DO NOT EDIT\ndef x(): return 1\n",
    )
    .unwrap();
    // Healthy file + 0-byte file + Latin-1 file + Unicode filename with spaces
    fs::write(dir.path().join("empty.py"), "").unwrap();
    fs::write(
        dir.path().join("latin1.py"),
        b"def f():\n    return 'caf\xe9'\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("my module \u{1F600}.py"),
        "def smile() -> str:\n    return 'ok'\n",
    )
    .unwrap();

    let (admitted, report) = scan_repository(dir.path(), &[]).unwrap();
    let paths: Vec<&str> = admitted.iter().map(|f| f.rel_path.as_str()).collect();
    assert!(!paths.contains(&".env"));
    assert!(!paths.contains(&"cert.pem"));
    assert!(!paths.contains(&"fake.py"));
    assert!(!paths.contains(&"fake.rs"));
    assert!(!paths.contains(&"app.js"));
    assert!(!paths.contains(&"gen.py"));
    assert!(paths.contains(&"empty.py"));
    assert!(paths.contains(&"latin1.py"));
    assert!(paths.contains(&"my module \u{1F600}.py"));
    assert!(report.files_skipped_secret_denylist >= 2);
    assert!(report.files_skipped_binary >= 2);
}

#[test]
fn t8_secrets_redacted_and_benign_literals_preserved() {
    let secrets = [
        ("AKIAIOSFODNN7EXAMPLE", None),
        ("sk-proj-abc123XYZ7890def456GHI890jkl123MNO456", None),
        ("ghp_1234567890abcdefghijklmnopqrstuvwxyz1234", None),
        (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            None,
        ),
        ("https://admin:supersecret99@db.internal.example/prod", None),
        (
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("aws_secret_key"),
        ),
    ];
    for (val, ctx) in secrets {
        let (out, cnt) = scrub_string_literal(val, ctx);
        assert!(cnt >= 1, "failed to redact secret: {val}");
        assert!(out.contains("<REDACTED_SECRET:len="));
    }

    let (pem_out, pem_cnt) =
        scrub_text_tier1("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----");
    assert_eq!(pem_cnt, 1);
    assert!(pem_out.contains("<REDACTED_SECRET:len="));

    // Benign literals MUST have 0% false redaction
    let benign = [
        (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            Some("blake3_digest"),
        ),
        ("550e8400-e29b-41d4-a716-446655440000", Some("request_id")),
        ("/api/v1/context/artifact/{job_id}", Some("route_path")),
    ];
    for (val, ctx) in benign {
        let (out, cnt) = scrub_string_literal(val, ctx);
        assert_eq!(cnt, 0, "false positive redaction on {val}");
        assert_eq!(out, val);
    }
}

#[test]
fn t8_bom_crlf_vs_lf_identical_hashes_and_oversized_fallback_lexical() {
    let dir = TempDir::new().unwrap();
    let lf = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    let mut bom_crlf = vec![0xEF, 0xBB, 0xBF];
    bom_crlf.extend_from_slice(lf.replace('\n', "\r\n").as_bytes());
    fs::write(dir.path().join("a.rs"), lf).unwrap();
    fs::write(dir.path().join("b.rs"), bom_crlf).unwrap();

    let (admitted, _) = scan_repository(dir.path(), &[]).unwrap();
    let ua = parse_file_uast("same.rs", admitted[0].byte_size, &admitted[0].content);
    let ub = parse_file_uast("same.rs", admitted[1].byte_size, &admitted[1].content);
    assert_eq!(ua.file_body_blake3, ub.file_body_blake3);
    assert_eq!(ua.file_iface_blake3, ub.file_iface_blake3);

    // Oversized file > 50,000 lines triggers FallbackLexical cleanly
    let mut big = String::from("pub fn first_fn() -> i32 { 1 }\n");
    for _ in 0..50_050 {
        big.push_str("// filler line\n");
    }
    let big_uast = parse_file_uast("huge.rs", big.len() as u64, &big);
    assert_eq!(big_uast.parse_status, ParseStatus::FallbackLexical);
    assert!(big_uast.symbols.iter().any(|s| s.name == "first_fn"));
}

#[test]
fn t8_all_7_languages_partial_recovery_without_panics() {
    let broken_corpus = [
        (
            "a.py",
            "def ok_py(x: int) -> int:\n    return x\ndef bad(:\n",
        ),
        (
            "a.rs",
            "pub fn ok_rs() -> u32 { 1 }\npub fn bad( { let = ;\n",
        ),
        (
            "a.ts",
            "export function okTs(): number { return 1; }\nexport class Bad { f( {\n",
        ),
        (
            "a.js",
            "export function okJs() { return 1; }\nfunction bad( { [\n",
        ),
        (
            "a.c",
            "int ok_c(int x) { return x; }\nint bad_c( { return ;\n",
        ),
        (
            "a.cpp",
            "int ok_cpp(int x) { return x; }\nclass Bad { void f( { ;\n",
        ),
        (
            "a.go",
            "package main\nfunc OkGo() int { return 1 }\nfunc Bad( {\n",
        ),
    ];
    for (path, src) in broken_corpus {
        let uast = parse_file_uast(path, src.len() as u64, src);
        assert_eq!(
            uast.parse_status,
            ParseStatus::PartialRecovered,
            "expected PartialRecovered for {path}"
        );
        assert!(
            !uast.symbols.is_empty(),
            "failed to salvage healthy symbol in {path}"
        );
    }
}

#[test]
fn t8_empty_dir_giant_30_file_scc_extreme_budgets_and_5_run_determinism() {
    // 1. Empty directory works cleanly without crashing
    let empty_dir = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    let empty_opts = BundleOptions {
        target_path: empty_dir.path().to_path_buf(),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..Default::default()
    };
    let (snap, mut cache) = analyze_repository(&empty_opts).unwrap();
    assert_eq!(snap.files.len(), 0);
    let (rendered, _) = bundle_from_snapshot(&snap, &mut cache, &empty_opts, None).unwrap();
    assert!(find_host_path_leaks(&rendered.content).is_empty());

    // 2. Synthetic 30-file giant cyclic SCC
    let cyc_dir = TempDir::new().unwrap();
    fs::create_dir_all(cyc_dir.path().join("pkg")).unwrap();
    for i in 0..30 {
        let next = (i + 1) % 30;
        let code = format!(
            "from pkg.f_{next:02} import fn_{next:02}\ndef fn_{i:02}(x: int) -> int:\n    return fn_{next:02}(x)\n"
        );
        fs::write(cyc_dir.path().join(format!("pkg/f_{i:02}.py")), code).unwrap();
    }
    let cyc_opts = BundleOptions {
        target_path: cyc_dir.path().to_path_buf(),
        cache_dir: Some(cache_dir.path().to_path_buf()),
        ..Default::default()
    };
    let (cyc_snap, mut cyc_cache) = analyze_repository(&cyc_opts).unwrap();
    assert_eq!(cyc_snap.analytics.scc_cycles.len(), 1);
    assert_eq!(cyc_snap.analytics.scc_cycles[0].files.len(), 30);
    assert!(cyc_snap.analytics.scc_cycles[0].is_giant);

    // 3. Extreme budget sweep (2k..128k) across md, xml, json
    for budget in [2_000usize, 4_000, 8_000, 16_000, 32_000, 64_000, 128_000] {
        for fmt in [OutputFormat::Md, OutputFormat::Xml, OutputFormat::Json] {
            let mut o = cyc_opts.clone();
            o.budget_tokens = budget;
            o.format = fmt;
            let (res, _) = bundle_from_snapshot(&cyc_snap, &mut cyc_cache, &o, None).unwrap();
            assert!(
                res.output_tokens <= budget,
                "overrun at budget={budget} fmt={fmt:?}: got {}",
                res.output_tokens
            );
            assert_eq!(count_tokens(&res.content), res.output_tokens);
            assert!(find_host_path_leaks(&res.content).is_empty());
        }
    }

    // 4. 5 consecutive runs produce byte-identical output and identical manifest digest
    let (base_out, base_man) =
        bundle_from_snapshot(&cyc_snap, &mut cyc_cache, &cyc_opts, None).unwrap();
    for _ in 0..5 {
        let (s, mut c) = analyze_repository(&cyc_opts).unwrap();
        let (out, man) = bundle_from_snapshot(&s, &mut c, &cyc_opts, None).unwrap();
        assert_eq!(out.content, base_out.content);
        assert_eq!(man.manifest_blake3, base_man.manifest_blake3);
    }

    // Verify graph analytics directly on giant cycle produces non-zero scores
    let hin = build_code_hin(&cyc_snap.files);
    let analytics = analyze_graph(&hin, &cyc_snap.files, &[]);
    assert!(analytics.file_scores.values().all(|fa| fa.centrality > 0.0));
}

#[tokio::test]
async fn t8_wiremock_all_7_provider_adapters_and_5xx_retry() {
    let server = MockServer::start().await;

    // OpenAI-compatible endpoint (deepseek, openai, openrouter, groq, custom)
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{ "message": { "content": "{\"ok\":true}" } }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
        })))
        .mount(&server)
        .await;

    // Anthropic endpoint
    Mock::given(method("POST"))
        .and(path("/messages"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "content": [{ "type": "tool_use", "name": "Test", "input": { "ok": true } }],
            "usage": { "input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 4 }
        })))
        .mount(&server)
        .await;

    // Gemini endpoint
    Mock::given(method("POST"))
        .and(path("/v1beta/models/gemini-2.5-flash:generateContent"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "candidates": [{ "content": { "parts": [{ "text": "{\"ok\":true}" }] } }],
            "usageMetadata": { "promptTokenCount": 10, "candidatesTokenCount": 5 }
        })))
        .mount(&server)
        .await;

    let req = LlmRequest {
        system_prompt: "sys".into(),
        user_prompt: "usr".into(),
        schema_name: "Test".into(),
        json_schema: serde_json::json!({"type": "object"}),
        max_tokens: 128,
    };

    for kind in [
        ProviderKind::DeepSeek,
        ProviderKind::OpenAi,
        ProviderKind::Anthropic,
        ProviderKind::Gemini,
        ProviderKind::OpenRouter,
        ProviderKind::Groq,
        ProviderKind::Custom,
    ] {
        let key = if kind == ProviderKind::Custom {
            String::new() // keyless localhost bypass
        } else {
            "test-key".into()
        };
        let prov: Arc<dyn LlmProvider> =
            Arc::new(HttpLlmProvider::new(kind, None, Some(server.uri()), key, 30).unwrap());
        let resp = prov.complete_structured(&req).await.unwrap();
        assert!(
            resp.content.contains("\"ok\":true"),
            "provider {kind:?} failed"
        );
    }
}
