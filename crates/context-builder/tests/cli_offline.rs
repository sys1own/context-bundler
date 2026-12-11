use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_context-builder"));
    for k in [
        "DEEPSEEK_API_KEY",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "CONTEXT_BUNDLER_API_KEY",
    ] {
        c.env_remove(k);
    }
    c
}

fn tiny_ir(dir: &Path) -> std::path::PathBuf {
    // a minimal hand-written, sealed bundle produced through the library to avoid depending on pack-ir here
    let mut b = context_ir::schema::CbirBundle::default();
    b.header.repo_name = "mini".into();
    b.header.schema_version = "cbir.v1".into();
    b.manifests.push(context_ir::schema::CbirManifest {
        rel_path: "Cargo.toml".into(),
        kind: "cargo".into(),
        raw_text: "[package]\nname=\"mini\"\nversion=\"0.1.0\"\nedition=\"2021\"\n".into(),
        content_blake3: String::new(),
    });
    context_ir::seal_bundle(&mut b);
    let p = dir.join("mini.cbir.md");
    std::fs::write(&p, context_ir::emit_single(&b)).unwrap();
    p
}

#[test]
fn help_documents_every_subcommand_and_the_exit_codes() {
    let o = bin().arg("--help").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    for s in [
        "compile",
        "apply",
        "verify",
        "diff",
        "mcp",
        "EXIT CODES",
        "cost cap exceeded",
    ] {
        assert!(t.contains(s), "--help is missing `{s}`");
    }
    let o = bin().args(["compile", "--help"]).output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    for s in [
        "--scaffold-only",
        "--resume",
        "--max-cost-usd",
        "--sandbox",
        "--allow-host-exec",
        "--cert-out",
        "--dry-run",
        "--api-key-env",
    ] {
        assert!(t.contains(s), "compile --help is missing `{s}`");
    }
}

#[test]
fn live_compile_without_credentials_exits_3_and_never_touches_the_output() {
    let d = tempfile::tempdir().unwrap();
    let ir = tiny_ir(d.path());
    let out = d.path().join("out");
    let o = bin()
        .args([
            "compile",
            ir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!out.exists());
    // the diagnostic never contains a key or a host path
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(!e.contains("sk-"));
}

#[test]
fn repo_local_config_with_an_api_key_fails_closed() {
    let d = tempfile::tempdir().unwrap();
    let ir = tiny_ir(d.path());
    std::fs::write(
        d.path().join(".context-bundler.toml"),
        "api_key = \"abc\"\n",
    )
    .unwrap();
    let o = bin()
        .current_dir(d.path())
        .args([
            "compile",
            ir.to_str().unwrap(),
            "--out",
            "out",
            "--scaffold-only",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn scaffold_only_compile_and_verify_succeed_offline_with_exit_0() {
    let d = tempfile::tempdir().unwrap();
    let ir = tiny_ir(d.path());
    let out = d.path().join("out");
    let o = bin()
        .args([
            "compile",
            ir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--scaffold-only",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.join("Cargo.toml").exists());
    let o = bin()
        .args([
            "verify",
            ir.to_str().unwrap(),
            "--target",
            out.to_str().unwrap(),
            "--static-only",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn invalid_ir_exits_3() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("bad.cbir.md");
    std::fs::write(&p, "this is not an IR\n").unwrap();
    let o = bin()
        .args([
            "compile",
            p.to_str().unwrap(),
            "--out",
            d.path().join("o").to_str().unwrap(),
            "--scaffold-only",
        ])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(3));
}

#[test]
fn mcp_server_speaks_ndjson_keeps_stdout_clean_and_enforces_the_optimistic_lock() {
    let d = tempfile::tempdir().unwrap();
    let ir = tiny_ir(d.path());
    let mut child = bin()
        .args(["mcp", ir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut ask = |req: serde_json::Value| -> serde_json::Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("stdout carried a non-JSON line `{line}`: {e}"))
    };
    let init =
        ask(serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "context-builder");
    let list = ask(serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "read_ir_module",
            "patch_ir_module",
            "compile_dirty_cone",
            "verify_roundtrip",
            "get_ir_overview",
            "read_ir_unit",
            "search_ir_contracts",
            "apply_ir_delta",
            "add_ir_unit",
            "set_ir_policy",
            "heal_and_validate_ir",
            "preview_dirty_cone",
            "compile_dev",
            "seal_ir_package"
        ]
    );
    let bad = ask(
        serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "patch_ir_module", "arguments": {"rel_path": "src/x.rs", "expected_merkle": "00", "patches": []}}}),
    );
    assert_eq!(bad["result"]["isError"], true);
    let unknown = ask(serde_json::json!({"jsonrpc": "2.0", "id": 4, "method": "nope"}));
    assert_eq!(unknown["error"]["code"], -32601);
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn exit_4_prints_a_structured_failure_report_and_writes_failure_json_with_cert_out() {
    let d = tempfile::tempdir().unwrap();
    let ir = tiny_ir(d.path());
    let out = d.path().join("out");
    let o = bin()
        .args([
            "compile",
            ir.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
            "--scaffold-only",
        ])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // the manifest has no source target: the native build gate fails for a reason no function body controls
    let cert = d.path().join("cert").join("failure.json");
    let o = bin()
        .env("CBIR_NO_PREFETCH", "1")
        .args([
            "verify",
            ir.to_str().unwrap(),
            "--target",
            out.to_str().unwrap(),
            "--sandbox",
            "none",
            "--allow-host-exec",
            "--cert-out",
            cert.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(4), "{stderr}");
    assert!(stderr.starts_with("error: verification failed"), "{stderr}");
    for needle in ["gate:", "reason:", "spend:", "llm_calls=0", "cost_usd="] {
        assert!(
            stderr.contains(needle),
            "stderr is missing `{needle}`:\n{stderr}"
        );
    }
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cert).expect("failure JSON written"))
            .unwrap();
    assert_eq!(doc["schema_version"], "cbir.failure.v1");
    assert_eq!(doc["passed"], false);
    assert!(doc["gate"].as_str().unwrap().starts_with("Gate"), "{doc}");
    assert!(doc["reason"].as_str().is_some());
    assert_eq!(doc["spend"]["llm_calls"], 0);
}
