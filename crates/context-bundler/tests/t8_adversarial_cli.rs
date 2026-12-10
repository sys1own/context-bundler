use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_context-bundler")
}

#[test]
fn t8_cli_exit_codes_config_cache_and_concurrent_mcp_bundle() {
    let dir = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    fs::write(
        dir.path().join("src/lib.rs"),
        "pub fn greet(n: &str) -> String { format!(\"hi {n}\") }\n",
    )
    .unwrap();

    // 1. Exit code 3: repo-local .context-bundler.toml containing api_key MUST refuse fail-closed
    fs::write(
        dir.path().join(".context-bundler.toml"),
        "api_key = \"sk-leak-1234567890abcdef1234567890\"\n",
    )
    .unwrap();
    let refusal = Command::new(bin_path())
        .args([
            "bundle",
            dir.path().to_str().unwrap(),
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(refusal.status.code(), Some(3));
    fs::remove_file(dir.path().join(".context-bundler.toml")).unwrap();

    // 2. Exit code 5: --diff HEAD~1 in a non-git directory fails cleanly
    let non_git_diff = Command::new(bin_path())
        .args([
            "bundle",
            dir.path().to_str().unwrap(),
            "--diff",
            "HEAD~1",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(non_git_diff.status.code(), Some(5));
    assert!(
        String::from_utf8_lossy(&non_git_diff.stderr).contains("no .git directory"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&non_git_diff.stderr)
    );

    // 3. Cache subcommands: bundle (--local-cache), cache stats, clear --llm-only, clear, gc
    let ok = Command::new(bin_path())
        .args([
            "bundle",
            dir.path().to_str().unwrap(),
            "--no-llm",
            "--local-cache",
            "--no-incremental",
            "--stdout",
        ])
        .output()
        .unwrap();
    assert_eq!(ok.status.code(), Some(0));
    assert!(
        dir.path()
            .join(".context-bundler-cache/cache.redb")
            .is_file()
    );

    let stats = Command::new(bin_path())
        .args([
            "cache",
            "stats",
            dir.path().to_str().unwrap(),
            "--local-cache",
        ])
        .output()
        .unwrap();
    assert_eq!(stats.status.code(), Some(0));
    let stats_val: Value = serde_json::from_slice(&stats.stdout).unwrap();
    assert_eq!(stats_val["file_uast_entries"], 1);

    assert_eq!(
        Command::new(bin_path())
            .args([
                "cache",
                "clear",
                dir.path().to_str().unwrap(),
                "--local-cache",
                "--llm-only",
            ])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    assert_eq!(
        Command::new(bin_path())
            .args(["cache", "gc", "--max-age-days", "365"])
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    fs::remove_dir_all(dir.path().join(".context-bundler-cache")).unwrap();

    // 4. Config subcommands: config path & config show
    let cfg_path = Command::new(bin_path())
        .args(["config", "path"])
        .output()
        .unwrap();
    assert_eq!(cfg_path.status.code(), Some(0));
    assert!(!cfg_path.stdout.is_empty());

    let cfg_show = Command::new(bin_path())
        .args(["config", "show"])
        .output()
        .unwrap();
    assert_eq!(cfg_show.status.code(), Some(0));

    // 5. Concurrent `mcp` + `bundle` against the same cache_dir (redb lock contention fallback!)
    let mut mcp_child = Command::new(bin_path())
        .args([
            "mcp",
            dir.path().to_str().unwrap(),
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Send initialize so MCP opens and holds redb lock, then run concurrent `bundle`
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(150));

    let concurrent_bundle = Command::new(bin_path())
        .args([
            "bundle",
            dir.path().to_str().unwrap(),
            "--no-llm",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--stdout",
        ])
        .output()
        .unwrap();
    assert_eq!(
        concurrent_bundle.status.code(),
        Some(0),
        "concurrent bundle under redb lock failed: {}",
        String::from_utf8_lossy(&concurrent_bundle.stderr)
    );

    // Send invalid method to MCP and verify clean JSON-RPC error envelope on stdout
    {
        let stdin = mcp_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"nonexistent/method","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"who_calls","arguments":{{}}}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().unwrap();
    assert!(mcp_out.status.success());
    let lines: Vec<&str> = std::str::from_utf8(&mcp_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 3);
    let err_method: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(err_method["error"]["code"], -32601);
    let err_arg: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(err_arg["result"]["isError"], true);
}
