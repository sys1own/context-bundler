use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;
use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_context-bundler")
}

#[test]
fn m5_mcp_stdio_strict_json_rpc_isolation_and_all_5_tools() {
    let repo = TempDir::new().unwrap();
    let cache_dir = TempDir::new().unwrap();

    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::write(
        repo.path().join("src/core.py"),
        "def helper(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("src/api.py"),
        "from src.core import helper\n@app.get('/api/v1/calc')\ndef calc():\n    return helper(41)\n",
    )
    .unwrap();

    let mut child = Command::new(bin_path())
        .args([
            "mcp",
            repo.path().to_str().unwrap(),
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_repo_map","arguments":{"budget_tokens":8000}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"who_calls","arguments":{"symbol_id":"src/core.py::helper","depth":2}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_symbol_contract","arguments":{"symbol_id":"src/core.py::helper"}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"list_boundary_bridges","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"check_context_freshness","arguments":{}}}"#,
    ];

    {
        let stdin = child.stdin.as_mut().unwrap();
        for req in &requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp exited non-zero: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).expect("stdout must be valid UTF-8");
    let lines: Vec<&str> = stdout_str.lines().collect();
    // Expect exactly 7 JSON-RPC responses (notifications/initialized produces no response)
    assert_eq!(lines.len(), 7, "unexpected stdout lines: {stdout_str}");

    for (idx, line) in lines.iter().enumerate() {
        let v: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON byte on stdout line {}: {e} -> {line}", idx + 1));
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], (idx + 1) as i64);
        assert!(v.get("result").is_some(), "missing result in {v}");
    }

    // Check tools/list exposes all 5 tools
    let tools_list: Value = serde_json::from_str(lines[1]).unwrap();
    let tools = tools_list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);

    // Check get_repo_map returned Markdown
    let map_resp: Value = serde_json::from_str(lines[2]).unwrap();
    let map_text = map_resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(map_text.contains("Repository Context Map"));
}
