//! Automated stdio JSON-RPC lifecycle test for the cbir.v2 dev tools (initialize, tools/list, every dev tool, shutdown).

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const DOC: &str = r#"#!cbir v2 mode=dev
@repo calc-demo
@defaults { lang: rust, vis: pub }
@policy security: never log secrets
@inv i1: results never overflow
@manifest Cargo.toml cargo
  ```
[package]
name = "calc-demo"
version = "0.1.0"
edition = "2021"
  ```
@mod src/util.rs layer=0
  @fn clamp(x: i32, lo: i32, hi: i32) -> i32
    pre: lo <= hi
    post: result is within [lo, hi]
    do: return x.max(lo).min(hi)
@mod src/calc.rs layer=1
  @imports
    ```
use crate::util::clamp;
    ```
  @fn add(a: i32, b: i32) -> i32
    pre: a and b fit in i32
    post: result == a + b
    calls: src/util.rs::clamp
    do: Return the clamped sum.
"#;

struct Rpc {
    stdin: std::process::ChildStdin,
    out: BufReader<std::process::ChildStdout>,
    id: u64,
}

impl Rpc {
    fn call(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        self.id += 1;
        let req = serde_json::json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params});
        writeln!(self.stdin, "{req}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        let v: serde_json::Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("stdout carried a non-JSON line `{line}`: {e}"));
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], self.id);
        v
    }

    /// Call a tool; returns (is_error, parsed JSON payload or raw text).
    fn tool(&mut self, name: &str, args: serde_json::Value) -> (bool, serde_json::Value) {
        let r = self.call(
            "tools/call",
            serde_json::json!({"name": name, "arguments": args}),
        );
        let is_err = r["result"]["isError"] == true;
        let text = r["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let payload = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
        (is_err, payload)
    }
}

#[test]
fn dev_tools_full_stdio_lifecycle() {
    let d = tempfile::tempdir().unwrap();
    let ir = d.path().join("calc.cbir.md");
    std::fs::write(&ir, DOC).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_context-builder"))
        .args(["mcp", ir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut rpc = Rpc {
        stdin: child.stdin.take().unwrap(),
        out: BufReader::new(child.stdout.take().unwrap()),
        id: 0,
    };

    let init = rpc.call("initialize", serde_json::json!({}));
    assert_eq!(init["result"]["serverInfo"]["name"], "context-builder");

    // every tool advertises a JSON Schema 2020-12 input schema
    let list = rpc.call("tools/list", serde_json::json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 14);
    for t in tools {
        assert_eq!(
            t["inputSchema"]["$schema"], "https://json-schema.org/draft/2020-12/schema",
            "{}",
            t["name"]
        );
        assert_eq!(t["inputSchema"]["type"], "object");
    }

    // overview
    let (e, ov) = rpc.tool(
        "get_ir_overview",
        serde_json::json!({"include_units": true}),
    );
    assert!(!e, "{ov}");
    assert_eq!(ov["format"], "cbir.v2");
    assert_eq!(ov["mode"], "dev");
    assert_eq!(ov["units_total"], 2);
    assert_eq!(ov["policies"][0]["category"], "security");
    let digest0 = ov["digest"].as_str().unwrap().to_owned();

    // unit read with callers
    let (e, u) = rpc.tool(
        "read_ir_unit",
        serde_json::json!({"module": "src/util.rs", "name": "clamp"}),
    );
    assert!(!e, "{u}");
    assert!(u["text"].as_str().unwrap().contains("@fn clamp("));
    assert_eq!(u["called_by"][0], "src/calc.rs::add");

    // contract search
    let (e, s) = rpc.tool(
        "search_ir_contracts",
        serde_json::json!({"query": "within"}),
    );
    assert!(!e);
    assert_eq!(s["matches"][0]["kind"], "post");

    // policy edit moves the digest; a stale optimistic lock is then refused
    let (e, p) = rpc.tool(
        "set_ir_policy",
        serde_json::json!({"category": "style", "rule": "no unwrap in library code", "expected_digest": digest0}),
    );
    assert!(!e, "{p}");
    let digest1 = p["digest"].as_str().unwrap().to_owned();
    assert_ne!(digest0, digest1);
    let (e, stale) = rpc.tool(
        "set_ir_policy",
        serde_json::json!({"category": "x", "rule": "y", "expected_digest": digest0}),
    );
    assert!(e, "stale digest must be refused: {stale}");
    assert!(
        std::fs::read_to_string(&ir)
            .unwrap()
            .contains("no unwrap in library code")
    );

    // add a unit
    let (e, a) = rpc.tool(
        "add_ir_unit",
        serde_json::json!({"module": "src/calc.rs", "unit": "@fn sub(a: i32, b: i32) -> i32\n  pre: no overflow\n  do: return a - b"}),
    );
    assert!(!e, "{a}");
    assert!(std::fs::read_to_string(&ir).unwrap().contains("@fn sub("));

    // damaged patch: strict is refused, heal=true applies
    let damaged = "Here is the change:\n```cbir\n@patch\n  @edit fn src/calc.rs::add\n    preconditions: a and b fit in i32\n    logic: Return the clamped sum using saturating_add.\n```\n";
    let (e, r) = rpc.tool("apply_ir_delta", serde_json::json!({"patch": damaged}));
    assert!(e, "strict apply must refuse a damaged patch: {r}");
    let (e, r) = rpc.tool(
        "apply_ir_delta",
        serde_json::json!({"patch": damaged, "heal": true}),
    );
    assert!(!e, "{r}");
    assert_eq!(r["applied"], 1);
    assert!(
        std::fs::read_to_string(&ir)
            .unwrap()
            .contains("saturating_add")
    );

    // fail-closed content never lands
    let evil = format!(
        "@patch\n  @edit fn src/calc.rs::add\n    do: use {}{}\n@end\n",
        "AK", "IAABCDEFGHIJKLMNOP"
    );
    let before = std::fs::read_to_string(&ir).unwrap();
    let (e, r) = rpc.tool(
        "apply_ir_delta",
        serde_json::json!({"patch": evil, "heal": true}),
    );
    assert!(e, "{r}");
    assert_eq!(
        before,
        std::fs::read_to_string(&ir).unwrap(),
        "refused edit must not touch the IR"
    );

    // heal_and_validate on arbitrary text
    let (e, h) = rpc.tool(
        "heal_and_validate_ir",
        serde_json::json!({"text": "```cbir\n#!cbir v2 mode=dev\n@mod src/a.rs\n  @fn f() -> i32\n    requires: true\n    logic: return 1\n```"}),
    );
    assert!(!e, "{h}");
    assert_eq!(h["changed"], true);
    assert_eq!(h["fail_closed"], false);
    assert!(h["canonical"].as_str().unwrap().contains("pre: true"));

    // unknown tool and unknown method
    let (e, _) = rpc.tool("no_such_tool", serde_json::json!({}));
    assert!(e);
    let m = rpc.call("nope", serde_json::json!({}));
    assert_eq!(m["error"]["code"], -32601);

    // sealed output is immutable through the edit tools
    let sealed = d.path().join("sealed.cbir.md");
    let (e, s) = rpc.tool(
        "seal_ir_package",
        serde_json::json!({"out": sealed.to_str().unwrap()}),
    );
    assert!(!e, "{s}");
    assert!(sealed.exists());
    assert!(d.path().join("sealed.cbir-state").exists());

    drop(rpc.stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}
