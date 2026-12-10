mod common;

use common::*;
use context_builder_core::compile::{CompileOptions, compile};
use tempfile::TempDir;

fn write(root: &std::path::Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// M1 acceptance: a seven-language repository round-trips through the Mode 3 scaffold with 100% Gate 1
/// interface parity and 100% Gate 2 boundary recall, with zero network access and zero LLM calls.
#[tokio::test]
async fn seven_languages_scaffold_with_full_gate1_parity_and_gate2_recall() {
    let d = TempDir::new().unwrap();
    write(
        d.path(),
        "rs/lib.rs",
        "use std::fmt;\n\npub fn add(a: i32, b: i32) -> i32 {\n    let s = a + b;\n    let t = s * 2;\n    let u = t - s;\n    let v = u + s;\n    let w = v - t;\n    let x = w * 3;\n    x + u\n}\n",
    );
    write(
        d.path(),
        "py/mod.py",
        "import os\n\n\ndef add(a, b):\n    s = a + b\n    t = s * 2\n    u = t - s\n    v = u + s\n    w = v - t\n    x = w * 3\n    return x + u\n",
    );
    write(
        d.path(),
        "ts/mod.ts",
        "import { x } from \"./other\";\n\nexport function add(a: number, b: number): number {\n  const s = a + b;\n  const t = s * 2;\n  const u = t - s;\n  const v = u + s;\n  const w = v - t;\n  const y = w * 3;\n  return y + u;\n}\n",
    );
    write(d.path(), "ts/other.ts", "export const x = 1;\n");
    write(
        d.path(),
        "js/mod.js",
        "function add(a, b) {\n  const s = a + b;\n  const t = s * 2;\n  const u = t - s;\n  const v = u + s;\n  const w = v - t;\n  const x = w * 3;\n  return x + u;\n}\nmodule.exports = { add };\n",
    );
    write(
        d.path(),
        "go/main.go",
        "package main\n\nimport \"fmt\"\n\nfunc Add(a int, b int) int {\n\ts := a + b\n\tt := s * 2\n\tu := t - s\n\tv := u + s\n\tw := v - t\n\tx := w * 3\n\tfmt.Println(x)\n\treturn x + u\n}\n\nfunc main() {}\n",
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
    let work = TempDir::new().unwrap();
    let p = pack(d.path(), &work.path().join("ir")).await;
    let r = compile(CompileOptions {
        ir: p.ir.clone(),
        out: work.path().join("scaf"),
        oracle: Some(p.oracle.clone()),
        scaffold_only: true,
        force: true,
        ..Default::default()
    })
    .await
    .unwrap();
    let c = r.certificate.unwrap();
    assert_eq!(c.telemetry.llm_calls, 0);
    assert_eq!(
        c.rtce.interface_parity, 1.0,
        "Gate 1: {:?}",
        r.report.gate1.violations
    );
    assert_eq!(
        c.rtce.boundary_recall, 1.0,
        "Gate 2: missing {:?}",
        r.report.gate2.missing
    );
    for f in [
        "rs/lib.rs",
        "py/mod.py",
        "ts/mod.ts",
        "js/mod.js",
        "go/main.go",
        "c/add.c",
        "cpp/add.cpp",
    ] {
        let t = std::fs::read_to_string(work.path().join("scaf").join(f)).unwrap();
        assert!(
            t.contains("cbir: unimplemented") || (f.starts_with("c") && t.contains("abort();")),
            "{f} must carry the sentinel body"
        );
    }
}
