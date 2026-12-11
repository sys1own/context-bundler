//! Oracle command derivation shared by the encoder (`pack-ir`) and the compiler (`context-builder`).
//!
//! A bare `cargo build` or `cargo test` inside a Cargo workspace whose root manifest also declares a `[package]`
//! only builds and tests the root package, so the members never run while the locked oracle still counts their
//! tests. PyO3 crates built with the `extension-module` feature cannot link a test harness (the interpreter
//! symbols are resolved at import time), so they are excluded from `cargo test`. Both are universal properties
//! of the project layout, so they are derived from the manifests rather than hard-coded per repository.

use context_ir::schema::*;

/// What the manifests of a Cargo project require of its build and test commands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CargoPlan {
    /// The root manifest declares `[workspace]`: commands must cover every member.
    pub workspace: bool,
    /// Packages that cannot be linked into a test harness (PyO3 `extension-module`).
    pub exclude_from_tests: Vec<String>,
}

fn table_has_ext_module(v: &toml::Value) -> bool {
    match v {
        toml::Value::Table(t) => t
            .get("features")
            .and_then(|f| f.as_array())
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some("extension-module"))),
        _ => false,
    }
}

/// Derive the plan from the `cargo` manifests of a bundle.
pub fn cargo_plan(manifests: &[CbirManifest]) -> CargoPlan {
    let parsed: Vec<(&CbirManifest, toml::Value)> = manifests
        .iter()
        .filter(|m| m.kind == "cargo" && m.rel_path.ends_with("Cargo.toml"))
        .filter_map(|m| {
            toml::from_str::<toml::Value>(&m.raw_text)
                .ok()
                .map(|v| (m, v))
        })
        .collect();
    let mut plan = CargoPlan::default();
    let root = parsed.iter().find(|(m, _)| m.rel_path == "Cargo.toml");
    plan.workspace = root.is_some_and(|(_, v)| v.get("workspace").is_some());
    let ws_ext = root
        .and_then(|(_, v)| v.get("workspace"))
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.get("pyo3"))
        .is_some_and(table_has_ext_module);
    for (_, v) in &parsed {
        let Some(name) = v
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        else {
            continue;
        };
        let mut ext = false;
        for sect in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(dep) = v.get(sect).and_then(|d| d.get("pyo3")) {
                let from_ws = dep.get("workspace").and_then(|w| w.as_bool()) == Some(true);
                ext |= table_has_ext_module(dep) || (from_ws && ws_ext);
            }
        }
        if let Some(f) = v.get("features").and_then(|f| f.as_table()) {
            ext |= f.values().any(|x| {
                x.as_array().is_some_and(|a| {
                    a.iter().any(|s| {
                        s.as_str()
                            .is_some_and(|s| s.ends_with("pyo3/extension-module"))
                    })
                })
            });
        }
        if ext && !plan.exclude_from_tests.iter().any(|n| n == name) {
            plan.exclude_from_tests.push(name.to_owned());
        }
    }
    plan.exclude_from_tests.sort();
    plan
}

/// Rewrite one `cargo build|check|test` command so it covers the whole workspace. Any other command, a command
/// that already scopes itself (`--workspace`, `--all`, `-p`, `--package`, `--manifest-path`), and every command of
/// a non-workspace project is returned unchanged.
pub fn adapt_cargo_command(cmd: &str, plan: &CargoPlan) -> String {
    cmd.split("&&")
        .map(|part| adapt_one(part.trim(), plan))
        .collect::<Vec<_>>()
        .join(" && ")
}

fn adapt_one(part: &str, plan: &CargoPlan) -> String {
    let mut toks: Vec<String> = part.split_whitespace().map(str::to_owned).collect();
    if toks.len() < 2 || toks[0] != "cargo" {
        return part.to_owned();
    }
    let sub = toks[1].as_str();
    if !matches!(sub, "build" | "check" | "test") {
        return part.to_owned();
    }
    let scoped = toks.iter().any(|t| {
        matches!(
            t.as_str(),
            "--workspace" | "--all" | "-p" | "--package" | "--manifest-path"
        ) || t.starts_with("--package=")
    });
    if scoped || !plan.workspace {
        return part.to_owned();
    }
    // flags go before a `--` separator that forwards arguments to the test harness
    let at = toks.iter().position(|t| t == "--").unwrap_or(toks.len());
    let mut extra: Vec<String> = vec!["--workspace".to_owned()];
    if sub == "test" {
        for p in &plan.exclude_from_tests {
            extra.push("--exclude".to_owned());
            extra.push(p.clone());
        }
        if !toks.iter().any(|t| t == "--no-fail-fast") {
            extra.push("--no-fail-fast".to_owned());
        }
    }
    toks.splice(at..at, extra);
    toks.join(" ")
}

/// Whether `python -m pytest` can collect anything from the locked oracle: a pytest-named file or pytest
/// configuration. A runner script such as `tests/run_all_tests.py` is not collected, and pytest then exits with
/// status 5 ("no tests ran"), which is an environment mismatch rather than a failing body.
pub fn pytest_applicable(b: &CbirBundle) -> bool {
    let named = b.oracle.test_files.iter().any(|f| {
        if f.kind != "file" || !f.rel_path.ends_with(".py") {
            return false;
        }
        let base = f.rel_path.rsplit('/').next().unwrap_or(&f.rel_path);
        base.starts_with("test_") || base.ends_with("_test.py") || base == "conftest.py"
    });
    let configured = b.manifests.iter().any(|m| {
        matches!(
            m.kind.as_str(),
            "pyproject" | "pytest_ini" | "tox_ini" | "setup_cfg"
        ) && m.raw_text.contains("pytest")
    }) || b
        .manifests
        .iter()
        .any(|m| m.rel_path.ends_with("pytest.ini"));
    named || configured
}

/// Build and test command lines for a bundle's manifests and oracle files.
pub fn derive_commands(b: &CbirBundle) -> (Vec<String>, Vec<String>) {
    let mut build = Vec::new();
    let mut test = Vec::new();
    let has = |k: &str| b.manifests.iter().any(|m| m.kind == k);
    if has("cargo") {
        let plan = cargo_plan(&b.manifests);
        build.push(adapt_cargo_command("cargo build --offline", &plan));
        test.push(adapt_cargo_command("cargo test --offline", &plan));
    }
    if has("go_mod") {
        build.push("go build ./...".to_owned());
        test.push("go test ./...".to_owned());
    }
    if has("package_json") {
        if let Some(pj) = b
            .manifests
            .iter()
            .find(|m| m.kind == "package_json" && m.rel_path == "package.json")
        {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&pj.raw_text) {
                if v.pointer("/scripts/build").is_some() {
                    build.push("npm run build".to_owned());
                }
                if v.pointer("/scripts/test").is_some() {
                    test.push("npm test".to_owned());
                }
            }
        }
    }
    if has("cmake") {
        build.push("cmake -S . -B build && cmake --build build".to_owned());
        test.push("ctest --test-dir build --output-on-failure".to_owned());
    }
    if pytest_applicable(b) {
        test.push("python -m pytest -q".to_owned());
    }
    (build, test)
}

/// Normalize command lines that were sealed into an older IR: widen bare cargo commands to the workspace and drop
/// a `pytest` invocation that cannot collect anything.
pub fn normalize_commands(b: &CbirBundle, cmds: &[String]) -> Vec<String> {
    let plan = cargo_plan(&b.manifests);
    let py_ok = pytest_applicable(b);
    cmds.iter()
        .filter(|c| py_ok || !is_pytest(c))
        .map(|c| adapt_cargo_command(c, &plan))
        .collect()
}

fn is_pytest(cmd: &str) -> bool {
    let t: Vec<&str> = cmd.split_whitespace().collect();
    matches!(
        t.as_slice(),
        ["pytest", ..] | ["python" | "python3" | "py", "-m", "pytest", ..]
    )
}
