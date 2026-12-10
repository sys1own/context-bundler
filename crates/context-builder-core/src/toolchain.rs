//! Native toolchain adapters: diagnostic parsing for compilers/test runners and static test counting.

use std::sync::LazyLock;

use regex::Regex;

use context_ir::schema::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub file: String,
    pub line: u32,
    pub message: String,
}

static RUSTC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^(?:error|warning: unused)(?:\[[A-Z0-9]+\])?: ([^\n]+)\n\s*--> ([^:\n]+):(\d+):(\d+)",
    )
    .unwrap()
});
static GCC_LIKE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([^\s:(][^:\n(]*?)[:(](\d+)(?:[:,]\d+)?\)?:? (?:fatal )?error:? ?([^\n]*)")
        .unwrap()
});
static TSC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([^\s(][^(\n]*)\((\d+),\d+\): error (TS\d+: [^\n]*)").unwrap()
});
static PY_TB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*File "([^"]+)", line (\d+)"#).unwrap());
static GO_ERR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^(?:\./)?([^\s:]+\.go):(\d+):\d+: ([^\n]+)").unwrap());
static RUST_PANIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"panicked at ([^\s:]+\.rs):(\d+):\d+").unwrap());

fn norm_path(p: &str) -> String {
    let p = p.replace('\\', "/");
    p.trim_start_matches("./").to_owned()
}

/// Extract compiler/test diagnostics with repo-relative file paths where possible.
pub fn parse_diagnostics(output: &str) -> Vec<Diagnostic> {
    let mut out: Vec<Diagnostic> = Vec::new();
    for c in RUSTC.captures_iter(output) {
        out.push(Diagnostic {
            file: norm_path(&c[2]),
            line: c[3].parse().unwrap_or(0),
            message: c[1].trim().to_owned(),
        });
    }
    for c in TSC.captures_iter(output) {
        out.push(Diagnostic {
            file: norm_path(&c[1]),
            line: c[2].parse().unwrap_or(0),
            message: c[3].trim().to_owned(),
        });
    }
    for c in GO_ERR.captures_iter(output) {
        out.push(Diagnostic {
            file: norm_path(&c[1]),
            line: c[2].parse().unwrap_or(0),
            message: c[3].trim().to_owned(),
        });
    }
    for c in GCC_LIKE.captures_iter(output) {
        let file = norm_path(&c[1]);
        if file.ends_with(".rs") || file.ends_with(".go") || file.ends_with(".ts") {
            continue;
        }
        out.push(Diagnostic {
            file,
            line: c[2].parse().unwrap_or(0),
            message: c[3].trim().to_owned(),
        });
    }
    // python: the innermost project frame is the last `File "..."` line that is not in site-packages
    let frames: Vec<(String, u32)> = PY_TB
        .captures_iter(output)
        .map(|c| (norm_path(&c[1]), c[2].parse().unwrap_or(0)))
        .filter(|(f, _)| {
            !f.contains("site-packages") && !f.contains("/lib/python") && !f.starts_with('<')
        })
        .collect();
    if let Some((f, l)) = frames.last() {
        let msg = output
            .lines()
            .rev()
            .find(|l| l.contains("Error") || l.contains("Exception"))
            .unwrap_or("python error")
            .trim()
            .to_owned();
        out.push(Diagnostic {
            file: f.clone(),
            line: *l,
            message: msg,
        });
    }
    for c in RUST_PANIC.captures_iter(output) {
        out.push(Diagnostic {
            file: norm_path(&c[1]),
            line: c[2].parse().unwrap_or(0),
            message: "test panicked".to_owned(),
        });
    }
    out.dedup();
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestStats {
    pub passed: u32,
    pub failed: u32,
    pub ignored: u32,
}

impl TestStats {
    pub fn total(&self) -> u32 {
        self.passed + self.failed
    }
}

static CARGO_RES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored").unwrap()
});
static PYTEST_RES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(\d+) failed)?[, ]*(?:(\d+) passed)?[, ]*(?:in [\d.]+s)").unwrap()
});
static JEST_RES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Tests:\s+(?:(\d+) failed, )?(?:(\d+) skipped, )?(?:(\d+) passed)?").unwrap()
});

/// Aggregate pass/fail counts from native test-runner output.
pub fn parse_test_stats(output: &str) -> TestStats {
    let mut s = TestStats::default();
    let mut matched = false;
    for c in CARGO_RES.captures_iter(output) {
        matched = true;
        s.passed += c[1].parse().unwrap_or(0);
        s.failed += c[2].parse().unwrap_or(0);
        s.ignored += c[3].parse().unwrap_or(0);
    }
    if matched {
        return s;
    }
    if let Some(c) = JEST_RES.captures(output) {
        s.failed = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
        s.passed = c.get(3).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
        if s.total() > 0 {
            return s;
        }
    }
    if output.contains("passed") || output.contains("failed") {
        for line in output.lines().rev() {
            if line.contains(" in ") && (line.contains("passed") || line.contains("failed")) {
                if let Some(c) = PYTEST_RES.captures(line) {
                    s.failed = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                    s.passed = c.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
                    return s;
                }
            }
        }
    }
    // go test: count `--- PASS`/`--- FAIL` lines in -v mode, else package-level ok/FAIL
    let p = output
        .lines()
        .filter(|l| l.trim_start().starts_with("--- PASS"))
        .count() as u32;
    let f = output
        .lines()
        .filter(|l| l.trim_start().starts_with("--- FAIL"))
        .count() as u32;
    if p + f > 0 {
        return TestStats {
            passed: p,
            failed: f,
            ignored: 0,
        };
    }
    let ok = output
        .lines()
        .filter(|l| l.starts_with("ok ") || l.starts_with("ok\t"))
        .count() as u32;
    let fail = output.lines().filter(|l| l.starts_with("FAIL")).count() as u32;
    TestStats {
        passed: ok,
        failed: fail,
        ignored: 0,
    }
}

static RUST_TEST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*#\[(?:tokio::)?test(?:\(.*\))?\]").unwrap());
static PY_TEST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*(?:async )?def test_\w+").unwrap());
static JS_TEST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*(?:it|test)(?:\.each\([^)]*\))?\(").unwrap());
static GO_TEST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^func Test\w+\(").unwrap());

/// Statically counted test cases in the locked oracle (guards against silently deleted tests).
pub fn count_oracle_tests(b: &CbirBundle) -> u32 {
    let mut n = 0u32;
    for f in &b.oracle.test_files {
        let c = &f.content;
        n += RUST_TEST.find_iter(c).count() as u32;
        n += PY_TEST.find_iter(c).count() as u32;
        n += JS_TEST.find_iter(c).count() as u32;
        n += GO_TEST.find_iter(c).count() as u32;
    }
    n
}

/// Count of assertion-like calls in oracle files (reported, not gated).
pub fn count_oracle_assertions(b: &CbirBundle) -> u32 {
    let re = Regex::new(r"\b(?:assert(?:_eq|_ne)?!?|expect\(|assertEqual|assertTrue|assertRaises|t\.Errorf|t\.Fatalf)").unwrap();
    b.oracle
        .test_files
        .iter()
        .map(|f| re.find_iter(&f.content).count() as u32)
        .sum()
}
