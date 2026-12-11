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

/// An environment or toolchain problem that no function-body repair can fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolFault {
    /// `dependency_resolution`, `python_interpreter`, `linker`, `missing_tool`, `manifest`, `timeout`.
    pub kind: &'static str,
    /// The output line that identified the fault.
    pub evidence: String,
    /// What the operator can do about it.
    pub hint: &'static str,
}

impl ToolFault {
    pub fn describe(&self) -> String {
        format!("{}: {} ({})", self.kind, self.evidence.trim(), self.hint)
    }
}

static FAULT_RULES: LazyLock<Vec<(Regex, &'static str, &'static str)>> = LazyLock::new(|| {
    let r = |p: &str| Regex::new(p).unwrap();
    vec![
        (
            r(
                r"(?im)^.*(attempting to make an HTTP request, but --offline was specified|no matching package named|failed to download|failed to get `[^`]+` as a dependency|failed to load source for dependency|Unable to update registry|failed to fetch into|couldn't resolve host|could not resolve host|network failure seems to have happened|dial tcp .*lookup|ENOTFOUND|getaddrinfo|cannot find module providing package|no required module provides package).*$",
            ),
            "dependency_resolution",
            "dependencies could not be resolved or downloaded; run with network access for the dependency prefetch, supply the lockfile via an embedded or --base baseline, or pre-populate the package cache",
        ),
        (
            r(
                r"(?im)^.*(no python interpreter found|could not find any interpreter|pyo3-build-config.*(python|interpreter)|Python was not found|python3?: command not found|No module named pytest).*$",
            ),
            "python_interpreter",
            "a Python interpreter (and pytest where the oracle uses it) must be installed in the sandbox",
        ),
        (
            r(
                r#"(?im)^.*(linker `[^`]+` not found|error: linking with|ld: cannot find -l|cannot find -l\w+|LINK : fatal error|undefined reference to `?_?Py|unresolved external symbol __imp_Py|lld: error: undefined symbol: Py).*$"#,
            ),
            "linker",
            "a system linker or native library is missing or a PyO3 extension-module crate is being linked into a test binary; exclude it from tests or install the toolchain",
        ),
        (
            r(
                r"(?im)^.*(could not find `Cargo\.toml`|failed to parse manifest|failed to load manifest|failed to read `[^`]*Cargo\.toml`|error: no such command|package ID specification .* did not match|no Go files|cannot find package|npm ERR! (?:missing script|code ENOENT)).*$",
            ),
            "manifest",
            "the workspace manifest or the oracle command does not match the rebuilt tree",
        ),
        (
            r(
                r"(?im)^.*(failed to spawn|program not found|is not recognized as an internal or external command|command not found|No such file or directory \(os error 2\)).*$",
            ),
            "missing_tool",
            "a required build tool is not installed or not on the sandbox PATH",
        ),
        (
            r(r"(?im)^.*\[timed out after \d+s\].*$"),
            "timeout",
            "the native command exceeded the gate timeout; raise it or pre-build dependencies",
        ),
    ]
});

/// Classify toolchain output as an environment fault. Source-level diagnostics (`error[E....]` with a span) always
/// take precedence at the call site; this only recognizes the failures that carry no source location.
pub fn classify_fault(output: &str) -> Option<ToolFault> {
    for (re, kind, hint) in FAULT_RULES.iter() {
        if let Some(m) = re.find(output) {
            return Some(ToolFault {
                kind,
                evidence: m.as_str().trim().chars().take(240).collect(),
                hint,
            });
        }
    }
    None
}

static RS_ERR_HEAD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:error|warning: unused)(?:\[[A-Z0-9]+\])?: ").unwrap());
static GENERIC_ERR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[^\s].*:\d+(?::\d+)?[:,)]? (?:fatal )?error").unwrap());

/// Concise top diagnostics of a failing native run: each item is one error block of at most six lines. At most
/// `max_items` items and `max_lines` lines in total are returned, so a failure never dumps a raw log.
pub fn summarize_failure(output: &str, max_items: usize, max_lines: usize) -> Vec<String> {
    let lines: Vec<&str> = output.lines().collect();
    let mut items: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        let l = lines[i];
        let skip_head = l.starts_with("error: aborting due to")
            || l.starts_with("error: could not compile")
            || l.starts_with("error: test failed")
            || l.starts_with("error: build failed")
            || l.starts_with("error: failed to run custom build");
        if RS_ERR_HEAD.is_match(l) && !skip_head {
            let mut block = vec![l.trim_end().to_owned()];
            let mut j = i + 1;
            while j < lines.len() && block.len() < 6 && !lines[j].trim().is_empty() {
                block.push(lines[j].trim_end().to_owned());
                j += 1;
            }
            items.push(block.join("\n"));
            i = j;
            continue;
        }
        if l.contains("panicked at ") {
            let mut block = vec![l.trim().to_owned()];
            if let Some(n) = lines.get(i + 1) {
                if !n.trim().is_empty() {
                    block.push(n.trim().to_owned());
                }
            }
            items.push(block.join("\n"));
        } else if (l.starts_with("test ") && l.ends_with("FAILED"))
            || l.starts_with("FAILED ")
            || l.starts_with("--- FAIL")
            || GENERIC_ERR.is_match(l)
            || TSC_LINE.is_match(l)
        {
            items.push(l.trim().to_owned());
        } else if l.starts_with("Traceback") {
            // python: report the final exception line of the traceback
            let mut j = i + 1;
            let mut last = l.trim().to_owned();
            while j < lines.len() && (lines[j].starts_with(' ') || lines[j].starts_with('\t')) {
                j += 1;
            }
            if let Some(e) = lines.get(j) {
                last = format!("{last}\n{}", e.trim());
            }
            items.push(last);
        }
        i += 1;
    }
    if items.is_empty() {
        // no recognizable block: the last non-empty lines are the most informative
        let tail: Vec<&str> = lines
            .iter()
            .rev()
            .filter(|l| !l.trim().is_empty())
            .take(8)
            .copied()
            .collect();
        if !tail.is_empty() {
            items.push(
                tail.into_iter()
                    .rev()
                    .map(|l| l.trim_end().to_owned())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
    }
    let mut seen = std::collections::HashSet::new();
    items.retain(|x| seen.insert(x.clone()));
    let mut out = Vec::new();
    let mut used = 0usize;
    for it in items.into_iter().take(max_items) {
        let n = it.lines().count();
        if used + n > max_lines && !out.is_empty() {
            break;
        }
        used += n;
        out.push(it);
    }
    out
}

static TSC_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[^\s(][^(\n]*\(\d+,\d+\): error TS\d+").unwrap());

/// Source excerpt of `text` around 1-based `line` (`radius` lines on each side), with line numbers.
pub fn source_excerpt(text: &str, line: u32, radius: u32) -> String {
    let lo = line.saturating_sub(radius).max(1);
    let hi = line + radius;
    text.lines()
        .enumerate()
        .filter(|(i, _)| {
            let n = *i as u32 + 1;
            n >= lo && n <= hi
        })
        .map(|(i, l)| {
            let n = i as u32 + 1;
            let mark = if n == line { ">" } else { " " };
            format!("{mark}{n:>5} | {l}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}
