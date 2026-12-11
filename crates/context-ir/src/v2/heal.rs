//! `heal` / `fmt`: rewrite arbitrary (LLM-damaged) `cbir.v2` text into the canonical form.

use crate::v2::emitter::{emit_dev, emit_patch_overlay};
use crate::v2::parser::tolerant::{RecoveryReport, parse_dev};

#[derive(Debug, Clone)]
pub struct HealOutput {
    /// Canonical rendering of whatever could be recovered.
    pub text: String,
    pub report: RecoveryReport,
    /// `true` when `text` differs from the input.
    pub changed: bool,
    /// `true` when the input held only `@patch` ops (no `@mod`).
    pub patch_only: bool,
}

/// Parse tolerantly and re-emit canonically. Idempotent: `heal(heal(x).text).text == heal(x).text`.
pub fn heal_text(input: &str) -> HealOutput {
    let pr = parse_dev(input);
    let mut report = pr.report;
    let patch_only = pr.doc.modules.is_empty()
        && pr.doc.manifests.is_empty()
        && !pr.doc.patches.is_empty()
        && !input.contains("\n@mod ")
        && !input.starts_with("@mod ");
    let text = if patch_only {
        let mut s = String::new();
        for p in &pr.doc.patches {
            s.push_str(&emit_patch_overlay(p));
        }
        s
    } else {
        emit_dev(&pr.doc)
    };
    let changed = text != input;
    report.diffs = line_diff(input, &text, 400);
    HealOutput {
        text,
        report,
        changed,
        patch_only,
    }
}

/// `fmt` is `heal` that refuses to rewrite when the parser had to fail closed.
pub fn fmt_text(input: &str) -> Result<HealOutput, HealOutput> {
    let h = heal_text(input);
    if h.report.fail_closed { Err(h) } else { Ok(h) }
}

/// Compact line diff: `-<line>: old` / `+<line>: new` entries (at most `cap`).
pub fn line_diff(a: &str, b: &str, cap: usize) -> Vec<String> {
    let x: Vec<&str> = a.lines().collect();
    let y: Vec<&str> = b.lines().collect();
    let mut pre = 0;
    while pre < x.len() && pre < y.len() && x[pre] == y[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < x.len() - pre && suf < y.len() - pre && x[x.len() - 1 - suf] == y[y.len() - 1 - suf]
    {
        suf += 1;
    }
    let xm = &x[pre..x.len() - suf];
    let ym = &y[pre..y.len() - suf];
    let mut out = Vec::new();
    if xm.len() * ym.len() > 4_000_000 {
        out.push(format!(
            "~ {} line(s) replaced by {} line(s) starting at line {}",
            xm.len(),
            ym.len(),
            pre + 1
        ));
        return out;
    }
    // LCS table (suffix form) over the differing middle
    let (n, m) = (xm.len(), ym.len());
    let mut t = vec![0u32; (n + 1) * (m + 1)];
    let idx = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[idx(i, j)] = if xm[i] == ym[j] {
                t[idx(i + 1, j + 1)] + 1
            } else {
                t[idx(i + 1, j)].max(t[idx(i, j + 1)])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < n || j < m {
        if out.len() >= cap {
            out.push("... (diff truncated)".to_owned());
            break;
        }
        if i < n && j < m && xm[i] == ym[j] {
            i += 1;
            j += 1;
        } else if j >= m || (i < n && t[idx(i + 1, j)] >= t[idx(i, j + 1)]) {
            out.push(format!("-{}: {}", pre + i + 1, xm[i]));
            i += 1;
        } else {
            out.push(format!("+{}: {}", pre + j + 1, ym[j]));
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heal_is_idempotent_and_fixes_noise() {
        let src = "Here you go:\n```cbir\n@patch\n  @edit fn src/a.rs::add\n    preconditions: a >= 0\n```\nThanks\n";
        let h = heal_text(src);
        assert!(h.changed && h.patch_only, "{}", h.text);
        assert!(!h.report.fail_closed);
        let h2 = heal_text(&h.text);
        assert_eq!(h2.text, h.text, "idempotent");
        assert!(!h2.changed);
    }

    #[test]
    fn diff_reports_changed_lines() {
        let d = line_diff("a\nb\nc\n", "a\nx\nc\n", 10);
        assert_eq!(d, vec!["-2: b".to_owned(), "+2: x".to_owned()]);
    }
}
