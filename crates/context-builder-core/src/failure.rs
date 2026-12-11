//! Structured failure reporting for Gates 1-5 and the bounded repair loop.
//!
//! Exit 3 and Exit 4 must never be a bare one-line unit id. Every gate or repair failure is captured as a
//! [`FailureReport`]: the failing gate and reason, the exact failing unit(s) with module path, symbol and wave, an
//! attempt-by-attempt history with the `0x0D` diagnostic fingerprint and the top compiler or test lines, the spend
//! so far, and where the staged workspace was preserved. The report is rendered to stderr and, when `--cert-out`
//! is given, written as a `cbir.failure.v1` JSON document (`"passed": false`) next to the success certificate
//! format so headless CI and notebooks can read failure telemetry programmatically.

use serde::{Deserialize, Serialize};

pub const FAILURE_SCHEMA_V1: &str = "cbir.failure.v1";

/// Maximum diagnostics printed or stored per attempt and overall.
pub const MAX_DIAGNOSTICS: usize = 5;
/// Maximum lines of diagnostic text printed per attempt.
pub const MAX_DIAGNOSTIC_LINES: usize = 30;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FailedUnit {
    pub unit_id: String,
    pub module_path: String,
    pub symbol_name: String,
    /// Kahn wave (0-based) of the unit's module; `None` when the schedule is not known (Mode 2).
    pub wave: Option<usize>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AttemptRecord {
    /// 1-based repair round.
    pub attempt: u32,
    /// Gate whose failure triggered the round.
    pub gate: String,
    /// `0x0D` diagnostic fingerprint of the failure and the exact bodies that produced it.
    pub fingerprint_0x0d: String,
    /// Units the round asked the model to repair.
    pub targets: Vec<String>,
    /// Concise top diagnostics of the failure (capped).
    pub diagnostics: Vec<String>,
    /// What the repair model returned (`patched`, `rejected: ...`, `undecodable: ...`, ...).
    pub outcome: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SpendSummary {
    pub llm_calls: u64,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FailureReport {
    pub schema_version: String,
    /// Always `false`; present so success and failure documents share one flag for CI.
    pub passed: bool,
    pub mode: String,
    pub run_id: String,
    /// `repair_exhausted`, `circuit_breaker`, `diverging`, `gate_failed`, `toolchain_failure`, `unattributed`,
    /// `no_repair_model`, `repair_budget`.
    pub reason: String,
    /// `Gate 1` .. `Gate 5`.
    pub gate: String,
    pub message: String,
    /// Environment or toolchain problem the model cannot fix (missing dependencies, interpreter, linker, ...).
    pub toolchain_fault: Option<String>,
    pub units: Vec<FailedUnit>,
    pub attempts: Vec<AttemptRecord>,
    /// Diagnostics of the final failing check (capped).
    pub diagnostics: Vec<String>,
    pub spend: SpendSummary,
    pub sandbox_backend: String,
    pub input_bundle_root_0c: String,
    /// Staged workspace kept for debugging (absent when it was discarded).
    pub stage_dir: Option<String>,
    /// Pass to `--resume` to reuse the checkpointed modules (absent when no checkpoint exists).
    pub resume_run_id: Option<String>,
}

impl FailureReport {
    pub fn new(reason: &str, gate: &str, message: impl Into<String>) -> Self {
        Self {
            schema_version: FAILURE_SCHEMA_V1.to_owned(),
            passed: false,
            reason: reason.to_owned(),
            gate: gate.to_owned(),
            message: message.into(),
            ..Default::default()
        }
    }

    /// One line naming gate, reason, the first failing unit and the first diagnostic.
    pub fn headline(&self) -> String {
        let mut s = format!("{} at {}", self.reason, self.gate);
        if let Some(u) = self.units.first() {
            s.push_str(&format!(
                ": unit {} ({}::{})",
                u.unit_id, u.module_path, u.symbol_name
            ));
            if let Some(w) = u.wave {
                s.push_str(&format!(" wave {w}"));
            }
            if self.units.len() > 1 {
                s.push_str(&format!(" and {} more", self.units.len() - 1));
            }
        }
        if !self.message.is_empty() {
            s.push_str(": ");
            s.push_str(self.message.lines().next().unwrap_or(""));
        }
        s
    }

    /// Human-readable report for stderr (ASCII only, capped).
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str("verification failure report\n");
        s.push_str(&format!("  gate:    {}\n", self.gate));
        s.push_str(&format!("  reason:  {}\n", self.reason));
        if !self.message.is_empty() {
            s.push_str(&format!(
                "  detail:  {}\n",
                self.message.replace('\n', "\n           ")
            ));
        }
        if let Some(f) = &self.toolchain_fault {
            s.push_str(&format!("  fault:   {f}\n"));
        }
        if self.units.is_empty() {
            s.push_str(
                "  units:   none (the failure is not attributable to a synthesized unit body)\n",
            );
        } else {
            s.push_str("  units:\n");
            for u in &self.units {
                let wave = u
                    .wave
                    .map(|w| w.to_string())
                    .unwrap_or_else(|| "n/a".to_owned());
                s.push_str(&format!(
                    "    - unit_id={} module_path={} symbol_name={} wave={}\n",
                    u.unit_id, u.module_path, u.symbol_name, wave
                ));
            }
        }
        if !self.attempts.is_empty() {
            s.push_str("  attempts:\n");
            for a in &self.attempts {
                s.push_str(&format!(
                    "    attempt {} [{}] fingerprint_0x0d={} targets={} outcome={}\n",
                    a.attempt,
                    a.gate,
                    a.fingerprint_0x0d,
                    a.targets.len(),
                    a.outcome
                ));
                push_capped(&mut s, &a.diagnostics, "        ", MAX_DIAGNOSTIC_LINES);
            }
        }
        if !self.diagnostics.is_empty() {
            s.push_str("  final diagnostics:\n");
            push_capped(&mut s, &self.diagnostics, "    ", MAX_DIAGNOSTIC_LINES);
        }
        s.push_str(&format!(
            "  spend:   llm_calls={} prompt_tokens={} completion_tokens={} cost_usd={:.6}\n",
            self.spend.llm_calls,
            self.spend.prompt_tokens,
            self.spend.completion_tokens,
            self.spend.cost_usd
        ));
        if let Some(d) = &self.stage_dir {
            s.push_str(&format!("  staged workspace kept at: {d}\n"));
        }
        if let Some(r) = &self.resume_run_id {
            s.push_str(&format!("  resume with: --resume {r}\n"));
        }
        s
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Markdown twin of `to_json` (written beside `--cert-out`).
    pub fn to_markdown(&self) -> String {
        format!("# BUILD_FAILURE\n\n```text\n{}```\n", self.render())
    }
}

/// Push at most `cap` non-empty lines, each prefixed, noting how many were dropped.
fn push_capped(out: &mut String, items: &[String], prefix: &str, cap: usize) {
    let mut used = 0usize;
    let mut dropped = 0usize;
    for item in items {
        for line in item.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if used < cap {
                out.push_str(prefix);
                out.push_str(line.trim_end());
                out.push('\n');
                used += 1;
            } else {
                dropped += 1;
            }
        }
    }
    if dropped > 0 {
        out.push_str(&format!("{prefix}... {dropped} more lines omitted\n"));
    }
}
