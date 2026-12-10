//! `BuildCertificate` (`cbir.cert.v1`): content-addressed audit record of a compile/apply/verify run.

use serde::{Deserialize, Serialize};

use crate::jcs::commit_jcs_value;
use crate::schema::{CBIR_CERT_SCHEMA_V1, DOMAIN_CBIR_BUNDLE_ROOT};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GateVerdict {
    /// `"pass"`, `"fail"` or `"skipped"`.
    pub status: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub violations: u32,
}

impl GateVerdict {
    pub fn pass(detail: impl Into<String>) -> Self {
        Self {
            status: "pass".into(),
            detail: detail.into(),
            violations: 0,
        }
    }
    pub fn fail(detail: impl Into<String>, violations: u32) -> Self {
        Self {
            status: "fail".into(),
            detail: detail.into(),
            violations,
        }
    }
    pub fn skipped(detail: impl Into<String>) -> Self {
        Self {
            status: "skipped".into(),
            detail: detail.into(),
            violations: 0,
        }
    }
    pub fn is_pass(&self) -> bool {
        self.status == "pass"
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GateVerdicts {
    pub gate1_uast_parity: GateVerdict,
    pub gate2_boundary_parity: GateVerdict,
    pub gate3_toolchain: GateVerdict,
    pub gate4_oracle: GateVerdict,
    pub gate5_rtce: GateVerdict,
}

impl GateVerdicts {
    pub fn all_pass_or_skipped(&self) -> bool {
        [
            &self.gate1_uast_parity,
            &self.gate2_boundary_parity,
            &self.gate3_toolchain,
            &self.gate4_oracle,
            &self.gate5_rtce,
        ]
        .iter()
        .all(|g| g.status != "fail")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RtceMetrics {
    pub interface_parity: f64,
    pub boundary_recall: f64,
    pub topology_jaccard: f64,
    pub oracle_fidelity: f64,
    pub untouched_byte_identity: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BuildTelemetry {
    pub llm_calls: u64,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    /// Spend is reported to six decimals as a string-safe float (RFC 8785 admits finite floats).
    pub usd_spent: f64,
    pub repair_attempts: u32,
    pub modules_total: u32,
    pub modules_synthesized: u32,
    pub units_synthesized: u32,
    pub tests_passed: u32,
    pub tests_total: u32,
    pub sandbox_backend: String,
    pub wall_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BuildCertificate {
    pub schema_version: String,
    pub mode: String,
    pub input_bundle_root_0c: String,
    pub output_tree_merkle: String,
    pub oracle_lock_0b_verified: bool,
    pub gate_verdicts: GateVerdicts,
    pub rtce: RtceMetrics,
    pub telemetry: BuildTelemetry,
    /// RFC 8785 JCS + BLAKE3 commitment over every field above.
    pub certificate_blake3: String,
}

#[derive(Serialize)]
struct CertView<'a> {
    schema_version: &'a str,
    mode: &'a str,
    input_bundle_root_0c: &'a str,
    output_tree_merkle: &'a str,
    oracle_lock_0b_verified: bool,
    gate_verdicts: &'a GateVerdicts,
    rtce: &'a RtceMetrics,
    telemetry: &'a BuildTelemetry,
}

impl BuildCertificate {
    pub fn new(
        mode: &str,
        input_bundle_root_0c: String,
        output_tree_merkle: String,
        oracle_lock_0b_verified: bool,
        gate_verdicts: GateVerdicts,
        rtce: RtceMetrics,
        telemetry: BuildTelemetry,
    ) -> Self {
        let mut c = Self {
            schema_version: CBIR_CERT_SCHEMA_V1.to_owned(),
            mode: mode.to_owned(),
            input_bundle_root_0c,
            output_tree_merkle,
            oracle_lock_0b_verified,
            gate_verdicts,
            rtce,
            telemetry,
            certificate_blake3: String::new(),
        };
        c.certificate_blake3 = c.compute_commitment();
        c
    }

    pub fn compute_commitment(&self) -> String {
        let view = CertView {
            schema_version: &self.schema_version,
            mode: &self.mode,
            input_bundle_root_0c: &self.input_bundle_root_0c,
            output_tree_merkle: &self.output_tree_merkle,
            oracle_lock_0b_verified: self.oracle_lock_0b_verified,
            gate_verdicts: &self.gate_verdicts,
            rtce: &self.rtce,
            telemetry: &self.telemetry,
        };
        // Certificates reuse the bundle-root domain tag (0x0C): they commit to a bundle-level artifact.
        commit_jcs_value(DOMAIN_CBIR_BUNDLE_ROOT, &view).unwrap_or_default()
    }

    pub fn verify_commitment(&self) -> bool {
        !self.certificate_blake3.is_empty() && self.certificate_blake3 == self.compute_commitment()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Concise human-readable audit report (`BUILD_REPORT.md`). ASCII only.
    pub fn to_markdown(&self) -> String {
        let g = &self.gate_verdicts;
        let row = |name: &str, v: &GateVerdict| {
            format!(
                "| {name} | {} | {} |\n",
                v.status.to_uppercase(),
                v.detail.replace('|', "/")
            )
        };
        let mut s = String::new();
        s.push_str("# BUILD_REPORT\n\n");
        s.push_str(&format!(
            "- Mode: `{}`\n- Input bundle root (0x0C): `{}`\n- Output tree Merkle: `{}`\n- Oracle lock (0x0B) verified: {}\n- Certificate commitment: `{}`\n\n",
            self.mode,
            self.input_bundle_root_0c,
            self.output_tree_merkle,
            self.oracle_lock_0b_verified,
            self.certificate_blake3
        ));
        s.push_str("## Gates\n\n| Gate | Verdict | Detail |\n|---|---|---|\n");
        s.push_str(&row("1 UAST parity", &g.gate1_uast_parity));
        s.push_str(&row("2 Boundary parity", &g.gate2_boundary_parity));
        s.push_str(&row("3 Toolchain", &g.gate3_toolchain));
        s.push_str(&row("4 Oracle", &g.gate4_oracle));
        s.push_str(&row("5 RTCE", &g.gate5_rtce));
        s.push_str(&format!(
            "\n## RTCE metrics\n\n- Interface parity (0x07): {:.3}\n- Boundary recall (0x0A): {:.3}\n- Topology Jaccard: {:.3}\n- Oracle fidelity: {:.3}\n- Untouched byte identity: {:.3}\n",
            self.rtce.interface_parity,
            self.rtce.boundary_recall,
            self.rtce.topology_jaccard,
            self.rtce.oracle_fidelity,
            self.rtce.untouched_byte_identity
        ));
        let t = &self.telemetry;
        s.push_str(&format!(
            "\n## Telemetry\n\n- LLM calls: {}\n- Tokens (prompt / cached / completion): {} / {} / {}\n- Spend (USD): {:.6}\n- Repair attempts: {}\n- Modules synthesized: {} of {}\n- Units synthesized: {}\n- Tests: {} passed of {}\n- Sandbox backend: {}\n- Wall time (ms): {}\n",
            t.llm_calls, t.prompt_tokens, t.cached_tokens, t.completion_tokens, t.usd_spent,
            t.repair_attempts, t.modules_synthesized, t.modules_total, t.units_synthesized,
            t.tests_passed, t.tests_total, t.sandbox_backend, t.wall_ms
        ));
        s
    }
}
