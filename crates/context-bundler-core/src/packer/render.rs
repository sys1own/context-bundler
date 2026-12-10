//! Dual-Mode Output Renderers (`--format md|xml|json`) with Locked-Spine Cascade (`< 4,000` tokens)
//! and Gate 5 Host-Path Fail-Closed Verification (Part 2 §2).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::firewall::host_path::{assert_no_host_path_leaks, sanitize_host_paths};
use crate::firewall::FirewallReport;
use crate::hin::analytics::GraphAnalytics;
use crate::hin::leiden::SubsystemCluster;
use crate::hin::CodeHinGraph;
use crate::packer::{count_tokens, solve_mckp_expanding_core, FidelityLevel, PackResult};
use crate::uast::FileUast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Md,
    Xml,
    Json,
}

/// Optional LLM-synthesized semantic attachments (populated in `--llm` mode, `None` in `--no-llm`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmSemanticBundle {
    pub spine_json: Option<serde_json::Value>,
    pub cluster_cards: Vec<serde_json::Value>,
    pub grounding_fidelity_score: f64,
    pub emitted_anchor_purity: f64,
    pub pruned_references: usize,
    pub clusters_cache_hit: usize,
    pub clusters_llm_distilled: usize,
    pub clusters_fallback_deterministic: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderInputMetadata {
    pub repo_name: String,
    pub repo_merkle_blake3: String,
    pub graph_blake3: String,
    pub manifest_blake3: String,
    pub budget_tokens: usize,
    pub mode: String, // "deterministic" | "llm"
    pub focus: Vec<String>,
    pub diff_ref: String,
}

#[derive(Debug, Clone)]
pub struct RenderedBundle {
    pub content: String,
    pub output_tokens: usize,
    pub raw_repo_tokens: usize,
    pub compression_ratio: f64,
    pub files_included: usize,
    pub utility_retained_pct: f64,
}

/// Render the final context bundle in Markdown, XML, or JSON while strictly enforcing
/// `output_tokens <= budget_tokens` (including the `< 4,000` token locked-spine cascade).
#[allow(clippy::too_many_arguments)]
pub fn render_bundle(
    meta: &RenderInputMetadata,
    files: &[FileUast],
    hin: &CodeHinGraph,
    analytics: &GraphAnalytics,
    clusters: &[SubsystemCluster],
    firewall: &FirewallReport,
    llm_bundle: Option<&LlmSemanticBundle>,
    format: OutputFormat,
) -> Result<RenderedBundle> {
    let raw_repo_tokens: usize = files.iter().map(|f| f.approx_tokens as usize).sum();
    let tight_spine = meta.budget_tokens < 4_000;

    // 1. Build locked architectural spine first
    let spine_section = build_locked_spine_md(
        meta,
        files,
        hin,
        analytics,
        clusters,
        firewall,
        llm_bundle,
        tight_spine,
    );
    let spine_tokens = count_tokens(&spine_section);

    // 2. Reserve headroom for format wrapper + spine, then run MCKP over remaining budget
    let wrapper_overhead = match format {
        OutputFormat::Md => 32,
        OutputFormat::Xml => 96,
        OutputFormat::Json => 160,
    };
    let available_for_files = meta
        .budget_tokens
        .saturating_sub(spine_tokens)
        .saturating_sub(wrapper_overhead);

    let pack: PackResult =
        solve_mckp_expanding_core(files, analytics, available_for_files, &meta.focus);

    let mut content = match format {
        OutputFormat::Md => assemble_markdown(&spine_section, &pack, llm_bundle),
        OutputFormat::Xml => assemble_xml(meta, &spine_section, &pack),
        OutputFormat::Json => {
            assemble_json_budgeted(meta, hin, analytics, clusters, &pack, llm_bundle)?
        }
    };

    // Strict output_tokens <= budget_tokens enforcement (trim trailing sections if BPE boundary pushed over)
    let mut output_tokens = count_tokens(&content);
    if output_tokens > meta.budget_tokens && format != OutputFormat::Json {
        content = hard_trim_to_budget(&content, meta.budget_tokens);
        output_tokens = count_tokens(&content);
    }

    // Gate 5: Fail-closed host-path leak check
    let sanitized = sanitize_host_paths(&content);
    assert_no_host_path_leaks(&sanitized)?;

    let compression_ratio = if output_tokens > 0 {
        (raw_repo_tokens as f64) / (output_tokens as f64)
    } else {
        1.0
    };
    let utility_retained_pct = if pack.max_possible_utility > 0.0 {
        (pack.total_utility / pack.max_possible_utility) * 100.0
    } else {
        100.0
    };

    Ok(RenderedBundle {
        content: sanitized,
        output_tokens,
        raw_repo_tokens,
        compression_ratio,
        files_included: pack.packed_files.len(),
        utility_retained_pct,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_locked_spine_md(
    meta: &RenderInputMetadata,
    files: &[FileUast],
    hin: &CodeHinGraph,
    analytics: &GraphAnalytics,
    clusters: &[SubsystemCluster],
    firewall: &FirewallReport,
    llm_bundle: Option<&LlmSemanticBundle>,
    tight_spine: bool,
) -> String {
    let mut out = String::new();

    // Machine-readable provenance header for `context-bundler check`
    out.push_str(&format!(
        "<!-- context-bundler:manifest_blake3={} repo_merkle={} graph_blake3={} budget={} mode={} -->\n",
        meta.manifest_blake3, meta.repo_merkle_blake3, meta.graph_blake3, meta.budget_tokens, meta.mode
    ));
    out.push_str(&format!(
        "# Repository Context Map: `{}`\n\n",
        meta.repo_name
    ));

    // Summary stats
    let total_syms: usize = files.iter().map(|f| f.symbols.len()).sum();
    let bridges = hin.cross_boundary_edges();
    out.push_str(&format!(
        "- **Mode:** `{}` | **Files:** {} admitted ({} skipped by firewall) | **Symbols:** {} | **Code-HIN Edges:** {} ({} cross-boundary) | **Clusters:** {}\n",
        meta.mode,
        files.len(),
        firewall.files_skipped_secret_denylist
            + firewall.files_skipped_binary
            + firewall.files_skipped_vendor_or_generated,
        total_syms,
        hin.edge_count(),
        bridges.len(),
        clusters.len()
    ));
    if !meta.focus.is_empty() {
        out.push_str(&format!("- **Focus:** `{}`\n", meta.focus.join("`, `")));
    }
    if !meta.diff_ref.is_empty() {
        out.push_str(&format!("- **Git Diff Scope:** `{}`\n", meta.diff_ref));
    }
    out.push('\n');

    // Executable CI / Build / Test Commands
    if !hin.ci_commands.is_empty() {
        out.push_str("## Executable Build & Test Commands\n");
        let cap = if tight_spine { 5 } else { 15 };
        for cmd in hin.ci_commands.iter().take(cap) {
            out.push_str(&format!("- `{cmd}`\n"));
        }
        out.push('\n');
    }

    // LLM Pass-2 Architectural Spine (if present)
    if let Some(llm) = llm_bundle {
        if let Some(spine) = &llm.spine_json {
            out.push_str("## Architectural Spine (LLM-Synthesized, Grounding-Verified)\n");
            if let Some(summary) = spine.get("repo_summary").and_then(|v| v.as_str()) {
                out.push_str(&format!("{summary}\n\n"));
            }
            if let Some(invs) = spine
                .get("system_wide_invariants")
                .and_then(|v| v.as_array())
            {
                if !invs.is_empty() {
                    out.push_str("### System-Wide Invariants\n");
                    for item in invs.iter().take(if tight_spine { 4 } else { 12 }) {
                        if let Some(s) = item.as_str() {
                            out.push_str(&format!("- **[!INV]** {s}\n"));
                        }
                    }
                    out.push('\n');
                }
            }
            if let Some(traps) = spine
                .get("top_modification_traps")
                .and_then(|v| v.as_array())
            {
                if !traps.is_empty() {
                    out.push_str("### Top Modification Traps\n");
                    for item in traps.iter().take(if tight_spine { 3 } else { 10 }) {
                        if let Some(s) = item.as_str() {
                            out.push_str(&format!("- **[TRAP]** {s}\n"));
                        }
                    }
                    out.push('\n');
                }
            }
        }
    }

    // Kahn Architectural Layer Map
    out.push_str("## Kahn Architectural Layers\n");
    let mut by_layer: BTreeMap<usize, Vec<(&str, f64)>> = BTreeMap::new();
    for fa in analytics.file_scores.values() {
        by_layer
            .entry(fa.kahn_layer)
            .or_default()
            .push((fa.rel_path.as_str(), fa.centrality));
    }
    let files_per_layer = if tight_spine { 4 } else { 10 };
    for (layer, mut items) in by_layer {
        items.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let names: Vec<String> = items
            .iter()
            .take(files_per_layer)
            .map(|(p, c)| format!("`{p}` ({c:.2})"))
            .collect();
        let extra = items.len().saturating_sub(files_per_layer);
        if extra > 0 {
            out.push_str(&format!(
                "- **Layer {layer}:** {} *(+{extra} more)*\n",
                names.join(", ")
            ));
        } else {
            out.push_str(&format!("- **Layer {layer}:** {}\n", names.join(", ")));
        }
    }
    out.push('\n');

    // SCC Cycle Diagnostics (if any)
    if !analytics.scc_cycles.is_empty() {
        out.push_str("## Dependency Cycle Diagnostics (Tarjan SCC)\n");
        for (i, cyc) in analytics.scc_cycles.iter().take(5).enumerate() {
            let tag = if cyc.is_giant { " [GIANT_SCC]" } else { "" };
            let cap = if tight_spine { 5 } else { 10 };
            if cyc.files.len() > cap {
                let shown = cyc.files[..cap].join("` <-> `");
                let rem = cyc.files.len() - cap;
                out.push_str(&format!(
                    "- **Cycle #{}{} ({} files):** `{}` *(+{rem} more)*\n",
                    i + 1,
                    tag,
                    cyc.files.len(),
                    shown
                ));
            } else {
                out.push_str(&format!(
                    "- **Cycle #{}{}:** `{}`\n",
                    i + 1,
                    tag,
                    cyc.files.join("` <-> `")
                ));
            }
            for (src, dst) in cyc.feedback_arc_targets.iter().take(3) {
                out.push_str(&format!("  - Feedback-arc target: `{src}` -> `{dst}`\n"));
            }
        }
        out.push('\n');
    }

    // Cross-Boundary Contracts Table (capped to top 25 under tight spine)
    if !bridges.is_empty() {
        out.push_str("## Cross-Boundary Contracts\n");
        out.push_str("| Kind | Source | Target | Conf |\n|---|---|---|---|\n");
        let cap = if tight_spine { 12 } else { 25 };
        for e in bridges.iter().take(cap) {
            out.push_str(&format!(
                "| `{:?}` | `{}` | `{}` | {:.2} |\n",
                e.kind, e.src, e.dst, e.confidence
            ));
        }
        out.push('\n');
    }

    // Hard Invariants extracted from source comments
    let mut hard_invs: Vec<(&str, &str)> = Vec::new();
    for f in files {
        for inv in &f.invariants {
            hard_invs.push((f.rel_path.as_str(), inv.as_str()));
        }
    }
    if !hard_invs.is_empty() {
        out.push_str("## Hard Architectural Invariants (`!INV`)\n");
        let cap = if tight_spine { 8 } else { 32 };
        for (path, inv) in hard_invs.iter().take(cap) {
            let text = if tight_spine && inv.len() > 120 {
                &inv[..120]
            } else {
                inv
            };
            out.push_str(&format!("- `{path}` — {text}\n"));
        }
        out.push('\n');
    }

    out
}

fn assemble_markdown(
    spine: &str,
    pack: &PackResult,
    llm_bundle: Option<&LlmSemanticBundle>,
) -> String {
    let mut out = String::from(spine);

    if let Some(llm) = llm_bundle {
        if !llm.cluster_cards.is_empty() {
            out.push_str("## Subsystem Cluster Cards\n\n");
            for card in &llm.cluster_cards {
                let cid = card
                    .get("cluster_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("cluster");
                let title = card.get("title").and_then(|v| v.as_str()).unwrap_or(cid);
                let purpose = card.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
                out.push_str(&format!("### {title} (`{cid}`)\n{purpose}\n\n"));
            }
        }
    }

    if !pack.packed_files.is_empty() {
        out.push_str("## MCKP-Packed Structural Module Map\n\n");
        for pf in &pack.packed_files {
            out.push_str(&pf.rendered_block);
        }
    }

    out
}

fn assemble_xml(meta: &RenderInputMetadata, spine: &str, pack: &PackResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "<repository_context repo=\"{}\" manifest_blake3=\"{}\" repo_merkle=\"{}\" budget_tokens=\"{}\" mode=\"{}\">\n",
        xml_escape(&meta.repo_name),
        meta.manifest_blake3,
        meta.repo_merkle_blake3,
        meta.budget_tokens,
        meta.mode
    ));
    out.push_str("  <architectural_spine><![CDATA[\n");
    out.push_str(spine);
    out.push_str("  ]]></architectural_spine>\n");
    out.push_str("  <modules>\n");
    for pf in &pack.packed_files {
        out.push_str(&format!(
            "    <module path=\"{}\" fidelity=\"{:?}\" centrality=\"{:.3}\" kahn_layer=\"{}\"><![CDATA[\n{}    ]]></module>\n",
            xml_escape(&pf.rel_path),
            pf.fidelity,
            pf.centrality,
            pf.kahn_layer,
            pf.rendered_block
        ));
    }
    out.push_str("  </modules>\n</repository_context>\n");
    out
}

fn assemble_json_budgeted(
    meta: &RenderInputMetadata,
    hin: &CodeHinGraph,
    analytics: &GraphAnalytics,
    clusters: &[SubsystemCluster],
    pack: &PackResult,
    llm_bundle: Option<&LlmSemanticBundle>,
) -> Result<String> {
    #[derive(Serialize)]
    struct PackedModuleJson<'a> {
        rel_path: &'a str,
        fidelity: FidelityLevel,
        tokens: usize,
        centrality: f64,
        kahn_layer: usize,
        structural_summary: &'a str,
    }

    let all_modules: Vec<PackedModuleJson<'_>> = pack
        .packed_files
        .iter()
        .map(|pf| PackedModuleJson {
            rel_path: &pf.rel_path,
            fidelity: pf.fidelity,
            tokens: pf.tokens,
            centrality: pf.centrality,
            kahn_layer: pf.kahn_layer,
            structural_summary: &pf.rendered_block,
        })
        .collect();

    let bridges = hin.cross_boundary_edges();
    let bridges_slice = &bridges[..bridges.len().min(25)];

    let build_payload = |mod_limit: usize| -> Result<String> {
        let payload = serde_json::json!({
            "metadata": meta,
            "analytics": {
                "max_kahn_layer": analytics.max_kahn_layer,
                "scc_cycles": analytics.scc_cycles,
            },
            "clusters": clusters,
            "cross_boundary_bridges": bridges_slice,
            "ci_commands": hin.ci_commands,
            "llm_semantics": llm_bundle,
            "modules": &all_modules[..mod_limit],
        });
        Ok(serde_json::to_string(&payload)?)
    };

    // Binary search largest module prefix that strictly satisfies count_tokens(json) <= budget_tokens
    let full = build_payload(all_modules.len())?;
    if count_tokens(&full) <= meta.budget_tokens {
        return Ok(full);
    }
    let mut lo = 0usize;
    let mut hi = all_modules.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let cand = build_payload(mid)?;
        if count_tokens(&cand) <= meta.budget_tokens {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    build_payload(lo)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Hard-trim trailing lines until `count_tokens(text) <= budget_tokens`.
fn hard_trim_to_budget(text: &str, budget: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut lo = 0usize;
    let mut hi = lines.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let cand = lines[..mid].join("\n");
        if count_tokens(&cand) <= budget.saturating_sub(12) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut trimmed = lines[..lo].join("\n");
    trimmed.push_str("\n\n<!-- truncated to satisfy strict token budget -->\n");
    trimmed
}

/// Extract `repo_merkle=<hash>` from a previously rendered Markdown or XML manifest file.
pub fn extract_manifest_merkle(content: &str) -> Option<String> {
    if let Some(pos) = content.find("repo_merkle=") {
        let rest = &content[pos + "repo_merkle=".len()..];
        let trimmed = rest.trim_start_matches('"');
        let hex: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if hex.len() == 64 {
            return Some(hex);
        }
    }
    // JSON manifest support
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
        if let Some(h) = val
            .get("metadata")
            .and_then(|m| m.get("repo_merkle_blake3"))
            .and_then(|v| v.as_str())
        {
            if h.len() == 64 {
                return Some(h.to_owned());
            }
        }
    }
    None
}
