//! Dual-Mode Output Renderers (`--format md|xml|json`) with:
//! - Hard Per-Section Token Budget Envelopes (Fix 1: Locked Spine <= 25%, Pass-2 Spine <= 10%,
//!   Cluster Cards <= 25% sorted by centrality, MCKP Module Map >= 40% guaranteed floor)
//! - Protocol-Stratified Cross-Boundary Contracts (Fix 5a)
//! - Pass-2 ArchitecturalSpine + Provenance Header + Cluster File Lists (Fix 3)
//! - Extracted Hard Invariants, Firewall & Parse Diagnostics, Test/Docs Footprint (Fix 2c & Fix 7a)
//! - Gate 5 Host-Path Fail-Closed Verification.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::firewall::host_path::{assert_no_host_path_leaks, sanitize_host_paths};
use crate::firewall::FirewallReport;
use crate::hin::analytics::GraphAnalytics;
use crate::hin::leiden::SubsystemCluster;
use crate::hin::{CodeHinGraph, HinEdge, HinEdgeKind};
use crate::packer::{count_tokens, solve_mckp_expanding_core, FidelityLevel, PackResult};
use crate::uast::{FileRole, FileUast, ParseStatus};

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
    #[serde(default)]
    pub model_id: String,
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
/// per-section budget envelopes (MCKP >= 40% floor) and `output_tokens <= budget_tokens`.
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

    // Hard per-section token envelopes (Fix 1)
    let spine_cap = (meta.budget_tokens * 25) / 100;
    let pass2_cap = if llm_bundle.is_some() {
        (meta.budget_tokens * 10) / 100
    } else {
        0
    };
    let cards_cap = if llm_bundle.is_some() {
        (meta.budget_tokens * 25) / 100
    } else {
        0
    };
    let mckp_floor = (meta.budget_tokens * 40) / 100;

    // 1. Locked Architectural Spine (capped <= 25% of budget)
    let raw_spine =
        build_locked_spine_md(meta, files, hin, analytics, clusters, firewall, tight_spine);
    let spine_section = cap_section_to_budget(&raw_spine, spine_cap.max(400));
    let spine_tokens = count_tokens(&spine_section);

    // 2. Pass-2 Architectural Synthesis + Provenance Header (<= 10% of budget)
    let pass2_section = if let Some(llm) = llm_bundle {
        let raw_p2 = build_pass2_spine_md(llm, clusters.len(), tight_spine);
        cap_section_to_budget(&raw_p2, pass2_cap.max(200))
    } else {
        String::new()
    };
    let pass2_tokens = count_tokens(&pass2_section);

    // 3. Pass-1 Subsystem Cluster Cards sorted by descending centrality (<= 25% of budget)
    let cards_section = if let Some(llm) = llm_bundle {
        build_cluster_cards_md(llm, clusters, cards_cap)
    } else {
        String::new()
    };
    let cards_tokens = count_tokens(&cards_section);

    // 4. MCKP-Packed Structural Module Map (guaranteed >= 40% floor, prioritizing Production files)
    let wrapper_overhead = match format {
        OutputFormat::Md => 48,
        OutputFormat::Xml => 120,
        OutputFormat::Json => 180,
    };
    let used_before_mckp = spine_tokens + pass2_tokens + cards_tokens + wrapper_overhead;
    let available_for_files = meta
        .budget_tokens
        .saturating_sub(used_before_mckp)
        .max(mckp_floor.min(meta.budget_tokens.saturating_sub(spine_tokens + 64)));

    // Prefer Production + ConfigManifest files for MCKP so tests/docs never starve production code
    let prod_files: Vec<FileUast> = files
        .iter()
        .filter(|f| matches!(f.role, FileRole::Production | FileRole::ConfigManifest))
        .cloned()
        .collect();
    let mckp_pool: &[FileUast] = if prod_files.is_empty() {
        files
    } else {
        &prod_files
    };

    let pack: PackResult =
        solve_mckp_expanding_core(mckp_pool, analytics, available_for_files, &meta.focus);

    let mut content = match format {
        OutputFormat::Md => {
            assemble_markdown(&spine_section, &pass2_section, &cards_section, &pack)
        }
        OutputFormat::Xml => {
            assemble_xml(meta, &spine_section, &pass2_section, &cards_section, &pack)
        }
        OutputFormat::Json => {
            assemble_json_budgeted(meta, hin, analytics, clusters, &pack, llm_bundle)?
        }
    };

    // Strict output_tokens <= budget_tokens enforcement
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

fn cap_section_to_budget(text: &str, max_tokens: usize) -> String {
    if count_tokens(text) <= max_tokens {
        return text.to_owned();
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut lo = 0usize;
    let mut hi = lines.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let cand = lines[..mid].join("\n");
        if count_tokens(&cand) <= max_tokens.saturating_sub(10) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut out = lines[..lo].join("\n");
    out.push_str("\n\n");
    out
}

#[allow(clippy::too_many_arguments)]
fn build_locked_spine_md(
    meta: &RenderInputMetadata,
    files: &[FileUast],
    hin: &CodeHinGraph,
    analytics: &GraphAnalytics,
    clusters: &[SubsystemCluster],
    firewall: &FirewallReport,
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

    let total_syms: usize = files.iter().map(|f| f.symbols.len()).sum();
    let bridges = hin.cross_boundary_edges();
    let skipped_total = firewall.files_skipped_secret_denylist
        + firewall.files_skipped_binary
        + firewall.files_skipped_vendor_or_generated
        + firewall.files_skipped_symlink_escape;
    out.push_str(&format!(
        "- **Mode:** `{}` | **Files:** {} admitted ({} skipped by firewall) | **Symbols:** {} | **Code-HIN Edges:** {} ({} cross-boundary) | **Production Clusters:** {}\n",
        meta.mode,
        files.len(),
        skipped_total,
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

    // Executable Build & Test Commands
    if !hin.ci_commands.is_empty() {
        out.push_str("## Executable Build & Test Commands\n");
        let cap = if tight_spine { 5 } else { 14 };
        for cmd in hin.ci_commands.iter().take(cap) {
            out.push_str(&format!("- `{cmd}`\n"));
        }
        out.push('\n');
    }

    // Kahn Architectural Layer Map (Production files ONLY — zero Test/Docs/Fixture!) (Fix 4b)
    out.push_str("## Kahn Architectural Layers (Production)\n");
    let mut by_layer: BTreeMap<usize, Vec<(&str, f64)>> = BTreeMap::new();
    for fa in analytics.file_scores.values() {
        if fa.role == FileRole::Production {
            by_layer
                .entry(fa.kahn_layer)
                .or_default()
                .push((fa.rel_path.as_str(), fa.centrality));
        }
    }
    let files_per_layer = if tight_spine { 4 } else { 8 };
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

    // Protocol-Stratified Cross-Boundary Contracts (Fix 5a)
    if !bridges.is_empty() {
        out.push_str("## Cross-Boundary Contracts\n");
        out.push_str("| Kind | Source | Target | Conf |\n|---|---|---|---|\n");

        let mut http_sse: Vec<&HinEdge> = Vec::new();
        let mut ffi: Vec<&HinEdge> = Vec::new();
        let mut cli_env: Vec<&HinEdge> = Vec::new();

        for e in &bridges {
            match e.kind {
                HinEdgeKind::HttpApiBridge | HinEdgeKind::SseEventBridge => http_sse.push(e),
                HinEdgeKind::FfiBridge => ffi.push(e),
                HinEdgeKind::CliDispatch => cli_env.push(e),
                _ => {}
            }
        }

        let (q_http, q_ffi, q_cli) = if tight_spine { (4, 4, 3) } else { (10, 10, 5) };

        let mut omitted_parts = Vec::new();
        for (bucket, quota, label) in [
            (&http_sse, q_http, "HTTP/SSE"),
            (&ffi, q_ffi, "FFI"),
            (&cli_env, q_cli, "CLI"),
        ] {
            for e in bucket.iter().take(quota) {
                out.push_str(&format!(
                    "| `{:?}` | `{}` | `{}` | {:.2} |\n",
                    e.kind, e.src, e.dst, e.confidence
                ));
            }
            if bucket.len() > quota {
                omitted_parts.push(format!("+{} {label}", bucket.len() - quota));
            }
        }
        if !omitted_parts.is_empty() {
            out.push_str(&format!(
                "\n*Remaining cross-boundary edges omitted for budget: {}*\n",
                omitted_parts.join(", ")
            ));
        }
        out.push('\n');
    }

    // SCC Cycle Diagnostics (if any)
    if !analytics.scc_cycles.is_empty() {
        out.push_str("## Dependency Cycle Diagnostics (Tarjan SCC)\n");
        for (i, cyc) in analytics.scc_cycles.iter().take(5).enumerate() {
            let tag = if cyc.is_giant { " [GIANT_SCC]" } else { "" };
            let cap = if tight_spine { 4 } else { 8 };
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

    // Extracted Hard Invariants (Fix 7a)
    let mut hard_invs: Vec<(&str, &str)> = Vec::new();
    for f in files {
        for inv in &f.invariants {
            hard_invs.push((f.rel_path.as_str(), inv.as_str()));
        }
    }
    if !hard_invs.is_empty() {
        out.push_str("## Extracted Hard Invariants\n");
        let cap = if tight_spine { 5 } else { 16 };
        for (path, inv) in hard_invs.iter().take(cap) {
            let text = if tight_spine && inv.len() > 120 {
                &inv[..120]
            } else {
                inv
            };
            out.push_str(&format!("- `{path}` — {text}\n"));
        }
        if hard_invs.len() > cap {
            out.push_str(&format!(
                "- *(+{} more invariants)*\n",
                hard_invs.len() - cap
            ));
        }
        out.push('\n');
    }

    // Firewall & Parse Diagnostics (Fix 7a)
    let partial_files: Vec<&str> = files
        .iter()
        .filter(|f| f.parse_status == ParseStatus::PartialRecovered)
        .map(|f| f.rel_path.as_str())
        .collect();
    let lexical_files: Vec<&str> = files
        .iter()
        .filter(|f| f.parse_status == ParseStatus::FallbackLexical)
        .map(|f| f.rel_path.as_str())
        .collect();
    let total_redactions: u32 = files.iter().map(|f| f.redaction_count).sum();
    out.push_str("## Firewall & Parse Diagnostics\n");
    out.push_str(&format!(
        "- Skipped: {} total (secrets/env={}, binary={}, vendor/lock/generated={}, symlink_escape={}) | Inline redactions: {}\n",
        skipped_total,
        firewall.files_skipped_secret_denylist,
        firewall.files_skipped_binary,
        firewall.files_skipped_vendor_or_generated,
        firewall.files_skipped_symlink_escape,
        total_redactions
    ));
    if !partial_files.is_empty() {
        out.push_str(&format!(
            "- PartialRecovered ({}): `{}`\n",
            partial_files.len(),
            partial_files
                .iter()
                .take(6)
                .copied()
                .collect::<Vec<_>>()
                .join("`, `")
        ));
    }
    if !lexical_files.is_empty() {
        out.push_str(&format!(
            "- FallbackLexical ({}): `{}`\n",
            lexical_files.len(),
            lexical_files
                .iter()
                .take(6)
                .copied()
                .collect::<Vec<_>>()
                .join("`, `")
        ));
    }
    out.push('\n');

    // Compact Test & Documentation Footprint (Fix 2c)
    let mut test_dirs: BTreeMap<&str, usize> = BTreeMap::new();
    let mut doc_paths: Vec<&str> = Vec::new();
    let mut fixture_count = 0usize;
    for f in files {
        match f.role {
            FileRole::Test => {
                let d = f.rel_path.rsplit_once('/').map_or(".", |(d, _)| d);
                *test_dirs.entry(d).or_insert(0) += 1;
            }
            FileRole::Docs => doc_paths.push(f.rel_path.as_str()),
            FileRole::Fixture => fixture_count += 1,
            _ => {}
        }
    }
    if !test_dirs.is_empty() || !doc_paths.is_empty() || fixture_count > 0 {
        out.push_str("## Test & Documentation Footprint\n");
        if !test_dirs.is_empty() {
            let summary: Vec<String> = test_dirs
                .iter()
                .take(8)
                .map(|(d, c)| format!("`{d}/` ({c})"))
                .collect();
            out.push_str(&format!("- **Test Suites:** {}\n", summary.join(", ")));
        }
        if !doc_paths.is_empty() {
            let shown: Vec<&str> = doc_paths.iter().take(8).copied().collect();
            let extra = doc_paths.len().saturating_sub(shown.len());
            if extra > 0 {
                out.push_str(&format!(
                    "- **Docs ({}):** `{}` *(+{extra} more)*\n",
                    doc_paths.len(),
                    shown.join("`, `")
                ));
            } else {
                out.push_str(&format!(
                    "- **Docs ({}):** `{}`\n",
                    doc_paths.len(),
                    shown.join("`, `")
                ));
            }
        }
        if fixture_count > 0 {
            out.push_str(&format!("- **Fixtures/Data:** {fixture_count} files\n"));
        }
        out.push('\n');
    }

    out
}

fn build_pass2_spine_md(
    llm: &LlmSemanticBundle,
    total_clusters: usize,
    tight_spine: bool,
) -> String {
    let mut out = String::new();
    let ok_clusters = llm.clusters_cache_hit + llm.clusters_llm_distilled;
    let model = if llm.model_id.is_empty() {
        "llm"
    } else {
        &llm.model_id
    };
    out.push_str(&format!(
        "> [LLM-DISTILLED | MODEL: {model} | GFS_raw: {:.3} | PURITY: {:.3} | CLUSTERS: {ok_clusters}/{total_clusters} (FALLBACK: {})]\n\n",
        llm.grounding_fidelity_score,
        llm.emitted_anchor_purity,
        llm.clusters_fallback_deterministic
    ));

    if let Some(spine) = &llm.spine_json {
        out.push_str("## Architectural Spine (Pass-2 Synthesis)\n");
        if let Some(summary) = spine.get("repo_summary").and_then(|v| v.as_str()) {
            out.push_str(&format!("{summary}\n\n"));
        }
        if let Some(flows) = spine.get("critical_data_flows").and_then(|v| v.as_array()) {
            if !flows.is_empty() {
                out.push_str("### Critical Data Flows\n");
                for item in flows.iter().take(if tight_spine { 3 } else { 6 }) {
                    if let Some(s) = item.as_str() {
                        out.push_str(&format!("- {s}\n"));
                    }
                }
                out.push('\n');
            }
        }
        if let Some(invs) = spine
            .get("system_wide_invariants")
            .and_then(|v| v.as_array())
        {
            if !invs.is_empty() {
                out.push_str("### System-Wide Invariants\n");
                for item in invs.iter().take(if tight_spine { 3 } else { 8 }) {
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
                for item in traps.iter().take(if tight_spine { 3 } else { 6 }) {
                    if let Some(s) = item.as_str() {
                        out.push_str(&format!("- **[TRAP]** {s}\n"));
                    }
                }
                out.push('\n');
            }
        }
    }
    out
}

/// Render Pass-1 Subsystem Cluster Cards sorted strictly by descending cluster centrality,
/// bounded within `max_tokens` (<= 25% envelope), with explicit member `**Files:**` on every card
/// and a compact 1-line index for overflow clusters (Fix 1 & Fix 3b).
fn build_cluster_cards_md(
    llm: &LlmSemanticBundle,
    clusters: &[SubsystemCluster],
    max_tokens: usize,
) -> String {
    if llm.cluster_cards.is_empty() || max_tokens < 80 {
        return String::new();
    }

    let cluster_by_id: HashMap<&str, &SubsystemCluster> = clusters
        .iter()
        .map(|c| (c.cluster_id.as_str(), c))
        .collect();
    let card_by_id: HashMap<&str, &serde_json::Value> = llm
        .cluster_cards
        .iter()
        .filter_map(|v| {
            v.get("cluster_id")
                .and_then(|id| id.as_str())
                .map(|id| (id, v))
        })
        .collect();

    // `clusters` is already sorted strictly by descending `centrality_score`
    let mut out = String::from("## Subsystem Cluster Cards (Centrality-Ranked)\n\n");
    let mut used = count_tokens(&out);
    let mut overflow_index: Vec<String> = Vec::new();

    for c in clusters {
        let Some(card) = card_by_id.get(c.cluster_id.as_str()) else {
            continue;
        };
        let title = card
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or(&c.cluster_id);
        let purpose = card.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
        let files_list = c
            .files
            .iter()
            .take(8)
            .map(|f| format!("`{f}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let files_suffix = if c.files.len() > 8 {
            format!(" *(+{} more)*", c.files.len() - 8)
        } else {
            String::new()
        };

        let mut block = format!(
            "### {title} (`{}` | centrality={:.2})\n**Files:** {files_list}{files_suffix}\n{purpose}\n\n",
            c.cluster_id, c.centrality_score
        );
        // Include top-2 contracts/traps if present
        if let Some(rules) = card
            .get("public_contracts_and_invariants")
            .and_then(|v| v.as_array())
        {
            for r in rules.iter().take(2) {
                if let (Some(rule), Some(sym)) = (
                    r.get("rule").and_then(|v| v.as_str()),
                    r.get("anchor_symbol").and_then(|v| v.as_str()),
                ) {
                    block.push_str(&format!("- **[!INV]** `{sym}`: {rule}\n"));
                }
            }
            if !rules.is_empty() {
                block.push('\n');
            }
        }

        let b_toks = count_tokens(&block);
        if used + b_toks + 120 <= max_tokens {
            out.push_str(&block);
            used += b_toks;
        } else {
            overflow_index.push(format!(
                "- `{}` ({}, {} files): {}",
                c.cluster_id,
                c.dominant_dir,
                c.files.len(),
                purpose.chars().take(90).collect::<String>()
            ));
        }
    }

    // Include any cards whose cluster_id wasn't in `clusters` (safety fallback)
    for card in &llm.cluster_cards {
        if let Some(cid) = card.get("cluster_id").and_then(|v| v.as_str()) {
            if !cluster_by_id.contains_key(cid) {
                let title = card.get("title").and_then(|v| v.as_str()).unwrap_or(cid);
                let purpose = card.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
                let block = format!("### {title} (`{cid}`)\n{purpose}\n\n");
                let b_toks = count_tokens(&block);
                if used + b_toks <= max_tokens {
                    out.push_str(&block);
                    used += b_toks;
                }
            }
        }
    }

    if !overflow_index.is_empty() && used + 40 < max_tokens {
        out.push_str("### Additional Subsystems (Compact Index)\n");
        for line in overflow_index {
            let lt = count_tokens(&line) + 2;
            if used + lt <= max_tokens {
                out.push_str(&line);
                out.push('\n');
                used += lt;
            } else {
                break;
            }
        }
        out.push('\n');
    }

    out
}

fn assemble_markdown(spine: &str, pass2: &str, cards: &str, pack: &PackResult) -> String {
    let mut out = String::from(spine);
    if !pass2.is_empty() {
        out.push_str(pass2);
    }
    if !cards.is_empty() {
        out.push_str(cards);
    }
    if !pack.packed_files.is_empty() {
        out.push_str("## MCKP-Packed Structural Module Map\n\n");
        for pf in &pack.packed_files {
            out.push_str(&pf.rendered_block);
        }
    }
    out
}

fn assemble_xml(
    meta: &RenderInputMetadata,
    spine: &str,
    pass2: &str,
    cards: &str,
    pack: &PackResult,
) -> String {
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
    if !pass2.is_empty() {
        out.push_str(pass2);
    }
    if !cards.is_empty() {
        out.push_str(cards);
    }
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
