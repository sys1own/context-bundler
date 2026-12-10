//! Expanding Core Multiple-Choice Knapsack Problem (MCKP) Token-Budget Packer
//! and pure-Rust `tiktoken-rs` BPE token counter (Part 2 §2).

pub mod render;

use std::collections::HashMap;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use tiktoken_rs::{CoreBPE, cl100k_base};

use crate::hin::analytics::GraphAnalytics;
use crate::uast::{FileRole, FileUast, SymbolDecl, SymbolKind};

static BPE: LazyLock<Option<CoreBPE>> = LazyLock::new(|| cl100k_base().ok());

/// Exact `cl100k_base` BPE token count via `tiktoken-rs` (with char/4 fallback if init fails).
pub fn count_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    if let Some(bpe) = BPE.as_ref() {
        bpe.encode_with_special_tokens(text).len()
    } else {
        text.len().div_ceil(4)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FidelityLevel {
    Omitted = 0,
    SignatureOnly = 1,
    InterfaceAndDocs = 2,
    FullDetail = 3,
}

#[derive(Debug, Clone)]
pub struct FileChoice {
    pub fidelity: FidelityLevel,
    pub tokens: usize,
    pub utility: f64,
    pub rendered_block: String,
}

#[derive(Debug, Clone)]
pub struct PackedFile {
    pub rel_path: String,
    pub fidelity: FidelityLevel,
    pub tokens: usize,
    pub utility: f64,
    pub centrality: f64,
    pub kahn_layer: usize,
    pub rendered_block: String,
}

#[derive(Debug, Clone)]
pub struct PackResult {
    pub packed_files: Vec<PackedFile>,
    pub total_file_tokens: usize,
    pub total_utility: f64,
    pub max_possible_utility: f64,
}

/// Build the 4 discrete fidelity states for a file and measure exact token cost.
fn build_file_choices(file: &FileUast, centrality: f64, is_focused: bool) -> Vec<FileChoice> {
    let base_val = (centrality + 0.05) * if is_focused { 2.5 } else { 1.0 };

    // State 0: Omitted
    let c0 = FileChoice {
        fidelity: FidelityLevel::Omitted,
        tokens: 0,
        utility: 0.0,
        rendered_block: String::new(),
    };

    // State 1: SignatureOnly (compact exported symbol signatures)
    let sig_block = render_file_block(file, FidelityLevel::SignatureOnly);
    let sig_toks = count_tokens(&sig_block);
    let c1 = FileChoice {
        fidelity: FidelityLevel::SignatureOnly,
        tokens: sig_toks,
        utility: base_val * 0.55,
        rendered_block: sig_block,
    };

    // State 2: InterfaceAndDocs (signatures + docstrings + invariants)
    let iface_block = render_file_block(file, FidelityLevel::InterfaceAndDocs);
    let iface_toks = count_tokens(&iface_block);
    let c2 = FileChoice {
        fidelity: FidelityLevel::InterfaceAndDocs,
        tokens: iface_toks,
        utility: base_val * 0.82,
        rendered_block: iface_block,
    };

    // State 3: FullDetail (all symbols, decorators, params, imports, invariants)
    let full_block = render_file_block(file, FidelityLevel::FullDetail);
    let full_toks = count_tokens(&full_block);
    let c3 = FileChoice {
        fidelity: FidelityLevel::FullDetail,
        tokens: full_toks,
        utility: base_val * 1.00,
        rendered_block: full_block,
    };

    // Filter out strictly dominated states (where higher fidelity has <= tokens or <= utility)
    let mut raw = vec![c0, c1, c2, c3];
    raw.sort_by_key(|c| c.tokens);
    let mut undominated: Vec<FileChoice> = Vec::with_capacity(4);
    for cand in raw {
        if let Some(last) = undominated.last_mut() {
            if cand.tokens == last.tokens {
                if cand.utility > last.utility {
                    *last = cand;
                }
                continue;
            }
            if cand.utility <= last.utility {
                continue;
            }
        }
        undominated.push(cand);
    }
    undominated
}

fn is_test_symbol(s: &SymbolDecl) -> bool {
    s.decorators_or_attrs
        .iter()
        .any(|d| d.contains("test") || d.contains("cfg(test)"))
        || s.name.starts_with("test_")
}

fn symbol_rank_tier(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Class
        | SymbolKind::Struct
        | SymbolKind::TraitInterface
        | SymbolKind::Enum
        | SymbolKind::RouteHandler
        | SymbolKind::CliCommand
        | SymbolKind::SchemaTable => 0,
        SymbolKind::Function | SymbolKind::Method => 1,
        SymbolKind::TypeAlias | SymbolKind::Macro | SymbolKind::Module | SymbolKind::ConfigKey => 2,
        SymbolKind::Constant => 3,
    }
}

fn split_numbered_prefix(name: &str) -> Option<(&str, u32)> {
    let (prefix, digits) = name.rsplit_once('_')?;
    if !prefix.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        let num = digits.parse::<u32>().ok()?;
        Some((prefix, num))
    } else {
        None
    }
}

/// Render a single file's structural representation at the chosen fidelity level (Fix 6c).
pub fn render_file_block(file: &FileUast, fidelity: FidelityLevel) -> String {
    if fidelity == FidelityLevel::Omitted {
        return String::new();
    }
    let mut out = String::new();
    out.push_str(&format!(
        "### `{}` ({:?}, {} LOC)\n",
        file.rel_path, file.language, file.loc
    ));

    if fidelity >= FidelityLevel::InterfaceAndDocs && !file.module_docstring.is_empty() {
        out.push_str(&format!("> {}\n", file.module_docstring));
    }

    if fidelity >= FidelityLevel::InterfaceAndDocs && !file.invariants.is_empty() {
        for inv in file.invariants.iter().take(6) {
            out.push_str(&format!("- **[!INV]** `{inv}`\n"));
        }
    }

    if fidelity == FidelityLevel::FullDetail && !file.imports.is_empty() {
        let imp_list: Vec<&str> = file
            .imports
            .iter()
            .map(|i| i.source_module.as_str())
            .filter(|s| !s.is_empty())
            .take(12)
            .collect();
        if !imp_list.is_empty() {
            out.push_str(&format!("- Imports: `{}`\n", imp_list.join("`, `")));
        }
    }

    let max_syms = match fidelity {
        FidelityLevel::SignatureOnly => 12,
        FidelityLevel::InterfaceAndDocs => 24,
        FidelityLevel::FullDetail => 64,
        FidelityLevel::Omitted => 0,
    };

    let non_test_exists = file
        .symbols
        .iter()
        .any(|s| !s.name.starts_with("impl:") && !is_test_symbol(s));
    let mut eligible: Vec<&SymbolDecl> = file
        .symbols
        .iter()
        .filter(|s| {
            if s.name.starts_with("impl:") {
                return false;
            }
            if file.role != FileRole::Test && non_test_exists && is_test_symbol(s) {
                return false;
            }
            true
        })
        .collect();

    // Detect repetitive numbered function families (e.g. ext_01..ext_52, gate_ew_01..gate_ew_28)
    let mut numbered_groups: HashMap<String, Vec<&SymbolDecl>> = HashMap::new();
    for &s in &eligible {
        if matches!(s.kind, SymbolKind::Function | SymbolKind::Method) {
            if let Some((pref, _)) = split_numbered_prefix(&s.name) {
                numbered_groups.entry(pref.to_owned()).or_default().push(s);
            }
        }
    }
    let collapsed_prefixes: std::collections::HashSet<String> = numbered_groups
        .iter()
        .filter(|(_, v)| v.len() >= 5)
        .map(|(k, _)| k.clone())
        .collect();

    let mut collapsed_summaries: Vec<String> = Vec::new();
    if !collapsed_prefixes.is_empty() {
        let mut sorted_prefs: Vec<&String> = collapsed_prefixes.iter().collect();
        sorted_prefs.sort();
        for pref in sorted_prefs {
            if let Some(members) = numbered_groups.get(pref) {
                let first_name = &members.first().unwrap().name;
                let last_name = &members.last().unwrap().name;
                collapsed_summaries.push(format!(
                    "- `{first_name}..{last_name}` ({} numbered functions)\n",
                    members.len()
                ));
            }
        }
        eligible.retain(|s| {
            if matches!(s.kind, SymbolKind::Function | SymbolKind::Method) {
                if let Some((pref, _)) = split_numbered_prefix(&s.name) {
                    return !collapsed_prefixes.contains(pref);
                }
            }
            true
        });
    }

    let has_non_const = eligible.iter().any(|s| s.kind != SymbolKind::Constant);
    eligible.sort_by_key(|s| (!s.is_exported, symbol_rank_tier(s.kind), s.span.start_line));

    let total_eligible = eligible.len();
    let mut shown = 0usize;
    let mut consts_shown = 0usize;
    let mut skipped_consts = 0usize;

    for sym in &eligible {
        if fidelity == FidelityLevel::SignatureOnly && !sym.is_exported {
            continue;
        }
        if sym.kind == SymbolKind::Constant && has_non_const && consts_shown >= 3 {
            skipped_consts += 1;
            continue;
        }
        if shown >= max_syms {
            break;
        }
        if sym.kind == SymbolKind::Constant {
            consts_shown += 1;
        }
        if fidelity == FidelityLevel::FullDetail && !sym.decorators_or_attrs.is_empty() {
            out.push_str(&format!(
                "- `{}` [L{}]: `{}` (attrs: `{}`)\n",
                sym.qualname,
                sym.span.start_line,
                sym.signature,
                sym.decorators_or_attrs.join(", ")
            ));
        } else {
            out.push_str(&format!(
                "- `{}` [L{}]: `{}`\n",
                sym.qualname, sym.span.start_line, sym.signature
            ));
        }
        if fidelity >= FidelityLevel::InterfaceAndDocs && !sym.docstring.is_empty() {
            out.push_str(&format!("  - {}\n", sym.docstring));
        }
        shown += 1;
    }

    for summary in &collapsed_summaries {
        out.push_str(summary);
    }

    let rem = total_eligible.saturating_sub(shown);
    if rem > 0 {
        if skipped_consts > 0 && skipped_consts == rem {
            out.push_str(&format!("- *(+{rem} more constants)*\n"));
        } else {
            out.push_str(&format!("- *(+{rem} more symbols)*\n"));
        }
    }

    out.push('\n');
    out
}

/// Expanding Core MCKP solver:
/// 1. Builds undominated fidelity choices per file class.
/// 2. Computes incremental efficiency slopes `(dv / dw)` and greedily upgrades items (LMCKP).
/// 3. Runs a targeted swap/upgrade refinement pass over the competitive core around the break item
///    to maximize utility while strictly guaranteeing `total_file_tokens <= available_budget`.
pub fn solve_mckp_expanding_core(
    files: &[FileUast],
    analytics: &GraphAnalytics,
    available_budget: usize,
    focus_prefixes: &[String],
) -> PackResult {
    let n = files.len();
    if n == 0 || available_budget == 0 {
        return PackResult {
            packed_files: vec![],
            total_file_tokens: 0,
            total_utility: 0.0,
            max_possible_utility: 0.0,
        };
    }

    let mut classes: Vec<Vec<FileChoice>> = Vec::with_capacity(n);
    let mut centralities: Vec<f64> = Vec::with_capacity(n);
    let mut layers: Vec<usize> = Vec::with_capacity(n);
    let mut max_possible_utility = 0.0_f64;

    for f in files {
        let fa = analytics.file_scores.get(&f.rel_path);
        let c = fa.map_or(0.0, |a| a.centrality);
        let layer = fa.map_or(0, |a| a.kahn_layer);
        let is_focused = !focus_prefixes.is_empty()
            && focus_prefixes.iter().any(|fp| {
                f.rel_path.starts_with(fp.trim_end_matches('/')) || f.rel_path.contains(fp)
            });
        let choices = build_file_choices(f, c, is_focused);
        if let Some(last) = choices.last() {
            max_possible_utility += last.utility;
        }
        classes.push(choices);
        centralities.push(c);
        layers.push(layer);
    }

    // Build incremental upgrade steps sorted by marginal efficiency (dv / dw) descending
    #[derive(Clone)]
    struct UpgradeStep {
        class_idx: usize,
        from_state: usize,
        to_state: usize,
        dw: usize,
        dv: f64,
        slope: f64,
    }

    let mut steps: Vec<UpgradeStep> = Vec::new();
    for (ci, choices) in classes.iter().enumerate() {
        // Upper convex hull of (tokens, utility) for LP-undominated incremental slopes
        let mut hull: Vec<usize> = vec![0];
        for j in 1..choices.len() {
            while hull.len() >= 2 {
                let a = hull[hull.len() - 2];
                let b = hull[hull.len() - 1];
                let s1 = (choices[b].utility - choices[a].utility)
                    / (choices[b].tokens.saturating_sub(choices[a].tokens).max(1) as f64);
                let s2 = (choices[j].utility - choices[b].utility)
                    / (choices[j].tokens.saturating_sub(choices[b].tokens).max(1) as f64);
                if s2 >= s1 {
                    hull.pop();
                } else {
                    break;
                }
            }
            hull.push(j);
        }
        for win in hull.windows(2) {
            let (a, b) = (win[0], win[1]);
            let dw = choices[b].tokens.saturating_sub(choices[a].tokens);
            let dv = choices[b].utility - choices[a].utility;
            let slope = if dw == 0 {
                f64::INFINITY
            } else {
                dv / (dw as f64)
            };
            steps.push(UpgradeStep {
                class_idx: ci,
                from_state: a,
                to_state: b,
                dw,
                dv,
                slope,
            });
        }
    }

    // Deterministic sort by slope descending, tie-break by class_idx
    steps.sort_by(|a, b| {
        b.slope
            .total_cmp(&a.slope)
            .then_with(|| a.class_idx.cmp(&b.class_idx))
            .then_with(|| a.to_state.cmp(&b.to_state))
    });

    // Phase 1: Greedy LMCKP pass
    let mut selected = vec![0usize; n];
    let mut used_tokens = 0usize;
    let mut break_idx = steps.len();

    for (idx, step) in steps.iter().enumerate() {
        if selected[step.class_idx] == step.from_state {
            if used_tokens + step.dw <= available_budget {
                selected[step.class_idx] = step.to_state;
                used_tokens += step.dw;
            } else if break_idx == steps.len() {
                break_idx = idx;
            }
        }
    }

    // Phase 2: Expanding Core local fill pass around the break item to utilize remaining slack
    let remaining_slack = available_budget.saturating_sub(used_tokens);
    if remaining_slack > 0 && break_idx < steps.len() {
        let core_end = (break_idx + 64).min(steps.len());
        let mut core_cands: Vec<&UpgradeStep> = steps[break_idx..core_end].iter().collect();
        core_cands.sort_by(|a, b| b.dv.total_cmp(&a.dv).then_with(|| a.dw.cmp(&b.dw)));
        for step in core_cands {
            if selected[step.class_idx] == step.from_state
                && used_tokens + step.dw <= available_budget
            {
                selected[step.class_idx] = step.to_state;
                used_tokens += step.dw;
            }
        }
    }

    // Assemble packed files ordered by centrality descending, then rel_path ascending
    let mut packed_files = Vec::new();
    let mut total_utility = 0.0_f64;
    let mut total_file_tokens = 0usize;

    for (i, f) in files.iter().enumerate() {
        let choice = &classes[i][selected[i]];
        if choice.fidelity == FidelityLevel::Omitted {
            continue;
        }
        total_utility += choice.utility;
        total_file_tokens += choice.tokens;
        packed_files.push(PackedFile {
            rel_path: f.rel_path.clone(),
            fidelity: choice.fidelity,
            tokens: choice.tokens,
            utility: choice.utility,
            centrality: centralities[i],
            kahn_layer: layers[i],
            rendered_block: choice.rendered_block.clone(),
        });
    }

    packed_files.sort_by(|a, b| {
        b.centrality
            .total_cmp(&a.centrality)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });

    // Build lookup for any sanity checks
    let _ = HashMap::<String, usize>::new();

    PackResult {
        packed_files,
        total_file_tokens,
        total_utility,
        max_possible_utility,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hin::analytics::analyze_graph;
    use crate::hin::build_code_hin;
    use crate::uast::parse_file_uast;

    #[test]
    fn mckp_never_exceeds_budget_across_all_tiers() {
        let mut uasts = Vec::new();
        for i in 0..80 {
            let code = format!(
                "/// Module {i} documentation string explaining its architectural role.\npub fn func_{i}(x: i32, y: i32) -> i32 {{\n    x + y + {i}\n}}\npub struct Data_{i} {{ pub val: i32 }}\n"
            );
            uasts.push(parse_file_uast(
                &format!("src/mod_{i:03}.rs"),
                code.len() as u64,
                &code,
            ));
        }
        let hin = build_code_hin(&uasts);
        let analytics = analyze_graph(&hin, &uasts, &[]);

        for budget in [500usize, 2_000, 4_000, 16_000, 32_000] {
            let res = solve_mckp_expanding_core(&uasts, &analytics, budget, &[]);
            assert!(
                res.total_file_tokens <= budget,
                "MCKP overran budget {budget}: got {}",
                res.total_file_tokens
            );
        }
    }
}
