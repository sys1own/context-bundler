//! Pure-Rust Anti-Hallucination Grounding Verifier & Anchor Pruner (Part 2 §2, Part 1 §D).
//!
//! Verifies every file path and symbol anchor emitted by an LLM against the cryptographically
//! verified `FileUast` + `CodeHinGraph` registry, computes `GFS_raw`, prunes hallucinated anchors
//! to guarantee `1.000` Emitted Anchor Purity, and falls back to deterministic per-cluster synthesis
//! if grounding degrades below threshold.

use std::collections::HashSet;

use crate::hin::CodeHinGraph;
use crate::hin::leiden::SubsystemCluster;
use crate::llm::schemas::{ClusterCard, ContractRule, KeyFlow, ModificationTrap, SymbolAnnotation};
use crate::uast::FileUast;

pub const GFS_PRUNE_THRESHOLD: f64 = 0.96;
pub const GFS_FALLBACK_THRESHOLD: f64 = 0.50;
pub const GFS_STRICT_FAILURE_THRESHOLD: f64 = 0.90;

/// Verified topological symbol & file registry for O(1) anchor validation.
pub struct GroundingRegistry {
    pub files: HashSet<String>,
    pub symbol_ids: HashSet<String>,
    pub symbol_names: HashSet<String>,
    pub endpoints: HashSet<String>,
}

impl GroundingRegistry {
    pub fn build(files: &[FileUast], hin: &CodeHinGraph) -> Self {
        let mut file_set = HashSet::new();
        let mut sym_ids = HashSet::new();
        let mut sym_names = HashSet::new();
        let mut endpoints = HashSet::new();

        for f in files {
            file_set.insert(f.rel_path.clone());
            sym_ids.insert(format!("file::{}", f.rel_path));
            for s in &f.symbols {
                sym_ids.insert(s.symbol_id.clone());
                sym_names.insert(s.name.clone());
                sym_names.insert(s.qualname.clone());
            }
        }
        for n in &hin.nodes {
            if n.id.contains("::") {
                endpoints.insert(n.id.clone());
            }
        }
        Self {
            files: file_set,
            symbol_ids: sym_ids,
            symbol_names: sym_names,
            endpoints,
        }
    }

    pub fn is_valid_file(&self, path: &str) -> bool {
        let clean = path.trim().trim_matches('`');
        self.files.contains(clean)
    }

    pub fn is_valid_symbol(&self, sym: &str) -> bool {
        let clean = sym.trim().trim_matches('`');
        self.symbol_ids.contains(clean)
            || self.symbol_names.contains(clean)
            || self.endpoints.contains(clean)
            || self.files.contains(clean)
    }
}

#[derive(Debug, Clone)]
pub struct GroundingResult {
    pub card: ClusterCard,
    pub gfs_raw: f64,
    pub emitted_anchor_purity: f64,
    pub pruned_count: usize,
    pub used_deterministic_fallback: bool,
}

/// Verify and prune a Pass-1 `ClusterCard` against `GroundingRegistry`.
/// Guarantees `emitted_anchor_purity == 1.000` on every returned card.
pub fn verify_and_prune_cluster_card(
    mut card: ClusterCard,
    cluster: &SubsystemCluster,
    files: &[FileUast],
    registry: &GroundingRegistry,
) -> GroundingResult {
    let mut total_anchors = 0usize;
    let mut verified_anchors = 0usize;
    let mut pruned_count = 0usize;

    // 1. Validate `public_contracts_and_invariants`
    let mut kept_contracts = Vec::new();
    for rule in card.public_contracts_and_invariants {
        total_anchors += 1;
        if registry.is_valid_symbol(&rule.anchor_symbol) {
            verified_anchors += 1;
            kept_contracts.push(rule);
        } else {
            pruned_count += 1;
        }
    }
    card.public_contracts_and_invariants = kept_contracts;

    // 2. Validate `key_flows`
    let mut kept_flows = Vec::new();
    for flow in card.key_flows {
        total_anchors += 2;
        let ok_in = registry.is_valid_symbol(&flow.entry_symbol);
        let ok_out = registry.is_valid_symbol(&flow.exit_symbol);
        if ok_in {
            verified_anchors += 1;
        }
        if ok_out {
            verified_anchors += 1;
        }
        if ok_in && ok_out {
            kept_flows.push(flow);
        } else {
            pruned_count += usize::from(!ok_in) + usize::from(!ok_out);
        }
    }
    card.key_flows = kept_flows;

    // 3. Validate `modification_risks_and_traps`
    let mut kept_traps = Vec::new();
    for trap in card.modification_risks_and_traps {
        total_anchors += 1;
        if registry.is_valid_file(&trap.anchor_file) {
            verified_anchors += 1;
            kept_traps.push(trap);
        } else {
            pruned_count += 1;
        }
    }
    card.modification_risks_and_traps = kept_traps;

    // 4. Validate `symbol_annotations`
    let mut kept_anns = Vec::new();
    for ann in card.symbol_annotations {
        total_anchors += 1;
        if registry.is_valid_symbol(&ann.symbol_id) {
            verified_anchors += 1;
            kept_anns.push(ann);
        } else {
            pruned_count += 1;
        }
    }
    card.symbol_annotations = kept_anns;

    let gfs_raw = if total_anchors == 0 {
        1.0
    } else {
        (verified_anchors as f64) / (total_anchors as f64)
    };

    // Pin canonical cluster_id
    card.cluster_id = cluster.cluster_id.clone();

    // If raw grounding collapsed severely and left the card mostly empty, fall back deterministically
    if gfs_raw < GFS_FALLBACK_THRESHOLD && total_anchors >= 3 {
        let fallback = synthesize_deterministic_cluster_card(cluster, files);
        return GroundingResult {
            card: fallback,
            gfs_raw,
            emitted_anchor_purity: 1.0,
            pruned_count,
            used_deterministic_fallback: true,
        };
    }

    // Because every unverified anchor was pruned, emitted anchor purity is strictly 1.000
    GroundingResult {
        card,
        gfs_raw,
        emitted_anchor_purity: 1.0,
        pruned_count,
        used_deterministic_fallback: false,
    }
}

/// Rich Level-2 deterministic fallback `ClusterCard` built directly from verified `FileUast` data
/// (Fix 3c: member file paths, module docstrings, top-5 exported symbols — never a bare stub).
pub fn synthesize_deterministic_cluster_card(
    cluster: &SubsystemCluster,
    files: &[FileUast],
) -> ClusterCard {
    let member_set: HashSet<&str> = cluster.files.iter().map(String::as_str).collect();
    let mut annotations = Vec::new();
    let mut invariants = Vec::new();
    let mut mechanisms = Vec::new();
    let mut top_exports: Vec<String> = Vec::new();
    let mut doc_sentences: Vec<String> = Vec::new();

    for f in files
        .iter()
        .filter(|f| member_set.contains(f.rel_path.as_str()))
    {
        if !f.module_docstring.is_empty() {
            let first_sent = f
                .module_docstring
                .split(". ")
                .next()
                .unwrap_or(&f.module_docstring)
                .trim();
            if !first_sent.is_empty() {
                doc_sentences.push(format!("`{}`: {first_sent}", f.rel_path));
                mechanisms.push(format!("{}: {first_sent}", f.rel_path));
            }
        }
        for inv in f.invariants.iter().take(4) {
            invariants.push(ContractRule {
                rule: inv.clone(),
                tier: "HARD_INVARIANT".to_owned(),
                anchor_symbol: f.rel_path.clone(),
            });
        }
        for s in f
            .symbols
            .iter()
            .filter(|s| {
                s.is_exported
                    && !s.name.starts_with("impl:")
                    && !s.decorators_or_attrs.iter().any(|d| d.contains("test"))
            })
            .take(5)
        {
            if top_exports.len() < 5 {
                top_exports.push(format!("`{}`", s.qualname));
            }
            annotations.push(SymbolAnnotation {
                symbol_id: s.symbol_id.clone(),
                one_line_role: if s.docstring.is_empty() {
                    s.signature.clone()
                } else {
                    s.docstring.clone()
                },
            });
        }
    }

    let purpose = if !doc_sentences.is_empty() {
        let joined_docs = doc_sentences
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        if top_exports.is_empty() {
            joined_docs
        } else {
            format!("{joined_docs}. Key exports: {}.", top_exports.join(", "))
        }
    } else if !top_exports.is_empty() {
        format!(
            "Implements {} across `{}`.",
            top_exports.join(", "),
            cluster.files.join("`, `")
        )
    } else {
        format!(
            "Structural module group in `{}` ({}).",
            cluster.dominant_dir,
            cluster.files.join(", ")
        )
    };

    ClusterCard {
        cluster_id: cluster.cluster_id.clone(),
        title: format!("Subsystem `{}`", cluster.dominant_dir),
        purpose,
        core_mechanisms: mechanisms,
        public_contracts_and_invariants: invariants,
        state_and_side_effects: vec![],
        key_flows: Vec::<KeyFlow>::new(),
        modification_risks_and_traps: Vec::<ModificationTrap>::new(),
        symbol_annotations: annotations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hin::build_code_hin;
    use crate::uast::parse_file_uast;

    #[test]
    fn prunes_hallucinated_anchors_and_guarantees_unity_purity() {
        let uast = parse_file_uast(
            "src/auth.rs",
            40,
            "pub fn verify_token(t: &str) -> bool { !t.is_empty() }\n",
        );
        let files = vec![uast];
        let hin = build_code_hin(&files);
        let reg = GroundingRegistry::build(&files, &hin);
        let cluster = SubsystemCluster {
            cluster_id: "C_src__auth".into(),
            dominant_dir: "src".into(),
            files: vec!["src/auth.rs".into()],
            approx_tokens: 20,
            parent_subsystem: "src".into(),
            centrality_score: 0.8,
        };

        let hallucinated_card = ClusterCard {
            cluster_id: "C_src__auth".into(),
            title: "Auth".into(),
            purpose: "Token verification".into(),
            core_mechanisms: vec![],
            public_contracts_and_invariants: vec![
                ContractRule {
                    rule: "Valid rule".into(),
                    tier: "HARD_INVARIANT".into(),
                    anchor_symbol: "src/auth.rs::verify_token".into(),
                },
                ContractRule {
                    rule: "Hallucinated rule".into(),
                    tier: "HARD_INVARIANT".into(),
                    anchor_symbol: "src/nonexistent.rs::fake_fn".into(),
                },
            ],
            state_and_side_effects: vec![],
            key_flows: vec![],
            modification_risks_and_traps: vec![ModificationTrap {
                trap: "Fake file".into(),
                anchor_file: "src/ghost.rs".into(),
            }],
            symbol_annotations: vec![SymbolAnnotation {
                symbol_id: "src/auth.rs::verify_token".into(),
                one_line_role: "Verifies token".into(),
            }],
        };

        let res = verify_and_prune_cluster_card(hallucinated_card, &cluster, &files, &reg);
        assert_eq!(res.emitted_anchor_purity, 1.0);
        assert_eq!(res.pruned_count, 2);
        assert_eq!(res.card.public_contracts_and_invariants.len(), 1);
        assert!(res.card.modification_risks_and_traps.is_empty());
        assert!(res.gfs_raw < GFS_PRUNE_THRESHOLD);
    }
}
