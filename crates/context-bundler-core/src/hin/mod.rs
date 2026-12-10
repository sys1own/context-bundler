//! Code-HIN (Hierarchical Interaction Net) Compressed Sparse Row (CSR) graph representation
//! (Part 1 §B.1, Part 2 §4).

pub mod analytics;
pub mod leiden;
pub mod linkers;
pub mod resolver;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::crypto::{commit_jcs_value, domain_blake3_hex, DOMAIN_HIN_GRAPH};
use crate::uast::FileUast;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HinNodeKind {
    Directory,
    FileModule,
    Symbol,
    BoundaryEndpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HinEdgeKind {
    FfiBridge,
    HttpApiBridge,
    SseEventBridge,
    CliDispatch,
    Calls,
    InheritsImplements,
    UsesTypeSchema,
    Imports,
    Exports,
    RaisesCatchesError,
    ReadsWritesState,
    TestCovers,
}

impl HinEdgeKind {
    pub fn pagerank_weight(self, confidence: f32) -> f64 {
        match self {
            Self::FfiBridge => 2.5,
            Self::HttpApiBridge => 2.2,
            Self::SseEventBridge => 2.2,
            Self::CliDispatch => 1.8,
            Self::Calls => 1.5 * f64::from(confidence),
            Self::InheritsImplements => 1.4,
            Self::UsesTypeSchema => 1.3,
            Self::Imports => 1.0,
            Self::Exports => 1.0,
            Self::RaisesCatchesError => 0.9,
            Self::ReadsWritesState => 0.9,
            Self::TestCovers => 0.4,
        }
    }

    pub fn is_cross_boundary(self) -> bool {
        matches!(
            self,
            Self::FfiBridge | Self::HttpApiBridge | Self::SseEventBridge | Self::CliDispatch
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HinNode {
    pub id: String,
    pub kind: HinNodeKind,
    pub file_path: String, // "" for Directory or virtual BoundaryEndpoint
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HinEdge {
    pub src: String,
    pub dst: String,
    pub kind: HinEdgeKind,
    pub confidence: f32,
}

/// CSR-backed deterministic Code-HIN graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeHinGraph {
    pub nodes: Vec<HinNode>,
    pub row_ptr: Vec<usize>,
    pub col_idx: Vec<usize>,
    pub edge_kinds: Vec<HinEdgeKind>,
    pub edge_confidences: Vec<f32>,
    pub unresolved_dynamic_calls: usize,
    pub ci_commands: Vec<String>,
    pub graph_blake3: String, // Tag 0x03
    #[serde(skip)]
    node_index: HashMap<String, usize>,
}

impl CodeHinGraph {
    /// Build a deterministic CSR graph from raw nodes and edges.
    pub fn from_parts(
        raw_nodes: Vec<HinNode>,
        raw_edges: Vec<HinEdge>,
        unresolved_dynamic_calls: usize,
        ci_commands: Vec<String>,
    ) -> Self {
        // Deduplicate and lexicographically sort nodes by canonical ID
        let mut node_map: BTreeMap<String, HinNode> = BTreeMap::new();
        for n in raw_nodes {
            node_map.entry(n.id.clone()).or_insert(n);
        }
        let nodes: Vec<HinNode> = node_map.into_values().collect();
        let node_index: HashMap<String, usize> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.clone(), i))
            .collect();

        // Deduplicate edges keeping highest confidence, sorted deterministically by (src_idx, dst_idx, kind)
        let mut edge_map: BTreeMap<(usize, usize, HinEdgeKind), f32> = BTreeMap::new();
        for e in raw_edges {
            if let (Some(&u), Some(&v)) = (node_index.get(&e.src), node_index.get(&e.dst)) {
                if u == v {
                    continue;
                }
                let entry = edge_map.entry((u, v, e.kind)).or_insert(0.0);
                if e.confidence > *entry {
                    *entry = e.confidence;
                }
            }
        }

        let n = nodes.len();
        let mut row_ptr = vec![0usize; n + 1];
        for &(u, _, _) in edge_map.keys() {
            row_ptr[u + 1] += 1;
        }
        for i in 0..n {
            row_ptr[i + 1] += row_ptr[i];
        }

        let m = edge_map.len();
        let mut col_idx = Vec::with_capacity(m);
        let mut edge_kinds = Vec::with_capacity(m);
        let mut edge_confidences = Vec::with_capacity(m);
        let mut canonical_edges = Vec::with_capacity(m);

        for ((u, v, kind), conf) in edge_map {
            col_idx.push(v);
            edge_kinds.push(kind);
            edge_confidences.push(conf);
            // Quantize confidence to 2 decimals for deterministic JCS hashing
            let conf_q = (f64::from(conf) * 100.0).round() as i64;
            canonical_edges.push((&nodes[u].id, &nodes[v].id, kind, conf_q));
        }

        let graph_blake3 = commit_jcs_value(DOMAIN_HIN_GRAPH, &canonical_edges)
            .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_HIN_GRAPH, b"empty"));

        let mut dedup_ci: Vec<String> = ci_commands
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        dedup_ci.truncate(32);

        Self {
            nodes,
            row_ptr,
            col_idx,
            edge_kinds,
            edge_confidences,
            unresolved_dynamic_calls,
            ci_commands: dedup_ci,
            graph_blake3,
            node_index,
        }
    }

    pub fn rebuild_index(&mut self) {
        self.node_index = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.id.clone(), i))
            .collect();
    }

    pub fn node_idx(&self, id: &str) -> Option<usize> {
        if self.node_index.is_empty() && !self.nodes.is_empty() {
            return self.nodes.binary_search_by(|n| n.id.as_str().cmp(id)).ok();
        }
        self.node_index.get(id).copied()
    }

    pub fn edge_count(&self) -> usize {
        self.col_idx.len()
    }

    pub fn outgoing(&self, u: usize) -> impl Iterator<Item = (usize, HinEdgeKind, f32)> + '_ {
        let start = self.row_ptr[u];
        let end = self.row_ptr[u + 1];
        (start..end).map(move |idx| {
            (
                self.col_idx[idx],
                self.edge_kinds[idx],
                self.edge_confidences[idx],
            )
        })
    }

    pub fn cross_boundary_edges(&self) -> Vec<HinEdge> {
        let mut out = Vec::new();
        for u in 0..self.nodes.len() {
            for (v, kind, conf) in self.outgoing(u) {
                if kind.is_cross_boundary() {
                    out.push(HinEdge {
                        src: self.nodes[u].id.clone(),
                        dst: self.nodes[v].id.clone(),
                        kind,
                        confidence: conf,
                    });
                }
            }
        }
        out
    }

    /// Bounded reverse-BFS to find callers of `symbol_id` up to `max_depth` hops.
    pub fn who_calls(
        &self,
        symbol_id: &str,
        max_depth: usize,
    ) -> Vec<(String, usize, HinEdgeKind)> {
        let Some(target) = self.node_idx(symbol_id) else {
            return vec![];
        };
        let depth_cap = max_depth.clamp(1, 6);

        // Build reverse adjacency lazily
        let mut rev: Vec<Vec<(usize, HinEdgeKind)>> = vec![Vec::new(); self.nodes.len()];
        for u in 0..self.nodes.len() {
            for (v, kind, _) in self.outgoing(u) {
                rev[v].push((u, kind));
            }
        }

        let mut visited = vec![false; self.nodes.len()];
        visited[target] = true;
        let mut queue = VecDeque::new();
        queue.push_back((target, 0usize));
        let mut callers = Vec::new();

        while let Some((curr, d)) = queue.pop_front() {
            if d >= depth_cap {
                continue;
            }
            for &(prev, kind) in &rev[curr] {
                if !visited[prev] {
                    visited[prev] = true;
                    callers.push((self.nodes[prev].id.clone(), d + 1, kind));
                    queue.push_back((prev, d + 1));
                }
            }
        }

        callers.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        callers
    }
}

/// Build the full Code-HIN graph by running the 4-stage Zero-LSP resolver followed by all
/// registered `BoundaryLinker` implementations.
pub fn build_code_hin(files: &[FileUast]) -> CodeHinGraph {
    let mut ctx = resolver::resolve_code_hin(files);
    for linker in linkers::default_linkers() {
        linker.link(files, &mut ctx);
    }
    CodeHinGraph::from_parts(
        ctx.nodes,
        ctx.edges,
        ctx.unresolved_dynamic_calls,
        ctx.ci_commands,
    )
}
