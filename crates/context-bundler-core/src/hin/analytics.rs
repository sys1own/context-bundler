//! Rust-native Graph Analytics over Code-HIN CSR (Part 1 §B.4):
//! - Iterative Tarjan Strongly Connected Components (SCC) & giant-SCC feedback-arc diagnostics
//! - Kahn Topological Layering (Layer 0 = foundational modules with 0 outgoing internal deps)
//! - Multi-Signal Centrality: `S(v) = 0.55 * PPR_norm + 0.25 * BC_norm + 0.20 * Reach_norm`
//!   - Exact Brandes betweenness for `|V| <= 2500`, deterministic SplitMix64 sampling above.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::hin::linkers::tests_linker::is_test_file;
use crate::hin::{CodeHinGraph, HinEdgeKind, HinNodeKind};
use crate::uast::{FileRole, FileUast, LanguageId};

pub const EXACT_BRANDES_MAX_NODES: usize = 2500;
const SPLITMIX64_SEED: u64 = 0x494E_5641_525F_4347; // "INVAR_CG"

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SccCycle {
    pub files: Vec<String>,
    pub is_giant: bool,
    pub feedback_arc_targets: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAnalytics {
    pub rel_path: String,
    #[serde(default)]
    pub role: FileRole,
    pub kahn_layer: usize,
    pub ppr_norm: f64,
    pub bc_norm: f64,
    pub reach_norm: f64,
    pub centrality: f64,
    pub in_cycle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphAnalytics {
    pub file_scores: BTreeMap<String, FileAnalytics>,
    pub scc_cycles: Vec<SccCycle>,
    pub max_kahn_layer: usize,
}

/// Deterministic file-level structural projection (excluding `TestCovers`).
struct FileProjection {
    files: Vec<String>,
    adj: Vec<Vec<(usize, f64)>>,
    rev_adj: Vec<Vec<(usize, f64)>>,
    entrypoints: Vec<usize>,
}

fn project_file_graph(hin: &CodeHinGraph, files: &[FileUast]) -> FileProjection {
    let mut file_list: Vec<String> = files.iter().map(|f| f.rel_path.clone()).collect();
    file_list.sort();
    file_list.dedup();

    let n = file_list.len();
    let file_idx: HashMap<&str, usize> = file_list
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();
    let file_lang: HashMap<&str, LanguageId> = files
        .iter()
        .map(|f| (f.rel_path.as_str(), f.language))
        .collect();

    let is_code_entrypoint_eligible = |fp: &str| -> bool {
        if is_test_file(fp) {
            return false;
        }
        matches!(
            file_lang
                .get(fp)
                .copied()
                .unwrap_or(LanguageId::UnknownText),
            LanguageId::Python
                | LanguageId::Rust
                | LanguageId::TypeScript
                | LanguageId::Tsx
                | LanguageId::JavaScript
                | LanguageId::C
                | LanguageId::Cpp
                | LanguageId::Go
        )
    };

    let mut edge_weights: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    let mut entry_set: BTreeSet<usize> = BTreeSet::new();

    for u in 0..hin.nodes.len() {
        let u_node = &hin.nodes[u];
        let u_file = if !u_node.file_path.is_empty() {
            file_idx.get(u_node.file_path.as_str()).copied()
        } else {
            None
        };

        // Mark production code files owning HTTP/SSE/CLI/FFI boundary endpoints as entrypoints
        // (excludes CI YAML / Makefiles / test fixtures from outranking production code)
        if u_node.kind == HinNodeKind::BoundaryEndpoint {
            for (v, _, _) in hin.outgoing(u) {
                let v_fp = hin.nodes[v].file_path.as_str();
                if is_code_entrypoint_eligible(v_fp) {
                    if let Some(&fi) = file_idx.get(v_fp) {
                        entry_set.insert(fi);
                    }
                }
            }
        }

        if let Some(uf) = u_file {
            // Exclude test files from creating false production SCC cycles
            let u_is_test = is_test_file(&u_node.file_path);
            for (v, kind, conf) in hin.outgoing(u) {
                if kind == HinEdgeKind::TestCovers {
                    continue;
                }
                let v_node = &hin.nodes[v];
                if u_is_test && !is_test_file(&v_node.file_path) {
                    continue;
                }
                if let Some(&vf) = file_idx.get(v_node.file_path.as_str()) {
                    if uf != vf {
                        let w = kind.pagerank_weight(conf);
                        *edge_weights.entry((uf, vf)).or_insert(0.0) += w;
                    }
                }
            }
        }
    }

    // Also mark `main.*`, `cli.*`, `server.*`, `app.*`, `index.*`, `lib.rs` as entrypoints
    for (i, f) in file_list.iter().enumerate() {
        let fname = f.rsplit('/').next().unwrap_or(f).to_ascii_lowercase();
        if matches!(
            fname.as_str(),
            "main.rs"
                | "main.py"
                | "main.go"
                | "main.c"
                | "main.cpp"
                | "cli.py"
                | "server.py"
                | "app.py"
                | "index.ts"
                | "index.tsx"
                | "index.js"
                | "lib.rs"
        ) {
            entry_set.insert(i);
        }
    }

    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    let mut rev_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    for ((u, v), w) in edge_weights {
        adj[u].push((v, w));
        rev_adj[v].push((u, w));
    }

    FileProjection {
        files: file_list,
        adj,
        rev_adj,
        entrypoints: entry_set.into_iter().collect(),
    }
}

/// Iterative Tarjan SCC over directed adjacency list. Deterministic order.
pub fn tarjan_scc(adj: &[Vec<(usize, f64)>]) -> Vec<Vec<usize>> {
    let n = adj.len();
    let mut index_counter = 0usize;
    let mut indices = vec![usize::MAX; n];
    let mut lowlink = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    // Explicit call stack: (node, next_neighbor_idx)
    let mut call_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start] != usize::MAX {
            continue;
        }
        indices[start] = index_counter;
        lowlink[start] = index_counter;
        index_counter += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push((start, 0));

        while let Some((v, next_i)) = call_stack.last_mut() {
            let v = *v;
            if *next_i < adj[v].len() {
                let w = adj[v][*next_i].0;
                *next_i += 1;
                if indices[w] == usize::MAX {
                    indices[w] = index_counter;
                    lowlink[w] = index_counter;
                    index_counter += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v] = lowlink[v].min(indices[w]);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v]);
                }
                if lowlink[v] == indices[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    comp.sort_unstable();
                    sccs.push(comp);
                }
            }
        }
    }

    sccs.sort_by(|a, b| a.first().cmp(&b.first()));
    sccs
}

/// Kahn topological layering on the condensed SCC DAG.
/// Layer 0 = foundational modules with zero internal outgoing dependencies.
fn kahn_layers(n: usize, adj: &[Vec<(usize, f64)>], sccs: &[Vec<usize>]) -> Vec<usize> {
    let mut comp_of = vec![0usize; n];
    for (cid, comp) in sccs.iter().enumerate() {
        for &u in comp {
            comp_of[u] = cid;
        }
    }
    let c_count = sccs.len();
    let mut cond_out: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); c_count];
    let mut cond_in: Vec<Vec<usize>> = vec![Vec::new(); c_count];

    for (u, neighbors) in adj.iter().enumerate() {
        let cu = comp_of[u];
        for &(v, _) in neighbors {
            let cv = comp_of[v];
            if cu != cv && cond_out[cu].insert(cv) {
                cond_in[cv].push(cu);
            }
        }
    }

    let mut out_deg: Vec<usize> = cond_out.iter().map(BTreeSet::len).collect();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut comp_layer = vec![0usize; c_count];

    for (c, &deg) in out_deg.iter().enumerate() {
        if deg == 0 {
            queue.push_back(c);
        }
    }

    while let Some(c) = queue.pop_front() {
        let my_layer = comp_layer[c];
        for &dependent in &cond_in[c] {
            if comp_layer[dependent] < my_layer + 1 {
                comp_layer[dependent] = my_layer + 1;
            }
            out_deg[dependent] = out_deg[dependent].saturating_sub(1);
            if out_deg[dependent] == 0 {
                queue.push_back(dependent);
            }
        }
    }

    (0..n).map(|u| comp_layer[comp_of[u]]).collect()
}

/// Personalized PageRank (`d = 0.85`, tol `1e-8`, max 100 iters, `0.35 * w_e` reverse feedback).
fn compute_ppr(
    n: usize,
    adj: &[Vec<(usize, f64)>],
    rev_adj: &[Vec<(usize, f64)>],
    focus_indices: &[usize],
) -> Vec<f64> {
    if n == 0 {
        return vec![];
    }
    let d = 0.85_f64;
    let inv_n = 1.0 / (n as f64);

    // Teleportation vector: uniform globally, or 80% focus + 20% global when focus/diff active
    let mut teleport = vec![inv_n; n];
    if !focus_indices.is_empty() {
        let focus_mass = 0.80 / (focus_indices.len() as f64);
        let bg_mass = 0.20 * inv_n;
        teleport.fill(bg_mass);
        for &fi in focus_indices {
            if fi < n {
                teleport[fi] += focus_mass;
            }
        }
    }

    // Build combined transition graph: forward weight w_e + reverse feedback 0.35 * w_e
    let mut trans: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
    let mut out_sum = vec![0.0_f64; n];
    for u in 0..n {
        for &(v, w) in &adj[u] {
            trans[u].push((v, w));
            out_sum[u] += w;
        }
        for &(v, w) in &rev_adj[u] {
            let rw = 0.35 * w;
            trans[u].push((v, rw));
            out_sum[u] += rw;
        }
    }

    let mut pr = teleport.clone();
    let mut next_pr = vec![0.0_f64; n];

    for _ in 0..100 {
        next_pr.fill(0.0);
        let mut dangling_sum = 0.0_f64;
        for u in 0..n {
            if out_sum[u] == 0.0 {
                dangling_sum += pr[u];
            } else {
                let scale = d * pr[u] / out_sum[u];
                for &(v, w) in &trans[u] {
                    next_pr[v] += scale * w;
                }
            }
        }
        let mut l1_diff = 0.0_f64;
        for u in 0..n {
            next_pr[u] += ((1.0 - d) + d * dangling_sum) * teleport[u];
            l1_diff += (next_pr[u] - pr[u]).abs();
        }
        std::mem::swap(&mut pr, &mut next_pr);
        if l1_diff < 1e-8 {
            break;
        }
    }

    max_normalize(&pr)
}

/// Brandes betweenness centrality (exact for `|V| <= 2500`, deterministic SplitMix64 sampling above).
fn compute_betweenness(n: usize, adj: &[Vec<(usize, f64)>]) -> Vec<f64> {
    if n <= 2 {
        return vec![0.0; n];
    }

    let sources: Vec<usize> = if n <= EXACT_BRANDES_MAX_NODES {
        (0..n).collect()
    } else {
        let mut state = SPLITMIX64_SEED;
        let mut chosen = BTreeSet::new();
        while chosen.len() < 256.min(n) {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let r = (z ^ (z >> 31)) as usize % n;
            chosen.insert(r);
        }
        chosen.into_iter().collect()
    };

    let mut cb = vec![0.0_f64; n];
    let mut stack = Vec::with_capacity(n);
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut sigma = vec![0.0_f64; n];
    let mut dist = vec![-1i32; n];
    let mut delta = vec![0.0_f64; n];
    let mut queue = VecDeque::with_capacity(n);

    for s in sources {
        stack.clear();
        for p in &mut preds {
            p.clear();
        }
        sigma.fill(0.0);
        dist.fill(-1);
        sigma[s] = 1.0;
        dist[s] = 0;
        queue.push_back(s);

        while let Some(v) = queue.pop_front() {
            stack.push(v);
            for &(w, _) in &adj[v] {
                if dist[w] < 0 {
                    queue.push_back(w);
                    dist[w] = dist[v] + 1;
                }
                if dist[w] == dist[v] + 1 {
                    sigma[w] += sigma[v];
                    preds[w].push(v);
                }
            }
        }

        delta.fill(0.0);
        while let Some(w) = stack.pop() {
            for &v in &preds[w] {
                if sigma[w] > 0.0 {
                    delta[v] += (sigma[v] / sigma[w]) * (1.0 + delta[w]);
                }
            }
            if w != s {
                cb[w] += delta[w];
            }
        }
    }

    max_normalize(&cb)
}

/// Multi-source BFS entrypoint reachability with decay `(1 + 0.5 * d)^{-1}`.
fn compute_reachability(n: usize, adj: &[Vec<(usize, f64)>], entrypoints: &[usize]) -> Vec<f64> {
    if n == 0 || entrypoints.is_empty() {
        return vec![0.0; n];
    }
    let mut dist = vec![u32::MAX; n];
    let mut queue = VecDeque::new();
    for &e in entrypoints {
        if e < n && dist[e] == u32::MAX {
            dist[e] = 0;
            queue.push_back(e);
        }
    }
    while let Some(u) = queue.pop_front() {
        let next_d = dist[u] + 1;
        for &(v, _) in &adj[u] {
            if dist[v] == u32::MAX {
                dist[v] = next_d;
                queue.push_back(v);
            }
        }
    }
    let raw: Vec<f64> = dist
        .into_iter()
        .map(|d| {
            if d == u32::MAX {
                0.0
            } else {
                1.0 / (1.0 + 0.5 * f64::from(d))
            }
        })
        .collect();
    max_normalize(&raw)
}

fn max_normalize(values: &[f64]) -> Vec<f64> {
    let max_v = values.iter().copied().fold(0.0_f64, f64::max);
    if max_v <= 0.0 {
        vec![0.0; values.len()]
    } else {
        values.iter().map(|&v| v / max_v).collect()
    }
}

/// Run full deterministic graph analytics (Tarjan SCC, Kahn layering, Multi-Signal Centrality).
pub fn analyze_graph(
    hin: &CodeHinGraph,
    files: &[FileUast],
    focus_prefixes: &[String],
) -> GraphAnalytics {
    let proj = project_file_graph(hin, files);
    let n = proj.files.len();
    if n == 0 {
        return GraphAnalytics {
            file_scores: BTreeMap::new(),
            scc_cycles: vec![],
            max_kahn_layer: 0,
        };
    }

    let sccs = tarjan_scc(&proj.adj);
    let layers = kahn_layers(n, &proj.adj, &sccs);

    let focus_indices: Vec<usize> = if focus_prefixes.is_empty() {
        vec![]
    } else {
        proj.files
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                focus_prefixes
                    .iter()
                    .any(|fp| p.starts_with(fp.trim_end_matches('/')) || p.contains(fp))
            })
            .map(|(i, _)| i)
            .collect()
    };

    let ppr = compute_ppr(n, &proj.adj, &proj.rev_adj, &focus_indices);
    let bc = compute_betweenness(n, &proj.adj);
    let reach = compute_reachability(n, &proj.adj, &proj.entrypoints);

    let mut in_cycle = vec![false; n];
    let mut scc_cycles = Vec::new();
    for comp in &sccs {
        if comp.len() > 1 {
            let is_giant = comp.len() * 2 > n;
            let comp_set: BTreeSet<usize> = comp.iter().copied().collect();
            let mut feedback_edges: Vec<(f64, String, String)> = Vec::new();
            for &u in comp {
                in_cycle[u] = true;
                for &(v, w) in &proj.adj[u] {
                    if comp_set.contains(&v) {
                        let score = (bc[u] + bc[v]) * w;
                        feedback_edges.push((score, proj.files[u].clone(), proj.files[v].clone()));
                    }
                }
            }
            feedback_edges.sort_by(|a, b| {
                b.0.total_cmp(&a.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });
            let feedback_arc_targets = feedback_edges
                .into_iter()
                .take(5)
                .map(|(_, s, d)| (s, d))
                .collect();
            scc_cycles.push(SccCycle {
                files: comp.iter().map(|&i| proj.files[i].clone()).collect(),
                is_giant,
                feedback_arc_targets,
            });
        }
    }

    let file_role: HashMap<&str, FileRole> = files
        .iter()
        .map(|f| (f.rel_path.as_str(), f.role))
        .collect();

    let mut file_scores = BTreeMap::new();
    let mut max_kahn_layer = 0usize;
    for i in 0..n {
        let role = file_role
            .get(proj.files[i].as_str())
            .copied()
            .unwrap_or(FileRole::Production);
        let raw_centrality = 0.55 * ppr[i] + 0.25 * bc[i] + 0.20 * reach[i];
        // Downweight test/docs/fixture files so production source modules lead rankings
        let centrality = match role {
            FileRole::Production => raw_centrality,
            FileRole::ConfigManifest => raw_centrality * 0.50,
            FileRole::Test => raw_centrality * 0.20,
            FileRole::Docs | FileRole::Fixture => raw_centrality * 0.10,
        };
        if role == FileRole::Production {
            max_kahn_layer = max_kahn_layer.max(layers[i]);
        }
        file_scores.insert(
            proj.files[i].clone(),
            FileAnalytics {
                rel_path: proj.files[i].clone(),
                role,
                kahn_layer: layers[i],
                ppr_norm: ppr[i],
                bc_norm: bc[i],
                reach_norm: reach[i],
                centrality,
                in_cycle: in_cycle[i],
            },
        );
    }

    GraphAnalytics {
        file_scores,
        scc_cycles,
        max_kahn_layer,
    }
}
