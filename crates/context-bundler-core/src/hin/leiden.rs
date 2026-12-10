//! Directory-Aware Deterministic Leiden CPM Subsystem Partitioning (Part 1 §B.4).
//!
//! - Fixed seed `0x494E5641525F4347` ("INVAR_CG"), >= 4 iterations, initial resolution `gamma = 0.15`
//! - Directory-cohesion virtual edges (weight `0.35`) between sibling files in the same directory
//! - Post-pass 1: Connectedness assertion over induced subgraph (splits disconnected components)
//! - Post-pass 2: Recursive split for clusters > `3,800` tokens or > `25` files (doubling `gamma`,
//!   with deterministic path-sorted balanced cut fallback)
//! - Post-pass 3: Micro-cluster coalescing (`< 300` tokens) into highest-edge-weight neighbor within
//!   `<= 3,800` tokens and stable cluster ID assignment.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::hin::analytics::GraphAnalytics;
use crate::hin::{CodeHinGraph, HinEdgeKind};
use crate::uast::{FileRole, FileUast};

pub const LEIDEN_SEED: u64 = 0x494E_5641_525F_4347;
pub const INITIAL_GAMMA: f64 = 0.08;
pub const DIR_COHESION_WEIGHT: f64 = 0.50;
pub const MAX_CLUSTER_TOKENS: u32 = 3_800;
pub const MAX_CLUSTER_FILES: usize = 25;
pub const MIN_CLUSTER_TOKENS: u32 = 450;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubsystemCluster {
    pub cluster_id: String,
    pub dominant_dir: String,
    pub files: Vec<String>,
    pub approx_tokens: u32,
    pub parent_subsystem: String,
    #[serde(default)]
    pub centrality_score: f64,
}

/// Partition production files into bounded, internally connected, cohesive Leiden CPM clusters
/// sorted strictly by descending aggregate centrality (Fix 1 & Fix 2).
/// `Test`, `Docs`, and `Fixture` files are excluded from LLM clustering and summarized separately.
pub fn partition_leiden_cpm(
    hin: &CodeHinGraph,
    files: &[FileUast],
    analytics: &GraphAnalytics,
) -> Vec<SubsystemCluster> {
    if files.is_empty() {
        return vec![];
    }

    // Filter to Production files (fallback to Production + ConfigManifest if repo has no code files)
    let mut sorted_files: Vec<&FileUast> = files
        .iter()
        .filter(|f| f.role == FileRole::Production)
        .collect();
    if sorted_files.is_empty() {
        sorted_files = files
            .iter()
            .filter(|f| matches!(f.role, FileRole::Production | FileRole::ConfigManifest))
            .collect();
    }
    if sorted_files.is_empty() {
        return vec![];
    }
    sorted_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let n = sorted_files.len();

    let file_idx: HashMap<&str, usize> = sorted_files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.rel_path.as_str(), i))
        .collect();
    let file_tokens: Vec<u32> = sorted_files
        .iter()
        .map(|f| f.approx_tokens.max(1))
        .collect();

    // Build symmetric weighted undirected file graph
    let mut adj_map: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];

    // Structural Code-HIN edges
    for u in 0..hin.nodes.len() {
        let Some(&uf) = file_idx.get(hin.nodes[u].file_path.as_str()) else {
            continue;
        };
        for (v, kind, conf) in hin.outgoing(u) {
            if kind == HinEdgeKind::TestCovers {
                continue;
            }
            if let Some(&vf) = file_idx.get(hin.nodes[v].file_path.as_str()) {
                if uf != vf {
                    let w = kind.pagerank_weight(conf);
                    *adj_map[uf].entry(vf).or_insert(0.0) += w;
                    *adj_map[vf].entry(uf).or_insert(0.0) += w;
                }
            }
        }
    }

    // Soft directory-cohesion virtual edges (weight 0.35 between sibling files)
    let mut dir_groups: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in sorted_files.iter().enumerate() {
        let dir = f.rel_path.rsplit_once('/').map_or(".", |(d, _)| d);
        dir_groups.entry(dir).or_default().push(i);
    }
    for members in dir_groups.values() {
        // Connect sequentially + to first hub to keep sparse O(|dir|) instead of O(|dir|^2)
        if members.len() <= 16 {
            for i in 0..members.len() {
                for j in (i + 1)..members.len() {
                    let (a, b) = (members[i], members[j]);
                    *adj_map[a].entry(b).or_insert(0.0) += DIR_COHESION_WEIGHT;
                    *adj_map[b].entry(a).or_insert(0.0) += DIR_COHESION_WEIGHT;
                }
            }
        } else {
            for win in members.windows(2) {
                let (a, b) = (win[0], win[1]);
                *adj_map[a].entry(b).or_insert(0.0) += DIR_COHESION_WEIGHT;
                *adj_map[b].entry(a).or_insert(0.0) += DIR_COHESION_WEIGHT;
            }
        }
    }

    let all_nodes: Vec<usize> = (0..n).collect();
    let raw_comms = run_leiden_cpm_subset(&all_nodes, &adj_map, INITIAL_GAMMA);

    // Post-pass 1 & 2: Connectedness assertion + recursive split (> 3,800 tokens or > 25 files)
    let mut bounded: Vec<Vec<usize>> = Vec::new();
    let mut worklist: VecDeque<(Vec<usize>, f64)> =
        raw_comms.into_iter().map(|c| (c, INITIAL_GAMMA)).collect();

    while let Some((comm, gamma)) = worklist.pop_front() {
        for connected_comp in split_disconnected(&comm, &adj_map) {
            let tok_sum: u32 = connected_comp.iter().map(|&i| file_tokens[i]).sum();
            if connected_comp.len() > 1
                && (tok_sum > MAX_CLUSTER_TOKENS || connected_comp.len() > MAX_CLUSTER_FILES)
            {
                let next_gamma = gamma * 2.0;
                let sub = if next_gamma <= 64.0 {
                    run_leiden_cpm_subset(&connected_comp, &adj_map, next_gamma)
                } else {
                    vec![]
                };
                if sub.len() > 1 {
                    for s in sub {
                        worklist.push_back((s, next_gamma));
                    }
                } else {
                    // Deterministic path-sorted balanced cut fallback
                    let mid = connected_comp.len() / 2;
                    worklist.push_back((connected_comp[..mid].to_vec(), next_gamma));
                    worklist.push_back((connected_comp[mid..].to_vec(), next_gamma));
                }
            } else {
                bounded.push(connected_comp);
            }
        }
    }

    // Post-pass 3: Micro-cluster coalescing (< 300 tokens into highest-edge-weight neighbor)
    let coalesced =
        coalesce_micro_clusters(bounded, &adj_map, &file_tokens, &sorted_files, analytics);

    // Assign stable IDs derived from dominant directory prefix + lexicographically smallest member
    let mut clusters: Vec<SubsystemCluster> = coalesced
        .into_iter()
        .map(|mut members| {
            members.sort_unstable();
            let member_paths: Vec<String> = members
                .iter()
                .map(|&i| sorted_files[i].rel_path.clone())
                .collect();
            let approx_tokens: u32 = members.iter().map(|&i| file_tokens[i]).sum();
            let dominant_dir = compute_dominant_dir(&member_paths);
            let anchor = member_paths.first().map(String::as_str).unwrap_or("root");
            let anchor_stem = anchor
                .rsplit('/')
                .next()
                .unwrap_or(anchor)
                .split('.')
                .next()
                .unwrap_or("mod");
            let dir_slug = if dominant_dir == "." {
                "root".to_owned()
            } else {
                dominant_dir.replace('/', "_")
            };
            let cluster_id = format!("C_{dir_slug}__{anchor_stem}");
            let parent_subsystem = dominant_dir.split('/').next().unwrap_or("root").to_owned();
            // Aggregate centrality: 0.65 * max + 0.35 * avg across member files
            let mut max_c = 0.0_f64;
            let mut sum_c = 0.0_f64;
            for p in &member_paths {
                let c = analytics.file_scores.get(p).map_or(0.0, |a| a.centrality);
                max_c = max_c.max(c);
                sum_c += c;
            }
            let avg_c = if member_paths.is_empty() {
                0.0
            } else {
                sum_c / (member_paths.len() as f64)
            };
            let centrality_score = 0.65 * max_c + 0.35 * avg_c;
            SubsystemCluster {
                cluster_id,
                dominant_dir,
                files: member_paths,
                approx_tokens,
                parent_subsystem,
                centrality_score,
            }
        })
        .collect();

    // Ensure unique cluster IDs deterministically first
    clusters.sort_by(|a, b| a.files.first().cmp(&b.files.first()));
    let mut seen_ids: HashMap<String, usize> = HashMap::new();
    for c in &mut clusters {
        let cnt = seen_ids.entry(c.cluster_id.clone()).or_insert(0);
        *cnt += 1;
        if *cnt > 1 {
            c.cluster_id = format!("{}_{}", c.cluster_id, *cnt);
        }
    }

    // Sort clusters strictly by descending aggregate centrality (tie-break by cluster_id) (Fix 1)
    clusters.sort_by(|a, b| {
        b.centrality_score
            .total_cmp(&a.centrality_score)
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });

    clusters
}

/// Deterministic Leiden CPM local-moving + refinement over a subset of nodes.
fn run_leiden_cpm_subset(
    subset: &[usize],
    adj_map: &[BTreeMap<usize, f64>],
    gamma: f64,
) -> Vec<Vec<usize>> {
    let k = subset.len();
    if k <= 1 {
        return vec![subset.to_vec()];
    }

    let local_idx: HashMap<usize, usize> =
        subset.iter().enumerate().map(|(li, &g)| (g, li)).collect();

    let mut local_adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); k];
    for (li, &g) in subset.iter().enumerate() {
        for (&nbr, &w) in &adj_map[g] {
            if let Some(&lj) = local_idx.get(&nbr) {
                local_adj[li].push((lj, w));
            }
        }
    }

    // Initialize each node in its own community
    let mut comm: Vec<usize> = (0..k).collect();
    let mut comm_size: Vec<usize> = vec![1; k];

    // Deterministic seeded order permutation (SplitMix64)
    let mut order: Vec<usize> = (0..k).collect();
    let mut state = LEIDEN_SEED ^ (k as u64);
    for i in (1..k).rev() {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let j = (z ^ (z >> 31)) as usize % (i + 1);
        order.swap(i, j);
    }

    // At least 4 full passes of CPM local moving
    for _iter in 0..6 {
        let mut moved = false;
        for &u in &order {
            let cur_c = comm[u];
            let mut weights_to_comm: BTreeMap<usize, f64> = BTreeMap::new();
            for &(v, w) in &local_adj[u] {
                *weights_to_comm.entry(comm[v]).or_insert(0.0) += w;
            }
            let cur_w = weights_to_comm.get(&cur_c).copied().unwrap_or(0.0);
            let cur_size_minus_1 = comm_size[cur_c].saturating_sub(1) as f64;
            let cur_gain = cur_w - gamma * cur_size_minus_1;

            let mut best_c = cur_c;
            let mut best_delta = 0.0_f64;

            for (&cand_c, &w_to_cand) in &weights_to_comm {
                if cand_c == cur_c {
                    continue;
                }
                let cand_gain = w_to_cand - gamma * (comm_size[cand_c] as f64);
                let delta = cand_gain - cur_gain;
                if delta > best_delta + 1e-12
                    || ((delta - best_delta).abs() <= 1e-12 && delta > 1e-12 && cand_c < best_c)
                {
                    best_delta = delta;
                    best_c = cand_c;
                }
            }

            if best_c != cur_c {
                comm_size[cur_c] -= 1;
                comm_size[best_c] += 1;
                comm[u] = best_c;
                moved = true;
            }
        }
        if !moved && _iter >= 3 {
            break;
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (li, &c) in comm.iter().enumerate() {
        groups.entry(c).or_default().push(subset[li]);
    }
    let mut out: Vec<Vec<usize>> = groups.into_values().collect();
    for g in &mut out {
        g.sort_unstable();
    }
    out.sort_by(|a, b| a.first().cmp(&b.first()));
    out
}

/// Connectedness assertion: split any community that is disconnected on its induced subgraph.
fn split_disconnected(comm: &[usize], adj_map: &[BTreeMap<usize, f64>]) -> Vec<Vec<usize>> {
    if comm.len() <= 1 {
        return vec![comm.to_vec()];
    }
    let member_set: BTreeSet<usize> = comm.iter().copied().collect();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut components = Vec::new();

    for &start in comm {
        if !visited.insert(start) {
            continue;
        }
        let mut comp = vec![start];
        let mut queue = VecDeque::new();
        queue.push_back(start);
        while let Some(u) = queue.pop_front() {
            for &v in adj_map[u].keys() {
                if member_set.contains(&v) && visited.insert(v) {
                    comp.push(v);
                    queue.push_back(v);
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components.sort_by(|a, b| a.first().cmp(&b.first()));
    components
}

fn coalesce_micro_clusters(
    mut clusters: Vec<Vec<usize>>,
    adj_map: &[BTreeMap<usize, f64>],
    file_tokens: &[u32],
    sorted_files: &[&FileUast],
    analytics: &GraphAnalytics,
) -> Vec<Vec<usize>> {
    if clusters.len() <= 1 {
        return clusters;
    }

    loop {
        let mut merged_any = false;
        // Map node -> cluster index
        let mut node_to_c = HashMap::new();
        for (ci, members) in clusters.iter().enumerate() {
            for &m in members {
                node_to_c.insert(m, ci);
            }
        }

        let mut merge_pair: Option<(usize, usize)> = None;
        for (ci, members) in clusters.iter().enumerate() {
            let tok_c: u32 = members.iter().map(|&i| file_tokens[i]).sum();
            if tok_c >= MIN_CLUSTER_TOKENS {
                continue;
            }
            // Find highest-edge-weight adjacent cluster that stays within token & file limits
            let mut nbr_weights: BTreeMap<usize, f64> = BTreeMap::new();
            for &u in members {
                for (&v, &w) in &adj_map[u] {
                    if let Some(&cj) = node_to_c.get(&v) {
                        if cj != ci {
                            *nbr_weights.entry(cj).or_insert(0.0) += w;
                        }
                    }
                }
            }
            let c_dir = sorted_files[members[0]]
                .rel_path
                .rsplit_once('/')
                .map_or(".", |(d, _)| d);
            let c_layer = analytics
                .file_scores
                .get(&sorted_files[members[0]].rel_path)
                .map_or(0, |a| a.kahn_layer);

            let mut best_target: Option<(usize, f64)> = None;
            for (cj, w) in nbr_weights {
                let tok_j: u32 = clusters[cj].iter().map(|&i| file_tokens[i]).sum();
                if tok_c + tok_j > MAX_CLUSTER_TOKENS
                    || members.len() + clusters[cj].len() > MAX_CLUSTER_FILES
                {
                    continue;
                }
                let j_dir = sorted_files[clusters[cj][0]]
                    .rel_path
                    .rsplit_once('/')
                    .map_or(".", |(d, _)| d);
                let j_layer = analytics
                    .file_scores
                    .get(&sorted_files[clusters[cj][0]].rel_path)
                    .map_or(0, |a| a.kahn_layer);
                let bonus = if j_dir == c_dir {
                    1.0
                } else if j_layer == c_layer {
                    0.5
                } else {
                    0.0
                };
                let score = w + bonus;
                if best_target.is_none_or(|(_, bw)| score > bw) {
                    best_target = Some((cj, score));
                }
            }

            if let Some((target_j, _)) = best_target {
                merge_pair = Some((ci, target_j));
                break;
            }
        }

        if let Some((src_i, dst_j)) = merge_pair {
            let moved = std::mem::take(&mut clusters[src_i]);
            clusters[dst_j].extend(moved);
            clusters[dst_j].sort_unstable();
            clusters.remove(src_i);
            merged_any = true;
        }

        // Fallback pass: coalesce remaining singleton/small clusters (<= 2 files or < 1800 tokens)
        // sharing the same directory, parent package, or top-level prefix within token/file caps.
        // Targets ~15-45 cohesive production clusters on 150-500 file repos (Fix 2).
        if !merged_any {
            let mut dir_merge: Option<(usize, usize)> = None;
            'outer: for ci in 0..clusters.len() {
                let tok_c: u32 = clusters[ci].iter().map(|&i| file_tokens[i]).sum();
                if clusters[ci].len() > 3 && tok_c >= 1_800 {
                    continue;
                }
                let c_path = &sorted_files[clusters[ci][0]].rel_path;
                let c_dir = c_path.rsplit_once('/').map_or(".", |(d, _)| d);
                let c_pkg = two_level_prefix(c_path);
                let c_top = c_path.split('/').next().unwrap_or(".");
                // Prefer exact same directory, then 2-level package prefix, then top-level dir
                let mut best_match: Option<(usize, u8)> = None;
                for cj in (ci + 1)..clusters.len() {
                    let tok_j: u32 = clusters[cj].iter().map(|&i| file_tokens[i]).sum();
                    if tok_c + tok_j > MAX_CLUSTER_TOKENS
                        || clusters[ci].len() + clusters[cj].len() > MAX_CLUSTER_FILES
                    {
                        continue;
                    }
                    let j_path = &sorted_files[clusters[cj][0]].rel_path;
                    let j_dir = j_path.rsplit_once('/').map_or(".", |(d, _)| d);
                    let j_pkg = two_level_prefix(j_path);
                    let j_top = j_path.split('/').next().unwrap_or(".");
                    let rank = if c_dir == j_dir {
                        Some(0u8)
                    } else if c_pkg == j_pkg {
                        Some(1u8)
                    } else if c_top == j_top && (clusters[ci].len() <= 2 || tok_c < 900) {
                        Some(2u8)
                    } else {
                        None
                    };
                    if let Some(r) = rank {
                        if best_match.is_none_or(|(_, br)| r < br) {
                            best_match = Some((cj, r));
                            if r == 0 {
                                break;
                            }
                        }
                    }
                }
                if let Some((cj, _)) = best_match {
                    dir_merge = Some((ci, cj));
                    break 'outer;
                }
            }
            if let Some((src_i, dst_j)) = dir_merge {
                let moved = std::mem::take(&mut clusters[src_i]);
                clusters[dst_j].extend(moved);
                clusters[dst_j].sort_unstable();
                clusters.remove(src_i);
                merged_any = true;
            }
        }

        if !merged_any {
            break;
        }
    }

    clusters
}

fn two_level_prefix(path: &str) -> &str {
    let mut slashes = path.match_indices('/');
    let _ = slashes.next();
    if let Some((idx, _)) = slashes.next() {
        &path[..idx]
    } else if let Some((idx, _)) = path.rsplit_once('/') {
        idx
    } else {
        "."
    }
}

fn compute_dominant_dir(paths: &[String]) -> String {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for p in paths {
        let dir = p.rsplit_once('/').map_or(".", |(d, _)| d);
        *counts.entry(dir).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
        .map_or_else(|| ".".to_owned(), |(d, _)| d.to_owned())
}

#[cfg(test)]
mod tests {
    use crate::hin::HinEdgeKind;
    use crate::hin::analytics::analyze_graph;
    use crate::hin::build_code_hin;
    use crate::hin::leiden::partition_leiden_cpm;
    use crate::uast::parse_file_uast;

    #[test]
    fn ten_runs_produce_byte_identical_graph_centrality_and_clusters() {
        let fixtures = [
            (
                "backend/server.py",
                "@app.get('/api/v1/items/{item_id}')\ndef get_item(item_id: str):\n    return fetch_core(item_id)\n",
            ),
            (
                "backend/core.py",
                "import os\ndef fetch_core(x: str):\n    k = os.getenv('API_HOST')\n    return native_hash(x)\n",
            ),
            (
                "native/src/lib.rs",
                "#[pyfunction]\npub fn native_hash(s: &str) -> String { s.to_owned() }\n",
            ),
            (
                "frontend/app.ts",
                "export async function loadItem(id: string) {\n    return fetch(`/api/v1/items/${id}`);\n}\n",
            ),
            (
                "tests/test_core.py",
                "from backend.core import fetch_core\ndef test_fetch():\n    assert fetch_core('a')\n",
            ),
        ];

        let uasts: Vec<_> = fixtures
            .iter()
            .map(|(p, c)| parse_file_uast(p, c.len() as u64, c))
            .collect();

        let hin0 = build_code_hin(&uasts);
        let analytics0 = analyze_graph(&hin0, &uasts, &[]);
        let clusters0 = partition_leiden_cpm(&hin0, &uasts, &analytics0);

        // Verify cross-boundary HTTP + FFI + Env + Test edges were resolved
        let bridges = hin0.cross_boundary_edges();
        assert!(bridges.iter().any(|e| e.kind == HinEdgeKind::HttpApiBridge));
        assert!(bridges.iter().any(|e| e.kind == HinEdgeKind::FfiBridge));

        let snap_hin = serde_json::to_string(&hin0).unwrap();
        let snap_analytics = serde_json::to_string(&analytics0).unwrap();
        let snap_clusters = serde_json::to_string(&clusters0).unwrap();

        for _ in 0..10 {
            let hin = build_code_hin(&uasts);
            let analytics = analyze_graph(&hin, &uasts, &[]);
            let clusters = partition_leiden_cpm(&hin, &uasts, &analytics);
            assert_eq!(serde_json::to_string(&hin).unwrap(), snap_hin);
            assert_eq!(serde_json::to_string(&analytics).unwrap(), snap_analytics);
            assert_eq!(serde_json::to_string(&clusters).unwrap(), snap_clusters);
        }
    }

    #[test]
    fn tarjan_scc_detects_import_cycle_and_kahn_layers_foundation() {
        let fixtures = [
            ("pkg/base.py", "def util():\n    return 1\n"),
            (
                "pkg/a.py",
                "from pkg.b import fb\nfrom pkg.base import util\ndef fa():\n    return fb() + util()\n",
            ),
            (
                "pkg/b.py",
                "from pkg.a import fa\ndef fb():\n    return fa()\n",
            ),
        ];
        let uasts: Vec<_> = fixtures
            .iter()
            .map(|(p, c)| parse_file_uast(p, c.len() as u64, c))
            .collect();
        let hin = build_code_hin(&uasts);
        let analytics = analyze_graph(&hin, &uasts, &[]);

        assert_eq!(analytics.scc_cycles.len(), 1);
        assert_eq!(analytics.scc_cycles[0].files, vec!["pkg/a.py", "pkg/b.py"]);
        assert_eq!(analytics.file_scores["pkg/base.py"].kahn_layer, 0);
        assert!(analytics.file_scores["pkg/a.py"].kahn_layer >= 1);
    }
}
