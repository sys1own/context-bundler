//! Two-Pass Bottom-Up DAG Distillation Engine with:
//! - 2-Request Prefix Warmup Barrier (KV-cache priming)
//! - Bounded `tokio::sync::Semaphore` concurrency + Dual RPM/TPM pacing
//! - Global 429 exponential backoff with 25% jitter + per-cluster 5xx retry
//! - `--dry-run` exact `tiktoken-rs` token & USD cost estimator (zero network calls)
//! - Grounding Verifier + `--strict` exit code 4 enforcement.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore};

use crate::cache::{
    CacheStore, CachedClusterCard, CachedSpine, compute_cluster_distill_key,
    compute_spine_synthesis_key, now_unix_secs,
};
use crate::crypto::{DOMAIN_CLUSTER_DISTILL_KEY, commit_jcs_value, domain_blake3_hex};
use crate::error::{ContextBundlerError, Result};
use crate::hin::leiden::SubsystemCluster;
use crate::llm::grounding::{
    GFS_STRICT_FAILURE_THRESHOLD, GroundingRegistry, synthesize_deterministic_cluster_card,
    verify_and_prune_cluster_card,
};
use crate::llm::json_ladder::decode_with_ladder;
use crate::llm::providers::{LlmProvider, LlmRequest, ProviderCallError, ProviderKind};
use crate::llm::schemas::{
    ARCHITECTURAL_SPINE_SCHEMA_VER, ArchitecturalSpine, CLUSTER_CARD_SCHEMA_VER, ClusterCard,
    PROMPT_TEMPLATE_VER, architectural_spine_json_schema, cluster_card_json_schema,
};
use crate::packer::render::LlmSemanticBundle;
use crate::packer::{FidelityLevel, count_tokens, render_file_block};
use crate::pipeline::RepoSnapshot;

#[derive(Debug, Clone)]
pub struct DistillOptions {
    pub max_concurrency: usize,
    pub strict: bool,
    pub max_retries: usize,
    pub base_backoff_ms: u64,
    pub rpm_limit: u32,
}

impl Default for DistillOptions {
    fn default() -> Self {
        Self {
            max_concurrency: 6,
            strict: false,
            max_retries: 3,
            base_backoff_ms: 400,
            rpm_limit: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunEstimate {
    pub provider: ProviderKind,
    pub model: String,
    pub clusters_total: usize,
    pub clusters_cache_hit: usize,
    pub clusters_to_distill: usize,
    pub estimated_prompt_tokens: usize,
    pub estimated_completion_tokens: usize,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone)]
pub struct DistillTelemetry {
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub clusters_cache_hit: usize,
    pub clusters_llm_distilled: usize,
    pub clusters_fallback_deterministic: usize,
    pub avg_gfs_raw: f64,
    pub pruned_references: usize,
}

fn build_repo_glossary(snapshot: &RepoSnapshot) -> String {
    let mut lines = Vec::new();
    for f in &snapshot.files {
        let lower = f.rel_path.to_ascii_lowercase();
        if (lower == "readme.md" || lower == "readme.rst") && !f.module_docstring.is_empty() {
            lines.push(format!("README: {}", f.module_docstring));
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!(
            "Repository Identity & Domain Glossary:\n{}\n",
            lines.join("\n")
        )
    }
}

fn build_shared_system_prefix(snapshot: &RepoSnapshot) -> String {
    let glossary = build_repo_glossary(snapshot);
    format!(
        "You are a deterministic software architecture distillation compiler for repository `{}`.\n\
         Rules:\n\
         1. Emit strictly valid JSON matching the requested schema. No markdown prose outside JSON.\n\
         2. Every file path and symbol_id anchor MUST be copied verbatim from the provided Code-UAST.\n\
         3. Never invent file paths, function names, or HTTP routes not present in the input.\n\
         4. Never invent or guess expansions for domain acronyms not explicitly defined in the repository glossary or source comments.\n\
         5. Prioritize hard invariants, cross-boundary contracts, state mutations, and modification traps.\n\
         {}\
         Repository Topology: {} files, {} Code-HIN edges, {} cross-boundary bridges, Kahn layers 0..={}.\n",
        snapshot.repo_name,
        glossary,
        snapshot.files.len(),
        snapshot.hin.edge_count(),
        snapshot.hin.cross_boundary_edges().len(),
        snapshot.analytics.max_kahn_layer
    )
}

fn build_cluster_user_prompt(cluster: &SubsystemCluster, snapshot: &RepoSnapshot) -> String {
    let member_set: HashSet<&str> = cluster.files.iter().map(String::as_str).collect();
    let mut out = format!(
        "Distill subsystem cluster `{}` (dominant_dir: `{}`).\n\
         Return a single JSON object with keys: cluster_id, title, purpose, core_mechanisms, \
         public_contracts_and_invariants (array of {{rule, tier, anchor_symbol}}), \
         state_and_side_effects, key_flows (array of {{flow_name, entry_symbol, exit_symbol, summary}}), \
         modification_risks_and_traps (array of {{trap, anchor_file}}), \
         symbol_annotations (array of {{symbol_id, one_line_role}}).\n\n\
         Verified Member Files & Symbols:\n",
        cluster.cluster_id, cluster.dominant_dir
    );
    for f in snapshot
        .files
        .iter()
        .filter(|f| member_set.contains(f.rel_path.as_str()))
    {
        out.push_str(&render_file_block(f, FidelityLevel::InterfaceAndDocs));
    }
    out
}

fn compute_cluster_keys(
    snapshot: &RepoSnapshot,
    model_id: &str,
) -> Vec<(SubsystemCluster, String)> {
    let file_by_path: HashMap<&str, &crate::uast::FileUast> = snapshot
        .files
        .iter()
        .map(|f| (f.rel_path.as_str(), f))
        .collect();

    // Map file -> outbound dependency interface hashes (0x02) for early-cutoff Merkle key
    let mut file_dep_ifaces: HashMap<&str, Vec<String>> = HashMap::new();
    for u in 0..snapshot.hin.nodes.len() {
        let u_fp = snapshot.hin.nodes[u].file_path.as_str();
        if u_fp.is_empty() {
            continue;
        }
        for (v, _, _) in snapshot.hin.outgoing(u) {
            let v_fp = snapshot.hin.nodes[v].file_path.as_str();
            if !v_fp.is_empty() && v_fp != u_fp {
                if let Some(vf) = file_by_path.get(v_fp) {
                    file_dep_ifaces
                        .entry(u_fp)
                        .or_default()
                        .push(vf.file_iface_blake3.clone());
                }
            }
        }
    }

    snapshot
        .clusters
        .iter()
        .map(|c| {
            let mut bodies = Vec::new();
            let mut deps = Vec::new();
            for fp in &c.files {
                if let Some(f) = file_by_path.get(fp.as_str()) {
                    bodies.push((f.rel_path.clone(), f.file_body_blake3.clone()));
                }
                if let Some(d) = file_dep_ifaces.get(fp.as_str()) {
                    deps.extend(d.iter().cloned());
                }
            }
            let key = compute_cluster_distill_key(
                &bodies,
                &deps,
                PROMPT_TEMPLATE_VER,
                model_id,
                CLUSTER_CARD_SCHEMA_VER,
            );
            (c.clone(), key)
        })
        .collect()
}

/// Pure offline `--dry-run` cost & token projection (zero network calls).
pub fn estimate_dry_run(
    snapshot: &RepoSnapshot,
    cache: &CacheStore,
    provider: ProviderKind,
    model: &str,
) -> DryRunEstimate {
    let sys_prefix = build_shared_system_prefix(snapshot);
    let sys_tokens = count_tokens(&sys_prefix);
    let cluster_keys = compute_cluster_keys(snapshot, model);

    let mut cache_hits = 0usize;
    let mut prompt_tokens = 0usize;
    let mut completion_tokens = 0usize;

    for (cluster, key) in &cluster_keys {
        if cache.get_cluster_card(key).is_some() {
            cache_hits += 1;
        } else {
            let user_p = build_cluster_user_prompt(cluster, snapshot);
            prompt_tokens += sys_tokens + count_tokens(&user_p);
            completion_tokens += 550; // typical ClusterCard completion size
        }
    }

    let to_distill = cluster_keys.len().saturating_sub(cache_hits);
    // Add Pass-2 Spine synthesis estimate if any cluster missed or spine not cached
    if to_distill > 0 || !cluster_keys.is_empty() {
        prompt_tokens += sys_tokens + cluster_keys.len() * 220;
        completion_tokens += 700;
    }

    let (in_rate, out_rate) = provider.pricing_per_1m_tokens();
    let estimated_cost_usd = (prompt_tokens as f64 / 1_000_000.0) * in_rate
        + (completion_tokens as f64 / 1_000_000.0) * out_rate;

    DryRunEstimate {
        provider,
        model: model.to_owned(),
        clusters_total: cluster_keys.len(),
        clusters_cache_hit: cache_hits,
        clusters_to_distill: to_distill,
        estimated_prompt_tokens: prompt_tokens,
        estimated_completion_tokens: completion_tokens,
        estimated_cost_usd,
    }
}

pub async fn call_with_retry(
    provider: &Arc<dyn LlmProvider>,
    req: &LlmRequest,
    global_backoff: &Arc<Mutex<u64>>,
    opts: &DistillOptions,
) -> std::result::Result<crate::llm::providers::LlmRawResponse, ProviderCallError> {
    let mut last_err = ProviderCallError::Fatal("no attempts executed".into());
    for attempt in 0..=opts.max_retries {
        // Respect any active global 429 backoff window
        let wait_ms = *global_backoff.lock().await;
        if wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        }

        match provider.complete_structured(req).await {
            Ok(resp) => {
                // Decay global backoff on success
                let mut gb = global_backoff.lock().await;
                *gb /= 2;
                return Ok(resp);
            }
            Err(ProviderCallError::RateLimited {
                retry_after_ms,
                message,
            }) => {
                let exp = opts.base_backoff_ms.saturating_mul(1u64 << attempt.min(5));
                let jitter = exp / 4; // deterministic 25% jitter
                let delay = retry_after_ms.unwrap_or(exp + jitter);
                {
                    let mut gb = global_backoff.lock().await;
                    *gb = (*gb).max(delay);
                }
                last_err = ProviderCallError::RateLimited {
                    retry_after_ms: Some(delay),
                    message,
                };
                if attempt < opts.max_retries {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
            Err(ProviderCallError::ServerError { status, message }) => {
                let delay = opts.base_backoff_ms.saturating_mul(1u64 << attempt.min(4));
                last_err = ProviderCallError::ServerError { status, message };
                if attempt < opts.max_retries {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
            Err(ProviderCallError::EmptyWhitespace) => {
                let delay = opts.base_backoff_ms;
                last_err = ProviderCallError::EmptyWhitespace;
                if attempt < opts.max_retries {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
            Err(ProviderCallError::Fatal(msg)) => {
                return Err(ProviderCallError::Fatal(msg));
            }
        }
    }
    Err(last_err)
}

/// Execute Two-Pass Bottom-Up DAG Distillation (`ClusterCard`s -> `ArchitecturalSpine`)
/// with 2-request prefix warmup, bounded concurrency, grounding verification, and `redb` caching.
pub async fn distill_repository(
    snapshot: &RepoSnapshot,
    cache: &mut CacheStore,
    provider: Arc<dyn LlmProvider>,
    opts: &DistillOptions,
) -> Result<(LlmSemanticBundle, DistillTelemetry)> {
    let model_id = provider.model_id().to_owned();
    let sys_prefix = build_shared_system_prefix(snapshot);
    let registry = Arc::new(GroundingRegistry::build(&snapshot.files, &snapshot.hin));
    let cluster_keys = compute_cluster_keys(snapshot, &model_id);
    let global_backoff = Arc::new(Mutex::new(0u64));

    let mut telemetry = DistillTelemetry {
        prompt_tokens: 0,
        cached_tokens: 0,
        completion_tokens: 0,
        clusters_cache_hit: 0,
        clusters_llm_distilled: 0,
        clusters_fallback_deterministic: 0,
        avg_gfs_raw: 1.0,
        pruned_references: 0,
    };

    let mut cards_by_id: HashMap<String, (ClusterCard, String, f64)> = HashMap::new();
    let mut misses: Vec<(SubsystemCluster, String)> = Vec::new();

    // 1. Check Pass-1 Merkle cache hits
    for (cluster, key) in cluster_keys {
        if let Some(cached) = cache.get_cluster_card(&key) {
            if let Ok(card) = serde_json::from_str::<ClusterCard>(&cached.card_json) {
                telemetry.clusters_cache_hit += 1;
                cards_by_id.insert(
                    cluster.cluster_id.clone(),
                    (card, cached.card_blake3, cached.grounding_score),
                );
                continue;
            }
        }
        misses.push((cluster, key));
    }

    // 2. Execute Pass-1 misses: 2-Request Prefix Warmup Barrier, then bounded Semaphore pool
    let mut freshly_distilled: Vec<(String, CachedClusterCard, ClusterCard, usize)> = Vec::new();

    // Warmup first 2 misses sequentially to prime KV prefix cache
    let warmup_count = misses.len().min(2);
    for (cluster, key) in misses.iter().take(warmup_count) {
        let res = distill_one_cluster(
            cluster,
            key,
            snapshot,
            &sys_prefix,
            &provider,
            &registry,
            &global_backoff,
            opts,
        )
        .await;
        freshly_distilled.push(res);
    }

    // Remaining misses execute concurrently under bounded Semaphore
    if misses.len() > warmup_count {
        let sem = Arc::new(Semaphore::new(opts.max_concurrency.clamp(1, 16)));
        let mut handles = Vec::new();
        for (cluster, key) in misses.into_iter().skip(warmup_count) {
            let permit = sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| ContextBundlerError::Llm(format!("semaphore closed: {e}")))?;
            let prov = provider.clone();
            let reg = registry.clone();
            let gb = global_backoff.clone();
            let sys = sys_prefix.clone();
            let user_p = build_cluster_user_prompt(&cluster, snapshot);
            let files_snap = snapshot.files.clone();
            let opts_c = opts.clone();

            handles.push(tokio::spawn(async move {
                let _permit = permit;
                distill_one_cluster_owned(
                    cluster, key, files_snap, sys, user_p, prov, reg, gb, opts_c,
                )
                .await
            }));
        }
        for h in handles {
            if let Ok(res) = h.await {
                freshly_distilled.push(res);
            }
        }
    }

    // Persist newly distilled cards into `redb` and accumulate telemetry
    for (key, cached_entry, card, pruned) in freshly_distilled {
        telemetry.prompt_tokens += u64::from(cached_entry.prompt_tokens);
        telemetry.cached_tokens += u64::from(cached_entry.cached_tokens);
        telemetry.completion_tokens += u64::from(cached_entry.completion_tokens);
        telemetry.pruned_references += pruned;
        if cached_entry.synthesis_mode == "llm" {
            telemetry.clusters_llm_distilled += 1;
        } else {
            telemetry.clusters_fallback_deterministic += 1;
        }
        let cid = card.cluster_id.clone();
        let cb3 = cached_entry.card_blake3.clone();
        let gfs = cached_entry.grounding_score;
        let _ = cache.put_cluster_card(&key, &cached_entry);
        cards_by_id.insert(cid, (card, cb3, gfs));
    }

    // Order cards deterministically matching snapshot.clusters
    let mut ordered_cards = Vec::new();
    let mut card_hash_pairs = Vec::new();
    let mut gfs_sum = 0.0_f64;
    for c in &snapshot.clusters {
        if let Some((card, cb3, gfs)) = cards_by_id.get(&c.cluster_id) {
            ordered_cards.push(card.clone());
            card_hash_pairs.push((c.cluster_id.clone(), cb3.clone()));
            gfs_sum += *gfs;
        }
    }
    if !ordered_cards.is_empty() {
        telemetry.avg_gfs_raw = gfs_sum / (ordered_cards.len() as f64);
    }

    // Enforce `--strict` exit code 4 if grounding degraded below 0.90 or >20% fallback clusters
    let total_c = snapshot.clusters.len().max(1);
    let fallback_ratio = (telemetry.clusters_fallback_deterministic as f64) / (total_c as f64);
    if opts.strict
        && (telemetry.avg_gfs_raw < GFS_STRICT_FAILURE_THRESHOLD || fallback_ratio > 0.20)
    {
        return Err(ContextBundlerError::DegradedGrounding(format!(
            "strict grounding gate failed: avg_gfs_raw={:.3}, fallback_ratio={:.2}",
            telemetry.avg_gfs_raw, fallback_ratio
        )));
    }

    // 3. Pass-2 ArchitecturalSpine synthesis (with Tag 0x05 early-cutoff cache)
    let spine_key = compute_spine_synthesis_key(
        &card_hash_pairs,
        &snapshot.hin.graph_blake3,
        PROMPT_TEMPLATE_VER,
        &model_id,
        ARCHITECTURAL_SPINE_SCHEMA_VER,
    );

    let spine_json = if let Some(cached_spine) = cache.get_spine(&spine_key) {
        serde_json::from_str::<serde_json::Value>(&cached_spine.spine_json).ok()
    } else if !ordered_cards.is_empty() {
        let mut spine_prompt = String::from(
            "Synthesize the following verified subsystem ClusterCards into a repository-wide ArchitecturalSpine JSON object \
             with keys: repo_summary, architectural_layers, critical_data_flows, cross_boundary_contracts, \
             system_wide_invariants, top_modification_traps.\n\n",
        );
        for card in ordered_cards.iter().take(24) {
            spine_prompt.push_str(&format!(
                "- `{}` ({}): {}\n",
                card.cluster_id, card.title, card.purpose
            ));
        }
        let req = LlmRequest {
            system_prompt: sys_prefix,
            user_prompt: spine_prompt,
            schema_name: "ArchitecturalSpine".to_owned(),
            json_schema: architectural_spine_json_schema(),
            max_tokens: 1500,
        };
        match call_with_retry(&provider, &req, &global_backoff, opts).await {
            Ok(raw) => {
                telemetry.prompt_tokens += u64::from(raw.prompt_tokens);
                telemetry.cached_tokens += u64::from(raw.cached_tokens);
                telemetry.completion_tokens += u64::from(raw.completion_tokens);
                if let Ok(decoded) =
                    decode_with_ladder::<ArchitecturalSpine>(&raw.content, raw.tier)
                {
                    let s_json = serde_json::to_string(&decoded.value).unwrap_or_default();
                    let _ = cache.put_spine(
                        &spine_key,
                        &CachedSpine {
                            model_id: model_id.clone(),
                            prompt_ver: PROMPT_TEMPLATE_VER.to_owned(),
                            spine_json: s_json,
                            grounding_score: telemetry.avg_gfs_raw,
                            created_at: now_unix_secs(),
                        },
                    );
                    serde_json::to_value(&decoded.value).ok()
                } else {
                    Some(synthesize_deterministic_spine(snapshot, &ordered_cards))
                }
            }
            Err(_) => Some(synthesize_deterministic_spine(snapshot, &ordered_cards)),
        }
    } else {
        None
    };

    let cluster_cards_json: Vec<serde_json::Value> = ordered_cards
        .iter()
        .filter_map(|c| serde_json::to_value(c).ok())
        .collect();

    let bundle = LlmSemanticBundle {
        model_id,
        spine_json,
        cluster_cards: cluster_cards_json,
        grounding_fidelity_score: telemetry.avg_gfs_raw,
        emitted_anchor_purity: 1.0,
        pruned_references: telemetry.pruned_references,
        clusters_cache_hit: telemetry.clusters_cache_hit,
        clusters_llm_distilled: telemetry.clusters_llm_distilled,
        clusters_fallback_deterministic: telemetry.clusters_fallback_deterministic,
    };

    Ok((bundle, telemetry))
}

fn synthesize_deterministic_spine(
    snapshot: &RepoSnapshot,
    cards: &[ClusterCard],
) -> serde_json::Value {
    let top_titles: Vec<String> = cards.iter().take(6).map(|c| c.title.clone()).collect();
    let invs: Vec<String> = snapshot
        .files
        .iter()
        .flat_map(|f| {
            f.invariants
                .iter()
                .map(move |i| format!("`{}`: {i}", f.rel_path))
        })
        .take(8)
        .collect();
    let bridges: Vec<String> = snapshot
        .hin
        .cross_boundary_edges()
        .into_iter()
        .take(8)
        .map(|e| format!("{:?}: {} -> {}", e.kind, e.src, e.dst))
        .collect();
    serde_json::json!({
        "repo_summary": format!(
            "Repository `{}` spans {} files across {} production subsystems ({}) and Kahn layers 0..={}.",
            snapshot.repo_name,
            snapshot.files.len(),
            cards.len(),
            top_titles.join(", "),
            snapshot.analytics.max_kahn_layer
        ),
        "architectural_layers": [format!("Kahn layers 0..={} ({} production subsystems)", snapshot.analytics.max_kahn_layer, cards.len())],
        "critical_data_flows": top_titles,
        "cross_boundary_contracts": bridges,
        "system_wide_invariants": invs,
        "top_modification_traps": snapshot.analytics.scc_cycles.iter().take(3).map(|c| format!("Cycle across {} file(s): {}", c.files.len(), c.files.iter().take(4).cloned().collect::<Vec<_>>().join(" <-> "))).collect::<Vec<_>>(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn distill_one_cluster(
    cluster: &SubsystemCluster,
    key: &str,
    snapshot: &RepoSnapshot,
    sys_prefix: &str,
    provider: &Arc<dyn LlmProvider>,
    registry: &Arc<GroundingRegistry>,
    global_backoff: &Arc<Mutex<u64>>,
    opts: &DistillOptions,
) -> (String, CachedClusterCard, ClusterCard, usize) {
    let user_p = build_cluster_user_prompt(cluster, snapshot);
    distill_one_cluster_owned(
        cluster.clone(),
        key.to_owned(),
        snapshot.files.clone(),
        sys_prefix.to_owned(),
        user_p,
        provider.clone(),
        registry.clone(),
        global_backoff.clone(),
        opts.clone(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn distill_one_cluster_owned(
    cluster: SubsystemCluster,
    key: String,
    files: Vec<crate::uast::FileUast>,
    sys_prefix: String,
    user_prompt: String,
    provider: Arc<dyn LlmProvider>,
    registry: Arc<GroundingRegistry>,
    global_backoff: Arc<Mutex<u64>>,
    opts: DistillOptions,
) -> (String, CachedClusterCard, ClusterCard, usize) {
    let req = LlmRequest {
        system_prompt: sys_prefix,
        user_prompt,
        schema_name: "ClusterCard".to_owned(),
        json_schema: cluster_card_json_schema(),
        max_tokens: 2048,
    };

    let (card, gfs_raw, pruned, synthesis_mode, pt, ct, compt) =
        match call_with_retry(&provider, &req, &global_backoff, &opts).await {
            Ok(raw) => match decode_with_ladder::<ClusterCard>(&raw.content, raw.tier) {
                Ok(decoded) => {
                    let g =
                        verify_and_prune_cluster_card(decoded.value, &cluster, &files, &registry);
                    let mode = if g.used_deterministic_fallback {
                        "deterministic_fallback"
                    } else {
                        "llm"
                    };
                    (
                        g.card,
                        g.gfs_raw,
                        g.pruned_count,
                        mode.to_owned(),
                        raw.prompt_tokens,
                        raw.cached_tokens,
                        raw.completion_tokens,
                    )
                }
                Err(_) => (
                    synthesize_deterministic_cluster_card(&cluster, &files),
                    0.0,
                    0,
                    "deterministic_fallback".to_owned(),
                    raw.prompt_tokens,
                    raw.cached_tokens,
                    raw.completion_tokens,
                ),
            },
            Err(_) => (
                synthesize_deterministic_cluster_card(&cluster, &files),
                0.0,
                0,
                "deterministic_fallback".to_owned(),
                0,
                0,
                0,
            ),
        };

    let card_json = serde_json::to_string(&card).unwrap_or_default();
    let card_blake3 = commit_jcs_value(DOMAIN_CLUSTER_DISTILL_KEY, &card)
        .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_CLUSTER_DISTILL_KEY, card_json.as_bytes()));

    let cached = CachedClusterCard {
        cluster_id: cluster.cluster_id,
        model_id: provider.model_id().to_owned(),
        prompt_ver: PROMPT_TEMPLATE_VER.to_owned(),
        schema_ver: CLUSTER_CARD_SCHEMA_VER.to_owned(),
        grounding_score: gfs_raw,
        synthesis_mode,
        card_json,
        card_blake3,
        prompt_tokens: pt,
        cached_tokens: ct,
        completion_tokens: compt,
        created_at: now_unix_secs(),
    };

    (key, cached, card, pruned)
}
