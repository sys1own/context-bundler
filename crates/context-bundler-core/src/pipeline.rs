//! High-level repository compilation, freshness verification, and structural inspection pipeline.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::cache::{
    CacheStore, CachedFileUast, ContextManifest, compute_repo_merkle_root, file_mtime_ns,
    now_unix_secs,
};
use crate::crypto::{DOMAIN_ARTIFACT_MANIFEST, commit_jcs_value, domain_blake3_hex};
use crate::error::{ContextBundlerError, Result};
use crate::firewall::{FirewallReport, scan_repository};
use crate::git::git_diff_files;
use crate::hin::analytics::{GraphAnalytics, analyze_graph};
use crate::hin::leiden::{SubsystemCluster, partition_leiden_cpm};
use crate::hin::{CodeHinGraph, build_code_hin};
use crate::packer::render::{
    LlmSemanticBundle, OutputFormat, RenderInputMetadata, RenderedBundle, extract_manifest_merkle,
    render_bundle,
};
use crate::uast::{FileUast, parse_file_uast};

#[derive(Debug, Clone)]
pub struct BundleOptions {
    pub target_path: PathBuf,
    pub budget_tokens: usize,
    pub format: OutputFormat,
    pub focus: Vec<String>,
    pub diff_ref: Option<String>,
    pub cache_dir: Option<PathBuf>,
    pub local_cache: bool,
    pub incremental: bool,
    pub extra_ignores: Vec<String>,
}

impl Default for BundleOptions {
    fn default() -> Self {
        Self {
            target_path: PathBuf::from("."),
            budget_tokens: 24_000,
            format: OutputFormat::Md,
            focus: vec![],
            diff_ref: None,
            cache_dir: None,
            local_cache: false,
            incremental: true,
            extra_ignores: vec![],
        }
    }
}

/// Complete deterministic analysis snapshot (shared by `bundle`, `check`, `inspect`, and MCP).
#[derive(Debug, Clone)]
pub struct RepoSnapshot {
    pub repo_name: String,
    pub files: Vec<FileUast>,
    pub firewall: FirewallReport,
    pub hin: CodeHinGraph,
    pub analytics: GraphAnalytics,
    pub clusters: Vec<SubsystemCluster>,
    pub repo_merkle_blake3: String,
    pub uast_cache_hits: usize,
    pub uast_cache_misses: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreshnessCheckResult {
    pub is_fresh: bool,
    pub current_repo_merkle: String,
    pub manifest_repo_merkle: String,
    pub files_scanned: usize,
    pub elapsed_ms: u128,
}

/// Scan, parse (with incremental `redb` caching), resolve Code-HIN, compute analytics & Leiden clusters.
pub fn analyze_repository(opts: &BundleOptions) -> Result<(RepoSnapshot, CacheStore)> {
    let start = Instant::now();
    let cache_path = CacheStore::resolve_cache_path(
        &opts.target_path,
        opts.cache_dir.as_deref(),
        opts.local_cache,
    )?;
    let mut cache = CacheStore::open(cache_path)?;

    let (mut admitted, firewall) = scan_repository(&opts.target_path, &opts.extra_ignores)?;

    // Optional `--diff <ref>` filter
    let diff_focus: Vec<String> = if let Some(ref git_ref) = opts.diff_ref {
        let changed = git_diff_files(&opts.target_path, git_ref)?;
        let changed_set: HashSet<&str> = changed.iter().map(String::as_str).collect();
        if !changed_set.is_empty() {
            admitted.retain(|f| changed_set.contains(f.rel_path.as_str()));
        }
        changed
    } else {
        vec![]
    };

    // Incremental UAST cache lookup (mtime_ns + byte_size fast path)
    let mut cached_uasts: Vec<Option<FileUast>> = Vec::with_capacity(admitted.len());
    let mut to_parse_indices: Vec<(usize, u64)> = Vec::new();
    let mut uast_cache_hits = 0usize;

    for (idx, af) in admitted.iter().enumerate() {
        let mtime = file_mtime_ns(&af.abs_path);
        if opts.incremental {
            if let Some(entry) = cache.get_file_uast(&af.rel_path) {
                if entry.mtime_ns == mtime && entry.byte_size == af.byte_size {
                    cached_uasts.push(Some(entry.uast));
                    uast_cache_hits += 1;
                    continue;
                }
            }
        }
        cached_uasts.push(None);
        to_parse_indices.push((idx, mtime));
    }

    let uast_cache_misses = to_parse_indices.len();

    // Parse cache misses in parallel with Rayon
    let freshly_parsed: Vec<(usize, u64, FileUast)> = to_parse_indices
        .into_par_iter()
        .map(|(idx, mtime)| {
            let af = &admitted[idx];
            let uast = parse_file_uast(&af.rel_path, af.byte_size, &af.content);
            (idx, mtime, uast)
        })
        .collect();

    let mut batch_to_cache = Vec::with_capacity(freshly_parsed.len());
    for (idx, mtime, uast) in freshly_parsed {
        let af = &admitted[idx];
        batch_to_cache.push((
            af.rel_path.clone(),
            CachedFileUast {
                mtime_ns: mtime,
                byte_size: af.byte_size,
                uast: uast.clone(),
            },
        ));
        cached_uasts[idx] = Some(uast);
    }
    let _ = cache.put_file_uast_batch(&batch_to_cache);

    let mut files: Vec<FileUast> = cached_uasts.into_iter().flatten().collect();
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let hin = build_code_hin(&files);
    let mut combined_focus = opts.focus.clone();
    combined_focus.extend(diff_focus);
    let analytics = analyze_graph(&hin, &files, &combined_focus);
    let clusters = partition_leiden_cpm(&hin, &files, &analytics);
    let repo_merkle_blake3 = compute_repo_merkle_root(&files);

    let repo_name = std::fs::canonicalize(&opts.target_path)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repository".to_owned());

    Ok((
        RepoSnapshot {
            repo_name,
            files,
            firewall,
            hin,
            analytics,
            clusters,
            repo_merkle_blake3,
            uast_cache_hits,
            uast_cache_misses,
            elapsed_ms: start.elapsed().as_millis(),
        },
        cache,
    ))
}

/// Compile a deterministic (or LLM-attached) bundle and persist its manifest in `redb`.
pub fn bundle_from_snapshot(
    snapshot: &RepoSnapshot,
    cache: &mut CacheStore,
    opts: &BundleOptions,
    llm_bundle: Option<&LlmSemanticBundle>,
) -> Result<(RenderedBundle, ContextManifest)> {
    let mode = if llm_bundle.is_some() {
        "llm".to_owned()
    } else {
        "deterministic".to_owned()
    };
    let diff_ref = opts.diff_ref.clone().unwrap_or_default();

    let manifest_payload = serde_json::json!({
        "repo_merkle": &snapshot.repo_merkle_blake3,
        "graph_blake3": &snapshot.hin.graph_blake3,
        "budget_tokens": opts.budget_tokens,
        "focus": &opts.focus,
        "diff_ref": &diff_ref,
        "mode": &mode,
    });
    let manifest_blake3 = commit_jcs_value(DOMAIN_ARTIFACT_MANIFEST, &manifest_payload)
        .unwrap_or_else(|_| {
            domain_blake3_hex(
                DOMAIN_ARTIFACT_MANIFEST,
                snapshot.repo_merkle_blake3.as_bytes(),
            )
        });

    let meta = RenderInputMetadata {
        repo_name: snapshot.repo_name.clone(),
        repo_merkle_blake3: snapshot.repo_merkle_blake3.clone(),
        graph_blake3: snapshot.hin.graph_blake3.clone(),
        manifest_blake3: manifest_blake3.clone(),
        budget_tokens: opts.budget_tokens,
        mode,
        focus: opts.focus.clone(),
        diff_ref: diff_ref.clone(),
    };

    let rendered = render_bundle(
        &meta,
        &snapshot.files,
        &snapshot.hin,
        &snapshot.analytics,
        &snapshot.clusters,
        &snapshot.firewall,
        llm_bundle,
        opts.format,
    )?;

    let manifest = ContextManifest {
        repo_merkle_blake3: snapshot.repo_merkle_blake3.clone(),
        graph_blake3: snapshot.hin.graph_blake3.clone(),
        budget_tokens: opts.budget_tokens,
        focus: opts.focus.clone(),
        diff_ref,
        manifest_blake3,
        created_at: now_unix_secs(),
    };

    let _ = cache.put_manifest("latest", &manifest);
    Ok((rendered, manifest))
}

/// Zero-LLM Merkle freshness verification (`context-bundler check`).
pub fn check_freshness(
    target_path: &Path,
    manifest_file: Option<&Path>,
    cache_dir: Option<&Path>,
    local_cache: bool,
) -> Result<FreshnessCheckResult> {
    let start = Instant::now();
    let opts = BundleOptions {
        target_path: target_path.to_path_buf(),
        cache_dir: cache_dir.map(Path::to_path_buf),
        local_cache,
        ..Default::default()
    };
    let (snapshot, cache) = analyze_repository(&opts)?;

    let expected_merkle = if let Some(mfile) = manifest_file {
        let raw = std::fs::read_to_string(mfile).map_err(|e| {
            ContextBundlerError::StaleManifest(format!(
                "cannot read manifest {}: {e}",
                mfile.display()
            ))
        })?;
        extract_manifest_merkle(&raw).ok_or_else(|| {
            ContextBundlerError::StaleManifest(format!(
                "no context-bundler provenance header found in {}",
                mfile.display()
            ))
        })?
    } else if let Some(latest) = cache.get_manifest("latest") {
        latest.repo_merkle_blake3
    } else {
        return Err(ContextBundlerError::StaleManifest(
            "no previous manifest found in cache; run `context-bundler bundle` first".into(),
        ));
    };

    let is_fresh = snapshot.repo_merkle_blake3 == expected_merkle;
    Ok(FreshnessCheckResult {
        is_fresh,
        current_repo_merkle: snapshot.repo_merkle_blake3,
        manifest_repo_merkle: expected_merkle,
        files_scanned: snapshot.files.len(),
        elapsed_ms: start.elapsed().as_millis(),
    })
}
