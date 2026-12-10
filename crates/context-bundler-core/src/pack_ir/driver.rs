//! End-to-end `pack-ir` orchestration shared by the CLI and tests: plan, optional distillation, emission,
//! and sidecar writing. Never writes inside the target repository unless the caller points `--out` there.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use context_ir::{EmittedLayout, IrLayout, emit_auto, emit_single};

use super::distill::{
    BluCache, EncoderConfig, EncoderEstimate, EncoderReport, distill_blus, estimate_encoder,
};
use super::sidecar::{BaseSidecar, OracleSidecar};
use super::{PackIrOptions, PackIrPlan, plan_pack_ir};
use crate::error::{ContextBundlerError, Result};
use crate::llm::providers::LlmProvider;
use crate::packer::count_tokens;

/// IR layout request; `Auto` switches to the sharded layout above 80k tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutChoice {
    Auto,
    Single,
    Sharded,
}

pub const AUTO_SHARD_THRESHOLD_TOKENS: usize = 80_000;

pub struct PackIrRun {
    pub opts: PackIrOptions,
    pub out: PathBuf,
    pub layout: LayoutChoice,
    pub with_base: Option<PathBuf>,
    pub oracle_out: Option<PathBuf>,
    pub no_llm: bool,
    pub dry_run: bool,
    pub provider: Option<Arc<dyn LlmProvider>>,
    /// Model identifier used for cache keys and `--dry-run` projections (works without a provider).
    pub model_id: String,
    pub encoder: EncoderConfig,
    pub blu_cache_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct PackIrOutcome {
    pub plan: PackIrPlan,
    pub estimate: Option<EncoderEstimate>,
    pub report: Option<EncoderReport>,
    pub written: Vec<PathBuf>,
    pub ir_tokens: usize,
    pub raw_tokens: usize,
    pub sharded: bool,
}

pub fn default_blu_cache_path() -> PathBuf {
    directories::ProjectDirs::from("", "sys1own", "context-bundler")
        .map(|p| p.cache_dir().join("blu_cache.redb"))
        .unwrap_or_else(|| std::env::temp_dir().join("context-bundler-blu-cache.redb"))
}

fn write_layout(
    layout: EmittedLayout,
    out: &Path,
    written: &mut Vec<PathBuf>,
) -> Result<(usize, bool)> {
    match layout {
        EmittedLayout::Single(text) => {
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p)?;
            }
            std::fs::write(out, &text)?;
            written.push(out.to_path_buf());
            Ok((count_tokens(&text), false))
        }
        EmittedLayout::Sharded(sb) => {
            std::fs::create_dir_all(out)?;
            let mut toks = count_tokens(&sb.index_toml);
            let idx = out.join("index.cbir.toml");
            std::fs::write(&idx, &sb.index_toml)?;
            written.push(idx);
            for (rel, content) in &sb.shards {
                let p = out.join(rel);
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d)?;
                }
                std::fs::write(&p, content)?;
                toks += count_tokens(content);
                written.push(p);
            }
            Ok((toks, true))
        }
    }
}

pub async fn run_pack_ir(run: PackIrRun) -> Result<PackIrOutcome> {
    let mut opts = run.opts.clone();
    opts.collect_base = run.with_base.is_some() && !run.dry_run;
    let mut plan = plan_pack_ir(&opts)?;
    let cache = if run.no_llm {
        None
    } else {
        let p = run
            .blu_cache_path
            .clone()
            .unwrap_or_else(default_blu_cache_path);
        BluCache::open(&p).ok()
    };

    if run.dry_run {
        let model = run.model_id.clone();
        let est = if run.no_llm {
            None
        } else {
            Some(estimate_encoder(
                &plan,
                cache.as_ref(),
                &model,
                &run.encoder,
            ))
        };
        let raw_tokens = plan.stats.raw_tokens;
        return Ok(PackIrOutcome {
            plan,
            estimate: est,
            report: None,
            written: vec![],
            ir_tokens: 0,
            raw_tokens,
            sharded: false,
        });
    }

    let mut report = None;
    if !run.no_llm && !plan.jobs.is_empty() {
        let provider = run.provider.clone().ok_or_else(|| {
            ContextBundlerError::InvalidConfig(
                "an encoder provider is required unless --no-llm is set".into(),
            )
        })?;
        report = Some(distill_blus(&mut plan, provider, cache.as_ref(), &run.encoder).await?);
    }

    let requested = match run.layout {
        LayoutChoice::Auto => None,
        LayoutChoice::Single => Some(IrLayout::Single),
        LayoutChoice::Sharded => Some(IrLayout::Sharded),
    };
    let tok = |s: &str| count_tokens(s);
    let layout = emit_auto(&plan.bundle, requested, AUTO_SHARD_THRESHOLD_TOKENS, &tok);
    let mut written = Vec::new();
    let (ir_tokens, sharded) = write_layout(layout, &run.out, &mut written)?;

    if let Some(base_path) = &run.with_base {
        // the baseline IR stored in the sidecar is always the canonical single-document emission
        let baseline = emit_single(&plan.bundle);
        BaseSidecar::create(base_path, &plan.base_files, &baseline, &plan.bundle)?;
        written.push(base_path.clone());
    }
    if let Some(oracle_path) = &run.oracle_out {
        OracleSidecar::from_bundle(&plan.bundle).write(oracle_path)?;
        written.push(oracle_path.clone());
    }
    let raw_tokens = plan.stats.raw_tokens;
    Ok(PackIrOutcome {
        plan,
        estimate: None,
        report,
        written,
        ir_tokens,
        raw_tokens,
        sharded,
    })
}
