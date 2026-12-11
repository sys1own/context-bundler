//! End-to-end `pack-ir` orchestration shared by the CLI and tests: plan, optional distillation, emission,
//! and sidecar writing. Never writes inside the target repository unless the caller points `--out` there.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use context_ir::{
    DEFAULT_EMBEDDED_BASE, DEFAULT_EMBEDDED_ORACLE, EmittedLayout, IrLayout, IrPackage,
    bytes_blake3_0x01, emit_auto, emit_single, write_atomic,
};

use super::dev_mode::{DevFormat, DevPackOptions, build_dev_document, strip_unit_hashes};
use super::distill::{
    BluCache, EncoderConfig, EncoderEstimate, EncoderReport, distill_blus, estimate_encoder,
};
use super::sidecar::{BaseSidecar, OracleSidecar};
use super::{PackIrOptions, PackIrPlan, plan_pack_ir};
use crate::error::{ContextBundlerError, Result};
use crate::llm::providers::LlmProvider;
use crate::packer::count_tokens;

/// IR layout request; `Auto` switches to the sharded layout above 80k tokens
/// (or `Zip` when `--out` ends with `.zip` / `.cbir.zip`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutChoice {
    Auto,
    Single,
    Sharded,
    Zip,
}

pub const AUTO_SHARD_THRESHOLD_TOKENS: usize = 80_000;

pub struct PackIrRun {
    pub opts: PackIrOptions,
    pub out: PathBuf,
    pub layout: LayoutChoice,
    pub with_base: Option<PathBuf>,
    pub oracle_out: Option<PathBuf>,
    pub embed_base: bool,
    pub embed_oracle: bool,
    /// Optional override for the auto-sharding token threshold (defaults to 80,000).
    pub shard_threshold_tokens: Option<usize>,
    pub no_llm: bool,
    pub dry_run: bool,
    pub provider: Option<Arc<dyn LlmProvider>>,
    /// Model identifier used for cache keys and `--dry-run` projections (works without a provider).
    pub model_id: String,
    pub encoder: EncoderConfig,
    pub blu_cache_path: Option<PathBuf>,
    /// `--dev`: emit the hashless `cbir.v2` document (or a stripped `cbir.v1`).
    pub dev: Option<DevPackOptions>,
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
    pub zip: bool,
}

pub fn default_blu_cache_path() -> PathBuf {
    directories::ProjectDirs::from("", "sys1own", "context-bundler")
        .map(|p| p.cache_dir().join("blu_cache.redb"))
        .unwrap_or_else(|| std::env::temp_dir().join("context-bundler-blu-cache.redb"))
}

fn is_zip_extension(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
}

fn relative_sidecar_ref(dir: &Path, target: &Path) -> Option<String> {
    if let Ok(rel) = target.strip_prefix(dir) {
        return Some(rel.to_string_lossy().replace('\\', "/"));
    }
    if let (Some(dp), Some(tp), Some(name)) = (dir.parent(), target.parent(), target.file_name()) {
        if dp == tp {
            return Some(format!("../{}", name.to_string_lossy()));
        }
    }
    None
}

fn base_bytes_for(
    run: &PackIrRun,
    plan: &super::PackIrPlan,
    written: &mut Vec<PathBuf>,
) -> Result<Option<Vec<u8>>> {
    if let Some(base_path) = &run.with_base {
        let baseline = emit_single(&plan.bundle);
        BaseSidecar::create(base_path, &plan.base_files, &baseline, &plan.bundle)?;
        written.push(base_path.clone());
        Ok(Some(std::fs::read(base_path)?))
    } else if run.embed_base {
        let baseline = emit_single(&plan.bundle);
        let tmp = std::env::temp_dir().join(format!(
            "cbir-embed-base-{}-{}.cbir-base",
            std::process::id(),
            plan.bundle.header.bundle_root_blake3
        ));
        BaseSidecar::create(&tmp, &plan.base_files, &baseline, &plan.bundle)?;
        let bytes = std::fs::read(&tmp)?;
        let _ = std::fs::remove_file(&tmp);
        Ok(Some(bytes))
    } else {
        Ok(None)
    }
}

/// Emit the `cbir.v2` document for `--dev`. Returns `(ir_tokens, internal layout)`.
fn write_dev_v2(
    run: &PackIrRun,
    plan: &super::PackIrPlan,
    dev: &DevPackOptions,
    effective_layout: LayoutChoice,
    threshold: usize,
    written: &mut Vec<PathBuf>,
) -> Result<(usize, IrLayout)> {
    let oracle_external = run.oracle_out.is_some() || run.embed_oracle;
    let base_bytes = base_bytes_for(run, plan, written)?;
    let base_hash = base_bytes.as_deref().map(bytes_blake3_0x01);
    let (doc, state) = build_dev_document(&plan.bundle, dev, !oracle_external, base_hash.clone())?;
    let single_text = context_ir::v2::emit_dev(&doc);
    let single_tokens = count_tokens(&single_text);
    let internal = match effective_layout {
        LayoutChoice::Single => IrLayout::Single,
        LayoutChoice::Sharded => IrLayout::Sharded,
        _ => {
            if single_tokens > threshold {
                IrLayout::Sharded
            } else {
                IrLayout::Single
            }
        }
    };
    let oracle_bytes = if oracle_external {
        let sc = OracleSidecar::from_bundle(&plan.bundle);
        if let Some(p) = &run.oracle_out {
            sc.write(p)?;
            written.push(p.clone());
        }
        Some(sc.to_bytes()?)
    } else {
        None
    };
    let err = |e: context_ir::PackageError| ContextBundlerError::InvalidConfig(e.to_string());
    let tokens;
    if effective_layout == LayoutChoice::Zip {
        let sh = (internal == IrLayout::Sharded).then(|| context_ir::v2::emit_dev_sharded(&doc));
        tokens = match &sh {
            Some(s) => {
                count_tokens(&s.index_toml)
                    + s.shards.iter().map(|(_, c)| count_tokens(c)).sum::<usize>()
            }
            None => single_tokens,
        };
        IrPackage::write_dev_zip(
            &doc,
            Some(&state),
            &run.out,
            internal,
            oracle_bytes.as_deref(),
            base_bytes.as_deref(),
        )
        .map_err(err)?;
        written.push(run.out.clone());
    } else if internal == IrLayout::Sharded {
        let sh = context_ir::v2::emit_dev_sharded(&doc);
        tokens = count_tokens(&sh.index_toml)
            + sh.shards
                .iter()
                .map(|(_, c)| count_tokens(c))
                .sum::<usize>();
        let base_ref = base_bytes
            .as_ref()
            .filter(|_| run.embed_base)
            .map(|_| DEFAULT_EMBEDDED_BASE.to_owned());
        let oracle_ref = if run.embed_oracle {
            Some(DEFAULT_EMBEDDED_ORACLE.to_owned())
        } else {
            run.oracle_out
                .as_ref()
                .and_then(|p| relative_sidecar_ref(&run.out, p))
        };
        IrPackage::write_dev_dir(
            &doc,
            Some(&state),
            &run.out,
            IrLayout::Sharded,
            oracle_ref,
            base_ref.clone(),
            base_ref.as_ref().and(base_hash.clone()),
        )
        .map_err(err)?;
        if run.embed_base {
            if let Some(b) = &base_bytes {
                write_atomic(&run.out.join(DEFAULT_EMBEDDED_BASE), b).map_err(err)?;
                written.push(run.out.join(DEFAULT_EMBEDDED_BASE));
            }
        }
        if run.embed_oracle {
            if let Some(b) = &oracle_bytes {
                write_atomic(&run.out.join(DEFAULT_EMBEDDED_ORACLE), b).map_err(err)?;
                written.push(run.out.join(DEFAULT_EMBEDDED_ORACLE));
            }
        }
        written.push(run.out.join("index.cbir.toml"));
        for (rel, _) in &sh.shards {
            written.push(run.out.join(rel));
        }
    } else {
        if run.embed_base || run.embed_oracle {
            return Err(ContextBundlerError::InvalidConfig(
                "--embed-base/--embed-oracle need --layout zip or --layout sharded (a single file cannot hold sidecars)".into(),
            ));
        }
        tokens = single_tokens;
        IrPackage::write_dev_file(&doc, Some(&state), &run.out).map_err(err)?;
        written.push(run.out.clone());
        written.push(context_ir::v2::state_path_for_file(&run.out));
    }
    Ok((tokens, internal))
}

pub async fn run_pack_ir(run: PackIrRun) -> Result<PackIrOutcome> {
    let effective_layout = match run.layout {
        LayoutChoice::Auto if is_zip_extension(&run.out) => LayoutChoice::Zip,
        other => other,
    };

    if run.embed_base && effective_layout == LayoutChoice::Single {
        return Err(ContextBundlerError::InvalidConfig(
            "--embed-base cannot be combined with --layout single (single Markdown cannot hold binary blobs); use --layout zip or --layout sharded".into(),
        ));
    }
    if run.embed_oracle && effective_layout == LayoutChoice::Single {
        return Err(ContextBundlerError::InvalidConfig(
            "--embed-oracle cannot be combined with --layout single; use --layout zip, --layout sharded, or --oracle-out <FILE>".into(),
        ));
    }

    let mut opts = run.opts.clone();
    opts.collect_base = (run.with_base.is_some() || run.embed_base) && !run.dry_run;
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
            zip: effective_layout == LayoutChoice::Zip,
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

    let threshold = run
        .shard_threshold_tokens
        .unwrap_or(AUTO_SHARD_THRESHOLD_TOKENS);
    let tok = |s: &str| count_tokens(s);
    let mut written = Vec::new();
    let dev_v2 = run
        .dev
        .as_ref()
        .filter(|d| d.format == DevFormat::Cbir2)
        .cloned();
    if let Some(dev) = dev_v2 {
        let (ir_tokens, internal) =
            write_dev_v2(&run, &plan, &dev, effective_layout, threshold, &mut written)?;
        if effective_layout != LayoutChoice::Zip {
            if let Some(base_path) = &run.with_base {
                if !written.contains(base_path) {
                    let baseline = emit_single(&plan.bundle);
                    BaseSidecar::create(base_path, &plan.base_files, &baseline, &plan.bundle)?;
                    written.push(base_path.clone());
                }
            }
        }
        let raw_tokens = plan.stats.raw_tokens;
        return Ok(PackIrOutcome {
            plan,
            estimate: None,
            report,
            written,
            ir_tokens,
            raw_tokens,
            sharded: internal == IrLayout::Sharded,
            zip: effective_layout == LayoutChoice::Zip,
        });
    }
    if let Some(dev) = &run.dev {
        if dev.strip_hashes && effective_layout == LayoutChoice::Single {
            plan.bundle = strip_unit_hashes(&plan.bundle);
        }
    }

    if effective_layout == LayoutChoice::Zip {
        // the oracle sidecar is embedded in the archive, so the shards do not repeat the test files
        let counted = if run.oracle_out.is_some() || run.embed_oracle {
            context_ir::without_inline_oracle(&plan.bundle)
        } else {
            plan.bundle.clone()
        };
        let layout = emit_auto(&counted, None, threshold, &tok);
        let (ir_tokens, internal_layout) = match &layout {
            EmittedLayout::Single(text) => (count_tokens(text), IrLayout::Single),
            EmittedLayout::Sharded(sb) => {
                let mut t = count_tokens(&sb.index_toml);
                for (_, c) in &sb.shards {
                    t += count_tokens(c);
                }
                (t, IrLayout::Sharded)
            }
        };

        let base_bytes = if let Some(base_path) = &run.with_base {
            let baseline = emit_single(&plan.bundle);
            BaseSidecar::create(base_path, &plan.base_files, &baseline, &plan.bundle)?;
            written.push(base_path.clone());
            Some(std::fs::read(base_path)?)
        } else if run.embed_base {
            let baseline = emit_single(&plan.bundle);
            let tmp = std::env::temp_dir().join(format!(
                "cbir-embed-base-{}-{}.cbir-base",
                std::process::id(),
                plan.bundle.header.bundle_root_blake3
            ));
            BaseSidecar::create(&tmp, &plan.base_files, &baseline, &plan.bundle)?;
            let bytes = std::fs::read(&tmp)?;
            let _ = std::fs::remove_file(&tmp);
            Some(bytes)
        } else {
            None
        };

        let oracle_bytes = if run.oracle_out.is_some() || run.embed_oracle {
            let sc = OracleSidecar::from_bundle(&plan.bundle);
            if let Some(oracle_path) = &run.oracle_out {
                sc.write(oracle_path)?;
                written.push(oracle_path.clone());
            }
            Some(sc.to_bytes()?)
        } else {
            None
        };

        IrPackage::write_zip(
            &plan.bundle,
            &run.out,
            internal_layout,
            oracle_bytes.as_deref(),
            base_bytes.as_deref(),
        )
        .map_err(|e| ContextBundlerError::InvalidConfig(e.to_string()))?;
        written.push(run.out.clone());

        let raw_tokens = plan.stats.raw_tokens;
        return Ok(PackIrOutcome {
            plan,
            estimate: None,
            report,
            written,
            ir_tokens,
            raw_tokens,
            sharded: internal_layout == IrLayout::Sharded,
            zip: true,
        });
    }

    let requested = match effective_layout {
        LayoutChoice::Auto => None,
        LayoutChoice::Single => Some(IrLayout::Single),
        LayoutChoice::Sharded => Some(IrLayout::Sharded),
        LayoutChoice::Zip => unreachable!(),
    };
    let layout = emit_auto(&plan.bundle, requested, threshold, &tok);
    let (ir_tokens, sharded) = match layout {
        EmittedLayout::Single(text) => {
            if run.embed_base {
                return Err(ContextBundlerError::InvalidConfig(
                    "--embed-base cannot be combined with single-file output; use --layout zip or --layout sharded".into(),
                ));
            }
            if run.embed_oracle {
                return Err(ContextBundlerError::InvalidConfig(
                    "--embed-oracle cannot be combined with single-file output; use --layout zip or --layout sharded".into(),
                ));
            }
            write_atomic(&run.out, text.as_bytes())
                .map_err(|e| ContextBundlerError::InvalidConfig(e.to_string()))?;
            written.push(run.out.clone());
            (count_tokens(&text), false)
        }
        EmittedLayout::Sharded(_) => {
            std::fs::create_dir_all(&run.out)?;
            let mut base_file_ref: Option<String> = None;
            let mut base_blake3: Option<String> = None;
            if run.embed_base {
                let p = run.out.join(DEFAULT_EMBEDDED_BASE);
                let baseline = emit_single(&plan.bundle);
                BaseSidecar::create(&p, &plan.base_files, &baseline, &plan.bundle)?;
                let b = std::fs::read(&p)?;
                base_blake3 = Some(bytes_blake3_0x01(&b));
                base_file_ref = Some(DEFAULT_EMBEDDED_BASE.to_owned());
                written.push(p);
            }
            let mut oracle_file_ref: Option<String> = None;
            if run.embed_oracle {
                let p = run.out.join(DEFAULT_EMBEDDED_ORACLE);
                OracleSidecar::from_bundle(&plan.bundle).write(&p)?;
                oracle_file_ref = Some(DEFAULT_EMBEDDED_ORACLE.to_owned());
                written.push(p);
            } else if let Some(oracle_path) = &run.oracle_out {
                oracle_file_ref = relative_sidecar_ref(&run.out, oracle_path);
            }
            let (sb, _manifest) = IrPackage::write_sharded_dir(
                &plan.bundle,
                &run.out,
                oracle_file_ref,
                base_file_ref,
                base_blake3,
            )
            .map_err(|e| ContextBundlerError::InvalidConfig(e.to_string()))?;
            let mut toks = count_tokens(&sb.index_toml);
            written.push(run.out.join("index.cbir.toml"));
            written.push(run.out.join(context_ir::PACKAGE_MANIFEST_NAME));
            for (rel, content) in &sb.shards {
                toks += count_tokens(content);
                written.push(run.out.join(rel));
            }
            (toks, true)
        }
    };

    if let Some(base_path) = &run.with_base {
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
        zip: false,
    })
}
