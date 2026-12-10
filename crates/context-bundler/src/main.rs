mod config;
mod mcp;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use context_bundler_core::cache::CacheStore;
use context_bundler_core::error::{EXIT_OK, EXIT_STALE_MANIFEST};
use context_bundler_core::llm::distill::{distill_repository, estimate_dry_run, DistillOptions};
use context_bundler_core::llm::providers::{resolve_api_key, HttpLlmProvider, ProviderKind};
use context_bundler_core::packer::render::OutputFormat;
use context_bundler_core::pipeline::{
    analyze_repository, bundle_from_snapshot, check_freshness, BundleOptions,
};

#[derive(Debug, Parser)]
#[command(
    name = "context-bundler",
    version,
    about = "Universal pure-Rust repository context compaction CLI and stdio MCP server"
)]
struct Cli {
    /// Shorthand positional target path (equivalent to `context-bundler bundle <PATH>`)
    #[arg(value_name = "PATH")]
    path: Option<PathBuf>,

    #[command(flatten)]
    default_bundle: BundleArgs,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Compile a repository into a token-budgeted architectural context map
    Bundle {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[command(flatten)]
        args: BundleArgs,
    },
    /// Zero-LLM Merkle freshness verification (exits 0 if fresh, 2 if stale)
    Check {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Optional path to a previously generated REPO_CONTEXT_MAP.{md,xml,json}
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        local_cache: bool,
    },
    /// Inspect Code-HIN topology, Tarjan SCC cycles, Kahn layers, and cross-boundary bridges
    Inspect {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        local_cache: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage the external OS XDG/AppData redb incremental cache
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Manage user configuration (~/.config/context-bundler/config.toml)
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Run a zero-dependency newline-delimited JSON-RPC 2.0 stdio MCP server
    Mcp {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        local_cache: bool,
    },
}

#[derive(Debug, Clone, Args)]
struct BundleArgs {
    /// Hard maximum token budget (cl100k_base BPE)
    #[arg(long, default_value_t = 24_000)]
    budget: usize,

    /// Output format: md, xml, or json
    #[arg(long, value_enum, default_value_t = FormatArg::Md)]
    format: FormatArg,

    /// Write output to file path instead of default stdout
    #[arg(short, long)]
    out: Option<PathBuf>,

    /// Force output to stdout and keep all diagnostics on stderr
    #[arg(long)]
    stdout: bool,

    /// Focus PageRank & MCKP packing on one or more directory/file prefixes
    #[arg(long)]
    focus: Vec<String>,

    /// Restrict analysis to files modified since a git ref (e.g. HEAD~1, main)
    #[arg(long)]
    diff: Option<String>,

    /// Disable incremental cache reuse for this run
    #[arg(long)]
    no_incremental: bool,

    /// Override external cache directory
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// Store cache locally inside <PATH>/.context-bundler-cache/
    #[arg(long)]
    local_cache: bool,

    /// Deterministic offline mode (default)
    #[arg(long)]
    no_llm: bool,

    /// Enable 2-pass LLM semantic distillation
    #[arg(long)]
    llm: bool,

    /// LLM provider: gemini, openai, anthropic, deepseek, openrouter, groq, custom
    #[arg(long)]
    provider: Option<String>,

    /// Override LLM model identifier
    #[arg(long)]
    model: Option<String>,

    /// Custom OpenAI-compatible base URL (localhost URLs bypass API key requirement)
    #[arg(long)]
    base_url: Option<String>,

    /// Explicit API key (deprecated: prefer environment variables)
    #[arg(long)]
    api_key: Option<String>,

    /// Estimate token & USD cost for --llm without making any network calls
    #[arg(long)]
    dry_run: bool,

    /// Exit with code 4 if grounding fidelity degrades below 0.90 or >20% clusters fall back
    #[arg(long)]
    strict: bool,

    /// Maximum concurrent LLM cluster requests (1..=16)
    #[arg(long, default_value_t = 6)]
    max_concurrency: usize,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FormatArg {
    Md,
    Xml,
    Json,
}

impl From<FormatArg> for OutputFormat {
    fn from(v: FormatArg) -> Self {
        match v {
            FormatArg::Md => OutputFormat::Md,
            FormatArg::Xml => OutputFormat::Xml,
            FormatArg::Json => OutputFormat::Json,
        }
    }
}

#[derive(Debug, Subcommand)]
enum CacheAction {
    /// Print cache statistics for a repository
    Stats {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        local_cache: bool,
    },
    /// Clear cached entries for a repository
    Clear {
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Only clear LLM cluster/spine caches while preserving parsed UASTs
        #[arg(long)]
        llm_only: bool,
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        #[arg(long)]
        local_cache: bool,
    },
    /// Garbage-collect stale global caches older than N days
    Gc {
        #[arg(long, default_value_t = 30)]
        max_age_days: u64,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// Initialize ~/.config/context-bundler/config.toml (0600 permissions on Unix)
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Display resolved configuration (API keys redacted)
    Show,
    /// Print the user config file path
    Path,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code as u8),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(err.exit_code() as u8)
        }
    }
}

async fn run(cli: Cli) -> context_bundler_core::error::Result<i32> {
    match cli.command {
        Some(Commands::Bundle { path, args }) => run_bundle(path, args).await,
        Some(Commands::Check {
            path,
            manifest,
            cache_dir,
            local_cache,
        }) => {
            let res = check_freshness(
                &path,
                manifest.as_deref(),
                cache_dir.as_deref(),
                local_cache,
            )?;
            if res.is_fresh {
                eprintln!(
                    "FRESH: repo_merkle={} ({} files, {}ms)",
                    &res.current_repo_merkle[..12],
                    res.files_scanned,
                    res.elapsed_ms
                );
                Ok(EXIT_OK)
            } else {
                eprintln!(
                    "STALE: current={} != manifest={} ({} files, {}ms)",
                    &res.current_repo_merkle[..12],
                    &res.manifest_repo_merkle[..12],
                    res.files_scanned,
                    res.elapsed_ms
                );
                Ok(EXIT_STALE_MANIFEST)
            }
        }
        Some(Commands::Inspect {
            path,
            cache_dir,
            local_cache,
            json,
        }) => {
            let proj_cfg = config::load_project_config(&path)?;
            let opts = BundleOptions {
                target_path: path,
                cache_dir,
                local_cache,
                extra_ignores: proj_cfg.ignore.unwrap_or_default(),
                ..Default::default()
            };
            let (snap, _cache) = analyze_repository(&opts)?;
            if json {
                let out = serde_json::json!({
                    "repo_name": snap.repo_name,
                    "repo_merkle_blake3": snap.repo_merkle_blake3,
                    "graph_blake3": snap.hin.graph_blake3,
                    "files_admitted": snap.files.len(),
                    "edges": snap.hin.edge_count(),
                    "cross_boundary_bridges": snap.hin.cross_boundary_edges(),
                    "scc_cycles": snap.analytics.scc_cycles,
                    "max_kahn_layer": snap.analytics.max_kahn_layer,
                    "clusters": snap.clusters.len(),
                    "ci_commands": snap.hin.ci_commands,
                    "elapsed_ms": snap.elapsed_ms,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!("Repository: {}", snap.repo_name);
                println!("Merkle:     {}", snap.repo_merkle_blake3);
                println!(
                    "Files:      {} admitted (cache hits={}, misses={})",
                    snap.files.len(),
                    snap.uast_cache_hits,
                    snap.uast_cache_misses
                );
                println!(
                    "Code-HIN:   {} nodes, {} edges ({} cross-boundary)",
                    snap.hin.nodes.len(),
                    snap.hin.edge_count(),
                    snap.hin.cross_boundary_edges().len()
                );
                println!(
                    "Layers:     0..={} | Clusters: {} | SCC Cycles: {}",
                    snap.analytics.max_kahn_layer,
                    snap.clusters.len(),
                    snap.analytics.scc_cycles.len()
                );
                if !snap.analytics.scc_cycles.is_empty() {
                    println!("\nSCC Dependency Cycles:");
                    for (i, c) in snap.analytics.scc_cycles.iter().enumerate() {
                        println!("  #{}: {}", i + 1, c.files.join(" <-> "));
                        for (src, dst) in &c.feedback_arc_targets {
                            println!("      feedback-arc: {src} -> {dst}");
                        }
                    }
                }
                let mut top: Vec<_> = snap.analytics.file_scores.values().collect();
                top.sort_by(|a, b| b.centrality.total_cmp(&a.centrality));
                println!("\nTop Central Files:");
                for fa in top.into_iter().take(10) {
                    println!(
                        "  [L{}] {:.3} (PPR={:.2} BC={:.2} Reach={:.2}) {}",
                        fa.kahn_layer,
                        fa.centrality,
                        fa.ppr_norm,
                        fa.bc_norm,
                        fa.reach_norm,
                        fa.rel_path
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Some(Commands::Cache { action }) => match action {
            CacheAction::Stats {
                path,
                cache_dir,
                local_cache,
            } => {
                let p = CacheStore::resolve_cache_path(&path, cache_dir.as_deref(), local_cache)?;
                let store = CacheStore::open(p)?;
                let stats = store.stats()?;
                println!("{}", serde_json::to_string_pretty(&stats)?);
                Ok(EXIT_OK)
            }
            CacheAction::Clear {
                path,
                llm_only,
                cache_dir,
                local_cache,
            } => {
                let p = CacheStore::resolve_cache_path(&path, cache_dir.as_deref(), local_cache)?;
                let mut store = CacheStore::open(p)?;
                store.clear(llm_only)?;
                eprintln!(
                    "Cleared cache at {} (llm_only={llm_only})",
                    store.path().display()
                );
                Ok(EXIT_OK)
            }
            CacheAction::Gc { max_age_days } => {
                let removed = CacheStore::gc_global_caches(max_age_days)?;
                eprintln!(
                    "Removed {removed} stale cache directories older than {max_age_days} days"
                );
                Ok(EXIT_OK)
            }
        },
        Some(Commands::Config { action }) => match action {
            ConfigAction::Init { force } => {
                let p = config::init_user_config(force)?;
                println!("{}", p.display());
                Ok(EXIT_OK)
            }
            ConfigAction::Show => {
                let mut cfg = config::load_user_config();
                if cfg.api_key.is_some() {
                    cfg.api_key = Some("<REDACTED>".to_owned());
                }
                println!("{}", toml::to_string_pretty(&cfg).unwrap_or_default());
                Ok(EXIT_OK)
            }
            ConfigAction::Path => {
                println!("{}", config::user_config_path().display());
                Ok(EXIT_OK)
            }
        },
        Some(Commands::Mcp {
            path,
            cache_dir,
            local_cache,
        }) => {
            mcp::run_mcp_stdio(path, cache_dir, local_cache)?;
            Ok(EXIT_OK)
        }
        None => {
            let target = cli.path.unwrap_or_else(|| PathBuf::from("."));
            run_bundle(target, cli.default_bundle).await
        }
    }
}

async fn run_bundle(path: PathBuf, args: BundleArgs) -> context_bundler_core::error::Result<i32> {
    let proj_cfg = config::load_project_config(&path)?;
    let user_cfg = config::load_user_config();
    let budget = if args.budget != 24_000 {
        args.budget
    } else {
        proj_cfg
            .budget_tokens
            .or(user_cfg.default_budget)
            .unwrap_or(24_000)
    };
    let mut focus = args.focus;
    if focus.is_empty() {
        if let Some(pf) = proj_cfg.focus {
            focus = pf;
        }
    }

    let opts = BundleOptions {
        target_path: path,
        budget_tokens: budget,
        format: args.format.into(),
        focus,
        diff_ref: args.diff,
        cache_dir: args.cache_dir,
        local_cache: args.local_cache,
        incremental: !args.no_incremental,
        extra_ignores: proj_cfg.ignore.unwrap_or_default(),
    };

    let (snapshot, mut cache) = analyze_repository(&opts)?;

    let llm_bundle = if args.llm && !args.no_llm {
        if args.api_key.is_some() {
            eprintln!(
                "warning: passing --api-key on the CLI is deprecated and may leak to shell history; prefer environment variables"
            );
        }
        let prov_name = args
            .provider
            .as_deref()
            .or(user_cfg.default_provider.as_deref())
            .unwrap_or("deepseek");
        let kind = ProviderKind::from_str_name(prov_name)?;
        let model = args
            .model
            .clone()
            .or(user_cfg.default_model.clone())
            .unwrap_or_else(|| kind.default_model().to_owned());
        let base_url = args
            .base_url
            .clone()
            .or(user_cfg.base_url.clone())
            .unwrap_or_else(|| kind.default_base_url().to_owned());

        if args.dry_run {
            let est = estimate_dry_run(&snapshot, &cache, kind, &model);
            eprintln!(
                "DRY-RUN ({:?} / {}): clusters={} (cache_hit={}, to_distill={}) est_prompt_tokens={} est_completion_tokens={} est_cost_usd=${:.4}",
                est.provider,
                est.model,
                est.clusters_total,
                est.clusters_cache_hit,
                est.clusters_to_distill,
                est.estimated_prompt_tokens,
                est.estimated_completion_tokens,
                est.estimated_cost_usd
            );
            println!("{}", serde_json::to_string_pretty(&est)?);
            return Ok(EXIT_OK);
        }

        let api_key = resolve_api_key(
            kind,
            args.api_key.as_deref(),
            user_cfg.api_key.as_deref(),
            &base_url,
        )?;
        let provider = Arc::new(HttpLlmProvider::new(
            kind,
            Some(model),
            Some(base_url),
            api_key,
            120,
        )?);
        let d_opts = DistillOptions {
            max_concurrency: args.max_concurrency.clamp(1, 16),
            strict: args.strict,
            ..Default::default()
        };
        let (sem_bundle, tel) =
            distill_repository(&snapshot, &mut cache, provider, &d_opts).await?;
        eprintln!(
            "LLM Distillation: cache_hits={} distilled={} fallback={} GFS_raw={:.3} purity=1.000 pruned={} tokens(in={}, cached={}, out={})",
            tel.clusters_cache_hit,
            tel.clusters_llm_distilled,
            tel.clusters_fallback_deterministic,
            tel.avg_gfs_raw,
            tel.pruned_references,
            tel.prompt_tokens,
            tel.cached_tokens,
            tel.completion_tokens
        );
        Some(sem_bundle)
    } else {
        None
    };

    let (rendered, _manifest) =
        bundle_from_snapshot(&snapshot, &mut cache, &opts, llm_bundle.as_ref())?;

    if let Some(out_path) = args.out.filter(|_| !args.stdout) {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Atomic write via sibling temp file
        let tmp_path = out_path.with_extension(format!("tmp.{}", std::process::id()));
        fs::write(&tmp_path, rendered.content.as_bytes())?;
        fs::rename(&tmp_path, &out_path)?;
        eprintln!(
            "Wrote {} ({} tokens / {} budget, {:.1}x compression, {} files, {}ms)",
            out_path.display(),
            rendered.output_tokens,
            budget,
            rendered.compression_ratio,
            rendered.files_included,
            snapshot.elapsed_ms
        );
    } else {
        print!("{}", rendered.content);
        eprintln!(
            "Bundled {} ({} tokens / {} budget, {:.1}x compression, {} files, {}ms)",
            snapshot.repo_name,
            rendered.output_tokens,
            budget,
            rendered.compression_ratio,
            rendered.files_included,
            snapshot.elapsed_ms
        );
    }

    Ok(EXIT_OK)
}
