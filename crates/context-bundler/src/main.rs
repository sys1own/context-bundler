mod config;
mod mcp;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use context_bundler_core::cache::CacheStore;
use context_bundler_core::error::{EXIT_OK, EXIT_STALE_MANIFEST};
use context_bundler_core::llm::distill::{DistillOptions, distill_repository, estimate_dry_run};
use context_bundler_core::llm::providers::{HttpLlmProvider, ProviderKind, resolve_api_key};
use context_bundler_core::packer::render::OutputFormat;
use context_bundler_core::pipeline::{
    BundleOptions, analyze_repository, bundle_from_snapshot, check_freshness,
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
    /// Encode a repository into a sealed, compilable `cbir.v1` Intermediate Representation
    #[command(name = "pack-ir")]
    PackIr {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[command(flatten)]
        args: PackIrArgs,
    },
    /// Re-scan a repository and 3-way merge it into an existing editable `cbir.v2` IR (human intent is preserved)
    #[command(name = "sync-ir")]
    SyncIr {
        /// Repository to scan
        #[arg(default_value = ".")]
        path: PathBuf,
        #[command(flatten)]
        args: SyncIrArgs,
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

    /// Bundle profile: `standard` (context packing) or `compilable` (alias for `pack-ir`, a sealed cbir.v1 IR)
    #[arg(long, value_enum, default_value_t = ProfileArg::Standard)]
    profile: ProfileArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    Standard,
    Compilable,
}

#[derive(Debug, Parser)]
struct PackIrDefaults {
    #[command(flatten)]
    args: PackIrArgs,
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
        Some(Commands::PackIr { path, args }) => run_pack_ir_cmd(path, args).await,
        Some(Commands::SyncIr { path, args }) => run_sync_ir_cmd(path, args).await,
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
    if args.profile == ProfileArg::Compilable {
        // `bundle --profile compilable` is an alias for `pack-ir`
        let mut p = PackIrDefaults::parse_from(["pack-ir"]).args;
        if let Some(o) = &args.out {
            p.out = Some(o.clone());
        }
        p.no_llm = args.no_llm || !args.llm;
        p.dry_run = args.dry_run;
        p.encoder_provider = args.provider.clone();
        p.encoder_model = args.model.clone();
        p.base_url = args.base_url.clone();
        p.cache_dir = args.cache_dir.clone();
        p.max_concurrency = args.max_concurrency;
        return run_pack_ir_cmd(path, p).await;
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum LayoutArg {
    Auto,
    Single,
    Sharded,
    Zip,
}

#[derive(Debug, Clone, Args)]
struct PackIrArgs {
    /// Output path (defaults to project.cbir.md, project.cbir for sharded, or project.cbir.zip for zip)
    #[arg(long)]
    out: Option<PathBuf>,

    /// IR layout: auto switches to sharded above 80k tokens (or zip when --out ends with .zip)
    #[arg(long, value_enum, default_value_t = LayoutArg::Auto)]
    layout: LayoutArg,

    /// Also write the `.cbir-base` baseline sidecar (exact bytes, redb + zstd) to this path
    #[arg(long, value_name = "FILE")]
    with_base: Option<PathBuf>,

    /// Embed `base.cbir-base` directly inside a sharded directory or `.cbir.zip` (invalid with --layout single)
    #[arg(long)]
    embed_base: bool,

    /// Also write the locked `.cbir.oracle` test-oracle sidecar to this path
    #[arg(long, value_name = "FILE")]
    oracle_out: Option<PathBuf>,

    /// Embed `oracle.cbir.oracle` directly inside a sharded directory or `.cbir.zip`
    #[arg(long)]
    embed_oracle: bool,

    /// Zero-LLM encoding: BLUs carry deterministic outlines instead of distilled logic
    #[arg(long)]
    no_llm: bool,

    /// Encoder provider: gemini, openai, anthropic, deepseek, openrouter, groq, custom
    #[arg(long)]
    encoder_provider: Option<String>,

    /// Encoder (Flash-tier) model identifier
    #[arg(long)]
    encoder_model: Option<String>,

    /// Custom OpenAI-compatible base URL (localhost URLs bypass the API key requirement)
    #[arg(long)]
    base_url: Option<String>,

    /// Name of the environment variable that holds the API key
    #[arg(long)]
    api_key_env: Option<String>,

    /// Reconstruction spot-check of the most complex ~15 percent of distilled units
    #[arg(long)]
    verify_encode: bool,

    /// Print unit counts, verbatim promotions, cache hits and projected tokens/USD; make no network calls
    #[arg(long)]
    dry_run: bool,

    /// Hard ceiling on projected + spent encoder cost in USD (exit 6 when it would be exceeded)
    #[arg(long, default_value_t = 1.0)]
    max_cost_usd: f64,

    /// Maximum concurrent encoder requests (1..=16)
    #[arg(long, default_value_t = 6)]
    max_concurrency: usize,

    /// Override external cache directory
    #[arg(long)]
    cache_dir: Option<PathBuf>,

    /// Dev-mode: emit the hashless, compact, editable `cbir.v2` IR (never prunes units; stays compilable)
    #[arg(long)]
    dev: bool,

    /// With --dev: IR text format (`cbir2` hashless v2 or `cbir1` sealed v1)
    #[arg(long, value_enum, default_value_t = DevFormatArg::Cbir2, requires = "dev")]
    format: DevFormatArg,

    /// With --dev: record an execution profile as `@profile <NAME>`
    #[arg(long, value_name = "NAME", requires = "dev")]
    profile: Option<String>,

    /// With --dev: include the self-describing `@primer` micro-header (default)
    #[arg(long, requires = "dev", conflicts_with = "no_primer")]
    include_primer: bool,

    /// With --dev: omit the `@primer` micro-header
    #[arg(long, requires = "dev")]
    no_primer: bool,

    /// With --dev --format cbir1 --layout single: blank the derived per-unit hashes (v2 is always hashless)
    #[arg(long, requires = "dev")]
    strip_hashes: bool,

    /// With --dev: merge a human overlay (`@policy`, `@glossary`, `@inv`, `@profile`, `@target`, `@ext`) into the output
    #[arg(long, value_name = "FILE", requires = "dev")]
    overlay: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum DevFormatArg {
    Cbir2,
    Cbir1,
}

#[derive(Debug, Clone, Args)]
struct SyncIrArgs {
    /// Existing `cbir.v2` IR (`.cbir.md`, sharded directory or `.cbir.zip`) to update
    #[arg(long, value_name = "IR")]
    ir: PathBuf,

    /// Output path (defaults to rewriting --ir in place)
    #[arg(long)]
    out: Option<PathBuf>,

    /// `.cbir-base` baseline of the last sync (default: the sidecar next to --ir, else the `.cbir-state` fingerprints)
    #[arg(long, value_name = "FILE")]
    base: Option<PathBuf>,

    /// Write the refreshed `.cbir-base` baseline here (default: overwrite the baseline that was used)
    #[arg(long, value_name = "FILE")]
    with_base: Option<PathBuf>,

    /// Write the refreshed oracle sidecar here (needed when the IR keeps its oracle out of band)
    #[arg(long, value_name = "FILE")]
    oracle_out: Option<PathBuf>,

    /// Zero-LLM encoding for new or changed units (deterministic outlines)
    #[arg(long)]
    no_llm: bool,

    #[arg(long)]
    encoder_provider: Option<String>,

    #[arg(long)]
    encoder_model: Option<String>,

    #[arg(long)]
    base_url: Option<String>,

    #[arg(long)]
    api_key_env: Option<String>,

    /// Print projected encoder cost for the changed units; make no network calls and write nothing
    #[arg(long)]
    dry_run: bool,

    #[arg(long, default_value_t = 1.0)]
    max_cost_usd: f64,

    #[arg(long, default_value_t = 6)]
    max_concurrency: usize,

    #[arg(long)]
    cache_dir: Option<PathBuf>,
}

async fn run_sync_ir_cmd(
    path: PathBuf,
    args: SyncIrArgs,
) -> context_bundler_core::error::Result<i32> {
    use context_bundler_core::error::ContextBundlerError as E;
    use context_bundler_core::pack_ir::sidecar::BaseSidecar;
    use context_ir::v2::{
        BundleMode, DevState, fingerprints_of_bundle, fingerprints_of_state, sync_documents,
    };
    use context_ir::{IrLayout, IrPackage, bytes_blake3_0x01};

    let io = |e: context_ir::PackageError| E::InvalidConfig(e.to_string());
    let prev = IrPackage::load_for_edit(&args.ir).map_err(io)?;
    let prev_dev = prev.dev.as_deref().ok_or_else(|| {
        E::InvalidConfig(
            "sync-ir needs a cbir.v2 IR (create one with `pack-ir --dev`); the input is cbir.v1"
                .into(),
        )
    })?;
    if prev_dev.doc.mode == BundleMode::Sealed {
        return Err(E::InvalidConfig(
            "the IR is sealed (immutable); sync-ir only updates mode=dev documents".into(),
        ));
    }

    // 1. baseline fingerprints of the last sync
    let base_candidate: Option<PathBuf> = args
        .base
        .clone()
        .or_else(|| prev.base_path.clone())
        .or_else(|| {
            let stem = args.ir.file_name()?.to_string_lossy().into_owned();
            let stem = stem
                .strip_suffix(".cbir.md")
                .or_else(|| stem.strip_suffix(".md"))
                .unwrap_or(&stem)
                .to_owned();
            let p = args.ir.with_file_name(format!("{stem}.cbir-base"));
            p.exists().then_some(p)
        });
    let base_fp = if let Some(bp) = base_candidate.as_ref().filter(|p| p.exists()) {
        let sc = BaseSidecar::open(bp)?;
        let text = sc
            .baseline_ir()
            .ok_or_else(|| E::InvalidConfig(format!("`{}` holds no baseline IR", bp.display())))?;
        let b = context_ir::parse_bundle(&text, "baseline").map_err(|d| {
            E::InvalidConfig(format!(
                "baseline IR is invalid ({} diagnostic(s))",
                d.len()
            ))
        })?;
        fingerprints_of_bundle(&b)
    } else if let Some(st) = &prev_dev.state {
        fingerprints_of_state(st)
    } else {
        return Err(E::InvalidConfig(
            "no baseline for the 3-way merge: pass --base <FILE.cbir-base> or keep the `.cbir-state` next to the IR".into(),
        ));
    };

    // 2. fresh scan of the repository (into a private temp dir, never inside the repo)
    let tmp = std::env::temp_dir().join(format!(
        "cbir-sync-{}-{}",
        std::process::id(),
        bytes_blake3_0x01(args.ir.to_string_lossy().as_bytes())[..8].to_owned()
    ));
    std::fs::create_dir_all(&tmp)?;
    let fresh_ir = tmp.join("fresh.cbir.md");
    let fresh_base = tmp.join("fresh.cbir-base");
    let fresh_oracle = tmp.join("fresh.cbir.oracle");
    let oracle_external = prev.embedded_oracle.is_some()
        || prev.oracle_path.is_some()
        || args.oracle_out.is_some()
        || (!prev_dev.doc.oracle.files.is_empty()
            && prev_dev
                .doc
                .oracle
                .files
                .iter()
                .all(|f| f.content.is_none()));
    let pack_args = PackIrArgs {
        out: Some(fresh_ir.clone()),
        layout: LayoutArg::Single,
        with_base: Some(fresh_base.clone()),
        embed_base: false,
        oracle_out: oracle_external.then(|| fresh_oracle.clone()),
        embed_oracle: false,
        no_llm: args.no_llm,
        encoder_provider: args.encoder_provider.clone(),
        encoder_model: args.encoder_model.clone(),
        base_url: args.base_url.clone(),
        api_key_env: args.api_key_env.clone(),
        verify_encode: false,
        dry_run: args.dry_run,
        max_cost_usd: args.max_cost_usd,
        max_concurrency: args.max_concurrency,
        cache_dir: args.cache_dir.clone(),
        dev: true,
        format: DevFormatArg::Cbir2,
        profile: None,
        include_primer: false,
        no_primer: !prev_dev.doc.primer,
        strip_hashes: true,
        overlay: None,
    };
    let code = run_pack_ir_cmd(path, pack_args).await?;
    if args.dry_run || code != 0 {
        let _ = std::fs::remove_dir_all(&tmp);
        return Ok(code);
    }
    let fresh = IrPackage::load_for_edit(&fresh_ir).map_err(io)?;
    let fresh_dev = fresh
        .dev
        .as_deref()
        .ok_or_else(|| E::InvalidConfig("fresh scan did not produce a cbir.v2 document".into()))?;

    // 3. 3-way merge
    let (mut merged, rep) = sync_documents(&base_fp, &prev_dev.doc, &fresh_dev.doc);
    merged.mode = BundleMode::Dev;

    // 4. refreshed baseline and oracle sidecars
    let base_bytes = std::fs::read(&fresh_base)?;
    let oracle_bytes = if oracle_external {
        Some(std::fs::read(&fresh_oracle)?)
    } else {
        None
    };
    let out = args.out.clone().unwrap_or_else(|| args.ir.clone());
    let layout = prev.layout;
    let state: DevState = context_ir::dev_state_for(&merged, Some(bytes_blake3_0x01(&base_bytes)));
    IrPackage::write_dev_auto(
        &merged,
        Some(&state),
        &out,
        match layout {
            IrLayout::Single => IrLayout::Single,
            IrLayout::Sharded => IrLayout::Sharded,
        },
        oracle_bytes.as_deref().filter(|_| {
            out.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                || out.is_dir()
        }),
        base_bytes_if_embedded(&out, &base_bytes),
    )
    .map_err(io)?;
    let base_dest = args.with_base.clone().or(base_candidate);
    if let Some(dest) = base_dest {
        std::fs::copy(&fresh_base, &dest)?;
    }
    if let (Some(b), Some(dest)) = (&oracle_bytes, &args.oracle_out) {
        std::fs::write(dest, b)?;
    }
    let _ = std::fs::remove_dir_all(&tmp);
    eprintln!(
        "sync-ir: refreshed={} added={} removed={} kept_ir_edits={} pending_ir_units={} conflicts={} -> {}",
        rep.refreshed.len(),
        rep.added.len(),
        rep.removed.len(),
        rep.kept_edits.len(),
        rep.pending.len(),
        rep.conflicts.len(),
        out.display()
    );
    for c in &rep.conflicts {
        eprintln!("conflict (repository version kept, IR intent preserved): {c}");
    }
    Ok(EXIT_OK)
}

/// Directories and zips carry the baseline inside the package; single files keep a sidecar next to them.
fn base_bytes_if_embedded<'a>(out: &std::path::Path, base: &'a [u8]) -> Option<&'a [u8]> {
    let zip = out
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"));
    if zip || out.is_dir() {
        Some(base)
    } else {
        None
    }
}

async fn run_pack_ir_cmd(
    path: PathBuf,
    args: PackIrArgs,
) -> context_bundler_core::error::Result<i32> {
    use context_bundler_core::error::ContextBundlerError;
    use context_bundler_core::pack_ir::PackIrOptions;
    use context_bundler_core::pack_ir::distill::EncoderConfig;
    use context_bundler_core::pack_ir::driver::{LayoutChoice, PackIrRun, run_pack_ir};

    let proj_cfg = config::load_project_config(&path)?;
    let user_cfg = config::load_user_config();
    let prov_name = args
        .encoder_provider
        .clone()
        .or_else(|| user_cfg.default_provider.clone())
        .unwrap_or_else(|| "deepseek".to_owned());
    let kind = ProviderKind::from_str_name(&prov_name)?;
    let model_id = args
        .encoder_model
        .clone()
        .or_else(|| user_cfg.default_model.clone())
        .unwrap_or_else(|| kind.default_model().to_owned());
    let mut encoder = EncoderConfig::for_provider(kind, args.max_cost_usd, args.max_concurrency);
    encoder.verify_encode = args.verify_encode;

    let provider = if args.no_llm || args.dry_run {
        None
    } else {
        Some(context_bundler_core::llm::providers::build_provider(
            &prov_name,
            Some(model_id.clone()),
            args.base_url.clone().or_else(|| user_cfg.base_url.clone()),
            args.api_key_env.as_deref(),
            None,
            user_cfg.api_key.as_deref(),
            120,
        )?)
    };
    let explicit_out = args.out.is_some();
    let out_abs = args.out.clone().unwrap_or_else(|| match args.layout {
        LayoutArg::Zip => PathBuf::from("project.cbir.zip"),
        LayoutArg::Sharded => PathBuf::from("project.cbir"),
        LayoutArg::Single | LayoutArg::Auto => PathBuf::from("project.cbir.md"),
    });
    let run = PackIrRun {
        opts: PackIrOptions {
            target_path: path.clone(),
            extra_ignores: proj_cfg.ignore.unwrap_or_default(),
            cache_dir: args.cache_dir.clone(),
            ..Default::default()
        },
        out: out_abs.clone(),
        layout: match args.layout {
            LayoutArg::Auto => LayoutChoice::Auto,
            LayoutArg::Single => LayoutChoice::Single,
            LayoutArg::Sharded => LayoutChoice::Sharded,
            LayoutArg::Zip => LayoutChoice::Zip,
        },
        with_base: args.with_base.clone(),
        oracle_out: args.oracle_out.clone(),
        embed_base: args.embed_base,
        embed_oracle: args.embed_oracle,
        shard_threshold_tokens: None,
        no_llm: args.no_llm,
        dry_run: args.dry_run,
        provider,
        model_id: model_id.clone(),
        encoder,
        blu_cache_path: args.cache_dir.as_ref().map(|d| d.join("blu_cache.redb")),
        dev: if args.dev {
            Some(context_bundler_core::pack_ir::dev_mode::DevPackOptions {
                format: match args.format {
                    DevFormatArg::Cbir2 => {
                        context_bundler_core::pack_ir::dev_mode::DevFormat::Cbir2
                    }
                    DevFormatArg::Cbir1 => {
                        context_bundler_core::pack_ir::dev_mode::DevFormat::Cbir1
                    }
                },
                profile: args.profile.clone(),
                include_primer: !args.no_primer,
                strip_hashes: args.strip_hashes || args.format == DevFormatArg::Cbir2,
                overlay: args.overlay.clone(),
            })
        } else {
            None
        },
    };
    let outcome = run_pack_ir(run).await.map_err(|e| match e {
        ContextBundlerError::CostCapExceeded(m) => ContextBundlerError::CostCapExceeded(m),
        other => other,
    })?;
    let s = &outcome.plan.stats;
    eprintln!(
        "pack-ir: {} modules, {} units ({} BLU, {} verbatim), {} oracle files, {} manifests, {} assets, {} secret slots",
        s.modules,
        s.units_total,
        s.units_blu,
        s.units_verbatim,
        s.oracle_files,
        s.manifests,
        s.assets,
        s.secret_slots
    );
    if !s.verbatim_by_reason.is_empty() {
        let parts: Vec<String> = s
            .verbatim_by_reason
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        eprintln!("verbatim promotions: {}", parts.join(", "));
    }
    if args.dry_run {
        match &outcome.estimate {
            Some(e) => eprintln!(
                "dry-run: provider={prov_name} model={model_id} distill={} cache_hits={} projected_prompt_tokens={} projected_completion_tokens={} projected_cost_usd={:.4} (0 HTTP calls)",
                e.to_distill, e.cache_hits, e.prompt_tokens, e.completion_tokens, e.cost_usd
            ),
            None => eprintln!("dry-run: --no-llm, 0 distillation jobs, 0 HTTP calls"),
        }
        return Ok(EXIT_OK);
    }
    if let Some(r) = &outcome.report {
        eprintln!(
            "encoder: llm_calls={} cache_hits={} distilled={} self_check_retries={} verbatim_fallbacks={} prompt_tokens={} cached_tokens={} completion_tokens={} cost_usd={:.4}",
            r.llm_calls,
            r.cache_hits,
            r.distilled,
            r.self_check_retries,
            r.fallback_verbatim,
            r.prompt_tokens,
            r.cached_tokens,
            r.completion_tokens,
            r.cost_usd
        );
    }
    let ratio = if outcome.ir_tokens > 0 {
        outcome.raw_tokens as f64 / outcome.ir_tokens as f64
    } else {
        0.0
    };
    let layout_desc = match (outcome.zip, outcome.sharded) {
        (true, true) => "zip/sharded",
        (true, false) => "zip/single",
        (false, true) => "sharded",
        (false, false) => "single",
    };
    eprintln!(
        "ir: {} tokens ({} layout) from {} raw tokens (compression {:.2}x)",
        outcome.ir_tokens, layout_desc, outcome.raw_tokens, ratio
    );
    if !outcome.zip
        && outcome.sharded
        && explicit_out
        && out_abs
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("md"))
    {
        let stem = out_abs
            .file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default();
        let base_name = stem
            .strip_suffix(".cbir.md")
            .or_else(|| stem.strip_suffix(".md"))
            .unwrap_or(&stem);
        eprintln!(
            "note: `{}` exceeded the 80,000-token single-file threshold and was emitted as a sharded directory; pass `--out {base_name}.cbir.zip` for a single portable file or `--out {base_name}.cbir` for a directory",
            out_abs.display()
        );
    }
    for w in &outcome.written {
        eprintln!("wrote {}", w.display());
    }
    Ok(EXIT_OK)
}
