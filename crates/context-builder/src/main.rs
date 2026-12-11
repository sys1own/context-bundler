//! `context-builder`: compile a sealed `cbir.v1` IR back into a native repository.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use directories::ProjectDirs;
use serde::Deserialize;

use context_builder_core::apply::{ApplyOptions, apply, diff_report};
use context_builder_core::compile::{CompileOptions, LlmSettings, VerifyOptions, compile, verify};
use context_builder_core::devmode::{heal_path, seal_ir};
use context_builder_core::error::{BuilderError, EXIT_OK, EXIT_REFUSAL};
use context_builder_core::sandbox::SandboxMode;
use context_builder_core::synth::{ModelCfg, ModelRouter};
use context_bundler_core::llm::providers::{ProviderKind, build_provider};

#[derive(Debug, Parser)]
#[command(
    name = "context-builder",
    version,
    about = "Compile a sealed cbir.v1 Intermediate Representation back into a verified native repository",
    after_help = "EXIT CODES:\n  0  success, all requested gates passed\n  2  drift or stale state (stale baseline, stale lockfile)\n  3  validation or security refusal (invalid IR, oracle lock violation, outbound leak, sandbox unavailable, missing credentials)\n  4  verification failed (compiler, tests or gates, repair budget exhausted); a structured failure report is printed and, with --cert-out, written as cbir.failure.v1 JSON\n  5  runtime or I/O error\n  6  cost cap exceeded (stage and checkpoint kept; resume with --resume <RUN_ID>)\n  7  interrupted (stage and checkpoint kept; resume with --resume <RUN_ID>)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Clean-room Mode 1 compilation (or Mode 3 scaffold with --scaffold-only)
    Compile {
        /// Path to a `.cbir.md` file, sharded directory (`index.cbir.toml`), or `.cbir.zip` archive
        ir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        common: CommonArgs,
        /// Mode 3: emit the deterministic skeleton with sentinel bodies; zero LLM calls
        #[arg(long)]
        scaffold_only: bool,
        /// Resume a checkpointed run by id (completed modules are never re-requested)
        #[arg(long, value_name = "RUN_ID")]
        resume: Option<String>,
        /// Baseline directory or `.cbir-base` file used to restore lockfiles and binary assets
        #[arg(long)]
        base: Option<PathBuf>,
        /// Replace a non-empty --out directory atomically
        #[arg(long)]
        force: bool,
    },
    /// Differential Mode 2: apply IR edits to a baseline, regenerating only dirty units
    Apply {
        ir: PathBuf,
        /// Baseline directory or `.cbir-base` file (optional if `<IR>` contains an embedded `base.cbir-base`)
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        common: CommonArgs,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        allow_lockfile_refresh: bool,
        /// Write a unified diff of the changes instead of (in addition to) the output tree
        #[arg(long, value_name = "DIFF_FILE")]
        emit_patch: Option<PathBuf>,
        /// Overwrite --base in place (still staged and swapped atomically)
        #[arg(long)]
        in_place: bool,
        /// `@patch` overlay file (cbir.v2 IR only) applied to the document before reconciliation
        #[arg(long, value_name = "FILE")]
        patch: Option<PathBuf>,
        /// Accept tolerant-parser repairs and skip blocks that need confirmation instead of refusing
        #[arg(long)]
        heal: bool,
    },
    /// Zero-LLM RTCE audit of an existing workspace (Gates 1-5)
    Verify {
        ir: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        oracle: Option<PathBuf>,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long, default_value = "auto")]
        sandbox: String,
        #[arg(long)]
        allow_host_exec: bool,
        #[arg(long, value_delimiter = ',')]
        skip_gates: Vec<String>,
        #[arg(long)]
        cert_out: Option<PathBuf>,
        /// Run Gates 1, 2 and the leak scan only (no native toolchain)
        #[arg(long)]
        static_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Two-tier Merkle diff between two IRs (zero LLM)
    Diff {
        old_ir: PathBuf,
        new_ir: PathBuf,
        #[arg(long)]
        compiler_model: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Repair a damaged cbir.v2 document or @patch file into canonical form (deterministic, zero LLM)
    Heal {
        /// cbir.v2 `.cbir.md` file, IR directory, or `@patch` file
        ir: PathBuf,
        /// Rewrite the file in place instead of printing the canonical text
        #[arg(short = 'w', long)]
        write: bool,
        /// Print the recovery report as JSON (instead of the canonical text)
        #[arg(long)]
        json: bool,
    },
    /// Canonicalize a cbir.v2 document; refuses input that needs a fail-closed decision
    Fmt {
        ir: PathBuf,
        /// Rewrite the file in place
        #[arg(short = 'w', long)]
        write: bool,
        /// Exit 2 when the file is not already canonical (no output)
        #[arg(long)]
        check: bool,
    },
    /// Seal a cbir.v2 dev document: record every commitment in `.cbir-state` and switch to `mode=sealed`
    Seal {
        ir: PathBuf,
        /// Output: `.cbir.md` file, `.cbir.zip` archive, or directory
        #[arg(long)]
        out: PathBuf,
        /// Oracle sidecar (`.cbir.oracle`) to verify and carry along
        #[arg(long)]
        oracle: Option<PathBuf>,
        /// Baseline `.cbir-base` to record and carry along
        #[arg(long)]
        base: Option<PathBuf>,
    },
    /// Run the newline-delimited JSON-RPC 2.0 stdio MCP server
    Mcp {
        ir: PathBuf,
        #[arg(long)]
        base: Option<PathBuf>,
        #[arg(long, default_value = "auto")]
        sandbox: String,
        #[arg(long)]
        allow_host_exec: bool,
        #[arg(long, default_value_t = 1.0)]
        max_cost_usd: f64,
    },
    /// Extract and validate a `.cbir.zip` archive into an editable directory
    Unpack {
        /// Path to a `.cbir.zip` archive
        zip: PathBuf,
        /// Destination directory for the extracted bundle and sidecars
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate and deterministically pack an IR directory or `.cbir.md` file into a sealed `.cbir.zip`
    Pack {
        /// Path to an IR directory (`index.cbir.toml`), unpacked bundle directory, or single `.cbir.md` file
        ir: PathBuf,
        /// Destination `.cbir.zip` archive path
        #[arg(long)]
        out: PathBuf,
        /// Optional `.cbir-base` file to embed inside the archive (overrides any discovered sidecar)
        #[arg(long, value_name = "FILE")]
        with_base: Option<PathBuf>,
        /// Optional `.cbir.oracle` file to embed inside the archive (overrides any discovered sidecar)
        #[arg(long, value_name = "FILE")]
        oracle: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Args)]
pub struct CommonArgs {
    #[arg(long)]
    oracle: Option<PathBuf>,
    #[arg(long)]
    compiler_provider: Option<String>,
    #[arg(long)]
    compiler_model: Option<String>,
    #[arg(long)]
    repair_provider: Option<String>,
    #[arg(long)]
    repair_model: Option<String>,
    /// Custom OpenAI-compatible base URL (localhost bypasses the API key requirement)
    #[arg(long)]
    base_url: Option<String>,
    /// Name of the environment variable holding the API key
    #[arg(long)]
    api_key_env: Option<String>,
    #[arg(long, default_value_t = 3)]
    max_repairs: u32,
    #[arg(long, default_value_t = 4)]
    max_concurrency: usize,
    #[arg(long, default_value_t = 1.0)]
    max_cost_usd: f64,
    /// Print module/unit counts and projected tokens and USD; make no network calls
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value = "auto")]
    sandbox: String,
    /// Allow Gates 3 and 4 to run on the host when no isolation backend exists
    #[arg(long)]
    allow_host_exec: bool,
    #[arg(long)]
    format_code: bool,
    #[arg(long, value_delimiter = ',')]
    skip_gates: Vec<String>,
    #[arg(long)]
    cert_out: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct UserConfig {
    default_provider: Option<String>,
    default_model: Option<String>,
    base_url: Option<String>,
    api_key: Option<String>,
}

fn user_config() -> UserConfig {
    ProjectDirs::from("", "sys1own", "context-bundler")
        .map(|p| p.config_dir().join("config.toml"))
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default()
}

/// A repo-local config must never carry credentials (fail closed, exit 3).
fn reject_repo_local_secrets(dirs: &[&Path]) -> Result<(), BuilderError> {
    for d in dirs {
        let p = d.join(".context-bundler.toml");
        if let Ok(raw) = std::fs::read_to_string(&p) {
            let lower = raw.to_ascii_lowercase();
            if lower.contains("api_key") || lower.contains("secret") {
                return Err(BuilderError::IrValidationFailed(
                    ".context-bundler.toml must not contain API keys; use environment variables or the user config".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn model_cfg(
    provider: Option<&str>,
    model: Option<&str>,
    c: &CommonArgs,
    cfg: &UserConfig,
) -> Result<(ModelCfg, String), BuilderError> {
    let name = provider
        .map(str::to_owned)
        .or_else(|| cfg.default_provider.clone())
        .unwrap_or_else(|| "deepseek".to_owned());
    let kind = ProviderKind::from_str_name(&name)?;
    let model_id = model
        .map(str::to_owned)
        .or_else(|| cfg.default_model.clone())
        .unwrap_or_else(|| kind.default_model().to_owned());
    let p = build_provider(
        &name,
        Some(model_id.clone()),
        c.base_url.clone().or_else(|| cfg.base_url.clone()),
        c.api_key_env.as_deref(),
        None,
        cfg.api_key.as_deref(),
        300,
    )?;
    let (i, o) = kind.pricing_per_1m_tokens();
    Ok((
        ModelCfg {
            provider: p,
            in_rate_per_1m: i,
            out_rate_per_1m: o,
        },
        model_id,
    ))
}

fn llm_settings(c: &CommonArgs) -> Result<LlmSettings, BuilderError> {
    let cfg = user_config();
    let (compiler, cmodel) = model_cfg(
        c.compiler_provider.as_deref(),
        c.compiler_model.as_deref(),
        c,
        &cfg,
    )?;
    let (repair, _) = model_cfg(
        c.repair_provider
            .as_deref()
            .or(c.compiler_provider.as_deref()),
        c.repair_model.as_deref().or(c.compiler_model.as_deref()),
        c,
        &cfg,
    )?;
    Ok(LlmSettings {
        router: ModelRouter { compiler, repair },
        max_cost_usd: c.max_cost_usd,
        max_concurrency: c.max_concurrency,
        max_repairs: c.max_repairs,
        compiler_model: cmodel,
    })
}

fn sandbox_mode(s: &str) -> Result<SandboxMode, BuilderError> {
    SandboxMode::parse(s)
        .ok_or_else(|| BuilderError::IrValidationFailed(format!("unknown --sandbox mode `{s}`")))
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
        Err(e) => {
            eprintln!("error: {e}");
            // Exit 4 is never a bare unit id: gate, reason, unit(s), attempts, diagnostics and spend follow
            if let BuilderError::GateFailure(r) = &e {
                eprint!("{}", r.render());
            }
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

fn print_certificate_summary(cert: &context_ir::BuildCertificate) {
    let v = &cert.gate_verdicts;
    eprintln!(
        "gates: 1={} 2={} 3={} 4={} 5={}",
        v.gate1_uast_parity.status,
        v.gate2_boundary_parity.status,
        v.gate3_toolchain.status,
        v.gate4_oracle.status,
        v.gate5_rtce.status
    );
    eprintln!(
        "rtce: interface_parity={:.3} boundary_recall={:.3} topology_jaccard={:.3} oracle_fidelity={:.3} untouched_byte_identity={:.3}",
        cert.rtce.interface_parity,
        cert.rtce.boundary_recall,
        cert.rtce.topology_jaccard,
        cert.rtce.oracle_fidelity,
        cert.rtce.untouched_byte_identity
    );
    let t = &cert.telemetry;
    eprintln!(
        "telemetry: llm_calls={} prompt_tokens={} cached_tokens={} completion_tokens={} usd={:.6} repair_attempts={} tests={}/{} sandbox={} wall_ms={}",
        t.llm_calls,
        t.prompt_tokens,
        t.cached_tokens,
        t.completion_tokens,
        t.usd_spent,
        t.repair_attempts,
        t.tests_passed,
        t.tests_total,
        t.sandbox_backend,
        t.wall_ms
    );
    eprintln!("certificate_blake3={}", cert.certificate_blake3);
}

async fn run(cli: Cli) -> Result<i32, BuilderError> {
    match cli.command {
        Commands::Compile {
            ir,
            out,
            common,
            scaffold_only,
            resume,
            base,
            force,
        } => {
            reject_repo_local_secrets(&[Path::new("."), ir.parent().unwrap_or(Path::new("."))])?;
            let llm = if scaffold_only {
                None
            } else {
                Some(llm_settings_lazy(&common, &ir)?)
            };
            let outcome = compile(CompileOptions {
                ir,
                out,
                scaffold_only,
                dry_run: common.dry_run,
                oracle: common.oracle.clone(),
                base,
                sandbox: Some(sandbox_mode(&common.sandbox)?),
                allow_host_exec: common.allow_host_exec,
                allow_lockfile_refresh: false,
                skip_gates: common.skip_gates.clone(),
                cert_out: common.cert_out.clone(),
                force,
                format_code: common.format_code,
                resume,
                llm,
                timeout_secs: 0,
            })
            .await?;
            for w in &outcome.warnings {
                eprintln!("warning: {w}");
            }
            if let Some(d) = &outcome.dry_run {
                eprintln!(
                    "dry-run: {} modules, {} BLU units, {} verbatim units, {} Kahn waves; projected prompt_tokens={} completion_tokens={} cost_usd={:.4} (0 HTTP calls)",
                    d.modules,
                    d.units_blu,
                    d.units_verbatim,
                    d.waves,
                    d.prompt_tokens,
                    d.completion_tokens,
                    d.estimated_cost_usd
                );
                return Ok(EXIT_OK);
            }
            if let Some(c) = &outcome.certificate {
                eprintln!("run_id={}", outcome.run_id);
                print_certificate_summary(c);
            }
            Ok(EXIT_OK)
        }
        Commands::Apply {
            ir,
            base,
            out,
            common,
            force,
            allow_lockfile_refresh,
            emit_patch,
            in_place,
            patch,
            heal,
        } => {
            reject_repo_local_secrets(&[Path::new("."), ir.parent().unwrap_or(Path::new("."))])?;
            let llm_res = llm_settings_lazy(&common, &ir);
            let llm_err = llm_res.as_ref().err().map(ToString::to_string);
            let llm = llm_res.ok();
            let outcome = apply(ApplyOptions {
                ir,
                base,
                out,
                oracle: common.oracle.clone(),
                sandbox: Some(sandbox_mode(&common.sandbox)?),
                allow_host_exec: common.allow_host_exec,
                allow_lockfile_refresh,
                skip_gates: common.skip_gates.clone(),
                cert_out: common.cert_out.clone(),
                force,
                in_place,
                emit_patch,
                dry_run: common.dry_run,
                llm,
                timeout_secs: 0,
                patch,
                heal,
            })
            .await
            .map_err(|e| match (&e, llm_err) {
                (BuilderError::IrValidationFailed(m), Some(le))
                    if m.contains("compiler provider") =>
                {
                    BuilderError::IrValidationFailed(le)
                }
                _ => e,
            })?;
            for w in &outcome.warnings {
                eprintln!("warning: {w}");
            }
            eprintln!(
                "apply: dirty_units={} dirty_modules={} forward_cone_units={} regenerated_files={} untouched_files={} untouched_byte_identity={:.3}",
                outcome.dirty_units,
                outcome.dirty_modules,
                outcome.cone_units,
                outcome.regenerated_files,
                outcome.untouched_files,
                outcome.untouched_byte_identity
            );
            if let Some(r) = &outcome.reconcile {
                eprintln!(
                    "reconcile: untouched={} dirty={} added={} removed={} renamed={}",
                    r.untouched,
                    r.dirty,
                    r.added,
                    r.removed,
                    r.renamed.len()
                );
            }
            if let Some(c) = &outcome.certificate {
                print_certificate_summary(c);
            }
            Ok(EXIT_OK)
        }
        Commands::Verify {
            ir,
            target,
            oracle,
            base: _,
            sandbox,
            allow_host_exec,
            skip_gates,
            cert_out,
            static_only,
            json,
        } => {
            let (cert, rep) = verify(&VerifyOptions {
                ir,
                target,
                oracle,
                sandbox: Some(sandbox_mode(&sandbox)?),
                allow_host_exec,
                skip_gates,
                cert_out,
                static_only,
                timeout_secs: 0,
            })?;
            if json {
                println!("{}", cert.to_json());
            }
            eprintln!(
                "gate1: {}/{} units match; gate2: {}/{} endpoints recalled ({} deferred, {} outside the IR)",
                rep.gate1.matched,
                rep.gate1.checked,
                rep.gate2.recalled,
                rep.gate2.expected,
                rep.gate2.deferred.len(),
                rep.gate2.outside_ir.len()
            );
            print_certificate_summary(&cert);
            Ok(EXIT_OK)
        }
        Commands::Diff {
            old_ir,
            new_ir,
            compiler_model: _,
            json,
        } => {
            let rep = diff_report(&old_ir, &new_ir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "dirty units: {} (interface {}, body {}); dirty modules: {}; forward cone: {} units across {} modules; layers touched: {:?}",
                    rep.dirty_units.len(),
                    rep.interface_dirty.len(),
                    rep.body_dirty.len(),
                    rep.dirty_modules.len(),
                    rep.cone_units.len(),
                    rep.cone_modules.len(),
                    rep.layers
                );
                for u in &rep.dirty_units {
                    println!("  {u}");
                }
                println!(
                    "projected Mode 2 LLM units: {}; oracle changed: {}",
                    rep.projected_llm_units, rep.oracle_changed
                );
            }
            Ok(EXIT_OK)
        }
        Commands::Heal { ir, write, json } => {
            let out = heal_path(&ir, write, false)?;
            if json {
                println!("{}", out.report.to_json());
            } else if !write {
                print!("{}", out.text);
            }
            eprint!("{}", out.report.human());
            if write {
                eprintln!(
                    "{}",
                    if out.changed {
                        "rewritten"
                    } else {
                        "already canonical"
                    }
                );
            }
            Ok(if out.report.fail_closed {
                EXIT_REFUSAL
            } else {
                EXIT_OK
            })
        }
        Commands::Fmt { ir, write, check } => {
            let out = match heal_path(&ir, write && !check, true) {
                Ok(o) => o,
                Err(e) => return Err(e),
            };
            if check {
                return Ok(if out.changed { 2 } else { EXIT_OK });
            }
            if !write {
                print!("{}", out.text);
            }
            Ok(EXIT_OK)
        }
        Commands::Seal {
            ir,
            out,
            oracle,
            base,
        } => {
            let s = seal_ir(&ir, &out, oracle.as_deref(), base.as_deref())?;
            eprintln!(
                "sealed {} unit(s): bundle_root={} oracle_lock={} -> {}",
                s.units,
                s.bundle_root,
                s.oracle_lock,
                s.out.display()
            );
            Ok(EXIT_OK)
        }
        Commands::Mcp {
            ir,
            base,
            sandbox,
            allow_host_exec,
            max_cost_usd,
        } => {
            let llm = llm_settings(&CommonArgs::mcp_defaults(max_cost_usd)).ok();
            context_builder_core::mcp::run_stdio(context_builder_core::mcp::McpConfig {
                ir,
                base,
                sandbox: sandbox_mode(&sandbox)?,
                allow_host_exec,
                max_cost_usd,
                llm,
            })
            .await?;
            Ok(EXIT_OK)
        }
        Commands::Unpack { zip, out } => {
            let pkg = context_ir::IrPackage::unpack_zip(&zip, &out)
                .map_err(context_builder_core::compile::map_package_err)?;
            eprintln!(
                "unpacked {} ({:?} layout, {} modules, bundle_root={}) -> {}",
                zip.display(),
                pkg.layout,
                pkg.bundle.modules.len(),
                pkg.bundle.header.bundle_root_blake3,
                out.display()
            );
            Ok(EXIT_OK)
        }
        Commands::Pack {
            ir,
            out,
            with_base,
            oracle,
        } => {
            let pkg = context_builder_core::compile::load_package_for_edit(&ir)?;
            let oracle_bytes = if let Some(ref p) = oracle {
                Some(std::fs::read(p)?)
            } else if let Some(ref b) = pkg.embedded_oracle {
                Some(b.clone())
            } else if let Some(ref p) = pkg.oracle_path {
                Some(std::fs::read(p)?)
            } else {
                None
            };
            let base_bytes = if let Some(ref p) = with_base {
                Some(std::fs::read(p)?)
            } else if let Some(ref b) = pkg.embedded_base {
                Some(b.clone())
            } else if let Some(ref p) = pkg.base_path {
                Some(std::fs::read(p)?)
            } else {
                None
            };
            let manifest = if let Some(dev) = pkg.dev.as_deref() {
                context_ir::IrPackage::write_dev_zip(
                    &dev.doc,
                    dev.state.as_ref(),
                    &out,
                    pkg.layout,
                    oracle_bytes.as_deref(),
                    base_bytes.as_deref(),
                )
            } else {
                context_ir::IrPackage::write_zip(
                    &pkg.bundle,
                    &out,
                    pkg.layout,
                    oracle_bytes.as_deref(),
                    base_bytes.as_deref(),
                )
            }
            .map_err(context_builder_core::compile::map_package_err)?;
            eprintln!(
                "packed {} ({:?} layout, bundle_root={}) -> {}",
                ir.display(),
                manifest.layout,
                manifest.bundle_root_blake3,
                out.display()
            );
            Ok(EXIT_OK)
        }
    }
}

/// Build LLM settings unless `--dry-run` made provider construction unnecessary (keys are not required then).
fn llm_settings_lazy(c: &CommonArgs, _ir: &Path) -> Result<LlmSettings, BuilderError> {
    if c.dry_run {
        // dry-run never calls the provider, but the router type needs a value; use a keyless local endpoint
        let cfg = UserConfig::default();
        let mut cc = c.clone();
        cc.base_url = Some("http://127.0.0.1:9/v1".to_owned());
        let (m, id) = model_cfg(Some("custom"), c.compiler_model.as_deref(), &cc, &cfg)?;
        let kind = c
            .compiler_provider
            .as_deref()
            .and_then(|p| ProviderKind::from_str_name(p).ok())
            .unwrap_or(ProviderKind::DeepSeek);
        let (i, o) = kind.pricing_per_1m_tokens();
        let m = ModelCfg {
            in_rate_per_1m: i,
            out_rate_per_1m: o,
            ..m
        };
        return Ok(LlmSettings {
            router: ModelRouter {
                compiler: m.clone(),
                repair: m,
            },
            max_cost_usd: c.max_cost_usd,
            max_concurrency: c.max_concurrency,
            max_repairs: c.max_repairs,
            compiler_model: id,
        });
    }
    llm_settings(c)
}

impl CommonArgs {
    fn mcp_defaults(max_cost_usd: f64) -> Self {
        Self {
            oracle: None,
            compiler_provider: None,
            compiler_model: None,
            repair_provider: None,
            repair_model: None,
            base_url: None,
            api_key_env: None,
            max_repairs: 3,
            max_concurrency: 4,
            max_cost_usd,
            dry_run: false,
            sandbox: "auto".to_owned(),
            allow_host_exec: false,
            format_code: false,
            skip_gates: vec![],
            cert_out: None,
        }
    }
}
