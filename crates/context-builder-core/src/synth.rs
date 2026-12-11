//! Stage 3: LLM body synthesis (and repair) with a two-tier router, a cost governor, KV-cache-friendly prompts and
//! strict validation of the JSON response. The model can only return function *bodies*, which are spliced into a
//! deterministic skeleton; signatures, types, imports, verbatim units and tests are never model-controlled.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use context_bundler_core::llm::distill::{DistillOptions, call_with_retry};
use context_bundler_core::llm::json_ladder::decode_with_ladder;
use context_bundler_core::llm::providers::{LlmProvider, LlmRequest, ProviderCallError};
use context_bundler_core::packer::count_tokens;
use context_ir::schema::*;

use crate::assemble::{SENTINEL, normalize_synth_body};
use crate::error::{BuilderError, Result};
use crate::stage1::module_edges;

pub const SYNTH_PROMPT_VERSION: &str = "synth.v1";

#[derive(Clone)]
pub struct ModelCfg {
    pub provider: Arc<dyn LlmProvider>,
    pub in_rate_per_1m: f64,
    pub out_rate_per_1m: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Task {
    Synthesis,
    Repair,
}

/// Two-tier router: coding/reasoning-tier models for synthesis and repair.
#[derive(Clone)]
pub struct ModelRouter {
    pub compiler: ModelCfg,
    pub repair: ModelCfg,
}

impl ModelRouter {
    pub fn for_task(&self, t: Task) -> &ModelCfg {
        match t {
            Task::Synthesis => &self.compiler,
            Task::Repair => &self.repair,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GovernorSnapshot {
    pub spent: f64,
    pub calls: u64,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
}

/// Cost governor: reserves projected spend before each request and refuses requests that would pass the cap.
pub struct CostGovernor {
    cap: f64,
    inner: Mutex<(GovernorSnapshot, f64)>,
}

impl CostGovernor {
    pub fn new(cap_usd: f64) -> Self {
        Self {
            cap: cap_usd,
            inner: Mutex::new((GovernorSnapshot::default(), 0.0)),
        }
    }
    pub fn cap(&self) -> f64 {
        self.cap
    }
    async fn reserve(&self, est: f64) -> Result<()> {
        let mut g = self.inner.lock().await;
        if g.0.spent + g.1 + est > self.cap {
            return Err(BuilderError::CostCapExceeded {
                spent: g.0.spent,
                cap: self.cap,
            });
        }
        g.1 += est;
        Ok(())
    }
    async fn settle(&self, est: f64, cost: f64, prompt: u64, cached: u64, completion: u64) {
        let mut g = self.inner.lock().await;
        g.1 = (g.1 - est).max(0.0);
        g.0.spent += cost;
        g.0.calls += u64::from(prompt + completion > 0);
        g.0.prompt_tokens += prompt;
        g.0.cached_tokens += cached;
        g.0.completion_tokens += completion;
    }
    pub async fn snapshot(&self) -> GovernorSnapshot {
        self.inner.lock().await.0.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnitBody {
    pub uid: String,
    pub body_code: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModuleSynthesisResponse {
    #[serde(default)]
    pub module_path: String,
    #[serde(default)]
    pub extra_std_imports: Vec<String>,
    pub units: Vec<UnitBody>,
}

#[derive(Debug, Clone, Default)]
pub struct ModuleBodies {
    pub bodies: HashMap<String, String>,
    pub extra_imports: Vec<String>,
}

pub struct SynthEngine {
    pub router: ModelRouter,
    pub governor: Arc<CostGovernor>,
    pub opts: DistillOptions,
    backoff: Arc<Mutex<u64>>,
}

impl SynthEngine {
    pub fn new(router: ModelRouter, governor: Arc<CostGovernor>, opts: DistillOptions) -> Self {
        Self {
            router,
            governor,
            opts,
            backoff: Arc::new(Mutex::new(0)),
        }
    }

    /// One governed request. Returns the decoded response or a human-readable decode failure.
    pub async fn call<T: serde::de::DeserializeOwned>(
        &self,
        task: Task,
        system: &str,
        user: String,
        schema_name: &str,
        max_tokens: u32,
    ) -> Result<std::result::Result<T, String>> {
        let cfg = self.router.for_task(task);
        let req = LlmRequest {
            system_prompt: system.to_owned(),
            user_prompt: user,
            schema_name: schema_name.to_owned(),
            json_schema: response_schema(),
            max_tokens,
        };
        let est_prompt = (count_tokens(&req.system_prompt) + count_tokens(&req.user_prompt)) as u64;
        let est = est_prompt as f64 / 1e6 * cfg.in_rate_per_1m
            + f64::from(max_tokens) / 2.0 / 1e6 * cfg.out_rate_per_1m;
        self.governor.reserve(est).await?;
        let resp = call_with_retry(&cfg.provider, &req, &self.backoff, &self.opts).await;
        match resp {
            Ok(r) => {
                let uncached = r.prompt_tokens.saturating_sub(r.cached_tokens);
                let cost = (f64::from(uncached) + f64::from(r.cached_tokens) * 0.1) / 1e6
                    * cfg.in_rate_per_1m
                    + f64::from(r.completion_tokens) / 1e6 * cfg.out_rate_per_1m;
                self.governor
                    .settle(
                        est,
                        cost,
                        u64::from(r.prompt_tokens),
                        u64::from(r.cached_tokens),
                        u64::from(r.completion_tokens),
                    )
                    .await;
                Ok(match decode_with_ladder::<T>(&r.content, r.tier) {
                    Ok(o) => Ok(o.value),
                    Err(e) => Err(format!(
                        "response was not valid JSON for the requested schema: {e}"
                    )),
                })
            }
            Err(e) => {
                self.governor.settle(est, 0.0, 0, 0, 0).await;
                Err(BuilderError::RuntimeIo(match e {
                    ProviderCallError::Fatal(m) => format!("provider error: {m}"),
                    ProviderCallError::RateLimited { message, .. } => {
                        format!("provider rate limit persisted: {message}")
                    }
                    ProviderCallError::ServerError { status, message } => {
                        format!("provider HTTP {status}: {message}")
                    }
                    ProviderCallError::EmptyWhitespace => {
                        "provider returned only whitespace".to_owned()
                    }
                }))
            }
        }
    }
}

fn response_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["module_path", "extra_std_imports", "units"],
        "properties": {
            "module_path": {"type": "string"},
            "extra_std_imports": {"type": "array", "items": {"type": "string"}},
            "units": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["uid", "body_code"],
                    "properties": {"uid": {"type": "string"}, "body_code": {"type": "string"}}
                }
            }
        }
    })
}

/// Block A: byte-identical across every request of a run (KV-cache prefix).
pub fn block_a(bundle: &CbirBundle) -> String {
    let mut s = String::new();
    s.push_str(
        "You are a senior compiler engineer. You reimplement function BODIES from formal behavioral specifications \
         so that the resulting program is behaviorally identical to the original.\n\
         \n\
         HARD RULES\n\
         1. Return one JSON object: {\"module_path\": string, \"extra_std_imports\": [string], \"units\": [{\"uid\": string, \"body_code\": string}]}. No markdown, no commentary.\n\
         2. `body_code` contains ONLY the statements inside the function. Never repeat the signature, never add outer braces, never add `fn`/`def` lines for the unit itself. Indent naturally; the tool re-indents.\n\
         3. Signatures, attributes, types, imports and `@verbatim` items are fixed and provided read-only. Do not redefine, rename or re-declare them. Do not define helper functions: use nested closures or inline code if needed.\n\
         4. Obey each unit's `logic`, `preconditions`, `postconditions`, `errors_panics` and `state_mutations` exactly: every branch, comparison, boundary value, error message and ordering.\n\
         5. Every string and numeric literal in `constants_used` must appear verbatim where the logic uses it.\n\
         6. Use only symbols already imported by the module, the standard library of the module's language, and the listed dependency interfaces. If you need an extra standard-library import, list the complete import statement in `extra_std_imports`; never import third-party packages.\n\
         7. Every unit listed under UNITS TO IMPLEMENT must appear exactly once in `units`, keyed by its `uid`.\n\
         8. Never leave placeholders such as todo!(), unimplemented!(), NotImplementedError, TODO or pseudo-code.\n",
    );
    if !bundle.header.global_invariants.is_empty() {
        s.push_str("\nGLOBAL INVARIANTS\n");
        for i in &bundle.header.global_invariants {
            s.push_str(&format!("- {i}\n"));
        }
    }
    if !bundle.header.glossary.is_empty() {
        s.push_str("\nGLOSSARY\n");
        for (k, v) in &bundle.header.glossary {
            s.push_str(&format!("- {k}: {v}\n"));
        }
    }
    s
}

fn module_interface(m: &CbirModule) -> String {
    let mut s = format!("### {} ({})\n", m.rel_path, m.language);
    if !m.types_verbatim.trim().is_empty() {
        s.push_str("types:\n");
        s.push_str(m.types_verbatim.trim_end());
        s.push('\n');
    }
    s.push_str("units:\n");
    for u in &m.units {
        let sig = u.signature().replace('\n', " ");
        let owner = if u.container().is_empty() {
            String::new()
        } else {
            " (method)".to_owned()
        };
        s.push_str(&format!(
            "- {} :: {}{}\n",
            context_ir::qualname_of(u.symbol()),
            sig,
            owner
        ));
    }
    s
}

/// Block B: everything the model needs for one module.
pub fn block_b(bundle: &CbirBundle, mi: usize, feedback: Option<&str>) -> String {
    block_b_ex(bundle, mi, feedback, None, None)
}

/// Block B restricted to `only` units, optionally showing their current (baseline) implementation for Mode 2.
pub fn block_b_ex(
    bundle: &CbirBundle,
    mi: usize,
    feedback: Option<&str>,
    only: Option<&HashSet<String>>,
    current: Option<&BTreeMap<String, String>>,
) -> String {
    let m = &bundle.modules[mi];
    let owner: HashMap<&str, usize> = bundle
        .modules
        .iter()
        .enumerate()
        .flat_map(|(i, mm)| mm.units.iter().map(move |u| (u.uid().0.as_str(), i)))
        .collect();
    let mut s = String::new();
    s.push_str(&format!("MODULE: {} ({})\n\n", m.rel_path, m.language));
    s.push_str("IMPORTS (fixed, verbatim)\n");
    for i in &m.imports {
        s.push_str(i);
        s.push('\n');
    }
    if !m.types_verbatim.trim().is_empty() {
        s.push_str("\nTYPES AND DECLARATIONS (fixed, verbatim)\n");
        s.push_str(m.types_verbatim.trim_end());
        s.push('\n');
    }
    for c in &m.containers {
        s.push_str(&format!(
            "\nCONTAINER {} (fixed shell; members are assembled around the marker)\n{}\n",
            c.id,
            c.shell.trim_end()
        ));
    }
    let mut deps: Vec<usize> = module_edges(bundle)
        .into_iter()
        .filter(|(a, _)| *a == mi)
        .map(|(_, b)| b)
        .collect();
    deps.sort_unstable();
    deps.dedup();
    if !deps.is_empty() {
        s.push_str("\nDEPENDENCY INTERFACES (read-only; implemented elsewhere)\n");
        for d in deps {
            s.push_str(&module_interface(&bundle.modules[d]));
        }
    }
    let verbatim_here: Vec<&CbirUnitItem> = m.units.iter().filter(|u| u.is_verbatim()).collect();
    if !verbatim_here.is_empty() {
        s.push_str("\nVERBATIM UNITS IN THIS MODULE (already final; callable)\n");
        for u in verbatim_here {
            s.push_str(&format!(
                "- {} :: {}\n",
                context_ir::qualname_of(u.symbol()),
                u.signature().replace('\n', " ")
            ));
        }
    }
    s.push_str("\nUNITS TO IMPLEMENT\n");
    let mut specs: Vec<serde_json::Value> = Vec::new();
    for u in &m.units {
        if let CbirUnitItem::Blu(b) = u {
            if only.is_some_and(|o| !o.contains(&b.uid.0)) {
                continue;
            }
            let calls: Vec<String> = b
                .calls
                .iter()
                .filter_map(|c| {
                    let oi = *owner.get(c.0.as_str())?;
                    let cu = bundle.modules[oi].units.iter().find(|x| x.uid() == c)?;
                    Some(format!(
                        "{} :: {}",
                        cu.symbol(),
                        cu.signature().replace('\n', " ")
                    ))
                })
                .collect();
            let mut spec = serde_json::json!({
                "uid": b.uid.0,
                "symbol": b.symbol,
                "container": b.container,
                "attrs": b.attrs,
                "signature": b.signature,
                "preconditions": b.preconditions,
                "postconditions": b.postconditions,
                "errors_panics": b.errors_panics,
                "state_mutations": b.state_mutations,
                "constants_used": b.constants_used,
                "invariants": b.invariants,
                "calls": calls,
                "logic": b.logic,
                "current_implementation": current.and_then(|c| c.get(&b.uid.0)).cloned(),
            });
            if current.is_none() {
                if let Some(o) = spec.as_object_mut() {
                    o.remove("current_implementation");
                }
            }
            specs.push(spec);
        }
    }
    s.push_str(&serde_json::to_string_pretty(&specs).unwrap_or_default());
    s.push('\n');
    if let Some(f) = feedback {
        s.push_str("\nTOOLCHAIN FEEDBACK ON YOUR PREVIOUS ATTEMPT (fix these problems)\n");
        s.push_str(f);
        s.push('\n');
    }
    s.push_str("\nRespond with the JSON object described in the HARD RULES.\n");
    s
}

const PY_STDLIB: &[&str] = &[
    "abc",
    "argparse",
    "array",
    "ast",
    "asyncio",
    "base64",
    "bisect",
    "builtins",
    "collections",
    "contextlib",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "enum",
    "fractions",
    "functools",
    "hashlib",
    "heapq",
    "html",
    "http",
    "io",
    "itertools",
    "json",
    "logging",
    "math",
    "operator",
    "os",
    "pathlib",
    "pickle",
    "queue",
    "random",
    "re",
    "secrets",
    "shutil",
    "socket",
    "statistics",
    "string",
    "struct",
    "subprocess",
    "sys",
    "tempfile",
    "textwrap",
    "threading",
    "time",
    "typing",
    "unittest",
    "urllib",
    "uuid",
    "warnings",
    "weakref",
    "zlib",
    "__future__",
];

const NODE_BUILTINS: &[&str] = &[
    "fs",
    "path",
    "os",
    "util",
    "events",
    "stream",
    "crypto",
    "assert",
    "buffer",
    "child_process",
    "http",
    "https",
    "url",
    "zlib",
    "readline",
    "process",
];

/// Supply-chain firewall for model-proposed imports: standard library only.
pub fn check_extra_import(language: &str, line: &str) -> std::result::Result<(), String> {
    let t = line.trim();
    if t.is_empty() {
        return Err("empty import".to_owned());
    }
    let ok = match language.to_ascii_uppercase().as_str() {
        "RUST" => {
            let rest = t
                .strip_prefix("use ")
                .or_else(|| t.strip_prefix("pub use "))
                .unwrap_or("");
            let root = rest
                .trim_start_matches("::")
                .split("::")
                .next()
                .unwrap_or("");
            matches!(root, "std" | "core" | "alloc" | "crate" | "self" | "super")
        }
        "PYTHON" => {
            let root = t
                .strip_prefix("from ")
                .or_else(|| t.strip_prefix("import "))
                .and_then(|r| r.split([' ', '.', ',']).next())
                .unwrap_or("");
            PY_STDLIB.contains(&root) || (root.is_empty() && t.starts_with("from ."))
        }
        "TYPESCRIPT" | "TSX" | "JAVASCRIPT" => {
            let spec = t.split(['\'', '"']).nth(1).unwrap_or("");
            spec.starts_with("node:")
                || NODE_BUILTINS.contains(&spec)
                || spec.starts_with("./")
                || spec.starts_with("../")
        }
        "GO" => {
            let spec = t.split('"').nth(1).unwrap_or("");
            !spec.is_empty() && !spec.split('/').next().unwrap_or("").contains('.')
        }
        "C" | "CPP" => t.starts_with("#include <") && !t.contains(".."),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!("`{t}` is not a standard-library import"))
    }
}

/// Validate a synthesis/repair response for one module against the IR's BLU set.
pub fn validate_response(
    m: &CbirModule,
    resp: ModuleSynthesisResponse,
    must_cover: &HashSet<String>,
    allowed: &HashSet<String>,
) -> std::result::Result<ModuleBodies, String> {
    let mut out = ModuleBodies::default();
    for u in resp.units {
        if !allowed.contains(&u.uid) {
            return Err(format!(
                "unit `{}` is not an implementable unit of this module (verbatim or unknown)",
                u.uid
            ));
        }
        if out.bodies.contains_key(&u.uid) {
            return Err(format!("unit `{}` appears more than once", u.uid));
        }
        let body = normalize_synth_body(&m.language, &u.body_code);
        if body.trim().is_empty() {
            return Err(format!("unit `{}` has an empty body", u.uid));
        }
        let lower = body.to_ascii_lowercase();
        if body.contains(SENTINEL)
            || lower.contains("todo!")
            || lower.contains("unimplemented!")
            || lower.contains("notimplementederror")
        {
            return Err(format!("unit `{}` still contains a placeholder", u.uid));
        }
        out.bodies.insert(u.uid, body);
    }
    let missing: Vec<&String> = must_cover
        .iter()
        .filter(|u| !out.bodies.contains_key(*u))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "missing bodies for units: {}",
            missing
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let mut seen = HashSet::new();
    for imp in resp.extra_std_imports {
        check_extra_import(&m.language, &imp)?;
        if !m.imports.iter().any(|i| i.trim() == imp.trim()) && seen.insert(imp.trim().to_owned()) {
            out.extra_imports.push(imp.trim().to_owned());
        }
    }
    Ok(out)
}

pub fn blu_uids(m: &CbirModule) -> HashSet<String> {
    m.units
        .iter()
        .filter_map(|u| match u {
            CbirUnitItem::Blu(b) => Some(b.uid.0.clone()),
            _ => None,
        })
        .collect()
}

/// Synthesize all BLU bodies of one module (up to three attempts on malformed responses).
pub async fn synthesize_module(
    engine: &SynthEngine,
    bundle: &CbirBundle,
    mi: usize,
    a: &str,
) -> Result<ModuleBodies> {
    let m = &bundle.modules[mi];
    let want = blu_uids(m);
    if want.is_empty() {
        return Ok(ModuleBodies::default());
    }
    let mut feedback: Option<String> = None;
    for _ in 0..3 {
        let user = block_b(bundle, mi, feedback.as_deref());
        let r = engine
            .call::<ModuleSynthesisResponse>(Task::Synthesis, a, user, "module_synthesis", 8192)
            .await?;
        match r {
            Ok(resp) => match validate_response(m, resp, &want, &want) {
                Ok(b) => return Ok(b),
                Err(e) => feedback = Some(e),
            },
            Err(e) => feedback = Some(e),
        }
    }
    Err(BuilderError::VerificationFailed(format!(
        "module {} could not be synthesized into a valid response: {}",
        m.rel_path,
        feedback.unwrap_or_default()
    )))
}

/// Everything a repair round tells the model beyond the module interface.
#[derive(Debug, Default, Clone)]
pub struct RepairContext {
    /// 1-based attempt number and the cap.
    pub attempt: u32,
    pub max_attempts: u32,
    /// `Gate 3` / `Gate 4` / ...
    pub gate: String,
    /// Condensed top diagnostics (one block per item).
    pub diagnostics: Vec<String>,
    /// `file:line message` plus a numbered source excerpt, for diagnostics inside this module.
    pub locations: Vec<String>,
    /// At least one diagnostic lies outside every function body (imports, types, signatures).
    pub outside_body: bool,
    /// One line per earlier attempt on these units, so a retry is never the same blind prompt.
    pub history: Vec<String>,
    /// Head and tail of the raw toolchain output.
    pub raw: String,
}

/// Prompt for a repair round: current bodies of candidate units plus toolchain evidence.
pub fn repair_prompt(
    bundle: &CbirBundle,
    mi: usize,
    candidates: &[String],
    current: &BTreeMap<String, String>,
    evidence: &str,
) -> String {
    let ctx = RepairContext {
        attempt: 1,
        max_attempts: 3,
        raw: evidence.to_owned(),
        ..Default::default()
    };
    repair_prompt_ex(bundle, mi, candidates, current, &ctx)
}

/// [`repair_prompt`] with structured failure context: what failed where, the exact source lines, and what the
/// earlier attempts already tried.
pub fn repair_prompt_ex(
    bundle: &CbirBundle,
    mi: usize,
    candidates: &[String],
    current: &BTreeMap<String, String>,
    ctx: &RepairContext,
) -> String {
    let m = &bundle.modules[mi];
    let mut s = block_b(bundle, mi, None);
    s.push_str("\nREPAIR TASK\nThe assembled module failed native verification");
    if !ctx.gate.is_empty() {
        s.push_str(&format!(" at {}", ctx.gate));
    }
    if ctx.attempt > 0 {
        s.push_str(&format!(
            " (repair attempt {} of {})",
            ctx.attempt, ctx.max_attempts
        ));
    }
    s.push_str(". Fix ONLY the units listed below; return bodies for exactly those uids.\n");
    s.push_str("CANDIDATE UNITS: ");
    s.push_str(&candidates.join(", "));
    s.push('\n');
    if !ctx.locations.is_empty() {
        s.push_str("\nFAILURE LOCATIONS IN THIS MODULE\n");
        for l in &ctx.locations {
            s.push_str(l);
            s.push('\n');
        }
    }
    if ctx.outside_body {
        s.push_str(
            "\nNOTE: at least one error lies outside every function body, in a region that is fixed (imports, types, \
             signatures, verbatim units). You cannot edit it. Change how the candidate bodies use the named symbols, or \
             list the complete standard-library import in `extra_std_imports`.\n",
        );
    }
    if !ctx.history.is_empty() {
        s.push_str("\nPREVIOUS ATTEMPTS ON THESE UNITS (they did not work; do not repeat them)\n");
        for h in &ctx.history {
            s.push_str(h);
            s.push('\n');
        }
    }
    s.push_str("\nCURRENT BODIES\n");
    for u in &m.units {
        if let CbirUnitItem::Blu(b) = u {
            if candidates.contains(&b.uid.0) {
                s.push_str(&format!(
                    "--- {} ({})\n{}\n",
                    b.uid.0,
                    b.symbol,
                    current.get(&b.uid.0).cloned().unwrap_or_default()
                ));
            }
        }
    }
    s.push_str("\nEVIDENCE (compiler / test output, condensed)\n");
    for d in &ctx.diagnostics {
        s.push_str(d);
        s.push('\n');
    }
    if !ctx.raw.is_empty() {
        if !ctx.diagnostics.is_empty() {
            s.push_str("\nRAW OUTPUT (head and tail)\n");
        }
        s.push_str(&ctx.raw);
        s.push('\n');
    }
    s
}
