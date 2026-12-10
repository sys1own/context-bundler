//! Bounded Flash-tier BLU distillation (spec section 1.5, step 4) with a redb cache, a cost governor,
//! deterministic self-consistency verification, and verbatim fallback on persistent disagreement.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Semaphore};

use context_ir::schema::*;
use context_ir::seal_bundle;

use super::{DistillJob, PACK_IR_PROMPT_VERSION, PackIrPlan, normalize_literal};
use crate::error::{ContextBundlerError, Result};
use crate::llm::json_ladder::decode_with_ladder;
use crate::llm::providers::{LlmProvider, LlmRequest, ProviderCallError, ProviderKind};
use crate::packer::count_tokens;

const BLU_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("blu_cache");

/// Output of the encoder LLM for a single function.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BluSpec {
    #[serde(default)]
    pub preconditions: Vec<String>,
    #[serde(default)]
    pub postconditions: Vec<String>,
    #[serde(default)]
    pub errors_panics: Vec<String>,
    #[serde(default)]
    pub state_mutations: Vec<String>,
    #[serde(default)]
    pub constants_used: Vec<String>,
    pub logic: String,
}

impl BluSpec {
    fn searchable(&self) -> String {
        let mut s = String::new();
        for part in [
            &self.preconditions,
            &self.postconditions,
            &self.errors_panics,
            &self.state_mutations,
            &self.constants_used,
        ] {
            for p in part {
                s.push_str(p);
                s.push('\n');
            }
        }
        s.push_str(&self.logic);
        s
    }
}

/// redb-backed BLU cache keyed by `0x01(body) | prompt-version | model`.
pub struct BluCache {
    db: Database,
}

impl BluCache {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let db = Database::create(path).map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
        let tx = db
            .begin_write()
            .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
        {
            let _ = tx
                .open_table(BLU_TABLE)
                .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
        Ok(Self { db })
    }

    pub fn key(body_key: &str, model: &str) -> String {
        format!("{body_key}|{PACK_IR_PROMPT_VERSION}|{model}")
    }

    pub fn get(&self, key: &str) -> Option<BluSpec> {
        let tx = self.db.begin_read().ok()?;
        let t = tx.open_table(BLU_TABLE).ok()?;
        let v = t.get(key).ok()??;
        let raw = zstd::decode_all(v.value()).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub fn put_batch(&self, entries: &[(String, BluSpec)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let tx = self
            .db
            .begin_write()
            .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
        {
            let mut t = tx
                .open_table(BLU_TABLE)
                .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
            for (k, v) in entries {
                let raw = serde_json::to_vec(v)?;
                let z = zstd::encode_all(&raw[..], 3).map_err(ContextBundlerError::Io)?;
                t.insert(k.as_str(), z.as_slice())
                    .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
            }
        }
        tx.commit()
            .map_err(|e| ContextBundlerError::Cache(e.to_string()))?;
        Ok(())
    }

    pub fn len(&self) -> usize {
        let Ok(tx) = self.db.begin_read() else {
            return 0;
        };
        let Ok(t) = tx.open_table(BLU_TABLE) else {
            return 0;
        };
        t.iter().map(|i| i.count()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone)]
pub struct EncoderConfig {
    pub max_concurrency: usize,
    pub max_cost_usd: f64,
    pub in_rate_per_1m: f64,
    pub out_rate_per_1m: f64,
    pub max_retries: usize,
    pub base_backoff_ms: u64,
    pub verify_encode: bool,
    pub max_tokens: u32,
}

impl EncoderConfig {
    pub fn for_provider(kind: ProviderKind, max_cost_usd: f64, max_concurrency: usize) -> Self {
        let (i, o) = kind.pricing_per_1m_tokens();
        Self {
            max_concurrency,
            max_cost_usd,
            in_rate_per_1m: i,
            out_rate_per_1m: o,
            max_retries: 3,
            base_backoff_ms: 400,
            verify_encode: false,
            max_tokens: 1400,
        }
    }

    fn cost(&self, prompt: u64, completion: u64) -> f64 {
        prompt as f64 / 1e6 * self.in_rate_per_1m + completion as f64 / 1e6 * self.out_rate_per_1m
    }
}

#[derive(Debug, Clone, Default)]
pub struct EncoderReport {
    pub llm_calls: u64,
    pub cache_hits: usize,
    pub distilled: usize,
    pub self_check_retries: usize,
    pub fallback_verbatim: usize,
    pub verify_encode_checked: usize,
    pub verify_encode_failed: usize,
    pub fallback_reasons: Vec<String>,
    pub prompt_tokens: u64,
    pub cached_tokens: u64,
    pub completion_tokens: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone)]
pub struct EncoderEstimate {
    pub units_total: usize,
    pub cache_hits: usize,
    pub to_distill: usize,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub cost_usd: f64,
}

pub fn encoder_system_prompt() -> String {
    "You are a code-to-specification encoder for a lossless software interchange format.\n\
     You receive ONE function and must return a Behavioral Logic Unit as a single JSON object with exactly these keys:\n\
     preconditions (array of strings), postconditions (array of strings), errors_panics (array of strings), \
     state_mutations (array of strings), constants_used (array of strings), logic (string).\n\
     Rules:\n\
     1. `logic` is a numbered, step-by-step algorithm precise enough that another engineer could re-implement the function \
     WITHOUT seeing its source: state every branch condition, comparison operator, loop bound, arithmetic expression, \
     early return, error path and the exact order of side effects and calls.\n\
     2. Every non-trivial literal listed under REQUIRED LITERALS must appear verbatim in `constants_used` or `logic`. \
     Preserve string literals exactly, including punctuation and case.\n\
     3. Every callee listed under REQUIRED CALLEES must be named in `logic`, in the order it is invoked.\n\
     4. Every INVARIANT line must be preserved verbatim in `postconditions` or `logic`.\n\
     5. Do not paste the function source. Short inline snippets of at most one line are allowed.\n\
     6. Output JSON only: no markdown fences, no commentary."
        .to_owned()
}

pub fn encoder_user_prompt(job: &DistillJob, retry_note: Option<&str>) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "LANGUAGE: {}\nSYMBOL: {}\nSIGNATURE:\n{}\n",
        job.language, job.symbol, job.signature
    ));
    if !job.callee_sigs.is_empty() {
        s.push_str("CALLEE SIGNATURES:\n");
        for c in &job.callee_sigs {
            s.push_str(&format!("- {}\n", c.replace('\n', " ")));
        }
    }
    if !job.required_literals.is_empty() {
        s.push_str("REQUIRED LITERALS:\n");
        for l in &job.required_literals {
            s.push_str(&format!("- {l:?}\n"));
        }
    }
    if !job.required_callees.is_empty() {
        s.push_str(&format!(
            "REQUIRED CALLEES: {}\n",
            job.required_callees.join(", ")
        ));
    }
    for inv in &job.invariants {
        s.push_str(&format!("INVARIANT: {inv}\n"));
    }
    s.push_str("SOURCE:\n");
    s.push_str(&job.source);
    s.push('\n');
    if let Some(n) = retry_note {
        s.push_str("\nPREVIOUS ATTEMPT WAS REJECTED: ");
        s.push_str(n);
        s.push('\n');
    }
    s
}

fn json_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["preconditions","postconditions","errors_panics","state_mutations","constants_used","logic"],
        "properties": {
            "preconditions": {"type":"array","items":{"type":"string"}},
            "postconditions": {"type":"array","items":{"type":"string"}},
            "errors_panics": {"type":"array","items":{"type":"string"}},
            "state_mutations": {"type":"array","items":{"type":"string"}},
            "constants_used": {"type":"array","items":{"type":"string"}},
            "logic": {"type":"string"}
        }
    })
}

/// Pure offline projection for `--dry-run`: zero network calls.
pub fn estimate_encoder(
    plan: &PackIrPlan,
    cache: Option<&BluCache>,
    model: &str,
    cfg: &EncoderConfig,
) -> EncoderEstimate {
    let sys = count_tokens(&encoder_system_prompt());
    let mut hits = 0usize;
    let mut prompt = 0usize;
    let mut completion = 0usize;
    for j in &plan.jobs {
        let key = BluCache::key(&j.body_key, model);
        if cache.and_then(|c| c.get(&key)).is_some() {
            hits += 1;
            continue;
        }
        prompt += sys + count_tokens(&encoder_user_prompt(j, None));
        completion += 160 + count_tokens(&j.source) / 2;
    }
    let cost = cfg.cost(prompt as u64, completion as u64);
    EncoderEstimate {
        units_total: plan.stats.units_total,
        cache_hits: hits,
        to_distill: plan.jobs.len() - hits,
        prompt_tokens: prompt,
        completion_tokens: completion,
        cost_usd: cost,
    }
}

/// Deterministic self-consistency verification; returns human-readable problems (empty = consistent).
pub fn self_check(job: &DistillJob, spec: &BluSpec) -> Vec<String> {
    let mut problems = Vec::new();
    if spec.logic.trim().len() < 12 {
        problems.push("`logic` is empty or trivially short".to_owned());
    }
    let hay = spec.searchable();
    let hay_lower = hay.to_ascii_lowercase();
    let hay_norm: String = hay_lower.chars().filter(|c| *c != '_').collect();
    for lit in &job.required_literals {
        let is_num = lit
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.');
        let present = if is_num {
            let n = normalize_literal(lit);
            hay_norm.contains(&n)
        } else {
            hay_lower.contains(&lit.to_ascii_lowercase())
        };
        if !present {
            problems.push(format!("required literal {lit:?} is missing"));
        }
    }
    for callee in &job.required_callees {
        let needle = callee.trim_end_matches('!').to_ascii_lowercase();
        if !needle.is_empty() && !hay_lower.contains(&needle) {
            problems.push(format!(
                "required callee `{callee}` is not named in `logic`"
            ));
        }
    }
    for inv in &job.invariants {
        let words: Vec<&str> = inv
            .split_whitespace()
            .filter(|w| w.len() > 3)
            .take(4)
            .collect();
        if !words.is_empty()
            && !words
                .iter()
                .any(|w| hay_lower.contains(&w.to_ascii_lowercase()))
        {
            problems.push(format!("invariant not preserved: {inv}"));
        }
    }
    problems
}

pub fn apply_spec(blu: &mut BehavioralLogicUnit, spec: &BluSpec) {
    blu.preconditions = spec.preconditions.clone();
    blu.postconditions = spec.postconditions.clone();
    blu.errors_panics = spec.errors_panics.clone();
    blu.state_mutations = spec.state_mutations.clone();
    let mut consts: BTreeSet<String> = blu.constants_used.iter().cloned().collect();
    for c in &spec.constants_used {
        consts.insert(c.clone());
    }
    blu.constants_used = consts.into_iter().collect();
    blu.logic = spec.logic.clone();
}

enum CallOutcome {
    Ok(BluSpec),
    Failed(String),
}

#[derive(Default)]
struct Governor {
    spent: f64,
    reserved: f64,
    prompt: u64,
    cached: u64,
    completion: u64,
    calls: u64,
}

struct Shared {
    provider: Arc<dyn LlmProvider>,
    cfg: EncoderConfig,
    gov: Mutex<Governor>,
    backoff: Mutex<u64>,
    system: String,
}

impl Shared {
    async fn reserve(&self, est_prompt: u64) -> Result<f64> {
        let est = self.cfg.cost(est_prompt, self.cfg.max_tokens as u64 / 2);
        let mut g = self.gov.lock().await;
        if g.spent + g.reserved + est > self.cfg.max_cost_usd {
            return Err(ContextBundlerError::CostCapExceeded(format!(
                "encoder projected spend ${:.4} would exceed --max-cost-usd {:.2}",
                g.spent + g.reserved + est,
                self.cfg.max_cost_usd
            )));
        }
        g.reserved += est;
        Ok(est)
    }

    async fn settle(&self, est: f64, prompt: u64, cached: u64, completion: u64) {
        let mut g = self.gov.lock().await;
        g.reserved = (g.reserved - est).max(0.0);
        g.spent += self.cfg.cost(prompt, completion);
        g.prompt += prompt;
        g.cached += cached;
        g.completion += completion;
        g.calls += 1;
    }

    async fn call_json<T: serde::de::DeserializeOwned>(
        &self,
        user: String,
        schema_name: &str,
    ) -> Result<std::result::Result<T, String>> {
        let req = LlmRequest {
            system_prompt: self.system.clone(),
            user_prompt: user,
            schema_name: schema_name.to_owned(),
            json_schema: json_schema(),
            max_tokens: self.cfg.max_tokens,
        };
        let est_prompt = (count_tokens(&req.system_prompt) + count_tokens(&req.user_prompt)) as u64;
        let mut last = String::from("no attempt");
        for attempt in 0..=self.cfg.max_retries {
            let wait = *self.backoff.lock().await;
            if wait > 0 {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            let est = self.reserve(est_prompt).await?;
            match self.provider.complete_structured(&req).await {
                Ok(resp) => {
                    self.settle(
                        est,
                        resp.prompt_tokens as u64,
                        resp.cached_tokens as u64,
                        resp.completion_tokens as u64,
                    )
                    .await;
                    {
                        let mut b = self.backoff.lock().await;
                        *b /= 2;
                    }
                    return Ok(match decode_with_ladder::<T>(&resp.content, resp.tier) {
                        Ok(o) => Ok(o.value),
                        Err(e) => Err(format!("undecodable JSON: {e}")),
                    });
                }
                Err(e) => {
                    self.settle(est, 0, 0, 0).await;
                    let (delay, retry, msg) = match e {
                        ProviderCallError::RateLimited {
                            retry_after_ms,
                            message,
                        } => {
                            let d = retry_after_ms
                                .unwrap_or(self.cfg.base_backoff_ms << attempt.min(5));
                            let mut b = self.backoff.lock().await;
                            *b = (*b).max(d);
                            (d, true, message)
                        }
                        ProviderCallError::ServerError { status, message } => (
                            self.cfg.base_backoff_ms << attempt.min(4),
                            true,
                            format!("HTTP {status}: {message}"),
                        ),
                        ProviderCallError::EmptyWhitespace => {
                            (self.cfg.base_backoff_ms, true, "empty response".to_owned())
                        }
                        ProviderCallError::Fatal(m) => (0, false, m),
                    };
                    last = msg;
                    if !retry {
                        return Err(ContextBundlerError::Llm(last));
                    }
                    if attempt < self.cfg.max_retries {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                }
            }
        }
        Err(ContextBundlerError::Llm(format!(
            "provider retries exhausted: {last}"
        )))
    }

    async fn distill_one(&self, job: &DistillJob) -> Result<(CallOutcome, bool)> {
        let mut note: Option<String> = None;
        let mut retried = false;
        for round in 0..2 {
            let user = encoder_user_prompt(job, note.as_deref());
            match self.call_json::<BluSpec>(user, "blu_spec").await? {
                Ok(spec) => {
                    let problems = self_check(job, &spec);
                    if problems.is_empty() {
                        return Ok((CallOutcome::Ok(spec), retried));
                    }
                    if round == 0 {
                        retried = true;
                        note = Some(problems.join("; "));
                        continue;
                    }
                    return Ok((CallOutcome::Failed(problems.join("; ")), retried));
                }
                Err(msg) => {
                    if round == 0 {
                        retried = true;
                        note = Some(msg);
                        continue;
                    }
                    return Ok((CallOutcome::Failed(msg), retried));
                }
            }
        }
        Ok((CallOutcome::Failed("exhausted".into()), retried))
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Reconstruction {
    body: String,
}

/// Distill every pending job, applying results to the plan's BLUs and re-sealing the bundle.
pub async fn distill_blus(
    plan: &mut PackIrPlan,
    provider: Arc<dyn LlmProvider>,
    cache: Option<&BluCache>,
    cfg: &EncoderConfig,
) -> Result<EncoderReport> {
    let model = provider.model_id().to_owned();
    let shared = Arc::new(Shared {
        provider,
        cfg: cfg.clone(),
        gov: Mutex::new(Governor::default()),
        backoff: Mutex::new(0),
        system: encoder_system_prompt(),
    });
    let mut report = EncoderReport::default();
    let mut results: Vec<Option<(CallOutcome, bool)>> =
        (0..plan.jobs.len()).map(|_| None).collect();
    let mut pending: Vec<usize> = Vec::new();
    for (i, j) in plan.jobs.iter().enumerate() {
        let key = BluCache::key(&j.body_key, &model);
        if let Some(spec) = cache.and_then(|c| c.get(&key)) {
            // a cached spec must still satisfy the deterministic checks for *this* job
            if self_check(j, &spec).is_empty() {
                report.cache_hits += 1;
                results[i] = Some((CallOutcome::Ok(spec), false));
                continue;
            }
        }
        pending.push(i);
    }

    let mut fatal: Option<ContextBundlerError> = None;
    let warm = pending.len().min(2);
    for &i in pending.iter().take(warm) {
        match shared.distill_one(&plan.jobs[i]).await {
            Ok(r) => results[i] = Some(r),
            Err(e) => {
                fatal = Some(e);
                break;
            }
        }
    }
    if fatal.is_none() && pending.len() > warm {
        let sem = Arc::new(Semaphore::new(cfg.max_concurrency.clamp(1, 16)));
        let mut handles = Vec::new();
        for &i in pending.iter().skip(warm) {
            let permit = sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| ContextBundlerError::Llm(e.to_string()))?;
            let sh = shared.clone();
            let job = plan.jobs[i].clone();
            handles.push((
                i,
                tokio::spawn(async move {
                    let r = sh.distill_one(&job).await;
                    drop(permit);
                    r
                }),
            ));
        }
        for (i, h) in handles {
            match h.await {
                Ok(Ok(r)) => results[i] = Some(r),
                Ok(Err(e)) => {
                    if fatal.is_none() {
                        fatal = Some(e);
                    }
                }
                Err(e) => {
                    if fatal.is_none() {
                        fatal = Some(ContextBundlerError::Llm(format!("worker join: {e}")));
                    }
                }
            }
        }
    }

    // persist everything that succeeded, even when a later call hit the cost cap
    let mut to_cache: Vec<(String, BluSpec)> = Vec::new();
    for (i, r) in results.iter().enumerate() {
        if let Some((CallOutcome::Ok(spec), _)) = r {
            if pending.contains(&i) {
                to_cache.push((BluCache::key(&plan.jobs[i].body_key, &model), spec.clone()));
            }
        }
    }
    if let Some(c) = cache {
        c.put_batch(&to_cache)?;
    }
    if let Some(e) = fatal {
        return Err(e);
    }

    // optional reconstruction spot check on the most complex ~15 percent
    let mut verify_failed: BTreeSet<usize> = BTreeSet::new();
    if cfg.verify_encode {
        let mut order: Vec<usize> = (0..plan.jobs.len())
            .filter(|i| matches!(results[*i], Some((CallOutcome::Ok(_), _))))
            .collect();
        order.sort_by(|a, b| {
            plan.jobs[*b]
                .complexity
                .cmp(&plan.jobs[*a].complexity)
                .then(a.cmp(b))
        });
        let n = ((order.len() as f64) * 0.15).ceil() as usize;
        for &i in order.iter().take(n) {
            let Some((CallOutcome::Ok(spec), _)) = &results[i] else {
                continue;
            };
            let job = &plan.jobs[i];
            let user = format!(
                "RECONSTRUCT the function body from this specification only. Return JSON {{\"body\": \"<source of the full function in {}>\"}}.\nSIGNATURE:\n{}\nLOGIC:\n{}\nCONSTANTS: {:?}\nCALLEES: {}\n",
                job.language,
                job.signature,
                spec.logic,
                spec.constants_used,
                job.required_callees.join(", ")
            );
            report.verify_encode_checked += 1;
            match shared
                .call_json::<Reconstruction>(user, "reconstruction")
                .await?
            {
                Ok(r) => {
                    let lower = r.body.to_ascii_lowercase();
                    let missing_lit = job.required_literals.iter().any(|l| {
                        let n = normalize_literal(l);
                        !lower.replace('_', "").contains(&n)
                            && !lower.contains(&l.to_ascii_lowercase())
                    });
                    let missing_callee = job
                        .required_callees
                        .iter()
                        .any(|c| !lower.contains(&c.trim_end_matches('!').to_ascii_lowercase()));
                    if missing_lit || missing_callee {
                        report.verify_encode_failed += 1;
                        verify_failed.insert(i);
                    }
                }
                Err(_) => {
                    report.verify_encode_failed += 1;
                    verify_failed.insert(i);
                }
            }
        }
    }

    // apply results deterministically in job order
    let jobs = plan.jobs.clone();
    for (i, job) in jobs.iter().enumerate() {
        let outcome = results[i].take();
        let Some((outcome, retried)) = outcome else {
            continue;
        };
        if retried {
            report.self_check_retries += 1;
        }
        let reason = match &outcome {
            CallOutcome::Failed(w) => w.clone(),
            CallOutcome::Ok(_) => "reconstruction spot-check failed".to_owned(),
        };
        let item = &mut plan.bundle.modules[job.module_idx].units[job.unit_idx];
        match outcome {
            CallOutcome::Ok(spec) if !verify_failed.contains(&i) => {
                if let CbirUnitItem::Blu(b) = item {
                    apply_spec(b, &spec);
                    report.distilled += 1;
                }
            }
            CallOutcome::Ok(_) | CallOutcome::Failed(_) => {
                if let CbirUnitItem::Blu(b) = item.clone() {
                    *item = CbirUnitItem::Verbatim(VerbatimBlock {
                        uid: b.uid,
                        symbol: b.symbol,
                        reason: VerbatimReason::EncoderSelfCheckFallback,
                        raw_code: job.source.clone(),
                        container: b.container,
                        visibility: b.visibility,
                        kind: b.kind,
                        attrs: b.attrs,
                        signature: b.signature,
                        iface_hash: String::new(),
                        body_blake3: String::new(),
                    });
                    report.fallback_verbatim += 1;
                    report
                        .fallback_reasons
                        .push(format!("{}: {reason}", job.symbol));
                    plan.stats.units_blu = plan.stats.units_blu.saturating_sub(1);
                    plan.stats.units_verbatim += 1;
                    *plan
                        .stats
                        .verbatim_by_reason
                        .entry(VerbatimReason::EncoderSelfCheckFallback.as_str().to_owned())
                        .or_default() += 1;
                }
            }
        }
    }
    {
        let g = shared.gov.lock().await;
        report.llm_calls = g.calls;
        report.prompt_tokens = g.prompt;
        report.cached_tokens = g.cached;
        report.completion_tokens = g.completion;
        report.cost_usd = g.spent;
    }
    seal_bundle(&mut plan.bundle);
    Ok(report)
}
