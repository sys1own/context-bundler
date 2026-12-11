//! Shared offline fixtures: a tiny Rust project, a no-LLM `pack-ir` helper and a scriptable mock LLM server.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use context_builder_core::compile::{LlmSettings, load_ir};
use context_builder_core::sandbox::SandboxMode;
use context_builder_core::splice::body_text_of;
use context_builder_core::synth::{ModelCfg, ModelRouter};
use context_bundler_core::llm::providers::{ProviderKind, build_provider};
use context_bundler_core::pack_ir::PackIrOptions;
use context_bundler_core::pack_ir::distill::EncoderConfig;
use context_bundler_core::pack_ir::driver::{LayoutChoice, PackIrRun, run_pack_ir};
use context_ir::schema::CbirUnitItem;
use wiremock::{Request, Respond, ResponseTemplate};

pub const NUM_RS: &str = r#"//! Small numeric helpers.

pub const LIMIT: i32 = 1000;

/// Saturating add bounded by +/- LIMIT.
pub fn clamp_add(a: i32, b: i32) -> i32 {
    let sum = a.saturating_add(b);
    if sum > LIMIT {
        return LIMIT;
    }
    if sum < -LIMIT {
        return -LIMIT;
    }
    sum
}

pub fn mean(values: &[i32]) -> Option<i32> {
    if values.is_empty() {
        return None;
    }
    let mut total: i64 = 0;
    for v in values {
        total += *v as i64;
    }
    Some((total / values.len() as i64) as i32)
}

pub fn spread(values: &[i32]) -> Option<i32> {
    let first = *values.first()?;
    let mut lo = first;
    let mut hi = first;
    for v in values {
        if *v < lo {
            lo = *v;
        }
        if *v > hi {
            hi = *v;
        }
    }
    Some(hi - lo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_saturates_both_ways() {
        assert_eq!(clamp_add(900, 900), LIMIT);
        assert_eq!(clamp_add(-900, -900), -LIMIT);
        assert_eq!(clamp_add(2, 3), 5);
    }

    #[test]
    fn mean_and_spread() {
        assert_eq!(mean(&[]), None);
        assert_eq!(mean(&[2, 4, 9]), Some(5));
        assert_eq!(spread(&[3, 9, -1]), Some(10));
        assert_eq!(spread(&[]), None);
    }
}
"#;

pub const STATS_RS: &str = r#"use crate::num::{clamp_add, mean, spread};

pub fn summarize(values: &[i32]) -> String {
    let m = mean(values);
    let s = spread(values);
    let mut acc = 0;
    for v in values {
        acc = clamp_add(acc, *v);
    }
    match (m, s) {
        (Some(m), Some(s)) => format!("mean={} spread={} clamped_sum={}", m, s, acc),
        _ => "empty".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_formats() {
        assert_eq!(summarize(&[]), "empty");
        assert_eq!(summarize(&[1, 2, 3]), "mean=2 spread=2 clamped_sum=6");
    }
}
"#;

pub const LIB_RS: &str = "pub mod num;\npub mod stats;\n";
pub const MAIN_RS: &str = "use tiny::stats::summarize;\n\nfn main() {\n    println!(\"{}\", summarize(&[4, 8, 15]));\n}\n";
pub const CARGO_TOML: &str = "[package]\nname = \"tiny\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n\n[[bin]]\nname = \"tiny\"\npath = \"src/main.rs\"\n";

pub fn write_tiny(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("Cargo.toml"), CARGO_TOML).unwrap();
    std::fs::write(root.join("src/lib.rs"), LIB_RS).unwrap();
    std::fs::write(root.join("src/main.rs"), MAIN_RS).unwrap();
    std::fs::write(root.join("src/num.rs"), NUM_RS).unwrap();
    std::fs::write(root.join("src/stats.rs"), STATS_RS).unwrap();
    std::fs::write(root.join(".gitignore"), "target/\n").unwrap();
}

pub struct Packed {
    pub ir: PathBuf,
    pub base: PathBuf,
    pub oracle: PathBuf,
}

/// Zero-LLM `pack-ir` with sidecars into `out_dir`.
pub async fn pack(repo: &Path, out_dir: &Path) -> Packed {
    std::fs::create_dir_all(out_dir).unwrap();
    let packed = Packed {
        ir: out_dir.join("p.cbir.md"),
        base: out_dir.join("p.cbir-base"),
        oracle: out_dir.join("p.cbir.oracle"),
    };
    let run = PackIrRun {
        opts: PackIrOptions {
            target_path: repo.to_path_buf(),
            cache_dir: Some(out_dir.join("cache")),
            ..Default::default()
        },
        out: packed.ir.clone(),
        layout: LayoutChoice::Single,
        with_base: Some(packed.base.clone()),
        oracle_out: Some(packed.oracle.clone()),
        embed_base: false,
        embed_oracle: false,
        shard_threshold_tokens: None,
        no_llm: true,
        dry_run: false,
        provider: None,
        model_id: "none".into(),
        encoder: EncoderConfig::for_provider(ProviderKind::Custom, 1.0, 2),
        dev: None,
        blu_cache_path: Some(out_dir.join("blu.redb")),
    };
    run_pack_ir(run).await.expect("pack-ir");
    packed
}

/// uid -> original body (statements, dedented) for every BLU, taken from the original sources.
pub fn original_bodies(ir: &Path, repo: &Path) -> HashMap<String, String> {
    let b = load_ir(ir).unwrap();
    let mut out = HashMap::new();
    for m in &b.modules {
        let src = std::fs::read_to_string(repo.join(&m.rel_path)).unwrap();
        for u in &m.units {
            if let CbirUnitItem::Blu(blu) = u {
                let q = context_ir::qualname_of(&blu.symbol);
                let body = body_text_of(&m.language, &src, q).expect("baseline body");
                out.insert(blu.uid.0.clone(), body);
            }
        }
    }
    out
}

#[derive(Default)]
pub struct Script {
    /// uid -> body returned instead of the original on every call.
    pub always: HashMap<String, String>,
    /// uid -> body returned only the first time the uid is requested.
    pub first_only: Mutex<HashMap<String, String>>,
    /// repair responses additionally patch this (uid, body), used to probe the immutability lock.
    pub repair_extra: Option<(String, String)>,
    /// uid -> bodies returned on its 1st, 2nd, ... request (synthesis or repair); later requests get the original.
    pub sequence: Mutex<HashMap<String, Vec<String>>>,
}

pub struct MockLlm {
    pub bodies: HashMap<String, String>,
    pub script: Script,
    pub calls: Arc<AtomicUsize>,
    pub prompts: Arc<Mutex<Vec<String>>>,
    pub systems: Arc<Mutex<Vec<String>>>,
    pub usage_prompt_tokens: u32,
}

impl MockLlm {
    pub fn new(bodies: HashMap<String, String>, script: Script) -> Self {
        Self {
            bodies,
            script,
            calls: Arc::new(AtomicUsize::new(0)),
            prompts: Arc::new(Mutex::new(vec![])),
            systems: Arc::new(Mutex::new(vec![])),
            usage_prompt_tokens: 1000,
        }
    }
}

impl Respond for MockLlm {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let v: serde_json::Value = serde_json::from_slice(&req.body).expect("json body");
        let prompt: String = v["messages"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|m| m["content"].as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        self.prompts.lock().unwrap().push(prompt.clone());
        if let Some(s) = v["messages"]
            .as_array()
            .and_then(|a| a.iter().find(|m| m["role"] == "system"))
            .and_then(|m| m["content"].as_str())
        {
            self.systems.lock().unwrap().push(s.to_owned());
        }
        let module = prompt
            .lines()
            .find_map(|l| l.strip_prefix("MODULE: "))
            .and_then(|l| l.split(' ').next())
            .unwrap_or("")
            .to_owned();
        let is_repair = prompt.contains("REPAIR TASK");
        let uid_re = regex::Regex::new(r#""uid": "(u_[0-9a-f]{10})""#).unwrap();
        let mut uids: Vec<String> = if is_repair {
            let cand = prompt
                .lines()
                .find_map(|l| l.strip_prefix("CANDIDATE UNITS: "))
                .unwrap_or("");
            cand.split(", ")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        } else {
            uid_re
                .captures_iter(&prompt)
                .map(|c| c[1].to_owned())
                .collect()
        };
        uids.dedup();
        let mut units = Vec::new();
        for uid in &uids {
            let mut body = self.bodies.get(uid).cloned().unwrap_or_default();
            if let Some(b) = self.script.always.get(uid) {
                body = b.clone();
            }
            if !is_repair {
                if let Some(b) = self.script.first_only.lock().unwrap().remove(uid) {
                    body = b;
                }
            }
            if let Some(seq) = self.script.sequence.lock().unwrap().get_mut(uid) {
                if !seq.is_empty() {
                    body = seq.remove(0);
                }
            }
            units.push(serde_json::json!({"uid": uid, "body_code": body}));
        }
        if is_repair {
            if let Some((u, b)) = &self.script.repair_extra {
                units.push(serde_json::json!({"uid": u, "body_code": b}));
            }
        }
        let content =
            serde_json::json!({"module_path": module, "extra_std_imports": [], "units": units})
                .to_string();
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": self.usage_prompt_tokens, "completion_tokens": 200}
        }))
    }
}

pub fn llm_for(base_url: &str, cap: f64, rate_in: f64, rate_out: f64) -> LlmSettings {
    let p = build_provider(
        "custom",
        Some("mock".into()),
        Some(base_url.to_owned()),
        None,
        Some("test-key"),
        None,
        30,
    )
    .unwrap();
    let cfg = ModelCfg {
        provider: p,
        in_rate_per_1m: rate_in,
        out_rate_per_1m: rate_out,
    };
    LlmSettings {
        router: ModelRouter {
            compiler: cfg.clone(),
            repair: cfg,
        },
        max_cost_usd: cap,
        max_concurrency: 2,
        max_repairs: 3,
        compiler_model: "mock".into(),
    }
}

pub fn sandbox() -> Option<SandboxMode> {
    Some(SandboxMode::Auto)
}

pub fn tree(root: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    context_builder_core::workspace::read_tree(root)
}

pub fn uids_by_symbol(ir: &Path) -> HashMap<String, String> {
    let b = load_ir(ir).unwrap();
    b.modules
        .iter()
        .flat_map(|m| {
            m.units.iter().map(|u| {
                (
                    context_ir::qualname_of(u.symbol()).to_owned(),
                    u.uid().0.clone(),
                )
            })
        })
        .collect()
}

pub fn _unused(_: HashSet<()>) {}

/// A two-extra-crate Cargo workspace shaped like a real multi-crate project: a root package that depends on one
/// member only (so a bare `cargo test` never runs the others), a leaf crate and an audit crate whose first module
/// starts with an inner doc comment, a `use` of the leaf crate, an enum, an `impl` with constants and several
/// function bodies. `audit_all` is the first synthesized unit of the first module, exactly the position that used
/// to receive the blame for every unattributable failure.
pub fn write_workspace(root: &Path) {
    let w = |rel: &str, text: &str| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    w(
        "Cargo.toml",
        "[package]\nname = \"ws\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[lib]\npath = \"src/lib.rs\"\n\n[dependencies]\n\n[dev-dependencies]\nws-leaf = { path = \"crates/leaf\" }\n\n[workspace]\nresolver = \"2\"\nmembers = [\"crates/leaf\", \"crates/audit\"]\n",
    );
    w(
        "src/lib.rs",
        "pub fn root_marker() -> u32 {\n    7\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn marker_is_seven() {\n        assert_eq!(super::root_marker(), 7);\n    }\n}\n",
    );
    w(
        "crates/leaf/Cargo.toml",
        "[package]\nname = \"ws-leaf\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    w(
        "crates/leaf/src/lib.rs",
        "pub fn double_checked(x: i32) -> Option<i32> {\n    let mut acc = x;\n    if acc > 1_000_000 {\n        return None;\n    }\n    acc = acc.checked_mul(2)?;\n    if acc < -1_000_000 {\n        return None;\n    }\n    Some(acc)\n}\n\n#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn doubles() {\n        assert_eq!(double_checked(4), Some(8));\n    }\n\n    #[test]\n    fn rejects_large() {\n        assert_eq!(double_checked(2_000_000), None);\n    }\n}\n",
    );
    w(
        "crates/audit/Cargo.toml",
        "[package]\nname = \"ws-audit\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nws-leaf = { path = \"../leaf\" }\n",
    );
    w("crates/audit/src/lib.rs", "pub mod gates;\n");
    w(
        "crates/audit/src/gates.rs",
        r#"//! Audit gates over a telemetry value.
//! Crate: crates/audit

use ws_leaf::double_checked;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Status {
    Passed,
    Failed { value: i32, threshold: i32 },
}

pub struct Matrix;

impl Matrix {
    pub const LOW: i32 = 10;
    pub const HIGH: i32 = 1000;

    pub fn audit_all(d: i32) -> [Status; 3] {
        let first = Self::gate_low(d);
        let second = Self::gate_high(d);
        let third = Self::gate_double(d);
        let mut out = [Status::Passed; 3];
        out[0] = first;
        out[1] = second;
        out[2] = third;
        out
    }

    pub fn gate_low(d: i32) -> Status {
        let value = d.abs();
        let mut margin = value - Self::LOW;
        if margin < 0 {
            margin = -margin;
        }
        let tolerance = Self::LOW / 4;
        if value >= Self::LOW && margin >= 0 {
            return Status::Passed;
        }
        if margin <= tolerance && value > 0 {
            return Status::Failed { value, threshold: Self::LOW };
        }
        let threshold = Self::LOW;
        Status::Failed { value, threshold }
    }

    pub fn gate_high(d: i32) -> Status {
        let value = d.abs();
        let mut margin = Self::HIGH - value;
        if margin < 0 {
            margin = -margin;
        }
        let tolerance = Self::HIGH / 4;
        if value <= Self::HIGH && margin >= 0 {
            return Status::Passed;
        }
        if margin <= tolerance && value > 0 {
            return Status::Failed { value, threshold: Self::HIGH };
        }
        let threshold = Self::HIGH;
        Status::Failed { value, threshold }
    }

    pub fn gate_double(d: i32) -> Status {
        let doubled = double_checked(d);
        let floor = Self::LOW;
        let ceiling = Self::HIGH;
        match doubled {
            Some(v) if v >= floor && v <= ceiling * 2 => Status::Passed,
            Some(v) if v < floor => Status::Failed { value: v, threshold: floor },
            Some(v) => Status::Failed { value: v, threshold: ceiling },
            None => Status::Failed { value: d, threshold: ceiling },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_gate() {
        assert_eq!(Matrix::gate_low(50), Status::Passed);
        assert_eq!(Matrix::gate_low(3), Status::Failed { value: 3, threshold: 10 });
    }

    #[test]
    fn high_gate_and_double() {
        assert_eq!(Matrix::gate_high(50), Status::Passed);
        assert_eq!(Matrix::gate_double(20), Status::Passed);
        assert_eq!(Matrix::audit_all(50)[0], Status::Passed);
    }
}
"#,
    );
    w(".gitignore", "target/\n");
}

/// Zero-LLM `pack-ir --dev` (hashless `cbir.v2`) into `out_dir`; `oracle_external` keeps the oracle in a sidecar.
pub async fn pack_dev(repo: &Path, out_dir: &Path, oracle_external: bool) -> Packed {
    std::fs::create_dir_all(out_dir).unwrap();
    let packed = Packed {
        ir: out_dir.join("d.cbir.md"),
        base: out_dir.join("d.cbir-base"),
        oracle: out_dir.join("d.cbir.oracle"),
    };
    let run = PackIrRun {
        opts: PackIrOptions {
            target_path: repo.to_path_buf(),
            cache_dir: Some(out_dir.join("cache")),
            ..Default::default()
        },
        out: packed.ir.clone(),
        layout: LayoutChoice::Single,
        with_base: Some(packed.base.clone()),
        oracle_out: oracle_external.then(|| packed.oracle.clone()),
        embed_base: false,
        embed_oracle: false,
        shard_threshold_tokens: None,
        no_llm: true,
        dry_run: false,
        provider: None,
        model_id: "none".into(),
        encoder: EncoderConfig::for_provider(ProviderKind::Custom, 1.0, 2),
        dev: Some(context_bundler_core::pack_ir::dev_mode::DevPackOptions::default()),
        blu_cache_path: Some(out_dir.join("blu.redb")),
    };
    run_pack_ir(run).await.expect("pack-ir --dev");
    packed
}

/// Replace the first line starting with `needle` after the line containing `anchor`.
pub fn edit_after(text: &str, anchor: &str, needle: &str, f: impl Fn(&str) -> String) -> String {
    let mut out = Vec::new();
    let mut armed = false;
    let mut done = false;
    for l in text.lines() {
        if !done && l.contains(anchor) {
            armed = true;
        }
        if armed && !done && l.trim_start().starts_with(needle) {
            out.push(f(l));
            done = true;
            continue;
        }
        out.push(l.to_owned());
    }
    assert!(done, "anchor `{anchor}` / `{needle}` not found");
    let mut s = out.join("\n");
    s.push('\n');
    s
}
