//! Newline-delimited JSON-RPC 2.0 stdio MCP server exposing four transactional IR-development tools.
//! stdout carries only JSON-RPC envelopes; every diagnostic goes to stderr.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde_json::{Value, json};

use context_ir::schema::*;
use context_ir::{
    IrLayout, IrPackage, IrSourceKind, PACKAGE_MANIFEST_NAME, emit_auto, emit_single, seal_bundle,
    write_atomic,
};

use crate::apply::{ApplyOptions, apply};
use crate::compile::{LlmSettings, VerifyOptions, load_ir, load_package, map_package_err, verify};
use crate::error::{BuilderError, Result};
use crate::sandbox::SandboxMode;

#[derive(Clone)]
pub struct McpConfig {
    pub ir: PathBuf,
    pub base: Option<PathBuf>,
    pub sandbox: SandboxMode,
    pub allow_host_exec: bool,
    pub max_cost_usd: f64,
    pub llm: Option<LlmSettings>,
}

const PATCHABLE_LISTS: &[&str] = &[
    "preconditions",
    "postconditions",
    "errors_panics",
    "state_mutations",
    "constants_used",
    "invariants",
];

fn legacy_tools() -> Value {
    json!([
        {"name": "read_ir_module", "description": "Read one IR module (units, BLU specs, module Merkle) by rel_path.",
         "inputSchema": {"type": "object", "properties": {"rel_path": {"type": "string"}}, "required": ["rel_path"]}},
        {"name": "patch_ir_module", "description": "Transactionally edit BLU specs of one module. Requires expected_merkle (optimistic lock); verbatim units, interfaces and the oracle are immutable here.",
         "inputSchema": {"type": "object", "properties": {"rel_path": {"type": "string"}, "expected_merkle": {"type": "string"},
            "patches": {"type": "array", "items": {"type": "object", "properties": {"uid": {"type": "string"}, "logic": {"type": "string"}}, "required": ["uid"]}}},
            "required": ["rel_path", "expected_merkle", "patches"]}},
        {"name": "compile_dirty_cone", "description": "Differential apply against the baseline: reports the dirty cone (dry_run=true, default) or regenerates it.",
         "inputSchema": {"type": "object", "properties": {"out": {"type": "string"}, "dry_run": {"type": "boolean"}}, "required": []}},
        {"name": "verify_roundtrip", "description": "Zero-LLM Gates 1-5 audit of a workspace against the IR.",
         "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "static_only": {"type": "boolean"}}, "required": ["target"]}}
    ])
}

fn tools() -> Value {
    let mut all: Vec<Value> = legacy_tools().as_array().cloned().unwrap_or_default();
    for t in &mut all {
        if let Some(s) = t.get_mut("inputSchema").and_then(Value::as_object_mut) {
            s.insert("$schema".to_owned(), json!(crate::mcp_dev::SCHEMA_2020_12));
            s.insert("additionalProperties".to_owned(), json!(false));
        }
    }
    all.extend(crate::mcp_dev::dev_tools());
    Value::Array(all)
}

fn write_ir_package(pkg: &IrPackage, b: &CbirBundle) -> Result<()> {
    match &pkg.source {
        IrSourceKind::ZipArchive(zip_path) => {
            IrPackage::write_zip(
                b,
                zip_path,
                pkg.layout,
                pkg.embedded_oracle.as_deref(),
                pkg.embedded_base.as_deref(),
            )
            .map_err(map_package_err)?;
            // Re-verify the written archive fail-closed.
            load_package(zip_path)?;
            Ok(())
        }
        IrSourceKind::ShardedDir { dir, .. } => {
            let oracle_file = pkg.manifest.as_ref().and_then(|m| m.oracle_file.clone());
            let base_file = pkg.manifest.as_ref().and_then(|m| m.base_file.clone());
            let base_blake3 = pkg.manifest.as_ref().and_then(|m| m.base_blake3.clone());
            IrPackage::write_sharded_dir(b, dir, oracle_file, base_file, base_blake3)
                .map_err(map_package_err)?;
            load_package(dir)?;
            Ok(())
        }
        IrSourceKind::UnpackedSingleDir { dir, bundle_path } => {
            let text = emit_single(b);
            write_atomic(bundle_path, text.as_bytes()).map_err(map_package_err)?;
            if let Some(mut m) = pkg.manifest.clone() {
                m.bundle_root_blake3 = b.header.bundle_root_blake3.clone();
                if m.oracle_lock_blake3.is_some() {
                    m.oracle_lock_blake3 = Some(b.oracle.oracle_lock_blake3.clone());
                }
                let raw = format!(
                    "{}\n",
                    toml::to_string(&m)
                        .map_err(|e| BuilderError::RuntimeIo(e.to_string()))?
                        .trim_end_matches('\n')
                );
                write_atomic(&dir.join(PACKAGE_MANIFEST_NAME), raw.as_bytes())
                    .map_err(map_package_err)?;
            }
            load_package(dir)?;
            Ok(())
        }
        IrSourceKind::SingleFile(path) => {
            let text = emit_single(b);
            let tmp = path.with_extension("cbir-tmp");
            std::fs::write(&tmp, &text)?;
            if let Err(e) = load_ir(&tmp) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            if let Err(e) = std::fs::rename(&tmp, path) {
                let _ = std::fs::remove_file(&tmp);
                return Err(e.into());
            }
            Ok(())
        }
    }
}

fn find_module<'a>(b: &'a CbirBundle, rel: &str) -> Option<&'a CbirModule> {
    b.modules.iter().find(|m| m.rel_path == rel)
}

fn tool_read(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let rel = args["rel_path"]
        .as_str()
        .ok_or_else(|| BuilderError::IrValidationFailed("rel_path is required".into()))?;
    let pkg = load_package(&cfg.ir)?;
    let mut b = pkg.bundle.clone();
    seal_bundle(&mut b);
    let m = find_module(&b, rel)
        .ok_or_else(|| BuilderError::IrValidationFailed(format!("no module `{rel}` in the IR")))?;
    Ok(
        json!({"rel_path": m.rel_path, "language": m.language, "kahn_layer": m.kahn_layer, "module_merkle": m.module_merkle_blake3,
              "units": serde_json::to_value(&m.units)?}),
    )
}

fn tool_patch(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let rel = args["rel_path"]
        .as_str()
        .ok_or_else(|| BuilderError::IrValidationFailed("rel_path is required".into()))?;
    let expected = args["expected_merkle"]
        .as_str()
        .ok_or_else(|| BuilderError::IrValidationFailed("expected_merkle is required".into()))?;
    let patches = args["patches"]
        .as_array()
        .ok_or_else(|| BuilderError::IrValidationFailed("patches must be an array".into()))?;
    let pkg = load_package(&cfg.ir)?;
    if pkg.dev.is_some() {
        return Err(BuilderError::IrValidationFailed(
            "this IR is cbir.v2: edit it with apply_ir_delta, add_ir_unit or set_ir_policy"
                .to_owned(),
        ));
    }
    let mut b = pkg.bundle.clone();
    seal_bundle(&mut b);
    let mi = b
        .modules
        .iter()
        .position(|m| m.rel_path == rel)
        .ok_or_else(|| BuilderError::IrValidationFailed(format!("no module `{rel}`")))?;
    if b.modules[mi].module_merkle_blake3 != expected {
        return Err(BuilderError::DriftOrStale(format!(
            "optimistic lock failed: module `{rel}` is now at {} but the patch was based on {expected}",
            b.modules[mi].module_merkle_blake3
        )));
    }
    for p in patches {
        let uid = p["uid"]
            .as_str()
            .ok_or_else(|| BuilderError::IrValidationFailed("each patch needs a uid".into()))?;
        let unit = b.modules[mi].units.iter_mut().find(|u| u.uid().0 == uid);
        let Some(CbirUnitItem::Blu(blu)) = unit else {
            return Err(BuilderError::OracleOrLockViolation {
                what: format!(
                    "`{uid}` is not a patchable BLU in `{rel}` (verbatim units are immutable)"
                ),
            });
        };
        let obj = p.as_object().cloned().unwrap_or_default();
        for (k, v) in obj {
            match k.as_str() {
                "uid" => {}
                "logic" => {
                    blu.logic = v
                        .as_str()
                        .ok_or_else(|| {
                            BuilderError::IrValidationFailed("logic must be a string".into())
                        })?
                        .to_owned()
                }
                k if PATCHABLE_LISTS.contains(&k) => {
                    let list: Vec<String> = serde_json::from_value(v)
                        .map_err(|e| BuilderError::IrValidationFailed(format!("{k}: {e}")))?;
                    match k {
                        "preconditions" => blu.preconditions = list,
                        "postconditions" => blu.postconditions = list,
                        "errors_panics" => blu.errors_panics = list,
                        "state_mutations" => blu.state_mutations = list,
                        "constants_used" => blu.constants_used = list,
                        _ => blu.invariants = list,
                    }
                }
                other => {
                    return Err(BuilderError::OracleOrLockViolation {
                        what: format!("field `{other}` is immutable through patch_ir_module"),
                    });
                }
            }
        }
    }
    seal_bundle(&mut b);
    let new_merkle = b.modules[mi].module_merkle_blake3.clone();
    write_ir_package(&pkg, &b)?;
    Ok(
        json!({"rel_path": rel, "module_merkle": new_merkle, "bundle_root": b.header.bundle_root_blake3}),
    )
}

async fn tool_compile(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let dry = args["dry_run"].as_bool().unwrap_or(true);
    let out = args["out"].as_str().map(PathBuf::from).unwrap_or_else(|| {
        let anchor = cfg.base.as_deref().unwrap_or(&cfg.ir);
        anchor.with_file_name(format!(
            "{}-patched",
            anchor.file_name().and_then(|s| s.to_str()).unwrap_or("out")
        ))
    });
    let r = apply(ApplyOptions {
        ir: cfg.ir.clone(),
        base: cfg.base.clone(),
        out,
        sandbox: Some(cfg.sandbox),
        allow_host_exec: cfg.allow_host_exec,
        dry_run: dry,
        force: true,
        llm: cfg.llm.clone(),
        ..Default::default()
    })
    .await?;
    let mut v =
        json!({"dry_run": dry, "report": serde_json::to_value(&r.report)?, "warnings": r.warnings});
    if let Some(c) = &r.certificate {
        v["certificate_blake3"] = json!(c.certificate_blake3);
        v["untouched_byte_identity"] = json!(r.untouched_byte_identity);
    }
    Ok(v)
}

fn tool_verify(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let target = args["target"]
        .as_str()
        .ok_or_else(|| BuilderError::IrValidationFailed("target is required".into()))?;
    let (cert, rep) = verify(&VerifyOptions {
        ir: cfg.ir.clone(),
        target: PathBuf::from(target),
        sandbox: Some(cfg.sandbox),
        allow_host_exec: cfg.allow_host_exec,
        static_only: args["static_only"].as_bool().unwrap_or(false),
        ..Default::default()
    })?;
    Ok(
        json!({"gate1_matched": rep.gate1.matched, "gate1_checked": rep.gate1.checked, "gate2_recalled": rep.gate2.recalled,
              "gate2_expected": rep.gate2.expected, "certificate_blake3": cert.certificate_blake3,
              "rtce": serde_json::to_value(&cert.rtce)?}),
    )
}

fn reply(out: &mut impl Write, v: &Value) {
    let _ = writeln!(out, "{v}");
    let _ = out.flush();
}

pub async fn run_stdio(cfg: McpConfig) -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let _ = (IrLayout::Single, emit_auto as fn(_, _, _, _) -> _);
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                reply(
                    &mut out,
                    &json!({"jsonrpc": "2.0", "id": Value::Null, "error": {"code": -32700, "message": format!("parse error: {e}")}}),
                );
                continue;
            }
        };
        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("");
        let Some(id) = id else {
            eprintln!("[context-builder mcp] notification `{method}` ignored");
            continue;
        };
        let result: std::result::Result<Value, (i64, String)> = match method {
            "initialize" => Ok(
                json!({"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                                       "serverInfo": {"name": "context-builder", "version": env!("CARGO_PKG_VERSION")}}),
            ),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools()})),
            "tools/call" => {
                let name = req["params"]["name"].as_str().unwrap_or("");
                let args = req["params"]["arguments"].clone();
                let r = match name {
                    "read_ir_module" => tool_read(&cfg, &args),
                    "patch_ir_module" => tool_patch(&cfg, &args),
                    "compile_dirty_cone" => tool_compile(&cfg, &args).await,
                    "verify_roundtrip" => tool_verify(&cfg, &args),
                    n if crate::mcp_dev::is_dev_tool(n) => {
                        crate::mcp_dev::call_dev_tool(&cfg, n, &args).await
                    }
                    other => Err(BuilderError::IrValidationFailed(format!(
                        "unknown tool `{other}`"
                    ))),
                };
                Ok(match r {
                    Ok(v) => {
                        json!({"content": [{"type": "text", "text": v.to_string()}], "isError": false})
                    }
                    Err(e) => {
                        json!({"content": [{"type": "text", "text": format!("exit {}: {e}", e.exit_code())}], "isError": true})
                    }
                })
            }
            other => Err((-32601, format!("method not found: {other}"))),
        };
        match result {
            Ok(r) => reply(&mut out, &json!({"jsonrpc": "2.0", "id": id, "result": r})),
            Err((c, m)) => reply(
                &mut out,
                &json!({"jsonrpc": "2.0", "id": id, "error": {"code": c, "message": m}}),
            ),
        }
    }
    Ok(())
}
