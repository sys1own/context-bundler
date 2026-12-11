//! Dev-mode MCP tools for `cbir.v2`: overview, unit reads, contract search, transactional deltas,
//! healing, dirty-cone preview, differential compile and sealing.
//!
//! Every mutating tool writes atomically and re-loads what it wrote; sealed documents are immutable here.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use context_ir::v2::{
    BundleMode, DevIrDocument, DevUnit, ErrorClass, PatchOp, PatchOverlay, apply_overlay, emit_dev,
    emit_unit_text, heal_text, parse_dev, v1_to_v2,
};
use context_ir::{IrPackage, bytes_blake3_0x01, dev_state_for, validate_bundle};

use crate::apply::{ApplyOptions, apply};
use crate::compile::map_package_err;
use crate::devmode::{apply_patch_to_package, heal_path, load_dev_for_edit, seal_ir};
use crate::error::{BuilderError, Result};
use crate::mcp::McpConfig;

pub const SCHEMA_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn schema(props: Value, required: &[&str]) -> Value {
    json!({
        "$schema": SCHEMA_2020_12,
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false
    })
}

/// Tool descriptors for `tools/list` (JSON Schema 2020-12 inputs).
pub fn dev_tools() -> Vec<Value> {
    vec![
        json!({"name": "get_ir_overview",
            "description": "Compact map of the IR: mode, repo, defaults, policies, invariants, modules with unit counts, topology, and the content digest to pass as expected_digest on edits.",
            "inputSchema": schema(json!({"include_units": {"type": "boolean", "description": "List unit names per module."}}), &[])}),
        json!({"name": "read_ir_unit",
            "description": "Canonical cbir.v2 text of one unit plus its direct callees and callers.",
            "inputSchema": schema(json!({
                "module": {"type": "string", "description": "Module path, e.g. src/lib.rs (a unique path suffix also works)."},
                "name": {"type": "string", "description": "Qualified unit name, e.g. Parser::parse."}}), &["module", "name"])}),
        json!({"name": "search_ir_contracts",
            "description": "Case-insensitive search over unit names, signatures, pre/post/inv/errs lines, intents, policies, invariants and topology edges.",
            "inputSchema": schema(json!({
                "query": {"type": "string", "minLength": 1},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200}}), &["query"])}),
        json!({"name": "apply_ir_delta",
            "description": "Apply an @patch overlay (@add/@edit/@remove/@rename/@intent) to the dev IR transactionally. Strict unless heal=true; sealed IRs and security findings are refused.",
            "inputSchema": schema(json!({
                "patch": {"type": "string", "description": "Patch text; LLM noise is accepted when heal=true."},
                "heal": {"type": "boolean"},
                "dry_run": {"type": "boolean"},
                "expected_digest": {"type": "string", "description": "Optimistic lock from get_ir_overview."}}), &["patch"])}),
        json!({"name": "add_ir_unit",
            "description": "Add one or more units (@fn, @verbatim, @type, ...) to a module of the dev IR; the module is created when missing.",
            "inputSchema": schema(json!({
                "module": {"type": "string"},
                "unit": {"type": "string", "description": "cbir.v2 unit text, e.g. '@fn add(a: i32, b: i32) -> i32\\n  do: return a + b'."},
                "expected_digest": {"type": "string"}}), &["module", "unit"])}),
        json!({"name": "set_ir_policy",
            "description": "Add, replace or remove a @policy rule (policies reach every synthesis prompt).",
            "inputSchema": schema(json!({
                "category": {"type": "string", "minLength": 1},
                "rule": {"type": "string"},
                "action": {"type": "string", "enum": ["add", "replace", "remove"]},
                "expected_digest": {"type": "string"}}), &["category"])}),
        json!({"name": "heal_and_validate_ir",
            "description": "Tolerantly repair cbir.v2 text (or the IR on disk when text is omitted) and report recovery diagnostics and validator findings.",
            "inputSchema": schema(json!({
                "text": {"type": "string"},
                "write": {"type": "boolean", "description": "Rewrite the IR file with the canonical form (only when text is omitted)."}}), &[])}),
        json!({"name": "preview_dirty_cone",
            "description": "Zero-LLM reconciliation of the IR against its baseline: dirty units, forward cone, renames, projected LLM units.",
            "inputSchema": schema(json!({}), &[])}),
        json!({"name": "compile_dev",
            "description": "Differential compile of the dirty cone into out (Gates 1-5). dry_run (default true) only reports.",
            "inputSchema": schema(json!({
                "out": {"type": "string"},
                "dry_run": {"type": "boolean"},
                "patch": {"type": "string", "description": "Optional @patch text applied before reconciliation."},
                "heal": {"type": "boolean"}}), &[])}),
        json!({"name": "seal_ir_package",
            "description": "Seal the dev IR into out (.cbir.md, directory or .cbir.zip): records every commitment in .cbir-state and sets mode=sealed.",
            "inputSchema": schema(json!({
                "out": {"type": "string"},
                "oracle": {"type": "string"},
                "base": {"type": "string"}}), &["out"])}),
    ]
}

pub fn is_dev_tool(name: &str) -> bool {
    matches!(
        name,
        "get_ir_overview"
            | "read_ir_unit"
            | "search_ir_contracts"
            | "apply_ir_delta"
            | "add_ir_unit"
            | "set_ir_policy"
            | "heal_and_validate_ir"
            | "preview_dirty_cone"
            | "compile_dev"
            | "seal_ir_package"
    )
}

fn bad(msg: impl Into<String>) -> BuilderError {
    BuilderError::IrValidationFailed(msg.into())
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args[key]
        .as_str()
        .ok_or_else(|| bad(format!("`{key}` is required (string)")))
}

/// Document of the configured IR (v1 bundles are shown through the bridge, read-only).
fn read_doc(cfg: &McpConfig) -> Result<(DevIrDocument, bool)> {
    let pkg = load_dev_for_edit(&cfg.ir, true)?;
    Ok(match pkg.dev {
        Some(d) => (d.doc, true),
        None => (v1_to_v2(&pkg.bundle), false),
    })
}

fn digest_of(doc: &DevIrDocument) -> String {
    bytes_blake3_0x01(emit_dev(doc).as_bytes())
}

fn require_dev(cfg: &McpConfig) -> Result<IrPackage> {
    let pkg = load_dev_for_edit(&cfg.ir, true)?;
    match pkg.dev.as_deref() {
        None => Err(bad(
            "this tool edits a cbir.v2 IR; the configured IR is cbir.v1 (create one with `pack-ir --dev`)",
        )),
        Some(d) if d.doc.mode == BundleMode::Sealed => Err(BuilderError::OracleOrLockViolation {
            what: "the IR is sealed (immutable); edit a mode=dev document".to_owned(),
        }),
        Some(_) => Ok(pkg),
    }
}

fn check_digest(doc: &DevIrDocument, args: &Value) -> Result<()> {
    if let Some(exp) = args["expected_digest"].as_str() {
        let now = digest_of(doc);
        if exp != now {
            return Err(BuilderError::DriftOrStale(format!(
                "optimistic lock failed: the IR is now at {now} but the edit was based on {exp}"
            )));
        }
    }
    Ok(())
}

fn read_bytes(embedded: &Option<Vec<u8>>, path: &Option<PathBuf>) -> Result<Option<Vec<u8>>> {
    Ok(match (embedded, path) {
        (Some(b), _) => Some(b.clone()),
        (None, Some(p)) => Some(std::fs::read(p)?),
        _ => None,
    })
}

/// Write `doc` back where the package came from, then re-load it fail-closed.
fn save(cfg: &McpConfig, pkg: &IrPackage, doc: &DevIrDocument) -> Result<String> {
    let prev_base = pkg
        .dev
        .as_deref()
        .and_then(|d| d.state.as_ref())
        .and_then(|s| s.base_blake3.clone());
    let state = dev_state_for(doc, prev_base);
    let oracle = read_bytes(&pkg.embedded_oracle, &pkg.oracle_path)?;
    let base = read_bytes(&pkg.embedded_base, &pkg.base_path)?;
    let target: PathBuf = match &pkg.source {
        context_ir::IrSourceKind::SingleFile(p) | context_ir::IrSourceKind::ZipArchive(p) => {
            p.clone()
        }
        context_ir::IrSourceKind::ShardedDir { dir, .. }
        | context_ir::IrSourceKind::UnpackedSingleDir { dir, .. } => dir.clone(),
    };
    IrPackage::write_dev_auto(
        doc,
        Some(&state),
        &target,
        pkg.layout,
        oracle.as_deref(),
        base.as_deref(),
    )
    .map_err(map_package_err)?;
    load_dev_for_edit(&cfg.ir, true)?;
    Ok(digest_of(doc))
}

fn diag_json(d: &context_ir::v2::RecoveryDiagnostic) -> Value {
    json!({"tier": d.tier, "class": format!("{:?}", d.class), "code": d.code, "line": d.line,
           "message": d.message, "action": d.action})
}

fn find_module_idx(doc: &DevIrDocument, path: &str) -> Option<usize> {
    if let Some(i) = doc.modules.iter().position(|m| m.path == path) {
        return Some(i);
    }
    let hits: Vec<usize> = doc
        .modules
        .iter()
        .enumerate()
        .filter(|(_, m)| m.path.ends_with(&format!("/{path}")))
        .map(|(i, _)| i)
        .collect();
    (hits.len() == 1).then(|| hits[0])
}

fn find_unit_idx(m: &context_ir::v2::DevModule, name: &str) -> Option<usize> {
    if let Some(i) = m.units.iter().position(|u| u.name() == name) {
        return Some(i);
    }
    let hits: Vec<usize> = m
        .units
        .iter()
        .enumerate()
        .filter(|(_, u)| u.name().rsplit([':', '.']).next() == Some(name))
        .map(|(i, _)| i)
        .collect();
    (hits.len() == 1).then(|| hits[0])
}

// ------------------------------------------------------------------------------------------------ tools

fn tool_overview(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let (doc, is_v2) = read_doc(cfg)?;
    let include = args["include_units"].as_bool().unwrap_or(false);
    let modules: Vec<Value> = doc
        .modules
        .iter()
        .map(|m| {
            let mut v = json!({"path": m.path, "layer": m.layer, "units": m.units.len(), "types": m.types.len()});
            if include {
                v["unit_names"] = json!(m.units.iter().map(|u| u.name().to_owned()).collect::<Vec<_>>());
            }
            v
        })
        .collect();
    Ok(json!({
        "format": if is_v2 { "cbir.v2" } else { "cbir.v1 (read-only view)" },
        "mode": doc.mode.as_str(),
        "repo": doc.repo,
        "digest": digest_of(&doc),
        "defaults": doc.defaults.entries(),
        "policies": doc.policies.iter().map(|p| json!({"category": p.category, "rule": p.rule})).collect::<Vec<_>>(),
        "invariants": doc.invariants.iter().map(|i| json!({"id": i.id, "text": i.text})).collect::<Vec<_>>(),
        "glossary_terms": doc.glossary.0.len(),
        "profiles": doc.profiles.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
        "topology_edges": doc.topology.len(),
        "units_total": doc.unit_count(),
        "modules": modules,
    }))
}

fn callers_of(doc: &DevIrDocument, module: &str, name: &str) -> Vec<String> {
    let qualified = format!("{module}::{name}");
    let mut out = Vec::new();
    for m in &doc.modules {
        for u in &m.units {
            if let DevUnit::Fn(f) = u {
                if f.calls
                    .iter()
                    .any(|c| *c == qualified || (m.path == module && c == name))
                {
                    out.push(format!("{}::{}", m.path, f.name));
                }
            }
        }
    }
    out
}

fn tool_read_unit(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let module = req_str(args, "module")?;
    let name = req_str(args, "name")?;
    let (doc, _) = read_doc(cfg)?;
    let mi = find_module_idx(&doc, module).ok_or_else(|| bad(format!("no module `{module}`")))?;
    let m = &doc.modules[mi];
    let ui =
        find_unit_idx(m, name).ok_or_else(|| bad(format!("no unit `{name}` in `{}`", m.path)))?;
    let u = &m.units[ui];
    let calls: Vec<String> = match u {
        DevUnit::Fn(f) => f.calls.clone(),
        _ => Vec::new(),
    };
    Ok(json!({
        "module": m.path,
        "name": u.name(),
        "text": emit_unit_text(u),
        "calls": calls,
        "called_by": callers_of(&doc, &m.path, u.name()),
    }))
}

fn tool_search(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let q = req_str(args, "query")?.to_lowercase();
    let limit = args["limit"].as_u64().unwrap_or(50).clamp(1, 200) as usize;
    let (doc, _) = read_doc(cfg)?;
    let mut hits: Vec<Value> = Vec::new();
    let push = |hits: &mut Vec<Value>, v: Value| {
        if hits.len() < limit {
            hits.push(v);
        }
    };
    for p in &doc.policies {
        if format!("{} {}", p.category, p.rule)
            .to_lowercase()
            .contains(&q)
        {
            push(
                &mut hits,
                json!({"kind": "policy", "category": p.category, "rule": p.rule}),
            );
        }
    }
    for i in &doc.invariants {
        if i.text.to_lowercase().contains(&q) {
            push(
                &mut hits,
                json!({"kind": "invariant", "id": i.id, "text": i.text}),
            );
        }
    }
    for m in &doc.modules {
        for u in &m.units {
            if let DevUnit::Fn(f) = u {
                let fields: [(&str, Vec<&String>); 5] = [
                    ("pre", f.pre.iter().collect()),
                    ("post", f.post.iter().collect()),
                    ("inv", f.inv.iter().collect()),
                    ("errs", f.errs.iter().collect()),
                    ("intent", f.intent.iter().collect()),
                ];
                if f.name.to_lowercase().contains(&q) {
                    push(
                        &mut hits,
                        json!({"kind": "unit", "module": m.path, "name": f.name}),
                    );
                }
                for (key, vals) in fields {
                    for v in vals {
                        if v.to_lowercase().contains(&q) {
                            push(
                                &mut hits,
                                json!({"kind": key, "module": m.path, "name": f.name, "text": v}),
                            );
                        }
                    }
                }
            } else if u.name().to_lowercase().contains(&q) {
                push(
                    &mut hits,
                    json!({"kind": u.kind_word(), "module": m.path, "name": u.name()}),
                );
            }
        }
    }
    for e in &doc.topology {
        let s = serde_json::to_string(e).unwrap_or_default();
        if s.to_lowercase().contains(&q) {
            push(
                &mut hits,
                json!({"kind": "topology", "edge": serde_json::to_value(e)?}),
            );
        }
    }
    Ok(json!({"query": q, "matches": hits}))
}

fn commit(cfg: &McpConfig, pkg: &IrPackage, doc: &DevIrDocument, dry: bool) -> Result<Value> {
    // the edited document must still bridge cleanly
    let out = context_ir::v2::to_bundle(
        doc,
        &context_ir::v2::ToBundleOptions {
            state: None,
            baseline: None,
        },
    );
    let failed: Vec<String> = out
        .diagnostics
        .iter()
        .filter(|d| d.class == ErrorClass::FailClosed)
        .map(|d| d.to_string())
        .collect();
    if !failed.is_empty() {
        return Err(bad(format!(
            "edit refused (fail-closed): {}",
            failed.join("; ")
        )));
    }
    let notes: Vec<Value> = out.diagnostics.iter().map(diag_json).collect();
    if dry {
        return Ok(
            json!({"written": false, "digest": digest_of(doc), "bridge_diagnostics": notes}),
        );
    }
    let digest = save(cfg, pkg, doc)?;
    Ok(json!({"written": true, "digest": digest, "bridge_diagnostics": notes}))
}

fn tool_apply_delta(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let patch = req_str(args, "patch")?;
    let heal = args["heal"].as_bool().unwrap_or(false);
    let dry = args["dry_run"].as_bool().unwrap_or(false);
    let mut pkg = require_dev(cfg)?;
    check_digest(&pkg.dev.as_deref().expect("dev").doc, args)?;
    let (outcome, report) = apply_patch_to_package(&mut pkg, patch, heal)?;
    let doc = pkg.dev.as_deref().expect("dev").doc.clone();
    let mut res = commit(cfg, &pkg, &doc, dry)?;
    res["applied"] = json!(outcome.applied);
    res["skipped"] = json!(outcome.skipped);
    res["recovery"] = json!({
        "tier": report.tier,
        "diagnostics": report.diagnostics.iter().map(diag_json).collect::<Vec<_>>(),
        "patch_diagnostics": outcome.diagnostics.iter().map(diag_json).collect::<Vec<_>>(),
    });
    Ok(res)
}

fn tool_add_unit(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let module = req_str(args, "module")?;
    let unit_text = req_str(args, "unit")?;
    let mut pkg = require_dev(cfg)?;
    let mut doc = pkg.dev.as_deref().expect("dev").doc.clone();
    check_digest(&doc, args)?;
    // parse the unit(s) as members of a throw-away module so every parser heal applies
    let indented: String = unit_text
        .lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n");
    let wrapper = format!("#!cbir v2 mode=dev\n@mod {module}\n{indented}\n");
    let pr = parse_dev(&wrapper);
    if pr.report.fail_closed {
        return Err(bad(format!(
            "unit refused (fail-closed): {}",
            pr.report
                .diagnostics
                .iter()
                .filter(|d| d.class == ErrorClass::FailClosed)
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    let units: Vec<DevUnit> = pr
        .doc
        .modules
        .iter()
        .flat_map(|m| m.units.iter().cloned())
        .collect();
    if units.is_empty() {
        return Err(bad("no unit could be read from `unit`"));
    }
    let overlay = PatchOverlay {
        intent: None,
        ops: units
            .into_iter()
            .map(|u| PatchOp::Add {
                kind: u.kind_word().to_owned(),
                module: module.to_owned(),
                unit: u,
            })
            .collect(),
    };
    let r = apply_overlay(&mut doc, &overlay);
    let unresolved: Vec<String> = r
        .diagnostics
        .iter()
        .filter(|d| d.class != ErrorClass::AutoHealed)
        .map(|d| d.to_string())
        .collect();
    if !unresolved.is_empty() {
        return Err(bad(format!("unit not added: {}", unresolved.join("; "))));
    }
    if let Some(d) = pkg.dev.as_mut() {
        d.doc = doc.clone();
    }
    let mut res = commit(cfg, &pkg, &doc, false)?;
    res["added"] = json!(r.applied);
    Ok(res)
}

fn tool_set_policy(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let category = req_str(args, "category")?.trim().to_owned();
    let action = args["action"].as_str().unwrap_or("add");
    let pkg = require_dev(cfg)?;
    let mut doc = pkg.dev.as_deref().expect("dev").doc.clone();
    check_digest(&doc, args)?;
    match action {
        "remove" => {
            let before = doc.policies.len();
            match args["rule"].as_str() {
                Some(r) => doc
                    .policies
                    .retain(|p| !(p.category == category && p.rule == r)),
                None => doc.policies.retain(|p| p.category != category),
            }
            if doc.policies.len() == before {
                return Err(bad(format!("no policy `{category}` matched")));
            }
        }
        "add" | "replace" => {
            let rule = req_str(args, "rule")?.trim().to_owned();
            if rule.is_empty() {
                return Err(bad("`rule` must not be empty"));
            }
            if action == "replace" {
                doc.policies.retain(|p| p.category != category);
            }
            if !doc
                .policies
                .iter()
                .any(|p| p.category == category && p.rule == rule)
            {
                doc.policies
                    .push(context_ir::v2::IrPolicy { category, rule });
            }
        }
        other => return Err(bad(format!("unknown action `{other}`"))),
    }
    // a policy is a security-relevant text surface: run the same classification as the parser
    let reparsed = parse_dev(&emit_dev(&doc));
    if reparsed.report.fail_closed {
        return Err(bad("policy refused (fail-closed content)"));
    }
    commit(cfg, &pkg, &doc, false)
}

fn tool_heal(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let (text, from_disk) = match args["text"].as_str() {
        Some(t) => (t.to_owned(), false),
        None => (read_ir_text(&cfg.ir)?, true),
    };
    let h = heal_text(&text);
    let mut wrote = false;
    if from_disk && args["write"].as_bool().unwrap_or(false) {
        if h.report.fail_closed {
            return Err(bad("refusing to rewrite: fail-closed finding(s)"));
        }
        heal_path(&cfg.ir, true, false)?;
        wrote = true;
    }
    // validator findings of the recovered document
    let pr = parse_dev(&h.text);
    let bridged = context_ir::v2::to_bundle(&pr.doc, &context_ir::v2::ToBundleOptions::default());
    let mut b = bridged.bundle;
    context_ir::seal_bundle(&mut b);
    let vr = validate_bundle(&b);
    Ok(json!({
        "canonical": h.text,
        "changed": h.changed,
        "written": wrote,
        "fail_closed": h.report.fail_closed,
        "confirm_required": h.report.confirm_required,
        "recovery": {
            "tier": h.report.tier,
            "healed_nodes": h.report.healed_nodes,
            "diagnostics": h.report.diagnostics.iter().map(diag_json).collect::<Vec<_>>(),
            "diffs": h.report.diffs,
        },
        "bridge_diagnostics": bridged.diagnostics.iter().map(diag_json).collect::<Vec<_>>(),
        "validation": {
            "errors": vr.errors.iter().map(|e| json!({"code": e.code, "subject": e.subject, "message": e.message})).collect::<Vec<_>>(),
            "warnings": vr.warnings.len(),
        },
    }))
}

fn read_ir_text(path: &Path) -> Result<String> {
    match IrPackage::detect_source(path).map_err(map_package_err)? {
        context_ir::IrSourceKind::SingleFile(p) => Ok(std::fs::read_to_string(p)?),
        context_ir::IrSourceKind::UnpackedSingleDir { bundle_path, .. } => {
            Ok(std::fs::read_to_string(bundle_path)?)
        }
        _ => Err(bad(
            "pass `text` for sharded or zipped IRs (they are not a single text file)",
        )),
    }
}

async fn run_apply(cfg: &McpConfig, args: &Value, dry: bool) -> Result<Value> {
    let out = args["out"].as_str().map(PathBuf::from).unwrap_or_else(|| {
        let anchor = cfg.base.as_deref().unwrap_or(&cfg.ir);
        anchor.with_file_name(format!(
            "{}-patched",
            anchor.file_name().and_then(|s| s.to_str()).unwrap_or("out")
        ))
    });
    let patch_file = match args["patch"].as_str() {
        Some(text) => {
            let p = std::env::temp_dir().join(format!(
                "cbir-mcp-patch-{}-{}.cbir.patch",
                std::process::id(),
                bytes_blake3_0x01(text.as_bytes())
            ));
            std::fs::write(&p, text)?;
            Some(p)
        }
        None => None,
    };
    let r = apply(ApplyOptions {
        ir: cfg.ir.clone(),
        base: cfg.base.clone(),
        out,
        sandbox: Some(cfg.sandbox),
        allow_host_exec: cfg.allow_host_exec,
        dry_run: dry,
        force: true,
        llm: cfg.llm.clone(),
        patch: patch_file.clone(),
        heal: args["heal"].as_bool().unwrap_or(false),
        ..Default::default()
    })
    .await;
    if let Some(p) = patch_file {
        let _ = std::fs::remove_file(p);
    }
    let r = r?;
    let mut v =
        json!({"dry_run": dry, "report": serde_json::to_value(&r.report)?, "warnings": r.warnings});
    if let Some(rc) = &r.reconcile {
        v["reconcile"] = json!({"untouched": rc.untouched, "dirty": rc.dirty, "added": rc.added,
            "removed": rc.removed, "renamed": rc.renamed.iter().map(|(a, b)| json!({"from": a, "to": b})).collect::<Vec<_>>()});
    }
    if let Some(c) = &r.certificate {
        v["certificate_blake3"] = json!(c.certificate_blake3);
        v["untouched_byte_identity"] = json!(r.untouched_byte_identity);
    }
    Ok(v)
}

fn tool_seal(cfg: &McpConfig, args: &Value) -> Result<Value> {
    let out = PathBuf::from(req_str(args, "out")?);
    let oracle = args["oracle"].as_str().map(PathBuf::from);
    let base = args["base"]
        .as_str()
        .map(PathBuf::from)
        .or_else(|| cfg.base.clone());
    let s = seal_ir(&cfg.ir, &out, oracle.as_deref(), base.as_deref())?;
    Ok(json!({"out": s.out.display().to_string(), "units": s.units,
              "bundle_root": s.bundle_root, "oracle_lock": s.oracle_lock}))
}

/// Dispatch one dev tool. Errors carry the builder exit code like every other tool.
pub async fn call_dev_tool(cfg: &McpConfig, name: &str, args: &Value) -> Result<Value> {
    match name {
        "get_ir_overview" => tool_overview(cfg, args),
        "read_ir_unit" => tool_read_unit(cfg, args),
        "search_ir_contracts" => tool_search(cfg, args),
        "apply_ir_delta" => tool_apply_delta(cfg, args),
        "add_ir_unit" => tool_add_unit(cfg, args),
        "set_ir_policy" => tool_set_policy(cfg, args),
        "heal_and_validate_ir" => tool_heal(cfg, args),
        "preview_dirty_cone" => run_apply(cfg, &json!({}), true).await,
        "compile_dev" => {
            let dry = args["dry_run"].as_bool().unwrap_or(true);
            run_apply(cfg, args, dry).await
        }
        "seal_ir_package" => tool_seal(cfg, args),
        other => Err(bad(format!("unknown tool `{other}`"))),
    }
}
