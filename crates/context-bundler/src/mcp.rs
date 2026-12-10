//! Zero-dependency newline-delimited JSON-RPC 2.0 stdio Model Context Protocol (MCP) server
//! (Part 2 §5).
//!
//! Strict stdout isolation: 100% of diagnostics and errors go to `stderr`; `stdout` emits
//! exclusively single-line JSON-RPC 2.0 envelopes terminated by `\n`.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use serde_json::{json, Value};

use context_bundler_core::error::Result;
use context_bundler_core::packer::render::OutputFormat;
use context_bundler_core::pipeline::{
    analyze_repository, bundle_from_snapshot, check_freshness, BundleOptions,
};

pub fn run_mcp_stdio(
    repo_path: PathBuf,
    cache_dir: Option<PathBuf>,
    local_cache: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let base_opts = BundleOptions {
        target_path: repo_path.clone(),
        cache_dir: cache_dir.clone(),
        local_cache,
        ..Default::default()
    };

    // Pre-warm analysis snapshot once; refresh on demand in tools if needed
    let (mut snapshot, mut cache) = analyze_repository(&base_opts)?;
    // Ensure a baseline manifest exists for check_context_freshness
    if cache.get_manifest("latest").is_none() {
        let _ = bundle_from_snapshot(&snapshot, &mut cache, &base_opts, None);
    }

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[context-bundler mcp] stdin read error: {e}");
                break;
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                write_json_line(&mut out, &err_resp)?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no `id` and expect no response
        if id.is_none() {
            continue;
        }
        let req_id = id.unwrap();

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "context-bundler",
                        "version": context_bundler_core::version()
                    }
                }
            }),
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": tool_definitions()
                }
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(tool_name, &args, &base_opts, &mut snapshot, &mut cache) {
                    Ok(text) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    }),
                    Err(msg) => json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{ "type": "text", "text": msg }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            }),
        };

        write_json_line(&mut out, &response)?;
    }

    Ok(())
}

fn write_json_line(out: &mut impl Write, val: &Value) -> Result<()> {
    let serialized = serde_json::to_string(val)?;
    writeln!(out, "{serialized}")?;
    out.flush()?;
    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_repo_map",
            "description": "Generate a token-budgeted MCKP structural context map for the repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "budget_tokens": { "type": "integer", "default": 24000 },
                    "focus": { "type": "array", "items": { "type": "string" } },
                    "format": { "type": "string", "enum": ["md", "xml", "json"], "default": "md" }
                }
            }
        },
        {
            "name": "who_calls",
            "description": "Find callers of a symbol_id up to bounded graph depth over the Code-HIN.",
            "inputSchema": {
                "type": "object",
                "required": ["symbol_id"],
                "properties": {
                    "symbol_id": { "type": "string" },
                    "depth": { "type": "integer", "default": 2 }
                }
            }
        },
        {
            "name": "get_symbol_contract",
            "description": "Retrieve signature, docstrings, invariants, and cross-boundary edges for a symbol_id.",
            "inputSchema": {
                "type": "object",
                "required": ["symbol_id"],
                "properties": {
                    "symbol_id": { "type": "string" }
                }
            }
        },
        {
            "name": "list_boundary_bridges",
            "description": "List cross-boundary HTTP/SSE/FFI/CLI contract bridges discovered in the Code-HIN.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string" }
                }
            }
        },
        {
            "name": "check_context_freshness",
            "description": "Verify whether the cached repository Merkle digest matches current files on disk.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

fn dispatch_tool(
    name: &str,
    args: &Value,
    base_opts: &BundleOptions,
    snapshot: &mut context_bundler_core::pipeline::RepoSnapshot,
    cache: &mut context_bundler_core::cache::CacheStore,
) -> std::result::Result<String, String> {
    match name {
        "get_repo_map" => {
            let budget = args
                .get("budget_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(24_000) as usize;
            let focus: Vec<String> = args
                .get("focus")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let format = match args.get("format").and_then(|v| v.as_str()).unwrap_or("md") {
                "xml" => OutputFormat::Xml,
                "json" => OutputFormat::Json,
                _ => OutputFormat::Md,
            };
            let mut opts = base_opts.clone();
            opts.budget_tokens = budget;
            opts.focus = focus;
            opts.format = format;

            let (rendered, _) =
                bundle_from_snapshot(snapshot, cache, &opts, None).map_err(|e| e.to_string())?;
            Ok(rendered.content)
        }
        "who_calls" => {
            let sym = args
                .get("symbol_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument: symbol_id".to_owned())?;
            let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
            let callers = snapshot.hin.who_calls(sym, depth);
            serde_json::to_string_pretty(&json!({
                "symbol_id": sym,
                "depth": depth,
                "callers": callers.into_iter().map(|(id, d, kind)| json!({
                    "caller_id": id,
                    "hops": d,
                    "edge_kind": kind
                })).collect::<Vec<_>>()
            }))
            .map_err(|e| e.to_string())
        }
        "get_symbol_contract" => {
            let sym_id = args
                .get("symbol_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing required argument: symbol_id".to_owned())?;
            for f in &snapshot.files {
                if let Some(s) = f
                    .symbols
                    .iter()
                    .find(|s| s.symbol_id == sym_id || s.name == sym_id || s.qualname == sym_id)
                {
                    let callers = snapshot.hin.who_calls(&s.symbol_id, 1);
                    return serde_json::to_string_pretty(&json!({
                        "symbol": s,
                        "file_invariants": f.invariants,
                        "direct_callers": callers.into_iter().map(|(id, _, k)| json!({"caller": id, "kind": k})).collect::<Vec<_>>()
                    }))
                    .map_err(|e| e.to_string());
                }
            }
            Err(format!("symbol not found: {sym_id}"))
        }
        "list_boundary_bridges" => {
            let kind_filter = args
                .get("kind")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase());
            let bridges: Vec<_> = snapshot
                .hin
                .cross_boundary_edges()
                .into_iter()
                .filter(|e| {
                    kind_filter
                        .as_ref()
                        .is_none_or(|kf| format!("{:?}", e.kind).to_ascii_lowercase().contains(kf))
                })
                .collect();
            serde_json::to_string_pretty(&bridges).map_err(|e| e.to_string())
        }
        "check_context_freshness" => {
            let res = check_freshness(
                &base_opts.target_path,
                None,
                base_opts.cache_dir.as_deref(),
                base_opts.local_cache,
            )
            .map_err(|e| e.to_string())?;
            if !res.is_fresh {
                // Refresh in-memory snapshot if repo drifted
                if let Ok((new_snap, new_cache)) = analyze_repository(base_opts) {
                    *snapshot = new_snap;
                    *cache = new_cache;
                }
            }
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())
        }
        other => Err(format!("unknown tool: {other}")),
    }
}
