//! Universal HTTP / SSE / WebSocket Boundary Linker.
//! Matches backend routes (FastAPI, Flask, Express, Next.js App Router, Axum, Actix-Web, Go net/http)
//! against frontend client calls (`fetch`, `axios`, `EventSource`, `WebSocket`).

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::hin::linkers::BoundaryLinker;
use crate::hin::resolver::HinBuildContext;
use crate::hin::{HinEdgeKind, HinNodeKind};
use crate::uast::{FileUast, RefKind};

static PY_ROUTE_DEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)@[A-Za-z0-9_.]+\.(get|post|put|delete|patch|websocket|route)\(\s*["']([^"']+)["']"#,
    )
    .unwrap()
});

static RUST_ACTIX_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)#\[(get|post|put|delete|patch)\(\s*"([^"]+)"\s*\)\]"#).unwrap()
});

static PATH_PARAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\$\{[^}]+\}|\{[^}]+\}|:[A-Za-z_][A-Za-z0-9_]*)").unwrap());

pub struct HttpSseLinker;

pub fn canonicalize_route_path(raw: &str) -> (String, bool) {
    let no_query = raw.split('?').next().unwrap_or(raw).trim();
    // Strip scheme + host if present (e.g., https://api.example.com/v1/items -> /v1/items)
    let path_only = if let Some(idx) = no_query.find("://") {
        let after_scheme = &no_query[idx + 3..];
        after_scheme
            .find('/')
            .map_or("/", |slash| &after_scheme[slash..])
    } else {
        no_query
    };
    let normalized = PATH_PARAM_RE.replace_all(path_only, "{*}");
    let was_param = normalized != path_only;
    let mut s = normalized.into_owned();
    if !s.starts_with('/') {
        s.insert(0, '/');
    }
    if s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    (s, was_param)
}

impl BoundaryLinker for HttpSseLinker {
    fn name(&self) -> &'static str {
        "http_sse"
    }

    fn link(&self, files: &[FileUast], ctx: &mut HinBuildContext) {
        // 1. Collect backend route handlers: normalized_path -> Vec<(endpoint_id, handler_sym_id, is_sse)>
        let mut backend_routes: HashMap<String, Vec<(String, String, bool)>> = HashMap::new();

        for f in files {
            // Next.js App Router convention: app/api/.../route.{ts,tsx,js}
            if (f.rel_path.contains("/api/") || f.rel_path.starts_with("app/api/"))
                && (f.rel_path.ends_with("/route.ts")
                    || f.rel_path.ends_with("/route.tsx")
                    || f.rel_path.ends_with("/route.js"))
            {
                let route_part = f
                    .rel_path
                    .split_once("app/")
                    .map_or(f.rel_path.as_str(), |(_, r)| r)
                    .trim_end_matches("/route.ts")
                    .trim_end_matches("/route.tsx")
                    .trim_end_matches("/route.js");
                let (norm, _) = canonicalize_route_path(route_part);
                for s in &f.symbols {
                    let m = s.name.to_ascii_uppercase();
                    if matches!(m.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                        let ep = format!("http::{m}:{norm}");
                        ctx.add_node(
                            ep.clone(),
                            HinNodeKind::BoundaryEndpoint,
                            String::new(),
                            format!("{m} {norm}"),
                        );
                        ctx.add_edge(
                            ep.clone(),
                            s.symbol_id.clone(),
                            HinEdgeKind::HttpApiBridge,
                            1.0,
                        );
                        backend_routes.entry(norm.clone()).or_default().push((
                            ep,
                            s.symbol_id.clone(),
                            false,
                        ));
                    }
                }
            }

            // Discover FastAPI APIRouter(prefix=...) in this file
            let mut file_router_prefix = String::new();
            for r in &f.references {
                let t = r.target_expr.to_ascii_lowercase();
                if (t == "apirouter" || t.ends_with(".apirouter") || t.ends_with("include_router"))
                    && r.literal_arg0.starts_with('/')
                {
                    file_router_prefix = r.literal_arg0.trim_end_matches('/').to_owned();
                    break;
                }
            }

            // Decorator/attribute-based routes (FastAPI, Flask, Actix-Web, OpenAPI)
            for s in &f.symbols {
                for dec in &s.decorators_or_attrs {
                    if let Some(caps) = PY_ROUTE_DEC_RE.captures(dec) {
                        let verb = caps
                            .get(1)
                            .map_or("GET", |m| m.as_str())
                            .to_ascii_uppercase();
                        let raw_path = caps.get(2).map_or("/", |m| m.as_str());
                        let composed_path = if !file_router_prefix.is_empty()
                            && !raw_path.starts_with(&file_router_prefix)
                        {
                            format!("{file_router_prefix}{raw_path}")
                        } else {
                            raw_path.to_owned()
                        };
                        let (norm, was_param) = canonicalize_route_path(&composed_path);
                        let is_sse = verb == "WEBSOCKET"
                            || raw_path.contains("stream")
                            || raw_path.contains("events")
                            || s.return_type.contains("StreamingResponse")
                            || s.return_type.contains("EventSourceResponse");
                        let ep = if is_sse {
                            format!("sse::{norm}")
                        } else {
                            format!("http::{verb}:{norm}")
                        };
                        let conf = if was_param { 0.9 } else { 1.0 };
                        ctx.add_node(
                            ep.clone(),
                            HinNodeKind::BoundaryEndpoint,
                            String::new(),
                            ep.clone(),
                        );
                        ctx.add_edge(
                            ep.clone(),
                            s.symbol_id.clone(),
                            if is_sse {
                                HinEdgeKind::SseEventBridge
                            } else {
                                HinEdgeKind::HttpApiBridge
                            },
                            conf,
                        );
                        backend_routes.entry(norm).or_default().push((
                            ep,
                            s.symbol_id.clone(),
                            is_sse,
                        ));
                    } else if let Some(caps) = RUST_ACTIX_ATTR_RE.captures(dec) {
                        let verb = caps
                            .get(1)
                            .map_or("GET", |m| m.as_str())
                            .to_ascii_uppercase();
                        let raw_path = caps.get(2).map_or("/", |m| m.as_str());
                        let (norm, was_param) = canonicalize_route_path(raw_path);
                        let ep = format!("http::{verb}:{norm}");
                        let conf = if was_param { 0.9 } else { 1.0 };
                        ctx.add_node(
                            ep.clone(),
                            HinNodeKind::BoundaryEndpoint,
                            String::new(),
                            ep.clone(),
                        );
                        ctx.add_edge(
                            ep.clone(),
                            s.symbol_id.clone(),
                            HinEdgeKind::HttpApiBridge,
                            conf,
                        );
                        backend_routes.entry(norm).or_default().push((
                            ep,
                            s.symbol_id.clone(),
                            false,
                        ));
                    }
                }
            }

            // Express / Axum / Go net/http registrations in call references
            for r in &f.references {
                let t = r.target_expr.to_ascii_lowercase();
                if !r.literal_arg0.starts_with('/') {
                    continue;
                }
                let is_route_reg = t.ends_with(".get")
                    || t.ends_with(".post")
                    || t.ends_with(".put")
                    || t.ends_with(".delete")
                    || t.ends_with(".route")
                    || t.ends_with("handlefunc")
                    || t.ends_with(".handle");
                if is_route_reg {
                    let (norm, was_param) = canonicalize_route_path(&r.literal_arg0);
                    let verb = if t.ends_with(".post") {
                        "POST"
                    } else if t.ends_with(".put") {
                        "PUT"
                    } else if t.ends_with(".delete") {
                        "DELETE"
                    } else {
                        "GET"
                    };
                    let ep = format!("http::{verb}:{norm}");
                    let src_id = if r.from_symbol_id.ends_with("::<module>") {
                        format!("file::{}", f.rel_path)
                    } else {
                        r.from_symbol_id.clone()
                    };
                    let conf = if was_param { 0.9 } else { 1.0 };
                    ctx.add_node(
                        ep.clone(),
                        HinNodeKind::BoundaryEndpoint,
                        String::new(),
                        ep.clone(),
                    );
                    ctx.add_edge(ep.clone(), src_id.clone(), HinEdgeKind::HttpApiBridge, conf);
                    backend_routes
                        .entry(norm)
                        .or_default()
                        .push((ep, src_id, false));
                }
            }
        }

        // 2. Match frontend / client HTTP & SSE calls against discovered backend routes
        for f in files {
            for r in &f.references {
                if !matches!(r.kind, RefKind::HttpClientCall | RefKind::SseClientOpen) {
                    continue;
                }
                if r.literal_arg0.is_empty() || !r.literal_arg0.contains('/') {
                    continue;
                }
                let (norm, was_param) = canonicalize_route_path(&r.literal_arg0);
                let caller = if r.from_symbol_id.ends_with("::<module>") {
                    format!("file::{}", f.rel_path)
                } else {
                    r.from_symbol_id.clone()
                };
                let conf = if was_param { 0.9 } else { 1.0 };
                let is_sse = r.kind == RefKind::SseClientOpen;

                if let Some(targets) = backend_routes.get(&norm) {
                    for (ep, handler_sym, ep_sse) in targets {
                        let ek = if is_sse || *ep_sse {
                            HinEdgeKind::SseEventBridge
                        } else {
                            HinEdgeKind::HttpApiBridge
                        };
                        ctx.add_edge(caller.clone(), ep.clone(), ek, conf);
                        ctx.add_edge(caller.clone(), handler_sym.clone(), ek, conf);
                    }
                } else {
                    let ep = if is_sse {
                        format!("sse::{norm}")
                    } else {
                        format!("http::ANY:{norm}")
                    };
                    let ek = if is_sse {
                        HinEdgeKind::SseEventBridge
                    } else {
                        HinEdgeKind::HttpApiBridge
                    };
                    ctx.add_node(
                        ep.clone(),
                        HinNodeKind::BoundaryEndpoint,
                        String::new(),
                        ep.clone(),
                    );
                    ctx.add_edge(caller, ep, ek, conf);
                }
            }
        }
    }
}
