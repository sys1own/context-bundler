//! Pure-Rust manifest, SQL DDL, Dockerfile, Makefile, and shell/text artifact scanners.
//! Avoids heavy C grammars like `tree-sitter-sql` (~83 MB) and `tree-sitter-bash`.

use std::sync::LazyLock;

use regex::Regex;

use crate::crypto::{domain_blake3_hex, DOMAIN_UAST_BODY, DOMAIN_UAST_INTERFACE};
use crate::firewall::entropy::scrub_text_tier1;
use crate::firewall::host_path::sanitize_host_paths;
use crate::uast::{
    classify_file_role, normalize_single_line, FileUast, LanguageId, ParseDiagnostics, ParseStatus,
    RawReference, RefKind, Span, SymbolDecl, SymbolKind, Visibility,
};

static HTML_SCRIPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script[^>]*>([\s\S]*?)</script>").unwrap());
static HTML_FETCH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:fetch|axios(?:\.[a-z]+)?)\s*\(\s*[`'"]([^`'"]+)[`'"]"#).unwrap()
});
static HTML_SSE_WS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bnew\s+(?:EventSource|WebSocket)\s*\(\s*[`'"]([^`'"]+)[`'"]"#).unwrap()
});

static SQL_CREATE_TABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."`]+)"#).unwrap()
});

static SQL_REFERENCES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bREFERENCES\s+([A-Za-z0-9_."`]+)"#).unwrap());

static PROTO_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(service|message|rpc)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap());

static GRAPHQL_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(type|interface|input|enum)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
});

static MAKE_TARGET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z0-9_.-]+)\s*:(?:[^=]|$)").unwrap());

static JUST_RECIPE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z][A-Za-z0-9_-]*)(?:\s+[^:=]+)?\s*:").unwrap());

fn make_manifest_symbol(
    rel_path: &str,
    name: &str,
    kind: SymbolKind,
    signature: &str,
    line: u32,
    decorators: Vec<String>,
) -> (SymbolDecl, u32) {
    let (scrubbed, r) = scrub_text_tier1(signature);
    let sig = normalize_single_line(&sanitize_host_paths(&scrubbed), 240);
    let symbol_id = format!("{rel_path}::{name}");
    let iface_blake3 = domain_blake3_hex(DOMAIN_UAST_INTERFACE, sig.as_bytes());
    let body_blake3 = domain_blake3_hex(DOMAIN_UAST_BODY, sig.as_bytes());
    (
        SymbolDecl {
            symbol_id,
            name: name.to_owned(),
            qualname: name.to_owned(),
            parent_symbol_id: String::new(),
            kind,
            visibility: Visibility::Public,
            is_async: false,
            is_exported: true,
            span: Span {
                start_line: line,
                end_line: line,
                start_byte: 0,
                end_byte: 0,
            },
            signature: sig,
            params: vec![],
            return_type: String::new(),
            decorators_or_attrs: decorators,
            bases_or_traits: vec![],
            docstring: String::new(),
            cyclomatic_complexity: 1,
            loc: 1,
            body_blake3,
            iface_blake3,
        },
        r,
    )
}

pub fn extract_manifest(
    rel_path: &str,
    language: LanguageId,
    byte_size: u64,
    loc: u32,
    approx_tokens: u32,
    content: &str,
) -> FileUast {
    let mut symbols = Vec::new();
    let mut references = Vec::new();
    let mut redactions = 0u32;
    let mut parse_status = ParseStatus::Clean;

    match language {
        LanguageId::Toml => {
            if let Ok(val) = toml::from_str::<toml::Value>(content) {
                extract_toml_manifest(rel_path, &val, &mut symbols, &mut redactions);
            } else {
                parse_status = ParseStatus::PartialRecovered;
            }
        }
        LanguageId::Json => {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
                extract_json_manifest(rel_path, &val, &mut symbols, &mut redactions);
            } else {
                parse_status = ParseStatus::PartialRecovered;
            }
        }
        LanguageId::Yaml => {
            if let Ok(val) = serde_yaml_ng::from_str::<serde_json::Value>(content) {
                extract_yaml_manifest(
                    rel_path,
                    &val,
                    &mut symbols,
                    &mut references,
                    &mut redactions,
                );
            } else {
                parse_status = ParseStatus::PartialRecovered;
            }
        }
        LanguageId::Sql => {
            extract_sql_ddl(
                rel_path,
                content,
                &mut symbols,
                &mut references,
                &mut redactions,
            );
        }
        LanguageId::Dockerfile => {
            extract_dockerfile(
                rel_path,
                content,
                &mut symbols,
                &mut references,
                &mut redactions,
            );
        }
        LanguageId::Html => {
            extract_html_script_refs(rel_path, content, &mut references);
        }
        _ => {}
    }

    FileUast {
        rel_path: rel_path.to_owned(),
        language,
        role: classify_file_role(rel_path, language),
        parse_status,
        loc,
        byte_size,
        approx_tokens,
        module_docstring: String::new(),
        exports_all: vec![],
        imports: vec![],
        symbols,
        references,
        invariants: vec![],
        diagnostics: ParseDiagnostics::default(),
        redaction_count: redactions,
        file_body_blake3: String::new(),
        file_iface_blake3: String::new(),
    }
}

fn extract_toml_manifest(
    rel_path: &str,
    val: &toml::Value,
    symbols: &mut Vec<SymbolDecl>,
    redactions: &mut u32,
) {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with("cargo.toml") {
        if let Some(pkg) = val.get("package").and_then(|v| v.as_table()) {
            if let Some(name) = pkg.get("name").and_then(|v| v.as_str()) {
                let ver = pkg
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("workspace");
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    &format!("crate:{name}"),
                    SymbolKind::ConfigKey,
                    &format!("crate {name} = \"{ver}\""),
                    1,
                    vec!["cargo:package".to_owned()],
                );
                *redactions += r;
                symbols.push(sym);
            }
        }
        if let Some(lib) = val.get("lib").and_then(|v| v.as_table()) {
            if let Some(name) = lib.get("name").and_then(|v| v.as_str()) {
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    &format!("lib:{name}"),
                    SymbolKind::ConfigKey,
                    &format!("[lib] name = \"{name}\""),
                    1,
                    vec!["cargo:lib".to_owned()],
                );
                *redactions += r;
                symbols.push(sym);
            }
        }
        if val.get("workspace").is_some() || rel_path.eq_ignore_ascii_case("cargo.toml") {
            let cmd = if val.get("workspace").is_some() {
                "cargo test --workspace"
            } else {
                "cargo test"
            };
            let (sym, r) = make_manifest_symbol(
                rel_path,
                "cargo:test",
                SymbolKind::CliCommand,
                cmd,
                1,
                vec!["ci:run".to_owned()],
            );
            *redactions += r;
            symbols.push(sym);
        }
        if let Some(bins) = val.get("bin").and_then(|v| v.as_array()) {
            for bin in bins {
                if let Some(name) = bin.get("name").and_then(|v| v.as_str()) {
                    let path = bin
                        .get("path")
                        .and_then(|v| v.as_str())
                        .unwrap_or("src/main.rs");
                    let (sym, r) = make_manifest_symbol(
                        rel_path,
                        &format!("bin:{name}"),
                        SymbolKind::CliCommand,
                        &format!("bin {name} -> {path}"),
                        1,
                        vec!["cargo:bin".to_owned()],
                    );
                    *redactions += r;
                    symbols.push(sym);
                }
            }
        }
    } else if lower.ends_with("pyproject.toml") {
        if let Some(proj) = val.get("project").and_then(|v| v.as_table()) {
            if let Some(name) = proj.get("name").and_then(|v| v.as_str()) {
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    &format!("project:{name}"),
                    SymbolKind::ConfigKey,
                    &format!("python project {name}"),
                    1,
                    vec!["pyproject:project".to_owned()],
                );
                *redactions += r;
                symbols.push(sym);
            }
            if let Some(scripts) = proj.get("scripts").and_then(|v| v.as_table()) {
                for (cmd, target) in scripts {
                    if let Some(t) = target.as_str() {
                        let (sym, r) = make_manifest_symbol(
                            rel_path,
                            &format!("script:{cmd}"),
                            SymbolKind::CliCommand,
                            &format!("{cmd} --help  # ({t})"),
                            1,
                            vec!["pyproject:script".to_owned()],
                        );
                        *redactions += r;
                        symbols.push(sym);
                    }
                }
            }
        }
        if let Some(tool) = val.get("tool").and_then(|t| t.as_table()) {
            if let Some(maturin) = tool.get("maturin").and_then(|m| m.as_table()) {
                if let Some(mod_name) = maturin.get("module-name").and_then(|v| v.as_str()) {
                    let (sym, r) = make_manifest_symbol(
                        rel_path,
                        &format!("maturin:{mod_name}"),
                        SymbolKind::ConfigKey,
                        &format!("[tool.maturin] module-name = \"{mod_name}\""),
                        1,
                        vec!["maturin:module".to_owned()],
                    );
                    *redactions += r;
                    symbols.push(sym);
                }
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    "maturin:develop",
                    SymbolKind::CliCommand,
                    "maturin develop --release",
                    1,
                    vec!["ci:run".to_owned()],
                );
                *redactions += r;
                symbols.push(sym);
            }
            if tool.contains_key("pytest") {
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    "pytest:run",
                    SymbolKind::CliCommand,
                    "pytest",
                    1,
                    vec!["ci:run".to_owned()],
                );
                *redactions += r;
                symbols.push(sym);
            }
        }
    }
}

fn extract_json_manifest(
    rel_path: &str,
    val: &serde_json::Value,
    symbols: &mut Vec<SymbolDecl>,
    redactions: &mut u32,
) {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with("package.json") {
        if let Some(scripts) = val.get("scripts").and_then(|s| s.as_object()) {
            for (k, v) in scripts {
                if let Some(cmd) = v.as_str() {
                    let (sym, r) = make_manifest_symbol(
                        rel_path,
                        &format!("npm:{k}"),
                        SymbolKind::CliCommand,
                        &format!("npm run {k}: {cmd}"),
                        1,
                        vec!["npm:script".to_owned()],
                    );
                    *redactions += r;
                    symbols.push(sym);
                }
            }
        }
    }
    // OpenAPI JSON routes
    if let Some(paths) = val.get("paths").and_then(|p| p.as_object()) {
        for (route, methods) in paths {
            if let Some(m_obj) = methods.as_object() {
                for method in m_obj.keys() {
                    let m_up = method.to_ascii_uppercase();
                    if matches!(m_up.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                        let (sym, r) = make_manifest_symbol(
                            rel_path,
                            &format!("{m_up}:{route}"),
                            SymbolKind::RouteHandler,
                            &format!("OpenAPI {m_up} {route}"),
                            1,
                            vec![format!("openapi:{m_up}:{route}")],
                        );
                        *redactions += r;
                        symbols.push(sym);
                    }
                }
            }
        }
    }
}

fn extract_yaml_manifest(
    rel_path: &str,
    val: &serde_json::Value,
    symbols: &mut Vec<SymbolDecl>,
    references: &mut Vec<RawReference>,
    redactions: &mut u32,
) {
    let lower = rel_path.to_ascii_lowercase();
    // GitHub Actions workflows (extract test/build/lint commands from multi-line `run:` blocks)
    if lower.contains(".github/workflows/") {
        if let Some(jobs) = val.get("jobs").and_then(|j| j.as_object()) {
            for (job_name, job_val) in jobs {
                if let Some(steps) = job_val.get("steps").and_then(|s| s.as_array()) {
                    for (idx, step) in steps.iter().enumerate() {
                        if let Some(run_cmd) = step.get("run").and_then(|r| r.as_str()) {
                            let mut picked = Vec::new();
                            for raw_line in run_cmd.lines() {
                                let l = raw_line.trim();
                                if l.is_empty() || l.starts_with('#') {
                                    continue;
                                }
                                let ll = l.to_ascii_lowercase();
                                if ll.starts_with("pytest")
                                    || ll.starts_with("python -m pytest")
                                    || ll.starts_with("cargo ")
                                    || ll.starts_with("maturin ")
                                    || ll.starts_with("npm ")
                                    || ll.starts_with("pnpm ")
                                    || ll.starts_with("yarn ")
                                    || ll.starts_with("go test")
                                    || ll.starts_with("go build")
                                    || ll.starts_with("ruff ")
                                    || ll.starts_with("make ")
                                    || ll.starts_with("cmake ")
                                    || ll.starts_with("ctest")
                                {
                                    picked.push(l);
                                }
                            }
                            if picked.is_empty() {
                                if let Some(first) = run_cmd
                                    .lines()
                                    .map(str::trim)
                                    .find(|l| !l.is_empty() && !l.starts_with('#'))
                                {
                                    picked.push(first);
                                }
                            }
                            for (sub_i, cmd_line) in picked.into_iter().take(4).enumerate() {
                                let (sym, r) = make_manifest_symbol(
                                    rel_path,
                                    &format!("ci:{job_name}:s{}_{}", idx + 1, sub_i + 1),
                                    SymbolKind::CliCommand,
                                    cmd_line,
                                    1,
                                    vec!["ci:run".to_owned()],
                                );
                                *redactions += r;
                                symbols.push(sym);
                            }
                        }
                    }
                }
            }
        }
    }
    // docker-compose services & env vars
    if lower.contains("docker-compose") || lower.contains("compose.y") {
        if let Some(services) = val.get("services").and_then(|s| s.as_object()) {
            for (svc_name, svc_val) in services {
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    &format!("service:{svc_name}"),
                    SymbolKind::ConfigKey,
                    &format!("docker-compose service {svc_name}"),
                    1,
                    vec!["compose:service".to_owned()],
                );
                *redactions += r;
                let sym_id = sym.symbol_id.clone();
                symbols.push(sym);
                if let Some(env_val) = svc_val.get("environment") {
                    if let Some(arr) = env_val.as_array() {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let var = s.split('=').next().unwrap_or(s).trim();
                                if !var.is_empty() {
                                    references.push(RawReference {
                                        from_symbol_id: sym_id.clone(),
                                        target_expr: var.to_owned(),
                                        receiver_expr: "docker-compose".to_owned(),
                                        literal_arg0: var.to_owned(),
                                        kind: RefKind::EnvVarRead,
                                        line: 1,
                                    });
                                }
                            }
                        }
                    } else if let Some(obj) = env_val.as_object() {
                        for var in obj.keys() {
                            references.push(RawReference {
                                from_symbol_id: sym_id.clone(),
                                target_expr: var.clone(),
                                receiver_expr: "docker-compose".to_owned(),
                                literal_arg0: var.clone(),
                                kind: RefKind::EnvVarRead,
                                line: 1,
                            });
                        }
                    }
                }
            }
        }
    }
    // OpenAPI YAML routes
    if let Some(paths) = val.get("paths").and_then(|p| p.as_object()) {
        for (route, methods) in paths {
            if let Some(m_obj) = methods.as_object() {
                for method in m_obj.keys() {
                    let m_up = method.to_ascii_uppercase();
                    if matches!(m_up.as_str(), "GET" | "POST" | "PUT" | "DELETE" | "PATCH") {
                        let (sym, r) = make_manifest_symbol(
                            rel_path,
                            &format!("{m_up}:{route}"),
                            SymbolKind::RouteHandler,
                            &format!("OpenAPI {m_up} {route}"),
                            1,
                            vec![format!("openapi:{m_up}:{route}")],
                        );
                        *redactions += r;
                        symbols.push(sym);
                    }
                }
            }
        }
    }
}

fn extract_sql_ddl(
    rel_path: &str,
    content: &str,
    symbols: &mut Vec<SymbolDecl>,
    references: &mut Vec<RawReference>,
    redactions: &mut u32,
) {
    let mut current_table = String::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        if let Some(caps) = SQL_CREATE_TABLE_RE.captures(line) {
            let raw_tbl = caps.get(1).map_or("", |m| m.as_str());
            let tbl = raw_tbl.trim_matches(|c| c == '"' || c == '`' || c == ';');
            if !tbl.is_empty() {
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    tbl,
                    SymbolKind::SchemaTable,
                    line.trim(),
                    line_no,
                    vec!["sql:table".to_owned()],
                );
                *redactions += r;
                current_table = sym.symbol_id.clone();
                symbols.push(sym);
            }
        }
        if !current_table.is_empty() {
            for caps in SQL_REFERENCES_RE.captures_iter(line) {
                let target = caps
                    .get(1)
                    .map_or("", |m| m.as_str())
                    .trim_matches(|c| c == '"' || c == '`' || c == '(');
                if !target.is_empty() {
                    references.push(RawReference {
                        from_symbol_id: current_table.clone(),
                        target_expr: target.to_owned(),
                        receiver_expr: "sql:fk".to_owned(),
                        literal_arg0: target.to_owned(),
                        kind: RefKind::TypeRef,
                        line: line_no,
                    });
                }
            }
        }
    }
}

fn extract_dockerfile(
    rel_path: &str,
    content: &str,
    symbols: &mut Vec<SymbolDecl>,
    references: &mut Vec<RawReference>,
    redactions: &mut u32,
) {
    let mod_sym = format!("{rel_path}::<module>");
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let line_no = (idx + 1) as u32;
        if let Some(rest) = trimmed
            .strip_prefix("ENV ")
            .or_else(|| trimmed.strip_prefix("ARG "))
        {
            let var = rest
                .split(|c: char| c.is_whitespace() || c == '=')
                .next()
                .unwrap_or("")
                .trim();
            if !var.is_empty() {
                references.push(RawReference {
                    from_symbol_id: mod_sym.clone(),
                    target_expr: var.to_owned(),
                    receiver_expr: "dockerfile".to_owned(),
                    literal_arg0: var.to_owned(),
                    kind: RefKind::EnvVarRead,
                    line: line_no,
                });
            }
        } else if trimmed.starts_with("ENTRYPOINT ")
            || trimmed.starts_with("CMD ")
            || trimmed.starts_with("EXPOSE ")
        {
            let key = trimmed.split_whitespace().next().unwrap_or("CMD");
            let (sym, r) = make_manifest_symbol(
                rel_path,
                &format!("docker:{key}:L{line_no}"),
                SymbolKind::CliCommand,
                trimmed,
                line_no,
                vec![format!("docker:{key}")],
            );
            *redactions += r;
            symbols.push(sym);
        }
    }
}

/// Scan inline `<script>` blocks in `.html`/`.htm` files for `fetch`, `axios`, `EventSource`, `WebSocket`.
fn extract_html_script_refs(rel_path: &str, content: &str, references: &mut Vec<RawReference>) {
    let mod_sym = format!("{rel_path}::<module>");
    for cap in HTML_SCRIPT_RE.captures_iter(content) {
        let Some(script_match) = cap.get(1) else {
            continue;
        };
        let script = script_match.as_str();
        let base_line = content[..script_match.start()].lines().count() as u32 + 1;
        for m in HTML_FETCH_RE.captures_iter(script) {
            if let Some(url_m) = m.get(1) {
                let url = url_m.as_str().trim();
                if url.contains('/') {
                    references.push(RawReference {
                        from_symbol_id: mod_sym.clone(),
                        target_expr: "fetch".to_owned(),
                        receiver_expr: "html:script".to_owned(),
                        literal_arg0: url.to_owned(),
                        kind: RefKind::HttpClientCall,
                        line: base_line,
                    });
                }
            }
        }
        for m in HTML_SSE_WS_RE.captures_iter(script) {
            if let Some(url_m) = m.get(1) {
                let url = url_m.as_str().trim();
                if url.contains('/') {
                    references.push(RawReference {
                        from_symbol_id: mod_sym.clone(),
                        target_expr: "EventSource".to_owned(),
                        receiver_expr: "html:script".to_owned(),
                        literal_arg0: url.to_owned(),
                        kind: RefKind::SseClientOpen,
                        line: base_line,
                    });
                }
            }
        }
    }
}

/// Scanner for non-code text artifacts: `.proto`, `.graphql`, `Makefile`, `justfile`, `CMakeLists.txt`, `Markdown`, `LaTeX`.
pub fn extract_text_artifact(
    rel_path: &str,
    language: LanguageId,
    byte_size: u64,
    loc: u32,
    approx_tokens: u32,
    content: &str,
) -> FileUast {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let mut symbols = Vec::new();
    let mut redactions = 0u32;
    let mut module_docstring = String::new();

    if language == LanguageId::Markdown {
        // Extract title + first non-empty prose paragraph for README/doc summaries & acronym glossary
        let mut snippet_lines = Vec::new();
        for line in content.lines().take(40) {
            let t = line.trim();
            if t.is_empty() || t.starts_with("![") || t.starts_with("[![") {
                continue;
            }
            snippet_lines.push(t);
            if snippet_lines.len() >= 6 {
                break;
            }
        }
        if !snippet_lines.is_empty() {
            let joined = snippet_lines.join(" ");
            let (scrubbed, r) = scrub_text_tier1(&joined);
            redactions += r;
            module_docstring = normalize_single_line(&sanitize_host_paths(&scrubbed), 280);
        }
    }

    if lower.ends_with(".proto") {
        for (idx, line) in content.lines().enumerate() {
            if let Some(caps) = PROTO_ITEM_RE.captures(line) {
                let kind_kw = caps.get(1).map_or("", |m| m.as_str());
                let name = caps.get(2).map_or("", |m| m.as_str());
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    name,
                    SymbolKind::SchemaTable,
                    line.trim(),
                    (idx + 1) as u32,
                    vec![format!("proto:{kind_kw}")],
                );
                redactions += r;
                symbols.push(sym);
            }
        }
    } else if lower.ends_with(".graphql") || lower.ends_with(".gql") {
        for (idx, line) in content.lines().enumerate() {
            if let Some(caps) = GRAPHQL_TYPE_RE.captures(line) {
                let kind_kw = caps.get(1).map_or("", |m| m.as_str());
                let name = caps.get(2).map_or("", |m| m.as_str());
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    name,
                    SymbolKind::SchemaTable,
                    line.trim(),
                    (idx + 1) as u32,
                    vec![format!("graphql:{kind_kw}")],
                );
                redactions += r;
                symbols.push(sym);
            }
        }
    } else if file_name == "makefile" || file_name == "gnumakefile" {
        for (idx, line) in content.lines().enumerate() {
            if line.starts_with('\t') || line.starts_with('#') || line.starts_with('.') {
                continue;
            }
            if let Some(caps) = MAKE_TARGET_RE.captures(line) {
                let target = caps.get(1).map_or("", |m| m.as_str());
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    &format!("make:{target}"),
                    SymbolKind::CliCommand,
                    &format!("make {target}"),
                    (idx + 1) as u32,
                    vec!["make:target".to_owned()],
                );
                redactions += r;
                symbols.push(sym);
            }
        }
    } else if file_name == "justfile" || file_name.ends_with(".just") {
        for (idx, line) in content.lines().enumerate() {
            if line.starts_with(' ') || line.starts_with('\t') || line.starts_with('#') {
                continue;
            }
            if let Some(caps) = JUST_RECIPE_RE.captures(line) {
                let recipe = caps.get(1).map_or("", |m| m.as_str());
                let (sym, r) = make_manifest_symbol(
                    rel_path,
                    &format!("just:{recipe}"),
                    SymbolKind::CliCommand,
                    &format!("just {recipe}"),
                    (idx + 1) as u32,
                    vec!["just:recipe".to_owned()],
                );
                redactions += r;
                symbols.push(sym);
            }
        }
    } else if file_name == "cmakelists.txt" {
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("add_executable(") || trimmed.starts_with("add_library(") {
                let name = trimmed
                    .split('(')
                    .nth(1)
                    .unwrap_or("")
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(')');
                if !name.is_empty() {
                    let (sym, r) = make_manifest_symbol(
                        rel_path,
                        &format!("cmake:{name}"),
                        SymbolKind::ConfigKey,
                        trimmed,
                        (idx + 1) as u32,
                        vec!["cmake:target".to_owned()],
                    );
                    redactions += r;
                    symbols.push(sym);
                }
            }
        }
    }

    FileUast {
        rel_path: rel_path.to_owned(),
        language,
        role: classify_file_role(rel_path, language),
        parse_status: ParseStatus::Clean,
        loc,
        byte_size,
        approx_tokens,
        module_docstring,
        exports_all: vec![],
        imports: vec![],
        symbols,
        references: vec![],
        invariants: vec![],
        diagnostics: ParseDiagnostics::default(),
        redaction_count: redactions,
        file_body_blake3: String::new(),
        file_iface_blake3: String::new(),
    }
}
