//! Unified Code-UAST Schema, language detection, lexical fallback, and two-tier structural hashing
//! (Part 1 §A.2, Part 2 §1 domain tags `0x01` & `0x02`).

pub mod extract;
pub mod manifests;

use serde::{Deserialize, Serialize};

use crate::crypto::{commit_jcs_value, domain_blake3_hex, DOMAIN_UAST_BODY, DOMAIN_UAST_INTERFACE};
use crate::firewall::entropy::scrub_text_tier1;
use crate::firewall::host_path::sanitize_host_paths;

/// Hard per-file AST cap: 1.5 MiB or 50,000 lines degrades deterministically to `FallbackLexical`.
pub const MAX_AST_BYTES: usize = 1_572_864;
pub const MAX_AST_LINES: usize = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LanguageId {
    Python,
    Rust,
    TypeScript,
    Tsx,
    JavaScript,
    C,
    Cpp,
    Go,
    Toml,
    Json,
    Yaml,
    Sql,
    Dockerfile,
    Html,
    Markdown,
    LaTeX,
    UnknownText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FileRole {
    #[default]
    Production,
    Test,
    Docs,
    ConfigManifest,
    Fixture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParseStatus {
    Clean,
    PartialRecovered,
    FallbackLexical,
    SkippedFirewall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SymbolKind {
    Module,
    Class,
    Struct,
    TraitInterface,
    Enum,
    Function,
    Method,
    Constant,
    TypeAlias,
    Macro,
    RouteHandler,
    CliCommand,
    SchemaTable,
    ConfigKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Visibility {
    Public,
    CrateOrPackage,
    Protected,
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub start_line: u32, // 1-based inclusive
    pub end_line: u32,
    pub start_byte: u32,
    pub end_byte: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: String,
    pub type_annotation: String, // "" if untyped (zero-union wire hygiene)
    pub default_expr: String,    // Secret-redacted & truncated to <= 64 chars
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDecl {
    pub symbol_id: String, // "<rel_path>::<qualname>"
    pub name: String,
    pub qualname: String,
    pub parent_symbol_id: String, // "" for module-level symbols
    pub kind: SymbolKind,
    pub visibility: Visibility,
    pub is_async: bool,
    pub is_exported: bool,
    pub span: Span,
    pub signature: String, // Canonical single-line signature (<= 240 chars)
    pub params: Vec<ParamSpec>,
    pub return_type: String,
    pub decorators_or_attrs: Vec<String>,
    pub bases_or_traits: Vec<String>,
    pub docstring: String, // Normalized first paragraph (<= 280 chars), redacted
    pub cyclomatic_complexity: u16,
    pub loc: u32,
    pub body_blake3: String,  // Tag 0x01
    pub iface_blake3: String, // Tag 0x02
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSpec {
    pub source_module: String,
    pub imported_names: Vec<String>,
    pub alias: String,
    pub is_relative: bool,
    pub relative_level: u8,
    pub is_type_only: bool,
    pub line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RefKind {
    Call,
    AttributeAccess,
    TypeRef,
    Instantiation,
    RaiseOrThrow,
    CatchError,
    StateRead,
    StateWrite,
    EnvVarRead,
    HttpClientCall,
    SseClientOpen,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawReference {
    pub from_symbol_id: String,
    pub target_expr: String,
    pub receiver_expr: String,
    pub literal_arg0: String,
    pub kind: RefKind,
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseDiagnostics {
    pub error_node_count: u32,
    pub missing_node_count: u32,
    pub error_spans: Vec<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileUast {
    pub rel_path: String,
    pub language: LanguageId,
    #[serde(default)]
    pub role: FileRole,
    pub parse_status: ParseStatus,
    pub loc: u32,
    pub byte_size: u64,
    pub approx_tokens: u32,
    pub module_docstring: String,
    pub exports_all: Vec<String>,
    pub imports: Vec<ImportSpec>,
    pub symbols: Vec<SymbolDecl>,
    pub references: Vec<RawReference>,
    pub invariants: Vec<String>,
    pub diagnostics: ParseDiagnostics,
    pub redaction_count: u32,
    pub file_body_blake3: String,  // Tag 0x01
    pub file_iface_blake3: String, // Tag 0x02
}

pub fn detect_language(rel_path: &str) -> LanguageId {
    let lower = rel_path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);

    if file_name == "dockerfile" || file_name.starts_with("dockerfile.") {
        return LanguageId::Dockerfile;
    }

    if let Some((_, ext)) = file_name.rsplit_once('.') {
        match ext {
            "py" | "pyi" => LanguageId::Python,
            "rs" => LanguageId::Rust,
            "ts" | "mts" | "cts" => LanguageId::TypeScript,
            "tsx" => LanguageId::Tsx,
            "js" | "jsx" | "mjs" | "cjs" => LanguageId::JavaScript,
            "c" | "h" => LanguageId::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hxx" | "hh" => LanguageId::Cpp,
            "go" => LanguageId::Go,
            "toml" => LanguageId::Toml,
            "json" => LanguageId::Json,
            "yml" | "yaml" => LanguageId::Yaml,
            "sql" => LanguageId::Sql,
            "html" | "htm" => LanguageId::Html,
            "md" | "markdown" | "mdx" => LanguageId::Markdown,
            "tex" | "sty" | "cls" | "bib" => LanguageId::LaTeX,
            _ => LanguageId::UnknownText,
        }
    } else {
        LanguageId::UnknownText
    }
}

/// Deterministic classification of a file into `Production`, `Test`, `Docs`, `ConfigManifest`, or `Fixture`.
pub fn classify_file_role(rel_path: &str, language: LanguageId) -> FileRole {
    let lower = rel_path.to_ascii_lowercase();
    let fname = lower.rsplit('/').next().unwrap_or(&lower);

    if lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.starts_with("test/")
        || lower.contains("/test/")
        || fname.starts_with("test_")
        || fname.ends_with("_test.py")
        || fname.ends_with("_test.go")
        || fname.ends_with("_test.rs")
        || fname.contains(".test.")
        || fname.contains(".spec.")
    {
        if matches!(
            language,
            LanguageId::Json | LanguageId::Yaml | LanguageId::UnknownText
        ) {
            return FileRole::Fixture;
        }
        return FileRole::Test;
    }

    if lower.contains("/fixtures/")
        || lower.starts_with("fixtures/")
        || lower.contains("/testdata/")
        || lower.starts_with("testdata/")
        || lower.contains("/snapshots/")
        || lower.contains("/goldens/")
        || fname.ends_with(".csv")
        || fname.ends_with(".tsv")
    {
        return FileRole::Fixture;
    }

    if matches!(language, LanguageId::Markdown | LanguageId::LaTeX)
        || lower.starts_with("docs/")
        || lower.contains("/docs/")
        || lower.starts_with("paper/")
        || lower.starts_with("papers/")
        || fname.starts_with("readme")
        || fname.starts_with("changelog")
        || fname.starts_with("license")
        || fname.starts_with("contributing")
        || fname.ends_with(".rst")
        || (fname.ends_with(".txt") && fname != "cmakelists.txt" && fname != "requirements.txt")
    {
        return FileRole::Docs;
    }

    if matches!(
        language,
        LanguageId::Toml | LanguageId::Yaml | LanguageId::Json | LanguageId::Dockerfile
    ) || fname == "makefile"
        || fname == "gnumakefile"
        || fname == "justfile"
        || fname.ends_with(".just")
        || fname == "cmakelists.txt"
        || fname == "requirements.txt"
        || lower.starts_with(".github/")
    {
        return FileRole::ConfigManifest;
    }

    FileRole::Production
}

/// Extract `# INVARIANT:` / `// INVARIANT:` / `// SAFETY:` / `// CONTRACT:` / `// !INV` lines.
pub fn extract_invariant_comments(content: &str) -> (Vec<String>, u32) {
    let mut invariants = Vec::new();
    let mut redactions = 0u32;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let is_inv = trimmed.contains("INVARIANT:")
            || trimmed.contains("!INV")
            || trimmed.contains("SAFETY:")
            || trimmed.contains("CONTRACT:");
        if is_inv
            && (trimmed.starts_with('#')
                || trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*'))
        {
            let (scrubbed, r) = scrub_text_tier1(trimmed);
            redactions += r;
            let clean = sanitize_host_paths(&scrubbed);
            let truncated = truncate_chars(&clean, 240);
            invariants.push(format!("L{}: {truncated}", idx + 1));
            if invariants.len() >= 32 {
                break;
            }
        }
    }
    (invariants, redactions)
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_owned()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        out.push_str("...");
        out
    }
}

pub fn normalize_single_line(s: &str, max_chars: usize) -> String {
    let collapsed: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, max_chars)
}

/// Parse a single admitted file into a canonical `FileUast` with two-tier BLAKE3 hashes.
pub fn parse_file_uast(rel_path: &str, byte_size: u64, content: &str) -> FileUast {
    let language = detect_language(rel_path);
    let role = classify_file_role(rel_path, language);
    let loc = content.lines().count() as u32;
    let approx_tokens = (content.len() as u64).div_ceil(4).min(u32::MAX as u64) as u32;
    let (invariants, inv_redactions) = extract_invariant_comments(content);

    let mut uast = if content.len() > MAX_AST_BYTES || (loc as usize) > MAX_AST_LINES {
        fallback_lexical_parse(rel_path, language, byte_size, loc, approx_tokens, content)
    } else {
        match language {
            LanguageId::Python
            | LanguageId::Rust
            | LanguageId::TypeScript
            | LanguageId::Tsx
            | LanguageId::JavaScript
            | LanguageId::C
            | LanguageId::Cpp
            | LanguageId::Go => extract::extract_treesitter(
                rel_path,
                language,
                byte_size,
                loc,
                approx_tokens,
                content,
            ),
            LanguageId::Toml
            | LanguageId::Json
            | LanguageId::Yaml
            | LanguageId::Sql
            | LanguageId::Dockerfile
            | LanguageId::Html => manifests::extract_manifest(
                rel_path,
                language,
                byte_size,
                loc,
                approx_tokens,
                content,
            ),
            LanguageId::Markdown | LanguageId::LaTeX | LanguageId::UnknownText => {
                manifests::extract_text_artifact(
                    rel_path,
                    language,
                    byte_size,
                    loc,
                    approx_tokens,
                    content,
                )
            }
        }
    };

    uast.role = role;
    uast.invariants = invariants;
    uast.redaction_count = uast.redaction_count.saturating_add(inv_redactions);

    // Ensure deterministic ordering of symbols and imports
    uast.exports_all.sort();
    uast.exports_all.dedup();

    // Compute two-tier file hashes (0x01 Body, 0x02 Interface)
    compute_file_hashes(&mut uast);
    uast
}

/// Compute `file_body_blake3` (`0x01`) and `file_iface_blake3` (`0x02`) over canonical JCS projections.
/// Formatting-only changes leave both hashes identical; body-only changes move `0x01` while
/// leaving `0x02` untouched for Merkle early cutoff.
pub fn compute_file_hashes(uast: &mut FileUast) {
    #[derive(Serialize)]
    struct IfaceSymbolProj<'a> {
        symbol_id: &'a str,
        kind: SymbolKind,
        visibility: Visibility,
        is_async: bool,
        is_exported: bool,
        signature: &'a str,
        params: &'a [ParamSpec],
        return_type: &'a str,
        decorators_or_attrs: &'a [String],
        bases_or_traits: &'a [String],
    }

    #[derive(Serialize)]
    struct FileIfaceProj<'a> {
        rel_path: &'a str,
        language: LanguageId,
        exports_all: &'a [String],
        exported_symbols: Vec<IfaceSymbolProj<'a>>,
    }

    #[derive(Serialize)]
    struct BodySymbolProj<'a> {
        symbol_id: &'a str,
        kind: SymbolKind,
        signature: &'a str,
        docstring: &'a str,
        body_blake3: &'a str,
        iface_blake3: &'a str,
    }

    #[derive(Serialize)]
    struct FileBodyProj<'a> {
        rel_path: &'a str,
        language: LanguageId,
        module_docstring: &'a str,
        exports_all: &'a [String],
        imports: &'a [ImportSpec],
        symbols: Vec<BodySymbolProj<'a>>,
        references: &'a [RawReference],
        invariants: &'a [String],
    }

    let exported_symbols: Vec<IfaceSymbolProj<'_>> = uast
        .symbols
        .iter()
        .filter(|s| {
            s.is_exported
                || matches!(
                    s.kind,
                    SymbolKind::RouteHandler
                        | SymbolKind::CliCommand
                        | SymbolKind::SchemaTable
                        | SymbolKind::ConfigKey
                )
        })
        .map(|s| IfaceSymbolProj {
            symbol_id: &s.symbol_id,
            kind: s.kind,
            visibility: s.visibility,
            is_async: s.is_async,
            is_exported: s.is_exported,
            signature: &s.signature,
            params: &s.params,
            return_type: &s.return_type,
            decorators_or_attrs: &s.decorators_or_attrs,
            bases_or_traits: &s.bases_or_traits,
        })
        .collect();

    let iface_proj = FileIfaceProj {
        rel_path: &uast.rel_path,
        language: uast.language,
        exports_all: &uast.exports_all,
        exported_symbols,
    };

    let body_symbols: Vec<BodySymbolProj<'_>> = uast
        .symbols
        .iter()
        .map(|s| BodySymbolProj {
            symbol_id: &s.symbol_id,
            kind: s.kind,
            signature: &s.signature,
            docstring: &s.docstring,
            body_blake3: &s.body_blake3,
            iface_blake3: &s.iface_blake3,
        })
        .collect();

    let body_proj = FileBodyProj {
        rel_path: &uast.rel_path,
        language: uast.language,
        module_docstring: &uast.module_docstring,
        exports_all: &uast.exports_all,
        imports: &uast.imports,
        symbols: body_symbols,
        references: &uast.references,
        invariants: &uast.invariants,
    };

    uast.file_iface_blake3 = commit_jcs_value(DOMAIN_UAST_INTERFACE, &iface_proj)
        .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_UAST_INTERFACE, uast.rel_path.as_bytes()));
    uast.file_body_blake3 = commit_jcs_value(DOMAIN_UAST_BODY, &body_proj)
        .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_UAST_BODY, uast.rel_path.as_bytes()));
}

/// Linear-time lexical fallback for oversized files (`> 1.5 MiB` or `> 50k` lines).
fn fallback_lexical_parse(
    rel_path: &str,
    language: LanguageId,
    byte_size: u64,
    loc: u32,
    approx_tokens: u32,
    content: &str,
) -> FileUast {
    let mut symbols = Vec::new();
    let mut imports = Vec::new();
    let mut redactions = 0u32;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let line_no = (idx + 1) as u32;

        if trimmed.starts_with("import ")
            || trimmed.starts_with("from ")
            || trimmed.starts_with("use ")
            || trimmed.starts_with("#include ")
        {
            let src = trimmed
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .trim_matches(|c| c == '"' || c == '\'' || c == ';' || c == '<' || c == '>');
            if !src.is_empty() {
                imports.push(ImportSpec {
                    source_module: src.to_owned(),
                    imported_names: vec![],
                    alias: String::new(),
                    is_relative: src.starts_with('.'),
                    relative_level: src.chars().take_while(|&c| c == '.').count() as u8,
                    is_type_only: false,
                    line: line_no,
                });
            }
        } else if let Some(name) = extract_lexical_symbol_name(trimmed) {
            let (scrubbed, r) = scrub_text_tier1(trimmed);
            redactions += r;
            let sig = normalize_single_line(&sanitize_host_paths(&scrubbed), 240);
            let symbol_id = format!("{rel_path}::{name}");
            let iface_blake3 = domain_blake3_hex(DOMAIN_UAST_INTERFACE, sig.as_bytes());
            let body_blake3 = domain_blake3_hex(DOMAIN_UAST_BODY, sig.as_bytes());
            symbols.push(SymbolDecl {
                symbol_id,
                name: name.clone(),
                qualname: name,
                parent_symbol_id: String::new(),
                kind: SymbolKind::Function,
                visibility: Visibility::Public,
                is_async: trimmed.contains("async "),
                is_exported: true,
                span: Span {
                    start_line: line_no,
                    end_line: line_no,
                    start_byte: 0,
                    end_byte: 0,
                },
                signature: sig,
                params: vec![],
                return_type: String::new(),
                decorators_or_attrs: vec![],
                bases_or_traits: vec![],
                docstring: String::new(),
                cyclomatic_complexity: 1,
                loc: 1,
                body_blake3,
                iface_blake3,
            });
            if symbols.len() >= 256 {
                break;
            }
        }
    }

    FileUast {
        rel_path: rel_path.to_owned(),
        language,
        role: classify_file_role(rel_path, language),
        parse_status: ParseStatus::FallbackLexical,
        loc,
        byte_size,
        approx_tokens,
        module_docstring: String::new(),
        exports_all: vec![],
        imports,
        symbols,
        references: vec![],
        invariants: vec![],
        diagnostics: ParseDiagnostics::default(),
        redaction_count: redactions,
        file_body_blake3: String::new(),
        file_iface_blake3: String::new(),
    }
}

fn extract_lexical_symbol_name(trimmed: &str) -> Option<String> {
    let prefixes = [
        "pub async fn ",
        "pub fn ",
        "async fn ",
        "fn ",
        "async def ",
        "def ",
        "class ",
        "pub struct ",
        "struct ",
        "export async function ",
        "export function ",
        "function ",
        "func ",
    ];
    for p in prefixes {
        if let Some(rest) = trimmed.strip_prefix(p) {
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !ident.is_empty() {
                return Some(ident);
            }
        }
    }
    None
}
