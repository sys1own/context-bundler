//! Iterative `TreeCursor` AST extractors for Python, Rust, TypeScript/TSX, JavaScript/JSX,
//! C, C++, and Go (Part 1 §A.1–A.2).
//!
//! Guarantees:
//! - Zero recursion depth risk: uses an explicit iterative `TreeCursor` walk.
//! - Graceful error recovery: descends into `ERROR` nodes to salvage intact named children,
//!   recording up to 16 diagnostic spans and marking `ParseStatus::PartialRecovered`.
//! - Secret & host-path scrubbing on every extracted string literal, default expr, and docstring.

use std::collections::HashMap;

use tree_sitter::{Language, Node, Parser};

use crate::crypto::{commit_jcs_value, domain_blake3_hex, DOMAIN_UAST_BODY, DOMAIN_UAST_INTERFACE};
use crate::firewall::entropy::{scrub_string_literal, scrub_text_tier1};
use crate::firewall::host_path::sanitize_host_paths;
use crate::uast::{
    classify_file_role, normalize_single_line, truncate_chars, FileUast, ImportSpec, LanguageId,
    ParamSpec, ParseDiagnostics, ParseStatus, RawReference, RefKind, Span, SymbolDecl, SymbolKind,
    Visibility,
};

fn ts_language(lang: LanguageId) -> Option<Language> {
    match lang {
        LanguageId::Python => Some(tree_sitter_python::LANGUAGE.into()),
        LanguageId::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        LanguageId::TypeScript => Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()),
        LanguageId::Tsx => Some(tree_sitter_typescript::LANGUAGE_TSX.into()),
        LanguageId::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
        LanguageId::C => Some(tree_sitter_c::LANGUAGE.into()),
        LanguageId::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        LanguageId::Go => Some(tree_sitter_go::LANGUAGE.into()),
        _ => None,
    }
}

fn node_span(node: Node<'_>) -> Span {
    let start = node.start_position();
    let end = node.end_position();
    Span {
        start_line: (start.row + 1) as u32,
        end_line: (end.row + 1) as u32,
        start_byte: node.start_byte() as u32,
        end_byte: node.end_byte() as u32,
    }
}

fn node_text<'a>(node: Node<'_>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

/// Normalize a symbol's body AST by concatenating non-comment leaf tokens with single spaces.
/// Pure whitespace and ordinary comment edits leave this token stream identical.
fn normalized_body_tokens(root: Node<'_>, src: &[u8]) -> String {
    let mut out = String::new();
    let mut cursor = root.walk();
    let mut visited_children = false;

    loop {
        let node = cursor.node();
        if !visited_children {
            let kind = node.kind();
            if kind == "comment" || kind == "line_comment" || kind == "block_comment" {
                // Ordinary comments do not alter body hash unless they are INVARIANT/SAFETY comments
                let txt = node_text(node, src);
                if txt.contains("INVARIANT:") || txt.contains("!INV") || txt.contains("SAFETY:") {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(txt.trim());
                }
                visited_children = true;
                continue;
            }
            if node.child_count() == 0 {
                let txt = node_text(node, src).trim();
                if !txt.is_empty() {
                    if !out.is_empty() {
                        out.push(' ');
                    }
                    out.push_str(txt);
                }
            } else if cursor.goto_first_child() {
                continue;
            }
        }

        if node == root {
            break;
        }
        if cursor.goto_next_sibling() {
            visited_children = false;
        } else if cursor.goto_parent() {
            visited_children = true;
        } else {
            break;
        }
    }
    out
}

/// Count branching nodes iteratively inside a symbol for cyclomatic complexity (`1 + branches`).
fn compute_cyclomatic_complexity(root: Node<'_>) -> u16 {
    let mut branches = 0u16;
    let mut cursor = root.walk();
    let mut visited_children = false;

    loop {
        let node = cursor.node();
        if !visited_children {
            match node.kind() {
                "if_statement"
                | "if_expression"
                | "elif_clause"
                | "for_statement"
                | "for_expression"
                | "for_in_statement"
                | "while_statement"
                | "while_expression"
                | "match_arm"
                | "case_clause"
                | "switch_case"
                | "catch_clause"
                | "except_clause"
                | "conditional_expression"
                | "ternary_expression"
                | "boolean_operator" => {
                    branches = branches.saturating_add(1);
                }
                _ => {}
            }
            if cursor.goto_first_child() {
                continue;
            }
        }

        if node == root {
            break;
        }
        if cursor.goto_next_sibling() {
            visited_children = false;
        } else if cursor.goto_parent() {
            visited_children = true;
        } else {
            break;
        }
    }
    1u16.saturating_add(branches)
}

#[derive(Clone)]
struct ScopeFrame {
    symbol_id: String,
    qualname: String,
    kind: SymbolKind,
    in_pymethods_impl: bool,
    in_cfg_test: bool,
    end_byte: usize,
}

pub fn extract_treesitter(
    rel_path: &str,
    language: LanguageId,
    byte_size: u64,
    loc: u32,
    approx_tokens: u32,
    content: &str,
) -> FileUast {
    let Some(ts_lang) = ts_language(language) else {
        return FileUast {
            rel_path: rel_path.to_owned(),
            language,
            role: classify_file_role(rel_path, language),
            parse_status: ParseStatus::FallbackLexical,
            loc,
            byte_size,
            approx_tokens,
            module_docstring: String::new(),
            exports_all: vec![],
            imports: vec![],
            symbols: vec![],
            references: vec![],
            invariants: vec![],
            diagnostics: ParseDiagnostics::default(),
            redaction_count: 0,
            file_body_blake3: String::new(),
            file_iface_blake3: String::new(),
        };
    };

    let mut parser = Parser::new();
    if parser.set_language(&ts_lang).is_err() {
        return FileUast {
            rel_path: rel_path.to_owned(),
            language,
            role: classify_file_role(rel_path, language),
            parse_status: ParseStatus::FallbackLexical,
            loc,
            byte_size,
            approx_tokens,
            module_docstring: String::new(),
            exports_all: vec![],
            imports: vec![],
            symbols: vec![],
            references: vec![],
            invariants: vec![],
            diagnostics: ParseDiagnostics::default(),
            redaction_count: 0,
            file_body_blake3: String::new(),
            file_iface_blake3: String::new(),
        };
    }

    let src = content.as_bytes();
    let Some(tree) = parser.parse(src, None) else {
        return FileUast {
            rel_path: rel_path.to_owned(),
            language,
            role: classify_file_role(rel_path, language),
            parse_status: ParseStatus::FallbackLexical,
            loc,
            byte_size,
            approx_tokens,
            module_docstring: String::new(),
            exports_all: vec![],
            imports: vec![],
            symbols: vec![],
            references: vec![],
            invariants: vec![],
            diagnostics: ParseDiagnostics::default(),
            redaction_count: 0,
            file_body_blake3: String::new(),
            file_iface_blake3: String::new(),
        };
    };

    let root = tree.root_node();
    let mut diagnostics = ParseDiagnostics::default();
    let mut symbols: Vec<SymbolDecl> = Vec::new();
    let mut imports: Vec<ImportSpec> = Vec::new();
    let mut references: Vec<RawReference> = Vec::new();
    let mut exports_all: Vec<String> = Vec::new();
    let mut module_docstring = String::new();
    let mut redaction_count = 0u32;

    let mut seen_symbol_ids: HashMap<String, usize> = HashMap::new();
    let module_sym_id = format!("{rel_path}::<module>");
    let mut scope_stack: Vec<ScopeFrame> = Vec::new();

    // Extract module docstring: Python first string expression, or Rust leading `//!` comments
    if language == LanguageId::Python {
        if let Some(first) = root.named_child(0) {
            if first.kind() == "expression_statement" {
                if let Some(inner) = first.named_child(0) {
                    if inner.kind() == "string" {
                        let raw_doc = strip_quotes(node_text(inner, src));
                        let (scrubbed, r) = scrub_text_tier1(&raw_doc);
                        redaction_count += r;
                        module_docstring = first_paragraph(&sanitize_host_paths(&scrubbed), 280);
                    }
                }
            }
        }
    } else if language == LanguageId::Rust {
        let mut doc_lines = Vec::new();
        for line in content.lines().take(20) {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("//!") {
                doc_lines.push(rest.trim());
            } else if t.is_empty() && doc_lines.is_empty() {
                continue;
            } else {
                break;
            }
        }
        if !doc_lines.is_empty() {
            let joined = doc_lines.join(" ");
            let (scrubbed, r) = scrub_text_tier1(&joined);
            redaction_count += r;
            module_docstring = first_paragraph(&sanitize_host_paths(&scrubbed), 280);
        }
    }

    // Explicit iterative TreeCursor pre-order traversal (zero recursion risk)
    let mut cursor = root.walk();
    let mut visited_children = false;

    loop {
        let node = cursor.node();

        if !visited_children {
            // Pop scopes that have ended before this node's start_byte
            while let Some(top) = scope_stack.last() {
                if node.start_byte() >= top.end_byte {
                    scope_stack.pop();
                } else {
                    break;
                }
            }

            // Record ERROR / MISSING diagnostics (still descend inside ERROR to salvage children!)
            if node.is_error() {
                diagnostics.error_node_count += 1;
                if diagnostics.error_spans.len() < 16 {
                    diagnostics.error_spans.push(node_span(node));
                }
            }
            if node.is_missing() {
                diagnostics.missing_node_count += 1;
            }

            // 1. Imports & exports
            extract_imports_and_exports(language, node, src, &mut imports, &mut exports_all);

            // 2. Symbol declarations
            if let Some(mut sym) = extract_symbol_decl(
                language,
                rel_path,
                node,
                src,
                &scope_stack,
                &mut redaction_count,
            ) {
                // Disambiguate same-scope overload collisions with @L<start_line>
                let count = seen_symbol_ids.entry(sym.symbol_id.clone()).or_insert(0);
                *count += 1;
                if *count > 1 {
                    sym.symbol_id = format!("{}@L{}", sym.symbol_id, sym.span.start_line);
                }

                let pushes_scope = matches!(
                    sym.kind,
                    SymbolKind::Class
                        | SymbolKind::Struct
                        | SymbolKind::TraitInterface
                        | SymbolKind::Enum
                        | SymbolKind::Function
                        | SymbolKind::Method
                        | SymbolKind::Module
                );
                if pushes_scope {
                    let in_pymethods_impl = sym.decorators_or_attrs.iter().any(|d| {
                        d.contains("pymethods") || d.contains("napi") || d.contains("wasm_bindgen")
                    }) || scope_stack
                        .last()
                        .is_some_and(|f| f.in_pymethods_impl);
                    let in_cfg_test = sym
                        .decorators_or_attrs
                        .iter()
                        .any(|d| d.contains("cfg(test)"))
                        || scope_stack.last().is_some_and(|f| f.in_cfg_test);
                    scope_stack.push(ScopeFrame {
                        symbol_id: sym.symbol_id.clone(),
                        qualname: sym.qualname.clone(),
                        kind: sym.kind,
                        in_pymethods_impl,
                        in_cfg_test,
                        end_byte: node.end_byte(),
                    });
                }
                // Inline Rust `#[cfg(test)] mod tests { ... }` scopes are pushed for tracking only
                if !(sym.kind == SymbolKind::Module && sym.name.starts_with("mod:")) {
                    symbols.push(sym);
                }
            }

            let enclosing_sym = scope_stack
                .last()
                .map_or(module_sym_id.as_str(), |f| f.symbol_id.as_str());

            // 3. References (calls, HTTP/SSE clients, env vars, raises/throws)
            extract_references(
                language,
                node,
                src,
                enclosing_sym,
                &mut references,
                &mut redaction_count,
            );

            if cursor.goto_first_child() {
                continue;
            }
        }

        if node == root {
            break;
        }
        if cursor.goto_next_sibling() {
            visited_children = false;
        } else if cursor.goto_parent() {
            visited_children = true;
        } else {
            break;
        }
    }

    let parse_status = if diagnostics.error_node_count > 0 || diagnostics.missing_node_count > 0 {
        ParseStatus::PartialRecovered
    } else {
        ParseStatus::Clean
    };

    FileUast {
        rel_path: rel_path.to_owned(),
        language,
        role: classify_file_role(rel_path, language),
        parse_status,
        loc,
        byte_size,
        approx_tokens,
        module_docstring,
        exports_all,
        imports,
        symbols,
        references,
        invariants: vec![],
        diagnostics,
        redaction_count,
        file_body_blake3: String::new(),
        file_iface_blake3: String::new(),
    }
}

fn extract_imports_and_exports(
    lang: LanguageId,
    node: Node<'_>,
    src: &[u8],
    imports: &mut Vec<ImportSpec>,
    exports_all: &mut Vec<String>,
) {
    let kind = node.kind();
    let line = (node.start_position().row + 1) as u32;

    match lang {
        LanguageId::Python => match kind {
            "import_statement" => {
                let txt = node_text(node, src);
                for part in txt.trim_start_matches("import").split(',') {
                    let p = part.trim();
                    if p.is_empty() {
                        continue;
                    }
                    let (module, alias) = if let Some((m, a)) = p.split_once(" as ") {
                        (m.trim().to_owned(), a.trim().to_owned())
                    } else {
                        (p.to_owned(), String::new())
                    };
                    imports.push(ImportSpec {
                        source_module: module,
                        imported_names: vec![],
                        alias,
                        is_relative: false,
                        relative_level: 0,
                        is_type_only: false,
                        line,
                    });
                }
            }
            "import_from_statement" => {
                let txt = node_text(node, src);
                let normalized = txt.replace('\n', " ");
                if let Some(rest) = normalized.trim().strip_prefix("from ") {
                    if let Some((mod_part, names_part)) = rest.split_once(" import ") {
                        let mod_trim = mod_part.trim();
                        let rel_level = mod_trim.chars().take_while(|&c| c == '.').count() as u8;
                        let source_module = mod_trim.trim_start_matches('.').to_owned();
                        let names_clean = names_part.trim().trim_matches(|c| c == '(' || c == ')');
                        let imported_names: Vec<String> = names_clean
                            .split(',')
                            .map(|s| {
                                s.trim()
                                    .split(" as ")
                                    .next()
                                    .unwrap_or("")
                                    .trim()
                                    .to_owned()
                            })
                            .filter(|s| !s.is_empty())
                            .collect();
                        imports.push(ImportSpec {
                            source_module,
                            imported_names,
                            alias: String::new(),
                            is_relative: rel_level > 0,
                            relative_level: rel_level,
                            is_type_only: false,
                            line,
                        });
                    }
                }
            }
            "assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    if node_text(left, src).trim() == "__all__" {
                        if let Some(right) = node.child_by_field_name("right") {
                            let rtxt = node_text(right, src);
                            for token in rtxt.split([',', '[', ']', '(', ')']) {
                                let name = strip_quotes(token.trim());
                                if !name.is_empty()
                                    && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                                {
                                    exports_all.push(name);
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        },
        LanguageId::Rust => match kind {
            "use_declaration" => {
                let txt = node_text(node, src).trim();
                let is_pub = txt.starts_with("pub ");
                let cleaned = txt
                    .trim_start_matches("pub(crate)")
                    .trim_start_matches("pub(super)")
                    .trim_start_matches("pub")
                    .trim()
                    .trim_start_matches("use ")
                    .trim_end_matches(';')
                    .trim();
                if is_pub && !cleaned.is_empty() {
                    exports_all.push(cleaned.to_owned());
                }
                if !cleaned.is_empty() {
                    let is_rel = cleaned.starts_with("self::") || cleaned.starts_with("super::");
                    imports.push(ImportSpec {
                        source_module: cleaned.to_owned(),
                        imported_names: vec![],
                        alias: String::new(),
                        is_relative: is_rel,
                        relative_level: if cleaned.starts_with("super::") { 1 } else { 0 },
                        is_type_only: false,
                        line,
                    });
                }
            }
            "mod_item" if node.child_by_field_name("body").is_none() => {
                // External `mod foo;` declaration acts as an import edge
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, src).trim();
                    if !name.is_empty() {
                        imports.push(ImportSpec {
                            source_module: format!("self::{name}"),
                            imported_names: vec![name.to_owned()],
                            alias: String::new(),
                            is_relative: true,
                            relative_level: 1,
                            is_type_only: false,
                            line,
                        });
                    }
                }
            }
            _ => {}
        },
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => match kind {
            "import_statement" => {
                let txt = node_text(node, src).trim();
                let is_type_only = txt.starts_with("import type ");
                if let Some(src_node) = node.child_by_field_name("source") {
                    let source_module = strip_quotes(node_text(src_node, src));
                    let is_rel = source_module.starts_with('.');
                    let mut names = Vec::new();
                    if let Some(brace_start) = txt.find('{') {
                        if let Some(brace_end) = txt[brace_start..].find('}') {
                            for item in txt[brace_start + 1..brace_start + brace_end].split(',') {
                                let n = item.trim().split(" as ").next().unwrap_or("").trim();
                                if !n.is_empty() {
                                    names.push(n.to_owned());
                                }
                            }
                        }
                    }
                    imports.push(ImportSpec {
                        source_module,
                        imported_names: names,
                        alias: String::new(),
                        is_relative: is_rel,
                        relative_level: if is_rel { 1 } else { 0 },
                        is_type_only,
                        line,
                    });
                }
            }
            "export_statement" => {
                let txt = node_text(node, src).trim();
                if let Some(src_node) = node.child_by_field_name("source") {
                    let source_module = strip_quotes(node_text(src_node, src));
                    exports_all.push(format!("reexport:{source_module}"));
                    imports.push(ImportSpec {
                        source_module: source_module.clone(),
                        imported_names: vec!["*".to_owned()],
                        alias: String::new(),
                        is_relative: source_module.starts_with('.'),
                        relative_level: if source_module.starts_with('.') { 1 } else { 0 },
                        is_type_only: false,
                        line,
                    });
                } else if txt.starts_with("export default ") {
                    exports_all.push("default".to_owned());
                }
            }
            _ => {}
        },
        LanguageId::C | LanguageId::Cpp => {
            if kind == "preproc_include" {
                if let Some(path_node) = node.child_by_field_name("path") {
                    let raw = node_text(path_node, src).trim();
                    let is_local = raw.starts_with('"');
                    let cleaned = raw.trim_matches(|c| c == '"' || c == '<' || c == '>');
                    if !cleaned.is_empty() {
                        imports.push(ImportSpec {
                            source_module: cleaned.to_owned(),
                            imported_names: vec![],
                            alias: String::new(),
                            is_relative: is_local,
                            relative_level: if is_local { 1 } else { 0 },
                            is_type_only: false,
                            line,
                        });
                    }
                }
            }
        }
        LanguageId::Go if kind == "import_spec" => {
            if let Some(path_node) = node.child_by_field_name("path") {
                let source_module = strip_quotes(node_text(path_node, src));
                let alias = node
                    .child_by_field_name("name")
                    .map(|n| node_text(n, src).trim().to_owned())
                    .unwrap_or_default();
                if !source_module.is_empty() {
                    imports.push(ImportSpec {
                        source_module,
                        imported_names: vec![],
                        alias,
                        is_relative: false,
                        relative_level: 0,
                        is_type_only: false,
                        line,
                    });
                }
            }
        }
        _ => {}
    }
}

fn extract_symbol_decl(
    lang: LanguageId,
    rel_path: &str,
    node: Node<'_>,
    src: &[u8],
    scope_stack: &[ScopeFrame],
    redaction_count: &mut u32,
) -> Option<SymbolDecl> {
    let kind_str = node.kind();

    let (sym_kind, name_opt, is_async, mut visibility, mut is_exported) = match lang {
        LanguageId::Python => match kind_str {
            "class_definition" => {
                let name = field_text(node, "name", src)?;
                let vis = if name.starts_with('_') {
                    Visibility::Private
                } else {
                    Visibility::Public
                };
                (
                    SymbolKind::Class,
                    Some(name),
                    false,
                    vis,
                    vis == Visibility::Public,
                )
            }
            "function_definition" => {
                // Suppress nested local helper closures inside functions/methods (Fix 6)
                if scope_stack
                    .last()
                    .is_some_and(|f| matches!(f.kind, SymbolKind::Function | SymbolKind::Method))
                {
                    return None;
                }
                let name = field_text(node, "name", src)?;
                let in_class = scope_stack
                    .last()
                    .is_some_and(|f| f.kind == SymbolKind::Class);
                let sk = if in_class {
                    SymbolKind::Method
                } else {
                    SymbolKind::Function
                };
                let txt = node_text(node, src);
                let is_a = txt.trim_start().starts_with("async ");
                let vis = if name.starts_with("__") && !name.ends_with("__") {
                    Visibility::Private
                } else if name.starts_with('_') && !name.ends_with("__") {
                    Visibility::Protected
                } else {
                    Visibility::Public
                };
                (sk, Some(name), is_a, vis, vis == Visibility::Public)
            }
            _ => return None,
        },
        LanguageId::Rust => match kind_str {
            "function_item" => {
                let name = field_text(node, "name", src)?;
                let txt = node_text(node, src);
                let mut vis = rust_visibility(txt);
                let is_a = txt.contains("async fn ");
                let in_impl = scope_stack
                    .last()
                    .is_some_and(|f| f.qualname.starts_with("impl:"));
                let in_pymethods = scope_stack.last().is_some_and(|f| f.in_pymethods_impl);
                if in_pymethods {
                    vis = Visibility::Public;
                }
                let sk = if in_impl {
                    SymbolKind::Method
                } else {
                    SymbolKind::Function
                };
                (
                    sk,
                    Some(name),
                    is_a,
                    vis,
                    vis == Visibility::Public || in_pymethods,
                )
            }
            "struct_item" => {
                let name = field_text(node, "name", src)?;
                let vis = rust_visibility(node_text(node, src));
                (
                    SymbolKind::Struct,
                    Some(name),
                    false,
                    vis,
                    vis == Visibility::Public,
                )
            }
            "enum_item" => {
                let name = field_text(node, "name", src)?;
                let vis = rust_visibility(node_text(node, src));
                (
                    SymbolKind::Enum,
                    Some(name),
                    false,
                    vis,
                    vis == Visibility::Public,
                )
            }
            "trait_item" => {
                let name = field_text(node, "name", src)?;
                let vis = rust_visibility(node_text(node, src));
                (
                    SymbolKind::TraitInterface,
                    Some(name),
                    false,
                    vis,
                    vis == Visibility::Public,
                )
            }
            "type_item" => {
                let name = field_text(node, "name", src)?;
                let vis = rust_visibility(node_text(node, src));
                (
                    SymbolKind::TypeAlias,
                    Some(name),
                    false,
                    vis,
                    vis == Visibility::Public,
                )
            }
            "const_item" | "static_item" => {
                let name = field_text(node, "name", src)?;
                let vis = rust_visibility(node_text(node, src));
                (
                    SymbolKind::Constant,
                    Some(name),
                    false,
                    vis,
                    vis == Visibility::Public,
                )
            }
            "macro_definition" => {
                let name = field_text(node, "name", src)?;
                (
                    SymbolKind::Macro,
                    Some(name),
                    false,
                    Visibility::Public,
                    true,
                )
            }
            "impl_item" => {
                let ty = field_text(node, "type", src)?;
                let clean_ty = ty
                    .split('<')
                    .next()
                    .unwrap_or(&ty)
                    .rsplit("::")
                    .next()
                    .unwrap_or(&ty)
                    .trim()
                    .to_owned();
                if clean_ty.is_empty() {
                    return None;
                }
                (
                    SymbolKind::Struct,
                    Some(format!("impl:{clean_ty}")),
                    false,
                    Visibility::CrateOrPackage,
                    false,
                )
            }
            "mod_item" if node.child_by_field_name("body").is_some() => {
                let name = field_text(node, "name", src)?;
                (
                    SymbolKind::Module,
                    Some(format!("mod:{name}")),
                    false,
                    Visibility::Private,
                    false,
                )
            }
            _ => return None,
        },
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => match kind_str {
            "class_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = parent_is_export(node);
                (
                    SymbolKind::Class,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::Private
                    },
                    exp,
                )
            }
            "interface_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = parent_is_export(node);
                (
                    SymbolKind::TraitInterface,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::Private
                    },
                    exp,
                )
            }
            "type_alias_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = parent_is_export(node);
                (
                    SymbolKind::TypeAlias,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::Private
                    },
                    exp,
                )
            }
            "enum_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = parent_is_export(node);
                (
                    SymbolKind::Enum,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::Private
                    },
                    exp,
                )
            }
            "function_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = parent_is_export(node);
                let is_a = node_text(node, src).trim_start().starts_with("async ");
                (
                    SymbolKind::Function,
                    Some(name),
                    is_a,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::Private
                    },
                    exp,
                )
            }
            "method_definition" => {
                let name = field_text(node, "name", src)?;
                let is_a = node_text(node, src).trim_start().starts_with("async ");
                (
                    SymbolKind::Method,
                    Some(name),
                    is_a,
                    Visibility::Public,
                    true,
                )
            }
            _ => return None,
        },
        LanguageId::C | LanguageId::Cpp => match kind_str {
            "function_definition" => {
                let name = extract_c_func_name(node, src)?;
                let txt = node_text(node, src);
                let is_static = txt.trim_start().starts_with("static ");
                let vis = if is_static {
                    Visibility::Private
                } else {
                    Visibility::Public
                };
                (SymbolKind::Function, Some(name), false, vis, !is_static)
            }
            "struct_specifier" | "class_specifier" => {
                // Only declarations with a body (skip forward refs inside params)
                node.child_by_field_name("body")?;
                let name = field_text(node, "name", src)?;
                let sk = if kind_str == "class_specifier" {
                    SymbolKind::Class
                } else {
                    SymbolKind::Struct
                };
                (sk, Some(name), false, Visibility::Public, true)
            }
            "enum_specifier" => {
                node.child_by_field_name("body")?;
                let name = field_text(node, "name", src)?;
                (
                    SymbolKind::Enum,
                    Some(name),
                    false,
                    Visibility::Public,
                    true,
                )
            }
            _ => return None,
        },
        LanguageId::Go => match kind_str {
            "function_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = name.chars().next().is_some_and(char::is_uppercase);
                (
                    SymbolKind::Function,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::CrateOrPackage
                    },
                    exp,
                )
            }
            "method_declaration" => {
                let name = field_text(node, "name", src)?;
                let exp = name.chars().next().is_some_and(char::is_uppercase);
                (
                    SymbolKind::Method,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::CrateOrPackage
                    },
                    exp,
                )
            }
            "type_spec" => {
                let name = field_text(node, "name", src)?;
                let exp = name.chars().next().is_some_and(char::is_uppercase);
                let ty_node = node.child_by_field_name("type");
                let sk = match ty_node.map(|n| n.kind()) {
                    Some("struct_type") => SymbolKind::Struct,
                    Some("interface_type") => SymbolKind::TraitInterface,
                    _ => SymbolKind::TypeAlias,
                };
                (
                    sk,
                    Some(name),
                    false,
                    if exp {
                        Visibility::Public
                    } else {
                        Visibility::CrateOrPackage
                    },
                    exp,
                )
            }
            _ => return None,
        },
        _ => return None,
    };

    let name = name_opt?;
    if name.is_empty() {
        return None;
    }

    // Build qualname and parent_symbol_id (skip synthetic `mod:` containers from qualname)
    let (parent_symbol_id, qualname) = if let Some(parent) = scope_stack
        .iter()
        .rev()
        .find(|f| !f.qualname.starts_with("mod:"))
    {
        let p_qual = parent
            .qualname
            .strip_prefix("impl:")
            .unwrap_or(&parent.qualname);
        (parent.symbol_id.clone(), format!("{p_qual}.{name}"))
    } else {
        (String::new(), name.clone())
    };
    let symbol_id = format!("{rel_path}::{qualname}");

    // Collect decorators / Rust attributes and inherit enclosing #[cfg(test)] / #[pymethods]
    let mut decorators_or_attrs = collect_decorators_or_attrs(lang, node, src, redaction_count);
    if scope_stack.last().is_some_and(|f| f.in_cfg_test)
        && !decorators_or_attrs.iter().any(|d| d.contains("cfg(test)"))
    {
        decorators_or_attrs.push("#[cfg(test)]".to_owned());
    }
    if scope_stack.last().is_some_and(|f| f.in_pymethods_impl)
        && !decorators_or_attrs.iter().any(|d| d.contains("pymethods"))
    {
        decorators_or_attrs.push("#[pymethods]".to_owned());
    }

    // Promote Rust #[py*] / FFI / Python route & CLI decorators as exported
    if decorators_or_attrs.iter().any(|d| {
        d.contains("pyfunction")
            || d.contains("pyclass")
            || d.contains("pymodule")
            || d.contains("pymethods")
            || d.contains("wasm_bindgen")
            || d.contains("napi")
            || d.contains("no_mangle")
            || d.contains(".command(")
            || d.contains(".get(")
            || d.contains(".post(")
            || d.contains(".put(")
            || d.contains(".delete(")
            || d.contains(".patch(")
            || d.contains(".route(")
            || d.contains(".websocket(")
    }) {
        is_exported = true;
        visibility = Visibility::Public;
    }

    // Signature: take text up to body start (or first line), scrub & normalize
    let raw_sig = extract_signature(node, src);
    let (scrubbed_sig, r1) = scrub_text_tier1(&raw_sig);
    *redaction_count += r1;
    let signature = normalize_single_line(&sanitize_host_paths(&scrubbed_sig), 240);

    // Docstring (Python body first string, or preceding doc comments in Rust/TS/Go/C++)
    let raw_doc = extract_docstring(lang, node, src);
    let (scrubbed_doc, r2) = scrub_text_tier1(&raw_doc);
    *redaction_count += r2;
    let docstring = first_paragraph(&sanitize_host_paths(&scrubbed_doc), 280);

    // Params & return type
    let params = extract_params(node, src, redaction_count);
    let return_type = node
        .child_by_field_name("return_type")
        .or_else(|| node.child_by_field_name("result"))
        .map(|n| {
            normalize_single_line(
                node_text(n, src)
                    .trim_start_matches("->")
                    .trim_start_matches(':'),
                80,
            )
        })
        .unwrap_or_default();

    // Bases / traits
    let bases_or_traits = extract_bases_or_traits(lang, node, src);

    let span = node_span(node);
    let sym_loc = span
        .end_line
        .saturating_sub(span.start_line)
        .saturating_add(1);
    let cyclomatic_complexity = compute_cyclomatic_complexity(node);

    // Per-symbol two-tier BLAKE3 hashes (0x01 Body, 0x02 Interface)
    let norm_body = normalized_body_tokens(node, src);
    let body_blake3 = domain_blake3_hex(DOMAIN_UAST_BODY, norm_body.as_bytes());
    let iface_proj = serde_json::json!({
        "symbol_id": &symbol_id,
        "kind": sym_kind,
        "visibility": visibility,
        "is_async": is_async,
        "is_exported": is_exported,
        "signature": &signature,
        "params": &params,
        "return_type": &return_type,
        "decorators_or_attrs": &decorators_or_attrs,
        "bases_or_traits": &bases_or_traits,
    });
    let iface_blake3 = commit_jcs_value(DOMAIN_UAST_INTERFACE, &iface_proj)
        .unwrap_or_else(|_| domain_blake3_hex(DOMAIN_UAST_INTERFACE, signature.as_bytes()));

    Some(SymbolDecl {
        symbol_id,
        name,
        qualname,
        parent_symbol_id,
        kind: sym_kind,
        visibility,
        is_async,
        is_exported,
        span,
        signature,
        params,
        return_type,
        decorators_or_attrs,
        bases_or_traits,
        docstring,
        cyclomatic_complexity,
        loc: sym_loc,
        body_blake3,
        iface_blake3,
    })
}

fn extract_references(
    lang: LanguageId,
    node: Node<'_>,
    src: &[u8],
    enclosing_sym: &str,
    references: &mut Vec<RawReference>,
    redaction_count: &mut u32,
) {
    let kind = node.kind();
    let line = (node.start_position().row + 1) as u32;

    let is_call = matches!(kind, "call" | "call_expression" | "new_expression");
    if is_call {
        let func_node = node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("constructor"));
        if let Some(fn_node) = func_node {
            let target_expr = normalize_single_line(node_text(fn_node, src), 120);
            if target_expr.is_empty() {
                return;
            }
            let receiver_expr = if let Some((recv, _)) = target_expr.rsplit_once('.') {
                recv.to_owned()
            } else if let Some((recv, _)) = target_expr.rsplit_once("::") {
                recv.to_owned()
            } else {
                String::new()
            };

            let raw_arg0 = extract_first_string_arg(node, src);
            let (scrubbed_arg0, r) = if raw_arg0.is_empty() {
                (String::new(), 0)
            } else {
                scrub_string_literal(&raw_arg0, Some(&target_expr))
            };
            *redaction_count += r;
            let literal_arg0 = truncate_chars(&sanitize_host_paths(&scrubbed_arg0), 160);

            let ref_kind = classify_call_ref(&target_expr, kind);
            references.push(RawReference {
                from_symbol_id: enclosing_sym.to_owned(),
                target_expr,
                receiver_expr,
                literal_arg0,
                kind: ref_kind,
                line,
            });
        }
        return;
    }

    // JS/TS process.env.FOO member access
    if matches!(
        lang,
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript
    ) && kind == "member_expression"
    {
        let txt = node_text(node, src).trim();
        if let Some(var) = txt.strip_prefix("process.env.") {
            if !var.is_empty() && var.chars().all(|c| c.is_alphanumeric() || c == '_') {
                references.push(RawReference {
                    from_symbol_id: enclosing_sym.to_owned(),
                    target_expr: "process.env".to_owned(),
                    receiver_expr: "process.env".to_owned(),
                    literal_arg0: var.to_owned(),
                    kind: RefKind::EnvVarRead,
                    line,
                });
            }
        }
    }

    // Python os.environ["FOO"]
    if lang == LanguageId::Python && kind == "subscript" {
        let txt = node_text(node, src).trim();
        if txt.starts_with("os.environ[") {
            let inner = txt.trim_start_matches("os.environ[").trim_end_matches(']');
            let var = strip_quotes(inner);
            if !var.is_empty() {
                references.push(RawReference {
                    from_symbol_id: enclosing_sym.to_owned(),
                    target_expr: "os.environ".to_owned(),
                    receiver_expr: "os.environ".to_owned(),
                    literal_arg0: var,
                    kind: RefKind::EnvVarRead,
                    line,
                });
            }
        }
    }

    // Raise / throw statements
    if kind == "raise_statement" || kind == "throw_statement" {
        let txt = normalize_single_line(node_text(node, src), 120);
        let exc = txt
            .trim_start_matches("raise ")
            .trim_start_matches("throw ")
            .trim_start_matches("new ")
            .split('(')
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        if !exc.is_empty() {
            references.push(RawReference {
                from_symbol_id: enclosing_sym.to_owned(),
                target_expr: exc,
                receiver_expr: String::new(),
                literal_arg0: String::new(),
                kind: RefKind::RaiseOrThrow,
                line,
            });
        }
    }
}

fn classify_call_ref(target_expr: &str, node_kind: &str) -> RefKind {
    let lower = target_expr.to_ascii_lowercase();
    if lower == "os.getenv"
        || lower == "os.environ.get"
        || lower == "std::env::var"
        || lower == "env::var"
        || lower == "os.getenv"
        || lower == "getenv"
    {
        return RefKind::EnvVarRead;
    }
    if lower == "eventsource"
        || lower == "websocket"
        || lower.ends_with(".eventsource")
        || lower.ends_with(".websocket")
    {
        return RefKind::SseClientOpen;
    }
    if lower == "fetch"
        || lower.starts_with("axios.")
        || lower == "axios"
        || lower.ends_with(".fetch")
        || lower.contains("reqwest::")
    {
        return RefKind::HttpClientCall;
    }
    if node_kind == "new_expression" {
        return RefKind::Instantiation;
    }
    RefKind::Call
}

fn extract_first_string_arg(call_node: Node<'_>, src: &[u8]) -> String {
    let args = call_node.child_by_field_name("arguments").or_else(|| {
        let mut c = call_node.walk();
        let found = call_node
            .children(&mut c)
            .find(|n| n.kind() == "argument_list" || n.kind() == "arguments");
        found
    });
    let Some(args_node) = args else {
        return String::new();
    };
    let mut c = args_node.walk();
    for child in args_node.named_children(&mut c) {
        let target = if child.kind() == "keyword_argument" {
            child.child_by_field_name("value").unwrap_or(child)
        } else {
            child
        };
        let k = target.kind();
        if k.contains("string")
            || k == "template_string"
            || k == "interpreted_string_literal"
            || k == "raw_string_literal"
        {
            return strip_quotes(node_text(target, src));
        }
        // Only inspect first 2 arguments (e.g. include_router(router, prefix="/api/v1"))
        if child.kind() != "identifier" && child.kind() != "attribute" {
            break;
        }
    }
    String::new()
}

fn field_text(node: Node<'_>, field: &str, src: &[u8]) -> Option<String> {
    node.child_by_field_name(field)
        .map(|n| node_text(n, src).trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn rust_visibility(text: &str) -> Visibility {
    let t = text.trim_start();
    if t.starts_with("pub(crate)") || t.starts_with("pub(super)") || t.starts_with("pub(in ") {
        Visibility::CrateOrPackage
    } else if t.starts_with("pub ") {
        Visibility::Public
    } else {
        Visibility::Private
    }
}

fn parent_is_export(node: Node<'_>) -> bool {
    node.parent()
        .is_some_and(|p| p.kind() == "export_statement")
}

fn extract_c_func_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    let mut cur = node.child_by_field_name("declarator")?;
    for _ in 0..8 {
        match cur.kind() {
            "identifier" | "field_identifier" | "qualified_identifier" => {
                return Some(node_text(cur, src).trim().to_owned());
            }
            _ => {
                if let Some(inner) = cur.child_by_field_name("declarator") {
                    cur = inner;
                } else {
                    break;
                }
            }
        }
    }
    None
}

fn collect_decorators_or_attrs(
    lang: LanguageId,
    node: Node<'_>,
    src: &[u8],
    redaction_count: &mut u32,
) -> Vec<String> {
    let mut attrs = Vec::new();
    match lang {
        LanguageId::Python => {
            if let Some(parent) = node.parent() {
                if parent.kind() == "decorated_definition" {
                    let mut c = parent.walk();
                    for ch in parent.children(&mut c) {
                        if ch.kind() == "decorator" {
                            let (scrubbed, r) = scrub_text_tier1(node_text(ch, src));
                            *redaction_count += r;
                            attrs.push(normalize_single_line(&sanitize_host_paths(&scrubbed), 160));
                        }
                    }
                }
            }
        }
        LanguageId::Rust => {
            let mut prev = node.prev_sibling();
            while let Some(sib) = prev {
                if sib.kind() == "attribute_item" {
                    let (scrubbed, r) = scrub_text_tier1(node_text(sib, src));
                    *redaction_count += r;
                    attrs.push(normalize_single_line(&sanitize_host_paths(&scrubbed), 160));
                    prev = sib.prev_sibling();
                } else if sib.kind() == "line_comment" || sib.kind() == "block_comment" {
                    prev = sib.prev_sibling();
                } else {
                    break;
                }
            }
            attrs.reverse();
        }
        LanguageId::C | LanguageId::Cpp => {
            if let Some(parent) = node.parent() {
                if parent.kind() == "linkage_specification" {
                    attrs.push("extern \"C\"".to_owned());
                }
            }
        }
        _ => {}
    }
    attrs
}

fn extract_signature(node: Node<'_>, src: &[u8]) -> String {
    let full = node_text(node, src);
    if let Some(body) = node.child_by_field_name("body") {
        let rel_end = body.start_byte().saturating_sub(node.start_byte());
        if rel_end > 0 && rel_end <= full.len() {
            return full[..rel_end]
                .trim()
                .trim_end_matches('{')
                .trim()
                .to_owned();
        }
    }
    full.lines().next().unwrap_or(full).trim().to_owned()
}

fn extract_docstring(lang: LanguageId, node: Node<'_>, src: &[u8]) -> String {
    if lang == LanguageId::Python {
        if let Some(body) = node.child_by_field_name("body") {
            if let Some(first) = body.named_child(0) {
                if first.kind() == "expression_statement" {
                    if let Some(inner) = first.named_child(0) {
                        if inner.kind() == "string" {
                            return strip_quotes(node_text(inner, src));
                        }
                    }
                }
            }
        }
        return String::new();
    }

    // Preceding doc comments for Rust / TS / JS / Go / C / C++
    let mut lines = Vec::new();
    let mut prev = node.prev_sibling();
    while let Some(sib) = prev {
        let k = sib.kind();
        if k == "line_comment" || k == "block_comment" || k == "comment" {
            let txt = node_text(sib, src).trim();
            // Never attach Rust inner module doc comments (`//!`) to an item
            if txt.starts_with("//!") {
                break;
            }
            if txt.starts_with("///") || txt.starts_with("/**") || txt.starts_with("//") {
                let cleaned = txt
                    .trim_start_matches("///")
                    .trim_start_matches("/**")
                    .trim_start_matches("//")
                    .trim_end_matches("*/")
                    .trim();
                lines.push(cleaned.to_owned());
            }
            prev = sib.prev_sibling();
        } else if k == "attribute_item" {
            prev = sib.prev_sibling();
        } else {
            break;
        }
        if lines.len() >= 6 {
            break;
        }
    }
    lines.reverse();
    lines.join(" ")
}

fn extract_params(node: Node<'_>, src: &[u8], redaction_count: &mut u32) -> Vec<ParamSpec> {
    let Some(params_node) = node.child_by_field_name("parameters") else {
        return vec![];
    };
    let mut out = Vec::new();
    let mut c = params_node.walk();
    for ch in params_node.named_children(&mut c) {
        let raw = node_text(ch, src).trim();
        if raw.is_empty() || raw == "self" || raw == "&self" || raw == "&mut self" || raw == "cls" {
            continue;
        }
        let (lhs, default_raw) = if let Some((l, r)) = raw.split_once('=') {
            (l.trim(), r.trim())
        } else {
            (raw, "")
        };
        let (name_raw, type_raw) = if let Some((n, t)) = lhs.split_once(':') {
            (n.trim(), t.trim())
        } else {
            (lhs, "")
        };
        let name = normalize_single_line(name_raw, 48);
        if name.is_empty() {
            continue;
        }
        let (scrubbed_def, r) = if default_raw.is_empty() {
            (String::new(), 0)
        } else {
            scrub_string_literal(strip_quotes(default_raw).as_str(), Some(&name))
        };
        *redaction_count += r;
        out.push(ParamSpec {
            name,
            type_annotation: normalize_single_line(type_raw, 80),
            default_expr: truncate_chars(&sanitize_host_paths(&scrubbed_def), 64),
        });
        if out.len() >= 16 {
            break;
        }
    }
    out
}

fn extract_bases_or_traits(lang: LanguageId, node: Node<'_>, src: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    match lang {
        LanguageId::Python => {
            if let Some(supers) = node.child_by_field_name("superclasses") {
                let txt = node_text(supers, src)
                    .trim()
                    .trim_matches(|c| c == '(' || c == ')');
                for b in txt.split(',') {
                    let clean = b.trim();
                    if !clean.is_empty() {
                        out.push(clean.to_owned());
                    }
                }
            }
        }
        LanguageId::Rust if node.kind() == "impl_item" => {
            if let Some(tr) = node.child_by_field_name("trait") {
                out.push(normalize_single_line(node_text(tr, src), 80));
            }
        }
        _ => {}
    }
    out
}

fn strip_quotes(s: &str) -> String {
    let t = s.trim();
    for q in ["\"\"\"", "'''", "\"", "'", "`"] {
        if t.len() >= q.len() * 2 && t.starts_with(q) && t.ends_with(q) {
            return t[q.len()..t.len() - q.len()].to_owned();
        }
    }
    t.to_owned()
}

fn first_paragraph(s: &str, max_chars: usize) -> String {
    let para = s.split("\n\n").next().unwrap_or(s);
    normalize_single_line(para, max_chars)
}

#[cfg(test)]
mod tests {
    use crate::uast::{parse_file_uast, LanguageId, ParseStatus};

    #[test]
    fn recovers_without_panics_on_syntax_broken_python_rust_and_ts() {
        let broken_py =
            "def healthy(x: int) -> int:\n    return x + 1\n\ndef broken(a, b:\n    if (\n";
        let uast_py = parse_file_uast("broken.py", broken_py.len() as u64, broken_py);
        assert_eq!(uast_py.language, LanguageId::Python);
        assert_eq!(uast_py.parse_status, ParseStatus::PartialRecovered);
        assert!(
            uast_py.diagnostics.error_node_count > 0 || uast_py.diagnostics.missing_node_count > 0
        );
        assert!(uast_py.symbols.iter().any(|s| s.name == "healthy"));

        let broken_rs = "pub fn ok_fn() -> u32 { 7 }\npub fn bad_fn( { let x = ;\n";
        let uast_rs = parse_file_uast("broken.rs", broken_rs.len() as u64, broken_rs);
        assert_eq!(uast_rs.parse_status, ParseStatus::PartialRecovered);
        assert!(uast_rs.symbols.iter().any(|s| s.name == "ok_fn"));

        let broken_ts = "export function greet(name: string): string { return name; }\nexport class Bad { foo( {\n";
        let uast_ts = parse_file_uast("broken.ts", broken_ts.len() as u64, broken_ts);
        assert_eq!(uast_ts.parse_status, ParseStatus::PartialRecovered);
        assert!(uast_ts.symbols.iter().any(|s| s.name == "greet"));
    }

    #[test]
    fn two_tier_hashes_distinguish_formatting_body_and_interface_edits() {
        let v1 = "pub fn compute(x: i32) -> i32 {\n    x + 1\n}\n";
        let v_fmt = "pub fn compute(x: i32) -> i32 {   // formatting comment\n\n    x + 1\n}\n";
        let v_body = "pub fn compute(x: i32) -> i32 {\n    x * 2\n}\n";
        let v_iface = "pub fn compute(x: i64) -> i64 {\n    x * 2\n}\n";

        let u1 = parse_file_uast("src/math.rs", v1.len() as u64, v1);
        let u_fmt = parse_file_uast("src/math.rs", v_fmt.len() as u64, v_fmt);
        let u_body = parse_file_uast("src/math.rs", v_body.len() as u64, v_body);
        let u_iface = parse_file_uast("src/math.rs", v_iface.len() as u64, v_iface);

        // Formatting-only edit leaves BOTH body (0x01) and interface (0x02) hashes identical
        assert_eq!(u1.file_body_blake3, u_fmt.file_body_blake3);
        assert_eq!(u1.file_iface_blake3, u_fmt.file_iface_blake3);

        // Body-only edit moves body hash (0x01) while keeping interface hash (0x02) unchanged!
        assert_ne!(u1.file_body_blake3, u_body.file_body_blake3);
        assert_eq!(u1.file_iface_blake3, u_body.file_iface_blake3);

        // Interface edit moves BOTH hashes
        assert_ne!(u_body.file_iface_blake3, u_iface.file_iface_blake3);
        assert_ne!(u_body.file_body_blake3, u_iface.file_body_blake3);
    }
}
