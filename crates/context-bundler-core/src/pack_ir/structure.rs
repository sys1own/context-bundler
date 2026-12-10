//! Language-aware structural extraction shared by `pack-ir`, the Stage-2 scaffolders, Gate 1 parity,
//! and the Mode-2 AST splicer.
//!
//! Every source file is decomposed, losslessly except for function/method bodies, into:
//! * `imports`  - preamble and import statements, in source order,
//! * `head`     - type declarations, constants and every other non-function item, verbatim,
//! * `tail`     - executable top-level statements that must follow definitions (Python/JS/TS),
//! * `units`    - top-level functions and container members (the only places bodies are abstracted),
//! * `containers` - shells (Rust `impl`, Python/TS/C++ `class`, C++ `namespace`) with a member marker,
//! * `test_fragments` - Rust `#[cfg(test)]`/`#[test]` items routed to the oracle.

use tree_sitter::{Language, Node, Parser};

use crate::uast::LanguageId;
use context_ir::schema::MEMBERS_MARKER;

pub const MARKER_KEYWORDS: &[&str] = &["INVARIANT:", "SAFETY:", "CONTRACT:", "!INV"];

pub fn ts_language(lang: LanguageId) -> Option<Language> {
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

pub fn is_compilable_language(lang: LanguageId) -> bool {
    ts_language(lang).is_some()
}

/// Lower-case language tag used inside `cbir.v1` (`@@module lang="..."`), matching `LanguageId`'s serde name.
pub fn language_tag(lang: LanguageId) -> &'static str {
    match lang {
        LanguageId::Python => "PYTHON",
        LanguageId::Rust => "RUST",
        LanguageId::TypeScript => "TYPESCRIPT",
        LanguageId::Tsx => "TSX",
        LanguageId::JavaScript => "JAVASCRIPT",
        LanguageId::C => "C",
        LanguageId::Cpp => "CPP",
        LanguageId::Go => "GO",
        LanguageId::Toml => "TOML",
        LanguageId::Json => "JSON",
        LanguageId::Yaml => "YAML",
        LanguageId::Sql => "SQL",
        LanguageId::Dockerfile => "DOCKERFILE",
        LanguageId::Html => "HTML",
        LanguageId::Markdown => "MARKDOWN",
        LanguageId::LaTeX => "LATEX",
        LanguageId::UnknownText => "UNKNOWN",
    }
}

pub fn language_from_tag(tag: &str) -> Option<LanguageId> {
    Some(match tag.to_ascii_uppercase().as_str() {
        "PYTHON" => LanguageId::Python,
        "RUST" => LanguageId::Rust,
        "TYPESCRIPT" => LanguageId::TypeScript,
        "TSX" => LanguageId::Tsx,
        "JAVASCRIPT" => LanguageId::JavaScript,
        "C" => LanguageId::C,
        "CPP" => LanguageId::Cpp,
        "GO" => LanguageId::Go,
        _ => return None,
    })
}

/// Facts gathered from a function body used for `@verbatim` promotion and self-consistency checks.
/// Syntactic shape of one call, used for precise (type-free) callee resolution.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct CallSite {
    pub leaf: String,
    /// Last simple path segment or receiver identifier before the callee (`Ledger` in `Ledger::new`, `money` in `money.f()`).
    pub qualifier: String,
    /// Receiver is `self`, `this` or `Self`.
    pub self_recv: bool,
    /// Receiver is a non-trivial expression (`self.items.len()`, `f().g()`), which cannot be resolved without types.
    pub has_complex_receiver: bool,
}

/// Classify the callee expression `ft` of a call.
pub fn call_site_shape(ft: &str) -> (String, bool, bool) {
    let ft = ft.trim();
    let is_ident = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_');
    if let Some(p) = ft.rfind("::") {
        let prefix = &ft[..p];
        let seg = prefix.rsplit("::").next().unwrap_or(prefix).trim();
        if seg == "Self" || seg == "self" {
            return (String::new(), true, false);
        }
        return if is_ident(seg) {
            (seg.to_owned(), false, false)
        } else {
            (String::new(), false, true)
        };
    }
    let cut = ft
        .rfind("->")
        .map(|i| (i, 2))
        .or_else(|| ft.rfind('.').map(|i| (i, 1)));
    if let Some((i, w)) = cut {
        let _ = w;
        let prefix = ft[..i].trim();
        if matches!(prefix, "self" | "this" | "Self") {
            return (String::new(), true, false);
        }
        return if is_ident(prefix) {
            (prefix.to_owned(), false, false)
        } else {
            (String::new(), false, true)
        };
    }
    (String::new(), false, false)
}

#[derive(Debug, Clone, Default)]
pub struct UnitFacts {
    pub callees: Vec<String>,
    pub call_sites: Vec<CallSite>,
    pub literals: Vec<String>,
    pub has_unsafe: bool,
    pub has_asm_or_simd: bool,
    pub bit_ops_in_loops: usize,
    pub long_regex: bool,
    pub body_loc: usize,
    pub pragma_verbatim: bool,
    pub complexity: u32,
}

#[derive(Debug, Clone)]
pub struct ExtractedUnit {
    pub name: String,
    pub qualname: String,
    pub kind: String, // "function" | "method"
    pub visibility: String,
    pub attrs: Vec<String>,
    pub signature: String,
    /// Comment payloads (`INVARIANT: ...`) found on attached header comments and inside the body.
    pub invariants: Vec<String>,
    pub container: Option<usize>,
    /// Full removal range (attached attrs/comments + item).
    pub range: (usize, usize),
    /// Range of the body node (braces included for brace languages; the `block` for Python).
    pub body_range: (usize, usize),
    /// First column of the line on which the unit's item starts (indentation in columns).
    pub indent_cols: usize,
    pub text: String,
    pub facts: UnitFacts,
}

#[derive(Debug, Clone)]
pub struct ContainerInfo {
    pub id: String,
    pub kind: String, // "impl" | "class" | "namespace"
    pub shell: String,
    pub range: (usize, usize),
    pub members: Vec<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct ModuleStructure {
    pub imports: Vec<String>,
    pub head_items: Vec<String>,
    pub types_verbatim: String,
    pub tail_verbatim: String,
    pub containers: Vec<ContainerInfo>,
    pub units: Vec<ExtractedUnit>,
    /// Rust test items (`#[cfg(test)] mod`, `#[test] fn`) routed to the oracle bucket.
    pub test_fragments: Vec<String>,
    pub error_nodes: u32,
    pub missing_nodes: u32,
    pub whole_file_head: bool,
}

enum Slot {
    Import(String),
    Head(String),
    Tail(String),
    Test(String),
}

struct Builder<'s> {
    src: &'s str,
    lang: LanguageId,
    slots: Vec<Slot>,
    containers: Vec<ContainerInfo>,
    units: Vec<ExtractedUnit>,
    preamble_open: bool,
}

fn row_end(n: Node) -> usize {
    let e = n.end_position();
    if e.column == 0 && e.row > n.start_position().row {
        e.row - 1
    } else {
        e.row
    }
}

fn is_comment_kind(k: &str) -> bool {
    matches!(k, "line_comment" | "block_comment" | "comment")
}

fn marker_payloads(comment_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in comment_text.lines() {
        let t = line.trim();
        if MARKER_KEYWORDS.iter().any(|k| t.contains(k)) {
            let mut s = t;
            for lead in ["///", "//!", "//", "/**", "/*", "#", "*/", "*"] {
                if let Some(rest) = s.strip_prefix(lead) {
                    s = rest.trim_start();
                    break;
                }
            }
            let s = s.trim_end_matches("*/").trim();
            if !s.is_empty() {
                out.push(s.to_owned());
            }
        }
    }
    out
}

pub fn collect_marker_payloads(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let is_comment =
            t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") || t.starts_with('*');
        if is_comment && MARKER_KEYWORDS.iter().any(|k| t.contains(k)) {
            for p in marker_payloads(t) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn first_line_indent(src: &str, byte: usize) -> usize {
    let line_start = src[..byte].rfind('\n').map(|p| p + 1).unwrap_or(0);
    src[line_start..byte]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .count()
}

fn line_start(src: &str, byte: usize) -> usize {
    src[..byte].rfind('\n').map(|p| p + 1).unwrap_or(0)
}

fn line_end_incl(src: &str, byte: usize) -> usize {
    match src[byte..].find('\n') {
        Some(p) => byte + p + 1,
        None => src.len(),
    }
}

impl<'s> Builder<'s> {
    fn text(&self, n: Node) -> &'s str {
        &self.src[n.start_byte()..n.end_byte()]
    }

    /// Walk back over contiguous attribute/decorator/comment siblings.
    /// Returns `(start_byte_all, start_byte_attrs_or_markers, attrs, marker_payloads)`.
    fn attached(&self, node: Node) -> (usize, usize, Vec<String>, Vec<String>) {
        let mut all_start = node.start_byte();
        let mut sig_start = node.start_byte();
        let mut attrs: Vec<String> = Vec::new();
        let mut payloads: Vec<String> = Vec::new();
        let mut next_row = node.start_position().row;
        let mut cur = node.prev_sibling();
        while let Some(p) = cur {
            let k = p.kind();
            let is_attr = matches!(k, "attribute_item" | "decorator");
            let is_comment = is_comment_kind(k);
            if !(is_attr || is_comment) {
                break;
            }
            if next_row.saturating_sub(row_end(p)) > 1 {
                break;
            }
            let t = self.text(p);
            if is_attr {
                attrs.insert(0, t.trim().to_owned());
                sig_start = p.start_byte();
            } else {
                let pl = marker_payloads(t);
                if !pl.is_empty() {
                    sig_start = p.start_byte();
                    for x in pl.into_iter().rev() {
                        payloads.insert(0, x);
                    }
                }
            }
            all_start = p.start_byte();
            next_row = p.start_position().row;
            cur = p.prev_sibling();
        }
        (all_start, sig_start, attrs, payloads)
    }

    fn walk_facts(&self, body: Node, sig: &str) -> UnitFacts {
        let mut f = UnitFacts::default();
        if sig.split_whitespace().any(|w| w == "unsafe") {
            f.has_unsafe = true;
        }
        fn rec(b: &Builder, n: Node, loop_depth: usize, depth: usize, f: &mut UnitFacts) {
            if depth > 300 {
                return;
            }
            let k = n.kind();
            let in_loop = loop_depth > 0;
            match k {
                "unsafe_block" => f.has_unsafe = true,
                "asm_statement" | "gnu_asm_expression" | "asm_expression" | "asm_declaration" => {
                    f.has_asm_or_simd = true
                }
                "macro_invocation" => {
                    if let Some(m) = n.child_by_field_name("macro") {
                        let name = b.text(m);
                        let leaf = name.rsplit("::").next().unwrap_or(name);
                        if matches!(leaf, "asm" | "global_asm" | "llvm_asm") {
                            f.has_asm_or_simd = true;
                        }
                        f.callees.push(format!("{leaf}!"));
                    }
                }
                "call_expression" | "call" | "new_expression" => {
                    if let Some(func) = n
                        .child_by_field_name("function")
                        .or_else(|| n.child_by_field_name("constructor"))
                    {
                        let ft = b.text(func);
                        let leaf = callee_leaf(ft);
                        if !leaf.is_empty() {
                            if leaf.starts_with("_mm")
                                || leaf.starts_with("vld")
                                || leaf.starts_with("vst")
                                || leaf.starts_with("__builtin_")
                                || ft.contains("arch::")
                                || leaf.starts_with("_mm256")
                            {
                                f.has_asm_or_simd = true;
                            }
                            f.callees.push(leaf.to_owned());
                            let (qualifier, self_recv, complex) = call_site_shape(ft);
                            let site = CallSite {
                                leaf: leaf.to_owned(),
                                qualifier,
                                self_recv,
                                has_complex_receiver: complex,
                            };
                            if !f.call_sites.contains(&site) {
                                f.call_sites.push(site);
                            }
                        }
                        let lower = ft.to_ascii_lowercase();
                        if lower.contains("regex") || lower.contains("compile") {
                            if let Some(args) = n.child_by_field_name("arguments") {
                                let at = b.text(args);
                                if string_literals_in(at)
                                    .iter()
                                    .any(|s| s.chars().count() > 40)
                                {
                                    f.long_regex = true;
                                }
                            }
                        }
                    }
                    f.complexity += 0;
                }
                "token_tree" => {
                    // Calls inside macro arguments (`format!("{}", f(x))`) are opaque token trees to the grammar.
                    let mut kids: Vec<Node> = Vec::new();
                    let mut c = n.walk();
                    for ch in n.children(&mut c) {
                        kids.push(ch);
                    }
                    for i in 0..kids.len() {
                        if kids[i].kind() != "identifier" {
                            continue;
                        }
                        let Some(next) = kids.get(i + 1) else {
                            continue;
                        };
                        if next.kind() != "token_tree" || !b.text(*next).starts_with('(') {
                            continue;
                        }
                        let leaf = b.text(kids[i]).to_owned();
                        let prev = i.checked_sub(1).map(|p| b.text(kids[p]));
                        let (qualifier, self_recv, complex) = match prev {
                            Some(".") => (String::new(), false, true),
                            Some("::") => {
                                let q = i
                                    .checked_sub(2)
                                    .map(|p| b.text(kids[p]).to_owned())
                                    .unwrap_or_default();
                                if q == "Self" || q == "self" {
                                    (String::new(), true, false)
                                } else {
                                    (q, false, false)
                                }
                            }
                            _ => (String::new(), false, false),
                        };
                        f.callees.push(leaf.clone());
                        let site = CallSite {
                            leaf,
                            qualifier,
                            self_recv,
                            has_complex_receiver: complex,
                        };
                        if !f.call_sites.contains(&site) {
                            f.call_sites.push(site);
                        }
                    }
                }
                "regex" => {
                    if b.text(n).chars().count() > 40 {
                        f.long_regex = true;
                    }
                }
                "string_literal"
                | "string"
                | "interpreted_string_literal"
                | "raw_string_literal"
                | "template_string"
                | "char_literal"
                | "concatenated_string" => {
                    if !matches!(k, "string" if n.parent().is_some_and(|p| p.kind() == "concatenated_string"))
                    {
                        let t = b.text(n);
                        if let Some(c) = string_content(t) {
                            f.literals.push(c);
                        }
                    }
                    return;
                }
                "integer_literal" | "float_literal" | "integer" | "float" | "number"
                | "int_literal" | "imaginary_literal" | "number_literal" => {
                    f.literals.push(b.text(n).to_owned());
                }
                "if_expression"
                | "if_statement"
                | "for_expression"
                | "for_statement"
                | "while_expression"
                | "while_statement"
                | "loop_expression"
                | "match_arm"
                | "switch_case"
                | "case_clause"
                | "catch_clause"
                | "except_clause"
                | "conditional_expression"
                | "ternary_expression"
                | "elif_clause"
                | "expression_case"
                | "for_in_statement"
                | "do_statement" => {
                    f.complexity += 1;
                }
                _ => {}
            }
            if (k.contains("binary")
                || k.contains("compound_assignment")
                || k.contains("augmented_assignment")
                || k == "assignment_expression")
                && in_loop
            {
                let op = n
                    .child_by_field_name("operator")
                    .map(|o| b.text(o).to_owned())
                    .or_else(|| {
                        let mut c = n.walk();
                        n.children(&mut c)
                            .find(|ch| !ch.is_named())
                            .map(|ch| b.text(ch).to_owned())
                    })
                    .unwrap_or_default();
                if matches!(
                    op.as_str(),
                    "&" | "|" | "^" | "<<" | ">>" | "&=" | "|=" | "^=" | "<<=" | ">>="
                ) {
                    f.bit_ops_in_loops += 1;
                }
            }
            let is_loop = matches!(
                k,
                "for_expression"
                    | "while_expression"
                    | "loop_expression"
                    | "for_statement"
                    | "while_statement"
                    | "do_statement"
                    | "for_in_statement"
                    | "for_range_loop"
            );
            let nd = if is_loop { loop_depth + 1 } else { loop_depth };
            let mut c = n.walk();
            for ch in n.children(&mut c) {
                rec(b, ch, nd, depth + 1, f);
            }
        }
        rec(self, body, 0, 0, &mut f);
        f.body_loc = self
            .text(body)
            .lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty()
                    && !l.starts_with("//")
                    && !l.starts_with('#')
                    && !l.starts_with("/*")
                    && !l.starts_with('*')
                    && *l != "{"
                    && *l != "}"
            })
            .count();
        f.callees.sort();
        f.callees.dedup();
        f.literals.dedup();
        f
    }

    fn vis_for(&self, name: &str, node: Node, exported: bool) -> String {
        match self.lang {
            LanguageId::Rust => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "visibility_modifier" {
                        return self.text(ch).trim().to_owned();
                    }
                }
                String::new()
            }
            LanguageId::Python => {
                if name.starts_with('_') && !name.starts_with("__") {
                    "priv".into()
                } else {
                    "pub".into()
                }
            }
            LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => {
                if node.kind() == "method_definition" {
                    let mut c = node.walk();
                    for ch in node.children(&mut c) {
                        if ch.kind() == "accessibility_modifier" {
                            return self.text(ch).trim().to_owned();
                        }
                    }
                    "pub".into()
                } else if exported {
                    "pub".into()
                } else {
                    "priv".into()
                }
            }
            LanguageId::Go => {
                if name.chars().next().is_some_and(|c| c.is_uppercase()) {
                    "pub".into()
                } else {
                    "priv".into()
                }
            }
            _ => {
                let head = self.text(node);
                let head = head.split('{').next().unwrap_or(head);
                if head.split_whitespace().any(|w| w == "static") {
                    "priv".into()
                } else {
                    "pub".into()
                }
            }
        }
    }

    /// Build an `ExtractedUnit` for a function-like node.
    #[allow(clippy::too_many_arguments)]
    fn make_unit(
        &self,
        item: Node, // node containing signature through body (function_item, function_definition, ...)
        wrapper: Node, // outermost wrapper (export_statement, template_declaration, decorated_definition) or item
        body: Node,    // body node
        name: String,
        qualname: String,
        kind: &str,
        extra_attrs: Vec<String>,
        container: Option<usize>,
        exported: bool,
    ) -> ExtractedUnit {
        let (all_start, _sig_start, mut attrs, payloads) = self.attached(wrapper);
        for a in extra_attrs {
            if !attrs.contains(&a) {
                attrs.push(a);
            }
        }
        let range_end = wrapper.end_byte();
        let head_start =
            if self.lang == LanguageId::Python && wrapper.kind() == "decorated_definition" {
                item.start_byte()
            } else {
                wrapper.start_byte()
            };
        let mut sig = self.src[head_start..body.start_byte()]
            .trim_end()
            .to_owned();
        if self.lang == LanguageId::Python {
            if let Some(p) = sig.rfind(':') {
                sig.truncate(p);
            }
            sig = sig.trim_end().to_owned();
        }
        let ls = line_start(self.src, all_start);
        let indent_cols = first_line_indent(self.src, wrapper.start_byte());
        let full_text = dedent(&self.src[ls..range_end], indent_cols);
        sig = dedent_continuation(&sig, indent_cols);
        let mut invariants = payloads;
        for p in collect_marker_payloads(self.text(item)) {
            if !invariants.contains(&p) {
                invariants.push(p);
            }
        }
        let mut facts = self.walk_facts(body, &sig);
        facts.pragma_verbatim = full_text.contains("@cbir:verbatim");
        let visibility = self.vis_for(&name, item, exported);
        ExtractedUnit {
            name,
            qualname,
            kind: kind.to_owned(),
            visibility,
            attrs,
            signature: sig,
            invariants,
            container,
            range: (all_start, range_end),
            body_range: (body.start_byte(), body.end_byte()),
            indent_cols,
            text: full_text,
            facts,
        }
    }

    fn head_text(&self, node: Node) -> String {
        let (_all, sig_start, _a, _p) = self.attached(node);
        let mut end = node.end_byte();
        if matches!(
            node.kind(),
            "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
        ) {
            if let Some(s) = node.next_sibling().filter(|s| s.kind() == ";") {
                end = s.end_byte();
            }
        }
        self.src[sig_start..end].to_owned()
    }

    fn is_test_item(&self, node: Node) -> bool {
        let (_, _, attrs, _) = self.attached(node);
        attrs.iter().any(|a| {
            let c: String = a.chars().filter(|c| !c.is_whitespace()).collect();
            c.contains("cfg(test)")
                || c == "#[test]"
                || c.ends_with("::test]")
                || c.starts_with("#[test(")
        })
    }

    // ---------- container shell ----------
    fn build_shell(&self, range: (usize, usize), members: &[(usize, usize)]) -> String {
        let src = self.src;
        let mut ranges: Vec<(usize, usize)> = members
            .iter()
            .map(|&(s, e)| (line_start(src, s), line_end_incl(src, e.saturating_sub(0))))
            .collect();
        ranges.sort();
        let indent_cols = members
            .first()
            .map(|&(s, _)| first_line_indent(src, s))
            .unwrap_or(4);
        let indent = " ".repeat(indent_cols);
        let mut out = String::new();
        let mut pos = range.0;
        let mut marker_done = false;
        for (s, e) in ranges {
            let s = s.max(pos);
            if s > pos {
                out.push_str(&src[pos..s]);
            }
            if !marker_done {
                out.push_str(&indent);
                out.push_str(MEMBERS_MARKER);
                out.push('\n');
                marker_done = true;
            }
            pos = e.max(pos);
        }
        if pos < range.1 {
            out.push_str(&src[pos..range.1]);
        }
        // The container start may be mid-line (attached attrs start at line start in practice).
        out.trim_end_matches('\n').to_owned()
    }

    fn push_container(&mut self, kind: &str, range: (usize, usize), members: Vec<ExtractedUnit>) {
        let cid = self.containers.len();
        let member_ranges: Vec<(usize, usize)> = members.iter().map(|u| u.range).collect();
        let shell = self.build_shell(range, &member_ranges);
        let mut idxs = Vec::new();
        for mut u in members {
            u.container = Some(cid);
            idxs.push(self.units.len());
            self.units.push(u);
        }
        self.containers.push(ContainerInfo {
            id: format!("c{cid}"),
            kind: kind.to_owned(),
            shell,
            range,
            members: idxs,
        });
    }

    // ---------- Rust ----------
    fn rust_fn(&self, f: Node, container: Option<usize>, prefix: &str) -> Option<ExtractedUnit> {
        let body = f.child_by_field_name("body")?;
        let name = self.text(f.child_by_field_name("name")?).to_owned();
        let qual = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}::{name}")
        };
        let kind = if container.is_some() || !prefix.is_empty() {
            "method"
        } else {
            "function"
        };
        Some(self.make_unit(f, f, body, name, qual, kind, vec![], container, false))
    }

    fn strip_generics(s: &str) -> String {
        let mut depth = 0i32;
        let mut out = String::new();
        for ch in s.chars() {
            match ch {
                '<' => depth += 1,
                '>' => depth -= 1,
                c if depth == 0 => out.push(c),
                _ => {}
            }
        }
        out.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn rust_top(&mut self, root: Node) {
        let mut cursor = root.walk();
        let children: Vec<Node> = root.children(&mut cursor).collect();
        for n in children {
            let k = n.kind();
            match k {
                "line_comment" | "block_comment" => {
                    let t = self.text(n);
                    if self.preamble_open && (t.starts_with("//!") || t.starts_with("/*!")) {
                        // inner doc comments are part of the module header; keep them byte-exact
                        let t = t.trim_end().to_owned();
                        self.slots.push(Slot::Import(t));
                        continue;
                    }
                    continue;
                }
                "attribute_item" => continue, // attached to the following item
                "inner_attribute_item" => {
                    let t = self.text(n).to_owned();
                    self.slots.push(Slot::Import(t));
                }
                "use_declaration" | "extern_crate_declaration" => {
                    self.preamble_open = false;
                    let t = self.head_text(n);
                    self.slots.push(Slot::Import(t));
                }
                "function_item" => {
                    self.preamble_open = false;
                    if self.is_test_item(n) {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Test(t));
                    } else if let Some(u) = self.rust_fn(n, None, "") {
                        self.units.push(u);
                    } else {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Head(t));
                    }
                }
                "impl_item" => {
                    self.preamble_open = false;
                    if self.is_test_item(n) {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Test(t));
                        continue;
                    }
                    let ty = n
                        .child_by_field_name("type")
                        .map(|t| Self::strip_generics(self.text(t)));
                    let tr = n
                        .child_by_field_name("trait")
                        .map(|t| Self::strip_generics(self.text(t)));
                    let body = n.child_by_field_name("body");
                    let (Some(ty), Some(body)) = (ty, body) else {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Head(t));
                        continue;
                    };
                    let prefix = match tr {
                        Some(tr) => format!("<{ty} as {tr}>"),
                        None => ty,
                    };
                    let mut members = Vec::new();
                    let mut c2 = body.walk();
                    let kids: Vec<Node> = body.children(&mut c2).collect();
                    for m in kids {
                        if m.kind() == "function_item" {
                            if let Some(u) = self.rust_fn(m, Some(0), &prefix) {
                                members.push(u);
                            }
                        }
                    }
                    if members.is_empty() {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Head(t));
                    } else {
                        let (_, sig_start, _, _) = self.attached(n);
                        self.push_container(
                            "impl",
                            (sig_start.min(n.start_byte()), n.end_byte()),
                            members,
                        );
                    }
                }
                "mod_item" => {
                    self.preamble_open = false;
                    if self.is_test_item(n) {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Test(t));
                    } else {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Head(t));
                    }
                }
                _ => {
                    self.preamble_open = false;
                    if self.is_test_item(n) {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Test(t));
                    } else {
                        let t = self.head_text(n);
                        self.slots.push(Slot::Head(t));
                    }
                }
            }
        }
    }

    // ---------- Python ----------
    fn py_fn(
        &self,
        def: Node,
        wrapper: Node,
        container: Option<usize>,
        prefix: &str,
    ) -> Option<ExtractedUnit> {
        let body = def.child_by_field_name("body")?;
        let name = self.text(def.child_by_field_name("name")?).to_owned();
        let qual = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}::{name}")
        };
        let mut deco = Vec::new();
        if wrapper.kind() == "decorated_definition" {
            let mut c = wrapper.walk();
            for ch in wrapper.children(&mut c) {
                if ch.kind() == "decorator" {
                    deco.push(self.text(ch).trim().to_owned());
                }
            }
        }
        let kind = if container.is_some() {
            "method"
        } else {
            "function"
        };
        let mut u = self.make_unit(
            def,
            wrapper,
            body,
            name,
            qual,
            kind,
            vec![],
            container,
            false,
        );
        u.attrs = {
            let mut a = deco;
            for x in u.attrs.iter() {
                if !a.contains(x) {
                    a.push(x.clone());
                }
            }
            a
        };
        Some(u)
    }

    fn py_class(&mut self, class: Node, wrapper: Node) -> bool {
        let Some(body) = class.child_by_field_name("body") else {
            return false;
        };
        let Some(nm) = class.child_by_field_name("name") else {
            return false;
        };
        let cname = self.text(nm).to_owned();
        let mut members = Vec::new();
        let mut c = body.walk();
        let kids: Vec<Node> = body.children(&mut c).collect();
        for m in kids {
            match m.kind() {
                "function_definition" => {
                    if let Some(u) = self.py_fn(m, m, Some(0), &cname) {
                        members.push(u);
                    }
                }
                "decorated_definition" => {
                    if let Some(def) = m.child_by_field_name("definition") {
                        if def.kind() == "function_definition" {
                            if let Some(u) = self.py_fn(def, m, Some(0), &cname) {
                                members.push(u);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if members.is_empty() {
            return false;
        }
        let (_, sig_start, _, _) = self.attached(wrapper);
        self.push_container(
            "class",
            (sig_start.min(wrapper.start_byte()), wrapper.end_byte()),
            members,
        );
        true
    }

    fn python_top(&mut self, root: Node) {
        let mut cursor = root.walk();
        let children: Vec<Node> = root.children(&mut cursor).collect();
        let mut first = true;
        for n in children {
            let k = n.kind();
            match k {
                "comment" => {
                    let t = self.text(n);
                    if first && t.starts_with("#!") {
                        self.slots.push(Slot::Import(t.to_owned()));
                    }
                    continue;
                }
                "import_statement" | "import_from_statement" | "future_import_statement" => {
                    self.slots.push(Slot::Import(self.text(n).to_owned()));
                }
                "expression_statement" => {
                    let is_doc = first && n.named_child(0).is_some_and(|c| c.kind() == "string");
                    let is_assign = n
                        .named_child(0)
                        .is_some_and(|c| matches!(c.kind(), "assignment" | "augmented_assignment"));
                    let t = self.text(n).to_owned();
                    if is_doc {
                        self.slots.push(Slot::Import(t));
                    } else if is_assign {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    } else {
                        self.slots.push(Slot::Tail(t));
                    }
                }
                "function_definition" => {
                    if let Some(u) = self.py_fn(n, n, None, "") {
                        self.units.push(u);
                    } else {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    }
                }
                "decorated_definition" => {
                    let def = n.child_by_field_name("definition");
                    match def.map(|d| d.kind()) {
                        Some("function_definition") => {
                            if let Some(u) = self.py_fn(def.unwrap(), n, None, "") {
                                self.units.push(u);
                            }
                        }
                        Some("class_definition") => {
                            if !self.py_class(def.unwrap(), n) {
                                self.slots.push(Slot::Head(self.head_text(n)));
                            }
                        }
                        _ => self.slots.push(Slot::Head(self.head_text(n))),
                    }
                }
                "class_definition" => {
                    if !self.py_class(n, n) {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    }
                }
                "if_statement" | "try_statement" | "for_statement" | "while_statement"
                | "with_statement" => {
                    let t = self.text(n).to_owned();
                    if t.contains("__name__") {
                        self.slots.push(Slot::Tail(t));
                    } else if t.contains("import ") && k == "try_statement" {
                        self.slots.push(Slot::Head(t));
                    } else {
                        self.slots.push(Slot::Tail(t));
                    }
                }
                _ => {
                    self.slots.push(Slot::Head(self.head_text(n)));
                }
            }
            first = false;
        }
    }

    // ---------- JS / TS ----------
    fn js_fn_from_decl(
        &self,
        wrapper: Node,
        f: Node,
        exported: bool,
        container: Option<usize>,
        prefix: &str,
    ) -> Option<ExtractedUnit> {
        let body = f.child_by_field_name("body")?;
        if !matches!(body.kind(), "statement_block") {
            return None;
        }
        let name = self.text(f.child_by_field_name("name")?).to_owned();
        let qual = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}::{name}")
        };
        let kind = if container.is_some() {
            "method"
        } else {
            "function"
        };
        Some(self.make_unit(
            f,
            wrapper,
            body,
            name,
            qual,
            kind,
            vec![],
            container,
            exported,
        ))
    }

    fn js_arrow_const(&self, wrapper: Node, decl: Node, exported: bool) -> Option<ExtractedUnit> {
        // lexical_declaration with a single declarator whose value is an arrow/function expression with block body
        let mut c = decl.walk();
        let declarators: Vec<Node> = decl
            .children(&mut c)
            .filter(|n| n.kind() == "variable_declarator")
            .collect();
        if declarators.len() != 1 {
            return None;
        }
        let d = declarators[0];
        let value = d.child_by_field_name("value")?;
        if !matches!(
            value.kind(),
            "arrow_function" | "function_expression" | "function"
        ) {
            return None;
        }
        let body = value.child_by_field_name("body")?;
        if body.kind() != "statement_block" {
            return None;
        }
        let name = self.text(d.child_by_field_name("name")?).to_owned();
        Some(self.make_unit(
            decl,
            wrapper,
            body,
            name.clone(),
            name,
            "function",
            vec![],
            None,
            exported,
        ))
    }

    fn js_class(&mut self, wrapper: Node, class: Node, exported: bool) -> bool {
        let Some(body) = class.child_by_field_name("body") else {
            return false;
        };
        let Some(nm) = class.child_by_field_name("name") else {
            return false;
        };
        let cname = self.text(nm).to_owned();
        let mut members = Vec::new();
        let mut c = body.walk();
        let kids: Vec<Node> = body.children(&mut c).collect();
        for m in kids {
            if m.kind() == "method_definition" {
                if let Some(u) = self.js_fn_from_decl(m, m, exported, Some(0), &cname) {
                    members.push(u);
                }
            }
        }
        if members.is_empty() {
            return false;
        }
        self.push_container("class", (wrapper.start_byte(), wrapper.end_byte()), members);
        true
    }

    fn js_top(&mut self, root: Node) {
        let mut cursor = root.walk();
        let children: Vec<Node> = root.children(&mut cursor).collect();
        let mut first = true;
        for n in children {
            let k = n.kind();
            match k {
                "comment" => {
                    let t = self.text(n);
                    if first && t.starts_with("#!") {
                        self.slots.push(Slot::Import(t.to_owned()));
                    }
                    continue;
                }
                "hash_bang_line" => self.slots.push(Slot::Import(self.text(n).to_owned())),
                "import_statement" => self.slots.push(Slot::Import(self.text(n).to_owned())),
                "function_declaration" | "generator_function_declaration" => {
                    match self.js_fn_from_decl(n, n, false, None, "") {
                        Some(u) => self.units.push(u),
                        None => self.slots.push(Slot::Head(self.head_text(n))),
                    }
                }
                "class_declaration" => {
                    if !self.js_class(n, n, false) {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    }
                }
                "lexical_declaration" | "variable_declaration" => {
                    match self.js_arrow_const(n, n, false) {
                        Some(u) => self.units.push(u),
                        None => self.slots.push(Slot::Head(self.head_text(n))),
                    }
                }
                "export_statement" => {
                    let decl = n.child_by_field_name("declaration");
                    let mut handled = false;
                    if let Some(d) = decl {
                        match d.kind() {
                            "function_declaration" | "generator_function_declaration" => {
                                if let Some(u) = self.js_fn_from_decl(n, d, true, None, "") {
                                    self.units.push(u);
                                    handled = true;
                                }
                            }
                            "class_declaration" => {
                                handled = self.js_class(n, d, true);
                            }
                            "lexical_declaration" | "variable_declaration" => {
                                if let Some(u) = self.js_arrow_const(n, d, true) {
                                    self.units.push(u);
                                    handled = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    if !handled {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    }
                }
                "expression_statement" => {
                    let is_directive =
                        first && n.named_child(0).is_some_and(|c| c.kind() == "string");
                    let t = self.text(n).to_owned();
                    if is_directive {
                        self.slots.push(Slot::Import(t));
                    } else {
                        self.slots.push(Slot::Tail(t));
                    }
                }
                "if_statement" | "for_statement" | "while_statement" | "try_statement"
                | "for_in_statement" | "switch_statement" | "do_statement" => {
                    self.slots.push(Slot::Tail(self.text(n).to_owned()));
                }
                _ => self.slots.push(Slot::Head(self.head_text(n))),
            }
            first = false;
        }
    }

    // ---------- Go ----------
    fn go_top(&mut self, root: Node) {
        let mut cursor = root.walk();
        let children: Vec<Node> = root.children(&mut cursor).collect();
        for n in children {
            match n.kind() {
                "comment" => continue,
                "package_clause" | "import_declaration" => {
                    self.slots.push(Slot::Import(self.text(n).to_owned()));
                }
                "function_declaration" | "method_declaration" => {
                    let body = n.child_by_field_name("body");
                    let name = n
                        .child_by_field_name("name")
                        .map(|x| self.text(x).to_owned());
                    match (body, name) {
                        (Some(body), Some(name)) => {
                            let mut prefix = String::new();
                            if n.kind() == "method_declaration" {
                                if let Some(recv) = n.child_by_field_name("receiver") {
                                    let rt = self.text(recv);
                                    let t = rt
                                        .trim_matches(|c| c == '(' || c == ')')
                                        .split_whitespace()
                                        .last()
                                        .unwrap_or("")
                                        .trim_start_matches('*')
                                        .to_owned();
                                    prefix = Self::strip_generics(&t).replace(['[', ']'], "");
                                }
                            }
                            let qual = if prefix.is_empty() {
                                name.clone()
                            } else {
                                format!("{prefix}::{name}")
                            };
                            let kind = if prefix.is_empty() {
                                "function"
                            } else {
                                "method"
                            };
                            let u =
                                self.make_unit(n, n, body, name, qual, kind, vec![], None, false);
                            self.units.push(u);
                        }
                        _ => self.slots.push(Slot::Head(self.head_text(n))),
                    }
                }
                _ => self.slots.push(Slot::Head(self.head_text(n))),
            }
        }
    }

    // ---------- C / C++ ----------
    fn c_decl_name(&self, mut n: Node) -> String {
        loop {
            match n.kind() {
                "function_declarator"
                | "pointer_declarator"
                | "reference_declarator"
                | "parenthesized_declarator"
                | "array_declarator"
                | "init_declarator" => match n.child_by_field_name("declarator") {
                    Some(d) => n = d,
                    None => return self.text(n).to_owned(),
                },
                _ => return self.text(n).to_owned(),
            }
        }
    }

    fn c_fn(
        &self,
        wrapper: Node,
        f: Node,
        container: Option<usize>,
        prefix: &str,
    ) -> Option<ExtractedUnit> {
        let body = f.child_by_field_name("body")?;
        if body.kind() != "compound_statement" {
            return None;
        }
        let decl = f.child_by_field_name("declarator")?;
        let name = self.c_decl_name(decl);
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        let qual = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}::{name}")
        };
        let kind = if container.is_some() {
            "method"
        } else {
            "function"
        };
        Some(self.make_unit(f, wrapper, body, name, qual, kind, vec![], container, false))
    }

    fn c_container(&mut self, kind_label: &str, n: Node, cname: String, body: Node) -> bool {
        let mut members = Vec::new();
        let mut c = body.walk();
        let kids: Vec<Node> = body.children(&mut c).collect();
        for m in kids {
            match m.kind() {
                "function_definition" => {
                    if let Some(u) = self.c_fn(m, m, Some(0), &cname) {
                        members.push(u);
                    }
                }
                "template_declaration" => {
                    let mut cc = m.walk();
                    let inner: Vec<Node> = m.children(&mut cc).collect();
                    for i in inner {
                        if i.kind() == "function_definition" {
                            if let Some(u) = self.c_fn(m, i, Some(0), &cname) {
                                members.push(u);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if members.is_empty() {
            return false;
        }
        let end = n
            .next_sibling()
            .filter(|s| s.kind() == ";")
            .map(|s| s.end_byte())
            .unwrap_or(n.end_byte());
        self.push_container(kind_label, (n.start_byte(), end), members);
        true
    }

    fn c_top(&mut self, root: Node) {
        let mut cursor = root.walk();
        let children: Vec<Node> = root.children(&mut cursor).collect();
        let mut skip_semicolon_of: Option<usize> = None;
        for (ci, n) in children.iter().copied().enumerate() {
            if skip_semicolon_of == Some(ci) && n.kind() == ";" {
                continue;
            }
            let trailing_semi = children.get(ci + 1).is_some_and(|s| s.kind() == ";");
            if trailing_semi
                && matches!(
                    n.kind(),
                    "class_specifier" | "struct_specifier" | "union_specifier" | "enum_specifier"
                )
            {
                skip_semicolon_of = Some(ci + 1);
            }
            match n.kind() {
                "comment" => continue,
                "preproc_include" => self
                    .slots
                    .push(Slot::Import(self.text(n).trim_end().to_owned())),
                "function_definition" => match self.c_fn(n, n, None, "") {
                    Some(u) => self.units.push(u),
                    None => self.slots.push(Slot::Head(self.head_text(n))),
                },
                "template_declaration" => {
                    let mut c = n.walk();
                    let inner: Vec<Node> = n.children(&mut c).collect();
                    let f = inner
                        .iter()
                        .find(|i| i.kind() == "function_definition")
                        .copied();
                    match f.and_then(|f| self.c_fn(n, f, None, "")) {
                        Some(u) => self.units.push(u),
                        None => self.slots.push(Slot::Head(self.head_text(n))),
                    }
                }
                "namespace_definition" => {
                    let name = n
                        .child_by_field_name("name")
                        .map(|x| self.text(x).to_owned())
                        .unwrap_or_default();
                    let body = n.child_by_field_name("body");
                    let ok = match (body, name.is_empty()) {
                        (Some(b), false) => self.c_container("namespace", n, name, b),
                        _ => false,
                    };
                    if !ok {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    }
                }
                "class_specifier" | "struct_specifier" => {
                    let name = n
                        .child_by_field_name("name")
                        .map(|x| self.text(x).to_owned());
                    let body = n.child_by_field_name("body");
                    let ok = match (name, body) {
                        (Some(nm), Some(b)) if self.lang == LanguageId::Cpp => {
                            self.c_container("class", n, nm, b)
                        }
                        _ => false,
                    };
                    if !ok {
                        self.slots.push(Slot::Head(self.head_text(n)));
                    }
                }
                _ => self.slots.push(Slot::Head(self.head_text(n))),
            }
        }
    }
}

/// Last identifier segment of a callee expression (`a.b.c` -> `c`, `Foo::bar` -> `bar`).
pub fn callee_leaf(expr: &str) -> &str {
    let e = expr.trim();
    let e = e.split('(').next().unwrap_or(e);
    let e = e.rsplit(['.', ':']).next().unwrap_or(e);
    e.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
}

fn string_literals_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = text.char_indices().peekable();
    while let Some((i, ch)) = chars.next() {
        if ch == '"' || ch == '\'' {
            let mut end = None;
            let mut esc = false;
            for (j, c2) in text[i + 1..].char_indices() {
                if esc {
                    esc = false;
                    continue;
                }
                if c2 == '\\' {
                    esc = true;
                    continue;
                }
                if c2 == ch {
                    end = Some(i + 1 + j);
                    break;
                }
            }
            if let Some(e) = end {
                out.push(text[i + 1..e].to_owned());
                while chars.peek().is_some_and(|(k, _)| *k <= e) {
                    chars.next();
                }
            }
        }
    }
    out
}

/// Extract the textual content of a string literal token (quotes and prefixes stripped).
pub fn string_content(tok: &str) -> Option<String> {
    let t = tok.trim();
    let start = t.find(['"', '\'', '`'])?;
    let q = t[start..].chars().next()?;
    let body = &t[start..];
    // triple quotes / raw hashes
    let body = body.trim_start_matches('#');
    let body = if body.starts_with("\"\"\"") || body.starts_with("'''") {
        &body[3..body.len().saturating_sub(3).max(3)]
    } else {
        let inner = &body[q.len_utf8()..];
        inner.trim_end_matches('#').strip_suffix(q).unwrap_or(inner)
    };
    Some(body.to_owned())
}

/// Parse and decompose a source file. Returns `None` for non-compilable languages.
pub fn extract_structure(language: LanguageId, src: &str) -> Option<ModuleStructure> {
    let lang = ts_language(language)?;
    let mut parser = Parser::new();
    parser.set_language(&lang).ok()?;
    let tree = parser.parse(src.as_bytes(), None)?;
    let root = tree.root_node();

    let mut errors = 0u32;
    let mut missing = 0u32;
    {
        let mut cur = root.walk();
        let mut depth = 0usize;
        'outer: loop {
            let n = cur.node();
            if n.is_error() {
                errors += 1;
            }
            if n.is_missing() {
                missing += 1;
            }
            if cur.goto_first_child() {
                depth += 1;
                continue;
            }
            loop {
                if depth == 0 {
                    break 'outer;
                }
                if cur.goto_next_sibling() {
                    break;
                }
                cur.goto_parent();
                depth -= 1;
            }
        }
    }

    let mut b = Builder {
        src,
        lang: language,
        slots: Vec::new(),
        containers: Vec::new(),
        units: Vec::new(),
        preamble_open: true,
    };
    match language {
        LanguageId::Rust => b.rust_top(root),
        LanguageId::Python => b.python_top(root),
        LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript => b.js_top(root),
        LanguageId::Go => b.go_top(root),
        LanguageId::C | LanguageId::Cpp => b.c_top(root),
        _ => return None,
    }

    let mut st = ModuleStructure {
        error_nodes: errors,
        missing_nodes: missing,
        ..Default::default()
    };
    if errors > 0 || missing > 0 || (b.units.is_empty() && b.containers.is_empty()) {
        // Lossless fallback: the whole file is canonical types/declarations.
        st.whole_file_head = true;
        st.head_items = vec![src.trim_end().to_owned()];
        st.types_verbatim = src.trim_end().to_owned();
        return Some(st);
    }

    for s in b.slots {
        match s {
            Slot::Import(t) => st.imports.push(t.trim_end().to_owned()),
            Slot::Head(t) => st.head_items.push(t.trim_end().to_owned()),
            Slot::Tail(t) => {
                let t = t.trim_end().to_owned();
                if !st.tail_verbatim.is_empty() {
                    st.tail_verbatim.push_str("\n\n");
                }
                st.tail_verbatim.push_str(&t);
            }
            Slot::Test(t) => st.test_fragments.push(t),
        }
    }
    st.types_verbatim = st.head_items.join("\n\n");
    st.containers = b.containers;
    st.units = b.units;

    // Disambiguate duplicate qualnames (overloads) with #<sig_hash6>.
    use std::collections::HashMap;
    let mut counts: HashMap<String, usize> = HashMap::new();
    for u in &st.units {
        *counts.entry(u.qualname.clone()).or_default() += 1;
    }
    for u in &mut st.units {
        if counts.get(&u.qualname).copied().unwrap_or(0) > 1 {
            let h = context_ir::jcs::domain_blake3_hex(
                context_ir::schema::DOMAIN_CBIR_UNIT_IFACE,
                context_ir::normalize_signature(&u.signature).as_bytes(),
            );
            u.qualname = format!("{}#{}", u.qualname, &h[..6]);
        }
    }
    Some(st)
}

/// Strip up to `cols` leading whitespace characters from every line.
pub fn dedent(text: &str, cols: usize) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let strip = line
            .chars()
            .take(cols)
            .take_while(|c| *c == ' ' || *c == '\t')
            .count();
        out.push_str(&line[strip..]);
    }
    out
}

/// Dedent every line after the first (the first line's indentation is not part of the text).
pub fn dedent_continuation(text: &str, cols: usize) -> String {
    match text.split_once('\n') {
        Some((first, rest)) => format!("{first}\n{}", dedent(rest, cols)),
        None => text.to_owned(),
    }
}

/// Indent every non-empty line by `cols` spaces.
pub fn indent_block(text: &str, cols: usize) -> String {
    let pad = " ".repeat(cols);
    text.split('\n')
        .map(|l| {
            if l.trim().is_empty() {
                String::new()
            } else {
                format!("{pad}{l}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
