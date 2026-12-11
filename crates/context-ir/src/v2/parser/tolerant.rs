//! Multi-tier deterministic recovery parser for `cbir.v2` (pure Rust, zero LLM).
//!
//! * Tier 1: strict `O(N)` fast path; canonical documents parse with zero diagnostics.
//! * Tier 2: lexical / structural auto-heal (prose and wrapper fences, wrong fences, missing `@end`, key alias drift,
//!   smart quotes, CRLF, tabs, trailing commas, `?T` / `T?`, dropped hashes, missing ids).
//! * Tier 3: boundary resynchronization: a corrupt block is isolated to its own unit; siblings survive.
//!
//! Security-relevant findings are classified [`ErrorClass::FailClosed`] regardless of tier.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::schema::{AssetEntry, UnitUid, VerbatimReason};
use crate::v2::schema::*;
use crate::v2::security;
use crate::v2::text::*;
use crate::v2::types::{normalize_canonical, parse_canon_sig, split_top};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorClass {
    AutoHealed,
    ConfirmRequired,
    FailClosed,
}

impl ErrorClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoHealed => "AutoHealed",
            Self::ConfirmRequired => "ConfirmRequired",
            Self::FailClosed => "FailClosed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryDiagnostic {
    pub tier: u8,
    pub class: ErrorClass,
    pub code: String,
    /// 1-based line in the input text (0 when not tied to a line).
    pub line: u32,
    /// 1-based column.
    pub column: u32,
    pub message: String,
    pub action: String,
}

impl std::fmt::Display for RecoveryDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: [{} tier{}] {}: {}{}",
            self.line,
            self.column,
            self.class.as_str(),
            self.tier,
            self.code,
            self.message,
            if self.action.is_empty() {
                String::new()
            } else {
                format!(" -> {}", self.action)
            }
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    /// Highest tier that was needed (1 = strict fast path, no diagnostics).
    pub tier: u8,
    pub healed_nodes: usize,
    pub diagnostics: Vec<RecoveryDiagnostic>,
    /// Compact line diff between the input and the canonical rendering (filled by `heal` / `fmt`).
    pub diffs: Vec<String>,
    pub fail_closed: bool,
    pub confirm_required: bool,
}

impl RecoveryReport {
    pub fn count(&self, class: ErrorClass) -> usize {
        self.diagnostics.iter().filter(|d| d.class == class).count()
    }
    pub fn unresolved(&self) -> Vec<&RecoveryDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.class != ErrorClass::AutoHealed)
            .collect()
    }
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_owned())
    }
    pub fn human(&self) -> String {
        let mut s = format!(
            "recovery: tier {} | healed {} | auto-healed {} | confirm {} | fail-closed {}\n",
            self.tier,
            self.healed_nodes,
            self.count(ErrorClass::AutoHealed),
            self.count(ErrorClass::ConfirmRequired),
            self.count(ErrorClass::FailClosed)
        );
        for d in &self.diagnostics {
            s.push_str(&format!("  {d}\n"));
        }
        s
    }
}

pub struct ParseResult {
    pub doc: DevIrDocument,
    pub report: RecoveryReport,
}

/// `code:` key with indented continuation lines (an LLM habit) as the equivalent of a fenced body.
fn code_from_kv(n: &Node) -> Option<String> {
    let kv = n.kv.iter().find(|k| k.key == "code")?;
    let mut lines = kv.value.lines();
    let first = lines.next().unwrap_or("").trim().to_owned();
    let rest: Vec<&str> = lines.collect();
    let common = rest
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    let mut out: Vec<String> = Vec::new();
    if !first.is_empty() {
        out.push(first);
    }
    for l in rest {
        out.push(if l.len() >= common {
            l[common..].to_owned()
        } else {
            l.trim().to_owned()
        });
    }
    if out.is_empty() {
        None
    } else {
        Some(out.join("\n"))
    }
}

// ------------------------------------------------------------------ lexical layer

#[derive(Debug, Clone, Default)]
struct Kv {
    key: String,
    value: String,
    line: u32,
    indent: usize,
}

#[derive(Debug, Clone, Default)]
struct Fence {
    text: String,
    line: u32,
}

#[derive(Debug, Clone, Default)]
struct Node {
    name: String,
    ns: String,
    arg: String,
    head: String,
    line: u32,
    indent: usize,
    kv: Vec<Kv>,
    fences: Vec<Fence>,
    kids: Vec<usize>,
    raw: Vec<String>,
    known: bool,
}

struct Diags {
    list: Vec<RecoveryDiagnostic>,
    healed: usize,
}

impl Diags {
    fn heal(
        &mut self,
        tier: u8,
        code: &str,
        line: u32,
        col: u32,
        msg: impl Into<String>,
        action: &str,
    ) {
        self.healed += 1;
        self.list.push(RecoveryDiagnostic {
            tier,
            class: ErrorClass::AutoHealed,
            code: code.to_owned(),
            line,
            column: col,
            message: msg.into(),
            action: action.to_owned(),
        });
    }
    fn confirm(
        &mut self,
        tier: u8,
        code: &str,
        line: u32,
        col: u32,
        msg: impl Into<String>,
        action: &str,
    ) {
        self.list.push(RecoveryDiagnostic {
            tier,
            class: ErrorClass::ConfirmRequired,
            code: code.to_owned(),
            line,
            column: col,
            message: msg.into(),
            action: action.to_owned(),
        });
    }
    fn fail(&mut self, code: &str, line: u32, col: u32, msg: impl Into<String>) {
        self.list.push(RecoveryDiagnostic {
            tier: 2,
            class: ErrorClass::FailClosed,
            code: code.to_owned(),
            line,
            column: col,
            message: msg.into(),
            action: "refused".to_owned(),
        });
    }
}

const TL_NAMES: &[&str] = &[
    "primer", "repo", "defaults", "policy", "glossary", "inv", "profile", "target", "topology",
    "manifest", "schema", "oracle", "asset", "tests", "mod", "patch",
];
const ML_NAMES: &[&str] = &[
    "imports",
    "types",
    "container",
    "fn",
    "verbatim",
    "type",
    "enum",
    "trait",
    "tail",
];
const EDGE_NAMES: &[&str] = &["route", "ffi", "rpc", "env", "cli", "secret"];
const PATCH_NAMES: &[&str] = &["add", "edit", "remove", "rename", "intent"];

fn canonical_node_name(raw: &str) -> String {
    let l = raw.to_ascii_lowercase();
    match l.as_str() {
        "module" => "mod",
        "function" | "func" | "def" | "method" => "fn",
        "struct" | "record" => "type",
        "assets" => "asset",
        "test" | "tests_draft" => "tests",
        "imports" | "import" | "use" | "uses" => "imports",
        "tail_verbatim" => "tail",
        "types_verbatim" => "types",
        "policies" => "policy",
        "invariant" | "invariants" => "inv",
        "gloss" => "glossary",
        "bind" | "binding" => "bind",
        "testfile" | "test_file" => "testfile",
        other => other,
    }
    .to_owned()
}

/// Normalize a metadata key (case / alias drift). `params` / `args` / `inputs` stay signature fields.
pub fn normalize_key(raw: &str) -> String {
    let k: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c == '-' || c == ' ' { '_' } else { c })
        .collect();
    match k.as_str() {
        "pre" | "preconditions" | "precondition" | "pre_conditions" | "requires" | "require"
        | "requirements" => "pre",
        "post" | "postconditions" | "postcondition" | "post_conditions" | "ensures" | "ensure" => {
            "post"
        }
        "inv" | "invariants" | "invariant" => "inv",
        "calls" | "call" | "deps" | "callees" | "dependencies" | "depends_on" => "calls",
        "do" | "logic" | "body" | "steps" | "algorithm" | "impl" => "do",
        "errs" | "errors" | "error" | "panics" | "errors_panics" | "raises" | "throws" => "errs",
        "mut" | "mutations" | "state_mutations" | "mutates" | "state" => "mut",
        "uses" | "constants" | "constants_used" | "consts" => "uses",
        "sig" | "signature" | "native_sig" => "sig",
        "vis" | "visibility" => "vis",
        "kind" => "kind",
        "in" | "container" => "in",
        "attrs" | "attributes" | "annotations" | "decorators" => "attrs",
        "id" | "uid" | "unit_id" => "id",
        "intent" => "intent",
        "params" | "args" | "inputs" | "arguments" | "parameters" => "params",
        "returns" | "return" | "ret_type" | "ret" | "output" => "returns",
        "reason" => "reason",
        other => other,
    }
    .to_owned()
}

const KNOWN_FN_KEYS: &[&str] = &[
    "pre", "post", "inv", "calls", "do", "errs", "mut", "uses", "sig", "vis", "kind", "in",
    "attrs", "id", "intent", "params", "returns", "reason", "code",
];
const IGNORED_HASH_KEYS: &[&str] = &[
    "iface_hash",
    "body_hash",
    "body_spec_hash",
    "hash",
    "blake3",
    "merkle",
    "module_merkle",
    "bundle_root",
    "oracle_lock",
];

fn is_key_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// `key: value` split for strict keys; returns `(raw_key, value)`.
fn split_kv(s: &str) -> Option<(String, String)> {
    let mut chars = s.char_indices();
    let (_, c0) = chars.next()?;
    if !is_key_start(c0) {
        return None;
    }
    let mut end = 0;
    for (i, c) in s.char_indices() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            end = i + c.len_utf8();
        } else {
            break;
        }
    }
    let rest = &s[end..];
    let rest_trim = rest.trim_start();
    if !rest_trim.starts_with(':') {
        return None;
    }
    let after = &rest_trim[1..];
    if !(after.is_empty() || after.starts_with(' ') || after.starts_with('\t')) {
        return None;
    }
    Some((s[..end].to_owned(), after.trim().to_owned()))
}

/// Loose split for glossary lines: key may contain spaces or be JSON-quoted.
fn split_loose(s: &str) -> Option<(String, String)> {
    let t = s.trim();
    if let Some(stripped) = t.strip_prefix('"') {
        let mut esc = false;
        for (i, c) in stripped.char_indices() {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                let key = dec(&t[..i + 2]);
                let rest = stripped[i + 1..].trim_start();
                let rest = rest.strip_prefix(':')?;
                return Some((key, rest.trim().to_owned()));
            }
        }
        return None;
    }
    let idx = t.find(':')?;
    let key = t[..idx].trim().to_owned();
    if key.is_empty() {
        return None;
    }
    Some((key, t[idx + 1..].trim().to_owned()))
}

fn fence_opener(trimmed: &str) -> Option<(u8, usize, String)> {
    let b = trimmed.as_bytes();
    let c = *b.first()?;
    if c != b'`' && c != b'~' {
        return None;
    }
    let n = b.iter().take_while(|x| **x == c).count();
    if n < 3 {
        return None;
    }
    let info = trimmed[n..].trim();
    if c == b'`' && info.contains('`') {
        return None;
    }
    Some((c, n, info.to_owned()))
}

fn is_fence_closer(trimmed: &str, ch: u8, min_len: usize) -> bool {
    let b = trimmed.as_bytes();
    !b.is_empty() && b.iter().all(|x| *x == ch) && b.len() >= min_len
}

fn is_anchor_line(trimmed: &str) -> bool {
    let rest = match trimmed.strip_prefix('@') {
        Some(r) => r,
        None => return false,
    };
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '_')
        .collect();
    let n = canonical_node_name(&name);
    matches!(
        n.as_str(),
        "mod"
            | "fn"
            | "type"
            | "enum"
            | "trait"
            | "verbatim"
            | "types"
            | "imports"
            | "container"
            | "tail"
            | "topology"
            | "patch"
            | "manifest"
            | "oracle"
            | "primer"
            | "defaults"
            | "glossary"
            | "policy"
            | "schema"
            | "asset"
            | "repo"
    ) && !name.is_empty()
}

struct Line {
    text: String,
    indent: usize,
    trimmed: String,
}

fn expand_indent(raw: &str) -> (usize, usize) {
    // returns (indent width with tabs = 2, byte offset of first non-ws)
    let mut w = 0;
    let mut off = 0;
    for (i, c) in raw.char_indices() {
        match c {
            ' ' => w += 1,
            '\t' => w += 2,
            _ => {
                off = i;
                return (w, off);
            }
        }
        off = i + c.len_utf8();
    }
    (w, off)
}

// ------------------------------------------------------------------ tree building

struct Builder {
    nodes: Vec<Node>,
    roots: Vec<usize>,
    stack: Vec<usize>,
    d: Diags,
    mode_hint: Option<BundleMode>,
    primer_seen: bool,
    header_seen: bool,
}

impl Builder {
    fn new_node(&mut self, n: Node) -> usize {
        self.nodes.push(n);
        self.nodes.len() - 1
    }

    fn top(&self) -> Option<usize> {
        self.stack.last().copied()
    }

    fn pop_to_class(&mut self, pred: impl Fn(&Node) -> bool) -> Option<usize> {
        while let Some(&t) = self.stack.last() {
            if pred(&self.nodes[t]) {
                return Some(t);
            }
            self.stack.pop();
        }
        None
    }

    fn find_in_stack(&self, name: &str) -> Option<usize> {
        self.stack
            .iter()
            .rev()
            .copied()
            .find(|&i| self.nodes[i].name == name)
    }

    fn attach_root(&mut self, idx: usize) {
        self.roots.push(idx);
        self.stack.clear();
        self.stack.push(idx);
    }

    fn open_directive(&mut self, mut node: Node) {
        let name = node.name.clone();
        let indent = node.indent;
        let line = node.line;
        node.known = true;
        if TL_NAMES.contains(&name.as_str()) || name == "ext" && self.find_in_stack("mod").is_none()
        {
            let idx = self.new_node(node);
            self.attach_root(idx);
            return;
        }
        if name == "ext" {
            // module-level extension slot
            if let Some(m) = self.pop_to_class(|n| n.name == "mod") {
                let idx = self.new_node(node);
                self.nodes[m].kids.push(idx);
                self.stack.push(idx);
            }
            return;
        }
        if ML_NAMES.contains(&name.as_str()) {
            if name == "fn" {
                if let Some(t) = self.find_in_stack("trait") {
                    if indent > self.nodes[t].indent {
                        // pop to the trait
                        while self.stack.last().copied() != Some(t) {
                            self.stack.pop();
                        }
                        let idx = self.new_node(node);
                        self.nodes[t].kids.push(idx);
                        self.stack.push(idx);
                        return;
                    }
                }
            }
            if let Some(m) = self.pop_to_class(|n| n.name == "mod") {
                let idx = self.new_node(node);
                self.nodes[m].kids.push(idx);
                self.stack.push(idx);
                return;
            }
            // orphan unit: attach to the last module root when one exists
            if let Some(&last_mod) = self
                .roots
                .iter()
                .rev()
                .find(|&&r| self.nodes[r].name == "mod")
            {
                self.d.heal(
                    2,
                    "R210_ORPHAN_UNIT",
                    line,
                    1,
                    format!("`@{name}` appeared after a non-module block"),
                    "attached to the preceding @mod",
                );
                let idx = self.new_node(node);
                self.nodes[last_mod].kids.push(idx);
                self.stack.clear();
                self.stack.push(last_mod);
                self.stack.push(idx);
            } else {
                self.d.confirm(
                    3,
                    "R310_ORPHAN_UNIT",
                    line,
                    1,
                    format!("`@{name}` has no enclosing @mod"),
                    "block skipped",
                );
                node.known = false;
                let idx = self.new_node(node);
                self.attach_root(idx);
            }
            return;
        }
        if name == "bind" {
            if let Some(f) = self.pop_to_class(|n| n.name == "fn" || n.name == "verbatim") {
                let idx = self.new_node(node);
                self.nodes[f].kids.push(idx);
                self.stack.push(idx);
            } else {
                node.known = false;
                let idx = self.new_node(node);
                self.attach_root(idx);
            }
            return;
        }
        if EDGE_NAMES.contains(&name.as_str()) {
            let t = match self.pop_to_class(|n| n.name == "topology") {
                Some(t) => t,
                None => {
                    self.d.heal(
                        2,
                        "R211_IMPLICIT_TOPOLOGY",
                        line,
                        1,
                        format!("`@{name}` outside @topology"),
                        "opened an implicit @topology",
                    );
                    let t = self.new_node(Node {
                        name: "topology".into(),
                        line,
                        known: true,
                        ..Default::default()
                    });
                    self.attach_root(t);
                    t
                }
            };
            let idx = self.new_node(node);
            self.nodes[t].kids.push(idx);
            self.stack.truncate(1);
            self.stack.push(idx);
            return;
        }
        if name == "testfile" {
            let o = match self.pop_to_class(|n| n.name == "oracle") {
                Some(o) => o,
                None => {
                    self.d.heal(
                        2,
                        "R212_IMPLICIT_ORACLE",
                        line,
                        1,
                        "`@testfile` outside @oracle",
                        "opened an implicit @oracle(locked)",
                    );
                    let o = self.new_node(Node {
                        name: "oracle".into(),
                        arg: "locked".into(),
                        line,
                        known: true,
                        ..Default::default()
                    });
                    self.attach_root(o);
                    o
                }
            };
            let idx = self.new_node(node);
            self.nodes[o].kids.push(idx);
            self.stack.truncate(1);
            self.stack.push(idx);
            return;
        }
        if PATCH_NAMES.contains(&name.as_str()) {
            let p = match self.pop_to_class(|n| n.name == "patch") {
                Some(p) => p,
                None => {
                    // bare patch operations (standalone `.cbir.patch` files): open an implicit patch
                    let p = self.new_node(Node {
                        name: "patch".into(),
                        line,
                        known: true,
                        ..Default::default()
                    });
                    self.attach_root(p);
                    p
                }
            };
            let idx = self.new_node(node);
            self.nodes[p].kids.push(idx);
            self.stack.truncate(1);
            self.stack.push(idx);
            return;
        }
        // unknown directive: keep as an unknown block so its children are skipped (tier-3 resync)
        node.known = false;
        self.d.confirm(
            3,
            "R300_UNKNOWN_DIRECTIVE",
            line,
            1,
            format!("unknown directive `@{name}`"),
            "block skipped up to the next structural anchor",
        );
        let idx = self.new_node(node);
        self.attach_root(idx);
    }
}

fn parse_directive_head(trimmed: &str) -> Option<(String, String, String, String)> {
    let rest = trimmed.strip_prefix('@')?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let mut r = &rest[name.len()..];
    let mut ns = String::new();
    if let Some(s) = r.strip_prefix(':') {
        let n: String = s
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        if !n.is_empty() {
            r = &s[n.len()..];
            ns = n;
        }
    }
    let mut arg = String::new();
    if let Some(s) = r.strip_prefix('(') {
        if let Some(end) = s.find(')') {
            arg = s[..end].trim().to_owned();
            r = &s[end + 1..];
        }
    }
    Some((name, ns, arg, r.trim().to_owned()))
}

fn build_tree(text: &str) -> Builder {
    let mut b = Builder {
        nodes: Vec::new(),
        roots: Vec::new(),
        stack: Vec::new(),
        d: Diags {
            list: Vec::new(),
            healed: 0,
        },
        mode_hint: None,
        primer_seen: false,
        header_seen: false,
    };

    // ---- pre-pass: BOM, CRLF, wrapper fences / prose before the first anchor
    let mut text = text.trim_start_matches('\u{feff}').to_owned();
    if text.contains("\r\n") && !text.replace("\r\n", "").contains('\n') {
        text = text.replace("\r\n", "\n");
        b.d.heal(
            2,
            "R200_CRLF",
            1,
            1,
            "CRLF line endings",
            "normalized to LF",
        );
    }
    let raw_lines: Vec<&str> = text.split('\n').collect();
    let mut lines: Vec<Line> = Vec::with_capacity(raw_lines.len());
    for l in &raw_lines {
        let (indent, off) = expand_indent(l);
        let body = &l[off.min(l.len())..];
        lines.push(Line {
            text: (*l).to_owned(),
            indent,
            trimmed: body.trim_end().to_owned(),
        });
    }

    // first structural line
    let first_anchor = lines.iter().position(|l| {
        l.trimmed.starts_with("#!cbir")
            || (l.trimmed.starts_with('@')
                && (is_anchor_line(&l.trimmed)
                    || PATCH_NAMES
                        .iter()
                        .any(|p| l.trimmed.starts_with(&format!("@{p}")))))
    });
    let mut start = 0usize;
    let mut wrapper = false;
    if let Some(fa) = first_anchor {
        if fa > 0 {
            // prose and/or a wrapper fence before the first anchor
            let mut j = fa;
            while j > 0 && lines[j - 1].trimmed.is_empty() {
                j -= 1;
            }
            if j > 0 {
                if let Some((_, _, _)) = fence_opener(&lines[j - 1].trimmed) {
                    wrapper = true;
                }
            }
            b.d.heal(
                2,
                "R201_LEADING_PROSE",
                1,
                1,
                format!("{fa} line(s) of prose before the first block"),
                if wrapper {
                    "stripped conversational prose and wrapper fence"
                } else {
                    "stripped conversational prose"
                },
            );
            start = fa;
        }
    } else if lines.iter().any(|l| !l.trimmed.is_empty()) {
        b.d.confirm(
            3,
            "R301_NO_BLOCKS",
            1,
            1,
            "no cbir.v2 blocks found",
            "nothing parsed",
        );
        return b;
    }
    let mut end = lines.len();
    if wrapper {
        // drop the trailing wrapper fence and any prose after it
        if let Some(k) = (start..lines.len()).rev().find(|&k| {
            fence_opener(&lines[k].trimmed).is_some_and(|(_, _, info)| info.is_empty())
                && is_fence_closer(&lines[k].trimmed, lines[k].trimmed.as_bytes()[0], 3)
        }) {
            // only treat it as the wrapper's closer when it follows all structural content
            let tail_has_struct = lines[k + 1..]
                .iter()
                .any(|l| l.trimmed.starts_with('@') && is_anchor_line(&l.trimmed));
            if !tail_has_struct {
                end = k;
                b.d.heal(
                    2,
                    "R202_WRAPPER_FENCE",
                    (k + 1) as u32,
                    1,
                    "wrapper code fence around the document",
                    "removed the wrapper fence and trailing prose",
                );
            }
        }
    }

    // ---- main loop
    struct OpenFence {
        node: usize,
        fence: usize,
        ch: u8,
        len: usize,
        line: usize,
        ignore: bool,
        body: Vec<String>,
    }
    let mut open: Option<OpenFence> = None;
    let mut in_do: Option<(usize, usize)> = None; // (node, kv index) + key indent via kv.indent
    let mut i = start;
    let mut first_content = true;
    while i < end {
        let lineno = (i + 1) as u32;
        let ln = &lines[i];

        // inside a fence: raw content until the closer
        if let Some(of) = open.as_mut() {
            if is_fence_closer(&ln.trimmed, of.ch, of.len) {
                let text = of.body.join("\n");
                if !of.ignore {
                    b.nodes[of.node].fences[of.fence].text = text;
                }
                open = None;
            } else {
                of.body.push(ln.text.clone());
            }
            i += 1;
            continue;
        }

        let t = ln.trimmed.as_str();
        if t.is_empty() {
            i += 1;
            continue;
        }

        if t.starts_with("#!cbir") {
            if !b.header_seen {
                b.header_seen = true;
                if let Some(m) = t.split_whitespace().find_map(|w| w.strip_prefix("mode=")) {
                    b.mode_hint = BundleMode::parse(m);
                }
                // a legacy `@@cbir v1` is routed by the caller; `v2` is expected here
                if !t.contains("v2") {
                    b.d.confirm(
                        2,
                        "R203_BAD_HEADER",
                        lineno,
                        1,
                        format!("unrecognized header `{t}`"),
                        "assumed cbir.v2",
                    );
                }
            } else {
                b.d.heal(
                    2,
                    "R204_DUP_HEADER",
                    lineno,
                    1,
                    "duplicate header line",
                    "ignored",
                );
            }
            first_content = false;
            i += 1;
            continue;
        }
        if first_content {
            first_content = false;
            if !b.header_seen {
                b.d.heal(
                    2,
                    "R205_MISSING_HEADER",
                    lineno,
                    1,
                    "missing `#!cbir v2` header line",
                    "assumed `#!cbir v2 mode=dev`",
                );
            }
        }

        // primer: raw comment lines until @end / next directive
        if let Some(top) = b.top() {
            if b.nodes[top].name == "primer" && !t.starts_with('@') {
                b.nodes[top].raw.push(t.to_owned());
                i += 1;
                continue;
            }
        }

        // fence opener
        if let Some((ch, len, _)) = fence_opener(t) {
            in_do = None;
            match b.top() {
                Some(top) if b.nodes[top].known => {
                    b.nodes[top].fences.push(Fence {
                        text: String::new(),
                        line: lineno,
                    });
                    open = Some(OpenFence {
                        node: top,
                        fence: b.nodes[top].fences.len() - 1,
                        ch,
                        len,
                        line: i,
                        ignore: false,
                        body: Vec::new(),
                    });
                }
                _ => {
                    b.d.heal(
                        2,
                        "R206_STRAY_FENCE",
                        lineno,
                        1,
                        "code fence outside any block",
                        "fenced content ignored",
                    );
                    open = Some(OpenFence {
                        node: 0,
                        fence: 0,
                        ch,
                        len,
                        line: i,
                        ignore: true,
                        body: Vec::new(),
                    });
                }
            }
            i += 1;
            continue;
        }

        // `do:` continuation
        if let Some((n, k)) = in_do {
            let key_indent = b.nodes[n].kv[k].indent;
            if ln.indent > key_indent && !(t.starts_with('@') && is_anchor_line(t)) {
                let kv = &mut b.nodes[n].kv[k];
                let cont = if kv.key == "code" {
                    format!("{}{}", " ".repeat(ln.indent), t)
                } else {
                    t.to_owned()
                };
                kv.value.push('\n');
                kv.value.push_str(&cont);
                i += 1;
                continue;
            }
            in_do = None;
        }

        // directive
        if t.starts_with('@') {
            if let Some((rawname, ns, arg, head)) = parse_directive_head(t) {
                let name = canonical_node_name(&rawname);
                if name == "end" {
                    // close the innermost block that needs an explicit end
                    if let Some(pos) = b
                        .stack
                        .iter()
                        .rposition(|&s| matches!(b.nodes[s].name.as_str(), "primer" | "patch"))
                    {
                        b.stack.truncate(pos);
                    } else if !b.stack.is_empty() {
                        b.stack.pop();
                    } else {
                        b.d.heal(
                            2,
                            "R207_STRAY_END",
                            lineno,
                            1,
                            "`@end` with nothing open",
                            "ignored",
                        );
                    }
                    i += 1;
                    continue;
                }
                if name == "primer" {
                    b.primer_seen = true;
                }
                let node = Node {
                    name,
                    ns,
                    arg,
                    head,
                    line: lineno,
                    indent: ln.indent,
                    ..Default::default()
                };
                let col = (ln.indent + 1) as u32;
                let nm = node.name.clone();
                // wrong-indentation heal: module-level directive at column 0 inside a module
                if ML_NAMES.contains(&nm.as_str())
                    && ln.indent == 0
                    && b.stack.iter().any(|&s| b.nodes[s].name == "mod")
                {
                    b.d.heal(
                        2,
                        "R208_INDENT_SHIFT",
                        lineno,
                        col,
                        format!("`@{nm}` is not indented inside its @mod"),
                        "attached to the enclosing @mod",
                    );
                }
                b.open_directive(node);
            }
            i += 1;
            continue;
        }

        // attach key/value or raw line to the innermost block
        let top = match b.top() {
            Some(t0) => t0,
            None => {
                b.d.heal(
                    2,
                    "R209_STRAY_TEXT",
                    lineno,
                    (ln.indent + 1) as u32,
                    "text outside any block",
                    "ignored",
                );
                i += 1;
                continue;
            }
        };
        // leave nested UL blocks (bind / testfile) when the key sits at or left of their indent
        let mut top = top;
        while matches!(b.nodes[top].name.as_str(), "bind" | "testfile")
            && ln.indent <= b.nodes[top].indent
        {
            b.stack.pop();
            match b.top() {
                Some(t1) => top = t1,
                None => break,
            }
        }
        let tn = b.nodes[top].name.clone();
        if !b.nodes[top].known {
            i += 1;
            continue;
        }
        if tn == "enum" || tn == "primer" || tn == "imports" {
            b.nodes[top].raw.push(t.to_owned());
            i += 1;
            continue;
        }
        let kvp = if tn == "glossary" {
            split_loose(t)
        } else {
            split_kv(t)
        };
        match kvp {
            Some((rk, val)) => {
                let key = if matches!(
                    tn.as_str(),
                    "glossary" | "defaults" | "profile" | "target" | "type" | "mod" | "bind"
                ) {
                    if tn == "glossary" || tn == "type" {
                        rk.clone()
                    } else {
                        rk.to_ascii_lowercase()
                    }
                } else {
                    normalize_key(&rk)
                };
                let is_fn_like = matches!(tn.as_str(), "fn" | "verbatim" | "add" | "edit");
                if is_fn_like && !KNOWN_FN_KEYS.contains(&key.as_str()) {
                    if IGNORED_HASH_KEYS.contains(&key.as_str()) {
                        b.d.heal(
                            2,
                            "R230_STALE_HASH",
                            lineno,
                            (ln.indent + 1) as u32,
                            format!("hash field `{rk}` is not part of the dev surface"),
                            "dropped (recomputed on demand)",
                        );
                        i += 1;
                        continue;
                    }
                    if ln.indent == 0 {
                        b.d.heal(
                            2,
                            "R213_STRAY_PROSE",
                            lineno,
                            1,
                            format!("unknown key `{rk}` at column 0"),
                            "ignored as prose",
                        );
                        i += 1;
                        continue;
                    }
                    // unknown key inside a unit: keep the text as continuation of `do:`
                    b.d.heal(
                        2,
                        "R231_UNKNOWN_KEY",
                        lineno,
                        (ln.indent + 1) as u32,
                        format!("unknown key `{rk}`"),
                        "kept as a `do:` line",
                    );
                    b.nodes[top].kv.push(Kv {
                        key: "do".into(),
                        value: t.to_owned(),
                        line: lineno,
                        indent: ln.indent,
                    });
                    i += 1;
                    continue;
                }
                if is_fn_like && rk != key {
                    b.d.heal(
                        2,
                        "R220_KEY_ALIAS",
                        lineno,
                        (ln.indent + 1) as u32,
                        format!("key `{rk}`"),
                        &format!("normalized to `{key}`"),
                    );
                }
                if is_fn_like && ln.indent == 0 {
                    b.d.heal(
                        2,
                        "R208_INDENT_SHIFT",
                        lineno,
                        1,
                        format!("`{key}:` is not indented under its unit"),
                        "attached to the preceding unit",
                    );
                }
                let idx = b.nodes[top].kv.len();
                b.nodes[top].kv.push(Kv {
                    key: key.clone(),
                    value: val,
                    line: lineno,
                    indent: ln.indent,
                });
                if key == "do" || key == "code" {
                    in_do = Some((top, idx));
                }
            }
            None => {
                // bare line inside a block
                if t.starts_with("# ") || t == "#" {
                    // a reviewer's comment line is not content
                    b.d.heal(
                        2,
                        "R233_COMMENT_LINE",
                        lineno,
                        (ln.indent + 1) as u32,
                        "`#` comment line inside a block",
                        "dropped",
                    );
                } else if matches!(tn.as_str(), "fn" | "verbatim")
                    && ln.indent > b.nodes[top].indent
                {
                    // continuation prose of the unit's logic
                    b.d.heal(
                        2,
                        "R232_BARE_LINE",
                        lineno,
                        (ln.indent + 1) as u32,
                        "line without a key inside a unit",
                        "kept as a `do:` line",
                    );
                    b.nodes[top].kv.push(Kv {
                        key: "do".into(),
                        value: t.to_owned(),
                        line: lineno,
                        indent: ln.indent,
                    });
                } else if matches!(tn.as_str(), "topology") {
                    b.d.heal(
                        2,
                        "R209_STRAY_TEXT",
                        lineno,
                        (ln.indent + 1) as u32,
                        "text inside @topology without an edge directive",
                        "ignored",
                    );
                } else {
                    b.d.heal(
                        2,
                        "R209_STRAY_TEXT",
                        lineno,
                        (ln.indent + 1) as u32,
                        "text that is not a directive or key",
                        "ignored",
                    );
                }
            }
        }
        i += 1;
    }

    // ---- unclosed fence: heal by scanning the swallowed body for a plausible closer / anchor
    if let Some(of) = open {
        if !of.ignore {
            let body = of.body.clone();
            let mut cut: Option<usize> = None;
            // 1) a shorter same-char fence line followed by a structural anchor / EOF
            for (k, l) in body.iter().enumerate() {
                let lt = l.trim();
                if is_fence_closer(lt, of.ch, 3) {
                    let next = body[k + 1..]
                        .iter()
                        .map(|x| x.trim())
                        .find(|x| !x.is_empty());
                    if next.is_none_or(is_anchor_line) {
                        cut = Some(k);
                        break;
                    }
                }
            }
            let mut consumed_closer = cut.is_some();
            // 2) first structural anchor line
            if cut.is_none() {
                cut = body.iter().position(|l| is_anchor_line(l.trim()));
                consumed_closer = false;
            }
            let (kept, rest): (Vec<String>, Vec<String>) = match cut {
                Some(k) => (
                    body[..k].to_vec(),
                    body[if consumed_closer { k + 1 } else { k }..].to_vec(),
                ),
                None => (body.clone(), Vec::new()),
            };
            b.nodes[of.node].fences[of.fence].text = kept.join("\n");
            b.d.heal(
                2,
                "R240_UNCLOSED_FENCE",
                (of.line + 1) as u32,
                1,
                "code fence is never closed",
                if cut.is_some() {
                    "closed at the next structural boundary"
                } else {
                    "closed at end of input"
                },
            );
            if !rest.is_empty() {
                // re-feed the remaining lines through the builder
                let tail = rest.join("\n");
                build_tree_tail(
                    &mut b,
                    &tail,
                    of.line + 1 + kept.len() + usize::from(consumed_closer),
                );
            }
        } else {
            b.d.heal(
                2,
                "R240_UNCLOSED_FENCE",
                (of.line + 1) as u32,
                1,
                "stray code fence is never closed",
                "ignored",
            );
        }
    }
    b
}

/// Re-parse the lines swallowed by an unclosed fence and graft them onto `b` (line numbers are re-based).
fn build_tree_tail(b: &mut Builder, tail: &str, base_line: usize) {
    let mut sub = build_tree(tail);
    let offset = b.nodes.len();
    let line_off = base_line as u32;
    for n in &mut sub.nodes {
        n.line += line_off;
        for kv in &mut n.kv {
            kv.line += line_off;
        }
        for f in &mut n.fences {
            f.line += line_off;
        }
        for k in &mut n.kids {
            *k += offset;
        }
    }
    for d in &mut sub.d.list {
        if d.line > 0 {
            d.line += line_off;
        }
    }
    b.d.healed += sub.d.healed;
    b.d.list.append(&mut sub.d.list);
    b.nodes.append(&mut sub.nodes);
    for r in sub.roots {
        b.roots.push(r + offset);
    }
}

// ------------------------------------------------------------------ semantic mapping

struct Mapper<'a> {
    tree: &'a Builder,
    d: Diags,
    doc: DevIrDocument,
}

fn hex_id_ok(s: &str) -> bool {
    UnitUid(s.to_owned()).is_well_formed()
}

fn strip_trailing_comma(s: &str) -> &str {
    s.trim_end_matches(',').trim_end()
}

fn dec_loose(s: &str) -> String {
    dec(strip_trailing_comma(s.trim()))
}

fn parse_entries(src: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for part in split_top(src, ',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(idx) = p.find(':') {
            let k = p[..idx].trim().to_ascii_lowercase();
            let val = dec_loose(p[idx + 1..].trim());
            if !k.is_empty() {
                v.push((k, val));
            }
        }
    }
    v
}

/// Brace payload of a head (`... { a: b, c: d }`) and the head text before it.
fn split_braces(head: &str) -> (String, Option<String>) {
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in head.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        if c == '"' {
            in_str = true;
        } else if c == '{' && head.trim_end().ends_with('}') {
            let inner = head[i + 1..].trim_end();
            let inner = inner.strip_suffix('}').unwrap_or(inner);
            return (head[..i].trim().to_owned(), Some(inner.to_owned()));
        }
    }
    (head.trim().to_owned(), None)
}

fn kv_values(n: &Node, key: &str) -> Vec<String> {
    n.kv.iter()
        .filter(|k| k.key == key && !k.value.is_empty())
        .map(|k| dec_loose(&k.value))
        .collect()
}

fn kv_list(n: &Node, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for k in n.kv.iter().filter(|k| k.key == key) {
        out.extend(split_list(strip_trailing_comma(&k.value)));
    }
    out
}

fn kv_one(n: &Node, key: &str) -> Option<String> {
    n.kv.iter()
        .rev()
        .find(|k| k.key == key)
        .map(|k| dec_loose(&k.value))
}

fn kv_present(n: &Node, key: &str) -> bool {
    n.kv.iter().any(|k| k.key == key)
}

fn parse_fn_head(head: &str) -> (String, Option<String>, Vec<String>, Option<String>) {
    // returns (name, canonical sig text, flags, error)
    let h = head.trim();
    let (name, rest) = if let Some(s) = h.strip_prefix('"') {
        let mut esc = false;
        let mut end = None;
        for (i, c) in s.char_indices() {
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                end = Some(i);
                break;
            }
        }
        match end {
            Some(e) => (dec(&h[..e + 2]), h[e + 2..].trim().to_owned()),
            None => (s.to_owned(), String::new()),
        }
    } else {
        let end = h
            .find(|c: char| c.is_whitespace() || c == '(' || c == '[')
            .unwrap_or(h.len());
        (h[..end].to_owned(), h[end..].trim().to_owned())
    };
    // trailing flag group
    let mut flags: Vec<String> = Vec::new();
    let mut sig = rest.clone();
    if sig.ends_with(']') {
        if let Some(open) = sig.rfind('[') {
            let inner = &sig[open + 1..sig.len() - 1];
            let words: Vec<&str> = inner.split_whitespace().collect();
            let looks_like_flags = !words.is_empty()
                && words
                    .iter()
                    .all(|w| EffectFlags::NAMES.contains(&w.to_ascii_lowercase().as_str()))
                && (open == 0 || sig[..open].ends_with(char::is_whitespace));
            if looks_like_flags {
                flags = words.iter().map(|w| (*w).to_owned()).collect();
                sig = sig[..open].trim().to_owned();
            }
        }
    }
    let sig_opt = if sig.is_empty() { None } else { Some(sig) };
    (name, sig_opt, flags, None)
}

impl Mapper<'_> {
    fn node(&self, i: usize) -> &Node {
        &self.tree.nodes[i]
    }

    fn map_fn_node(&mut self, n: &Node) -> Option<DevFn> {
        let (name, sig_text, flag_words, _) = parse_fn_head(&n.head);
        if name.is_empty() {
            self.d.confirm(
                3,
                "R320_FN_NO_NAME",
                n.line,
                1,
                "@fn without a name",
                "unit skipped",
            );
            return None;
        }
        let mut f = DevFn {
            name,
            line: n.line,
            ..Default::default()
        };
        let (flags, unknown) = EffectFlags::from_names(flag_words.iter().map(String::as_str));
        f.flags = flags;
        for u in unknown {
            self.d.heal(
                2,
                "R221_UNKNOWN_FLAG",
                n.line,
                1,
                format!("unknown flag `{u}`"),
                "dropped",
            );
        }
        let mut canon: Option<CanonSig> = None;
        if let Some(sig) = &sig_text {
            let norm = normalize_prefixed_types(sig);
            match parse_canon_sig(&norm) {
                Ok(c) => {
                    if norm != *sig {
                        self.d.heal(
                            2,
                            "R222_TYPE_FORM",
                            n.line,
                            1,
                            "prefix `?T` option form",
                            "normalized to `T?`",
                        );
                    }
                    canon = Some(c);
                }
                Err(e) => {
                    self.d.confirm(
                        3,
                        "R321_BAD_SIGNATURE",
                        n.line,
                        1,
                        format!("unparseable canonical signature: {e}"),
                        "signature dropped; the baseline signature is kept when the unit exists",
                    );
                }
            }
        }
        // params / returns keys
        if kv_present(n, "params") {
            let mut c = canon.take().unwrap_or(CanonSig {
                recv: None,
                params: vec![],
                ret: None,
            });
            for p in n.kv.iter().filter(|k| k.key == "params") {
                for part in split_top(strip_trailing_comma(&p.value), ',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    if matches!(part, "self" | "&self" | "&!self" | "&mut self") {
                        c.recv = Some(if part == "&mut self" {
                            "&!self".into()
                        } else {
                            part.to_owned()
                        });
                        continue;
                    }
                    if let Some((pn, pt)) = part.split_once(':') {
                        if let Ok(t) = crate::v2::types::parse_canonical(pt) {
                            c.params.push((pn.trim().to_owned(), t));
                        }
                    }
                }
            }
            self.d.heal(
                2,
                "R220_KEY_ALIAS",
                n.kv.iter()
                    .find(|k| k.key == "params")
                    .map(|k| k.line)
                    .unwrap_or(n.line),
                1,
                "`params:` is a signature field",
                "merged into the canonical signature",
            );
            canon = Some(c);
        }
        if kv_present(n, "returns") {
            let mut c = canon.take().unwrap_or(CanonSig {
                recv: None,
                params: vec![],
                ret: None,
            });
            if let Some(r) = kv_one(n, "returns") {
                if let Ok(t) = crate::v2::types::parse_canonical(&r) {
                    c.ret = Some(t);
                }
            }
            canon = Some(c);
        }
        f.canon = canon;
        f.sig = kv_one(n, "sig");
        f.vis = kv_one(n, "vis").map(|v| norm_vis(&v));
        f.kind = kv_one(n, "kind");
        f.container = kv_one(n, "in");
        f.attrs = kv_list(n, "attrs");
        f.pre = kv_values(n, "pre");
        f.post = kv_values(n, "post");
        f.inv = kv_values(n, "inv");
        f.errs = kv_values(n, "errs");
        f.muts = kv_values(n, "mut");
        f.uses = kv_list(n, "uses");
        f.calls = kv_list(n, "calls");
        f.intent = kv_one(n, "intent");
        let do_parts: Vec<String> =
            n.kv.iter()
                .filter(|k| k.key == "do")
                .map(|k| k.value.clone())
                .collect();
        f.do_ = do_parts
            .iter()
            .map(|v| {
                let t = v.trim();
                if t.starts_with('"') && !t.contains('\n') {
                    dec(t)
                } else if let Some(long) = expand_outline(t) {
                    long
                } else {
                    t.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        if let Some(id) = kv_one(n, "id") {
            if hex_id_ok(&id) {
                f.id = Some(UnitUid(id));
            } else {
                self.d.heal(
                    2,
                    "R233_BAD_ID",
                    n.kv.iter()
                        .find(|k| k.key == "id")
                        .map(|k| k.line)
                        .unwrap_or(n.line),
                    1,
                    format!("malformed unit id `{id}`"),
                    "dropped; a stable id is synthesized from (module path, name)",
                );
            }
        }
        for &k in &n.kids {
            let kn = self.node(k).clone();
            if kn.name == "bind" {
                let lang = if kn.arg.is_empty() {
                    kn.ns.clone()
                } else {
                    kn.arg.clone()
                };
                let (_, braces) = split_braces(&kn.head);
                let mut entries = braces.map(|b| parse_entries(&b)).unwrap_or_default();
                for kv in &kn.kv {
                    entries.push((kv.key.clone(), dec_loose(&kv.value)));
                }
                f.binds.push(TargetBinding { lang, entries });
            }
        }
        Some(f)
    }

    fn map_verbatim(&mut self, n: &Node) -> Option<DevVerbatim> {
        let (name, _, _, _) = parse_fn_head(&n.head);
        if name.is_empty() {
            self.d.confirm(
                3,
                "R322_VERBATIM_NO_NAME",
                n.line,
                1,
                "@verbatim without a name",
                "unit skipped",
            );
            return None;
        }
        let code = match n
            .fences
            .first()
            .map(|f| f.text.clone())
            .or_else(|| code_from_kv(n))
        {
            Some(f) => f,
            None => {
                self.d.confirm(
                    3,
                    "R323_VERBATIM_NO_BODY",
                    n.line,
                    1,
                    format!("@verbatim `{name}` has no fenced body"),
                    "unit skipped",
                );
                return None;
            }
        };
        let reason = kv_one(n, "reason")
            .and_then(|r| VerbatimReason::parse(&r))
            .unwrap_or(VerbatimReason::PragmaPinned);
        let mut id = None;
        if let Some(i) = kv_one(n, "id") {
            if hex_id_ok(&i) {
                id = Some(UnitUid(i));
            } else {
                self.d.heal(
                    2,
                    "R233_BAD_ID",
                    n.line,
                    1,
                    format!("malformed unit id `{i}`"),
                    "dropped; id synthesized",
                );
            }
        }
        Some(DevVerbatim {
            name,
            id,
            reason,
            vis: kv_one(n, "vis").map(|v| norm_vis(&v)),
            kind: kv_one(n, "kind"),
            container: kv_one(n, "in"),
            attrs: kv_list(n, "attrs"),
            sig: kv_one(n, "sig"),
            code,
            line: n.line,
        })
    }

    fn head_attrs(head: &str) -> (Vec<String>, Vec<(String, String)>) {
        let mut pos = Vec::new();
        let mut attrs = Vec::new();
        for t in tokenize(head) {
            if let Some((k, v)) = split_attr(&t) {
                attrs.push((k, v));
            } else {
                pos.push(untok(&t));
            }
        }
        (pos, attrs)
    }

    fn map_type(&mut self, n: &Node) -> Option<DevUnit> {
        let (pos, attrs) = Self::head_attrs(&n.head);
        let name = pos.first()?.clone();
        let mut t = DevType {
            name,
            ..Default::default()
        };
        for (k, v) in attrs {
            match k.as_str() {
                "vis" => t.vis = Some(norm_vis(&v)),
                "attrs" => t.attrs = split_list(&v),
                "doc" => t.doc = Some(v),
                _ => {}
            }
        }
        for kv in &n.kv {
            let (ty, def) = split_default(&kv.value);
            t.fields.push(DevField {
                name: kv.key.clone(),
                ty: normalize_canonical(&ty),
                default: def,
            });
        }
        Some(DevUnit::Type(t))
    }

    fn map_enum(&mut self, n: &Node) -> Option<DevUnit> {
        let (pos, attrs) = Self::head_attrs(&n.head);
        let name = pos.first()?.clone();
        let mut e = DevEnum {
            name,
            ..Default::default()
        };
        for (k, v) in attrs {
            match k.as_str() {
                "vis" => e.vis = Some(norm_vis(&v)),
                "attrs" => e.attrs = split_list(&v),
                "doc" => e.doc = Some(v),
                _ => {}
            }
        }
        for line in &n.raw {
            let l = strip_trailing_comma(line.trim());
            if l.is_empty() {
                continue;
            }
            if let Some(open) = l.find('(') {
                let payload = l[open + 1..].trim_end_matches(')').to_owned();
                e.variants.push(DevVariant {
                    name: l[..open].trim().to_owned(),
                    payload: Some(normalize_canonical(&payload)),
                });
            } else {
                e.variants.push(DevVariant {
                    name: l.to_owned(),
                    payload: None,
                });
            }
        }
        Some(DevUnit::Enum(e))
    }

    fn map_trait(&mut self, n: &Node) -> Option<DevUnit> {
        let (pos, attrs) = Self::head_attrs(&n.head);
        let name = pos.first()?.clone();
        let mut t = DevTrait {
            name,
            ..Default::default()
        };
        for (k, v) in attrs {
            match k.as_str() {
                "vis" => t.vis = Some(norm_vis(&v)),
                "attrs" => t.attrs = split_list(&v),
                _ => {}
            }
        }
        for &k in &n.kids {
            let kn = self.node(k).clone();
            if kn.name == "fn" {
                if let Some(f) = self.map_fn_node(&kn) {
                    t.fns.push(f);
                }
            }
        }
        Some(DevUnit::Trait(t))
    }

    fn map_unit(&mut self, kind: &str, n: &Node) -> Option<DevUnit> {
        match kind {
            "fn" => self.map_fn_node(n).map(DevUnit::Fn),
            "verbatim" => self.map_verbatim(n).map(DevUnit::Verbatim),
            "type" => self.map_type(n),
            "enum" => self.map_enum(n),
            "trait" => self.map_trait(n),
            _ => None,
        }
    }

    fn map_module(&mut self, n: &Node) -> Option<DevModule> {
        let (head, braces) = split_braces(&n.head);
        let (pos, attrs) = Self::head_attrs(&head);
        let path = match pos.first() {
            Some(p) => p.clone(),
            None => {
                self.d.confirm(
                    3,
                    "R324_MOD_NO_PATH",
                    n.line,
                    1,
                    "@mod without a path",
                    "module skipped",
                );
                return None;
            }
        };
        let mut m = DevModule {
            path,
            line: n.line,
            ..Default::default()
        };
        let apply = |m: &mut DevModule, k: &str, v: String| match k {
            "lang" => m.lang = Some(v),
            "layer" => m.layer = v.parse().unwrap_or(0),
            "scc" => m.scc = v,
            "target" => m.target = Some(v),
            other => m.overrides.set(other, v),
        };
        for (k, v) in attrs {
            apply(&mut m, &k, v);
        }
        if let Some(b) = braces {
            for (k, v) in parse_entries(&b) {
                apply(&mut m, &k, v);
            }
        }
        for kv in &n.kv {
            apply(&mut m, &kv.key.to_ascii_lowercase(), dec_loose(&kv.value));
        }
        if m.scc.is_empty() {
            m.scc = "none".to_owned();
        }
        for &k in &n.kids {
            let kn = self.node(k).clone();
            match kn.name.as_str() {
                "imports" => {
                    let fence_text = kn.fences.first().map(|f| f.text.clone());
                    let lines: Vec<String> = match fence_text {
                        Some(t) => t.split('\n').map(str::to_owned).collect(),
                        None => kn.raw.clone(),
                    };
                    let lines: Vec<String> = if kn.fences.first().is_some_and(|f| f.text.is_empty())
                    {
                        Vec::new()
                    } else {
                        lines
                    };
                    m.imports = lines
                        .into_iter()
                        .map(|l| if l.starts_with('"') { dec(&l) } else { l })
                        .collect();
                }
                "types" => {
                    if let Some(f) = kn.fences.first() {
                        m.types.push(DevUnit::Types(f.text.clone()));
                    } else {
                        self.d.confirm(
                            3,
                            "R325_TYPES_NO_BODY",
                            kn.line,
                            1,
                            "@types without a fenced body",
                            "block skipped",
                        );
                    }
                }
                "container" => {
                    let (pos, _) = Self::head_attrs(&kn.head);
                    match (pos.first(), kn.fences.first()) {
                        (Some(id), Some(f)) => m.containers.push(DevContainer {
                            id: id.clone(),
                            shell: f.text.clone(),
                        }),
                        _ => self.d.confirm(
                            3,
                            "R326_CONTAINER_INCOMPLETE",
                            kn.line,
                            1,
                            "@container needs an id and a fenced shell",
                            "block skipped",
                        ),
                    }
                }
                "tail" => {
                    if let Some(f) = kn.fences.first() {
                        m.tail = f.text.clone();
                    }
                }
                "ext" => {
                    if let Some(s) = self.map_ext(&kn) {
                        m.ext.push(s);
                    }
                }
                "fn" | "verbatim" => {
                    if let Some(u) = self.map_unit(&kn.name, &kn) {
                        m.units.push(u);
                    }
                }
                "type" | "enum" | "trait" => {
                    if let Some(u) = self.map_unit(&kn.name, &kn) {
                        m.types.push(u);
                    }
                }
                _ => {}
            }
        }
        // salvage the unit set: dedupe identical duplicates, fail closed on contradictory ones
        let mut seen: Vec<((String, Option<String>), usize)> = Vec::new();
        let mut keep: Vec<DevUnit> = Vec::new();
        for u in std::mem::take(&mut m.units) {
            let name = u.name().to_owned();
            let dkey = (name.clone(), u.pinned_id().map(str::to_owned));
            if name.is_empty() {
                keep.push(u);
                continue;
            }
            if let Some((_, at)) = seen.iter().find(|(k2, _)| *k2 == dkey) {
                if keep[*at].same_content(&u) {
                    self.d.heal(
                        2,
                        "R250_DUP_UNIT",
                        0,
                        1,
                        format!("identical duplicate unit `{name}` in `{}`", m.path),
                        "collapsed",
                    );
                } else {
                    self.d.fail(
                        "R900_CONTRADICTORY_DUPLICATE",
                        match &u {
                            DevUnit::Fn(f) => f.line,
                            DevUnit::Verbatim(v) => v.line,
                            _ => 0,
                        },
                        1,
                        format!(
                            "contradictory duplicate definitions of `{name}` in `{}`",
                            m.path
                        ),
                    );
                }
                continue;
            }
            seen.push((dkey, keep.len()));
            keep.push(u);
        }
        m.units = keep;
        Some(m)
    }

    fn map_ext(&mut self, n: &Node) -> Option<IrExtSlot> {
        let ns = if n.ns.is_empty() {
            self.d.confirm(
                3,
                "R327_EXT_NO_NS",
                n.line,
                1,
                "@ext needs a namespace (`@ext:<ns>`)",
                "slot skipped",
            );
            return None;
        } else {
            n.ns.clone()
        };
        let mut body = n.fences.first().map(|f| f.text.clone()).unwrap_or_default();
        if body.is_empty() && !n.raw.is_empty() {
            body = n.raw.join("\n");
        }
        if body.len() > EXT_SLOT_MAX_BYTES {
            self.d.confirm(
                3,
                "R328_EXT_TOO_LARGE",
                n.line,
                1,
                format!("@ext:{ns} exceeds {EXT_SLOT_MAX_BYTES} bytes"),
                "slot skipped",
            );
            return None;
        }
        Some(IrExtSlot {
            namespace: ns,
            body,
        })
    }

    fn map_oracle(&mut self, n: &Node) {
        if n.arg != "locked" {
            self.d.heal(
                2,
                "R260_ORACLE_LOCK_MARK",
                n.line,
                1,
                "@oracle without `(locked)`",
                "treated as @oracle(locked)",
            );
        }
        let o = &mut self.doc.oracle;
        o.build = kv_values(n, "build");
        o.test = kv_values(n, "test");
        o.sidecar_path = kv_one(n, "sidecar").unwrap_or_default();
        o.baseline_passing = kv_list(n, "pass");
        for kv in n.kv.iter().filter(|k| k.key == "vec") {
            if let Ok(v) = serde_json::from_str::<Vec<String>>(&normalize_smart_chars(
                strip_trailing_comma(&kv.value),
            )) {
                if v.len() == 3 {
                    o.vectors.push(DevGolden {
                        test_id: v[0].clone(),
                        input: v[1].clone(),
                        expected: v[2].clone(),
                    });
                }
            }
        }
        for &k in &n.kids {
            let kn = self.tree.nodes[k].clone();
            if kn.name != "testfile" {
                continue;
            }
            let (pos, attrs) = Self::head_attrs(&kn.head);
            let Some(path) = pos.first().cloned() else {
                continue;
            };
            let mut f = DevTestFile {
                path,
                kind: "file".into(),
                append_to: String::new(),
                content: kn.fences.first().map(|f| f.text.clone()),
            };
            for (k, v) in attrs {
                match k.as_str() {
                    "kind" => f.kind = v,
                    "append" => f.append_to = v,
                    _ => {}
                }
            }
            self.doc.oracle.files.push(f);
        }
    }

    fn map_topology(&mut self, n: &Node) {
        for &k in &n.kids {
            let kn = self.tree.nodes[k].clone();
            let (pos, attrs) = Self::head_attrs(&kn.head);
            let get = |key: &str| -> String {
                attrs
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            };
            let has_ext = pos.iter().any(|p| p == "ext") || attrs.iter().any(|(k, _)| k == "ext");
            let pos_clean: Vec<String> = pos.iter().filter(|p| *p != "ext").cloned().collect();
            let consumers = split_csv(&get("use"));
            let edge = match kn.name.as_str() {
                "route" => {
                    let method = pos_clean.first().cloned().unwrap_or_default();
                    let path = pos_clean.get(1).cloned().unwrap_or_default();
                    let proto = {
                        let p = get("proto");
                        if p.is_empty() { "http".to_owned() } else { p }
                    };
                    let id = {
                        let i = get("id");
                        if !i.is_empty() {
                            i
                        } else if proto == "sse" {
                            format!("sse::{path}")
                        } else {
                            format!("http::{method}:{path}")
                        }
                    };
                    TopologyEdge::Route {
                        id,
                        protocol: proto,
                        method,
                        path,
                        producer: get("by"),
                        producer_module: get("mod"),
                        consumers,
                        external: has_ext,
                    }
                }
                "ffi" => TopologyEdge::Ffi {
                    id: pos_clean.first().cloned().unwrap_or_default(),
                    abi: get("abi"),
                    py_signature: get("py"),
                    producer: get("by"),
                    producer_module: get("mod"),
                    consumers,
                    external: has_ext,
                },
                "rpc" => TopologyEdge::Rpc {
                    id: get("id"),
                    kind: pos_clean.first().cloned().unwrap_or_default(),
                    schema_path: pos_clean.get(1).cloned().unwrap_or_default(),
                    name: get("name"),
                    consumers,
                    external: has_ext,
                },
                "env" => {
                    let name = pos_clean.first().cloned().unwrap_or_default();
                    let id = {
                        let i = get("id");
                        if i.is_empty() {
                            format!("env::{name}")
                        } else {
                            i
                        }
                    };
                    TopologyEdge::Env {
                        id,
                        name,
                        consumers,
                        external: has_ext,
                    }
                }
                "cli" => {
                    let name = pos_clean.first().cloned().unwrap_or_default();
                    let id = {
                        let i = get("id");
                        if i.is_empty() {
                            format!("cli::{name}")
                        } else {
                            i
                        }
                    };
                    TopologyEdge::Cli {
                        id,
                        name,
                        handler_module: get("mod"),
                        external: has_ext,
                    }
                }
                "secret" => TopologyEdge::Secret {
                    env_key: pos_clean.first().cloned().unwrap_or_default(),
                    source_module: pos_clean.get(1).cloned().unwrap_or_default(),
                    redacted_len: get("len").parse().unwrap_or(0),
                },
                _ => continue,
            };
            self.doc.topology.push(edge);
        }
    }

    fn map_patch(&mut self, n: &Node) {
        let mut patch = PatchOverlay::default();
        for &k in &n.kids {
            let kn = self.tree.nodes[k].clone();
            match kn.name.as_str() {
                "intent" => {
                    let text = if kn.head.is_empty() {
                        kv_one(&kn, "text").unwrap_or_default()
                    } else {
                        dec_loose(&kn.head)
                    };
                    patch.intent = Some(text);
                }
                "add" => {
                    if let Some((kind, module, rest)) = split_patch_head(&kn.head) {
                        let mut view = kn.clone();
                        view.name = kind.clone();
                        view.head = rest;
                        if let Some(unit) = self.map_unit(&kind, &view) {
                            patch.ops.push(PatchOp::Add { kind, module, unit });
                        }
                    } else {
                        self.d.confirm(
                            3,
                            "R330_PATCH_ADD_HEAD",
                            kn.line,
                            1,
                            "@add needs `<kind> <module>::<name>`",
                            "op skipped",
                        );
                    }
                }
                "edit" => {
                    if let Some((kind, module, rest)) = split_patch_head(&kn.head) {
                        let (name, sig_text, flag_words, _) = parse_fn_head(&rest);
                        let mut fp = FnPatch::default();
                        if let Some(s) = sig_text {
                            let norm = normalize_prefixed_types(&s);
                            match parse_canon_sig(&norm) {
                                Ok(c) => fp.canon = Some(c),
                                Err(e) => self.d.confirm(
                                    3,
                                    "R321_BAD_SIGNATURE",
                                    kn.line,
                                    1,
                                    format!("unparseable canonical signature: {e}"),
                                    "signature edit skipped",
                                ),
                            }
                        }
                        if !flag_words.is_empty() {
                            fp.flags = Some(
                                EffectFlags::from_names(flag_words.iter().map(String::as_str)).0,
                            );
                        }
                        fp.vis = kv_one(&kn, "vis").map(|v| norm_vis(&v));
                        fp.sig = kv_one(&kn, "sig");
                        fp.intent = kv_one(&kn, "intent");
                        let opt_list = |key: &str| -> Option<Vec<String>> {
                            if kv_present(&kn, key) {
                                Some(kv_values(&kn, key))
                            } else {
                                None
                            }
                        };
                        fp.pre = opt_list("pre");
                        fp.post = opt_list("post");
                        fp.inv = opt_list("inv");
                        fp.errs = opt_list("errs");
                        fp.muts = opt_list("mut");
                        if kv_present(&kn, "attrs") {
                            fp.attrs = Some(kv_list(&kn, "attrs"));
                        }
                        if kv_present(&kn, "uses") {
                            fp.uses = Some(kv_list(&kn, "uses"));
                        }
                        if kv_present(&kn, "calls") {
                            fp.calls = Some(kv_list(&kn, "calls"));
                        }
                        if kv_present(&kn, "do") {
                            fp.do_ = Some(
                                kn.kv
                                    .iter()
                                    .filter(|k| k.key == "do")
                                    .map(|k| {
                                        let t = k.value.trim();
                                        if t.starts_with('"') && !t.contains('\n') {
                                            dec(t)
                                        } else {
                                            t.to_owned()
                                        }
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                        }
                        if let Some(f) = kn.fences.first() {
                            fp.code = Some(f.text.clone());
                        } else {
                            fp.code = code_from_kv(&kn);
                        }
                        patch.ops.push(PatchOp::Edit {
                            kind,
                            module,
                            name,
                            fields: fp,
                        });
                    } else {
                        self.d.confirm(
                            3,
                            "R331_PATCH_EDIT_HEAD",
                            kn.line,
                            1,
                            "@edit needs `<kind> <module>::<name>`",
                            "op skipped",
                        );
                    }
                }
                "remove" => {
                    if let Some((kind, module, rest)) = split_patch_head(&kn.head) {
                        let (name, _, _, _) = parse_fn_head(&rest);
                        patch.ops.push(PatchOp::Remove { kind, module, name });
                    } else {
                        self.d.confirm(
                            3,
                            "R332_PATCH_REMOVE_HEAD",
                            kn.line,
                            1,
                            "@remove needs `<kind> <module>::<name>`",
                            "op skipped",
                        );
                    }
                }
                "rename" => {
                    // `<kind> <old> -> <new> [in <module>]`
                    let toks = tokenize(&kn.head);
                    let kind = toks.first().map(|t| untok(t)).unwrap_or_default();
                    let arrow = toks.iter().position(|t| t == "->");
                    match (arrow, kind.is_empty()) {
                        (Some(a), false) if a >= 2 && toks.len() > a + 1 => {
                            let old_raw = untok(&toks[1]);
                            let new = untok(&toks[a + 1]);
                            let mut module = String::new();
                            if let Some(inp) = toks.iter().position(|t| t == "in") {
                                module = toks.get(inp + 1).map(|t| untok(t)).unwrap_or_default();
                            }
                            let mut old = old_raw.clone();
                            if module.is_empty() {
                                if let Some((m, o)) = old_raw.split_once("::") {
                                    module = m.to_owned();
                                    old = o.to_owned();
                                }
                            }
                            patch.ops.push(PatchOp::Rename {
                                kind,
                                module,
                                old,
                                new,
                            });
                        }
                        _ => self.d.confirm(
                            3,
                            "R333_PATCH_RENAME_HEAD",
                            kn.line,
                            1,
                            "@rename needs `<kind> <old> -> <new> [in <module>]`",
                            "op skipped",
                        ),
                    }
                }
                _ => {}
            }
        }
        self.doc.patches.push(patch);
    }

    fn map_root(&mut self, ri: usize) {
        let n = self.tree.nodes[ri].clone();
        if !n.known {
            return;
        }
        match n.name.as_str() {
            "primer" => self.doc.primer = true,
            "repo" => {
                let (pos, attrs) = Self::head_attrs(&n.head);
                if let Some(p) = pos.first() {
                    self.doc.repo = p.clone();
                }
                for (k, v) in attrs {
                    if k == "commit" {
                        self.doc.base_git_commit = v;
                    }
                }
            }
            "defaults" => {
                let (_, braces) = split_braces(&n.head);
                if let Some(b) = braces {
                    for (k, v) in parse_entries(&b) {
                        self.doc.defaults.set(&k, v);
                    }
                }
                for kv in &n.kv {
                    self.doc
                        .defaults
                        .set(&kv.key.to_ascii_lowercase(), dec_loose(&kv.value));
                }
            }
            "policy" => {
                let (head, braces) = split_braces(&n.head);
                let (cat, rule) = match head.split_once(':') {
                    Some((c, r)) => (c.trim().to_owned(), dec_loose(r)),
                    None => {
                        let toks = tokenize(&head);
                        (
                            toks.first().map(|t| untok(t)).unwrap_or_default(),
                            toks.iter()
                                .skip(1)
                                .map(|t| untok(t))
                                .collect::<Vec<_>>()
                                .join(" "),
                        )
                    }
                };
                let rule = match braces {
                    Some(b) => {
                        let inner = b.trim().to_owned();
                        if rule.is_empty() {
                            inner
                        } else {
                            format!("{rule} {inner}")
                        }
                    }
                    None => rule,
                };
                if !cat.is_empty() {
                    self.doc.policies.push(IrPolicy {
                        category: cat,
                        rule,
                    });
                } else {
                    self.d.confirm(
                        3,
                        "R340_POLICY_EMPTY",
                        n.line,
                        1,
                        "@policy without a category",
                        "skipped",
                    );
                }
            }
            "glossary" => {
                let (_, braces) = split_braces(&n.head);
                if let Some(b) = braces {
                    for (k, v) in parse_entries(&b) {
                        self.doc.glossary.0.insert(k, v);
                    }
                }
                for kv in &n.kv {
                    self.doc
                        .glossary
                        .0
                        .insert(kv.key.clone(), dec_loose(&kv.value));
                }
            }
            "inv" => {
                let head = n.head.trim();
                let (id, text) = match head.split_once(':') {
                    Some((i, t))
                        if !i.trim().is_empty() && !i.trim().contains(char::is_whitespace) =>
                    {
                        (i.trim().to_owned(), dec_loose(t))
                    }
                    _ => (
                        format!("i{}", self.doc.invariants.len() + 1),
                        dec_loose(head.trim_start_matches(':')),
                    ),
                };
                self.doc.invariants.push(IrInvariant { id, text });
            }
            "profile" | "target" => {
                let (head, braces) = split_braces(&n.head);
                let (pos, _) = Self::head_attrs(&head);
                let name = pos.first().cloned().unwrap_or_default();
                let mut entries = braces.map(|b| parse_entries(&b)).unwrap_or_default();
                for kv in &n.kv {
                    entries.push((kv.key.to_ascii_lowercase(), dec_loose(&kv.value)));
                }
                if n.name == "profile" {
                    self.doc.profiles.push(IrProfile { name, entries });
                } else {
                    self.doc.targets.push(IrTarget { name, entries });
                }
            }
            "ext" => {
                if let Some(s) = self.map_ext(&n) {
                    self.doc.ext.push(s);
                }
            }
            "topology" => self.map_topology(&n),
            "manifest" | "schema" => {
                let (pos, _) = Self::head_attrs(&n.head);
                let path = pos.first().cloned().unwrap_or_default();
                let kind = pos.get(1).cloned().unwrap_or_default();
                let text = match n.fences.first() {
                    Some(f) => f.text.clone(),
                    None => {
                        self.d.confirm(
                            3,
                            "R341_FILE_NO_BODY",
                            n.line,
                            1,
                            format!("@{} `{path}` has no fenced body", n.name),
                            "block skipped",
                        );
                        return;
                    }
                };
                let f = DevFile { path, kind, text };
                if n.name == "manifest" {
                    self.doc.manifests.push(f);
                } else {
                    self.doc.schemas.push(f);
                }
            }
            "oracle" => self.map_oracle(&n),
            "asset" => {
                let (pos, attrs) = Self::head_attrs(&n.head);
                let get = |k: &str| {
                    attrs
                        .iter()
                        .find(|(a, _)| a == k)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                self.doc.assets.push(AssetEntry {
                    rel_path: pos.first().cloned().unwrap_or_default(),
                    kind: pos.get(1).cloned().unwrap_or_default(),
                    blake3: get("sha"),
                    bytes: get("bytes").parse().unwrap_or(0),
                    source_ref: {
                        let s = get("src");
                        if s.is_empty() {
                            "cbir-base".to_owned()
                        } else {
                            s
                        }
                    },
                });
            }
            "tests" => {
                let (pos, attrs) = Self::head_attrs(&n.head);
                let target = pos
                    .first()
                    .cloned()
                    .filter(|t| t != "-")
                    .unwrap_or_default();
                let lang = attrs
                    .iter()
                    .find(|(k, _)| k == "lang")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let text = n.fences.first().map(|f| f.text.clone()).unwrap_or_default();
                self.doc.drafts.push(DraftTests { target, lang, text });
            }
            "mod" => {
                if let Some(m) = self.map_module(&n) {
                    self.doc.modules.push(m);
                }
            }
            "patch" => self.map_patch(&n),
            _ => {}
        }
    }
}

/// `field: Type = default` -> (`Type`, default).
fn split_default(v: &str) -> (String, Option<String>) {
    let parts = split_top(v, '=');
    if parts.len() >= 2 {
        let ty = parts[0].trim().to_owned();
        let def = parts[1..].join("=").trim().to_owned();
        (ty, if def.is_empty() { None } else { Some(def) })
    } else {
        (v.trim().to_owned(), None)
    }
}

/// `@add fn src/a.rs::name(...)` -> (`fn`, `src/a.rs`, `name(...)`).
fn split_patch_head(head: &str) -> Option<(String, String, String)> {
    let h = head.trim();
    let sp = h.find(char::is_whitespace)?;
    let kind = canonical_node_name(&h[..sp]);
    let rest = h[sp..].trim();
    let idx = rest.find("::")?;
    let module = rest[..idx].trim().to_owned();
    let name_part = rest[idx + 2..].trim().to_owned();
    if module.is_empty() || name_part.is_empty() {
        return None;
    }
    Some((kind, module, name_part))
}

/// Rewrite prefix `?T` to postfix `T?` inside a canonical signature text.
fn normalize_prefixed_types(sig: &str) -> String {
    if !sig.contains('?') {
        return sig.to_owned();
    }
    // handle each `name: type` and the `-> ret` segment independently
    let mut out = String::new();
    let (params_part, ret_part) = match sig.find(')') {
        Some(close) => (&sig[..=close], &sig[close + 1..]),
        None => (sig, ""),
    };
    if let Some(open) = params_part.find('(') {
        out.push_str(&params_part[..=open]);
        let inner = &params_part[open + 1..params_part.len().saturating_sub(1)];
        let parts: Vec<String> = split_top(inner, ',')
            .into_iter()
            .map(|p| {
                if let Some((n, t)) = p.split_once(':') {
                    format!("{}: {}", n.trim(), normalize_canonical(t))
                } else {
                    p.trim().to_owned()
                }
            })
            .filter(|p| !p.is_empty())
            .collect();
        out.push_str(&parts.join(", "));
        out.push(')');
    } else {
        out.push_str(params_part);
    }
    if let Some(r) = ret_part.trim().strip_prefix("->") {
        out.push_str(" -> ");
        out.push_str(&normalize_canonical(r));
    } else {
        out.push_str(ret_part);
    }
    out
}

use crate::v2::schema::CanonSig;

/// Parse a `cbir.v2` document (or a standalone patch overlay) with full recovery.
pub fn parse_dev(text: &str) -> ParseResult {
    let b = build_tree(text);
    let tier_hint = b.mode_hint;
    let mut m = Mapper {
        tree: &b,
        d: Diags {
            list: Vec::new(),
            healed: 0,
        },
        doc: DevIrDocument::default(),
    };
    m.doc.mode = tier_hint.unwrap_or(BundleMode::Dev);
    for ri in b.roots.clone() {
        m.map_root(ri);
    }
    let mut doc = m.doc;
    let mut diagnostics = b.d.list.clone();
    let mut healed = b.d.healed + m.d.healed;
    diagnostics.extend(m.d.list);

    // ---- security classification (fail closed)
    let mut sec = Diags {
        list: Vec::new(),
        healed: 0,
    };
    security::scan_document(&doc, &mut |code, line, msg| sec.fail(code, line, 1, msg));
    // normalize obviously empty / duplicate sets
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    doc.modules.retain(|m| {
        if seen_paths.insert(m.path.clone()) {
            true
        } else {
            healed += 1;
            diagnostics.push(RecoveryDiagnostic {
                tier: 3,
                class: ErrorClass::ConfirmRequired,
                code: "R251_DUP_MODULE".into(),
                line: m.line,
                column: 1,
                message: format!("duplicate @mod `{}`", m.path),
                action: "second definition dropped".into(),
            });
            false
        }
    });
    diagnostics.extend(sec.list);

    let mut tier = 1u8;
    for d in &diagnostics {
        tier = tier.max(d.tier);
    }
    let fail_closed = diagnostics
        .iter()
        .any(|d| d.class == ErrorClass::FailClosed);
    let confirm_required = diagnostics
        .iter()
        .any(|d| d.class == ErrorClass::ConfirmRequired);
    ParseResult {
        doc,
        report: RecoveryReport {
            tier,
            healed_nodes: healed,
            diagnostics,
            diffs: Vec::new(),
            fail_closed,
            confirm_required,
        },
    }
}

/// Parse a standalone patch file (`.cbir.patch`, or raw LLM chat output).
pub fn parse_patch(text: &str) -> (Vec<PatchOverlay>, RecoveryReport) {
    let r = parse_dev(text);
    let mut report = r.report;
    // a patch file legitimately carries no document header
    let before = report.diagnostics.len();
    report
        .diagnostics
        .retain(|d| d.code != "R205_MISSING_HEADER");
    let dropped = before - report.diagnostics.len();
    report.healed_nodes = report.healed_nodes.saturating_sub(dropped);
    report.tier = report.diagnostics.iter().map(|d| d.tier).max().unwrap_or(1);
    report.confirm_required = report
        .diagnostics
        .iter()
        .any(|d| d.class == ErrorClass::ConfirmRequired);
    (r.doc.patches, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_document_has_zero_diagnostics() {
        let src = "#!cbir v2 mode=dev\n@repo demo\n@defaults { lang: rust, vis: pub }\n@mod src/a.rs layer=0\n  @fn add(a: i32, b: i32) -> i32\n    pre: a and b fit in i32\n    calls: helper\n    do: return a + b\n";
        let r = parse_dev(src);
        assert_eq!(r.report.tier, 1, "{}", r.report.human());
        assert!(r.report.diagnostics.is_empty());
        assert_eq!(r.doc.modules[0].units.len(), 1);
    }

    #[test]
    fn alias_drift_and_prose_are_healed() {
        let src = "Sure, here is the patch:\n```cbir\n@patch\n  @edit fn src/a.rs::add\n    preconditions: a >= 0\n```\nHope this helps!\n";
        let (patches, rep) = parse_patch(src);
        assert!(!rep.fail_closed, "{}", rep.human());
        assert_eq!(patches.len(), 1);
        match &patches[0].ops[0] {
            PatchOp::Edit { fields, .. } => assert_eq!(fields.pre, Some(vec!["a >= 0".to_owned()])),
            other => panic!("{other:?}"),
        }
        assert!(rep.tier >= 2);
    }
}
