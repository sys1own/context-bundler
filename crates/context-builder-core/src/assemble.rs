//! Deterministic module assembly (Stage 2): skeletons with sentinel bodies, and finished modules when
//! synthesized bodies are supplied. Verbatim units and structural shells are emitted byte-for-byte from the IR.

use std::collections::HashMap;

use context_bundler_core::pack_ir::structure::indent_block;
use context_ir::schema::*;

/// Marker text proving a body was never synthesized (searched for by gates and the repair FSM).
pub const SENTINEL: &str = "cbir: unimplemented";

fn is_brace_language(lang: &str) -> bool {
    !lang.eq_ignore_ascii_case("python")
}

/// Whether a Rust signature declares a `const fn`: `todo!("..")` expands to a formatting macro, which is not
/// callable in a constant context (E0015), whereas `panic!("literal")` is.
fn is_const_fn(signature: &str) -> bool {
    signature
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .take_while(|t| *t != "fn")
        .any(|t| t == "const")
}

fn sentinel_body(lang: &str, signature: &str) -> String {
    match lang.to_ascii_uppercase().as_str() {
        "RUST" if is_const_fn(signature) => "panic!(\"cbir: unimplemented\")".to_owned(),
        "RUST" => "todo!(\"cbir: unimplemented\")".to_owned(),
        "PYTHON" => "raise NotImplementedError(\"cbir: unimplemented\")".to_owned(),
        "TYPESCRIPT" | "TSX" | "JAVASCRIPT" => {
            "throw new Error(\"cbir: unimplemented\");".to_owned()
        }
        "GO" => "panic(\"cbir: unimplemented\")".to_owned(),
        // C and C++: a trap needs neither an include (`abort` needs <stdlib.h>, which a freestanding
        // translation unit may not have) nor a constructible return type.
        _ => "__builtin_trap(); /* cbir: unimplemented */".to_owned(),
    }
}

/// Wrap a body (statements only, no outer braces) for the language of the unit.
pub fn wrap_body(lang: &str, body: &str) -> String {
    let body = body.trim_matches('\n');
    if is_brace_language(lang) {
        let step = if lang.eq_ignore_ascii_case("go") {
            "\t"
        } else {
            "    "
        };
        let mut out = String::from("{\n");
        for line in body.split('\n') {
            if line.trim().is_empty() {
                out.push('\n');
            } else if step == "\t" {
                out.push('\t');
                out.push_str(line);
                out.push('\n');
            } else {
                out.push_str("    ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push('}');
        out
    } else {
        indent_block(body, 4)
    }
}

/// Strip one pair of outer braces when the LLM returned a whole block for a brace language.
pub fn normalize_synth_body(lang: &str, body: &str) -> String {
    let t = body.trim_matches(|c| c == '\n' || c == '\r');
    if is_brace_language(lang) {
        let s = t.trim();
        if s.starts_with('{') && s.ends_with('}') {
            let inner = &s[1..s.len() - 1];
            // only strip when the first brace closes at the very end of the text
            let mut d = 0i32;
            let mut matched = true;
            for (i, ch) in s.char_indices() {
                match ch {
                    '{' => d += 1,
                    '}' => {
                        d -= 1;
                        if d == 0 && i != s.len() - 1 {
                            matched = false;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if matched {
                return dedent_common(inner);
            }
        }
    }
    dedent_common(t)
}

fn dedent_common(text: &str) -> String {
    let text = text.trim_matches(|c| c == '\n' || c == '\r');
    let min = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    text.lines()
        .map(|l| {
            if l.len() >= min {
                &l[min..]
            } else {
                l.trim_start()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Text of one unit at column zero.
pub fn render_unit(lang: &str, item: &CbirUnitItem, bodies: &HashMap<String, String>) -> String {
    match item {
        CbirUnitItem::Verbatim(v) => v.raw_code.trim_end().to_owned(),
        CbirUnitItem::Blu(b) => {
            let mut out = String::new();
            for a in &b.attrs {
                out.push_str(a);
                out.push('\n');
            }
            out.push_str(&b.signature);
            let body = bodies
                .get(&b.uid.0)
                .cloned()
                .unwrap_or_else(|| sentinel_body(lang, &b.signature));
            if is_brace_language(lang) {
                // a trailing line comment on the last signature line would swallow the opening brace
                let last = b.signature.rsplit('\n').next().unwrap_or("");
                out.push(if last.contains("//") { '\n' } else { ' ' });
            } else {
                out.push_str(":\n");
            }
            out.push_str(&wrap_body(lang, &body));
            out
        }
    }
}

fn marker_indent(shell: &str) -> usize {
    shell
        .lines()
        .find(|l| l.contains(MEMBERS_MARKER))
        .map(|l| l.len() - l.trim_start().len())
        .unwrap_or(0)
}

/// Assemble a complete module file. `bodies` maps `UnitUid` to synthesized statements; absent entries
/// receive the language sentinel (Mode 3 scaffold).
pub fn render_module(m: &CbirModule, bodies: &HashMap<String, String>) -> String {
    let lang = m.language.as_str();
    let mut sections: Vec<String> = Vec::new();
    if !m.imports.is_empty() {
        sections.push(m.imports.join("\n"));
    }
    if !m.types_verbatim.trim().is_empty() {
        sections.push(m.types_verbatim.trim_end().to_owned());
    }
    for c in &m.containers {
        let cols = marker_indent(&c.shell);
        let members: Vec<String> = m
            .units
            .iter()
            .filter(|u| u.container() == c.id)
            .map(|u| indent_block(&render_unit(lang, u, bodies), cols))
            .collect();
        let joined = members.join("\n\n");
        let mut shell_out = String::new();
        for (i, line) in c.shell.split('\n').enumerate() {
            if i > 0 {
                shell_out.push('\n');
            }
            if line.contains(MEMBERS_MARKER) {
                shell_out.push_str(&joined);
            } else {
                shell_out.push_str(line);
            }
        }
        sections.push(shell_out.trim_end().to_owned());
    }
    for u in m.units.iter().filter(|u| u.container().is_empty()) {
        sections.push(render_unit(lang, u, bodies));
    }
    if !m.tail_verbatim.trim().is_empty() {
        sections.push(m.tail_verbatim.trim_end().to_owned());
    }
    let mut text = sections.join("\n\n");
    text.push('\n');
    text
}

/// One output file of a rebuilt workspace.
#[derive(Debug, Clone)]
pub struct OutFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
}

/// Append locked oracle fragments (`#[cfg(test)] mod tests`) to their host module.
pub fn append_fragments(bundle: &CbirBundle, rel_path: &str, text: &mut String) {
    for f in &bundle.oracle.test_files {
        if f.kind == "fragment" && f.append_to == rel_path && !f.content.is_empty() {
            text.push('\n');
            text.push_str(f.content.trim_end());
            text.push('\n');
        }
    }
}

/// Render the deterministic part of a workspace: manifests, schemas, oracle files, module files and
/// `.env.example`. Assets (lockfiles, binaries) are restored separately from a baseline.
pub fn render_workspace(
    bundle: &CbirBundle,
    bodies: &HashMap<String, String>,
    oracle_content: &dyn Fn(&OracleTestFileRef) -> Option<String>,
) -> Vec<OutFile> {
    let mut out: Vec<OutFile> = Vec::new();
    for m in &bundle.manifests {
        out.push(OutFile {
            rel_path: m.rel_path.clone(),
            bytes: m.raw_text.clone().into_bytes(),
        });
    }
    for s in &bundle.schemas {
        out.push(OutFile {
            rel_path: s.rel_path.clone(),
            bytes: s.raw_text.clone().into_bytes(),
        });
    }
    for t in &bundle.oracle.test_files {
        if t.kind == "file" {
            let content = if t.content.is_empty() {
                oracle_content(t)
            } else {
                Some(t.content.clone())
            };
            if let Some(c) = content {
                out.push(OutFile {
                    rel_path: t.rel_path.clone(),
                    bytes: c.into_bytes(),
                });
            }
        }
    }
    for m in &bundle.modules {
        let mut text = render_module(m, bodies);
        append_fragments(bundle, &m.rel_path, &mut text);
        out.push(OutFile {
            rel_path: m.rel_path.clone(),
            bytes: text.into_bytes(),
        });
    }
    if !bundle.contracts.redacted_secret_slots.is_empty() {
        let mut env = String::from(
            "# Secrets referenced by the original project. Values were redacted at encode time.\n",
        );
        let mut keys: Vec<&str> = bundle
            .contracts
            .redacted_secret_slots
            .iter()
            .map(|s| s.env_key.as_str())
            .collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            env.push_str(&format!("{k}=\n"));
        }
        out.push(OutFile {
            rel_path: ".env.example".to_owned(),
            bytes: env.into_bytes(),
        });
    }
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    out
}

#[cfg(test)]
mod sentinel_tests {
    use super::{is_const_fn, sentinel_body};

    #[test]
    fn const_fn_gets_a_const_evaluable_sentinel() {
        assert!(is_const_fn("pub const fn new() -> Self"));
        assert!(is_const_fn("pub(crate) const unsafe fn raw() -> u8"));
        assert!(!is_const_fn("pub fn constant() -> u8"));
        assert!(!is_const_fn("fn f(const_value: u8)"));
        assert!(sentinel_body("rust", "pub const fn new() -> Self").starts_with("panic!"));
        assert!(sentinel_body("rust", "pub fn new() -> Self").starts_with("todo!"));
    }

    #[test]
    fn c_sentinel_needs_no_include() {
        let b = sentinel_body("c", "int add(int a, int b)");
        assert!(b.contains("__builtin_trap"), "{b}");
        assert!(!b.contains("abort"), "abort() needs <stdlib.h>: {b}");
        assert!(b.contains(super::SENTINEL));
    }
}
