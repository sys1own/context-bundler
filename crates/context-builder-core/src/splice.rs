//! Wrapper-aware tree-sitter AST splicer for Mode 2: replaces exactly one function body (or whole unit) in a
//! baseline file and leaves every other byte untouched.

use context_bundler_core::pack_ir::structure::{
    ExtractedUnit, extract_structure, indent_block, language_from_tag,
};

use crate::assemble::wrap_body;

fn find_unit<'a>(
    st: &'a context_bundler_core::pack_ir::structure::ModuleStructure,
    qualname: &str,
) -> Option<&'a ExtractedUnit> {
    st.units.iter().find(|u| u.qualname == qualname)
}

fn line_start(text: &str, byte: usize) -> usize {
    text[..byte].rfind('\n').map(|p| p + 1).unwrap_or(0)
}

fn line_end_incl(text: &str, byte: usize) -> usize {
    match text[byte..].find('\n') {
        Some(p) => byte + p + 1,
        None => text.len(),
    }
}

/// Statements of the baseline body of `qualname`, dedented to column zero and without outer braces.
pub fn body_text_of(lang_tag: &str, text: &str, qualname: &str) -> Option<String> {
    let lang = language_from_tag(lang_tag)?;
    let st = extract_structure(lang, text)?;
    let u = find_unit(&st, qualname)?;
    let raw = &text[u.body_range.0..u.body_range.1];
    let inner = if lang_tag.eq_ignore_ascii_case("python") {
        raw.to_owned()
    } else {
        let t = raw.trim();
        t.strip_prefix('{')
            .and_then(|r| r.strip_suffix('}'))
            .unwrap_or(t)
            .to_owned()
    };
    Some(crate::assemble::normalize_synth_body(
        "python",
        &dedent_lines(&inner),
    ))
}

fn dedent_lines(s: &str) -> String {
    let s = s.trim_matches(|c| c == '\n' || c == '\r');
    let min = s
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    s.lines()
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

/// Replace one unit's body, leaving all other bytes untouched.
pub fn replace_body(lang_tag: &str, text: &str, qualname: &str, new_body: &str) -> Option<String> {
    let lang = language_from_tag(lang_tag)?;
    let st = extract_structure(lang, text)?;
    if st.whole_file_head {
        return None;
    }
    let u = find_unit(&st, qualname)?;
    let wrapped = wrap_body(lang_tag, new_body);
    let placed = indent_block(&wrapped, u.indent_cols);
    let replacement = if lang_tag.eq_ignore_ascii_case("python") {
        // the block node starts at its first statement, whose indentation already precedes the span
        placed.trim_start().to_owned()
    } else {
        placed.trim_start().to_owned()
    };
    let (s, e) = u.body_range;
    let mut out = String::with_capacity(text.len() + replacement.len());
    out.push_str(&text[..s]);
    out.push_str(&replacement);
    out.push_str(&text[e..]);
    Some(out)
}

/// Replace a whole unit (attached attrs/comments through the end of the body).
pub fn replace_unit(
    lang_tag: &str,
    text: &str,
    qualname: &str,
    new_unit_col0: &str,
) -> Option<String> {
    let lang = language_from_tag(lang_tag)?;
    let st = extract_structure(lang, text)?;
    let u = find_unit(&st, qualname)?;
    let s = line_start(text, u.range.0);
    let e = u.range.1;
    let mut out = String::new();
    out.push_str(&text[..s]);
    out.push_str(&indent_block(new_unit_col0.trim_end(), u.indent_cols));
    out.push_str(&text[e..]);
    Some(out)
}

/// Remove a unit and one adjacent blank line.
pub fn remove_unit(lang_tag: &str, text: &str, qualname: &str) -> Option<String> {
    let lang = language_from_tag(lang_tag)?;
    let st = extract_structure(lang, text)?;
    let u = find_unit(&st, qualname)?;
    let s = line_start(text, u.range.0);
    let mut e = line_end_incl(text, u.range.1);
    if text[e..].starts_with('\n') {
        e += 1;
    } else if text[e..].starts_with("\r\n") {
        e += 2;
    }
    Some(format!("{}{}", &text[..s], &text[e..]))
}

/// Insert a new unit after the last sibling of the same container (or the last top-level unit).
pub fn insert_unit(
    lang_tag: &str,
    text: &str,
    container_index: Option<usize>,
    new_unit_col0: &str,
) -> Option<String> {
    let lang = language_from_tag(lang_tag)?;
    let st = extract_structure(lang, text)?;
    if st.whole_file_head {
        return None;
    }
    let anchor = st
        .units
        .iter()
        .filter(|u| u.container == container_index)
        .max_by_key(|u| u.range.1)?;
    let at = line_end_incl(text, anchor.range.1);
    let mut ins = String::new();
    if !text[..at].ends_with('\n') {
        ins.push('\n');
    }
    ins.push('\n');
    ins.push_str(&indent_block(new_unit_col0.trim_end(), anchor.indent_cols));
    ins.push('\n');
    Some(format!("{}{}{}", &text[..at], ins, &text[at..]))
}
