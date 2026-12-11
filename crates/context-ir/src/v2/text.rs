//! Shared lexical helpers for the `cbir.v2` emitter and tolerant parser.

use crate::v2::types::split_top;

/// True when `s` can be written as a bare single-line value and read back unchanged.
pub fn is_plain(s: &str) -> bool {
    !s.is_empty()
        && s == s.trim()
        && !s.contains(['\n', '\r'])
        && !s.starts_with('"')
        && !s.starts_with('\u{201c}')
}

/// Encode a string value: bare when safe, JSON-quoted otherwise.
pub fn enc(s: &str) -> String {
    if is_plain(s) {
        s.to_owned()
    } else {
        serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
    }
}

/// Replace typographic quotes and dashes produced by chat clients.
pub fn normalize_smart_chars(s: &str) -> String {
    s.replace(['\u{201c}', '\u{201d}', '\u{201e}'], "\"")
        .replace(['\u{2018}', '\u{2019}'], "'")
}

/// Decode a value written by [`enc`] (also tolerant of smart quotes).
pub fn dec(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('"') || t.starts_with('\u{201c}') {
        let n = normalize_smart_chars(t);
        if let Ok(v) = serde_json::from_str::<String>(&n) {
            return v;
        }
        // unterminated or sloppy quotes: strip one pair
        let inner = n.trim_matches('"');
        return inner.to_owned();
    }
    t.to_owned()
}

/// Bare single-line text that can be placed after `key: ` and read back unchanged as a *list atom*
/// (no top-level comma, balanced brackets).
pub fn is_list_atom(s: &str) -> bool {
    is_plain(s) && split_top(s, ',').len() == 1 && bracket_balanced(s) && !s.contains('"')
}

fn bracket_balanced(s: &str) -> bool {
    let mut st: Vec<char> = Vec::new();
    for c in s.chars() {
        match c {
            '(' => st.push(')'),
            '[' => st.push(']'),
            '{' => st.push('}'),
            ')' | ']' | '}' => {
                if st.pop() != Some(c) {
                    return false;
                }
            }
            _ => {}
        }
    }
    st.is_empty()
}

pub fn enc_list_atom(s: &str) -> String {
    if is_list_atom(s) {
        s.to_owned()
    } else {
        serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
    }
}

/// Split a comma list honoring quotes and brackets, decoding each atom.
pub fn split_list(value: &str) -> Vec<String> {
    let mut atoms: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for c in value.chars() {
        if in_str {
            cur.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                cur.push(c);
            }
            '(' | '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' | '}' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth <= 0 => atoms.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    atoms.push(cur);
    atoms
        .into_iter()
        .map(|a| a.trim().to_owned())
        .filter(|a| !a.is_empty())
        .map(|a| dec(&a))
        .collect()
}

/// Longest run of a fence character at the start of any (indent-trimmed) line.
fn max_fence_run(text: &str, ch: u8) -> usize {
    text.split('\n')
        .map(|l| l.trim_start().bytes().take_while(|b| *b == ch).count())
        .max()
        .unwrap_or(0)
}

/// Collision-safe backtick fence: `N = max(3, longest contained fence run + 1)`.
pub fn fence_for(text: &str) -> String {
    "`".repeat(3usize.max(max_fence_run(text, b'`') + 1))
}

/// Append a fenced literal block at `indent` spaces.
pub fn push_fence(out: &mut String, indent: usize, text: &str) {
    let f = fence_for(text);
    let pad = " ".repeat(indent);
    out.push_str(&pad);
    out.push_str(&f);
    out.push('\n');
    out.push_str(text);
    out.push('\n');
    out.push_str(&pad);
    out.push_str(&f);
    out.push('\n');
}

/// Token for `k=v` attributes and positional heads: bare when it has no whitespace or quote.
pub fn tok(s: &str) -> String {
    if !s.is_empty()
        && !s.contains(|c: char| c.is_whitespace() || c == '"' || c == '[' || c == ']' || c == '{')
        && !s.starts_with('@')
    {
        s.to_owned()
    } else {
        serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned())
    }
}

/// Split a head line into whitespace separated tokens, honoring JSON-quoted tokens (also inside `k="v"`).
pub fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    let mut has = false;
    for c in normalize_smart_chars(line).chars() {
        if in_str {
            cur.push(c);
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
            has = true;
            cur.push(c);
        } else if c.is_whitespace() {
            if has {
                out.push(std::mem::take(&mut cur));
                has = false;
            }
        } else {
            has = true;
            cur.push(c);
        }
    }
    if has {
        out.push(cur);
    }
    out
}

/// Decode a token: `"x"` -> x; `k="v"` is handled by [`split_attr`].
pub fn untok(t: &str) -> String {
    if t.starts_with('"') {
        dec(t)
    } else {
        t.to_owned()
    }
}

/// Split `key=value` (value may be JSON-quoted) when `t` looks like an attribute token.
pub fn split_attr(t: &str) -> Option<(String, String)> {
    let eq = t.find('=')?;
    let key = &t[..eq];
    if key.is_empty()
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some((key.to_ascii_lowercase(), untok(&t[eq + 1..])))
}

/// `a, b, c` list for attribute values (`use=a,b`).
pub fn join_csv(items: &[String]) -> String {
    items.join(",")
}

pub fn split_csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Safe for multi-line `do:` continuation: no blank / indented / trailing-space lines.
pub fn multiline_ok(s: &str) -> bool {
    if s.is_empty() || s.contains('\r') || s.trim() != s {
        return false;
    }
    s.split('\n')
        .all(|l| !l.is_empty() && l == l.trim_end() && !l.starts_with(char::is_whitespace))
        && !s.starts_with('"')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enc_dec_roundtrip() {
        for s in [
            "plain text",
            "",
            " lead",
            "a\nb",
            "\"q\"",
            "x: y",
            "tab\tin",
        ] {
            assert_eq!(dec(&enc(s)), s, "{s:?}");
        }
    }

    #[test]
    fn list_roundtrip() {
        let items = vec![
            "a".to_owned(),
            "#[derive(Debug, Clone)]".to_owned(),
            "x, y".to_owned(),
        ];
        let line: Vec<String> = items.iter().map(|i| enc_list_atom(i)).collect();
        assert_eq!(split_list(&line.join(", ")), items);
    }

    #[test]
    fn fence_avoids_collisions() {
        assert_eq!(fence_for("x"), "```");
        assert_eq!(fence_for("```rust\n```"), "````");
    }
}

const OUTLINE_PREFIX: &str = "Deterministic outline (not LLM-distilled).";

/// Marker of the compact outline form (`~o a, b | 2`); the long boilerplate sentence is regenerated on read.
pub const OUTLINE_MARK: &str = "~o ";

/// Compact form of the deterministic-outline sentence emitted by `pack-ir --no-llm`, or `None` when
/// `logic` is anything else (or would not regenerate byte-identically).
pub fn compact_outline(logic: &str) -> Option<String> {
    let rest = logic.strip_prefix(OUTLINE_PREFIX)?.trim_start_matches(' ');
    let (calls, tail) = match rest.strip_prefix("Calls: ") {
        Some(r) => {
            let (calls, tail) = r.split_once(". Branch points: ")?;
            (calls, tail)
        }
        None => ("", rest.strip_prefix("Branch points: ")?),
    };
    let n = tail.strip_suffix('.')?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) || calls.contains(" | ") {
        return None;
    }
    let out = format!("{OUTLINE_MARK}{calls} | {n}");
    (expand_outline(&out).as_deref() == Some(logic)).then_some(out)
}

/// Inverse of [`compact_outline`].
pub fn expand_outline(s: &str) -> Option<String> {
    let body = s.strip_prefix(OUTLINE_MARK)?;
    let (calls, n) = body.rsplit_once(" | ")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(if calls.is_empty() {
        format!("{OUTLINE_PREFIX} Branch points: {n}.")
    } else {
        format!("{OUTLINE_PREFIX} Calls: {calls}. Branch points: {n}.")
    })
}

#[cfg(test)]
mod outline_tests {
    use super::*;

    #[test]
    fn outline_round_trips_and_other_text_is_untouched() {
        for s in [
            "Deterministic outline (not LLM-distilled). Calls: a, b::c, format!. Branch points: 12.",
            "Deterministic outline (not LLM-distilled). Branch points: 0.",
        ] {
            let c = compact_outline(s).expect(s);
            assert!(c.len() < s.len());
            assert_eq!(expand_outline(&c).as_deref(), Some(s));
        }
        assert!(compact_outline("Return the clamped sum.").is_none());
        assert!(
            compact_outline(
                "Deterministic outline (not LLM-distilled). Calls: x. Branch points: n."
            )
            .is_none()
        );
        assert!(expand_outline("~o broken").is_none());
    }
}
