//! Canonical type algebra of `cbir.v2` and the language adapters that map native signatures onto it.
//!
//! Canonical forms: `int f64 str bool bytes`, `T?` (also accepts `?T`), `T!E` / `T!`, `[T]`, `[T;N]`, `{K:V}`,
//! `#{T}`, `&T`, `&!T`, tuples `(A, B)` and `()`. Adapters are only used when the native -> canonical -> native
//! round trip is exact, so the canonical surface never loses information (otherwise a `sig:` overlay is emitted).

use serde::{Deserialize, Serialize};

use crate::hash::normalize_signature;
use crate::v2::schema::{CanonSig, EffectFlags};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanonicalType {
    Unit,
    Name(String, Vec<CanonicalType>),
    Opt(Box<CanonicalType>),
    Res(Box<CanonicalType>, Option<Box<CanonicalType>>),
    List(Box<CanonicalType>),
    Array(Box<CanonicalType>, String),
    Map(Box<CanonicalType>, Box<CanonicalType>),
    Set(Box<CanonicalType>),
    Ref(Box<CanonicalType>),
    RefMut(Box<CanonicalType>),
    Tuple(Vec<CanonicalType>),
    Raw(String),
}

impl std::fmt::Display for CanonicalType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unit => f.write_str("()"),
            Self::Name(n, args) => {
                f.write_str(n)?;
                if !args.is_empty() {
                    f.write_str("<")?;
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            f.write_str(", ")?;
                        }
                        write!(f, "{a}")?;
                    }
                    f.write_str(">")?;
                }
                Ok(())
            }
            Self::Opt(t) => match **t {
                Self::Ref(_) | Self::RefMut(_) | Self::Res(..) => write!(f, "({t})?"),
                _ => write!(f, "{t}?"),
            },
            Self::Res(t, e) => {
                match **t {
                    Self::Res(..) => write!(f, "({t})!")?,
                    _ => write!(f, "{t}!")?,
                }
                if let Some(e) = e {
                    write!(f, "{e}")?;
                }
                Ok(())
            }
            Self::List(t) => write!(f, "[{t}]"),
            Self::Array(t, n) => write!(f, "[{t};{n}]"),
            Self::Map(k, v) => write!(f, "{{{k}:{v}}}"),
            Self::Set(t) => write!(f, "#{{{t}}}"),
            Self::Ref(t) => match **t {
                Self::Res(..) => write!(f, "&({t})"),
                _ => write!(f, "&{t}"),
            },
            Self::RefMut(t) => match **t {
                Self::Res(..) => write!(f, "&!({t})"),
                _ => write!(f, "&!{t}"),
            },
            Self::Tuple(ts) => {
                f.write_str("(")?;
                for (i, t) in ts.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{t}")?;
                }
                if ts.len() == 1 {
                    f.write_str(",")?;
                }
                f.write_str(")")
            }
            Self::Raw(s) => f.write_str(s),
        }
    }
}

/// Split `s` at top-level occurrences of `sep` (outside `()[]{}<>`).
pub fn split_top(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    let mut prev = '\0';
    for c in s.chars() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '>' if prev != '-' => depth -= 1,
            _ => {}
        }
        if c == sep && depth == 0 {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
        prev = c;
    }
    out.push(cur);
    out
}

fn balanced(s: &str) -> bool {
    let mut stack: Vec<char> = Vec::new();
    let mut prev = '\0';
    for c in s.chars() {
        match c {
            '(' => stack.push(')'),
            '[' => stack.push(']'),
            '{' => stack.push('}'),
            '<' => stack.push('>'),
            ')' | ']' | '}' => {
                if stack.pop() != Some(c) {
                    return false;
                }
            }
            '>' if prev != '-' => {
                if stack.pop() != Some('>') {
                    return false;
                }
            }
            _ => {}
        }
        prev = c;
    }
    stack.is_empty()
}

fn find_top_bang(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut prev = '\0';
    for (i, c) in s.char_indices() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            '>' if prev != '-' => depth -= 1,
            '!' if depth == 0 && prev != '&' && i > 0 => return Some(i),
            _ => {}
        }
        prev = c;
    }
    None
}

/// Parse a canonical type (tolerant: accepts both `?T` and `T?`).
pub fn parse_canonical(s: &str) -> Result<CanonicalType, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty type".into());
    }
    if !balanced(s) {
        return Err(format!("unbalanced brackets in type `{s}`"));
    }
    if let Some(i) = find_top_bang(s) {
        let left = s[..i].trim();
        let right = s[i + 1..].trim();
        if left.is_empty() {
            return Err(format!("missing success type before `!` in `{s}`"));
        }
        let l = parse_unary(left)?;
        let r = if right.is_empty() {
            None
        } else {
            Some(Box::new(parse_canonical(right)?))
        };
        return Ok(CanonicalType::Res(Box::new(l), r));
    }
    parse_unary(s)
}

fn parse_unary(s: &str) -> Result<CanonicalType, String> {
    let s = s.trim();
    if let Some(r) = s.strip_prefix("&!") {
        return Ok(CanonicalType::RefMut(Box::new(parse_unary(r)?)));
    }
    if let Some(r) = s.strip_prefix('&') {
        return Ok(CanonicalType::Ref(Box::new(parse_unary(r)?)));
    }
    if let Some(r) = s.strip_prefix('?') {
        return Ok(CanonicalType::Opt(Box::new(parse_unary(r)?)));
    }
    if let Some(r) = s.strip_suffix('?') {
        return Ok(CanonicalType::Opt(Box::new(parse_unary(r)?)));
    }
    parse_atom(s)
}

fn parse_atom(s: &str) -> Result<CanonicalType, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty type".into());
    }
    if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        if balanced(inner) {
            let inner = inner.trim();
            if inner.is_empty() {
                return Ok(CanonicalType::Unit);
            }
            let parts = split_top(inner, ',');
            let trailing = parts.last().is_some_and(|p| p.trim().is_empty());
            let parts: Vec<&String> = parts.iter().filter(|p| !p.trim().is_empty()).collect();
            if parts.len() == 1 && !trailing {
                return parse_canonical(parts[0]);
            }
            let mut ts = Vec::new();
            for p in parts {
                ts.push(parse_canonical(p)?);
            }
            return Ok(CanonicalType::Tuple(ts));
        }
    }
    if let Some(inner) = s.strip_prefix("#{").and_then(|r| r.strip_suffix('}')) {
        return Ok(CanonicalType::Set(Box::new(parse_canonical(inner)?)));
    }
    if let Some(inner) = s.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
        let parts = split_top(inner, ':');
        if parts.len() >= 2 {
            let k = parts[0].clone();
            let v = parts[1..].join(":");
            return Ok(CanonicalType::Map(
                Box::new(parse_canonical(&k)?),
                Box::new(parse_canonical(&v)?),
            ));
        }
        return Err(format!("map type needs `K:V`: `{s}`"));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let parts = split_top(inner, ';');
        if parts.len() == 2 {
            return Ok(CanonicalType::Array(
                Box::new(parse_canonical(&parts[0])?),
                parts[1].trim().to_owned(),
            ));
        }
        return Ok(CanonicalType::List(Box::new(parse_canonical(inner)?)));
    }
    let name_end = s.find('<').unwrap_or(s.len());
    let name = s[..name_end].trim();
    let plain_name = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '\''));
    if plain_name {
        if name_end == s.len() {
            return Ok(CanonicalType::Name(name.to_owned(), vec![]));
        }
        if let Some(args) = s[name_end..]
            .strip_prefix('<')
            .and_then(|r| r.strip_suffix('>'))
        {
            let mut v = Vec::new();
            for a in split_top(args, ',') {
                if a.trim().is_empty() {
                    continue;
                }
                v.push(parse_canonical(&a)?);
            }
            return Ok(CanonicalType::Name(name.to_owned(), v));
        }
    }
    Ok(CanonicalType::Raw(s.to_owned()))
}

/// Normalize a canonical type string (`?T` -> `T?`, spacing); returns the input unchanged when unparsable.
pub fn normalize_canonical(s: &str) -> String {
    parse_canonical(s)
        .map(|t| t.to_string())
        .unwrap_or_else(|_| s.trim().to_owned())
}

// ---------------------------------------------------------------- Rust adapter

fn rust_type_to_canon(s: &str) -> Option<CanonicalType> {
    let s = s.trim();
    if s.is_empty() || s.contains('\'') || s.starts_with('*') || !balanced(s) {
        return None;
    }
    if let Some(rest) = s.strip_prefix('&') {
        let rest = rest.trim_start();
        if let Some(r) = rest.strip_prefix("mut ") {
            let r = r.trim_start();
            if r.starts_with('[') && !r.contains(';') {
                return None; // &mut [T] has no canonical form
            }
            return Some(CanonicalType::RefMut(Box::new(rust_type_to_canon(r)?)));
        }
        if rest.starts_with('[') && !rest.contains(';') {
            let inner = rest.strip_prefix('[')?.strip_suffix(']')?;
            return Some(CanonicalType::Ref(Box::new(CanonicalType::List(Box::new(
                rust_type_to_canon(inner)?,
            )))));
        }
        return Some(CanonicalType::Ref(Box::new(rust_type_to_canon(rest)?)));
    }
    if s == "()" {
        return Some(CanonicalType::Unit);
    }
    if s.starts_with("impl ") || s.starts_with("dyn ") || s.starts_with("fn(") {
        return Some(CanonicalType::Raw(s.to_owned()));
    }
    if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        let mut ts = Vec::new();
        let parts = split_top(inner, ',');
        let trailing = parts.last().is_some_and(|p| p.trim().is_empty());
        for p in parts.iter().filter(|p| !p.trim().is_empty()) {
            ts.push(rust_type_to_canon(p)?);
        }
        if ts.len() == 1 && !trailing {
            return None; // a parenthesized type is not worth a canonical form
        }
        return Some(CanonicalType::Tuple(ts));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        let parts = split_top(inner, ';');
        if parts.len() == 2 {
            return Some(CanonicalType::Array(
                Box::new(rust_type_to_canon(&parts[0])?),
                parts[1].trim().to_owned(),
            ));
        }
        return None;
    }
    let name_end = s.find('<').unwrap_or(s.len());
    let name = s[..name_end].trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | ':'))
    {
        return None;
    }
    let args: Vec<String> = if name_end == s.len() {
        vec![]
    } else {
        let inner = s[name_end..].strip_prefix('<')?.strip_suffix('>')?;
        split_top(inner, ',')
            .into_iter()
            .filter(|a| !a.trim().is_empty())
            .collect()
    };
    let mapped = |i: usize| rust_type_to_canon(&args[i]).map(Box::new);
    Some(match (name, args.len()) {
        ("String", 0) => CanonicalType::Name("str".into(), vec![]),
        ("Vec", 1) => CanonicalType::List(mapped(0)?),
        ("Option", 1) => CanonicalType::Opt(mapped(0)?),
        ("Result", 1) => CanonicalType::Res(mapped(0)?, None),
        ("Result", 2) => CanonicalType::Res(mapped(0)?, Some(mapped(1)?)),
        ("HashMap", 2) => CanonicalType::Map(mapped(0)?, mapped(1)?),
        ("HashSet", 1) => CanonicalType::Set(mapped(0)?),
        ("str", 0) => CanonicalType::Name("str".into(), vec![]),
        ("str", _) => return None,
        (n, _) => {
            let mut v = Vec::new();
            for a in &args {
                v.push(rust_type_to_canon(a)?);
            }
            CanonicalType::Name(n.to_owned(), v)
        }
    })
}

pub fn canon_to_rust(t: &CanonicalType) -> String {
    match t {
        CanonicalType::Unit => "()".into(),
        CanonicalType::Name(n, args) => {
            if n == "str" && args.is_empty() {
                return "String".into();
            }
            if args.is_empty() {
                n.clone()
            } else {
                format!(
                    "{n}<{}>",
                    args.iter()
                        .map(canon_to_rust)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        }
        CanonicalType::Opt(t) => format!("Option<{}>", canon_to_rust(t)),
        CanonicalType::Res(t, None) => format!("Result<{}>", canon_to_rust(t)),
        CanonicalType::Res(t, Some(e)) => {
            format!("Result<{}, {}>", canon_to_rust(t), canon_to_rust(e))
        }
        CanonicalType::List(t) => format!("Vec<{}>", canon_to_rust(t)),
        CanonicalType::Array(t, n) => format!("[{}; {n}]", canon_to_rust(t)),
        CanonicalType::Map(k, v) => format!("HashMap<{}, {}>", canon_to_rust(k), canon_to_rust(v)),
        CanonicalType::Set(t) => format!("HashSet<{}>", canon_to_rust(t)),
        CanonicalType::Ref(t) => match &**t {
            CanonicalType::List(inner) => format!("&[{}]", canon_to_rust(inner)),
            CanonicalType::Name(n, a) if n == "str" && a.is_empty() => "&str".into(),
            other => format!("&{}", canon_to_rust(other)),
        },
        CanonicalType::RefMut(t) => format!("&mut {}", canon_to_rust(t)),
        CanonicalType::Tuple(ts) => {
            let inner = ts.iter().map(canon_to_rust).collect::<Vec<_>>().join(", ");
            if ts.len() == 1 {
                format!("({inner},)")
            } else {
                format!("({inner})")
            }
        }
        CanonicalType::Raw(s) => s.clone(),
    }
}

fn last_segment(name: &str) -> &str {
    name.rsplit([':', '.']).next().unwrap_or(name)
}

/// Parse a Rust function signature (`pub async fn name(args) -> Ret`) into its canonical form.
fn rust_sig_to_canon(sig: &str, vis: &str) -> Option<(CanonSig, EffectFlags)> {
    let mut rest = sig.trim();
    if !vis.is_empty() {
        rest = rest.strip_prefix(vis)?.trim_start();
    } else if rest.starts_with("pub") {
        return None;
    }
    let mut flags = EffectFlags::default();
    loop {
        if let Some(r) = rest.strip_prefix("async ") {
            flags.async_ = true;
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("unsafe ") {
            flags.unsafe_ = true;
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("const ") {
            flags.const_ = true;
            rest = r.trim_start();
        } else {
            break;
        }
    }
    rest = rest.strip_prefix("fn ")?.trim_start();
    let paren = rest.find('(')?;
    let name = rest[..paren].trim();
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let after = &rest[paren..];
    // matching close paren
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in after.char_indices() {
        match c {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            '>' => depth -= 1,
            _ => {}
        }
    }
    let close = close?;
    let params_src = &after[1..close];
    let tail = after[close + 1..].trim();
    let ret = if tail.is_empty() {
        None
    } else {
        let r = tail.strip_prefix("->")?.trim();
        if r.contains(" where ") || r.starts_with("where") || r.contains('\'') {
            return None;
        }
        Some(rust_type_to_canon(r)?)
    };
    let mut recv = None;
    let mut params = Vec::new();
    for (idx, p) in split_top(params_src, ',')
        .into_iter()
        .filter(|p| !p.trim().is_empty())
        .enumerate()
    {
        let p = p.trim();
        if idx == 0 {
            let canon_recv = match p {
                "self" => Some("self"),
                "&self" => Some("&self"),
                "&mut self" => Some("&!self"),
                _ => None,
            };
            if let Some(r) = canon_recv {
                recv = Some(r.to_owned());
                continue;
            }
        }
        let (pname, pty) = p.split_once(':')?;
        let pname = pname.trim();
        if pname.is_empty() || !pname.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return None;
        }
        params.push((pname.to_owned(), rust_type_to_canon(pty)?));
    }
    Some((CanonSig { recv, params, ret }, flags))
}

fn render_rust_sig(vis: &str, name: &str, sig: &CanonSig, flags: &EffectFlags) -> String {
    let mut out = String::new();
    if !vis.is_empty() {
        out.push_str(vis);
        out.push(' ');
    }
    if flags.const_ {
        out.push_str("const ");
    }
    if flags.async_ {
        out.push_str("async ");
    }
    if flags.unsafe_ {
        out.push_str("unsafe ");
    }
    out.push_str("fn ");
    out.push_str(last_segment(name));
    out.push('(');
    let mut parts: Vec<String> = Vec::new();
    if let Some(r) = &sig.recv {
        parts.push(match r.as_str() {
            "&!self" => "&mut self".to_owned(),
            other => other.to_owned(),
        });
    }
    for (n, t) in &sig.params {
        parts.push(format!("{n}: {}", canon_to_rust(t)));
    }
    out.push_str(&parts.join(", "));
    out.push(')');
    if let Some(r) = &sig.ret {
        out.push_str(" -> ");
        out.push_str(&canon_to_rust(r));
    }
    out
}

fn is_rust(lang: &str) -> bool {
    lang.eq_ignore_ascii_case("rust")
}

/// Native signature -> canonical signature, only when the round trip is exact.
pub fn canonicalize_signature(
    lang: &str,
    vis: &str,
    name: &str,
    sig: &str,
) -> Option<(CanonSig, EffectFlags)> {
    if !is_rust(lang) {
        return None;
    }
    let (canon, flags) = rust_sig_to_canon(sig, vis)?;
    let back = render_rust_sig(vis, name, &canon, &flags);
    if normalize_signature(&back) == normalize_signature(sig) {
        Some((canon, flags))
    } else {
        None
    }
}

/// Canonical signature -> native signature for `lang`.
pub fn render_native_signature(
    lang: &str,
    vis: &str,
    name: &str,
    sig: &CanonSig,
    flags: &EffectFlags,
) -> Option<String> {
    if is_rust(lang) {
        Some(render_rust_sig(vis, name, sig, flags))
    } else {
        None
    }
}

/// Canonical text of a signature body: `(a: i32, b: i32) -> i32`.
pub fn format_canon_sig(sig: &CanonSig) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(r) = &sig.recv {
        parts.push(r.clone());
    }
    for (n, t) in &sig.params {
        parts.push(format!("{n}: {t}"));
    }
    let mut s = format!("({})", parts.join(", "));
    if let Some(r) = &sig.ret {
        s.push_str(" -> ");
        s.push_str(&r.to_string());
    }
    s
}

/// Parse `(a: T, &self) -> R` (tolerant of missing parens spacing, `params:`-style comma lists).
pub fn parse_canon_sig(text: &str) -> Result<CanonSig, String> {
    let text = text.trim();
    let (params_src, ret_src) = if let Some(open) = text.find('(') {
        let mut depth = 0i32;
        let mut close = None;
        for (i, c) in text.char_indices().skip(open) {
            match c {
                '(' | '[' | '{' | '<' => depth += 1,
                ')' | ']' | '}' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                }
                '>' => depth -= 1,
                _ => {}
            }
        }
        let close = close.ok_or_else(|| format!("unclosed `(` in signature `{text}`"))?;
        (&text[open + 1..close], text[close + 1..].trim())
    } else {
        (text, "")
    };
    let ret = if ret_src.is_empty() {
        None
    } else {
        let r = ret_src
            .strip_prefix("->")
            .or_else(|| ret_src.strip_prefix(':'))
            .unwrap_or(ret_src)
            .trim();
        if r.is_empty() {
            None
        } else {
            Some(parse_canonical(r)?)
        }
    };
    let mut recv = None;
    let mut params = Vec::new();
    for (idx, p) in split_top(params_src, ',')
        .into_iter()
        .filter(|p| !p.trim().is_empty())
        .enumerate()
    {
        let p = p.trim();
        if idx == 0 {
            let r = match p {
                "self" => Some("self"),
                "&self" => Some("&self"),
                "&!self" | "&mut self" => Some("&!self"),
                _ => None,
            };
            if let Some(r) = r {
                recv = Some(r.to_owned());
                continue;
            }
        }
        let (n, t) = p
            .split_once(':')
            .ok_or_else(|| format!("parameter `{p}` needs `name: Type`"))?;
        params.push((n.trim().to_owned(), parse_canonical(t)?));
    }
    Ok(CanonSig { recv, params, ret })
}

// ------------------------------------------------------- authored type rendering

/// Render an authored `@type` / `@enum` to native source for `lang` (used for patch-added types).
pub fn render_type_native(
    lang: &str,
    vis: &str,
    ty: &crate::v2::schema::DevType,
) -> Option<String> {
    let mut out = String::new();
    if let Some(d) = &ty.doc {
        for l in d.lines() {
            out.push_str(&format!("/// {l}\n"));
        }
    }
    for a in &ty.attrs {
        out.push_str(a);
        out.push('\n');
    }
    let v = if vis.is_empty() {
        String::new()
    } else {
        format!("{vis} ")
    };
    if is_rust(lang) {
        out.push_str(&format!("{v}struct {} {{\n", ty.name));
        for f in &ty.fields {
            let t = parse_canonical(&f.ty)
                .map(|c| canon_to_rust(&c))
                .unwrap_or_else(|_| f.ty.clone());
            out.push_str(&format!("    {v}{}: {t},\n", f.name));
        }
        out.push('}');
        return Some(out);
    }
    if lang.eq_ignore_ascii_case("python") {
        out.push_str("@dataclass\n");
        out.push_str(&format!("class {}:\n", ty.name));
        if ty.fields.is_empty() {
            out.push_str("    pass");
        }
        for f in &ty.fields {
            match &f.default {
                Some(d) => out.push_str(&format!("    {}: {} = {d}\n", f.name, f.ty)),
                None => out.push_str(&format!("    {}: {}\n", f.name, f.ty)),
            }
        }
        return Some(out.trim_end().to_owned());
    }
    if lang.eq_ignore_ascii_case("typescript") {
        out.push_str(&format!("export interface {} {{\n", ty.name));
        for f in &ty.fields {
            out.push_str(&format!("  {}: {};\n", f.name, f.ty));
        }
        out.push('}');
        return Some(out);
    }
    None
}

pub fn render_enum_native(
    lang: &str,
    vis: &str,
    en: &crate::v2::schema::DevEnum,
) -> Option<String> {
    if !is_rust(lang) {
        return None;
    }
    let mut out = String::new();
    for a in &en.attrs {
        out.push_str(a);
        out.push('\n');
    }
    let v = if vis.is_empty() {
        String::new()
    } else {
        format!("{vis} ")
    };
    out.push_str(&format!("{v}enum {} {{\n", en.name));
    for var in &en.variants {
        match &var.payload {
            Some(p) => {
                let t = parse_canonical(p)
                    .map(|c| canon_to_rust(&c))
                    .unwrap_or_else(|_| p.clone());
                out.push_str(&format!("    {}({t}),\n", var.name));
            }
            None => out.push_str(&format!("    {},\n", var.name)),
        }
    }
    out.push('}');
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_roundtrip_and_prefix_normalization() {
        for (src, want) in [
            ("?str", "str?"),
            ("str?", "str?"),
            ("[u8]", "[u8]"),
            ("Config!ConfigError", "Config!ConfigError"),
            ("()!", "()!"),
            ("{str:[i32]}", "{str:[i32]}"),
            ("#{u8}", "#{u8}"),
            ("&!Vec", "&!Vec"),
            ("[u8;32]", "[u8;32]"),
            ("(&str)?", "(&str)?"),
        ] {
            assert_eq!(normalize_canonical(src), want, "{src}");
        }
    }

    #[test]
    fn rust_signatures_roundtrip_or_fall_back() {
        let ok = [
            ("", "fn slug(s: &str) -> String"),
            ("pub", "pub fn mean(values: &[i32]) -> Option<i32>"),
            (
                "pub",
                "pub async fn load(path: &str) -> Result<Config, AppError>",
            ),
            ("pub", "pub fn headline(&self) -> String"),
            ("pub", "pub fn set(&mut self, k: String, v: Vec<u8>)"),
        ];
        for (vis, sig) in ok {
            let name = sig
                .split("fn ")
                .nth(1)
                .and_then(|r| r.split('(').next())
                .unwrap();
            let (c, f) = canonicalize_signature("RUST", vis, name, sig).expect(sig);
            let back = render_rust_sig(vis, name, &c, &f);
            assert_eq!(normalize_signature(&back), normalize_signature(sig));
        }
        for (vis, sig) in [
            ("pub", "pub fn new<T: Into<String>>(t: T) -> Self"),
            ("pub", "pub fn name(&self) -> &'static str"),
            ("pub", "pub fn v(x: &Vec<u8>) -> usize"),
        ] {
            let name = sig
                .split("fn ")
                .nth(1)
                .and_then(|r| r.split(['(', '<']).next())
                .unwrap();
            assert!(
                canonicalize_signature("RUST", vis, name, sig).is_none(),
                "{sig}"
            );
        }
    }

    #[test]
    fn canon_sig_text_roundtrip() {
        let s = parse_canon_sig("(&self, a: i32, b: str?) -> [u8]!AppError").unwrap();
        assert_eq!(
            format_canon_sig(&s),
            "(&self, a: i32, b: str?) -> [u8]!AppError"
        );
    }
}
