//! Fail-closed security classification for `cbir.v2` documents: path traversal, injected secrets,
//! undeclared supply-chain dependencies. Findings map to Exit Code 3.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

use crate::v2::schema::*;
use crate::validate::path_escapes_root;

fn secret_patterns() -> &'static [(&'static str, Regex)] {
    static P: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    P.get_or_init(|| {
        [
            ("aws_access_key", r"\bAKIA[0-9A-Z]{16}\b"),
            ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
            (
                "private_key_block",
                r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----",
            ),
            ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
            ("openai_style_key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}"),
            ("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
            ("slack_token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
            ("stripe_live_key", r"\b[sr]k_live_[A-Za-z0-9]{20,}"),
        ]
        .into_iter()
        .filter_map(|(n, p)| Regex::new(p).ok().map(|r| (n, r)))
        .collect()
    })
}

/// Names of secret classes found in `text` (never the secret itself).
pub fn find_secrets(text: &str) -> Vec<&'static str> {
    secret_patterns()
        .iter()
        .filter(|(_, r)| r.is_match(text))
        .map(|(n, _)| *n)
        .collect()
}

/// Every free-text piece of a unit (for scanning).
fn fn_texts(f: &DevFn) -> Vec<&str> {
    let mut v: Vec<&str> = vec![f.do_.as_str()];
    for s in f
        .pre
        .iter()
        .chain(&f.post)
        .chain(&f.inv)
        .chain(&f.errs)
        .chain(&f.muts)
        .chain(&f.uses)
    {
        v.push(s);
    }
    if let Some(s) = &f.sig {
        v.push(s);
    }
    if let Some(s) = &f.intent {
        v.push(s);
    }
    v
}

fn unit_texts(u: &DevUnit) -> Vec<&str> {
    match u {
        DevUnit::Fn(f) => fn_texts(f),
        DevUnit::Verbatim(v) => vec![v.code.as_str()],
        DevUnit::Types(t) => vec![t.as_str()],
        DevUnit::Type(_) | DevUnit::Enum(_) => vec![],
        DevUnit::Trait(t) => t.fns.iter().flat_map(fn_texts).collect(),
    }
}

fn unit_line(u: &DevUnit) -> u32 {
    match u {
        DevUnit::Fn(f) => f.line,
        DevUnit::Verbatim(v) => v.line,
        _ => 0,
    }
}

/// Scan a parsed document; `report(code, line, message)` is called for every fail-closed finding.
pub fn scan_document(doc: &DevIrDocument, report: &mut dyn FnMut(&str, u32, String)) {
    let check_path = |what: &str, p: &str, line: u32, report: &mut dyn FnMut(&str, u32, String)| {
        if !p.is_empty() && path_escapes_root(p) {
            report(
                "R910_PATH_TRAVERSAL",
                line,
                format!("{what} path `{p}` escapes the workspace root or is absolute"),
            );
        }
    };
    for m in &doc.modules {
        check_path("@mod", &m.path, m.line, report);
    }
    for f in doc.manifests.iter().chain(&doc.schemas) {
        check_path("manifest/schema", &f.path, 0, report);
    }
    for f in &doc.oracle.files {
        check_path("@testfile", &f.path, 0, report);
        check_path("@testfile append", &f.append_to, 0, report);
    }
    check_path("@oracle sidecar", &doc.oracle.sidecar_path, 0, report);
    for a in &doc.assets {
        check_path("@asset", &a.rel_path, 0, report);
    }
    for p in &doc.patches {
        for op in &p.ops {
            let module = match op {
                PatchOp::Add { module, .. }
                | PatchOp::Edit { module, .. }
                | PatchOp::Remove { module, .. }
                | PatchOp::Rename { module, .. } => module,
            };
            check_path("@patch target", module, 0, report);
        }
    }

    // injected secrets anywhere in editable text
    let scan = |where_: &str, text: &str, line: u32, report: &mut dyn FnMut(&str, u32, String)| {
        for kind in find_secrets(text) {
            report(
                "R911_SECRET_LEAK",
                line,
                format!(
                    "{where_}: literal secret material ({kind}) is refused (outbound reverse-firewall)"
                ),
            );
        }
    };
    for f in doc.manifests.iter().chain(&doc.schemas) {
        scan("manifest/schema", &f.text, 0, report);
    }
    for m in &doc.modules {
        for i in &m.imports {
            scan("imports", i, m.line, report);
        }
        for c in &m.containers {
            scan("container", &c.shell, m.line, report);
        }
        scan("tail", &m.tail, m.line, report);
        for u in m.types.iter().chain(&m.units) {
            for t in unit_texts(u) {
                scan("unit", t, unit_line(u), report);
            }
        }
    }
    for f in &doc.oracle.files {
        if let Some(c) = &f.content {
            scan("oracle test", c, 0, report);
        }
    }
    for t in &doc.drafts {
        scan("@tests(draft)", &t.text, 0, report);
    }
    for p in &doc.policies {
        scan("@policy", &p.rule, 0, report);
    }
    for g in doc.glossary.0.values() {
        scan("@glossary", g, 0, report);
    }
    for i in &doc.invariants {
        scan("@inv", &i.text, 0, report);
    }
    for e in doc
        .ext
        .iter()
        .chain(doc.modules.iter().flat_map(|m| m.ext.iter()))
    {
        scan("@ext", &e.body, 0, report);
    }
    for p in &doc.patches {
        if let Some(i) = &p.intent {
            scan("@intent", i, 0, report);
        }
        for op in &p.ops {
            match op {
                PatchOp::Add { unit, .. } => {
                    for t in unit_texts(unit) {
                        scan("@add", t, unit_line(unit), report);
                    }
                }
                PatchOp::Edit { fields, .. } => {
                    for t in [&fields.do_, &fields.sig, &fields.code, &fields.intent]
                        .into_iter()
                        .flatten()
                    {
                        scan("@edit", t, 0, report);
                    }
                    for l in [
                        &fields.pre,
                        &fields.post,
                        &fields.inv,
                        &fields.errs,
                        &fields.muts,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        for t in l {
                            scan("@edit", t, 0, report);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    // undeclared supply-chain dependencies introduced by patch-added Rust code
    check_patch_dependencies(doc, report);
}

/// Crate names declared in Cargo manifests found in `doc` (hyphens normalized to underscores).
pub fn declared_rust_crates(doc: &DevIrDocument) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for f in doc
        .manifests
        .iter()
        .filter(|m| m.path.ends_with("Cargo.toml"))
    {
        out.extend(cargo_dependency_names(&f.text));
        if let Some(n) = cargo_package_name(&f.text) {
            out.insert(n.replace('-', "_"));
        }
    }
    out
}

pub fn cargo_package_name(text: &str) -> Option<String> {
    let mut in_pkg = false;
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            in_pkg = t == "[package]";
            continue;
        }
        if in_pkg {
            if let Some(rest) = t.strip_prefix("name") {
                if let Some(v) = rest.trim_start().strip_prefix('=') {
                    return Some(v.trim().trim_matches('"').to_owned());
                }
            }
        }
    }
    None
}

/// Dependency names (`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, workspace tables).
pub fn cargo_dependency_names(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_deps = false;
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            let h = t.trim_matches(|c| c == '[' || c == ']');
            in_deps = h.ends_with("dependencies");
            if let Some(name) = h.split("dependencies.").nth(1) {
                out.insert(name.trim().replace('-', "_"));
            }
            continue;
        }
        if in_deps {
            if let Some((name, _)) = t.split_once('=') {
                let n = name.trim();
                if !n.is_empty() && !n.starts_with('#') {
                    out.insert(n.replace('-', "_"));
                }
            }
        }
    }
    out
}

const RUST_BUILTIN_ROOTS: &[&str] = &[
    "std",
    "core",
    "alloc",
    "crate",
    "self",
    "super",
    "proc_macro",
    "test",
];

/// Extern crate roots referenced by `use` / `extern crate` lines of `code`.
pub fn rust_use_roots(code: &str) -> BTreeSet<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| {
        Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use|extern\s+crate)\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*)")
            .expect("static regex")
    });
    re.captures_iter(code).map(|c| c[1].to_owned()).collect()
}

fn check_patch_dependencies(doc: &DevIrDocument, report: &mut dyn FnMut(&str, u32, String)) {
    let is_rust_module = |path: &str| -> bool {
        doc.module(path).is_some_and(|m| {
            m.lang
                .as_deref()
                .or(doc.defaults.lang.as_deref())
                .is_some_and(|l| l.eq_ignore_ascii_case("rust"))
        }) || path.ends_with(".rs")
    };
    let declared = declared_rust_crates(doc);
    let allowed: BTreeSet<String> = doc
        .policies
        .iter()
        .filter(|p| p.category == "deps")
        .flat_map(|p| {
            p.rule
                .trim_start_matches("allow")
                .trim_start_matches([':', '=', ' '])
                .split([',', ' '])
                .map(|s| s.trim().replace('-', "_"))
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .collect();
    let local_roots: BTreeSet<String> = doc
        .modules
        .iter()
        .filter_map(|m| {
            let stem = m.path.rsplit('/').next()?.strip_suffix(".rs")?;
            Some(stem.to_owned())
        })
        .collect();
    for p in &doc.patches {
        for op in &p.ops {
            let (module, texts): (&str, Vec<&str>) = match op {
                PatchOp::Add { module, unit, .. } => (module, unit_texts(unit)),
                PatchOp::Edit { module, fields, .. } => (
                    module,
                    [&fields.code, &fields.sig, &fields.do_]
                        .into_iter()
                        .flatten()
                        .map(String::as_str)
                        .collect(),
                ),
                _ => continue,
            };
            if !is_rust_module(module) || declared.is_empty() {
                continue;
            }
            for t in texts {
                for root in rust_use_roots(t) {
                    if RUST_BUILTIN_ROOTS.contains(&root.as_str())
                        || declared.contains(&root)
                        || allowed.contains(&root)
                        || local_roots.contains(&root)
                    {
                        continue;
                    }
                    report(
                        "R912_SUPPLY_CHAIN",
                        0,
                        format!(
                            "patch for `{module}` uses crate `{root}` which no manifest declares (undeclared dependency injection)"
                        ),
                    );
                }
            }
        }
    }
}

/// Dependency names added to manifests relative to a baseline manifest set (`(path, text)` pairs).
pub fn added_manifest_dependencies(
    baseline: &[(String, String)],
    current: &[DevFile],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for f in current {
        let old_text = baseline
            .iter()
            .find(|(p, _)| *p == f.path)
            .map(|(_, t)| t.as_str());
        let cur: BTreeSet<String> = manifest_deps(&f.path, &f.text);
        let old: BTreeSet<String> = old_text
            .map(|t| manifest_deps(&f.path, t))
            .unwrap_or_default();
        for d in cur.difference(&old) {
            out.push((f.path.clone(), d.clone()));
        }
    }
    out
}

fn manifest_deps(path: &str, text: &str) -> BTreeSet<String> {
    if path.ends_with("Cargo.toml") {
        cargo_dependency_names(text)
    } else if path.ends_with("package.json") {
        let mut out = BTreeSet::new();
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
            for key in ["dependencies", "devDependencies", "peerDependencies"] {
                if let Some(o) = v.get(key).and_then(|x| x.as_object()) {
                    out.extend(o.keys().cloned());
                }
            }
        }
        out
    } else if path.ends_with("requirements.txt") {
        text.lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                l.split(['=', '<', '>', '~', '!', '[', ';', ' '])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
            })
            .collect()
    } else if path.ends_with("pyproject.toml") {
        let mut out = BTreeSet::new();
        let mut in_deps = false;
        for l in text.lines() {
            let t = l.trim();
            if t.starts_with('[') {
                in_deps = t.contains("dependencies");
                continue;
            }
            if in_deps {
                if let Some((n, _)) = t.split_once('=') {
                    out.insert(n.trim().to_owned());
                }
            }
        }
        out
    } else {
        BTreeSet::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_known_secret_shapes_only() {
        assert!(
            !find_secrets(&format!("let k = \"{}{}\";", "AK", "IAABCDEFGHIJKLMNOP")).is_empty()
        );
        assert!(!find_secrets(&format!("{}{}", "-----BEGIN RSA PRIV", "ATE KEY-----")).is_empty());
        assert!(find_secrets("let key = \"<redacted>\"; // sk-test").is_empty());
    }

    #[test]
    fn cargo_deps_are_extracted() {
        let t = "[package]\nname = \"x-y\"\n[dependencies]\nserde = \"1\"\nreg-ex = { version = \"1\" }\n";
        let d = cargo_dependency_names(t);
        assert!(d.contains("serde") && d.contains("reg_ex"));
        assert_eq!(cargo_package_name(t).as_deref(), Some("x-y"));
    }
}
