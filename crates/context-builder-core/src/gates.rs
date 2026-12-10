//! Gates 1, 2 and 5-support checks that run without a toolchain: interface parity (`0x07` over a re-parsed
//! tree-sitter structure), boundary recall (ledger endpoints vs a rebuilt Code-HIN), and the outbound leak scanner.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use context_bundler_core::firewall::entropy::scrub_text_tier1;
use context_bundler_core::pack_ir::contracts::{ledger_ids, observed_endpoint_ids};
use context_bundler_core::pack_ir::structure::{extract_structure, language_from_tag};
use context_bundler_core::pipeline::{BundleOptions, analyze_repository};
use context_ir::schema::*;
use context_ir::{iface_hash, normalize_code, verbatim_body_hash};

#[derive(Debug, Clone, Default)]
pub struct Gate1Result {
    pub checked: usize,
    pub matched: usize,
    pub violations: Vec<String>,
}

impl Gate1Result {
    pub fn parity(&self) -> f64 {
        if self.checked == 0 {
            1.0
        } else {
            self.matched as f64 / self.checked as f64
        }
    }
    pub fn passed(&self) -> bool {
        self.violations.is_empty()
    }
}

/// Gate 1: every IR unit must exist in the rebuilt text with an identical `0x07` interface hash; verbatim
/// units must additionally be byte-equivalent after normalization; no unit may appear that the IR does not declare.
pub fn gate1_uast_parity(bundle: &CbirBundle, files: &HashMap<String, String>) -> Gate1Result {
    let mut r = Gate1Result::default();
    for m in &bundle.modules {
        let Some(text) = files.get(&m.rel_path) else {
            for u in &m.units {
                r.checked += 1;
                r.violations
                    .push(format!("{}: module file is missing", u.symbol()));
            }
            continue;
        };
        let Some(lang) = language_from_tag(&m.language) else {
            continue;
        };
        let Some(st) = extract_structure(lang, text) else {
            r.violations
                .push(format!("{}: unsupported language", m.rel_path));
            continue;
        };
        if st.whole_file_head && !m.units.is_empty() {
            r.checked += m.units.len();
            r.violations.push(format!(
                "{}: file does not parse cleanly ({} error nodes, {} missing nodes)",
                m.rel_path, st.error_nodes, st.missing_nodes
            ));
            continue;
        }
        let by_qual: HashMap<&str, &context_bundler_core::pack_ir::structure::ExtractedUnit> =
            st.units.iter().map(|u| (u.qualname.as_str(), u)).collect();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for u in &m.units {
            r.checked += 1;
            let qual = context_ir::qualname_of(u.symbol());
            let Some(ex) = by_qual.get(qual) else {
                r.violations
                    .push(format!("{}: unit missing from rebuilt module", u.symbol()));
                continue;
            };
            seen.insert(qual);
            let symbol = format!("{}::{}", m.rel_path, ex.qualname);
            let got = iface_hash(&symbol, &ex.kind, &ex.visibility, &ex.attrs, &ex.signature);
            let want = u.iface_hash();
            if got != want {
                r.violations.push(format!(
                    "{}: interface drift (0x07 {} != {}); rebuilt signature `{}`",
                    u.symbol(),
                    &got[..12.min(got.len())],
                    &want[..12.min(want.len())],
                    ex.signature.replace('\n', " ")
                ));
                continue;
            }
            if let CbirUnitItem::Verbatim(v) = u {
                if normalize_code(&ex.text) != normalize_code(&v.raw_code) {
                    r.violations
                        .push(format!("{}: @verbatim body modified", v.symbol));
                    continue;
                }
                let _ = verbatim_body_hash(&ex.text);
            }
            r.matched += 1;
        }
        for ex in &st.units {
            if !seen.contains(ex.qualname.as_str()) {
                r.violations.push(format!(
                    "{}::{}: unit is not declared in the IR",
                    m.rel_path, ex.qualname
                ));
            }
        }
    }
    r
}

#[derive(Debug, Clone, Default)]
pub struct Gate2Result {
    pub expected: usize,
    pub recalled: usize,
    pub missing: Vec<String>,
    /// Scaffold only: endpoints whose evidence can only live in an unsynthesized body.
    pub deferred: Vec<String>,
    /// Endpoints whose only evidence is a file the IR does not carry (for example a front-end HTML page);
    /// no rebuild can observe them, so they are reported but excluded from the recall denominator.
    pub outside_ir: Vec<String>,
}

impl Gate2Result {
    pub fn recall(&self) -> f64 {
        if self.expected == 0 {
            1.0
        } else {
            self.recalled as f64 / self.expected as f64
        }
    }
    pub fn passed(&self) -> bool {
        self.missing.is_empty()
    }
}

/// Gate 2: every ledger endpoint must be observable as a boundary node of the rebuilt workspace's Code-HIN.
pub fn gate2_boundary_recall(
    bundle: &CbirBundle,
    root: &Path,
    scratch_cache: &Path,
    scaffold: bool,
) -> Result<Gate2Result, String> {
    let expected = ledger_ids(&bundle.contracts);
    if expected.is_empty() {
        return Ok(Gate2Result::default());
    }
    let (snap, _cache) = analyze_repository(&BundleOptions {
        target_path: root.to_path_buf(),
        cache_dir: Some(scratch_cache.to_path_buf()),
        incremental: false,
        ..Default::default()
    })
    .map_err(|e| e.to_string())?;
    let observed = observed_endpoint_ids(&snap.hin);
    let unobserved: Vec<String> = expected
        .iter()
        .filter(|e| !observed.contains(*e))
        .cloned()
        .collect();
    let mods = endpoint_modules(&bundle.contracts);
    let carried = |m: &[String]| {
        m.iter().filter(|p| !p.is_empty()).any(|p| {
            bundle.modules.iter().any(|x| &x.rel_path == p)
                || bundle.manifests.iter().any(|x| &x.rel_path == p)
                || bundle.schemas.iter().any(|x| &x.rel_path == p)
        })
    };
    let (outside_ir, unobserved): (Vec<String>, Vec<String>) =
        unobserved.into_iter().partition(|id| {
            mods.get(id)
                .is_some_and(|m| m.iter().any(|p| !p.is_empty()) && !carried(m))
        });
    let (deferred, missing): (Vec<String>, Vec<String>) = if scaffold {
        unobserved
            .into_iter()
            .partition(|id| mods.get(id).is_some_and(|m| body_borne(bundle, m)))
    } else {
        (vec![], unobserved)
    };
    let verifiable = expected.len() - deferred.len() - outside_ir.len();
    Ok(Gate2Result {
        expected: verifiable,
        recalled: verifiable - missing.len(),
        missing,
        deferred,
        outside_ir,
    })
}

/// Outbound leak scan (Gate 5 support): secrets or host paths in generated text block emission.
pub fn leak_scan(files: &[(String, String)]) -> Vec<String> {
    let host_re = regex::Regex::new(r"(?i)[A-Z]:\\+(?:Users|home|Program Files)|/(?:Users|home|root)/[A-Za-z0-9._-]+|\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9$._-]+")
        .expect("static regex");
    let mut hits = Vec::new();
    for (rel, text) in files {
        if rel.ends_with(".lock") || rel.ends_with("Cargo.lock") {
            continue;
        }
        let (_, n) = scrub_text_tier1(text);
        if n > 0 {
            hits.push(format!("{rel}: {n} secret-like token(s)"));
        }
        if host_re.is_match(text) {
            hits.push(format!("{rel}: host filesystem path"));
        }
    }
    hits
}
/// Modules that carry each endpoint (producer, consumers, handler), keyed by ledger id.
fn endpoint_modules(
    l: &context_ir::schema::BoundaryContractLedger,
) -> std::collections::HashMap<String, Vec<String>> {
    let mut m: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for h in &l.http_sse_ws {
        m.entry(h.id.clone()).or_default().extend(
            std::iter::once(h.producer_module.clone()).chain(h.consumer_modules.iter().cloned()),
        );
    }
    for f in &l.ffi {
        m.entry(f.id.clone()).or_default().extend(
            std::iter::once(f.producer_module.clone()).chain(f.consumer_modules.iter().cloned()),
        );
    }
    for s in &l.rpc_sql {
        m.entry(s.id.clone())
            .or_default()
            .extend(s.consumer_modules.iter().cloned());
    }
    for e in &l.env_vars {
        m.entry(e.id.clone())
            .or_default()
            .extend(e.consumer_modules.iter().cloned());
    }
    for c in &l.cli_commands {
        m.entry(c.id.clone())
            .or_default()
            .push(c.handler_module.clone());
    }
    m
}

/// An endpoint that is not yet observable in a body-less scaffold: every module that carries it contains at least
/// one behavioral unit, so the evidence can only live in a function body that has not been synthesized.
fn body_borne(bundle: &CbirBundle, modules: &[String]) -> bool {
    let mods: Vec<&String> = modules.iter().filter(|p| !p.is_empty()).collect();
    !mods.is_empty()
        && mods.iter().all(|p| {
            bundle
                .modules
                .iter()
                .any(|m| &m.rel_path == *p && m.units.iter().any(|u| !u.is_verbatim()))
        })
}
