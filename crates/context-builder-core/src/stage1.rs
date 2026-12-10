//! Stage 1: fail-closed validation of a parsed IR and construction of the Kahn wave schedule.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use context_bundler_core::firewall::entropy::scrub_text_tier1;
use context_ir::schema::*;
use context_ir::validate_bundle;

use crate::error::{BuilderError, Result};

#[derive(Debug, Clone, Default)]
pub struct Waves {
    /// Module indices grouped by Kahn layer (layer 0 first). SCC members share one wave.
    pub waves: Vec<Vec<usize>>,
    /// Strongly connected components with more than one module.
    pub sccs: Vec<Vec<usize>>,
    /// `(dependent, dependency)` module index pairs.
    pub edges: Vec<(usize, usize)>,
}

fn module_stem(rel: &str) -> String {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file.split('.').next().unwrap_or(file);
    if matches!(stem, "mod" | "index" | "__init__" | "lib" | "main") {
        rel.rsplit('/').nth(1).unwrap_or(stem).to_owned()
    } else {
        stem.to_owned()
    }
}

fn idents(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Module dependency edges derived from BLU `calls` plus import statements naming another module's stem.
pub fn module_edges(b: &CbirBundle) -> Vec<(usize, usize)> {
    let mut owner: HashMap<&str, usize> = HashMap::new();
    for (i, m) in b.modules.iter().enumerate() {
        for u in &m.units {
            owner.insert(u.uid().0.as_str(), i);
        }
    }
    let stems: Vec<String> = b.modules.iter().map(|m| module_stem(&m.rel_path)).collect();
    let mut edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (i, m) in b.modules.iter().enumerate() {
        for u in &m.units {
            if let CbirUnitItem::Blu(blu) = u {
                for c in &blu.calls {
                    if let Some(&j) = owner.get(c.0.as_str()) {
                        if j != i {
                            edges.insert((i, j));
                        }
                    }
                }
            }
        }
        let imp = idents(
            &context_ir::schema::dependency_imports(&m.imports)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        );
        for (j, s) in stems.iter().enumerate() {
            if j != i && !s.is_empty() && imp.contains(s) && b.modules[j].language == m.language {
                edges.insert((i, j));
            }
        }
    }
    edges.into_iter().collect()
}

fn tarjan(n: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut out: Vec<Vec<usize>> = Vec::new();
    let mut counter = 0usize;
    for s in 0..n {
        if index[s] != usize::MAX {
            continue;
        }
        let mut call: Vec<(usize, usize)> = vec![(s, 0)];
        index[s] = counter;
        low[s] = counter;
        counter += 1;
        stack.push(s);
        on[s] = true;
        while let Some(&(v, i)) = call.last() {
            if i < adj[v].len() {
                call.last_mut().unwrap().1 += 1;
                let w = adj[v][i];
                if index[w] == usize::MAX {
                    index[w] = counter;
                    low[w] = counter;
                    counter += 1;
                    stack.push(w);
                    on[w] = true;
                    call.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                call.pop();
                if let Some(&(p, _)) = call.last() {
                    low[p] = low[p].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut comp = Vec::new();
                    while let Some(w) = stack.pop() {
                        on[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    comp.sort_unstable();
                    out.push(comp);
                }
            }
        }
    }
    out
}

/// Kahn layering over the SCC condensation; layer 0 has no internal dependencies.
pub fn build_waves(b: &CbirBundle) -> Waves {
    let n = b.modules.len();
    let edges = module_edges(b);
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(i, j) in &edges {
        adj[i].push(j);
    }
    let comps = tarjan(n, &adj);
    let mut comp_of = vec![0usize; n];
    for (c, members) in comps.iter().enumerate() {
        for &m in members {
            comp_of[m] = c;
        }
    }
    let cn = comps.len();
    let mut deps: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); cn];
    let mut rdeps: Vec<Vec<usize>> = vec![Vec::new(); cn];
    for &(i, j) in &edges {
        let (ci, cj) = (comp_of[i], comp_of[j]);
        if ci != cj && deps[ci].insert(cj) {
            rdeps[cj].push(ci);
        }
    }
    let mut remaining: Vec<usize> = deps.iter().map(BTreeSet::len).collect();
    let mut layer = vec![0usize; cn];
    let mut queue: std::collections::VecDeque<usize> =
        (0..cn).filter(|c| remaining[*c] == 0).collect();
    while let Some(c) = queue.pop_front() {
        for &d in &rdeps[c] {
            layer[d] = layer[d].max(layer[c] + 1);
            remaining[d] -= 1;
            if remaining[d] == 0 {
                queue.push_back(d);
            }
        }
    }
    let max_layer = layer.iter().copied().max().unwrap_or(0);
    let mut waves: Vec<Vec<usize>> = vec![Vec::new(); if n == 0 { 0 } else { max_layer + 1 }];
    for (c, members) in comps.iter().enumerate() {
        for &m in members {
            waves[layer[c]].push(m);
        }
    }
    for w in &mut waves {
        w.sort_by(|a, b2| b.modules[*a].rel_path.cmp(&b.modules[*b2].rel_path));
    }
    let sccs = comps.into_iter().filter(|c| c.len() > 1).collect();
    Waves { waves, sccs, edges }
}

#[derive(Debug, Clone, Default)]
pub struct Stage1Report {
    pub waves: Waves,
    pub warnings: Vec<String>,
    pub stale_dependencies: Vec<String>,
}

/// Names of third-party dependencies declared by IR manifests.
pub fn declared_dependencies(b: &CbirBundle) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for m in &b.manifests {
        match m.kind.as_str() {
            "cargo" => {
                if let Ok(v) = toml::from_str::<toml::Value>(&m.raw_text) {
                    for table in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        if let Some(t) = v.get(table).and_then(|t| t.as_table()) {
                            for k in t.keys() {
                                // path dependencies are workspace-local, not supply-chain inputs
                                let is_path = t[k].get("path").is_some();
                                if !is_path {
                                    out.entry("cargo".into())
                                        .or_default()
                                        .insert(k.replace('-', "_"));
                                }
                            }
                        }
                    }
                }
            }
            "package_json" => {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&m.raw_text) {
                    for key in [
                        "dependencies",
                        "devDependencies",
                        "peerDependencies",
                        "optionalDependencies",
                    ] {
                        if let Some(o) = v.get(key).and_then(|d| d.as_object()) {
                            for k in o.keys() {
                                out.entry("npm".into()).or_default().insert(k.clone());
                            }
                        }
                    }
                }
            }
            "go_mod" => {
                for line in m.raw_text.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("require ") {
                        if let Some(name) = rest.split_whitespace().next() {
                            out.entry("go".into()).or_default().insert(name.to_owned());
                        }
                    } else if t.contains('/')
                        && t.split_whitespace().count() >= 2
                        && !t.starts_with("//")
                        && !t.starts_with("module")
                    {
                        if let Some(name) = t.split_whitespace().next() {
                            out.entry("go".into()).or_default().insert(name.to_owned());
                        }
                    }
                }
            }
            "pyproject" | "requirements" => {
                for line in m.raw_text.lines() {
                    let t = line
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'' || c == ',');
                    let name: String = t
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                        .collect();
                    if m.kind == "requirements" && !name.is_empty() && !t.starts_with('#') {
                        out.entry("pip".into())
                            .or_default()
                            .insert(name.to_ascii_lowercase().replace('-', "_"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Dependencies declared in manifests but absent from the restored lockfile (stale lock).
pub fn stale_lock_entries(
    b: &CbirBundle,
    restore: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Vec<String> {
    let deps = declared_dependencies(b);
    let mut stale = Vec::new();
    if let Some(cargo) = deps.get("cargo") {
        if let Some(lock) = restore("Cargo.lock").and_then(|b| String::from_utf8(b).ok()) {
            let names: BTreeSet<String> = lock
                .lines()
                .filter_map(|l| l.trim().strip_prefix("name = \""))
                .map(|r| r.trim_end_matches('"').replace('-', "_"))
                .collect();
            for d in cargo {
                if !names.contains(d) {
                    stale.push(format!("Cargo.lock lacks `{d}`"));
                }
            }
        } else if !cargo.is_empty() && b.assets.iter().any(|a| a.rel_path == "Cargo.lock") {
            stale.push("Cargo.lock is declared as an asset but could not be restored".to_owned());
        }
    }
    if let Some(npm) = deps.get("npm") {
        if let Some(lock) = restore("package-lock.json").and_then(|b| String::from_utf8(b).ok()) {
            for d in npm {
                if !lock.contains(&format!("\"node_modules/{d}\"")) {
                    stale.push(format!("package-lock.json lacks `{d}`"));
                }
            }
        }
    }
    stale
}

/// Validate an IR before any synthesis. Hard failures return `IrValidationFailed` (exit 3).
pub fn stage1(b: &CbirBundle) -> Result<Stage1Report> {
    let report = validate_bundle(b);
    if !report.is_ok() {
        let msg: Vec<String> = report
            .errors
            .iter()
            .take(12)
            .map(|e| format!("{} [{}]: {}", e.code, e.subject, e.message))
            .collect();
        return Err(BuilderError::IrValidationFailed(msg.join("; ")));
    }
    // inbound firewall: an IR must not smuggle credentials or host paths into the build
    let mut leak: Vec<String> = Vec::new();
    let mut check = |what: &str, text: &str| {
        let (_, redactions) = scrub_text_tier1(text);
        if redactions > 0 {
            leak.push(format!("{what}: {redactions} secret-like token(s)"));
        }
        if context_bundler_core::firewall::host_path::sanitize_host_paths(text) != text {
            leak.push(format!("{what}: host filesystem path"));
        }
    };
    for m in &b.manifests {
        check(&m.rel_path, &m.raw_text);
    }
    for m in &b.modules {
        for u in &m.units {
            match u {
                CbirUnitItem::Verbatim(v) => check(&v.symbol, &v.raw_code),
                CbirUnitItem::Blu(blu) => check(&blu.symbol, &blu.logic),
            }
        }
    }
    if !leak.is_empty() {
        leak.truncate(8);
        return Err(BuilderError::IrValidationFailed(format!(
            "inbound firewall: {}",
            leak.join("; ")
        )));
    }
    let mut warnings: Vec<String> = report
        .warnings
        .iter()
        .map(|w| format!("{}: {}", w.code, w.message))
        .collect();
    let waves = build_waves(b);
    for scc in &waves.sccs {
        warnings.push(format!(
            "dependency cycle between {} modules: {}",
            scc.len(),
            scc.iter()
                .map(|i| b.modules[*i].rel_path.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(Stage1Report {
        waves,
        warnings,
        stale_dependencies: vec![],
    })
}
