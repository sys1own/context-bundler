//! 4-Stage Zero-LSP Multi-Strategy Symbol and Call Resolution Pipeline (Part 1 §B.2).
//!
//! - Stage 1: Module Index & Barrel Chasing (`d_barrel <= 8`, visited-set cycle guard)
//! - Stage 2: Intra-file lexical scope & import tables (`StaticResolved = 1.0`)
//! - Stage 3: Receiver-type / `self`/`this` / annotated parameter & module-alias resolution (`0.85`–`1.0`)
//! - Stage 4: Bounded Fan-Out Fallback Disambiguation (`1` -> `0.55`, `2..=3` -> `0.25`, `>3` -> `0` edges)

use std::collections::{HashMap, HashSet};

use crate::hin::{HinEdge, HinEdgeKind, HinNode, HinNodeKind};
use crate::uast::{FileUast, LanguageId, RefKind, SymbolKind};

pub const MAX_BARREL_DEPTH: usize = 8;

/// Mutable assembly context shared between the Zero-LSP resolver and `BoundaryLinker`s.
#[derive(Default)]
pub struct HinBuildContext {
    pub nodes: Vec<HinNode>,
    pub edges: Vec<HinEdge>,
    pub unresolved_dynamic_calls: usize,
    pub ci_commands: Vec<String>,
}

impl HinBuildContext {
    pub fn add_node(&mut self, id: String, kind: HinNodeKind, file_path: String, label: String) {
        self.nodes.push(HinNode {
            id,
            kind,
            file_path,
            label,
        });
    }

    pub fn add_edge(&mut self, src: String, dst: String, kind: HinEdgeKind, confidence: f32) {
        if src != dst {
            self.edges.push(HinEdge {
                src,
                dst,
                kind,
                confidence,
            });
        }
    }
}

pub fn resolve_code_hin(files: &[FileUast]) -> HinBuildContext {
    let mut ctx = HinBuildContext::default();

    // Index files, directories, module paths, and symbols
    let mut file_set: HashSet<&str> = HashSet::new();
    let mut file_lang: HashMap<&str, LanguageId> = HashMap::new();
    let mut stem_to_files: HashMap<String, Vec<String>> = HashMap::new();
    let mut sym_by_name: HashMap<String, Vec<String>> = HashMap::new();
    let mut sym_by_file_and_name: HashMap<(String, String), String> = HashMap::new();
    let mut sym_by_qualname: HashMap<(String, String), String> = HashMap::new();
    let mut file_exports: HashMap<String, Vec<String>> = HashMap::new();
    let mut dir_set: HashSet<String> = HashSet::new();

    for f in files {
        file_set.insert(f.rel_path.as_str());
        file_lang.insert(f.rel_path.as_str(), f.language);
        ctx.add_node(
            format!("file::{}", f.rel_path),
            HinNodeKind::FileModule,
            f.rel_path.clone(),
            f.rel_path.clone(),
        );

        // Directory node
        let dir = f
            .rel_path
            .rsplit_once('/')
            .map_or(".", |(d, _)| d)
            .to_owned();
        if dir_set.insert(dir.clone()) {
            ctx.add_node(
                format!("dir::{dir}"),
                HinNodeKind::Directory,
                String::new(),
                dir,
            );
        }

        // Index module stems for Stage 1 resolution
        for key in module_lookup_keys(&f.rel_path, f.language) {
            stem_to_files
                .entry(key)
                .or_default()
                .push(f.rel_path.clone());
        }

        file_exports.insert(f.rel_path.clone(), f.exports_all.clone());

        for s in &f.symbols {
            ctx.add_node(
                s.symbol_id.clone(),
                HinNodeKind::Symbol,
                f.rel_path.clone(),
                s.qualname.clone(),
            );
            sym_by_name
                .entry(s.name.clone())
                .or_default()
                .push(s.symbol_id.clone());
            sym_by_file_and_name
                .entry((f.rel_path.clone(), s.name.clone()))
                .or_insert_with(|| s.symbol_id.clone());
            sym_by_qualname
                .entry((f.rel_path.clone(), s.qualname.clone()))
                .or_insert_with(|| s.symbol_id.clone());
        }
    }

    // Index Rust workspace Cargo.toml `[package] name` / `[lib] name` -> `<crate_dir>/src/lib.rs`
    // and `<crate_ident>::<submod>` -> `<crate_dir>/src/<submod>.rs` (Fix 4c)
    for f in files {
        if f.rel_path.to_ascii_lowercase().ends_with("cargo.toml") {
            let crate_dir = f.rel_path.rsplit_once('/').map_or("", |(d, _)| d);
            let lib_path = if crate_dir.is_empty() {
                "src/lib.rs".to_owned()
            } else {
                format!("{crate_dir}/src/lib.rs")
            };
            let src_prefix = if crate_dir.is_empty() {
                "src/".to_owned()
            } else {
                format!("{crate_dir}/src/")
            };
            let mut crate_idents = Vec::new();
            for s in &f.symbols {
                if let Some(pkg) = s.name.strip_prefix("crate:") {
                    crate_idents.push(pkg.replace('-', "_"));
                } else if let Some(lib) = s.name.strip_prefix("lib:") {
                    crate_idents.push(lib.replace('-', "_"));
                }
            }
            for ident in crate_idents {
                if file_set.contains(lib_path.as_str()) {
                    stem_to_files
                        .entry(ident.clone())
                        .or_default()
                        .push(lib_path.clone());
                }
                // Also map `<crate_ident>::<submod>` to any `.rs` file under `<crate_dir>/src/`
                for rf in files {
                    if rf.language == LanguageId::Rust && rf.rel_path.starts_with(&src_prefix) {
                        let sub = rf.rel_path[src_prefix.len()..]
                            .trim_end_matches(".rs")
                            .trim_end_matches("/mod");
                        if sub != "lib" && sub != "main" && !sub.is_empty() {
                            let full_mod = format!("{}::{}", ident, sub.replace('/', "::"));
                            stem_to_files
                                .entry(full_mod)
                                .or_default()
                                .push(rf.rel_path.clone());
                        }
                    }
                }
            }
        }
    }

    // Sort candidate lists for determinism
    for v in stem_to_files.values_mut() {
        v.sort();
        v.dedup();
    }
    for v in sym_by_name.values_mut() {
        v.sort();
        v.dedup();
    }

    // Stage 1: Resolve imports + barrel chasing (d_barrel <= 8)
    let mut file_imports_resolved: HashMap<String, Vec<String>> = HashMap::new();
    let mut file_imported_symbols: HashMap<String, HashMap<String, String>> = HashMap::new();

    for f in files {
        let src_file_node = format!("file::{}", f.rel_path);
        let mut imported_files = Vec::new();
        let mut imported_syms = HashMap::new();

        for imp in &f.imports {
            if let Some(target_file) = resolve_import_target(
                &f.rel_path,
                f.language,
                &imp.source_module,
                imp.is_relative,
                imp.relative_level,
                &file_set,
                &stem_to_files,
            ) {
                if target_file != f.rel_path {
                    ctx.add_edge(
                        src_file_node.clone(),
                        format!("file::{target_file}"),
                        HinEdgeKind::Imports,
                        1.0,
                    );
                    imported_files.push(target_file.clone());

                    // Barrel chasing up to MAX_BARREL_DEPTH
                    for name in &imp.imported_names {
                        if name == "*" {
                            continue;
                        }
                        if let Some((final_sym, is_barrel)) = chase_barrel_symbol(
                            &target_file,
                            name,
                            files,
                            &sym_by_file_and_name,
                            &file_set,
                            &stem_to_files,
                        ) {
                            let conf = if is_barrel { 0.95 } else { 1.0 };
                            ctx.add_edge(
                                src_file_node.clone(),
                                final_sym.clone(),
                                HinEdgeKind::Imports,
                                conf,
                            );
                            imported_syms.insert(name.clone(), final_sym);
                        }
                    }

                    // Module alias mapping (e.g., `import utils as u`)
                    if !imp.alias.is_empty() {
                        imported_syms.insert(imp.alias.clone(), format!("file::{target_file}"));
                    }
                }
            }
        }

        // Inheritance / trait implementation edges
        for s in &f.symbols {
            for base in &s.bases_or_traits {
                let base_name = base.rsplit(['.', ':']).next().unwrap_or(base).trim();
                if let Some(dst) = sym_by_file_and_name
                    .get(&(f.rel_path.clone(), base_name.to_owned()))
                    .or_else(|| imported_syms.get(base_name))
                {
                    ctx.add_edge(
                        s.symbol_id.clone(),
                        dst.clone(),
                        HinEdgeKind::InheritsImplements,
                        1.0,
                    );
                } else if let Some(cands) = sym_by_name.get(base_name) {
                    if cands.len() == 1 {
                        ctx.add_edge(
                            s.symbol_id.clone(),
                            cands[0].clone(),
                            HinEdgeKind::InheritsImplements,
                            0.6,
                        );
                    }
                }
            }

            // Parameter / return type schema edges
            for p in &s.params {
                if !p.type_annotation.is_empty() {
                    let tname = extract_primary_type_ident(&p.type_annotation);
                    if let Some(dst) = sym_by_file_and_name
                        .get(&(f.rel_path.clone(), tname.to_owned()))
                        .or_else(|| imported_syms.get(tname))
                    {
                        ctx.add_edge(
                            s.symbol_id.clone(),
                            dst.clone(),
                            HinEdgeKind::UsesTypeSchema,
                            1.0,
                        );
                    }
                }
            }
            if !s.return_type.is_empty() {
                let tname = extract_primary_type_ident(&s.return_type);
                if let Some(dst) = sym_by_file_and_name
                    .get(&(f.rel_path.clone(), tname.to_owned()))
                    .or_else(|| imported_syms.get(tname))
                {
                    ctx.add_edge(
                        s.symbol_id.clone(),
                        dst.clone(),
                        HinEdgeKind::UsesTypeSchema,
                        1.0,
                    );
                }
            }
        }

        file_imports_resolved.insert(f.rel_path.clone(), imported_files);
        file_imported_symbols.insert(f.rel_path.clone(), imported_syms);
    }

    // Stages 2, 3, and 4: Reference / call resolution
    for f in files {
        let imported_files = file_imports_resolved
            .get(&f.rel_path)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let imported_syms = file_imported_symbols.get(&f.rel_path);

        // Build per-symbol parameter type maps for Stage 3
        let mut sym_param_types: HashMap<&str, HashMap<&str, &str>> = HashMap::new();
        let mut sym_parent_class: HashMap<&str, &str> = HashMap::new();
        for s in &f.symbols {
            if !s.parent_symbol_id.is_empty() {
                sym_parent_class.insert(s.symbol_id.as_str(), s.parent_symbol_id.as_str());
            }
            let mut pmap = HashMap::new();
            for p in &s.params {
                if !p.type_annotation.is_empty() {
                    pmap.insert(
                        p.name.as_str(),
                        extract_primary_type_ident(&p.type_annotation),
                    );
                }
            }
            sym_param_types.insert(s.symbol_id.as_str(), pmap);
        }

        for r in &f.references {
            // Skip env vars / HTTP / SSE here — handled by specialized BoundaryLinkers
            if matches!(
                r.kind,
                RefKind::EnvVarRead | RefKind::HttpClientCall | RefKind::SseClientOpen
            ) {
                continue;
            }

            let src_id = if r.from_symbol_id.ends_with("::<module>") {
                format!("file::{}", f.rel_path)
            } else {
                r.from_symbol_id.clone()
            };

            let edge_kind = match r.kind {
                RefKind::RaiseOrThrow | RefKind::CatchError => HinEdgeKind::RaisesCatchesError,
                RefKind::TypeRef => HinEdgeKind::UsesTypeSchema,
                _ => HinEdgeKind::Calls,
            };

            let callee_leaf = r
                .target_expr
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(&r.target_expr)
                .trim();
            if callee_leaf.is_empty() {
                continue;
            }

            // Stage 2: Direct intra-file or explicitly imported symbol (StaticResolved = 1.0)
            if r.receiver_expr.is_empty() {
                if let Some(dst) =
                    sym_by_file_and_name.get(&(f.rel_path.clone(), callee_leaf.to_owned()))
                {
                    ctx.add_edge(src_id, dst.clone(), edge_kind, 1.0);
                    continue;
                }
                if let Some(dst) = imported_syms.and_then(|m| m.get(callee_leaf)) {
                    ctx.add_edge(src_id, dst.clone(), edge_kind, 1.0);
                    continue;
                }
            }

            // Stage 3a: self / this receiver -> enclosing class/struct method (StaticResolved = 1.0)
            if r.receiver_expr == "self" || r.receiver_expr == "this" || r.receiver_expr == "Self" {
                if let Some(&parent_sym) = sym_parent_class.get(r.from_symbol_id.as_str()) {
                    let parent_qual = parent_sym
                        .split_once("::")
                        .map_or("", |(_, q)| q)
                        .strip_prefix("impl:")
                        .unwrap_or("");
                    let method_qual = format!("{parent_qual}.{callee_leaf}");
                    if let Some(dst) = sym_by_qualname.get(&(f.rel_path.clone(), method_qual)) {
                        ctx.add_edge(src_id, dst.clone(), edge_kind, 1.0);
                        continue;
                    }
                }
            }

            // Stage 3b: Type-annotated parameter receiver `x.m()` (TypeInferred = 0.85)
            if !r.receiver_expr.is_empty() {
                if let Some(pmap) = sym_param_types.get(r.from_symbol_id.as_str()) {
                    if let Some(&ty_name) = pmap.get(r.receiver_expr.as_str()) {
                        let method_qual = format!("{ty_name}.{callee_leaf}");
                        if let Some(dst) = sym_by_qualname.get(&(f.rel_path.clone(), method_qual)) {
                            ctx.add_edge(src_id, dst.clone(), edge_kind, 0.85);
                            continue;
                        }
                    }
                }
            }

            // Stage 4: Bounded Fan-Out Fallback Disambiguation (cap <= 3, strictly same language family!)
            // Prevents cross-language false call cycles (e.g. Rust -> Python); cross-language edges
            // are handled exclusively by directed BoundaryLinkers (Fix 4a).
            if let Some(cands) = sym_by_name.get(callee_leaf) {
                let same_lang_cands: Vec<&String> = cands
                    .iter()
                    .filter(|c| {
                        let c_file = c.split_once("::").map_or("", |(fp, _)| fp);
                        let c_lang = file_lang
                            .get(c_file)
                            .copied()
                            .unwrap_or(LanguageId::UnknownText);
                        same_language_family(f.language, c_lang)
                    })
                    .collect();
                if same_lang_cands.len() == 1 {
                    ctx.add_edge(src_id, same_lang_cands[0].clone(), edge_kind, 0.55);
                } else {
                    // Narrow to imported files neighborhood
                    let local_cands: Vec<&String> = same_lang_cands
                        .into_iter()
                        .filter(|c| {
                            let c_file = c.split_once("::").map_or("", |(fp, _)| fp);
                            imported_files.iter().any(|imp_f| imp_f == c_file)
                        })
                        .collect();
                    if local_cands.len() == 1 {
                        ctx.add_edge(src_id, local_cands[0].clone(), edge_kind, 0.55);
                    } else if (2..=3).contains(&local_cands.len()) {
                        for c in local_cands {
                            ctx.add_edge(src_id.clone(), c.clone(), edge_kind, 0.25);
                        }
                    } else {
                        ctx.unresolved_dynamic_calls += 1;
                    }
                }
            } else {
                ctx.unresolved_dynamic_calls += 1;
            }
        }
    }

    // Also add EXPORTS edges from files to their exported symbols
    for f in files {
        let file_node = format!("file::{}", f.rel_path);
        for s in &f.symbols {
            if s.is_exported && !matches!(s.kind, SymbolKind::Method) {
                ctx.add_edge(
                    file_node.clone(),
                    s.symbol_id.clone(),
                    HinEdgeKind::Exports,
                    1.0,
                );
            }
        }
    }

    ctx
}

fn same_language_family(a: LanguageId, b: LanguageId) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (
            LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript,
            LanguageId::TypeScript | LanguageId::Tsx | LanguageId::JavaScript
        ) | (
            LanguageId::C | LanguageId::Cpp,
            LanguageId::C | LanguageId::Cpp
        )
    )
}

fn module_lookup_keys(rel_path: &str, lang: LanguageId) -> Vec<String> {
    let mut keys = Vec::new();
    let without_ext = rel_path.rsplit_once('.').map_or(rel_path, |(stem, _)| stem);
    keys.push(without_ext.to_owned());

    // Dotted module key (Python / Rust)
    let dotted = without_ext.replace('/', ".");
    keys.push(dotted.clone());
    if let Some(pkg) = dotted.strip_suffix(".__init__") {
        keys.push(pkg.to_owned());
    }
    if let Some(pkg) = without_ext.strip_suffix("/index") {
        keys.push(pkg.to_owned());
    }
    if let Some(pkg) = without_ext.strip_suffix("/mod") {
        keys.push(pkg.to_owned());
        keys.push(pkg.replace('/', "::"));
    }

    // Rust crate-relative `src/...` -> `crate::...`
    if lang == LanguageId::Rust {
        if let Some(after_src) = without_ext.split_once("src/").map(|(_, r)| r) {
            let clean = after_src.strip_suffix("/mod").unwrap_or(after_src);
            keys.push(format!("crate::{}", clean.replace('/', "::")));
            keys.push(clean.replace('/', "::"));
        }
    }

    // C/C++ header basename
    if matches!(lang, LanguageId::C | LanguageId::Cpp) {
        if let Some(fname) = rel_path.rsplit('/').next() {
            keys.push(fname.to_owned());
        }
    }

    keys
}

fn resolve_import_target(
    from_file: &str,
    lang: LanguageId,
    source_module: &str,
    is_relative: bool,
    relative_level: u8,
    file_set: &HashSet<&str>,
    stem_to_files: &HashMap<String, Vec<String>>,
) -> Option<String> {
    if source_module.is_empty() && !is_relative {
        return None;
    }

    let from_dir = from_file.rsplit_once('/').map_or("", |(d, _)| d);

    // Handle relative imports
    if is_relative {
        let mut base_parts: Vec<&str> = if from_dir.is_empty() {
            Vec::new()
        } else {
            from_dir.split('/').collect()
        };

        if lang == LanguageId::Python {
            let pops = (relative_level as usize).saturating_sub(1);
            for _ in 0..pops {
                base_parts.pop();
            }
            if !source_module.is_empty() {
                for seg in source_module.split('.') {
                    if !seg.is_empty() {
                        base_parts.push(seg);
                    }
                }
            }
            let joined = base_parts.join("/");
            for cand in [format!("{joined}.py"), format!("{joined}/__init__.py")] {
                if file_set.contains(cand.as_str()) {
                    return Some(cand);
                }
            }
        } else if lang == LanguageId::Rust {
            let cleaned = source_module
                .strip_prefix("self::")
                .or_else(|| {
                    base_parts.pop();
                    source_module.strip_prefix("super::")
                })
                .unwrap_or(source_module);
            let seg = cleaned.split("::").next().unwrap_or("");
            if !seg.is_empty() {
                base_parts.push(seg);
                let joined = base_parts.join("/");
                for cand in [format!("{joined}.rs"), format!("{joined}/mod.rs")] {
                    if file_set.contains(cand.as_str()) {
                        return Some(cand);
                    }
                }
            }
        } else {
            // JS/TS/C relative paths
            for seg in source_module.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        base_parts.pop();
                    }
                    other => base_parts.push(other),
                }
            }
            let joined = base_parts.join("/");
            if file_set.contains(joined.as_str()) {
                return Some(joined);
            }
            for ext in ["ts", "tsx", "js", "jsx", "mjs", "h", "hpp", "c", "cpp"] {
                let cand = format!("{joined}.{ext}");
                if file_set.contains(cand.as_str()) {
                    return Some(cand);
                }
                let idx_cand = format!("{joined}/index.{ext}");
                if file_set.contains(idx_cand.as_str()) {
                    return Some(idx_cand);
                }
            }
        }
    }

    // Rust `crate::foo::bar::Baz` -> try progressively shorter prefixes
    if lang == LanguageId::Rust {
        let base_path = source_module
            .split('{')
            .next()
            .unwrap_or(source_module)
            .trim_end_matches("::");
        let mut parts: Vec<&str> = base_path.split("::").collect();
        while !parts.is_empty() {
            let key = parts.join("::");
            if let Some(cands) = stem_to_files.get(&key) {
                return cands.first().cloned();
            }
            parts.pop();
        }
    }

    // Direct lookup by module stem or dotted name
    if let Some(cands) = stem_to_files.get(source_module) {
        return cands.first().cloned();
    }

    // Try stripping trailing `.symbol` segment for Python `from pkg.mod import X`
    if let Some((prefix, _)) = source_module.rsplit_once('.') {
        if let Some(cands) = stem_to_files.get(prefix) {
            return cands.first().cloned();
        }
    }

    None
}

fn chase_barrel_symbol(
    start_file: &str,
    sym_name: &str,
    files: &[FileUast],
    sym_by_file_and_name: &HashMap<(String, String), String>,
    file_set: &HashSet<&str>,
    stem_to_files: &HashMap<String, Vec<String>>,
) -> Option<(String, bool)> {
    let mut curr_file = start_file.to_owned();
    let mut visited = HashSet::new();

    for depth in 0..=MAX_BARREL_DEPTH {
        if !visited.insert(curr_file.clone()) {
            break;
        }
        if let Some(sym_id) = sym_by_file_and_name.get(&(curr_file.clone(), sym_name.to_owned())) {
            return Some((sym_id.clone(), depth > 0));
        }
        let Some(f) = files.iter().find(|f| f.rel_path == curr_file) else {
            break;
        };
        // Find an import in `f` that re-exports `sym_name` or wildcard
        let mut next_target = None;
        for imp in &f.imports {
            if imp.imported_names.iter().any(|n| n == sym_name || n == "*") {
                if let Some(t) = resolve_import_target(
                    &f.rel_path,
                    f.language,
                    &imp.source_module,
                    imp.is_relative,
                    imp.relative_level,
                    file_set,
                    stem_to_files,
                ) {
                    next_target = Some(t);
                    break;
                }
            }
        }
        if let Some(nt) = next_target {
            curr_file = nt;
        } else {
            break;
        }
    }
    None
}

fn extract_primary_type_ident(ty: &str) -> &str {
    let cleaned = ty
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim();
    // Unwrap Option<T>, Vec<T>, Box<T>, Optional[T], list[T]
    let inner = if let Some(rest) = cleaned
        .strip_prefix("Option<")
        .or_else(|| cleaned.strip_prefix("Vec<"))
        .or_else(|| cleaned.strip_prefix("Box<"))
        .or_else(|| cleaned.strip_prefix("Arc<"))
        .or_else(|| cleaned.strip_prefix("Optional["))
        .or_else(|| cleaned.strip_prefix("list["))
        .or_else(|| cleaned.strip_prefix("List["))
    {
        rest.trim_end_matches(['>', ']'])
    } else {
        cleaned
    };
    inner
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .find(|s| !s.is_empty())
        .unwrap_or("")
}
