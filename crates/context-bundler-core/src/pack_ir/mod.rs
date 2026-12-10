//! `pack-ir`: deterministic-first encoder from a repository to a sealed `cbir.v1` bundle (spec §1.5).
//!
//! Stages: (1) core analysis reuse (firewall, UAST, Code-HIN, Tarjan, Kahn); (2) zero-LLM lossless
//! extraction (manifests, schemas, types, imports, invariants, oracle, assets, secret slots);
//! (3) deterministic `@verbatim` auto-promotion; (4) bounded Flash-tier BLU distillation
//! ([`distill`], optional); (5) self-consistency verification and cryptographic sealing.

pub mod contracts;
pub mod distill;
pub mod driver;
pub mod sidecar;
pub mod structure;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use context_ir::schema::*;
use context_ir::{
    bytes_blake3_0x01, seal_bundle, text_blake3_0x01, unit_uid_for, verbatim_body_hash,
};

use crate::error::{ContextBundlerError, Result};
use crate::firewall::entropy::scrub_text_tier1;
use crate::firewall::host_path::sanitize_host_paths;
use crate::firewall::{is_binary_bytes, is_secret_denied_path, scan_repository};
use crate::packer::count_tokens;
use crate::pipeline::{BundleOptions, analyze_repository};
use crate::uast::{FileRole, LanguageId, classify_file_role, detect_language};
use structure::{ExtractedUnit, ModuleStructure, extract_structure, language_tag};

pub const PACK_IR_PROMPT_VERSION: &str = "blu.v1";

#[derive(Debug, Clone)]
pub struct PackIrOptions {
    pub target_path: PathBuf,
    pub extra_ignores: Vec<String>,
    pub cache_dir: Option<PathBuf>,
    pub max_asset_bytes: u64,
    /// Collect exact file bytes for the `.cbir-base` sidecar.
    pub collect_base: bool,
}

impl Default for PackIrOptions {
    fn default() -> Self {
        Self {
            target_path: PathBuf::from("."),
            extra_ignores: vec![],
            cache_dir: None,
            max_asset_bytes: 10 * 1024 * 1024,
            collect_base: false,
        }
    }
}

/// One function awaiting Flash-tier distillation.
#[derive(Debug, Clone)]
pub struct DistillJob {
    pub module_idx: usize,
    pub unit_idx: usize,
    pub uid: UnitUid,
    pub symbol: String,
    pub language: String,
    pub source: String,
    pub signature: String,
    pub callee_sigs: Vec<String>,
    pub required_literals: Vec<String>,
    pub required_callees: Vec<String>,
    pub invariants: Vec<String>,
    /// `0x01` digest over the exact source text (cache key component).
    pub body_key: String,
    pub complexity: u32,
}

#[derive(Debug, Clone, Default)]
pub struct PackIrStats {
    pub files_scanned: usize,
    pub modules: usize,
    pub units_total: usize,
    pub units_blu: usize,
    pub units_verbatim: usize,
    pub verbatim_by_reason: BTreeMap<String, usize>,
    pub oracle_files: usize,
    pub manifests: usize,
    pub schemas: usize,
    pub assets: usize,
    pub secret_slots: usize,
    pub redactions: u32,
    pub raw_tokens: usize,
}

#[derive(Debug, Clone)]
pub struct BaseFile {
    pub rel_path: String,
    pub bytes: Vec<u8>,
    pub blake3_0x01: String,
}

#[derive(Debug, Clone)]
pub struct PackIrPlan {
    pub bundle: CbirBundle,
    pub jobs: Vec<DistillJob>,
    pub stats: PackIrStats,
    pub base_files: Vec<BaseFile>,
    /// Oracle test files with their exact contents (sidecar source).
    pub oracle_files: Vec<(String, String)>,
    pub repo_name: String,
}

const LOCKFILE_NAMES: &[&str] = &[
    "cargo.lock",
    "package-lock.json",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
    "pnpm-lock.yaml",
    "composer.lock",
    "gemfile.lock",
    "flake.lock",
    "go.sum",
];

/// Manifest kind for a repo-relative path, or `None` when the file is not a manifest/build/CI artifact.
pub fn manifest_kind(rel: &str) -> Option<&'static str> {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if lower.starts_with(".github/workflows/")
        && (name.ends_with(".yml") || name.ends_with(".yaml"))
    {
        return Some("ci");
    }
    Some(match name {
        "cargo.toml" => "cargo",
        "pyproject.toml" => "pyproject",
        "package.json" => "package_json",
        "go.mod" => "go_mod",
        "cmakelists.txt" => "cmake",
        "makefile" | "gnumakefile" | "justfile" => "make",
        "build.rs" => "build_script",
        "setup.py" | "setup.cfg" => "setup",
        ".gitignore" | ".dockerignore" => "ignore",
        "rust-toolchain"
        | "rust-toolchain.toml"
        | "rustfmt.toml"
        | ".rustfmt.toml"
        | "clippy.toml" => "toolchain",
        n if n == "dockerfile" || n.starts_with("dockerfile.") => "docker",
        n if n.starts_with("tsconfig") && n.ends_with(".json") => "tsconfig",
        n if n.starts_with("requirements") && n.ends_with(".txt") => "requirements",
        n if n.starts_with("docker-compose") => "docker",
        _ => return None,
    })
}

pub fn schema_kind(rel: &str, content: &str) -> Option<&'static str> {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".sql") {
        Some("sql")
    } else if lower.ends_with(".proto") {
        Some("proto")
    } else if lower.ends_with(".graphql") || lower.ends_with(".gql") {
        Some("graphql")
    } else if (lower.ends_with(".yaml") || lower.ends_with(".yml") || lower.ends_with(".json"))
        && (lower.contains("openapi") || lower.contains("swagger") || {
            let head: String = content.chars().take(400).collect();
            head.contains("openapi:") || head.contains("\"openapi\"") || head.contains("swagger:")
        })
    {
        Some("openapi")
    } else {
        None
    }
}

fn is_oracle_support_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    matches!(name, "conftest.py" | "pytest.ini" | "tox.ini")
        || name.starts_with("jest.config.")
        || name.starts_with("vitest.config.")
}

/// Literals whose absence from a BLU would silently change behavior.
pub fn normalize_literal(lit: &str) -> String {
    let t: String = lit.chars().filter(|c| *c != '_').collect();
    let t = t.trim().to_ascii_lowercase();
    // strip numeric type suffixes such as f64, u32, usize, 1.5f32, 10L
    for suf in [
        "usize", "isize", "u128", "i128", "u64", "i64", "u32", "i32", "u16", "i16", "u8", "i8",
        "f64", "f32", "ull", "ll", "ul", "u", "l", "f",
    ] {
        if t.len() > suf.len()
            && t.ends_with(suf)
            && t[..t.len() - suf.len()]
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_digit() || c == '.')
        {
            let stem = &t[..t.len() - suf.len()];
            if stem
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() || c == '-' || c == '.')
                && !t.starts_with("0x")
            {
                return stem.to_owned();
            }
        }
    }
    t
}

pub fn literal_is_nontrivial(lit: &str, is_string: bool) -> bool {
    if is_string {
        return lit.trim().chars().count() >= 4;
    }
    let n = normalize_literal(lit);
    if let Ok(v) = n.parse::<f64>() {
        return v.abs() > 2.0 || (v.fract() != 0.0 && v.abs() > 0.0);
    }
    n.len() > 1
}

/// Non-trivial literals of a unit as `(display, normalized_needle)`; strings are returned verbatim.
pub fn required_literals(u: &ExtractedUnit) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen = BTreeSet::new();
    for l in &u.facts.literals {
        let is_num = l
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit() || c == '.');
        if literal_is_nontrivial(l, !is_num) && seen.insert(l.clone()) {
            out.push(l.clone());
        }
    }
    out
}

fn idents_in(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn qual_prefix_last(qualname: &str) -> String {
    let cut = qualname
        .rfind("::")
        .map(|i| (i, 2))
        .or_else(|| qualname.rfind('.').map(|i| (i, 1)));
    match cut {
        Some((i, _)) => {
            let prefix = &qualname[..i];
            let seg = prefix.rsplit("::").next().unwrap_or(prefix);
            let seg = seg.rsplit('.').next().unwrap_or(seg);
            let seg = seg
                .trim_start_matches('<')
                .split_whitespace()
                .next()
                .unwrap_or(seg);
            seg.split('<').next().unwrap_or(seg).to_owned()
        }
        None => String::new(),
    }
}

fn module_stem(rel: &str) -> String {
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file.split('.').next().unwrap_or(file);
    if matches!(stem, "mod" | "index" | "__init__") {
        rel.rsplit('/').nth(1).unwrap_or(stem).to_owned()
    } else {
        stem.to_owned()
    }
}

/// Type-free, precision-first callee resolution. A bare method name such as `len` or `new` must never
/// bind to an unrelated project unit, so only these shapes resolve:
/// `self.m()`/`Self::m()` to a method of the same module; `Qual::m()`/`qual.m()` when `Qual` is the owning
/// type or module stem; and plain `f()` to a same-module free function or an imported, unique free function.
fn resolve_call_site(
    cs: &structure::CallSite,
    cands: &[(usize, usize)],
    mi: usize,
    drafts: &[ModuleDraft],
    imports: &BTreeSet<String>,
) -> Vec<(usize, usize)> {
    let unit = |m: usize, u: usize| &drafts[m].structure.units[u];
    if cs.self_recv {
        return cands
            .iter()
            .copied()
            .filter(|&(m, u)| m == mi && unit(m, u).container.is_some())
            .collect();
    }
    if cs.has_complex_receiver {
        return vec![];
    }
    if !cs.qualifier.is_empty() {
        let hits: Vec<(usize, usize)> = cands
            .iter()
            .copied()
            .filter(|&(m, u)| {
                qual_prefix_last(&unit(m, u).qualname) == cs.qualifier
                    || module_stem(&drafts[m].module.rel_path) == cs.qualifier
            })
            .collect();
        return if hits.len() == 1 { hits } else { vec![] };
    }
    let same: Vec<(usize, usize)> = cands
        .iter()
        .copied()
        .filter(|&(m, u)| m == mi && unit(m, u).container.is_none())
        .collect();
    if !same.is_empty() {
        return same;
    }
    let imported: Vec<(usize, usize)> = cands
        .iter()
        .copied()
        .filter(|&(m, u)| m != mi && unit(m, u).container.is_none() && imports.contains(&cs.leaf))
        .collect();
    if imported.len() == 1 {
        imported
    } else {
        vec![]
    }
}

fn rename_default_root_name(root: &Path) -> String {
    std::fs::canonicalize(root)
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "repo".to_owned())
}

fn derive_glossary(readme: &str) -> BTreeMap<String, String> {
    let re = regex::Regex::new(r"\b([A-Z][A-Z0-9]{1,7})\b\s*\(([A-Z][A-Za-z\- ]{5,70})\)").unwrap();
    let mut g = BTreeMap::new();
    for c in re.captures_iter(readme) {
        g.entry(c[1].to_owned())
            .or_insert_with(|| c[2].trim().to_owned());
        if g.len() >= 24 {
            break;
        }
    }
    g
}

fn derive_global_invariants(texts: &[(&str, &str)]) -> Vec<String> {
    let re = regex::Regex::new(r"(INV-\d+[^\n]{3,200})").unwrap();
    let mut out = Vec::new();
    for (_, t) in texts {
        for c in re.captures_iter(t) {
            let s = c[1].trim().trim_end_matches("*/").trim().to_owned();
            if !out.contains(&s) {
                out.push(s);
            }
            if out.len() >= 16 {
                return out;
            }
        }
    }
    out
}

fn git_head(root: &Path) -> String {
    std::process::Command::new("git")
        .current_dir(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Deterministic verbatim promotion (spec section 1.5, step 3).
pub fn promotion_reason(u: &ExtractedUnit) -> Option<VerbatimReason> {
    let f = &u.facts;
    if f.pragma_verbatim {
        return Some(VerbatimReason::PragmaPinned);
    }
    if f.has_unsafe {
        return Some(VerbatimReason::UnsafeCode);
    }
    if f.has_asm_or_simd {
        return Some(VerbatimReason::SimdOrAsm);
    }
    if f.bit_ops_in_loops >= 6 {
        let l = u.name.to_ascii_lowercase();
        let crypto = [
            "hash", "crypt", "sha", "aes", "md5", "blake", "hmac", "chacha", "crc",
        ]
        .iter()
        .any(|k| l.contains(k));
        return Some(if crypto {
            VerbatimReason::CryptoKernel
        } else {
            VerbatimReason::NumericalKernel
        });
    }
    if f.long_regex {
        return Some(VerbatimReason::ComplexRegex);
    }
    if f.body_loc <= 5 && count_tokens(&u.text) <= 120 {
        return Some(VerbatimReason::TrivialShortBody);
    }
    None
}

fn deterministic_outline(u: &ExtractedUnit) -> String {
    let mut s = String::from("Deterministic outline (not LLM-distilled).");
    if !u.facts.callees.is_empty() {
        s.push_str(&format!(" Calls: {}.", u.facts.callees.join(", ")));
    }
    s.push_str(&format!(" Branch points: {}.", u.facts.complexity));
    s
}

struct ModuleDraft {
    module: CbirModule,
    structure: ModuleStructure,
    /// per-unit name info for call resolution
    unit_names: Vec<String>,
}

/// Layering for compilation must not be polluted by low-confidence bare-name fallbacks (Stage 4 of the
/// resolver links e.g. `Vec::new()` to any unique `fn new`, fabricating cycles). Only statically resolved
/// or type-inferred call edges (confidence >= 0.85) participate in Kahn layering and SCC detection.
pub fn strict_analytics(
    snapshot: &crate::pipeline::RepoSnapshot,
) -> crate::hin::analytics::GraphAnalytics {
    use crate::hin::{CodeHinGraph, HinEdge, HinEdgeKind};
    let hin = &snapshot.hin;
    let mut edges = Vec::new();
    for u in 0..hin.nodes.len() {
        for (v, kind, conf) in hin.outgoing(u) {
            if matches!(kind, HinEdgeKind::Calls | HinEdgeKind::RaisesCatchesError) && conf < 0.85 {
                continue;
            }
            edges.push(HinEdge {
                src: hin.nodes[u].id.clone(),
                dst: hin.nodes[v].id.clone(),
                kind,
                confidence: conf,
            });
        }
    }
    let strict = CodeHinGraph::from_parts(
        hin.nodes.clone(),
        edges,
        hin.unresolved_dynamic_calls,
        hin.ci_commands.clone(),
    );
    crate::hin::analytics::analyze_graph(&strict, &snapshot.files, &[])
}

/// Build the complete deterministic plan (everything except LLM distillation).
pub fn plan_pack_ir(opts: &PackIrOptions) -> Result<PackIrPlan> {
    let root = &opts.target_path;
    let repo_name = rename_default_root_name(root);
    let (admitted, fw_report) = scan_repository(root, &opts.extra_ignores)?;
    let snapshot = analyze_repository(&BundleOptions {
        target_path: root.clone(),
        extra_ignores: opts.extra_ignores.clone(),
        cache_dir: opts.cache_dir.clone(),
        incremental: true,
        ..Default::default()
    })?
    .0;

    let mut stats = PackIrStats {
        files_scanned: fw_report.files_scanned,
        ..Default::default()
    };
    let mut bundle = CbirBundle::default();
    bundle.header.repo_name = repo_name.clone();
    bundle.header.base_git_commit = git_head(root);

    let mut drafts: Vec<ModuleDraft> = Vec::new();
    let mut oracle_files: Vec<(String, String)> = Vec::new();
    let mut base_files: Vec<BaseFile> = Vec::new();
    let mut secret_slots: Vec<RedactedSecretSlot> = Vec::new();
    let mut readme_text = String::new();
    let mut inv_sources: Vec<(String, String)> = Vec::new();
    let mut fragments: Vec<(String, String)> = Vec::new(); // (module_path, text)

    let strict = strict_analytics(&snapshot);
    let analytics = &strict;
    let mut scc_of: HashMap<&str, usize> = HashMap::new();
    for (i, c) in analytics.scc_cycles.iter().enumerate() {
        for f in &c.files {
            scc_of.insert(f.as_str(), i + 1);
        }
    }

    for af in &admitted {
        stats.raw_tokens += count_tokens(&af.content);
        if opts.collect_base {
            if let Ok(bytes) = std::fs::read(&af.abs_path) {
                let h = bytes_blake3_0x01(&bytes);
                base_files.push(BaseFile {
                    rel_path: af.rel_path.clone(),
                    bytes,
                    blake3_0x01: h,
                });
            }
        }
        let rel = af.rel_path.as_str();
        let language = detect_language(rel);
        let role = classify_file_role(rel, language);
        let (scrubbed, red) = scrub_text_tier1(&af.content);
        let clean = sanitize_host_paths(&scrubbed);
        stats.redactions += red;
        if red > 0 {
            secret_slots.extend(contracts::secret_slots_from_text(rel, &clean));
        }

        if role == FileRole::Docs {
            if rel.to_ascii_lowercase().starts_with("readme") {
                readme_text = clean.clone();
            }
            continue;
        }
        if role == FileRole::Test
            || (role == FileRole::Fixture && af.byte_size <= 262_144)
            || is_oracle_support_file(rel)
        {
            oracle_files.push((rel.to_owned(), clean.clone()));
            continue;
        }
        if let Some(kind) = manifest_kind(rel) {
            bundle.manifests.push(CbirManifest {
                rel_path: rel.to_owned(),
                kind: kind.to_owned(),
                raw_text: clean.clone(),
                content_blake3: String::new(),
            });
            continue;
        }
        if let Some(kind) = schema_kind(rel, &clean) {
            bundle.schemas.push(CbirSchemaFile {
                rel_path: rel.to_owned(),
                kind: kind.to_owned(),
                raw_text: clean.clone(),
                content_blake3: String::new(),
            });
            continue;
        }
        if role == FileRole::ConfigManifest {
            bundle.manifests.push(CbirManifest {
                rel_path: rel.to_owned(),
                kind: "config".to_owned(),
                raw_text: clean.clone(),
                content_blake3: String::new(),
            });
            continue;
        }
        if structure::is_compilable_language(language) {
            let Some(st) = extract_structure(language, &clean) else {
                continue;
            };
            for t in &st.test_fragments {
                fragments.push((rel.to_owned(), t.clone()));
            }
            inv_sources.push((rel.to_owned(), clean.clone()));
            let la = analytics.file_scores.get(rel);
            let module = CbirModule {
                rel_path: rel.to_owned(),
                language: language_tag(language).to_owned(),
                kahn_layer: la.map(|a| a.kahn_layer as u32).unwrap_or(0),
                scc_id: scc_of
                    .get(rel)
                    .map(|i| format!("scc_{i}"))
                    .unwrap_or_else(|| "none".to_owned()),
                imports: st.imports.clone(),
                types_verbatim: st.types_verbatim.clone(),
                tail_verbatim: st.tail_verbatim.clone(),
                containers: st
                    .containers
                    .iter()
                    .map(|c| ContainerShell {
                        id: c.id.clone(),
                        shell: c.shell.clone(),
                    })
                    .collect(),
                units: vec![],
                module_merkle_blake3: String::new(),
            };
            drafts.push(ModuleDraft {
                module,
                unit_names: st.units.iter().map(|u| u.name.clone()).collect(),
                structure: st,
            });
            continue;
        }
        // Remaining text artifacts (HTML, plain text, other config): verbatim and small, else asset.
        if af.byte_size <= 65_536 {
            bundle.manifests.push(CbirManifest {
                rel_path: rel.to_owned(),
                kind: "static_text".to_owned(),
                raw_text: clean.clone(),
                content_blake3: String::new(),
            });
        }
    }

    // ---- assets: lockfiles and non-secret binary files restored from the baseline, never via LLM ----
    {
        let canonical = std::fs::canonicalize(root).map_err(ContextBundlerError::Io)?;
        let mut wb = ignore::WalkBuilder::new(&canonical);
        wb.hidden(false)
            .git_ignore(true)
            .git_global(false)
            .git_exclude(true)
            .follow_links(false);
        let mut assets: BTreeMap<String, AssetEntry> = BTreeMap::new();
        for ent in wb.build().flatten() {
            if !ent.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let Ok(rel_p) = ent.path().strip_prefix(&canonical) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if rel.starts_with(".git/") || is_secret_denied_path(&rel) {
                continue;
            }
            let lower = rel.to_ascii_lowercase();
            let name = lower.rsplit('/').next().unwrap_or(&lower).to_owned();
            let is_lock = LOCKFILE_NAMES.contains(&name.as_str());
            let in_vendor = lower.split('/').any(|s| {
                matches!(
                    s,
                    "node_modules"
                        | "target"
                        | "vendor"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                        | ".git"
                        | "dist"
                        | "build"
                )
            });
            if in_vendor {
                continue;
            }
            let Ok(meta) = ent.metadata() else { continue };
            if meta.len() > opts.max_asset_bytes {
                continue;
            }
            let Ok(bytes) = std::fs::read(ent.path()) else {
                continue;
            };
            let is_bin = is_binary_bytes(&bytes);
            if !(is_lock || is_bin) {
                continue;
            }
            let kind = if is_lock { "lockfile" } else { "binary" };
            if opts.collect_base && !base_files.iter().any(|b| b.rel_path == rel) {
                base_files.push(BaseFile {
                    rel_path: rel.clone(),
                    blake3_0x01: bytes_blake3_0x01(&bytes),
                    bytes: bytes.clone(),
                });
            }
            assets.insert(
                rel.clone(),
                AssetEntry {
                    rel_path: rel,
                    kind: kind.to_owned(),
                    blake3: bytes_blake3_0x01(&bytes),
                    bytes: bytes.len() as u64,
                    source_ref: "cbir-base".to_owned(),
                },
            );
        }
        bundle.assets = assets.into_values().collect();
    }

    // ---- units: uids, verbatim promotion, deterministic BLUs ----
    let mut used_uids: BTreeSet<String> = BTreeSet::new();
    let mut uid_table: Vec<Vec<UnitUid>> = Vec::new();
    for d in &mut drafts {
        let mut uids = Vec::new();
        for u in &d.structure.units {
            let mut uid = unit_uid_for(&d.module.rel_path, &u.qualname);
            let mut salt = 0u32;
            while !used_uids.insert(uid.0.clone()) {
                salt += 1;
                uid = unit_uid_for(&d.module.rel_path, &format!("{}#{salt}", u.qualname));
            }
            uids.push(uid);
        }
        uid_table.push(uids);
    }

    let import_idents: Vec<BTreeSet<String>> = drafts
        .iter()
        .map(|d| {
            idents_in(
                &context_ir::schema::dependency_imports(&d.structure.imports)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        })
        .collect();
    // name -> [(module_idx, unit_idx)] for call resolution
    let mut by_name: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for (mi, d) in drafts.iter().enumerate() {
        for (ui, u) in d.structure.units.iter().enumerate() {
            by_name.entry(u.name.clone()).or_default().push((mi, ui));
        }
    }

    let mut jobs: Vec<DistillJob> = Vec::new();
    let mut module_units: Vec<Vec<CbirUnitItem>> = Vec::new();
    for (mi, d) in drafts.iter().enumerate() {
        let mut items = Vec::new();
        for (ui, u) in d.structure.units.iter().enumerate() {
            let uid = uid_table[mi][ui].clone();
            let symbol = format!("{}::{}", d.module.rel_path, u.qualname);
            let container = u
                .container
                .map(|c| d.structure.containers[c].id.clone())
                .unwrap_or_default();
            stats.units_total += 1;
            if let Some(reason) = promotion_reason(u) {
                stats.units_verbatim += 1;
                *stats
                    .verbatim_by_reason
                    .entry(reason.as_str().to_owned())
                    .or_default() += 1;
                items.push(CbirUnitItem::Verbatim(VerbatimBlock {
                    uid,
                    symbol,
                    reason,
                    raw_code: u.text.clone(),
                    container,
                    visibility: u.visibility.clone(),
                    kind: u.kind.clone(),
                    attrs: u.attrs.clone(),
                    signature: u.signature.clone(),
                    iface_hash: String::new(),
                    body_blake3: String::new(),
                }));
                continue;
            }
            stats.units_blu += 1;
            // resolve calls deterministically: same module first, then globally unique names
            let mut calls: Vec<UnitUid> = Vec::new();
            let mut callee_sigs: Vec<String> = Vec::new();
            let mut required_callees: Vec<String> = Vec::new();
            for cs in &u.facts.call_sites {
                let Some(cands) = by_name.get(&cs.leaf) else {
                    continue;
                };
                let chosen = resolve_call_site(cs, cands, mi, &drafts, &import_idents[mi]);
                for (cm, cu) in chosen {
                    if cm == mi && cu == ui {
                        continue; // direct recursion needs no edge
                    }
                    let cuid = uid_table[cm][cu].clone();
                    if !calls.contains(&cuid) {
                        calls.push(cuid);
                        callee_sigs.push(drafts[cm].structure.units[cu].signature.clone());
                        required_callees.push(cs.leaf.clone());
                    }
                }
            }
            let consts = required_literals(u);
            let blu = BehavioralLogicUnit {
                uid: uid.clone(),
                symbol: symbol.clone(),
                visibility: u.visibility.clone(),
                kind: u.kind.clone(),
                container,
                attrs: u.attrs.clone(),
                signature: u.signature.clone(),
                preconditions: vec![],
                postconditions: vec![],
                errors_panics: vec![],
                state_mutations: vec![],
                constants_used: consts.clone(),
                calls,
                invariants: u.invariants.clone(),
                logic: deterministic_outline(u),
                iface_hash: String::new(),
                body_spec_hash: String::new(),
            };
            jobs.push(DistillJob {
                module_idx: mi,
                unit_idx: items.len(),
                uid,
                symbol,
                language: d.module.language.clone(),
                source: u.text.clone(),
                signature: u.signature.clone(),
                callee_sigs,
                required_literals: consts,
                required_callees,
                invariants: u.invariants.clone(),
                body_key: text_blake3_0x01(&u.text),
                complexity: u.facts.complexity,
            });
            items.push(CbirUnitItem::Blu(blu));
        }
        module_units.push(items);
    }

    // ---- assemble modules ----
    let mut modules: Vec<CbirModule> = Vec::new();
    for (d, items) in drafts.into_iter().zip(module_units) {
        let mut m = d.module;
        m.units = items;
        let _ = d.unit_names;
        modules.push(m);
    }
    // jobs refer to module index within drafts order, which equals `modules` order here.
    bundle.modules = modules;

    // ---- contracts ----
    {
        let mut idx: HashMap<(String, String), (UnitUid, Vec<String>)> = HashMap::new();
        for m in &bundle.modules {
            for u in &m.units {
                let attrs = match u {
                    CbirUnitItem::Blu(b) => b.attrs.clone(),
                    CbirUnitItem::Verbatim(v) => v.attrs.clone(),
                };
                let leaf = u.symbol().rsplit("::").next().unwrap_or("").to_owned();
                idx.entry((m.rel_path.clone(), leaf))
                    .or_insert((u.uid().clone(), attrs));
            }
        }
        let lookup = |file: &str, leaf: &str| idx.get(&(file.to_owned(), leaf.to_owned())).cloned();
        bundle.contracts = contracts::build_ledger(&snapshot.hin, &lookup);
        // contract endpoints that live in non-module files (manifests/CI/etc.) stay valid as-is
        bundle.contracts.redacted_secret_slots = {
            let mut s = secret_slots;
            s.sort_by(|a, b| a.env_key.cmp(&b.env_key));
            s.dedup_by(|a, b| a.env_key == b.env_key);
            s
        };
        stats.secret_slots = bundle.contracts.redacted_secret_slots.len();
    }

    // ---- oracle ----
    oracle_files.sort();
    for (rel, text) in &oracle_files {
        bundle.oracle.test_files.push(OracleTestFileRef {
            rel_path: rel.clone(),
            blake3: text_blake3_0x01(text),
            bytes: text.len() as u64,
            kind: "file".into(),
            append_to: String::new(),
            content: text.clone(),
        });
    }
    for (i, (module_path, text)) in fragments.iter().enumerate() {
        let name = format!("{module_path}#test_fragment_{i}");
        bundle.oracle.test_files.push(OracleTestFileRef {
            rel_path: name.clone(),
            blake3: text_blake3_0x01(text),
            bytes: text.len() as u64,
            kind: "fragment".into(),
            append_to: module_path.clone(),
            content: text.clone(),
        });
        oracle_files.push((name, text.clone()));
    }
    let (build_cmds, test_cmds) = derive_commands(&bundle);
    bundle.oracle.build_commands = build_cmds;
    bundle.oracle.test_commands = test_cmds;
    stats.oracle_files = bundle.oracle.test_files.len();

    // ---- header ----
    bundle.header.glossary = derive_glossary(&readme_text);
    let inv_refs: Vec<(&str, &str)> = inv_sources
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    bundle.header.global_invariants = derive_global_invariants(&inv_refs);

    // ---- deterministic ordering ----
    bundle.manifests.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    bundle.schemas.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    // keep module order stable relative to job indices: sort modules and remap jobs
    let mut order: Vec<usize> = (0..bundle.modules.len()).collect();
    order.sort_by(|&a, &b| {
        let (ma, mb) = (&bundle.modules[a], &bundle.modules[b]);
        (ma.kahn_layer, &ma.rel_path).cmp(&(mb.kahn_layer, &mb.rel_path))
    });
    let mut remap = vec![0usize; order.len()];
    for (new_i, &old_i) in order.iter().enumerate() {
        remap[old_i] = new_i;
    }
    let mut taken: Vec<Option<CbirModule>> = std::mem::take(&mut bundle.modules)
        .into_iter()
        .map(Some)
        .collect();
    bundle.modules = order.iter().map(|&i| taken[i].take().unwrap()).collect();
    for j in &mut jobs {
        j.module_idx = remap[j.module_idx];
    }

    stats.modules = bundle.modules.len();
    stats.manifests = bundle.manifests.len();
    stats.schemas = bundle.schemas.len();
    stats.assets = bundle.assets.len();

    seal_bundle(&mut bundle);
    let _ = verbatim_body_hash;
    Ok(PackIrPlan {
        bundle,
        jobs,
        stats,
        base_files,
        oracle_files,
        repo_name,
    })
}

fn derive_commands(b: &CbirBundle) -> (Vec<String>, Vec<String>) {
    let mut build = Vec::new();
    let mut test = Vec::new();
    let has = |k: &str| b.manifests.iter().any(|m| m.kind == k);
    if has("cargo") {
        build.push("cargo build --offline".to_owned());
        test.push("cargo test --offline".to_owned());
    }
    if has("go_mod") {
        build.push("go build ./...".to_owned());
        test.push("go test ./...".to_owned());
    }
    if has("package_json") {
        if let Some(pj) = b
            .manifests
            .iter()
            .find(|m| m.kind == "package_json" && m.rel_path == "package.json")
        {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&pj.raw_text) {
                if v.pointer("/scripts/build").is_some() {
                    build.push("npm run build".to_owned());
                }
                if v.pointer("/scripts/test").is_some() {
                    test.push("npm test".to_owned());
                }
            }
        }
    }
    if has("cmake") {
        build.push("cmake -S . -B build && cmake --build build".to_owned());
        test.push("ctest --test-dir build --output-on-failure".to_owned());
    }
    let has_py_tests = b
        .oracle
        .test_files
        .iter()
        .any(|f| f.kind == "file" && f.rel_path.ends_with(".py"));
    if has_py_tests || has("pyproject") {
        test.push("python -m pytest -q".to_owned());
    }
    (build, test)
}

#[allow(dead_code)]
fn is_lang(l: LanguageId) -> bool {
    structure::is_compilable_language(l)
}
