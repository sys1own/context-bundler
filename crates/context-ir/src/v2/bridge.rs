//! Lossless bridge between a `cbir.v2` [`DevIrDocument`] and the `cbir.v1` [`CbirBundle`] the compiler consumes.
//!
//! * [`v1_to_v2`] / [`from_bundle`]: bundle -> hashless document with `@defaults` elision.
//! * [`v2_to_v1_bridge`] / [`to_bundle`]: document -> bundle with derived uids, resolved `calls:`, rendered native
//!   signatures and recomputed commitments (via [`seal_bundle`]).

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{qualname_of, seal_bundle, unit_uid_for};
use crate::schema::*;
use crate::v2::parser::tolerant::{ErrorClass, RecoveryDiagnostic};
use crate::v2::schema::*;
use crate::v2::state::DevState;
use crate::v2::types::{
    canonicalize_signature, parse_canon_sig, render_enum_native, render_native_signature,
    render_type_native,
};

#[derive(Debug, Clone)]
pub struct FromBundleOptions {
    pub mode: BundleMode,
    pub primer: bool,
    pub lift_defaults: bool,
    /// Keep inline oracle test file bodies in the document (otherwise they live in a sidecar).
    pub inline_oracle: bool,
}

impl Default for FromBundleOptions {
    fn default() -> Self {
        Self {
            mode: BundleMode::Dev,
            primer: true,
            lift_defaults: true,
            inline_oracle: true,
        }
    }
}

#[derive(Default)]
pub struct ToBundleOptions<'a> {
    pub state: Option<&'a DevState>,
    /// Baseline bundle used to restore signatures of units whose canonical header was unparseable.
    pub baseline: Option<&'a CbirBundle>,
}

pub struct BridgeOutput {
    pub bundle: CbirBundle,
    pub diagnostics: Vec<RecoveryDiagnostic>,
}

const POLICY_PREFIX: &str = "[policy:";

fn canon_lang(l: &str) -> String {
    l.to_ascii_uppercase()
}

fn default_kind(container: &str) -> &'static str {
    if container.is_empty() {
        "function"
    } else {
        "method"
    }
}

/// Leading qualifier words before the function keyword.
fn native_qualifiers(sig: &str) -> EffectFlags {
    let mut f = EffectFlags::default();
    for w in sig.split_whitespace() {
        let w = w.trim_start_matches('(');
        match w {
            "async" => f.async_ = true,
            "unsafe" => f.unsafe_ = true,
            "const" => f.const_ = true,
            "fn" | "def" | "function" | "func" => break,
            _ => {}
        }
    }
    f
}

/// Make the `async` / `unsafe` / `const` qualifiers of a native signature match `flags`.
pub fn apply_flags_to_native(lang: &str, sig: &str, flags: &EffectFlags) -> String {
    let have = native_qualifiers(sig);
    if have.async_ == flags.async_ && have.unsafe_ == flags.unsafe_ && have.const_ == flags.const_ {
        return sig.to_owned();
    }
    let kw = ["fn ", "def ", "function ", "func "]
        .iter()
        .filter_map(|k| find_keyword(sig, k).map(|i| (i, *k)))
        .min_by_key(|(i, _)| *i);
    let Some((at, _)) = kw else {
        return sig.to_owned();
    };
    let (head, tail) = sig.split_at(at);
    let mut words: Vec<&str> = head.split_whitespace().collect();
    words.retain(|w| !matches!(*w, "async" | "unsafe" | "const"));
    let mut quals: Vec<&str> = Vec::new();
    let is_rust = lang.eq_ignore_ascii_case("rust");
    if flags.const_ && is_rust {
        quals.push("const");
    }
    if flags.async_ {
        quals.push("async");
    }
    if flags.unsafe_ && is_rust {
        quals.push("unsafe");
    }
    let mut out = words.join(" ");
    for q in quals {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(q);
    }
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(tail);
    out
}

fn find_keyword(s: &str, kw: &str) -> Option<usize> {
    let mut start = 0;
    while let Some(i) = s[start..].find(kw) {
        let at = start + i;
        if at == 0 || s.as_bytes()[at - 1].is_ascii_whitespace() || s.as_bytes()[at - 1] == b')' {
            return Some(at);
        }
        start = at + kw.len();
    }
    None
}

/// Signature implied by a verbatim body: text before the body opener.
pub fn derive_signature(code: &str) -> String {
    let t = code.trim_start();
    if t.starts_with("def ") || t.starts_with("async def ") || t.starts_with("class ") {
        let first = t.lines().next().unwrap_or("").trim_end();
        return first.trim_end_matches(':').trim_end().to_owned();
    }
    let mut depth = 0i32;
    for (i, c) in t.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            '{' | ';' if depth <= 0 => return t[..i].trim().to_owned(),
            _ => {}
        }
    }
    t.lines().next().unwrap_or("").trim().to_owned()
}

fn uid_key(module: &str, name: &str) -> String {
    format!("{module}::{name}")
}

/// Bundle -> hashless document (lossless apart from derived commitments).
pub fn from_bundle(b: &CbirBundle, o: &FromBundleOptions) -> DevIrDocument {
    let mut doc = DevIrDocument {
        mode: o.mode,
        primer: o.primer,
        repo: b.header.repo_name.clone(),
        base_git_commit: b.header.base_git_commit.clone(),
        ..Default::default()
    };
    doc.glossary = IrGlossary(b.header.glossary.clone());
    let mut inv_n = 0usize;
    for inv in &b.header.global_invariants {
        if let Some(rest) = inv.strip_prefix(POLICY_PREFIX) {
            if let Some((cat, rule)) = rest.split_once("] ") {
                doc.policies.push(IrPolicy {
                    category: cat.to_owned(),
                    rule: rule.to_owned(),
                });
                continue;
            }
        }
        inv_n += 1;
        doc.invariants.push(IrInvariant {
            id: format!("i{inv_n}"),
            text: inv.clone(),
        });
    }

    // dominant language / visibility lifting
    if o.lift_defaults {
        let mut langs: BTreeMap<String, usize> = BTreeMap::new();
        for m in &b.modules {
            *langs.entry(m.language.to_ascii_lowercase()).or_default() += 1;
        }
        if let Some((l, _)) = langs.iter().max_by_key(|(_, n)| **n) {
            doc.defaults.lang = Some(l.clone());
        }
        let mut vis: BTreeMap<String, usize> = BTreeMap::new();
        for m in &b.modules {
            for u in &m.units {
                *vis.entry(u.visibility().to_owned()).or_default() += 1;
            }
        }
        if let Some((v, _)) = vis.iter().max_by_key(|(_, n)| **n) {
            if !v.is_empty() {
                doc.defaults.vis = Some(v.clone());
            }
        }
    }
    let default_lang_canon = doc.defaults.lang.as_deref().map(canon_lang);
    let global_vis = doc.defaults.vis.clone().unwrap_or_default();

    let keys: BTreeMap<UnitUid, (String, String)> = b
        .modules
        .iter()
        .flat_map(|m| {
            m.units.iter().map(|u| {
                (
                    u.uid().clone(),
                    (m.rel_path.clone(), qualname_of(u.symbol()).to_owned()),
                )
            })
        })
        .collect();
    let mut name_count: BTreeMap<String, usize> = BTreeMap::new();
    for (_, n) in keys.values() {
        *name_count.entry(n.clone()).or_default() += 1;
    }

    for f in &b.manifests {
        doc.manifests.push(DevFile {
            path: f.rel_path.clone(),
            kind: f.kind.clone(),
            text: f.raw_text.clone(),
        });
    }
    for f in &b.schemas {
        doc.schemas.push(DevFile {
            path: f.rel_path.clone(),
            kind: f.kind.clone(),
            text: f.raw_text.clone(),
        });
    }
    doc.oracle = DevOracle {
        build: b.oracle.build_commands.clone(),
        test: b.oracle.test_commands.clone(),
        sidecar_path: b.oracle.oracle_sidecar_path.clone(),
        files: b
            .oracle
            .test_files
            .iter()
            .map(|f| DevTestFile {
                path: f.rel_path.clone(),
                kind: f.kind.clone(),
                append_to: f.append_to.clone(),
                content: if o.inline_oracle && !f.content.is_empty() {
                    Some(f.content.clone())
                } else {
                    None
                },
            })
            .collect(),
        vectors: b
            .oracle
            .golden_vectors
            .iter()
            .map(|v| DevGolden {
                test_id: v.test_id.clone(),
                input: v.input.clone(),
                expected: v.expected.clone(),
            })
            .collect(),
        baseline_passing: b.oracle.baseline_passing_tests.clone(),
    };
    doc.assets = b.assets.clone();

    // topology
    let sym = |uid: &str| -> String {
        keys.get(&UnitUid(uid.to_owned()))
            .map(|(m, n)| uid_key(m, n))
            .unwrap_or_default()
    };
    for c in &b.contracts.http_sse_ws {
        doc.topology.push(TopologyEdge::Route {
            id: c.id.clone(),
            protocol: c.protocol.clone(),
            method: c.method.clone(),
            path: c.path.clone(),
            producer: sym(&c.producer_uid),
            producer_module: c.producer_module.clone(),
            consumers: c.consumer_modules.clone(),
            external: c.external,
        });
    }
    for c in &b.contracts.ffi {
        doc.topology.push(TopologyEdge::Ffi {
            id: c.id.clone(),
            abi: c.abi.clone(),
            py_signature: c.py_signature.clone(),
            producer: sym(&c.producer_uid),
            producer_module: c.producer_module.clone(),
            consumers: c.consumer_modules.clone(),
            external: c.external,
        });
    }
    for c in &b.contracts.rpc_sql {
        doc.topology.push(TopologyEdge::Rpc {
            id: c.id.clone(),
            kind: c.kind.clone(),
            schema_path: c.schema_path.clone(),
            name: c.name.clone(),
            consumers: c.consumer_modules.clone(),
            external: c.external,
        });
    }
    for c in &b.contracts.env_vars {
        doc.topology.push(TopologyEdge::Env {
            id: c.id.clone(),
            name: c.name.clone(),
            consumers: c.consumer_modules.clone(),
            external: c.external,
        });
    }
    for c in &b.contracts.cli_commands {
        doc.topology.push(TopologyEdge::Cli {
            id: c.id.clone(),
            name: c.name.clone(),
            handler_module: c.handler_module.clone(),
            external: c.external,
        });
    }
    for s in &b.contracts.redacted_secret_slots {
        doc.topology.push(TopologyEdge::Secret {
            env_key: s.env_key.clone(),
            source_module: s.source_module.clone(),
            redacted_len: s.redacted_len,
        });
    }

    for m in &b.modules {
        // module visibility override
        let mut vis_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for u in &m.units {
            *vis_counts.entry(u.visibility()).or_default() += 1;
        }
        let mod_vis: String = if o.lift_defaults {
            vis_counts
                .iter()
                .max_by_key(|(_, n)| **n)
                .map(|(v, _)| (*v).to_owned())
                .unwrap_or_else(|| global_vis.clone())
        } else {
            global_vis.clone()
        };
        let mut dm = DevModule {
            path: m.rel_path.clone(),
            lang: match &default_lang_canon {
                Some(d) if *d == m.language => None,
                _ => Some(m.language.clone()),
            },
            layer: m.kahn_layer,
            scc: m.scc_id.clone(),
            imports: m.imports.clone(),
            containers: m
                .containers
                .iter()
                .map(|c| DevContainer {
                    id: c.id.clone(),
                    shell: c.shell.clone(),
                })
                .collect(),
            tail: m.tail_verbatim.clone(),
            ..Default::default()
        };
        if mod_vis != global_vis {
            dm.overrides.vis = Some(mod_vis.clone());
        }
        if !m.types_verbatim.is_empty() {
            dm.types.push(DevUnit::Types(m.types_verbatim.clone()));
        }
        let lang = m.language.as_str();
        for u in &m.units {
            let name = qualname_of(u.symbol()).to_owned();
            let derived = unit_uid_for(&m.rel_path, &name);
            let id = if *u.uid() == derived {
                None
            } else {
                Some(u.uid().clone())
            };
            let vis = if u.visibility() == mod_vis {
                None
            } else {
                Some(u.visibility().to_owned())
            };
            let kind = if u.kind() == default_kind(u.container()) {
                None
            } else {
                Some(u.kind().to_owned())
            };
            let container = if u.container().is_empty() {
                None
            } else {
                Some(u.container().to_owned())
            };
            match u {
                CbirUnitItem::Blu(blu) => {
                    let calls: Vec<String> = blu
                        .calls
                        .iter()
                        .map(|c| match keys.get(c) {
                            Some((cm, cn)) if *cm == m.rel_path => cn.clone(),
                            Some((_, cn))
                                if name_count.get(cn) == Some(&1) && !cn.contains(':') =>
                            {
                                cn.clone()
                            }
                            Some((cm, cn)) => uid_key(cm, cn),
                            None => format!("uid:{}", c.0),
                        })
                        .collect();
                    let mut flags = native_qualifiers(&blu.signature);
                    let (canon, sig) = match canonicalize_signature(
                        lang,
                        &blu.visibility,
                        &name,
                        &blu.signature,
                    ) {
                        Some((c, f)) => {
                            flags = f;
                            (Some(c), None)
                        }
                        None => (None, Some(blu.signature.clone())),
                    };
                    if canon.as_ref().is_some_and(|c| {
                        matches!(c.ret, Some(crate::v2::types::CanonicalType::Res(..)))
                    }) || !blu.errors_panics.is_empty()
                    {
                        flags.err = true;
                    }
                    if !blu.state_mutations.is_empty() {
                        flags.mut_ = true;
                    }
                    if blu
                        .errors_panics
                        .iter()
                        .any(|e| e.to_ascii_lowercase().contains("panic"))
                    {
                        flags.panic = true;
                    }
                    dm.units.push(DevUnit::Fn(DevFn {
                        name,
                        id,
                        canon,
                        sig,
                        flags,
                        vis,
                        kind,
                        container,
                        attrs: blu.attrs.clone(),
                        pre: blu.preconditions.clone(),
                        post: blu.postconditions.clone(),
                        errs: blu.errors_panics.clone(),
                        muts: blu.state_mutations.clone(),
                        uses: blu.constants_used.clone(),
                        calls,
                        inv: blu.invariants.clone(),
                        do_: blu.logic.clone(),
                        intent: None,
                        binds: vec![],
                        line: 0,
                    }));
                }
                CbirUnitItem::Verbatim(v) => {
                    let sig = if v.signature == derive_signature(&v.raw_code) {
                        None
                    } else {
                        Some(v.signature.clone())
                    };
                    dm.units.push(DevUnit::Verbatim(DevVerbatim {
                        name,
                        id,
                        reason: v.reason,
                        vis,
                        kind,
                        container,
                        attrs: v.attrs.clone(),
                        sig,
                        code: v.raw_code.clone(),
                        line: 0,
                    }));
                }
            }
        }
        doc.modules.push(dm);
    }
    doc
}

/// Upcast a `cbir.v1` bundle into a `cbir.v2` document (lossless migrator used by `IrPackage::load`).
pub fn v1_to_v2(b: &CbirBundle) -> DevIrDocument {
    from_bundle(b, &FromBundleOptions::default())
}

struct Ctx {
    diags: Vec<RecoveryDiagnostic>,
}

impl Ctx {
    fn confirm(&mut self, code: &str, line: u32, msg: impl Into<String>, action: &str) {
        self.diags.push(RecoveryDiagnostic {
            tier: 3,
            class: ErrorClass::ConfirmRequired,
            code: code.to_owned(),
            line,
            column: 1,
            message: msg.into(),
            action: action.to_owned(),
        });
    }
    fn heal(&mut self, code: &str, line: u32, msg: impl Into<String>, action: &str) {
        self.diags.push(RecoveryDiagnostic {
            tier: 2,
            class: ErrorClass::AutoHealed,
            code: code.to_owned(),
            line,
            column: 1,
            message: msg.into(),
            action: action.to_owned(),
        });
    }
}

fn target_ext(lang: &str) -> Option<&'static str> {
    match lang.to_ascii_lowercase().as_str() {
        "rust" => Some("rs"),
        "python" => Some("py"),
        "typescript" => Some("ts"),
        "javascript" => Some("js"),
        "go" => Some("go"),
        "c" => Some("c"),
        "cpp" | "c++" => Some("cpp"),
        _ => None,
    }
}

/// Document -> bundle (hashes recomputed, `calls:` resolved).
pub fn to_bundle(doc: &DevIrDocument, o: &ToBundleOptions) -> BridgeOutput {
    let mut cx = Ctx { diags: Vec::new() };
    let mut b = CbirBundle::default();
    b.header.repo_name = doc.repo.clone();
    b.header.base_git_commit = doc.base_git_commit.clone();
    b.header.glossary = doc.glossary.0.clone();
    b.header.global_invariants = doc.invariants.iter().map(|i| i.text.clone()).collect();
    for p in &doc.policies {
        b.header
            .global_invariants
            .push(format!("{POLICY_PREFIX}{}] {}", p.category, p.rule));
    }
    for f in &doc.manifests {
        b.manifests.push(CbirManifest {
            rel_path: f.path.clone(),
            kind: f.kind.clone(),
            raw_text: f.text.clone(),
            content_blake3: String::new(),
        });
    }
    for f in &doc.schemas {
        b.schemas.push(CbirSchemaFile {
            rel_path: f.path.clone(),
            kind: f.kind.clone(),
            raw_text: f.text.clone(),
            content_blake3: String::new(),
        });
    }
    b.oracle = VerificationOracle {
        build_commands: doc.oracle.build.clone(),
        test_commands: doc.oracle.test.clone(),
        oracle_sidecar_path: doc.oracle.sidecar_path.clone(),
        oracle_lock_blake3: String::new(),
        test_files: doc
            .oracle
            .files
            .iter()
            .map(|f| OracleTestFileRef {
                rel_path: f.path.clone(),
                blake3: String::new(),
                bytes: 0,
                kind: f.kind.clone(),
                append_to: f.append_to.clone(),
                content: f.content.clone().unwrap_or_default(),
            })
            .collect(),
        golden_vectors: doc
            .oracle
            .vectors
            .iter()
            .map(|v| GoldenVector {
                test_id: v.test_id.clone(),
                input: v.input.clone(),
                expected: v.expected.clone(),
            })
            .collect(),
        baseline_passing_tests: doc.oracle.baseline_passing.clone(),
    };
    if let Some(st) = o.state {
        st.apply_oracle_hints(&mut b);
    }
    b.assets = doc.assets.clone();

    // ---- pass 1: uids and keys
    let mut by_key: BTreeMap<String, UnitUid> = BTreeMap::new();
    let mut by_name: BTreeMap<String, Vec<UnitUid>> = BTreeMap::new();
    let mut staged: Vec<Vec<(String, UnitUid)>> = Vec::new();
    let mut used: BTreeSet<UnitUid> = BTreeSet::new();
    for m in &doc.modules {
        let mut v = Vec::new();
        for u in &m.units {
            let (name, id) = match u {
                DevUnit::Fn(f) => (f.name.clone(), f.id.clone()),
                DevUnit::Verbatim(x) => (x.name.clone(), x.id.clone()),
                _ => continue,
            };
            let mut uid = id.clone().unwrap_or_else(|| unit_uid_for(&m.path, &name));
            if used.contains(&uid) {
                // a derived collision (two units without pinned ids): salt deterministically
                let mut salt = 1usize;
                loop {
                    let cand = unit_uid_for(&m.path, &format!("{name}#{salt}"));
                    if !used.contains(&cand) {
                        cx.heal(
                            "R401_UID_COLLISION",
                            0,
                            format!("unit id collision for `{}::{name}`", m.path),
                            "salted the derived id",
                        );
                        uid = cand;
                        break;
                    }
                    salt += 1;
                }
            }
            used.insert(uid.clone());
            by_key
                .entry(uid_key(&m.path, &name))
                .or_insert_with(|| uid.clone());
            by_name.entry(name.clone()).or_default().push(uid.clone());
            v.push((name, uid));
        }
        staged.push(v);
    }

    let resolve = |m: &DevModule, target: &str, _cx: &mut Ctx, _line: u32| -> Option<UnitUid> {
        let t = target.trim();
        if let Some(raw) = t.strip_prefix("uid:") {
            return Some(UnitUid(raw.to_owned()));
        }
        if let Some(u) = by_key.get(&uid_key(&m.path, t)) {
            return Some(u.clone());
        }
        if let Some(u) = by_key.get(t) {
            return Some(u.clone());
        }
        // `module/path.rs::Qual::name`: try every `::` split
        let mut start = 0;
        while let Some(i) = t[start..].find("::") {
            let at = start + i;
            if let Some(u) = by_key.get(&uid_key(&t[..at], &t[at + 2..])) {
                return Some(u.clone());
            }
            start = at + 2;
        }
        if let Some(c) = by_name.get(t) {
            if c.len() == 1 {
                return Some(c[0].clone());
            }
        }
        None
    };

    // ---- pass 2: modules
    let defaults_lang = doc.defaults.lang.clone();
    for (mi, m) in doc.modules.iter().enumerate() {
        let lang_raw = m
            .lang
            .clone()
            .or_else(|| defaults_lang.as_deref().map(canon_lang))
            .unwrap_or_default();
        if lang_raw.is_empty() {
            cx.confirm(
                "R403_NO_LANG",
                m.line,
                format!(
                    "module `{}` has no language (set `lang=` or `@defaults lang:`)",
                    m.path
                ),
                "module language left empty",
            );
        }
        let mut language = lang_raw.clone();
        let mut rel_path = m.path.clone();
        if let Some(t) = &m.target {
            if !t.eq_ignore_ascii_case(&lang_raw) {
                language = canon_lang(t);
                if let (Some(ext), Some(dot)) = (target_ext(t), m.path.rfind('.')) {
                    rel_path = format!("{}.{ext}", &m.path[..dot]);
                }
                cx.heal(
                    "R404_RETARGET",
                    m.line,
                    format!(
                        "module `{}` retargeted from {lang_raw} to {language}",
                        m.path
                    ),
                    "spec passed to Stage 3 synthesis with the target override",
                );
            }
        }
        let eff_vis = norm_vis(
            &m.overrides
                .vis
                .clone()
                .or_else(|| doc.defaults.vis.clone())
                .unwrap_or_default(),
        );
        let mut cm = CbirModule {
            rel_path: rel_path.clone(),
            language: language.clone(),
            kahn_layer: m.layer,
            scc_id: if m.scc.is_empty() {
                "none".to_owned()
            } else {
                m.scc.clone()
            },
            imports: m.imports.clone(),
            tail_verbatim: m.tail.clone(),
            containers: m
                .containers
                .iter()
                .map(|c| ContainerShell {
                    id: c.id.clone(),
                    shell: c.shell.clone(),
                })
                .collect(),
            ..Default::default()
        };
        // types
        let mut type_texts: Vec<String> = Vec::new();
        for t in &m.types {
            match t {
                DevUnit::Types(s) => type_texts.push(s.clone()),
                DevUnit::Type(ty) => {
                    let vis = ty.vis.clone().unwrap_or_else(|| eff_vis.clone());
                    match render_type_native(&language, &vis, ty) {
                        Some(s) => type_texts.push(s),
                        None => cx.confirm(
                            "R405_TYPE_NOT_RENDERABLE",
                            m.line,
                            format!("@type `{}` has no native renderer for {language}", ty.name),
                            "type skipped",
                        ),
                    }
                }
                DevUnit::Enum(e) => {
                    let vis = e.vis.clone().unwrap_or_else(|| eff_vis.clone());
                    match render_enum_native(&language, &vis, e) {
                        Some(s) => type_texts.push(s),
                        None => cx.confirm(
                            "R405_TYPE_NOT_RENDERABLE",
                            m.line,
                            format!("@enum `{}` has no native renderer for {language}", e.name),
                            "enum skipped",
                        ),
                    }
                }
                DevUnit::Trait(t) => cx.confirm(
                    "R405_TYPE_NOT_RENDERABLE",
                    m.line,
                    format!("@trait `{}` cannot be rendered natively yet", t.name),
                    "trait skipped; add it as @types text",
                ),
                _ => {}
            }
        }
        cm.types_verbatim = type_texts.join("\n\n");

        let ids = &staged[mi];
        let mut ui = 0usize;
        for u in &m.units {
            let (name, uid) = match ids.get(ui) {
                Some(x) => x.clone(),
                None => break,
            };
            match u {
                DevUnit::Fn(f) => {
                    ui += 1;
                    let vis = f
                        .vis
                        .as_deref()
                        .map(norm_vis)
                        .unwrap_or_else(|| eff_vis.clone());
                    let container = f.container.clone().unwrap_or_default();
                    // signature
                    let flags = f.flags;
                    let native = if let Some(s) = &f.sig {
                        Some(apply_flags_to_native(&language, s, &flags))
                    } else if let Some(bind) = f
                        .binds
                        .iter()
                        .find(|b| b.lang.eq_ignore_ascii_case(&language))
                        .and_then(|b| b.entries.iter().find(|(k, _)| k == "sig"))
                    {
                        Some(bind.1.clone())
                    } else if let Some(c) = &f.canon {
                        match render_native_signature(&language, &vis, &name, c, &flags) {
                            Some(s) => Some(s),
                            None => {
                                cx.confirm(
                                    "R406_NO_NATIVE_RENDERER",
                                    f.line,
                                    format!(
                                        "no deterministic {language} renderer for `{name}`; the canonical signature is passed to synthesis"
                                    ),
                                    "signature kept as canonical text",
                                );
                                Some(
                                    format!(
                                        "{vis} {name}{}",
                                        crate::v2::types::format_canon_sig(c)
                                    )
                                    .trim()
                                    .to_owned(),
                                )
                            }
                        }
                    } else {
                        None
                    };
                    let signature = match native {
                        Some(s) => s,
                        None => {
                            match o.baseline.and_then(|bl| find_signature(bl, &m.path, &name)) {
                                Some(s) => {
                                    cx.confirm(
                                        "R407_SIGNATURE_RESTORED",
                                        f.line,
                                        format!("unit `{name}` had no usable signature"),
                                        "restored from the baseline",
                                    );
                                    s
                                }
                                None => {
                                    cx.confirm(
                                    "R408_NO_SIGNATURE",
                                    f.line,
                                    format!("unit `{name}` has no signature (add `(params) -> ret` or `sig:`)"),
                                    "unit skipped",
                                );
                                    continue;
                                }
                            }
                        }
                    };
                    let mut calls: Vec<UnitUid> = Vec::new();
                    for c in &f.calls {
                        match resolve(m, c, &mut cx, f.line) {
                            Some(uid2) => {
                                if !calls.contains(&uid2) {
                                    calls.push(uid2);
                                }
                            }
                            None => cx.confirm(
                                "R400_UNRESOLVED_CALL",
                                f.line,
                                format!("`{name}` calls unknown unit `{c}`"),
                                "call edge dropped (confirm or fix the name)",
                            ),
                        }
                    }
                    cm.units.push(CbirUnitItem::Blu(BehavioralLogicUnit {
                        uid,
                        symbol: format!("{}::{name}", m.path),
                        visibility: vis,
                        kind: f
                            .kind
                            .clone()
                            .unwrap_or_else(|| default_kind(&container).to_owned()),
                        container,
                        attrs: f.attrs.clone(),
                        signature,
                        preconditions: f.pre.clone(),
                        postconditions: f.post.clone(),
                        errors_panics: f.errs.clone(),
                        state_mutations: f.muts.clone(),
                        constants_used: f.uses.clone(),
                        calls,
                        invariants: f.inv.clone(),
                        logic: f.do_.clone(),
                        iface_hash: String::new(),
                        body_spec_hash: String::new(),
                    }));
                }
                DevUnit::Verbatim(v) => {
                    ui += 1;
                    let vis = v
                        .vis
                        .as_deref()
                        .map(norm_vis)
                        .unwrap_or_else(|| eff_vis.clone());
                    let container = v.container.clone().unwrap_or_default();
                    cm.units.push(CbirUnitItem::Verbatim(VerbatimBlock {
                        uid,
                        symbol: format!("{}::{name}", m.path),
                        reason: v.reason,
                        raw_code: v.code.clone(),
                        kind: v
                            .kind
                            .clone()
                            .unwrap_or_else(|| default_kind(&container).to_owned()),
                        container,
                        visibility: vis,
                        attrs: v.attrs.clone(),
                        signature: v.sig.clone().unwrap_or_else(|| derive_signature(&v.code)),
                        iface_hash: String::new(),
                        body_blake3: String::new(),
                    }));
                }
                _ => {}
            }
        }
        b.modules.push(cm);
    }

    // ---- ledger
    let sym_uid = |s: &str| -> String { by_key.get(s).map(|u| u.0.clone()).unwrap_or_default() };
    for e in &doc.topology {
        match e {
            TopologyEdge::Route {
                id,
                protocol,
                method,
                path,
                producer,
                producer_module,
                consumers,
                external,
            } => b.contracts.http_sse_ws.push(HttpContract {
                id: id.clone(),
                protocol: protocol.clone(),
                method: method.clone(),
                path: path.clone(),
                producer_uid: sym_uid(producer),
                producer_module: producer_module.clone(),
                consumer_modules: consumers.clone(),
                external: *external,
            }),
            TopologyEdge::Ffi {
                id,
                abi,
                py_signature,
                producer,
                producer_module,
                consumers,
                external,
            } => b.contracts.ffi.push(FfiContract {
                id: id.clone(),
                producer_uid: sym_uid(producer),
                producer_module: producer_module.clone(),
                consumer_modules: consumers.clone(),
                abi: abi.clone(),
                py_signature: py_signature.clone(),
                external: *external,
            }),
            TopologyEdge::Rpc {
                id,
                kind,
                schema_path,
                name,
                consumers,
                external,
            } => b.contracts.rpc_sql.push(SchemaContract {
                id: id.clone(),
                kind: kind.clone(),
                schema_path: schema_path.clone(),
                name: name.clone(),
                consumer_modules: consumers.clone(),
                external: *external,
            }),
            TopologyEdge::Env {
                id,
                name,
                consumers,
                external,
            } => b.contracts.env_vars.push(EnvContract {
                id: id.clone(),
                name: name.clone(),
                consumer_modules: consumers.clone(),
                external: *external,
            }),
            TopologyEdge::Cli {
                id,
                name,
                handler_module,
                external,
            } => b.contracts.cli_commands.push(CliContract {
                id: id.clone(),
                name: name.clone(),
                handler_module: handler_module.clone(),
                external: *external,
            }),
            TopologyEdge::Secret {
                env_key,
                source_module,
                redacted_len,
            } => b.contracts.redacted_secret_slots.push(RedactedSecretSlot {
                env_key: env_key.clone(),
                source_module: source_module.clone(),
                redacted_len: *redacted_len,
            }),
        }
    }
    seal_bundle(&mut b);
    BridgeOutput {
        bundle: b,
        diagnostics: cx.diags,
    }
}

fn find_signature(b: &CbirBundle, module: &str, name: &str) -> Option<String> {
    b.modules
        .iter()
        .find(|m| m.rel_path == module)?
        .units
        .iter()
        .find(|u| qualname_of(u.symbol()) == name)
        .map(|u| u.signature().to_owned())
}

/// Convenience: document -> bundle, `Err` carries the `ConfirmRequired` / fatal diagnostics.
pub fn v2_to_v1_bridge(doc: &DevIrDocument) -> Result<CbirBundle, Vec<RecoveryDiagnostic>> {
    let out = to_bundle(doc, &ToBundleOptions::default());
    if out
        .diagnostics
        .iter()
        .any(|d| d.class == ErrorClass::FailClosed)
    {
        return Err(out.diagnostics);
    }
    Ok(out.bundle)
}

/// Parse a canonical signature header (re-exported helper for tooling).
pub fn parse_signature_header(text: &str) -> Result<CanonSig, String> {
    parse_canon_sig(text)
}
