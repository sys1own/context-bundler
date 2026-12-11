//! Canonical `cbir.v2` text emitter (indentation-scoped, hashless, diff-friendly).

use crate::v2::schema::*;
use crate::v2::text::*;
use crate::v2::types::format_canon_sig;

/// Primer injected for LLM operators (kept under ~160 tokens).
pub const PRIMER: &str = "@primer
# CBIR v2: 2-space indent blocks (or @end). Omitted attrs inherit @defaults / @mod overrides.
# Types: T? or ?T option, T!E / T! result, [T] list, [T;N] array, {K:V} map, #{T} set, &T / &!T ref / mut ref.
# Flags: [async io err panic mut unsafe lock pure]. Units: @mod @fn @type @enum @trait @verbatim @topology.
# Fn keys: pre post inv errs mut uses calls do sig intent. calls: names or path.rs::name.
# Custom: @defaults @policy @glossary @inv @profile @target @ext:<ns> @bind(<lang>).
# Edits: change units inline or append @patch with @add/@edit/@remove/@rename/@intent. Never alter @oracle(locked); propose tests under @tests(draft).
@end
";

fn push_line(out: &mut String, indent: usize, text: &str) {
    for _ in 0..indent {
        out.push(' ');
    }
    out.push_str(text);
    out.push('\n');
}

/// Emit `key: value` lines (one per item).
fn push_repeated(out: &mut String, indent: usize, key: &str, items: &[String]) {
    for i in items {
        push_line(out, indent, &format!("{key}: {}", enc(i)));
    }
}

fn push_list(out: &mut String, indent: usize, key: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let v: Vec<String> = items.iter().map(|i| enc_list_atom(i)).collect();
    push_line(out, indent, &format!("{key}: {}", v.join(", ")));
}

fn entries_inline(entries: &[(String, String)]) -> Option<String> {
    if entries.iter().all(|(k, v)| {
        is_plain(v) && !v.contains([',', '{', '}']) && !k.is_empty() && !k.contains([' ', ':'])
    }) {
        Some(
            entries
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join(", "),
        )
    } else {
        None
    }
}

fn emit_entries_block(out: &mut String, indent: usize, head: &str, entries: &[(String, String)]) {
    match entries_inline(entries) {
        Some(inline) if !entries.is_empty() => {
            push_line(out, indent, &format!("{head} {{ {inline} }}"));
        }
        _ => {
            push_line(out, indent, head);
            for (k, v) in entries {
                push_line(out, indent + 2, &format!("{k}: {}", enc(v)));
            }
        }
    }
}

fn emit_attr(parts: &mut Vec<String>, k: &str, v: &str) {
    parts.push(format!("{k}={}", tok(v)));
}

fn emit_fn(out: &mut String, indent: usize, f: &DevFn) {
    let mut head = format!("@fn {}", tok_name(&f.name));
    if let Some(c) = &f.canon {
        head.push_str(&format_canon_sig(c));
    }
    let names = f.flags.names();
    if !names.is_empty() {
        head.push_str(&format!(" [{}]", names.join(" ")));
    }
    push_line(out, indent, &head);
    let c = indent + 2;
    if let Some(id) = &f.id {
        push_line(out, c, &format!("id: {}", id.0));
    }
    if let Some(v) = &f.vis {
        push_line(out, c, &format!("vis: {}", enc_vis(v)));
    }
    if let Some(k) = &f.kind {
        push_line(out, c, &format!("kind: {}", enc(k)));
    }
    if let Some(ct) = &f.container {
        push_line(out, c, &format!("in: {}", enc(ct)));
    }
    push_list(out, c, "attrs", &f.attrs);
    if let Some(s) = &f.sig {
        push_line(out, c, &format!("sig: {}", enc(s)));
    }
    if let Some(i) = &f.intent {
        push_line(out, c, &format!("intent: {}", enc(i)));
    }
    push_repeated(out, c, "pre", &f.pre);
    push_repeated(out, c, "post", &f.post);
    push_repeated(out, c, "inv", &f.inv);
    push_repeated(out, c, "errs", &f.errs);
    push_repeated(out, c, "mut", &f.muts);
    push_list(out, c, "uses", &f.uses);
    push_list(out, c, "calls", &f.calls);
    if !f.do_.is_empty() {
        if let Some(short) = compact_outline(&f.do_) {
            push_line(out, c, &format!("do: {short}"));
        } else if f.do_.starts_with(OUTLINE_MARK) {
            // literal text that looks like the compact form must stay literal
            push_line(
                out,
                c,
                &format!("do: {}", serde_json::to_string(&f.do_).unwrap_or_default()),
            );
        } else if f.do_.contains('\n') && multiline_ok(&f.do_) {
            let mut lines = f.do_.split('\n');
            push_line(out, c, &format!("do: {}", lines.next().unwrap_or("")));
            for l in lines {
                push_line(out, c + 2, l);
            }
        } else {
            push_line(out, c, &format!("do: {}", enc(&f.do_)));
        }
    }
    for b in &f.binds {
        emit_entries_block(out, c, &format!("@bind({})", b.lang), &b.entries);
    }
}

/// Visibility values may be empty; `""` stays explicit.
fn enc_vis(v: &str) -> String {
    enc(&enc_vis_word(v))
}

fn tok_name(n: &str) -> String {
    if !n.is_empty()
        && !n.contains(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | '"' | '{'))
    {
        n.to_owned()
    } else {
        serde_json::to_string(n).unwrap_or_default()
    }
}

fn emit_verbatim(out: &mut String, indent: usize, v: &DevVerbatim) {
    push_line(out, indent, &format!("@verbatim {}", tok_name(&v.name)));
    let c = indent + 2;
    if let Some(id) = &v.id {
        push_line(out, c, &format!("id: {}", id.0));
    }
    push_line(out, c, &format!("reason: {}", v.reason.as_str()));
    if let Some(x) = &v.vis {
        push_line(out, c, &format!("vis: {}", enc_vis(x)));
    }
    if let Some(x) = &v.kind {
        push_line(out, c, &format!("kind: {}", enc(x)));
    }
    if let Some(x) = &v.container {
        push_line(out, c, &format!("in: {}", enc(x)));
    }
    push_list(out, c, "attrs", &v.attrs);
    if let Some(s) = &v.sig {
        push_line(out, c, &format!("sig: {}", enc(s)));
    }
    push_fence(out, c, &v.code);
}

fn emit_type(out: &mut String, indent: usize, t: &DevType) {
    let mut parts = vec![format!("@type {}", tok_name(&t.name))];
    if let Some(v) = &t.vis {
        emit_attr(&mut parts, "vis", v);
    }
    if !t.attrs.is_empty() {
        emit_attr(&mut parts, "attrs", &join_attr_list(&t.attrs));
    }
    if let Some(d) = &t.doc {
        emit_attr(&mut parts, "doc", d);
    }
    push_line(out, indent, &parts.join(" "));
    for f in &t.fields {
        match &f.default {
            Some(d) => push_line(out, indent + 2, &format!("{}: {} = {}", f.name, f.ty, d)),
            None => push_line(out, indent + 2, &format!("{}: {}", f.name, f.ty)),
        }
    }
}

fn join_attr_list(items: &[String]) -> String {
    items
        .iter()
        .map(|i| enc_list_atom(i))
        .collect::<Vec<_>>()
        .join(", ")
}

fn emit_enum(out: &mut String, indent: usize, e: &DevEnum) {
    let mut parts = vec![format!("@enum {}", tok_name(&e.name))];
    if let Some(v) = &e.vis {
        emit_attr(&mut parts, "vis", v);
    }
    if !e.attrs.is_empty() {
        emit_attr(&mut parts, "attrs", &join_attr_list(&e.attrs));
    }
    push_line(out, indent, &parts.join(" "));
    for v in &e.variants {
        match &v.payload {
            Some(p) => push_line(out, indent + 2, &format!("{}({p})", v.name)),
            None => push_line(out, indent + 2, &v.name),
        }
    }
}

fn emit_trait(out: &mut String, indent: usize, t: &DevTrait) {
    let mut parts = vec![format!("@trait {}", tok_name(&t.name))];
    if let Some(v) = &t.vis {
        emit_attr(&mut parts, "vis", v);
    }
    if !t.attrs.is_empty() {
        emit_attr(&mut parts, "attrs", &join_attr_list(&t.attrs));
    }
    push_line(out, indent, &parts.join(" "));
    for f in &t.fns {
        emit_fn(out, indent + 2, f);
    }
}

fn emit_unit(out: &mut String, indent: usize, u: &DevUnit) {
    match u {
        DevUnit::Fn(f) => emit_fn(out, indent, f),
        DevUnit::Verbatim(v) => emit_verbatim(out, indent, v),
        DevUnit::Type(t) => emit_type(out, indent, t),
        DevUnit::Enum(e) => emit_enum(out, indent, e),
        DevUnit::Trait(t) => emit_trait(out, indent, t),
        DevUnit::Types(text) => {
            push_line(out, indent, "@types");
            push_fence(out, indent + 2, text);
        }
    }
}

fn emit_ext(out: &mut String, indent: usize, e: &IrExtSlot) {
    push_line(out, indent, &format!("@ext:{}", e.namespace));
    push_fence(out, indent + 2, &e.body);
}

pub fn emit_imports(out: &mut String, indent: usize, imports: &[String]) {
    if imports.is_empty() {
        return;
    }
    push_line(out, indent, "@imports");
    let body = imports
        .iter()
        .map(|i| {
            if is_plain(i) {
                i.clone()
            } else {
                serde_json::to_string(i).unwrap_or_default()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    push_fence(out, indent + 2, &body);
}

pub fn emit_module(out: &mut String, m: &DevModule) {
    let mut head = format!("@mod {}", tok_name(&m.path));
    if let Some(l) = &m.lang {
        head.push_str(&format!(" lang={}", tok(l)));
    }
    head.push_str(&format!(" layer={}", m.layer));
    if !m.scc.is_empty() && m.scc != "none" {
        head.push_str(&format!(" scc={}", tok(&m.scc)));
    }
    if let Some(t) = &m.target {
        head.push_str(&format!(" target={}", tok(t)));
    }
    let ov = m.overrides.entries();
    if let Some(inline) = entries_inline(&ov).filter(|_| !ov.is_empty()) {
        head.push_str(&format!(" {{ {inline} }}"));
    }
    push_line(out, 0, &head);
    if !ov.is_empty() && entries_inline(&ov).is_none() {
        for (k, v) in &ov {
            push_line(out, 2, &format!("{k}: {}", enc(v)));
        }
    }
    emit_imports(out, 2, &m.imports);
    for t in &m.types {
        emit_unit(out, 2, t);
    }
    for c in &m.containers {
        push_line(out, 2, &format!("@container {}", tok(&c.id)));
        push_fence(out, 4, &c.shell);
    }
    for u in &m.units {
        emit_unit(out, 2, u);
    }
    if !m.tail.is_empty() {
        push_line(out, 2, "@tail");
        push_fence(out, 4, &m.tail);
    }
    for e in &m.ext {
        emit_ext(out, 2, e);
    }
}

fn emit_topology(out: &mut String, edges: &[TopologyEdge]) {
    if edges.is_empty() {
        return;
    }
    push_line(out, 0, "@topology");
    for e in edges {
        let mut p: Vec<String> = Vec::new();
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
            } => {
                p.push(format!("@route {} {}", tok(method), tok(path)));
                let derived = if protocol == "sse" {
                    format!("sse::{path}")
                } else {
                    format!("http::{method}:{path}")
                };
                if *id != derived {
                    emit_attr(&mut p, "id", id);
                }
                if protocol != "http" {
                    emit_attr(&mut p, "proto", protocol);
                }
                edge_tail(&mut p, producer, producer_module, consumers, *external);
            }
            TopologyEdge::Ffi {
                id,
                abi,
                py_signature,
                producer,
                producer_module,
                consumers,
                external,
            } => {
                p.push(format!("@ffi {}", tok(id)));
                if !abi.is_empty() {
                    emit_attr(&mut p, "abi", abi);
                }
                if !py_signature.is_empty() {
                    emit_attr(&mut p, "py", py_signature);
                }
                edge_tail(&mut p, producer, producer_module, consumers, *external);
            }
            TopologyEdge::Rpc {
                id,
                kind,
                schema_path,
                name,
                consumers,
                external,
            } => {
                p.push(format!("@rpc {} {}", tok(kind), tok(schema_path)));
                if !name.is_empty() {
                    emit_attr(&mut p, "name", name);
                }
                emit_attr(&mut p, "id", id);
                edge_tail(&mut p, "", "", consumers, *external);
            }
            TopologyEdge::Env {
                id,
                name,
                consumers,
                external,
            } => {
                p.push(format!("@env {}", tok(name)));
                if *id != format!("env::{name}") {
                    emit_attr(&mut p, "id", id);
                }
                edge_tail(&mut p, "", "", consumers, *external);
            }
            TopologyEdge::Cli {
                id,
                name,
                handler_module,
                external,
            } => {
                p.push(format!("@cli {}", tok(name)));
                if *id != format!("cli::{name}") {
                    emit_attr(&mut p, "id", id);
                }
                edge_tail(&mut p, "", handler_module, &[], *external);
            }
            TopologyEdge::Secret {
                env_key,
                source_module,
                redacted_len,
            } => {
                p.push(format!("@secret {} {}", tok(env_key), tok(source_module)));
                if *redacted_len != 0 {
                    p.push(format!("len={redacted_len}"));
                }
            }
        }
        push_line(out, 2, &p.join(" "));
    }
}

fn edge_tail(
    p: &mut Vec<String>,
    producer: &str,
    producer_module: &str,
    consumers: &[String],
    external: bool,
) {
    if !producer.is_empty() {
        emit_attr(p, "by", producer);
    }
    if !producer_module.is_empty() {
        emit_attr(p, "mod", producer_module);
    }
    if !consumers.is_empty() {
        emit_attr(p, "use", &join_csv(consumers));
    }
    if external {
        p.push("ext".to_owned());
    }
}

fn emit_oracle(out: &mut String, o: &DevOracle) {
    if o.is_empty() {
        return;
    }
    push_line(out, 0, "@oracle(locked)");
    push_repeated(out, 2, "build", &o.build);
    push_repeated(out, 2, "test", &o.test);
    if !o.sidecar_path.is_empty() {
        push_line(out, 2, &format!("sidecar: {}", enc(&o.sidecar_path)));
    }
    push_list(out, 2, "pass", &o.baseline_passing);
    for v in &o.vectors {
        let arr = serde_json::to_string(&[&v.test_id, &v.input, &v.expected]).unwrap_or_default();
        push_line(out, 2, &format!("vec: {arr}"));
    }
    for f in &o.files {
        let mut head = format!("@testfile {}", tok(&f.path));
        if f.kind != "file" {
            head.push_str(&format!(" kind={}", tok(&f.kind)));
        }
        if !f.append_to.is_empty() {
            head.push_str(&format!(" append={}", tok(&f.append_to)));
        }
        push_line(out, 2, &head);
        if let Some(c) = &f.content {
            push_fence(out, 4, c);
        }
    }
}

fn emit_patch(out: &mut String, p: &PatchOverlay) {
    push_line(out, 0, "@patch");
    if let Some(i) = &p.intent {
        push_line(out, 2, &format!("@intent {}", enc(i)));
    }
    for op in &p.ops {
        match op {
            PatchOp::Add { kind, module, unit } => {
                let mut buf = String::new();
                emit_unit(&mut buf, 0, unit);
                // `@fn name(...)` -> `@add fn <module>::name(...)`
                let mut lines = buf.lines();
                let first = lines.next().unwrap_or("");
                let rest = first.split_once(' ').map_or("", |x| x.1);
                push_line(out, 2, &format!("@add {kind} {module}::{rest}"));
                for l in lines {
                    push_line(out, 2, l);
                }
            }
            PatchOp::Edit {
                kind,
                module,
                name,
                fields,
            } => {
                let mut head = format!("@edit {kind} {module}::{}", tok_name(name));
                if let Some(c) = &fields.canon {
                    head.push_str(&format_canon_sig(c));
                }
                if let Some(f) = &fields.flags {
                    head.push_str(&format!(" [{}]", f.names().join(" ")));
                }
                push_line(out, 2, &head);
                let c = 4;
                if let Some(v) = &fields.vis {
                    push_line(out, c, &format!("vis: {}", enc_vis(v)));
                }
                if let Some(v) = &fields.attrs {
                    push_list(out, c, "attrs", v);
                }
                if let Some(s) = &fields.sig {
                    push_line(out, c, &format!("sig: {}", enc(s)));
                }
                if let Some(i) = &fields.intent {
                    push_line(out, c, &format!("intent: {}", enc(i)));
                }
                for (k, v) in [
                    ("pre", &fields.pre),
                    ("post", &fields.post),
                    ("inv", &fields.inv),
                    ("errs", &fields.errs),
                    ("mut", &fields.muts),
                ] {
                    if let Some(v) = v {
                        if v.is_empty() {
                            push_line(out, c, &format!("{k}:"));
                        } else {
                            push_repeated(out, c, k, v);
                        }
                    }
                }
                if let Some(v) = &fields.uses {
                    push_list(out, c, "uses", v);
                }
                if let Some(v) = &fields.calls {
                    if v.is_empty() {
                        push_line(out, c, "calls:");
                    } else {
                        push_list(out, c, "calls", v);
                    }
                }
                if let Some(d) = &fields.do_ {
                    push_line(out, c, &format!("do: {}", enc(d)));
                }
                if let Some(code) = &fields.code {
                    push_fence(out, c, code);
                }
            }
            PatchOp::Remove { kind, module, name } => {
                push_line(
                    out,
                    2,
                    &format!("@remove {kind} {module}::{}", tok_name(name)),
                );
            }
            PatchOp::Rename {
                kind,
                module,
                old,
                new,
            } => {
                push_line(
                    out,
                    2,
                    &format!(
                        "@rename {kind} {} -> {} in {}",
                        tok_name(old),
                        tok_name(new),
                        tok(module)
                    ),
                );
            }
        }
    }
    push_line(out, 0, "@end");
}

/// Everything before the first `@mod` (globals), without the header line.
fn emit_globals(out: &mut String, d: &DevIrDocument) {
    if d.primer {
        out.push_str(PRIMER);
    }
    if !d.repo.is_empty() {
        let mut l = format!("@repo {}", tok(&d.repo));
        if !d.base_git_commit.is_empty() {
            l.push_str(&format!(" commit={}", tok(&d.base_git_commit)));
        }
        push_line(out, 0, &l);
    }
    if !d.defaults.is_empty() {
        emit_entries_block(out, 0, "@defaults", &d.defaults.entries());
    }
    for p in &d.policies {
        push_line(
            out,
            0,
            &format!("@policy {}: {}", tok(&p.category), enc(&p.rule)),
        );
    }
    if !d.glossary.0.is_empty() {
        push_line(out, 0, "@glossary");
        for (k, v) in &d.glossary.0 {
            push_line(out, 2, &format!("{}: {}", tok_key(k), enc(v)));
        }
    }
    for i in &d.invariants {
        push_line(out, 0, &format!("@inv {}: {}", tok(&i.id), enc(&i.text)));
    }
    for p in &d.profiles {
        emit_entries_block(out, 0, &format!("@profile {}", tok(&p.name)), &p.entries);
    }
    for t in &d.targets {
        emit_entries_block(out, 0, &format!("@target {}", tok(&t.name)), &t.entries);
    }
    for e in &d.ext {
        emit_ext(out, 0, e);
    }
    emit_topology(out, &d.topology);
    for m in &d.manifests {
        push_line(
            out,
            0,
            &format!("@manifest {} {}", tok(&m.path), tok(&m.kind)),
        );
        push_fence(out, 2, &m.text);
    }
    for m in &d.schemas {
        push_line(
            out,
            0,
            &format!("@schema {} {}", tok(&m.path), tok(&m.kind)),
        );
        push_fence(out, 2, &m.text);
    }
    emit_oracle(out, &d.oracle);
    for a in &d.assets {
        push_line(
            out,
            0,
            &format!(
                "@asset {} {} bytes={} src={} sha={}",
                tok(&a.rel_path),
                tok(&a.kind),
                a.bytes,
                tok(&a.source_ref),
                tok(&a.blake3)
            ),
        );
    }
    for t in &d.drafts {
        push_line(
            out,
            0,
            &format!(
                "@tests(draft) {} lang={}",
                tok(&d.drafts_target(t)),
                tok(&t.lang)
            ),
        );
        push_fence(out, 2, &t.text);
    }
}

fn tok_key(k: &str) -> String {
    if !k.is_empty() && !k.contains([':', '\n', ' ']) && !k.starts_with('"') {
        k.to_owned()
    } else {
        serde_json::to_string(k).unwrap_or_default()
    }
}

impl DevIrDocument {
    fn drafts_target(&self, t: &DraftTests) -> String {
        if t.target.is_empty() {
            "-".to_owned()
        } else {
            t.target.clone()
        }
    }
}

fn header_line(d: &DevIrDocument) -> String {
    format!("{V2_HEADER_PREFIX} mode={}\n", d.mode.as_str())
}

/// Emit a single-file `cbir.v2` document.
pub fn emit_dev(d: &DevIrDocument) -> String {
    let mut out = header_line(d);
    emit_globals(&mut out, d);
    for m in &d.modules {
        emit_module(&mut out, m);
    }
    for p in &d.patches {
        emit_patch(&mut out, p);
    }
    out
}

pub fn emit_patch_overlay(p: &PatchOverlay) -> String {
    let mut out = String::new();
    emit_patch(&mut out, p);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevShards {
    pub index_toml: String,
    /// `(relative path, text)`; the first shard carries the header and globals.
    pub shards: Vec<(String, String)>,
}

fn slug(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    while out.contains("__") {
        out = out.replace("__", "_");
    }
    out.trim_matches('_').chars().take(32).collect()
}

/// Sharded layout: `L00_globals.cbir.md` plus one shard per Kahn layer. The loader concatenates shards in order.
pub fn emit_dev_sharded(d: &DevIrDocument) -> DevShards {
    let mut shards: Vec<(String, String)> = Vec::new();
    let mut globals = header_line(d);
    emit_globals(&mut globals, d);
    shards.push(("layers/L00_globals.cbir.md".to_owned(), globals));
    let mut layers: Vec<u32> = d.modules.iter().map(|m| m.layer).collect();
    layers.sort_unstable();
    layers.dedup();
    for layer in layers {
        let mods: Vec<&DevModule> = d.modules.iter().filter(|m| m.layer == layer).collect();
        let first = mods.first().map(|m| slug(&m.path)).unwrap_or_default();
        let mut text = String::new();
        for m in &mods {
            emit_module(&mut text, m);
        }
        shards.push((format!("layers/L{:02}_{first}.cbir.md", layer + 1), text));
    }
    if !d.patches.is_empty() {
        let mut text = String::new();
        for p in &d.patches {
            emit_patch(&mut text, p);
        }
        shards.push(("layers/L99_patches.cbir.md".to_owned(), text));
    }
    let mut index = String::from("schema_version = \"cbir.v2\"\n");
    index.push_str(&format!("mode = \"{}\"\n", d.mode.as_str()));
    index.push_str(&format!(
        "repo_name = {}\n",
        serde_json::to_string(&d.repo).unwrap_or_default()
    ));
    for (p, _) in &shards {
        index.push_str(&format!("\n[[shards]]\npath = \"{p}\"\n"));
    }
    DevShards {
        index_toml: index,
        shards,
    }
}

/// Canonical text of one unit at indent 0 (used by tooling that shows a single unit).
pub fn emit_unit_text(u: &DevUnit) -> String {
    let mut out = String::new();
    emit_unit(&mut out, 0, u);
    out
}
