//! Canonical `.cbir.md` emitter with dynamic anti-collision fence lengthening (spec §1.2).

use serde::Serialize;

use crate::schema::*;

/// Fence length `N = max(4, max_leading_tilde_run + 1)` for raw text that must be embedded.
pub fn fence_len_for(text: &str) -> usize {
    let mut max_run = 0usize;
    for line in text.split('\n') {
        let run = line.bytes().take_while(|b| *b == b'~').count();
        max_run = max_run.max(run);
    }
    4usize.max(max_run + 1)
}

/// True when raw text contains a line starting with a run of four or more tildes (pathological).
pub fn needs_byte_framing(text: &str) -> bool {
    text.split('\n')
        .any(|l| l.bytes().take_while(|b| *b == b'~').count() >= 4)
}

fn escape_attr(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    for ch in v.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn directive(name: &str, attrs: &[(&str, String)]) -> String {
    let mut s = format!("@@{name}");
    for (k, v) in attrs {
        s.push(' ');
        s.push_str(k);
        s.push_str("=\"");
        s.push_str(&escape_attr(v));
        s.push('"');
    }
    s.push('\n');
    s
}

fn fence(lang: &str, content: &str) -> String {
    let n = fence_len_for(content);
    let tildes = "~".repeat(n);
    format!("{tildes}{lang}\n{content}\n{tildes}\n")
}

fn toml_of<T: Serialize>(v: &T) -> String {
    let s = toml::to_string(v).unwrap_or_default();
    s.trim_end_matches('\n').to_owned()
}

#[derive(Serialize)]
struct UnitToml<'a> {
    attrs: &'a [String],
    signature: &'a str,
    preconditions: &'a [String],
    postconditions: &'a [String],
    errors_panics: &'a [String],
    state_mutations: &'a [String],
    constants_used: &'a [String],
    calls: &'a [UnitUid],
    invariants: &'a [String],
    logic: &'a str,
}

#[derive(Serialize)]
struct AssetsToml<'a> {
    assets: &'a [AssetEntry],
}

#[derive(Serialize)]
struct ImportsToml<'a> {
    uses: &'a [String],
}

fn emit_global_blocks(b: &CbirBundle, out: &mut String) {
    for m in &b.manifests {
        out.push_str(&directive(
            "manifest",
            &[
                ("path", m.rel_path.clone()),
                ("kind", m.kind.clone()),
                ("blake3", m.content_blake3.clone()),
            ],
        ));
        out.push_str(&fence("", &m.raw_text));
        out.push_str("@@end manifest\n\n");
    }
    for s in &b.schemas {
        out.push_str(&directive(
            "schema",
            &[
                ("path", s.rel_path.clone()),
                ("kind", s.kind.clone()),
                ("blake3", s.content_blake3.clone()),
            ],
        ));
        out.push_str(&fence("", &s.raw_text));
        out.push_str("@@end schema\n\n");
    }
    out.push_str("@@contracts\n");
    out.push_str(&fence("toml", &toml_of(&b.contracts)));
    out.push_str("@@end contracts\n\n");

    let mut oracle = b.oracle.clone();
    for f in &mut oracle.test_files {
        f.content.clear();
    }
    out.push_str("@@oracle\n");
    out.push_str(&fence("toml", &toml_of(&oracle)));
    out.push_str("@@end oracle\n\n");
    for f in &b.oracle.test_files {
        if f.content.is_empty() {
            continue;
        }
        out.push_str(&directive(
            "testfile",
            &[("path", f.rel_path.clone()), ("blake3", f.blake3.clone())],
        ));
        out.push_str(&fence("", &f.content));
        out.push_str("@@end testfile\n\n");
    }
    if !b.assets.is_empty() {
        out.push_str("@@assets\n");
        out.push_str(&fence("toml", &toml_of(&AssetsToml { assets: &b.assets })));
        out.push_str("@@end assets\n\n");
    }
}

fn lang_tag(language: &str) -> String {
    language
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '+' || *c == '-')
        .collect()
}

pub(crate) fn emit_module(m: &CbirModule, out: &mut String) {
    out.push_str(&directive(
        "module",
        &[
            ("path", m.rel_path.clone()),
            ("lang", m.language.clone()),
            ("layer", m.kahn_layer.to_string()),
            ("scc", m.scc_id.clone()),
            ("merkle", m.module_merkle_blake3.clone()),
        ],
    ));
    if !m.imports.is_empty() {
        out.push_str("@@imports\n");
        out.push_str(&fence("toml", &toml_of(&ImportsToml { uses: &m.imports })));
        out.push_str("@@end imports\n");
    }
    let tag = lang_tag(&m.language);
    if !m.types_verbatim.is_empty() {
        out.push_str(&directive("types", &[("lang", m.language.clone())]));
        out.push_str(&fence(&tag, &m.types_verbatim));
        out.push_str("@@end types\n");
    }
    for c in &m.containers {
        out.push_str(&directive("container", &[("id", c.id.clone())]));
        out.push_str(&fence(&tag, &c.shell));
        out.push_str("@@end container\n");
    }
    for item in &m.units {
        match item {
            CbirUnitItem::Blu(b) => {
                out.push_str(&directive(
                    "unit",
                    &[
                        ("uid", b.uid.0.clone()),
                        ("symbol", b.symbol.clone()),
                        ("vis", b.visibility.clone()),
                        ("kind", b.kind.clone()),
                        ("container", b.container.clone()),
                        ("iface_hash", b.iface_hash.clone()),
                        ("body_hash", b.body_spec_hash.clone()),
                    ],
                ));
                let view = UnitToml {
                    attrs: &b.attrs,
                    signature: &b.signature,
                    preconditions: &b.preconditions,
                    postconditions: &b.postconditions,
                    errors_panics: &b.errors_panics,
                    state_mutations: &b.state_mutations,
                    constants_used: &b.constants_used,
                    calls: &b.calls,
                    invariants: &b.invariants,
                    logic: &b.logic,
                };
                out.push_str(&fence("toml", &toml_of(&view)));
                out.push_str("@@end unit\n");
            }
            CbirUnitItem::Verbatim(v) => {
                let mut attrs = vec![
                    ("uid", v.uid.0.clone()),
                    ("symbol", v.symbol.clone()),
                    ("reason", v.reason.as_str().to_owned()),
                    ("vis", v.visibility.clone()),
                    ("kind", v.kind.clone()),
                    ("container", v.container.clone()),
                    ("iface_hash", v.iface_hash.clone()),
                    ("blake3", v.body_blake3.clone()),
                ];
                if !v.signature.is_empty() {
                    attrs.push(("signature", v.signature.clone()));
                }
                if !v.attrs.is_empty() {
                    attrs.push(("attrs", v.attrs.join("\n")));
                }
                let framed = needs_byte_framing(&v.raw_code);
                if framed {
                    attrs.push(("bytes", v.raw_code.len().to_string()));
                }
                out.push_str(&directive("verbatim", &attrs));
                if framed {
                    // Exact byte-slice framing: the opening fence is long enough to never be mistaken
                    // for content by a scanning reader; the parser skips exactly `bytes` bytes.
                    let n = fence_len_for(&v.raw_code);
                    let tildes = "~".repeat(n);
                    out.push_str(&format!("{tildes}{tag}\n{}\n{tildes}\n", v.raw_code));
                } else {
                    out.push_str(&fence(&tag, &v.raw_code));
                }
                out.push_str("@@end verbatim\n");
            }
        }
    }
    if !m.tail_verbatim.is_empty() {
        out.push_str("@@tail\n");
        out.push_str(&fence(&tag, &m.tail_verbatim));
        out.push_str("@@end tail\n");
    }
    out.push_str("@@end module\n\n");
}

fn header_toml(b: &CbirBundle, layout: IrLayout) -> String {
    let mut h = b.header.clone();
    h.layout = layout;
    h.schema_version = if h.schema_version.is_empty() {
        CBIR_SCHEMA_V1.to_owned()
    } else {
        h.schema_version
    };
    toml_of(&h)
}

/// Emit a single `project.cbir.md` document.
/// A copy of `b` for emission next to an oracle sidecar: the oracle files keep their `0x01` digests and the `0x0B`
/// lock but carry no inline content (the sidecar holds it), so the IR text does not repeat every test file.
pub fn without_inline_oracle(b: &CbirBundle) -> CbirBundle {
    let mut c = b.clone();
    for f in &mut c.oracle.test_files {
        f.content.clear();
    }
    c.header.required_features.retain(|f| f != "inline_oracle");
    c
}

pub fn emit_single(b: &CbirBundle) -> String {
    let mut out = String::new();
    out.push_str("@@cbir v1\n");
    out.push_str(&fence("toml", &header_toml(b, IrLayout::Single)));
    out.push_str("@@end cbir\n\n");
    emit_global_blocks(b, &mut out);
    for m in &b.modules {
        emit_module(m, &mut out);
    }
    out
}

/// A sharded bundle: `index.cbir.toml` plus `layers/L<nn>_<slug>.cbir.md` shard files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardedBundle {
    pub index_toml: String,
    /// `(relative path inside the bundle directory, content)`.
    pub shards: Vec<(String, String)>,
}

#[derive(Serialize)]
struct IndexToml<'a> {
    schema_version: &'a str,
    header: &'a CbirHeader,
    shards: Vec<ShardEntry>,
}

#[derive(Serialize)]
struct ShardEntry {
    path: String,
    kind: String,
    layer: i64,
    modules: Vec<String>,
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

/// Emit a sharded layout: shard 0 holds global blocks, then one shard per Kahn layer.
pub fn emit_sharded(b: &CbirBundle) -> ShardedBundle {
    let mut header = b.header.clone();
    header.layout = IrLayout::Sharded;
    let mut shards: Vec<(String, String)> = Vec::new();
    let mut entries: Vec<ShardEntry> = Vec::new();

    let mut globals = String::new();
    emit_global_blocks(b, &mut globals);
    let gpath = "layers/L00_globals.cbir.md".to_owned();
    entries.push(ShardEntry {
        path: gpath.clone(),
        kind: "globals".into(),
        layer: -1,
        modules: vec![],
    });
    shards.push((gpath, globals));

    let mut layers: Vec<u32> = b.modules.iter().map(|m| m.kahn_layer).collect();
    layers.sort_unstable();
    layers.dedup();
    for layer in layers {
        let mods: Vec<&CbirModule> = b.modules.iter().filter(|m| m.kahn_layer == layer).collect();
        let first_slug = mods.first().map(|m| slug(&m.rel_path)).unwrap_or_default();
        let path = format!("layers/L{:02}_{}.cbir.md", layer + 1, first_slug);
        let mut text = String::new();
        for m in &mods {
            emit_module(m, &mut text);
        }
        entries.push(ShardEntry {
            path: path.clone(),
            kind: "layer".into(),
            layer: i64::from(layer),
            modules: mods.iter().map(|m| m.rel_path.clone()).collect(),
        });
        shards.push((path, text));
    }
    let index = IndexToml {
        schema_version: CBIR_SCHEMA_V1,
        header: &header,
        shards: entries,
    };
    ShardedBundle {
        index_toml: format!("{}\n", toml_of(&index)),
        shards,
    }
}

/// Result of automatic layout selection.
pub enum EmittedLayout {
    Single(String),
    Sharded(ShardedBundle),
}

/// Choose the layout: single file up to `threshold_tokens` (default 80,000), otherwise sharded.
/// `count_tokens` supplies the tokenizer (cl100k_base in the CLI).
pub fn emit_auto(
    b: &CbirBundle,
    requested: Option<IrLayout>,
    threshold_tokens: usize,
    count_tokens: &dyn Fn(&str) -> usize,
) -> EmittedLayout {
    match requested {
        Some(IrLayout::Single) => EmittedLayout::Single(emit_single(b)),
        Some(IrLayout::Sharded) => EmittedLayout::Sharded(emit_sharded(b)),
        None => {
            let single = emit_single(b);
            if count_tokens(&single) <= threshold_tokens {
                EmittedLayout::Single(single)
            } else {
                EmittedLayout::Sharded(emit_sharded(b))
            }
        }
    }
}
