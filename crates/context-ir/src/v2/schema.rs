//! `cbir.v2` Dev-Mode document model.
//!
//! A [`DevIrDocument`] is the structured image of a hashless, human/LLM-editable `cbir.v2` text. It maps
//! losslessly onto the `cbir.v1` [`CbirBundle`](crate::schema::CbirBundle) through [`crate::v2::bridge`], so every
//! compiler stage (Stage 1-3, Gates 1-5, Mode 2 splice) keeps consuming one bundle model.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::schema::{AssetEntry, UnitUid, VerbatimReason};
use crate::v2::types::CanonicalType;

pub const CBIR_V2_SCHEMA: &str = "cbir.v2";
pub const V2_HEADER_PREFIX: &str = "#!cbir v2";
/// Hard cap for one `@ext:<ns>` slot body.
pub const EXT_SLOT_MAX_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleMode {
    #[default]
    Dev,
    Sealed,
}

impl BundleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Sealed => "sealed",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dev" | "draft" => Some(Self::Dev),
            "sealed" | "seal" => Some(Self::Sealed),
            _ => None,
        }
    }
}

/// Hierarchical defaults (`@defaults`): omitted attributes inherit from here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrDefaults {
    pub lang: Option<String>,
    pub vis: Option<String>,
    pub err: Option<String>,
    pub async_rt: Option<String>,
    pub test: Option<String>,
    /// Unrecognized keys survive `fmt` / `heal` / `sync-ir` verbatim.
    pub extra: BTreeMap<String, String>,
}

impl IrDefaults {
    pub fn is_empty(&self) -> bool {
        self.lang.is_none()
            && self.vis.is_none()
            && self.err.is_none()
            && self.async_rt.is_none()
            && self.test.is_none()
            && self.extra.is_empty()
    }
    pub fn set(&mut self, key: &str, value: String) {
        match key {
            "lang" => self.lang = Some(value),
            "vis" => self.vis = Some(norm_vis(&value)),
            "err" => self.err = Some(value),
            "async_rt" => self.async_rt = Some(value),
            "test" => self.test = Some(value),
            other => {
                self.extra.insert(other.to_owned(), value);
            }
        }
    }
    pub fn entries(&self) -> Vec<(String, String)> {
        let mut v = Vec::new();
        let vis_enc = self.vis.as_ref().map(|v| enc_vis_word(v));
        for (k, val) in [
            ("lang", &self.lang),
            ("vis", &vis_enc),
            ("err", &self.err),
            ("async_rt", &self.async_rt),
            ("test", &self.test),
        ] {
            if let Some(x) = val {
                v.push((k.to_owned(), x.clone()));
            }
        }
        for (k, x) in &self.extra {
            v.push((k.clone(), x.clone()));
        }
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrPolicy {
    pub category: String,
    pub rule: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrInvariant {
    pub id: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrGlossary(pub BTreeMap<String, String>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrProfile {
    pub name: String,
    pub entries: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrTarget {
    pub name: String,
    pub entries: Vec<(String, String)>,
}

/// `@ext:<namespace>` slot: opaque, capped, preserved verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrExtSlot {
    pub namespace: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopologyEdge {
    Route {
        id: String,
        protocol: String,
        method: String,
        path: String,
        producer: String,
        producer_module: String,
        consumers: Vec<String>,
        external: bool,
    },
    Ffi {
        id: String,
        abi: String,
        py_signature: String,
        producer: String,
        producer_module: String,
        consumers: Vec<String>,
        external: bool,
    },
    Rpc {
        id: String,
        kind: String,
        schema_path: String,
        name: String,
        consumers: Vec<String>,
        external: bool,
    },
    Env {
        id: String,
        name: String,
        consumers: Vec<String>,
        external: bool,
    },
    Cli {
        id: String,
        name: String,
        handler_module: String,
        external: bool,
    },
    Secret {
        env_key: String,
        source_module: String,
        redacted_len: u32,
    },
}

/// Concurrency / effect flags rendered as `[async io err ...]` on the `@fn` line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectFlags {
    pub async_: bool,
    pub io: bool,
    pub err: bool,
    pub panic: bool,
    pub mut_: bool,
    pub unsafe_: bool,
    pub lock: bool,
    pub pure_: bool,
    pub const_: bool,
}

impl EffectFlags {
    pub const NAMES: [&'static str; 9] = [
        "async", "io", "err", "panic", "mut", "unsafe", "lock", "pure", "const",
    ];
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>) -> (Self, Vec<String>) {
        let mut f = Self::default();
        let mut unknown = Vec::new();
        for n in names {
            match n.trim().to_ascii_lowercase().as_str() {
                "async" => f.async_ = true,
                "io" => f.io = true,
                "err" => f.err = true,
                "panic" => f.panic = true,
                "mut" => f.mut_ = true,
                "unsafe" => f.unsafe_ = true,
                "lock" => f.lock = true,
                "pure" => f.pure_ = true,
                "const" => f.const_ = true,
                "" => {}
                other => unknown.push(other.to_owned()),
            }
        }
        (f, unknown)
    }
    pub fn names(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (on, n) in [
            (self.async_, "async"),
            (self.io, "io"),
            (self.err, "err"),
            (self.panic, "panic"),
            (self.mut_, "mut"),
            (self.unsafe_, "unsafe"),
            (self.lock, "lock"),
            (self.pure_, "pure"),
            (self.const_, "const"),
        ] {
            if on {
                v.push(n);
            }
        }
        v
    }
    pub fn is_empty(&self) -> bool {
        self.names().is_empty()
    }
}

/// Canonical (language-agnostic) signature: `(a: T, b: U) -> R`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonSig {
    /// Receiver in canonical form: `self`, `&self`, `&!self`.
    pub recv: Option<String>,
    pub params: Vec<(String, CanonicalType)>,
    pub ret: Option<CanonicalType>,
}

/// Sparse per-language overlay (`@bind(<lang>)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetBinding {
    pub lang: String,
    pub entries: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevFn {
    /// Qualified name inside its module (`slug`, `BuildCertificate::to_json`).
    pub name: String,
    /// Pinned stable id; absent when derivable from `(module path, qualified name)`.
    pub id: Option<UnitUid>,
    pub canon: Option<CanonSig>,
    /// Native signature override (shorthand for `@bind(<module lang>) sig:`).
    pub sig: Option<String>,
    pub flags: EffectFlags,
    pub vis: Option<String>,
    pub kind: Option<String>,
    pub container: Option<String>,
    pub attrs: Vec<String>,
    pub pre: Vec<String>,
    pub post: Vec<String>,
    pub errs: Vec<String>,
    pub muts: Vec<String>,
    pub uses: Vec<String>,
    pub calls: Vec<String>,
    pub inv: Vec<String>,
    pub do_: String,
    pub intent: Option<String>,
    pub binds: Vec<TargetBinding>,
    /// 1-based line in the source text (0 when synthesized); never emitted.
    #[serde(skip)]
    pub line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevVerbatim {
    pub name: String,
    pub id: Option<UnitUid>,
    pub reason: VerbatimReason,
    pub vis: Option<String>,
    pub kind: Option<String>,
    pub container: Option<String>,
    pub attrs: Vec<String>,
    pub sig: Option<String>,
    pub code: String,
    #[serde(skip)]
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevField {
    pub name: String,
    pub ty: String,
    pub default: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevType {
    pub name: String,
    pub vis: Option<String>,
    pub attrs: Vec<String>,
    pub doc: Option<String>,
    pub fields: Vec<DevField>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevVariant {
    pub name: String,
    pub payload: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevEnum {
    pub name: String,
    pub vis: Option<String>,
    pub attrs: Vec<String>,
    pub doc: Option<String>,
    pub variants: Vec<DevVariant>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevTrait {
    pub name: String,
    pub vis: Option<String>,
    pub attrs: Vec<String>,
    pub fns: Vec<DevFn>,
}

/// One item of a module: unit, declared type, or a literal text blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DevUnit {
    Fn(DevFn),
    Type(DevType),
    Enum(DevEnum),
    Trait(DevTrait),
    Verbatim(DevVerbatim),
    /// Verbatim type / const region of a module (`@types`).
    Types(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevContainer {
    pub id: String,
    pub shell: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevModule {
    pub path: String,
    /// Explicit language string; `None` inherits `@defaults`.
    pub lang: Option<String>,
    pub layer: u32,
    pub scc: String,
    /// `@mod <path> { overrides }`: `vis`, `target`, and any other default override.
    pub overrides: IrDefaults,
    pub target: Option<String>,
    pub imports: Vec<String>,
    /// Type region: `Types`, `Type`, `Enum`, `Trait` items.
    pub types: Vec<DevUnit>,
    pub containers: Vec<DevContainer>,
    /// `Fn` and `Verbatim` items.
    pub units: Vec<DevUnit>,
    pub tail: String,
    pub ext: Vec<IrExtSlot>,
    #[serde(skip)]
    pub line: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevFile {
    pub path: String,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevTestFile {
    pub path: String,
    /// `file` or `fragment`.
    pub kind: String,
    pub append_to: String,
    /// Inline content; `None` when the file lives in the oracle sidecar.
    pub content: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevGolden {
    pub test_id: String,
    pub input: String,
    pub expected: String,
}

/// `@oracle(locked)`: strictly immutable once locked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevOracle {
    pub build: Vec<String>,
    pub test: Vec<String>,
    pub sidecar_path: String,
    pub files: Vec<DevTestFile>,
    pub vectors: Vec<DevGolden>,
    pub baseline_passing: Vec<String>,
}

impl DevOracle {
    pub fn is_empty(&self) -> bool {
        self.build.is_empty()
            && self.test.is_empty()
            && self.sidecar_path.is_empty()
            && self.files.is_empty()
            && self.vectors.is_empty()
            && self.baseline_passing.is_empty()
    }
}

/// `@tests(draft)`: proposed tests an LLM or developer may add without touching the locked oracle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftTests {
    pub target: String,
    pub lang: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PatchOp {
    /// `@add <kind> <module>::<name> ...` with the full unit body.
    Add {
        kind: String,
        module: String,
        unit: DevUnit,
    },
    /// `@edit <kind> <module>::<name> ...`: present fields replace, absent fields stay.
    Edit {
        kind: String,
        module: String,
        name: String,
        fields: FnPatch,
    },
    Remove {
        kind: String,
        module: String,
        name: String,
    },
    Rename {
        kind: String,
        module: String,
        old: String,
        new: String,
    },
}

/// Partial `@fn` used by `@edit`: every `Some` / non-empty field replaces the unit's value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnPatch {
    pub canon: Option<CanonSig>,
    pub sig: Option<String>,
    pub flags: Option<EffectFlags>,
    pub vis: Option<String>,
    pub attrs: Option<Vec<String>>,
    pub pre: Option<Vec<String>>,
    pub post: Option<Vec<String>>,
    pub errs: Option<Vec<String>>,
    pub muts: Option<Vec<String>>,
    pub uses: Option<Vec<String>>,
    pub calls: Option<Vec<String>>,
    pub inv: Option<Vec<String>>,
    pub do_: Option<String>,
    pub intent: Option<String>,
    /// Replacement body for a `@verbatim` edit.
    pub code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchOverlay {
    pub intent: Option<String>,
    pub ops: Vec<PatchOp>,
}

/// The structured image of a `cbir.v2` document.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DevIrDocument {
    pub mode: BundleMode,
    pub primer: bool,
    pub repo: String,
    pub base_git_commit: String,
    pub defaults: IrDefaults,
    pub policies: Vec<IrPolicy>,
    pub glossary: IrGlossary,
    pub invariants: Vec<IrInvariant>,
    pub profiles: Vec<IrProfile>,
    pub targets: Vec<IrTarget>,
    pub ext: Vec<IrExtSlot>,
    pub topology: Vec<TopologyEdge>,
    pub manifests: Vec<DevFile>,
    pub schemas: Vec<DevFile>,
    pub oracle: DevOracle,
    pub assets: Vec<AssetEntry>,
    pub modules: Vec<DevModule>,
    pub drafts: Vec<DraftTests>,
    pub patches: Vec<PatchOverlay>,
}

impl DevIrDocument {
    pub fn module(&self, path: &str) -> Option<&DevModule> {
        self.modules.iter().find(|m| m.path == path)
    }
    pub fn module_mut(&mut self, path: &str) -> Option<&mut DevModule> {
        self.modules.iter_mut().find(|m| m.path == path)
    }
    /// Number of Fn / Verbatim units across all modules.
    pub fn unit_count(&self) -> usize {
        self.modules.iter().map(|m| m.units.len()).sum()
    }
}

impl DevUnit {
    pub fn name(&self) -> &str {
        match self {
            Self::Fn(f) => &f.name,
            Self::Type(t) => &t.name,
            Self::Enum(e) => &e.name,
            Self::Trait(t) => &t.name,
            Self::Verbatim(v) => &v.name,
            Self::Types(_) => "",
        }
    }
    /// Pinned uid for units that can carry one.
    pub fn pinned_id(&self) -> Option<&str> {
        match self {
            Self::Fn(f) => f.id.as_ref().map(|u| u.0.as_str()),
            Self::Verbatim(v) => v.id.as_ref().map(|u| u.0.as_str()),
            _ => None,
        }
    }
    pub fn kind_word(&self) -> &'static str {
        match self {
            Self::Fn(_) => "fn",
            Self::Type(_) => "type",
            Self::Enum(_) => "enum",
            Self::Trait(_) => "trait",
            Self::Verbatim(_) => "verbatim",
            Self::Types(_) => "types",
        }
    }
}

/// Visibility words meaning "private / no modifier".
pub fn norm_vis(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "none" | "\"\"" | "" => String::new(),
        _ => v.trim().to_owned(),
    }
}

/// Surface form of a visibility value (`""` is written as `none`).
pub fn enc_vis_word(v: &str) -> String {
    if v.is_empty() {
        "none".to_owned()
    } else {
        v.to_owned()
    }
}

impl DevUnit {
    /// Clone with source line numbers zeroed, so content comparisons ignore where a unit was written.
    pub fn without_lines(&self) -> DevUnit {
        let mut u = self.clone();
        match &mut u {
            DevUnit::Fn(f) => f.line = 0,
            DevUnit::Verbatim(v) => v.line = 0,
            _ => {}
        }
        u
    }
    /// Structural equality ignoring source positions.
    pub fn same_content(&self, other: &DevUnit) -> bool {
        self.without_lines() == other.without_lines()
    }
}
