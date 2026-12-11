//! `cbir.v1` wire AST (spec §1.4).
//!
//! Additive extensions relative to the minimal spec schema (all `#[serde(default)]`, so older
//! readers of the minimal schema remain valid): `container` shells for methods, `tail_verbatim`,
//! inline oracle test file bodies (`OracleTestFileRef::content`) and verbatim signature metadata.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const CBIR_SCHEMA_V1: &str = "cbir.v1";
pub const CBIR_CERT_SCHEMA_V1: &str = "cbir.cert.v1";

/// Features this build understands inside `required_features = [...]`. Anything else fails closed.
pub const SUPPORTED_REQUIRED_FEATURES: &[&str] = &["containers", "inline_oracle", "tail_verbatim"];

// Domain-separated BLAKE3 tags. `0x01..=0x06` are frozen in `context-bundler-core`
// (see `jcs.rs`); `context-ir` owns `0x07..=0x0D`.
pub const DOMAIN_CBIR_UNIT_IFACE: u8 = 0x07;
pub const DOMAIN_CBIR_UNIT_BODY_SPEC: u8 = 0x08;
pub const DOMAIN_CBIR_MODULE_MERKLE: u8 = 0x09;
pub const DOMAIN_CBIR_CONTRACT_LEDGER: u8 = 0x0A;
pub const DOMAIN_CBIR_ORACLE_LOCK: u8 = 0x0B;
pub const DOMAIN_CBIR_BUNDLE_ROOT: u8 = 0x0C;
pub const DOMAIN_CBIR_DIAG_FINGERPRINT: u8 = 0x0D;

/// Persistent unit id. Format: `u_[0-9a-f]{10}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UnitUid(pub String);

impl UnitUid {
    pub fn is_well_formed(&self) -> bool {
        let s = self.0.as_str();
        s.len() == 12
            && s.starts_with("u_")
            && s[2..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

impl std::fmt::Display for UnitUid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CbirBundle {
    pub header: CbirHeader,
    pub manifests: Vec<CbirManifest>,
    pub schemas: Vec<CbirSchemaFile>,
    pub contracts: BoundaryContractLedger,
    pub oracle: VerificationOracle,
    pub assets: Vec<AssetEntry>,
    pub modules: Vec<CbirModule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CbirHeader {
    pub schema_version: String, // Must equal "cbir.v1"
    pub repo_name: String,
    pub layout: IrLayout,
    #[serde(default)]
    pub base_git_commit: String,
    #[serde(default)]
    pub oracle_lock_blake3: String,
    #[serde(default)]
    pub bundle_root_blake3: String,
    #[serde(default)]
    pub glossary: BTreeMap<String, String>,
    #[serde(default)]
    pub global_invariants: Vec<String>,
    #[serde(default)]
    pub required_features: Vec<String>,
}

impl Default for CbirHeader {
    fn default() -> Self {
        Self {
            schema_version: CBIR_SCHEMA_V1.to_owned(),
            repo_name: String::new(),
            layout: IrLayout::Single,
            base_git_commit: String::new(),
            oracle_lock_blake3: String::new(),
            bundle_root_blake3: String::new(),
            glossary: BTreeMap::new(),
            global_invariants: Vec::new(),
            required_features: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IrLayout {
    #[default]
    Single,
    Sharded,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CbirManifest {
    pub rel_path: String,
    pub kind: String, // "cargo", "pyproject", "package_json", "go_mod", "cmake", "ci", "docker", ...
    pub raw_text: String,
    pub content_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CbirSchemaFile {
    pub rel_path: String,
    pub kind: String, // "sql", "proto", "graphql", "openapi"
    pub raw_text: String,
    pub content_blake3: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryContractLedger {
    #[serde(default)]
    pub http_sse_ws: Vec<HttpContract>,
    #[serde(default)]
    pub ffi: Vec<FfiContract>,
    #[serde(default)]
    pub rpc_sql: Vec<SchemaContract>,
    #[serde(default)]
    pub env_vars: Vec<EnvContract>,
    #[serde(default)]
    pub cli_commands: Vec<CliContract>,
    #[serde(default)]
    pub redacted_secret_slots: Vec<RedactedSecretSlot>,
    #[serde(default)]
    pub ledger_blake3: String, // Tag 0x0A
}

impl BoundaryContractLedger {
    pub fn total(&self) -> usize {
        self.http_sse_ws.len()
            + self.ffi.len()
            + self.rpc_sql.len()
            + self.env_vars.len()
            + self.cli_commands.len()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpContract {
    pub id: String,
    pub protocol: String, // "http" | "sse" | "ws"
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub producer_uid: String,
    #[serde(default)]
    pub producer_module: String,
    #[serde(default)]
    pub consumer_modules: Vec<String>,
    #[serde(default)]
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FfiContract {
    pub id: String,
    #[serde(default)]
    pub producer_uid: String,
    #[serde(default)]
    pub producer_module: String,
    #[serde(default)]
    pub consumer_modules: Vec<String>,
    #[serde(default)]
    pub abi: String,
    #[serde(default)]
    pub py_signature: String,
    #[serde(default)]
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaContract {
    pub id: String,
    pub kind: String, // "sql" | "proto" | "graphql" | "openapi"
    pub schema_path: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub consumer_modules: Vec<String>,
    #[serde(default)]
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvContract {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub consumer_modules: Vec<String>,
    #[serde(default)]
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliContract {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub handler_module: String,
    #[serde(default)]
    pub external: bool,
}

/// A secret literal scrubbed by the firewall, recorded without secret material.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactedSecretSlot {
    pub env_key: String,
    pub source_module: String,
    #[serde(default)]
    pub redacted_len: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationOracle {
    #[serde(default)]
    pub build_commands: Vec<String>,
    #[serde(default)]
    pub test_commands: Vec<String>,
    #[serde(default)]
    pub oracle_sidecar_path: String, // "" if all tests are inline
    #[serde(default)]
    pub oracle_lock_blake3: String, // Tag 0x0B
    #[serde(default)]
    pub test_files: Vec<OracleTestFileRef>,
    #[serde(default)]
    pub golden_vectors: Vec<GoldenVector>,
    #[serde(default)]
    pub baseline_passing_tests: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OracleTestFileRef {
    pub rel_path: String,
    pub blake3: String, // Tag 0x01 over the raw test text
    #[serde(default)]
    pub bytes: u64,
    /// `"file"` (own file) or `"fragment"` (appended verbatim to `append_to`, e.g. `#[cfg(test)] mod`).
    #[serde(default = "default_test_kind")]
    pub kind: String,
    #[serde(default)]
    pub append_to: String,
    /// Inline body (populated from a `@@testfile` block; empty when stored in the sidecar).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content: String,
}

fn default_test_kind() -> String {
    "file".to_owned()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoldenVector {
    pub test_id: String,
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub expected: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetEntry {
    pub rel_path: String,
    pub kind: String, // "lockfile" | "binary" | "static_asset" | "vendored"
    pub blake3: String,
    pub bytes: u64,
    pub source_ref: String, // "cbir-base" | "git"
}

/// A non-function container (Rust `impl`, Python/TS/C++ `class`) whose member functions are units.
/// `shell` is the exact container source with its member functions removed and replaced by a single
/// [`MEMBERS_MARKER`] line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerShell {
    pub id: String,
    pub shell: String,
}

pub const MEMBERS_MARKER: &str = "@@cbir-members@@";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CbirModule {
    pub rel_path: String,
    pub language: String,
    pub kahn_layer: u32,
    pub scc_id: String, // "none" or "scc_<n>"
    #[serde(default)]
    pub imports: Vec<String>,
    #[serde(default)]
    pub types_verbatim: String,
    #[serde(default)]
    pub tail_verbatim: String,
    #[serde(default)]
    pub containers: Vec<ContainerShell>,
    #[serde(default)]
    pub units: Vec<CbirUnitItem>,
    #[serde(default)]
    pub module_merkle_blake3: String, // Tag 0x09
}

impl CbirModule {
    pub fn unit_uids(&self) -> impl Iterator<Item = &UnitUid> {
        self.units.iter().map(|u| u.uid())
    }
    pub fn find_unit(&self, uid: &UnitUid) -> Option<&CbirUnitItem> {
        self.units.iter().find(|u| u.uid() == uid)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "item_kind", rename_all = "snake_case")]
pub enum CbirUnitItem {
    Blu(BehavioralLogicUnit),
    Verbatim(VerbatimBlock),
}

impl CbirUnitItem {
    pub fn uid(&self) -> &UnitUid {
        match self {
            Self::Blu(b) => &b.uid,
            Self::Verbatim(v) => &v.uid,
        }
    }
    pub fn symbol(&self) -> &str {
        match self {
            Self::Blu(b) => &b.symbol,
            Self::Verbatim(v) => &v.symbol,
        }
    }
    pub fn container(&self) -> &str {
        match self {
            Self::Blu(b) => &b.container,
            Self::Verbatim(v) => &v.container,
        }
    }
    pub fn iface_hash(&self) -> &str {
        match self {
            Self::Blu(b) => &b.iface_hash,
            Self::Verbatim(v) => &v.iface_hash,
        }
    }
    pub fn signature(&self) -> &str {
        match self {
            Self::Blu(b) => &b.signature,
            Self::Verbatim(v) => &v.signature,
        }
    }
    pub fn kind(&self) -> &str {
        match self {
            Self::Blu(b) => &b.kind,
            Self::Verbatim(v) => &v.kind,
        }
    }
    pub fn visibility(&self) -> &str {
        match self {
            Self::Blu(b) => &b.visibility,
            Self::Verbatim(v) => &v.visibility,
        }
    }
    pub fn attrs(&self) -> &[String] {
        match self {
            Self::Blu(b) => &b.attrs,
            Self::Verbatim(v) => &v.attrs,
        }
    }
    pub fn is_verbatim(&self) -> bool {
        matches!(self, Self::Verbatim(_))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehavioralLogicUnit {
    pub uid: UnitUid,
    pub symbol: String,
    pub visibility: String,
    pub kind: String,
    #[serde(default)]
    pub container: String,
    #[serde(default)]
    pub attrs: Vec<String>,
    pub signature: String,
    #[serde(default)]
    pub preconditions: Vec<String>,
    #[serde(default)]
    pub postconditions: Vec<String>,
    #[serde(default)]
    pub errors_panics: Vec<String>,
    #[serde(default)]
    pub state_mutations: Vec<String>,
    #[serde(default)]
    pub constants_used: Vec<String>,
    #[serde(default)]
    pub calls: Vec<UnitUid>,
    #[serde(default)]
    pub invariants: Vec<String>,
    #[serde(default)]
    pub logic: String,
    #[serde(default)]
    pub iface_hash: String, // Tag 0x07
    #[serde(default)]
    pub body_spec_hash: String, // Tag 0x08
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerbatimBlock {
    pub uid: UnitUid,
    pub symbol: String,
    pub reason: VerbatimReason,
    pub raw_code: String,
    #[serde(default)]
    pub container: String,
    #[serde(default)]
    pub visibility: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub attrs: Vec<String>,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub iface_hash: String, // Tag 0x07
    #[serde(default)]
    pub body_blake3: String, // Tag 0x08 over normalized raw_code
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerbatimReason {
    UnsafeCode,
    SimdOrAsm,
    CryptoKernel,
    NumericalKernel,
    ComplexRegex,
    TrivialShortBody,
    PragmaPinned,
    EncoderSelfCheckFallback,
}

impl VerbatimReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeCode => "unsafe_code",
            Self::SimdOrAsm => "simd_or_asm",
            Self::CryptoKernel => "crypto_kernel",
            Self::NumericalKernel => "numerical_kernel",
            Self::ComplexRegex => "complex_regex",
            Self::TrivialShortBody => "trivial_short_body",
            Self::PragmaPinned => "pragma_pinned",
            Self::EncoderSelfCheckFallback => "encoder_self_check_fallback",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "unsafe_code" => Self::UnsafeCode,
            "simd_or_asm" => Self::SimdOrAsm,
            "crypto_kernel" => Self::CryptoKernel,
            "numerical_kernel" => Self::NumericalKernel,
            "complex_regex" => Self::ComplexRegex,
            "trivial_short_body" => Self::TrivialShortBody,
            "pragma_pinned" => Self::PragmaPinned,
            "encoder_self_check_fallback" => Self::EncoderSelfCheckFallback,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbirParseDiagnostic {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub code: String,
    pub message: String,
    pub hint: String,
}

impl std::fmt::Display for CbirParseDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}: {}: {} (hint: {})",
            self.file, self.line, self.column, self.code, self.message, self.hint
        )
    }
}

/// Maximum diagnostics collected in a single parser pass.
pub const MAX_PARSE_DIAGNOSTICS: usize = 32;

/// Import entries that are real dependency statements. Module-header comments (`//!` inner docs) are stored
/// next to imports so they stay byte-exact at the top of the file, but they carry no dependency information.
pub fn dependency_imports(imports: &[String]) -> impl Iterator<Item = &String> {
    imports.iter().filter(|i| {
        let t = i.trim_start();
        !(t.starts_with("//") || t.starts_with("/*"))
    })
}
