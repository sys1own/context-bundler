use thiserror::Error;

/// Deterministic process exit codes specified by `context-bundler` Part 2 §5.
pub const EXIT_OK: i32 = 0;
pub const EXIT_STALE_MANIFEST: i32 = 2;
pub const EXIT_FIREWALL_OR_CONFIG_REFUSAL: i32 = 3;
pub const EXIT_DEGRADED_GROUNDING: i32 = 4;
pub const EXIT_RUNTIME_OR_IO: i32 = 5;
pub const EXIT_COST_CAP: i32 = 6;

#[derive(Debug, Error)]
pub enum ContextBundlerError {
    #[error("path traversal blocked: {0}")]
    PathTraversal(String),

    #[error("security firewall refusal: {0}")]
    FirewallRefusal(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("stale context manifest: {0}")]
    StaleManifest(String),

    #[error("degraded grounding under --strict: {0}")]
    DegradedGrounding(String),

    #[error("canonicalization/crypto error: {0}")]
    Crypto(String),

    #[error("cache error: {0}")]
    Cache(String),

    #[error("LLM provider error: {0}")]
    Llm(String),

    #[error("git error: {0}")]
    Git(String),

    #[error("cost cap exceeded: {0}")]
    CostCapExceeded(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl ContextBundlerError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::StaleManifest(_) => EXIT_STALE_MANIFEST,
            Self::PathTraversal(_) | Self::FirewallRefusal(_) | Self::InvalidConfig(_) => {
                EXIT_FIREWALL_OR_CONFIG_REFUSAL
            }
            Self::DegradedGrounding(_) => EXIT_DEGRADED_GROUNDING,
            Self::CostCapExceeded(_) => EXIT_COST_CAP,
            Self::Crypto(_)
            | Self::Cache(_)
            | Self::Llm(_)
            | Self::Git(_)
            | Self::Io(_)
            | Self::Json(_) => EXIT_RUNTIME_OR_IO,
        }
    }
}

pub type Result<T> = std::result::Result<T, ContextBundlerError>;

impl From<context_ir::CryptoError> for ContextBundlerError {
    fn from(e: context_ir::CryptoError) -> Self {
        ContextBundlerError::Crypto(e.0)
    }
}
