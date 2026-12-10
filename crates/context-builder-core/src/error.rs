//! Builder error taxonomy and the process exit-code contract (0, 2, 3, 4, 5, 6, 7).

use thiserror::Error;

pub const EXIT_OK: i32 = 0;
pub const EXIT_DRIFT_OR_STALE: i32 = 2;
pub const EXIT_REFUSAL: i32 = 3;
pub const EXIT_VERIFICATION_FAILED: i32 = 4;
pub const EXIT_RUNTIME_IO: i32 = 5;
pub const EXIT_COST_CAP: i32 = 6;
pub const EXIT_INTERRUPTED: i32 = 7;

#[derive(Debug, Error)]
pub enum BuilderError {
    #[error("drift or stale input: {0}")]
    DriftOrStale(String),
    #[error("IR validation failed: {0}")]
    IrValidationFailed(String),
    #[error("undeclared dependency: {0}")]
    UndeclaredDependency(String),
    #[error("oracle/lock violation: {what}")]
    OracleOrLockViolation { what: String },
    #[error("outbound leak detected: {0}")]
    OutboundLeakDetected(String),
    #[error(
        "no supported sandbox backend is available; install a container runtime or pass --allow-host-exec"
    )]
    SandboxUnavailable,
    #[error("unsupported cross-language target: {0}")]
    UnsupportedCrossLangTarget(String),
    #[error("verification failed: {0}")]
    VerificationFailed(String),
    #[error("runtime/io error: {0}")]
    RuntimeIo(String),
    #[error("cost cap exceeded: spent ${spent:.4} of ${cap:.2}")]
    CostCapExceeded { spent: f64, cap: f64 },
    #[error("interrupted; checkpoint saved: {0}")]
    InterruptedCheckpointed(String),
}

impl BuilderError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::DriftOrStale(_) => EXIT_DRIFT_OR_STALE,
            Self::IrValidationFailed(_)
            | Self::UndeclaredDependency(_)
            | Self::OracleOrLockViolation { .. }
            | Self::OutboundLeakDetected(_)
            | Self::SandboxUnavailable
            | Self::UnsupportedCrossLangTarget(_) => EXIT_REFUSAL,
            Self::VerificationFailed(_) => EXIT_VERIFICATION_FAILED,
            Self::RuntimeIo(_) => EXIT_RUNTIME_IO,
            Self::CostCapExceeded { .. } => EXIT_COST_CAP,
            Self::InterruptedCheckpointed(_) => EXIT_INTERRUPTED,
        }
    }
}

pub type Result<T> = std::result::Result<T, BuilderError>;

impl From<std::io::Error> for BuilderError {
    fn from(e: std::io::Error) -> Self {
        Self::RuntimeIo(e.to_string())
    }
}

impl From<serde_json::Error> for BuilderError {
    fn from(e: serde_json::Error) -> Self {
        Self::RuntimeIo(format!("json: {e}"))
    }
}

impl From<context_bundler_core::error::ContextBundlerError> for BuilderError {
    fn from(e: context_bundler_core::error::ContextBundlerError) -> Self {
        use context_bundler_core::error::ContextBundlerError as E;
        match e {
            E::CostCapExceeded(m) => Self::CostCapExceeded {
                spent: 0.0,
                cap: m.parse().unwrap_or(0.0),
            },
            E::StaleManifest(m) => Self::DriftOrStale(m),
            E::FirewallRefusal(m) | E::InvalidConfig(m) | E::PathTraversal(m) => {
                Self::IrValidationFailed(m)
            }
            other => Self::RuntimeIo(other.to_string()),
        }
    }
}
