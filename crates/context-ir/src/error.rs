//! Error types for `context-ir`.

use thiserror::Error;

/// Canonicalization / hashing failure (RFC 8785 admission, serialization).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("canonicalization/crypto error: {0}")]
pub struct CryptoError(pub String);

pub type Result<T> = std::result::Result<T, CryptoError>;

/// Fatal `cbir.v1` document errors that are not line-addressable parse diagnostics.
#[derive(Debug, Error)]
pub enum CbirError {
    #[error("unsupported cbir schema version `{0}` (this build understands `cbir.v1`)")]
    UnsupportedSchemaVersion(String),
    #[error("bundle requires unrecognized feature `{0}`")]
    UnsupportedRequiredFeature(String),
    #[error("{count} cbir.v1 parse diagnostic(s); first: {first}")]
    ParseFailed { count: usize, first: String },
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}
