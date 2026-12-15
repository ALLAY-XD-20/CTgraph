//! Error types for the TIME-SWAP `.CTgraph` core engine.

use thiserror::Error;

/// Unified error enumeration for all `.CTgraph` cryptographic, container, rotation,
/// erasure-coding, and recovery operations.
#[derive(Debug, Error)]
pub enum CtgraphError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ZIP Slip or malformed archive path rejected: {0}")]
    UnsafeArchivePath(String),

    #[error("Malformed container structure: {0}")]
    MalformedContainer(String),

    #[error("Cryptographic operation failed: {0}")]
    CryptoError(String),

    #[error("Authentication tag verification failed: {0}")]
    AuthenticationFailed(String),

    #[error("Signature verification failed: {0}")]
    SignatureInvalid(String),

    #[error("Access denied: {0}")]
    AccessDenied(String),

    #[error("User authorization code rejected: {0}")]
    UserCodeRejected(String),

    #[error("Rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("Key version {0} not found or revoked")]
    KeyUnavailable(u32),

    #[error("Insufficient recovery redundancy: need {required} shards, found {available}")]
    InsufficientRedundancy { required: usize, available: usize },

    #[error("Integrity verification failed: {0}")]
    IntegrityFailed(String),

    #[error("Recovery destination conflict (refusing to overwrite existing file): {0}")]
    DestinationExists(String),

    #[error("Rotation transaction error: {0}")]
    RotationError(String),

    #[error("Anti-clone authenticity verification failed: {0}")]
    AuthenticityFailed(String),

    #[error("Rollback attack detected: {0}")]
    RollbackDetected(String),

    #[error("Container quarantined: {0}")]
    Quarantined(String),
}

pub type Result<T> = std::result::Result<T, CtgraphError>;
