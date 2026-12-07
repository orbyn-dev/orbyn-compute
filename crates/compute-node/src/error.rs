//! Error types for `compute-node`. Error messages never include secrets or key material.

use compute_core::policy::PolicyError;
use compute_crypto::{CasIntegrityError, CryptoError};
use thiserror::Error;

/// Unified error type returned by `compute-node` operations.
#[derive(Debug, Error)]
pub enum NodeError {
    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),
    #[error("unsupported node policy schema version {0}; expected 1")]
    UnsupportedPolicyVersion(u32),
    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("CAS integrity error: {0}")]
    Cas(#[from] CasIntegrityError),
    #[error("invalid argument: {0}")]
    InvalidInput(String),
    #[error("I/O error ({context}): {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("TOML serialization error: {0}")]
    TomlEncode(#[from] toml::ser::Error),
    #[error("TOML parse error: {0}")]
    TomlDecode(#[from] toml::de::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP transport error: {0}")]
    Transport(String),
    #[error("server returned HTTP {status} ({code}): {message}")]
    Server {
        status: u16,
        code: String,
        message: String,
    },
    #[error("authentication failed: {0}")]
    Auth(String),
    /// A device approval step did not check out (keys, nonce, digits or signature). The
    /// approval is cancelled; nothing new is trusted.
    #[error("device approval check failed: {0}; start a new approval")]
    ApprovalMismatch(&'static str),
    #[error("not signed in; run `orbyn-compute login` first")]
    NotSignedIn,
    #[error("device role `{0}` cannot accept compute leases")]
    RoleDisallowsLease(&'static str),
    #[error("node is under disk pressure; refusing new work")]
    DiskPressure,
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("runner error: {0}")]
    Runner(String),
    #[error("service error: {0}")]
    Service(String),
}
