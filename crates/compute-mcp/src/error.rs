//! Error types and JSON-RPC error code mapping for `compute-mcp`.

use compute_core::dag::DagError;
use compute_core::scheduler::AdmissionError;
use compute_crypto::{CasIntegrityError, CryptoError};
use compute_node::NodeError;
use thiserror::Error;

/// Errors raised during MCP dispatch, backend calls, crypto, or loopback transport validation.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("method not found: {0}")]
    MethodNotFound(String),
    #[error("non-loopback bind refused: {0}")]
    NonLoopbackBind(String),
    #[error("DAG error: {0}")]
    Dag(#[from] DagError),
    #[error("admission error: {0}")]
    Admission(#[from] AdmissionError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("CAS integrity error: {0}")]
    Cas(#[from] CasIntegrityError),
    #[error("node/hub error: {0}")]
    Node(#[from] NodeError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Internal(String),
}

impl McpError {
    /// Maps the error to a JSON-RPC 2.0 error code (`-32601`, `-32602`, or `-32603`).
    pub fn json_rpc_code(&self) -> i64 {
        match self {
            Self::MethodNotFound(_) => -32601,
            Self::InvalidParams(_)
            | Self::Dag(_)
            | Self::Admission(_)
            | Self::Cas(_)
            | Self::NonLoopbackBind(_) => -32602,
            Self::Node(NodeError::InvalidInput(_)) | Self::Node(NodeError::Cas(_)) => -32602,
            Self::Node(NodeError::Server { status, .. }) if (400..500).contains(status) => -32602,
            Self::Crypto(_) | Self::Node(_) | Self::Json(_) | Self::Io(_) | Self::Internal(_) => {
                -32603
            }
        }
    }
}
