//! HTTP/API error mapping for `compute-hub`.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use compute_contracts::ApiError;
use compute_core::scheduler::AdmissionError;
use thiserror::Error;

/// Unified error type returned by Hub HTTP and store operations.
#[derive(Debug, Error)]
pub enum HubError {
    #[error("missing or invalid bearer token")]
    Unauthorized,
    #[error("device is pending approval and not trusted")]
    DeviceNotTrusted,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("forbidden: {0}")]
    ObjectForbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("authentication service is temporarily unavailable")]
    EngineUnavailable,
    #[error("client-role device cannot enable compute sharing")]
    ClientCannotShare,
    #[error("invalid request: {0}")]
    BadRequest(String),
    #[error("request body exceeds maximum allowed size")]
    PayloadTooLarge(&'static str),
    #[error("item not found")]
    NotFound,
    #[error("{0}")]
    Gone(&'static str),
    #[error("rate limit exceeded; retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("wake cooldown active; retry after {retry_after_secs}s")]
    WakeCooldown { retry_after_secs: u64 },
    #[error("node is currently offline")]
    NodeOffline,
    #[error("lease {got} superseded (active lease: {expected:?})")]
    LeaseSuperseded { expected: Option<u64>, got: u64 },
    #[error("CAS storage quota exceeded")]
    CasQuotaExceeded,
    #[error("invalid CAS digest")]
    InvalidDigest,
    #[error("admission error: {0}")]
    Admission(#[from] AdmissionError),
    #[error("queue full: {queued}/{max} queued jobs; retry after active work drains")]
    QueueFull {
        queued: u32,
        max: u32,
        retry_after_secs: u64,
    },
    #[error("database error")]
    Database(#[from] sqlx::Error),
    #[error("io error")]
    Io(#[from] std::io::Error),
    #[error("internal server error")]
    Internal(String),
}

impl IntoResponse for HubError {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthorized => api_error(
                StatusCode::UNAUTHORIZED,
                ApiError::new("unauthorized", "Missing or invalid authentication token."),
            ),
            Self::DeviceNotTrusted => api_error(
                StatusCode::FORBIDDEN,
                ApiError::new("device_not_trusted", "This device is not trusted yet."),
            ),
            Self::Forbidden(msg) => {
                api_error(StatusCode::FORBIDDEN, ApiError::new("shell_disabled", msg))
            }
            Self::ObjectForbidden(msg) => {
                api_error(StatusCode::FORBIDDEN, ApiError::new("forbidden", msg))
            }
            Self::Conflict(msg) => api_error(StatusCode::CONFLICT, ApiError::new("conflict", msg)),
            Self::EngineUnavailable => api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                ApiError::new(
                    "engine_unavailable",
                    "Authentication service is temporarily unavailable.",
                ),
            ),
            Self::ClientCannotShare => api_error(
                StatusCode::FORBIDDEN,
                ApiError::new(
                    "client_cannot_share",
                    "A client-role device cannot enable compute sharing.",
                ),
            ),
            Self::BadRequest(msg) => api_error(
                StatusCode::BAD_REQUEST,
                ApiError::new("invalid_request", msg),
            ),
            Self::PayloadTooLarge(msg) => api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                ApiError::new("payload_too_large", msg),
            ),
            Self::NotFound => api_error(
                StatusCode::NOT_FOUND,
                ApiError::new("not_found", "The requested resource was not found."),
            ),
            Self::Gone(msg) => api_error(
                StatusCode::GONE,
                ApiError::new("pairing_code_unavailable", msg),
            ),
            Self::RateLimited { retry_after_secs } => too_many_requests_with_retry(
                "rate_limited",
                format!("Too many pairing attempts; retry in {retry_after_secs}s."),
                retry_after_secs,
            ),
            Self::WakeCooldown { retry_after_secs } => too_many_requests_with_retry(
                "wake_cooldown",
                format!("Wake-on-LAN cooldown active; retry in {retry_after_secs}s."),
                retry_after_secs,
            ),
            Self::NodeOffline => api_error(
                StatusCode::CONFLICT,
                ApiError::new(
                    "node_offline",
                    "The target node is not currently connected.",
                ),
            ),
            Self::LeaseSuperseded { .. } => api_error(
                StatusCode::CONFLICT,
                ApiError::new(
                    "lease_superseded",
                    "The shard lease has expired or been reassigned.",
                ),
            ),
            Self::CasQuotaExceeded => api_error(
                StatusCode::INSUFFICIENT_STORAGE,
                ApiError::new("cas_quota_exceeded", "Hub CAS storage quota exceeded."),
            ),
            Self::InvalidDigest => api_error(
                StatusCode::BAD_REQUEST,
                ApiError::new(
                    "invalid_digest",
                    "CAS digest must be 64 lowercase hexadecimal characters.",
                ),
            ),
            Self::Admission(err) => {
                let status = match &err {
                    AdmissionError::MatchingNodesOffline { .. } => StatusCode::SERVICE_UNAVAILABLE,
                    AdmissionError::EmptyJob
                    | AdmissionError::InvalidDag(_)
                    | AdmissionError::NoCapableNode { .. } => StatusCode::BAD_REQUEST,
                };
                api_error(status, err.to_api_error())
            }
            Self::QueueFull {
                queued,
                max,
                retry_after_secs,
            } => too_many_requests_with_retry(
                "queue_full",
                format!("queue full: {queued}/{max} queued jobs; retry after active work drains"),
                retry_after_secs,
            ),
            Self::Database(err) => {
                tracing::error!(error = %err, "hub database error");
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", "Internal server error."),
                )
            }
            Self::Io(err) => {
                tracing::error!(error = %err, "hub storage io error");
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", "Internal server error."),
                )
            }
            Self::Internal(msg) => {
                tracing::error!(detail = %msg, "hub internal error");
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    ApiError::new("internal", "Internal server error."),
                )
            }
        }
    }
}

fn too_many_requests_with_retry(
    code: &'static str,
    message: String,
    retry_after_secs: u64,
) -> Response {
    let mut resp = api_error(StatusCode::TOO_MANY_REQUESTS, ApiError::new(code, message));
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

pub(crate) fn api_error(status: StatusCode, err: ApiError) -> Response {
    (status, Json(err)).into_response()
}
