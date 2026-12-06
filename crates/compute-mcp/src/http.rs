//! Strictly loopback-only HTTP Streamable JSON-RPC transport for `compute-mcp`.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::Value;

use crate::error::McpError;
use crate::protocol::{JsonRpcRequest, JsonRpcResponse};
use crate::server::McpServer;

const MAX_MCP_HTTP_BODY: usize = 1024 * 1024; // 1 MiB

/// Validates that `addr` binds strictly to a loopback IP literal (`127.0.0.1` or `[::1]`).
/// Refuses `0.0.0.0`, `::`, or any LAN/WAN address so an unauthenticated MCP server is never exposed.
pub fn validate_loopback_bind(addr: SocketAddr) -> Result<SocketAddr, McpError> {
    if !addr.ip().is_loopback() {
        return Err(McpError::NonLoopbackBind(format!(
            "MCP HTTP server must bind to a loopback IP (127.0.0.1 or [::1]), got {addr}"
        )));
    }
    Ok(addr)
}

/// Parses and validates a loopback `IP:port` socket address string.
pub fn parse_loopback_addr(raw: &str) -> Result<SocketAddr, McpError> {
    let addr: SocketAddr = raw.trim().parse().map_err(|_| {
        McpError::NonLoopbackBind(format!(
            "invalid socket address `{raw}` (expected 127.0.0.1:<port> or [::1]:<port>)"
        ))
    })?;
    validate_loopback_bind(addr)
}

/// Builds the Axum router serving `POST /mcp` (and `POST /`) and `GET /health`.
///
/// Enforces loopback DNS-rebinding & CSRF protections:
/// - Rejects missing or mismatched `Host` header against `expected_host` (`403 Forbidden`).
/// - Rejects any request carrying an `Origin` header (`403 Forbidden`).
/// - Requires `Content-Type: application/json` on JSON-RPC `POST` endpoints (`415 Unsupported Media Type`).
pub fn http_router(server: Arc<McpServer>, expected_host: SocketAddr) -> Router {
    let expected_host: Arc<str> = Arc::from(expected_host.to_string());
    Router::new()
        .route("/health", get(health))
        .route("/mcp", post(handle_rpc))
        .route("/", post(handle_rpc))
        .layer(DefaultBodyLimit::max(MAX_MCP_HTTP_BODY))
        .with_state(server)
        .layer(middleware::from_fn_with_state(
            expected_host,
            guard_loopback_headers,
        ))
}

async fn guard_loopback_headers(
    State(expected_host): State<Arc<str>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    if headers.contains_key(ORIGIN) {
        return (StatusCode::FORBIDDEN, "Origin header is not permitted").into_response();
    }
    let host_matches = headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h.eq_ignore_ascii_case(&expected_host));
    if !host_matches {
        return (StatusCode::FORBIDDEN, "Host header rejected").into_response();
    }
    next.run(req).await
}

async fn health() -> Json<Value> {
    Json(serde_json::json!({
        "status": "ok",
        "server": "orbyn-compute-mcp",
    }))
}

async fn handle_rpc(
    State(server): State<Arc<McpServer>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let content_type_ok = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|ct| ct.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"));
    if !content_type_ok {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        )
            .into_response();
    }
    let req: JsonRpcRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("Parse error: {err}"),
                )),
            )
                .into_response();
        }
    };
    match server.handle_request(req).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// Binds and serves the MCP HTTP server strictly on a validated loopback address.
pub async fn serve_http(bind: SocketAddr, server: Arc<McpServer>) -> Result<(), McpError> {
    let addr = validate_loopback_bind(bind)?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(address = %local_addr, "compute-mcp HTTP listening on loopback");
    axum::serve(listener, http_router(server, local_addr))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
