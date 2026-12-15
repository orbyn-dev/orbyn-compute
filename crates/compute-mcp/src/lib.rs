//! Local Model Context Protocol (MCP) server for Orbyn Compute.

pub mod agent;
pub mod client;
pub mod error;
pub mod http;
pub mod protocol;
pub mod server;
pub mod stdio;
pub mod tools;

pub use client::{LiveHubBackend, McpHubBackend};
pub use error::McpError;
pub use http::{http_router, parse_loopback_addr, serve_http, validate_loopback_bind};
pub use protocol::{JsonRpcNotification, JsonRpcRequest, JsonRpcResponse};
pub use server::McpServer;
pub use stdio::{serve_process_stdio, serve_process_stdio_with_data_dir, serve_stdio};
pub use tools::{JobKeyStore, MAX_DECODED_LOG_BYTES, MAX_DECODED_LOG_LINES, TaskRegistry};

/// Ready-to-paste MCP client configuration snippet printed by `orbyn-compute mcp print-config`.
pub const MCP_CLIENT_CONFIG_JSON: &str =
    r#"{"mcpServers":{"orbyn-compute":{"command":"orbyn-compute","args":["mcp"]}}}"#;
