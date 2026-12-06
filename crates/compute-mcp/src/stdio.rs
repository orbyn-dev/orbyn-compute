//! Newline-delimited JSON-RPC 2.0 `stdio` transport for `compute-mcp`.

use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::error::McpError;
use crate::protocol::JsonRpcNotification;
use crate::server::McpServer;

/// Serves MCP JSON-RPC requests and `notifications/progress` over any async `reader`/`writer`
/// (supporting both `stdin`/`stdout` and in-memory `tokio::io::duplex` streams in tests).
pub async fn serve_stdio<R, W>(
    mut reader: R,
    mut writer: W,
    server: Arc<McpServer>,
    mut notif_rx: mpsc::UnboundedReceiver<JsonRpcNotification>,
) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut line = String::new();
    loop {
        line.clear();
        tokio::select! {
            biased;
            Some(notif) = notif_rx.recv() => {
                write_json_line(&mut writer, &notif).await?;
            }
            read_res = reader.read_line(&mut line) => {
                let bytes_read = read_res?;
                if bytes_read == 0 {
                    // Drain any notifications queued by the final request before exiting.
                    while let Ok(notif) = notif_rx.try_recv() {
                        write_json_line(&mut writer, &notif).await?;
                    }
                    break;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(resp) = server.handle_json_line(trimmed).await {
                    while let Ok(notif) = notif_rx.try_recv() {
                        write_json_line(&mut writer, &notif).await?;
                    }
                    write_json_line(&mut writer, &resp).await?;
                }
            }
        }
    }
    Ok(())
}

/// Runs the `stdio` MCP server over process `stdin` and `stdout`.
pub async fn serve_process_stdio(
    backend: Arc<dyn crate::client::McpHubBackend>,
) -> Result<(), McpError> {
    let (tx, rx) = mpsc::unbounded_channel();
    let server = Arc::new(McpServer::with_notifier(backend, tx));
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_stdio(stdin, stdout, server, rx).await
}

/// Runs the `stdio` MCP server over process `stdin` and `stdout` using persistent `FileJobKeyStore` under `data_dir`.
pub async fn serve_process_stdio_with_data_dir(
    backend: Arc<dyn crate::client::McpHubBackend>,
    data_dir: impl AsRef<Path>,
) -> Result<(), McpError> {
    let (tx, rx) = mpsc::unbounded_channel();
    let server = Arc::new(McpServer::with_notifier(backend, tx).with_disk_key_store(data_dir));
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_stdio(stdin, stdout, server, rx).await
}

async fn write_json_line<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), McpError> {
    let mut encoded = serde_json::to_vec(value)?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}
