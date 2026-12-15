//! WebSocket node hub (`GET /v1/nodes/ws`), connection registry, challenge/proof
//! handshake, 30s ping / 90s idle drop, and 30s session re-check with 120s outage grace.

use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use compute_contracts::{
    ActiveLeaseRef, ApiError, ClientShellMessage, DeviceRole, HubShellMessage, NodeClientMessage,
    NodeConnectChallenge, NodeConnectProof, NodeServerMessage, NodeStatus,
};
use compute_crypto::verify_scoped_worker_cert;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::HubState;
use crate::auth::{AuthUser, DeviceState, VerifyError, extract_bearer, is_web_grant};
use crate::db;
use crate::error::HubError;

const MAX_WS_FRAME_BYTES: usize = 64 * 1024;
const MAX_WS_PER_ACCOUNT: usize = 128;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_PROOF_MAX_SKEW_SECS: i64 = 300;
const OUTBOUND_CHANNEL_CAP: usize = 256;
const SHELL_RELAY_CHANNEL_CAP: usize = 128;
const MAX_SHELL_SESSIONS_PER_ACCOUNT: usize = 16;

#[derive(Clone)]
struct ShellRelayEntry {
    account_id: String,
    target_device_id: String,
    tx: mpsc::Sender<HubShellMessage>,
}

#[derive(Clone)]
struct LiveEntry {
    conn_id: u64,
    account_id: String,
    tx: mpsc::Sender<NodeServerMessage>,
    disconnect_tx: watch::Sender<bool>,
}

/// In-memory registry of live WebSocket connections keyed by `device_id`,
/// enforcing the 128-connections-per-account cap.
#[derive(Default)]
pub struct LiveNodes {
    next_conn_id: AtomicU64,
    by_device: RwLock<HashMap<String, LiveEntry>>,
    shell_sessions: RwLock<HashMap<String, ShellRelayEntry>>,
}

impl LiveNodes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a live connection for `(account_id, device_id)` or returns an error if the
    /// account already holds 128 distinct live connections.
    pub fn register(
        &self,
        account_id: &str,
        device_id: &str,
    ) -> Result<
        (
            u64,
            mpsc::Receiver<NodeServerMessage>,
            watch::Receiver<bool>,
        ),
        &'static str,
    > {
        let mut guard = self
            .by_device
            .write()
            .map_err(|_| "live node registry lock poisoned")?;
        if !guard.contains_key(device_id) {
            let acct_count = guard
                .values()
                .filter(|entry| entry.account_id == account_id)
                .count();
            if acct_count >= MAX_WS_PER_ACCOUNT {
                return Err("account exceeded 128 concurrent WebSocket connections");
            }
        }
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::channel(OUTBOUND_CHANNEL_CAP);
        let (disconnect_tx, disconnect_rx) = watch::channel(false);
        if let Some(prev) = guard.insert(
            device_id.to_owned(),
            LiveEntry {
                conn_id,
                account_id: account_id.to_owned(),
                tx,
                disconnect_tx,
            },
        ) {
            let _ = prev.disconnect_tx.send(true);
        }
        Ok((conn_id, rx, disconnect_rx))
    }

    /// Forces an active WebSocket for `device_id` (e.g. a revoked scoped worker) to disconnect.
    pub fn disconnect(&self, device_id: &str) -> bool {
        let sender = {
            let Ok(guard) = self.by_device.read() else {
                return false;
            };
            guard.get(device_id).map(|e| e.disconnect_tx.clone())
        };
        match sender {
            Some(tx) => tx.send(true).is_ok(),
            None => false,
        }
    }

    /// Removes the connection only if `conn_id` still matches the active registration.
    pub fn unregister(&self, device_id: &str, conn_id: u64) -> bool {
        let Ok(mut guard) = self.by_device.write() else {
            return false;
        };
        if guard.get(device_id).is_some_and(|e| e.conn_id == conn_id) {
            guard.remove(device_id);
            true
        } else {
            false
        }
    }

    /// Returns the set of currently connected `device_id`s.
    pub fn connected_device_ids(&self) -> HashSet<String> {
        let Ok(guard) = self.by_device.read() else {
            return HashSet::new();
        };
        guard.keys().cloned().collect()
    }

    /// Sends a [`NodeServerMessage`] to `device_id` if currently connected.
    pub fn send_to(&self, device_id: &str, msg: NodeServerMessage) -> bool {
        let sender = {
            let Ok(guard) = self.by_device.read() else {
                return false;
            };
            guard.get(device_id).map(|e| e.tx.clone())
        };
        match sender {
            Some(tx) => tx.try_send(msg).is_ok(),
            None => false,
        }
    }

    /// Relays a [`NodeServerMessage`] to all currently connected nodes of `account_id`
    /// excluding `exclude_device_id`, returning the count of peers notified.
    pub fn relay_to_account_peers(
        &self,
        account_id: &str,
        exclude_device_id: &str,
        msg: NodeServerMessage,
    ) -> u32 {
        let senders: Vec<mpsc::Sender<NodeServerMessage>> = {
            let Ok(guard) = self.by_device.read() else {
                return 0;
            };
            guard
                .iter()
                .filter(|(id, entry)| entry.account_id == account_id && *id != exclude_device_id)
                .map(|(_, entry)| entry.tx.clone())
                .collect()
        };
        let mut relayed = 0u32;
        for tx in senders {
            if tx.try_send(msg.clone()).is_ok() {
                relayed = relayed.saturating_add(1);
            }
        }
        relayed
    }

    /// Returns `true` if `device_id` is currently connected and belongs to `account_id`.
    pub fn is_connected_for_account(&self, account_id: &str, device_id: &str) -> bool {
        let Ok(guard) = self.by_device.read() else {
            return false;
        };
        guard
            .get(device_id)
            .is_some_and(|e| e.account_id == account_id)
    }

    /// Registers an E2E shell relay channel between a client WS and `target_device_id`.
    pub fn register_shell_session(
        &self,
        account_id: &str,
        target_device_id: &str,
    ) -> Result<(String, mpsc::Receiver<HubShellMessage>), &'static str> {
        let mut guard = self
            .shell_sessions
            .write()
            .map_err(|_| "shell session registry lock poisoned")?;
        let acct_count = guard
            .values()
            .filter(|entry| entry.account_id == account_id)
            .count();
        if acct_count >= MAX_SHELL_SESSIONS_PER_ACCOUNT {
            return Err("too many active shell sessions on this account");
        }
        let session_id = format!("sh_{}", Uuid::new_v4().simple());
        let (tx, rx) = mpsc::channel(SHELL_RELAY_CHANNEL_CAP);
        guard.insert(
            session_id.clone(),
            ShellRelayEntry {
                account_id: account_id.to_owned(),
                target_device_id: target_device_id.to_owned(),
                tx,
            },
        );
        Ok((session_id, rx))
    }

    /// Removes a shell relay session unconditionally.
    pub fn unregister_shell_session(&self, session_id: &str) {
        if let Ok(mut guard) = self.shell_sessions.write() {
            guard.remove(session_id);
        }
    }

    /// Forwards a node's [`HubShellMessage`] to the matching client WS only if `from_device_id`
    /// owns that shell session.
    pub fn forward_shell_to_client(
        &self,
        from_device_id: &str,
        session_id: &str,
        msg: HubShellMessage,
    ) {
        let is_closed = matches!(msg, HubShellMessage::Closed { .. });
        let sender = if is_closed {
            self.shell_sessions.write().ok().and_then(|mut guard| {
                if guard
                    .get(session_id)
                    .is_some_and(|e| e.target_device_id == from_device_id)
                {
                    guard.remove(session_id).map(|e| e.tx)
                } else {
                    None
                }
            })
        } else {
            self.shell_sessions.read().ok().and_then(|guard| {
                guard
                    .get(session_id)
                    .filter(|e| e.target_device_id == from_device_id)
                    .map(|e| e.tx.clone())
            })
        };
        if let Some(tx) = sender {
            let _ = tx.try_send(msg);
        }
    }

    /// Notifies and removes any active shell relay sessions attached to `device_id` on disconnect.
    pub fn close_shells_for_node(&self, device_id: &str) {
        let orphaned: Vec<(String, mpsc::Sender<HubShellMessage>)> = {
            let Ok(mut guard) = self.shell_sessions.write() else {
                return;
            };
            let ids: Vec<String> = guard
                .iter()
                .filter(|(_, entry)| entry.target_device_id == device_id)
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| guard.remove(&id).map(|entry| (id, entry.tx)))
                .collect()
        };
        for (session_id, tx) in orphaned {
            let _ = tx.try_send(HubShellMessage::Closed {
                session_id,
                exit_code: None,
                reason: Some("target node disconnected".to_owned()),
            });
        }
    }

    /// Pushes `CancelShard` to every affected live node.
    pub fn send_cancellations(&self, targets: &[db::ActiveCancelTarget]) {
        for t in targets {
            let _ = self.send_to(
                &t.device_id,
                NodeServerMessage::CancelShard {
                    job_id: t.job_id.clone(),
                    shard_id: t.shard_id.clone(),
                    lease_id: t.lease_id,
                },
            );
        }
    }
}

pub(crate) async fn ws_upgrade(
    State(state): State<HubState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, HubError> {
    let upgrade_bearer = extract_bearer(&headers).map(str::to_owned);
    if upgrade_bearer.as_deref().is_some_and(is_web_grant) {
        return Err(HubError::Unauthorized);
    }
    Ok(ws
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, state, upgrade_bearer)))
}

/// Client-facing WebSocket relay for opt-in E2E-encrypted interactive remote shells.
pub(crate) async fn shell_ws_upgrade(
    State(state): State<HubState>,
    AuthUser(session): AuthUser,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    ws: WebSocketUpgrade,
) -> Result<Response, HubError> {
    let upgrade_bearer = extract_bearer(&headers)
        .map(str::to_owned)
        .ok_or(HubError::Unauthorized)?;
    let node = db::get_account_node(&state.pool, &session.account_id, &device_id)
        .await?
        .ok_or(HubError::NotFound)?;
    if !state
        .live_nodes
        .is_connected_for_account(&session.account_id, &device_id)
    {
        return Err(HubError::NotFound);
    }
    if !node.capabilities.allow_shell {
        return Err(HubError::Forbidden(
            "Remote shell is disabled by the target node's local hard ceiling.".into(),
        ));
    }
    if node.status != NodeStatus::Ready
        || !node.budget.sharing_enabled
        || node.capabilities.in_quiet_hours
    {
        return Err(HubError::Forbidden(
            "Remote shell requires the target node to be online, actively sharing, and outside quiet hours."
                .into(),
        ));
    }

    Ok(ws
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_shell_proxy(
                socket,
                state,
                upgrade_bearer,
                session.account_id,
                session.device_id,
                device_id,
            )
        }))
}

async fn send_client_shell_msg(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &HubShellMessage,
) -> Result<(), ()> {
    let json = serde_json::to_string(msg).map_err(|_| ())?;
    sink.send(Message::Text(json.into())).await.map_err(|_| ())
}

async fn handle_shell_proxy(
    socket: WebSocket,
    state: HubState,
    upgrade_bearer: String,
    account_id: String,
    requester_device_id: String,
    target_device_id: String,
) {
    let (mut sink, mut stream) = socket.split();

    let (session_id, mut node_rx) = match state
        .live_nodes
        .register_shell_session(&account_id, &target_device_id)
    {
        Ok(pair) => pair,
        Err(reason) => {
            let _ = send_client_shell_msg(
                &mut sink,
                &HubShellMessage::Error {
                    error: ApiError::new("too_many_shell_sessions", reason),
                },
            )
            .await;
            return;
        }
    };

    // 1. Expect initial ClientShellMessage::Open within handshake timeout.
    let (client_pub_b64, image, signed_at_unix, client_signature_b64) =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                match serde_json::from_str::<ClientShellMessage>(&txt) {
                    Ok(ClientShellMessage::Open {
                        client_ephemeral_x25519_pub_b64,
                        image,
                        signed_at_unix,
                        client_signature_b64,
                    }) => (
                        client_ephemeral_x25519_pub_b64,
                        image,
                        signed_at_unix,
                        client_signature_b64,
                    ),
                    Ok(_) | Err(_) => {
                        let _ = send_client_shell_msg(
                            &mut sink,
                            &HubShellMessage::Error {
                                error: ApiError::new(
                                    "invalid_message",
                                    "First client shell message must be Open.",
                                ),
                            },
                        )
                        .await;
                        state.live_nodes.unregister_shell_session(&session_id);
                        return;
                    }
                }
            }
            _ => {
                state.live_nodes.unregister_shell_session(&session_id);
                return;
            }
        };

    // 2. Forward opaque encrypted + signed open request to target node.
    if !state.live_nodes.send_to(
        &target_device_id,
        NodeServerMessage::ShellOpen {
            session_id: session_id.clone(),
            account_id,
            requester_device_id,
            client_ephemeral_x25519_pub_b64: client_pub_b64,
            image,
            signed_at_unix,
            client_signature_b64,
        },
    ) {
        let _ = send_client_shell_msg(
            &mut sink,
            &HubShellMessage::Closed {
                session_id: session_id.clone(),
                exit_code: None,
                reason: Some("target node is offline".to_owned()),
            },
        )
        .await;
        state.live_nodes.unregister_shell_session(&session_id);
        return;
    }

    // 3. Bidirectional opaque relay loop with handshake deadline, idle WS liveness,
    // and periodic caller session revocation re-checks.
    let mut ready_received = false;
    let ready_deadline = tokio::time::sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(ready_deadline);

    let mut last_rx = Instant::now();
    let mut transient_outage_since: Option<Instant> = None;
    let mut ping_interval = tokio::time::interval(state.config.ws_ping_interval());
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;

    let mut recheck_interval = tokio::time::interval(state.config.session_recheck_interval());
    recheck_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    recheck_interval.tick().await;

    let mut notify_node_close = true;
    loop {
        tokio::select! {
            _ = &mut ready_deadline, if !ready_received => {
                let _ = send_client_shell_msg(
                    &mut sink,
                    &HubShellMessage::Closed {
                        session_id: session_id.clone(),
                        exit_code: None,
                        reason: Some("shell handshake timed out".to_owned()),
                    },
                )
                .await;
                break;
            }
            from_node = node_rx.recv() => {
                let Some(msg) = from_node else {
                    break;
                };
                if matches!(msg, HubShellMessage::Ready { .. }) {
                    ready_received = true;
                }
                let is_closed = matches!(msg, HubShellMessage::Closed { .. });
                if send_client_shell_msg(&mut sink, &msg).await.is_err() {
                    break;
                }
                if is_closed {
                    notify_node_close = false;
                    break;
                }
            }
            inbound = stream.next() => {
                match inbound {
                    Some(Ok(Message::Text(txt))) => {
                        last_rx = Instant::now();
                        match serde_json::from_str::<ClientShellMessage>(&txt) {
                            Ok(ClientShellMessage::Input { seq, ciphertext_b64 }) => {
                                if !state.live_nodes.send_to(
                                    &target_device_id,
                                    NodeServerMessage::ShellInput {
                                        session_id: session_id.clone(),
                                        seq,
                                        ciphertext_b64,
                                    },
                                ) {
                                    let _ = send_client_shell_msg(
                                        &mut sink,
                                        &HubShellMessage::Closed {
                                            session_id: session_id.clone(),
                                            exit_code: None,
                                            reason: Some("target node disconnected".to_owned()),
                                        },
                                    )
                                    .await;
                                    notify_node_close = false;
                                    break;
                                }
                            }
                            Ok(ClientShellMessage::Close) => {
                                break;
                            }
                            Ok(ClientShellMessage::Open { .. }) | Err(_) => {
                                let _ = send_client_shell_msg(
                                    &mut sink,
                                    &HubShellMessage::Error {
                                        error: ApiError::new(
                                            "invalid_message",
                                            "Unexpected client shell frame.",
                                        ),
                                    },
                                )
                                .await;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_rx = Instant::now();
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_rx = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(Message::Binary(_))) => {
                        let _ = send_client_shell_msg(
                            &mut sink,
                            &HubShellMessage::Error {
                                error: ApiError::new(
                                    "invalid_message",
                                    "Binary WS frames are not supported.",
                                ),
                            },
                        )
                        .await;
                    }
                }
            }
            _ = ping_interval.tick() => {
                if last_rx.elapsed() >= state.config.ws_idle_timeout() {
                    let _ = send_client_shell_msg(
                        &mut sink,
                        &HubShellMessage::Closed {
                            session_id: session_id.clone(),
                            exit_code: None,
                            reason: Some("shell session idle timeout".to_owned()),
                        },
                    )
                    .await;
                    let _ = sink
                        .send(Message::Close(Some(CloseFrame {
                            code: 1001,
                            reason: "idle timeout".into(),
                        })))
                        .await;
                    break;
                }
                if sink.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = recheck_interval.tick() => {
                match state.verifier.check_session(&upgrade_bearer).await {
                    Ok(checked) if checked.device_state == DeviceState::Trusted => {
                        transient_outage_since = None;
                    }
                    Ok(_) | Err(VerifyError::Unauthorized) => {
                        let _ = send_client_shell_msg(
                            &mut sink,
                            &HubShellMessage::Error {
                                error: ApiError::new(
                                    "unauthorized",
                                    "Caller session revoked or no longer trusted.",
                                ),
                            },
                        )
                        .await;
                        let _ = sink
                            .send(Message::Close(Some(CloseFrame {
                                code: 1008,
                                reason: "unauthorized".into(),
                            })))
                            .await;
                        break;
                    }
                    Err(VerifyError::TransientUnavailable(_)) => {
                        let started = transient_outage_since.get_or_insert_with(Instant::now);
                        if started.elapsed() >= state.config.engine_outage_grace() {
                            let _ = send_client_shell_msg(
                                &mut sink,
                                &HubShellMessage::Error {
                                    error: ApiError::new(
                                        "engine_unavailable",
                                        "Authentication service unreachable past grace window.",
                                    ),
                                },
                            )
                            .await;
                            let _ = sink
                                .send(Message::Close(Some(CloseFrame {
                                    code: 1013,
                                    reason: "engine_unavailable".into(),
                                })))
                                .await;
                            break;
                        }
                    }
                }
            }
        }
    }

    if notify_node_close {
        let _ = state.live_nodes.send_to(
            &target_device_id,
            NodeServerMessage::ShellClose {
                session_id: session_id.clone(),
            },
        );
    }
    state.live_nodes.unregister_shell_session(&session_id);
}

async fn send_msg(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &NodeServerMessage,
) -> Result<(), ()> {
    let json = serde_json::to_string(msg).map_err(|_| ())?;
    sink.send(Message::Text(json.into())).await.map_err(|_| ())
}

async fn close_with_error(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    code: u16,
    err_code: &str,
    message: &str,
) {
    let _ = send_msg(
        sink,
        &NodeServerMessage::Error {
            error: ApiError::new(err_code, message),
        },
    )
    .await;
    let _ = sink
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: message.to_owned().into(),
        })))
        .await;
}

async fn handle_socket(socket: WebSocket, state: HubState, upgrade_bearer: Option<String>) {
    let (mut sink, mut stream) = socket.split();

    let mut nonce = [0u8; 32];
    if getrandom::fill(&mut nonce).is_err() {
        close_with_error(&mut sink, 1011, "internal", "Random source unavailable.").await;
        return;
    }
    let now_unix = Utc::now().timestamp();
    let challenge = NodeConnectChallenge {
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
        issued_at_unix: now_unix,
        expires_at_unix: now_unix + 60,
    };
    if send_msg(
        &mut sink,
        &NodeServerMessage::Challenge {
            challenge: challenge.clone(),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let proof = match receive_auth_proof(&mut sink, &mut stream).await {
        Some(p) => p,
        None => return,
    };

    enum WsAuthKind {
        Bearer(String),
        Scoped,
    }

    let (auth_account_id, auth_device_id, auth_kind) = if let Some(cert) = &proof.scoped_cert {
        if proof
            .bearer_token
            .as_ref()
            .is_some_and(|t| !t.trim().is_empty())
            || upgrade_bearer.is_some()
        {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Scoped worker handshake cannot combine bearer token and scoped_cert.",
            )
            .await;
            return;
        }
        if proof.role != DeviceRole::Node {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Scoped workers must connect strictly with role=node.",
            )
            .await;
            return;
        }
        if cert.account_id != proof.account_id || cert.worker_device_id != proof.device_id {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Proof identity does not match scoped worker certificate.",
            )
            .await;
            return;
        }
        let row = match db::get_active_scoped_worker(
            &state.pool,
            &cert.worker_device_id,
            &cert.account_id,
        )
        .await
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                close_with_error(
                    &mut sink,
                    1008,
                    "unauthorized",
                    "Scoped worker certificate is unknown, expired, or revoked.",
                )
                .await;
                return;
            }
            Err(err) => {
                tracing::error!(error = %err, "failed checking scoped worker");
                close_with_error(
                    &mut sink,
                    1011,
                    "internal",
                    "Failed to verify scoped worker.",
                )
                .await;
                return;
            }
        };
        if cert != &row.cert || cert.worker_signing_key_b64 != row.worker_signing_key_b64 {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Scoped worker certificate mismatch.",
            )
            .await;
            return;
        }
        let Ok(issuer_key_vec) = URL_SAFE_NO_PAD.decode(row.issuer_signing_key_b64.trim()) else {
            close_with_error(&mut sink, 1008, "unauthorized", "Invalid issuer key.").await;
            return;
        };
        let Ok(issuer_signing): Result<[u8; 32], _> = issuer_key_vec.try_into() else {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Invalid issuer key length.",
            )
            .await;
            return;
        };
        if verify_scoped_worker_cert(cert, &issuer_signing, Utc::now().timestamp()).is_err() {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Invalid or expired scoped worker certificate.",
            )
            .await;
            return;
        }
        let Ok(worker_key_vec) = URL_SAFE_NO_PAD.decode(cert.worker_signing_key_b64.trim()) else {
            close_with_error(&mut sink, 1008, "unauthorized", "Invalid worker key.").await;
            return;
        };
        let Ok(worker_signing): Result<[u8; 32], _> = worker_key_vec.try_into() else {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Invalid worker key length.",
            )
            .await;
            return;
        };
        if !verify_proof_crypto(&proof, &nonce, &challenge, &worker_signing) {
            close_with_error(
                &mut sink,
                1008,
                "invalid_signature",
                "Connect proof challenge, timestamp, or signature is invalid.",
            )
            .await;
            return;
        }
        (
            cert.account_id.clone(),
            cert.worker_device_id.clone(),
            WsAuthKind::Scoped,
        )
    } else {
        let Some(bearer) = proof
            .bearer_token
            .clone()
            .filter(|t| !t.trim().is_empty())
            .or(upgrade_bearer)
        else {
            close_with_error(&mut sink, 1008, "unauthorized", "Missing bearer token.").await;
            return;
        };

        if is_web_grant(&bearer) {
            close_with_error(&mut sink, 1008, "unauthorized", "Device session required.").await;
            return;
        }
        let session = match state.verifier.check_session(&bearer).await {
            Ok(s) => s,
            Err(VerifyError::Unauthorized) => {
                close_with_error(
                    &mut sink,
                    1008,
                    "unauthorized",
                    "Invalid or revoked session.",
                )
                .await;
                return;
            }
            Err(VerifyError::TransientUnavailable(_)) => {
                close_with_error(
                    &mut sink,
                    1013,
                    "engine_unavailable",
                    "Authentication service unavailable; retry shortly.",
                )
                .await;
                return;
            }
        };

        if session.device_state != DeviceState::Trusted {
            close_with_error(
                &mut sink,
                1008,
                "device_not_trusted",
                "Device is not trusted yet.",
            )
            .await;
            return;
        }

        if session.account_id != proof.account_id || session.device_id != proof.device_id {
            close_with_error(
                &mut sink,
                1008,
                "unauthorized",
                "Proof identity does not match bearer session.",
            )
            .await;
            return;
        }

        if !verify_proof_crypto(&proof, &nonce, &challenge, &session.signing_key) {
            close_with_error(
                &mut sink,
                1008,
                "invalid_signature",
                "Connect proof challenge, timestamp, or signature is invalid.",
            )
            .await;
            return;
        }
        (
            session.account_id,
            session.device_id,
            WsAuthKind::Bearer(bearer),
        )
    };

    let (conn_id, mut out_rx, mut disconnect_rx) =
        match state.live_nodes.register(&auth_account_id, &auth_device_id) {
            Ok(triple) => triple,
            Err(reason) => {
                close_with_error(&mut sink, 1008, "too_many_connections", reason).await;
                return;
            }
        };

    let initial_status = match db::upsert_connected_node(
        &state.pool,
        &auth_account_id,
        &auth_device_id,
        proof.device_name.as_deref(),
        proof.role,
        &proof.capabilities,
        proof.active_budget.clone(),
    )
    .await
    {
        Ok(st) => st,
        Err(err) => {
            tracing::error!(error = %err, "failed to upsert node on WS auth");
            state.live_nodes.unregister(&auth_device_id, conn_id);
            close_with_error(&mut sink, 1011, "internal", "Failed to register node.").await;
            return;
        }
    };

    let startup_grace = if state.within_startup_grace() {
        Some(state.config.startup_grace())
    } else {
        None
    };
    let (reattached, superseded) = match db::reattach_leases(
        &state.pool,
        &auth_device_id,
        &proof.active_leases,
        state.config.lease_ttl_secs,
        startup_grace,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            tracing::error!(error = %err, "failed to reconcile active leases");
            (Vec::new(), proof.active_leases.clone())
        }
    };

    if send_msg(
        &mut sink,
        &NodeServerMessage::Authenticated {
            device_id: auth_device_id.clone(),
            status: initial_status,
            reattached_leases: reattached,
        },
    )
    .await
    .is_err()
    {
        cleanup_disconnect(&state, &auth_device_id, conn_id, false).await;
        return;
    }

    for stale in superseded {
        let _ = send_msg(
            &mut sink,
            &NodeServerMessage::LeaseRevoked {
                job_id: stale.job_id,
                shard_id: stale.shard_id,
                lease_id: stale.lease_id,
                reason: "lease_superseded".to_owned(),
            },
        )
        .await;
    }

    if initial_status == NodeStatus::Ready {
        let live_ids = state.live_nodes.connected_device_ids();
        let _ = db::activate_waiting_shards(&state.pool, &live_ids).await;
        state.notify_scheduler();
    }

    let mut last_rx = Instant::now();
    let mut transient_outage_since: Option<Instant> = None;
    let mut ping_interval = tokio::time::interval(state.config.ws_ping_interval());
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick.
    ping_interval.tick().await;

    let mut recheck_interval = tokio::time::interval(state.config.session_recheck_interval());
    recheck_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    recheck_interval.tick().await;

    let mut revoked = false;
    loop {
        tokio::select! {
            changed = disconnect_rx.changed() => {
                if changed.is_ok() && *disconnect_rx.borrow() {
                    revoked = true;
                    close_with_error(
                        &mut sink,
                        1008,
                        "unauthorized",
                        "Worker credential revoked.",
                    )
                    .await;
                    break;
                }
            }
            outbound = out_rx.recv() => {
                let Some(msg) = outbound else {
                    break;
                };
                if send_msg(&mut sink, &msg).await.is_err() {
                    break;
                }
            }
            inbound = stream.next() => {
                match inbound {
                    Some(Ok(Message::Text(text))) => {
                        last_rx = Instant::now();
                        match serde_json::from_str::<NodeClientMessage>(&text) {
                            Ok(client_msg) => {
                                handle_client_message(
                                    &state,
                                    &mut sink,
                                    &auth_device_id,
                                    proof.role,
                                    client_msg,
                                )
                                .await;
                            }
                            Err(err) => {
                                let _ = send_msg(
                                    &mut sink,
                                    &NodeServerMessage::Error {
                                        error: ApiError::new(
                                            "invalid_message",
                                            format!("invalid WS message: {err}"),
                                        ),
                                    },
                                ).await;
                            }
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_rx = Instant::now();
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_rx = Instant::now();
                        if sink.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Binary(_))) => {
                        let _ = send_msg(
                            &mut sink,
                            &NodeServerMessage::Error {
                                error: ApiError::new("invalid_message", "binary WS frames are not supported"),
                            },
                        ).await;
                    }
                    Some(Err(_)) => break,
                }
            }
            _ = ping_interval.tick() => {
                if last_rx.elapsed() >= state.config.ws_idle_timeout() {
                    tracing::info!(device_id = %auth_device_id, "closing idle node WebSocket");
                    let _ = sink.send(Message::Close(Some(CloseFrame {
                        code: 1001,
                        reason: "idle timeout".into(),
                    }))).await;
                    break;
                }
                let ts_unix_ms = u64::try_from(Utc::now().timestamp_millis()).unwrap_or(0);
                if send_msg(&mut sink, &NodeServerMessage::Ping { ts_unix_ms }).await.is_err() {
                    break;
                }
            }
            _ = recheck_interval.tick() => {
                match &auth_kind {
                    WsAuthKind::Bearer(bearer) => {
                        match state.verifier.check_session(bearer).await {
                            Ok(checked) if checked.device_state == DeviceState::Trusted => {
                                transient_outage_since = None;
                                let _ = db::touch_node_session_checked(&state.pool, &auth_device_id).await;
                            }
                            Ok(_) | Err(VerifyError::Unauthorized) => {
                                revoked = true;
                                match db::revoke_node_and_leases(&state.pool, &auth_device_id).await {
                                    Ok(cancel_targets) => {
                                        state.live_nodes.send_cancellations(&cancel_targets);
                                        state.notify_scheduler();
                                    }
                                    Err(err) => {
                                        tracing::error!(device_id = %auth_device_id, error = %err, "failed revoking node leases");
                                    }
                                }
                                close_with_error(
                                    &mut sink,
                                    1008,
                                    "unauthorized",
                                    "Device session revoked or no longer trusted.",
                                )
                                .await;
                                break;
                            }
                            Err(VerifyError::TransientUnavailable(_)) => {
                                let started = transient_outage_since.get_or_insert_with(Instant::now);
                                if started.elapsed() >= state.config.engine_outage_grace() {
                                    tracing::warn!(
                                        device_id = %auth_device_id,
                                        "orbyn-engine outage exceeded grace window; closing node WebSocket"
                                    );
                                    close_with_error(
                                        &mut sink,
                                        1013,
                                        "engine_unavailable",
                                        "Authentication service unreachable past grace window.",
                                    )
                                    .await;
                                    break;
                                }
                            }
                        }
                    }
                    WsAuthKind::Scoped => {
                        match db::get_active_scoped_worker(&state.pool, &auth_device_id, &auth_account_id).await {
                            Ok(Some(_)) => {
                                let _ = db::touch_node_session_checked(&state.pool, &auth_device_id).await;
                            }
                            Ok(None) => {
                                revoked = true;
                                match db::revoke_node_and_leases(&state.pool, &auth_device_id).await {
                                    Ok(cancel_targets) => {
                                        state.live_nodes.send_cancellations(&cancel_targets);
                                        state.notify_scheduler();
                                    }
                                    Err(err) => {
                                        tracing::error!(device_id = %auth_device_id, error = %err, "failed revoking scoped worker leases");
                                    }
                                }
                                close_with_error(
                                    &mut sink,
                                    1008,
                                    "unauthorized",
                                    "Scoped worker expired or revoked.",
                                )
                                .await;
                                break;
                            }
                            Err(err) => {
                                tracing::warn!(device_id = %auth_device_id, error = %err, "failed checking scoped worker status");
                            }
                        }
                    }
                }
            }
        }
    }

    cleanup_disconnect(&state, &auth_device_id, conn_id, revoked).await;
}

async fn cleanup_disconnect(state: &HubState, device_id: &str, conn_id: u64, revoked: bool) {
    let was_active = state.live_nodes.unregister(device_id, conn_id);
    if was_active {
        state.live_nodes.close_shells_for_node(device_id);
        if !revoked {
            let _ = db::update_node_status(&state.pool, device_id, NodeStatus::Offline).await;
        }
    }
}

async fn receive_auth_proof(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    stream: &mut futures_util::stream::SplitStream<WebSocket>,
) -> Option<NodeConnectProof> {
    let deadline = tokio::time::sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            () = &mut deadline => {
                close_with_error(sink, 1008, "handshake_timeout", "Authentication handshake timed out.").await;
                return None;
            }
            frame = stream.next() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        match serde_json::from_str::<NodeClientMessage>(&text) {
                            Ok(NodeClientMessage::Authenticate { proof }) => return Some(proof),
                            Ok(_) => {
                                close_with_error(sink, 1008, "unauthorized", "First message must be Authenticate.").await;
                                return None;
                            }
                            Err(err) => {
                                close_with_error(sink, 1008, "invalid_message", &format!("Invalid Authenticate payload: {err}")).await;
                                return None;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = sink.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    _ => return None,
                }
            }
        }
    }
}

fn verify_proof_crypto(
    proof: &NodeConnectProof,
    expected_nonce: &[u8; 32],
    challenge: &NodeConnectChallenge,
    signing_key: &[u8; 32],
) -> bool {
    let now_unix = Utc::now().timestamp();
    if now_unix > challenge.expires_at_unix {
        return false;
    }
    if (now_unix - proof.signed_at_unix).abs() > CONNECT_PROOF_MAX_SKEW_SECS {
        return false;
    }
    let Ok(nonce_vec) = URL_SAFE_NO_PAD.decode(proof.nonce_b64.trim()) else {
        return false;
    };
    let Ok(nonce): Result<[u8; 32], _> = nonce_vec.try_into() else {
        return false;
    };
    if nonce != *expected_nonce {
        return false;
    }
    let Ok(sig_vec) = URL_SAFE_NO_PAD.decode(proof.signature_b64.trim()) else {
        return false;
    };
    let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    compute_crypto::verify_connect_proof(
        signing_key,
        &proof.account_id,
        &proof.device_id,
        &nonce,
        proof.signed_at_unix,
        &sig,
    )
    .is_ok()
}

async fn handle_client_message(
    state: &HubState,
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    device_id: &str,
    role: compute_contracts::DeviceRole,
    msg: NodeClientMessage,
) {
    match msg {
        NodeClientMessage::Authenticate { .. } => {
            let _ = send_msg(
                sink,
                &NodeServerMessage::Error {
                    error: ApiError::new("invalid_message", "Already authenticated."),
                },
            )
            .await;
        }
        NodeClientMessage::Pong { .. } => {}
        NodeClientMessage::Heartbeat {
            capabilities,
            active_budget,
            active_leases,
            device_name,
        } => {
            if let Ok(status) = db::update_node_heartbeat(
                &state.pool,
                device_id,
                role,
                device_name.as_deref(),
                &capabilities,
                active_budget,
            )
            .await
                && status == NodeStatus::Ready
            {
                let live_ids = state.live_nodes.connected_device_ids();
                let _ = db::activate_waiting_shards(&state.pool, &live_ids).await;
                state.notify_scheduler();
            }
            if let Ok((renewed, superseded)) = db::renew_leases(
                &state.pool,
                device_id,
                &active_leases,
                state.config.lease_ttl_secs,
            )
            .await
            {
                for (lease_ref, expires_at_unix_ms) in renewed {
                    let _ = send_msg(
                        sink,
                        &NodeServerMessage::LeaseRenewAck {
                            job_id: lease_ref.job_id,
                            shard_id: lease_ref.shard_id,
                            lease_id: lease_ref.lease_id,
                            expires_at_unix_ms,
                        },
                    )
                    .await;
                }
                for stale in superseded {
                    send_lease_superseded(sink, stale).await;
                }
            }
        }
        NodeClientMessage::LeaseAck {
            job_id,
            shard_id,
            lease_id,
        } => {
            let lease_ref = ActiveLeaseRef {
                job_id,
                shard_id,
                lease_id,
            };
            if let Ok((renewed, superseded)) = db::renew_leases(
                &state.pool,
                device_id,
                std::slice::from_ref(&lease_ref),
                state.config.lease_ttl_secs,
            )
            .await
            {
                for (r, exp) in renewed {
                    let _ = send_msg(
                        sink,
                        &NodeServerMessage::LeaseRenewAck {
                            job_id: r.job_id,
                            shard_id: r.shard_id,
                            lease_id: r.lease_id,
                            expires_at_unix_ms: exp,
                        },
                    )
                    .await;
                }
                for s in superseded {
                    send_lease_superseded(sink, s).await;
                }
            }
        }
        NodeClientMessage::ShardProgress {
            job_id,
            shard_id,
            lease_id,
            state: next_state,
        } => match db::update_shard_progress(
            &state.pool,
            device_id,
            &job_id,
            &shard_id,
            lease_id,
            next_state,
        )
        .await
        {
            Ok(()) => {}
            Err(HubError::LeaseSuperseded { .. }) => {
                send_lease_superseded(
                    sink,
                    ActiveLeaseRef {
                        job_id,
                        shard_id,
                        lease_id,
                    },
                )
                .await;
            }
            Err(err) => {
                let _ = send_msg(
                    sink,
                    &NodeServerMessage::Error {
                        error: ApiError::new("invalid_request", err.to_string()),
                    },
                )
                .await;
            }
        },
        NodeClientMessage::LogFrame {
            job_id,
            shard_id,
            lease_id,
            seq,
            sealed_frame_b64,
        } => {
            if let Err(HubError::LeaseSuperseded { .. }) = db::append_log_frame(
                &state.pool,
                device_id,
                &job_id,
                &shard_id,
                lease_id,
                seq,
                &sealed_frame_b64,
            )
            .await
            {
                send_lease_superseded(
                    sink,
                    ActiveLeaseRef {
                        job_id,
                        shard_id,
                        lease_id,
                    },
                )
                .await;
            }
        }
        NodeClientMessage::ShardCompleted {
            job_id,
            shard_id,
            lease_id,
            output_digest,
            duration_ms,
            timings,
        } => match db::complete_shard_measured(
            &state.pool,
            device_id,
            &job_id,
            &shard_id,
            lease_id,
            output_digest,
            duration_ms,
            timings,
        )
        .await
        {
            Ok(()) => state.notify_scheduler(),
            Err(HubError::LeaseSuperseded { .. }) => {
                send_lease_superseded(
                    sink,
                    ActiveLeaseRef {
                        job_id,
                        shard_id,
                        lease_id,
                    },
                )
                .await;
            }
            Err(err) => {
                let _ = send_msg(
                    sink,
                    &NodeServerMessage::Error {
                        error: ApiError::new("invalid_request", err.to_string()),
                    },
                )
                .await;
            }
        },
        NodeClientMessage::ShellReady {
            session_id,
            node_ephemeral_x25519_pub_b64,
            sandbox,
            node_signature_b64,
        } => {
            state.live_nodes.forward_shell_to_client(
                device_id,
                &session_id,
                HubShellMessage::Ready {
                    session_id: session_id.clone(),
                    node_ephemeral_x25519_pub_b64,
                    sandbox,
                    node_signature_b64,
                },
            );
        }
        NodeClientMessage::ShellOutput {
            session_id,
            seq,
            ciphertext_b64,
        } => {
            state.live_nodes.forward_shell_to_client(
                device_id,
                &session_id,
                HubShellMessage::Output {
                    session_id: session_id.clone(),
                    seq,
                    ciphertext_b64,
                },
            );
        }
        NodeClientMessage::ShellClosed {
            session_id,
            exit_code,
            reason,
        } => {
            state.live_nodes.forward_shell_to_client(
                device_id,
                &session_id,
                HubShellMessage::Closed {
                    session_id: session_id.clone(),
                    exit_code,
                    reason,
                },
            );
        }
        NodeClientMessage::ShardFailed {
            job_id,
            shard_id,
            lease_id,
            failure_kind,
            exit_code,
            message: _,
            timings,
        } => match db::fail_shard_measured(
            &state.pool,
            device_id,
            &job_id,
            &shard_id,
            lease_id,
            failure_kind,
            exit_code,
            timings,
        )
        .await
        {
            Ok(cancel_targets) => {
                state.live_nodes.send_cancellations(&cancel_targets);
                state.notify_scheduler();
            }
            Err(HubError::LeaseSuperseded { .. }) => {
                send_lease_superseded(
                    sink,
                    ActiveLeaseRef {
                        job_id,
                        shard_id,
                        lease_id,
                    },
                )
                .await;
            }
            Err(err) => {
                let _ = send_msg(
                    sink,
                    &NodeServerMessage::Error {
                        error: ApiError::new("invalid_request", err.to_string()),
                    },
                )
                .await;
            }
        },
    }
}

async fn send_lease_superseded(
    sink: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    lease: ActiveLeaseRef,
) {
    let _ = send_msg(
        sink,
        &NodeServerMessage::LeaseRevoked {
            job_id: lease.job_id,
            shard_id: lease.shard_id,
            lease_id: lease.lease_id,
            reason: "lease_superseded".to_owned(),
        },
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_nodes_enforces_128_connections_per_account_cap() {
        let registry = LiveNodes::new();
        let mut receivers = Vec::new();
        for i in 0..MAX_WS_PER_ACCOUNT {
            let (_id, rx, _disc) = registry
                .register("acct-1", &format!("dev-{i}"))
                .expect("within 128 cap");
            receivers.push(rx);
        }
        assert!(registry.register("acct-1", "dev-128").is_err());

        // Reconnecting an existing device_id replaces its slot cleanly without exceeding cap.
        let (cid, _rx, _disc) = registry
            .register("acct-1", "dev-0")
            .expect("existing device reconnect");
        assert!(registry.unregister("dev-0", cid));
        let (_cid2, _rx2, _disc2) = registry
            .register("acct-1", "dev-128")
            .expect("slot freed by unregister");

        // Independent account still has its own 128 budget.
        assert!(registry.register("acct-2", "other-0").is_ok());
    }
}
