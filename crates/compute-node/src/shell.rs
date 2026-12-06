//! Opt-in E2E-encrypted interactive remote shell runtime (node) and WS client (CLI & Desktop).

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{Timelike as _, Utc};
use compute_contracts::{
    ClientShellMessage, HubShellMessage, NodeClientMessage, NodePolicyFile, SandboxKind,
};
use compute_core::policy::is_within_quiet_hours;
use compute_crypto::{
    ShellCipher, ShellEphemeralKeypair, ShellRole, sign_shell_open, sign_shell_ready,
    verify_shell_open, verify_shell_ready,
};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use crate::client::{HttpEngineClient, StoredDeviceIdentity, validate_ws_url};
use crate::client_ops::validate_scope_id;
use crate::error::NodeError;
use crate::runner::{DEFAULT_CONTAINER_IMAGE, validate_container_image};
use crate::worker::{EnginePeerResolver, OutgoingQueue, PeerKeyResolver};

/// Hard cap on simultaneous remote shell sessions per worker node.
pub const MAX_CONCURRENT_SHELLS: usize = 2;
/// Auto-close idle remote shell sessions after 15 minutes of inactivity.
pub const SHELL_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Maximum allowed clock skew for signed client `ShellOpen` handshake requests.
pub const SHELL_OPEN_MAX_SKEW_SECS: i64 = 300;
/// Maximum plaintext bytes per encrypted shell frame (`16 KiB` fits well below `64 KiB` WS cap).
pub const SHELL_READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_INBOUND_CIPHERTEXT_B64_LEN: usize = 64 * 1024;
const SHELL_INPUT_QUEUE_CAP: usize = 128;
const SHELL_OUTPUT_CHANNEL_CAP: usize = 64;
const SHELL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const DOCKER_RM_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct ShellSessionEntry {
    input_tx: mpsc::Sender<(u64, String)>,
    close_tx: watch::Sender<bool>,
}

/// Node-side manager for opt-in E2E-encrypted interactive shell sessions.
#[derive(Clone)]
pub struct ShellManager {
    sessions: Arc<Mutex<HashMap<String, ShellSessionEntry>>>,
    idle_timeout: Duration,
}

impl Default for ShellManager {
    fn default() -> Self {
        Self::new(SHELL_IDLE_TIMEOUT)
    }
}

impl ShellManager {
    /// Creates a [`ShellManager`] with a custom inactivity timeout (primarily for tests).
    pub fn new(idle_timeout: Duration) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            idle_timeout,
        }
    }

    /// Returns the number of currently active shell sessions on this node.
    pub fn active_count(&self) -> usize {
        self.sessions.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Verifies local hard ceiling (`allow_shell`), sharing/quiet-hours state, Ed25519 signature
    /// against `peer_keys`, concurrency cap, and spawns a hardened interactive sandbox shell.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn open_session(
        &self,
        identity: &StoredDeviceIdentity,
        peer_keys: &dyn PeerKeyResolver,
        policy: &NodePolicyFile,
        outgoing: OutgoingQueue,
        session_id: String,
        account_id: String,
        requester_device_id: String,
        client_ephemeral_x25519_pub_b64: String,
        image: Option<String>,
        signed_at_unix: i64,
        client_signature_b64: String,
    ) {
        let reject = |reason: String| {
            outgoing.push(NodeClientMessage::ShellClosed {
                session_id: session_id.clone(),
                exit_code: None,
                reason: Some(reason),
            });
        };

        if validate_scope_id("session_id", &session_id).is_err()
            || validate_scope_id("requester_device_id", &requester_device_id).is_err()
        {
            reject("invalid shell session or requester device id".into());
            return;
        }
        if !policy.ceiling.allow_shell {
            reject("remote shell disabled by local hard ceiling".into());
            return;
        }
        if !policy.role.can_share() {
            reject("node role=client refuses remote shell".into());
            return;
        }
        if !policy.sharing_enabled {
            reject("node sharing is paused or draining".into());
            return;
        }
        if is_within_quiet_hours(&policy.quiet_hours, chrono::Local::now().hour() as u8) {
            reject("node is within quiet hours".into());
            return;
        }
        if account_id != identity.account_id {
            reject("shell account mismatch".into());
            return;
        }
        let now_unix = Utc::now().timestamp();
        if (now_unix - signed_at_unix).abs() > SHELL_OPEN_MAX_SKEW_SECS {
            reject("shell open signature timestamp expired".into());
            return;
        }

        let validated_image = match image.as_deref() {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed != raw || trimmed.is_empty() {
                    reject("invalid container image".into());
                    return;
                }
                if let Err(err) = validate_container_image(trimmed) {
                    reject(err.to_string());
                    return;
                }
                Some(trimmed.to_owned())
            }
            None => None,
        };

        let Ok(requester_signing_key) = peer_keys.resolve_signing_key(&requester_device_id).await
        else {
            reject("requester device is not trusted on this account".into());
            return;
        };
        if verify_shell_open(
            &requester_signing_key,
            &account_id,
            &requester_device_id,
            &identity.device_id,
            &client_ephemeral_x25519_pub_b64,
            validated_image.as_deref(),
            signed_at_unix,
            &client_signature_b64,
        )
        .is_err()
        {
            reject("invalid requester shell handshake signature".into());
            return;
        }

        let Ok(node_keys) = identity.decode_keys() else {
            reject("node signing keys unavailable".into());
            return;
        };
        let Ok(node_kp) = ShellEphemeralKeypair::generate() else {
            reject("random source unavailable".into());
            return;
        };
        let node_pub_b64 = node_kp.public_b64();
        let Ok(cipher) = ShellCipher::from_handshake(
            &session_id,
            ShellRole::Node,
            node_kp,
            &client_ephemeral_x25519_pub_b64,
        ) else {
            reject("invalid client ephemeral X25519 public key".into());
            return;
        };

        let sandbox = policy
            .active_budget
            .sandbox
            .clamp_to(policy.ceiling.max_sandbox);
        let node_signature_b64 = sign_shell_ready(
            &node_keys,
            &identity.account_id,
            &session_id,
            &requester_device_id,
            &identity.device_id,
            &client_ephemeral_x25519_pub_b64,
            &node_pub_b64,
            sandbox,
        );

        let (input_tx, input_rx) = mpsc::channel(SHELL_INPUT_QUEUE_CAP);
        let (close_tx, close_rx) = watch::channel(false);
        {
            let Ok(mut guard) = self.sessions.lock() else {
                reject("shell session registry unavailable".into());
                return;
            };
            if guard.contains_key(&session_id) {
                reject("duplicate shell session id".into());
                return;
            }
            if guard.len() >= MAX_CONCURRENT_SHELLS {
                reject(format!(
                    "maximum concurrent shell sessions reached ({MAX_CONCURRENT_SHELLS})"
                ));
                return;
            }
            guard.insert(session_id.clone(), ShellSessionEntry { input_tx, close_tx });
        }

        let container_name = (sandbox == SandboxKind::Container)
            .then(|| format!("orbyn-shell-{}", sanitize_container_suffix(&session_id)));
        let cpu_cores = policy
            .active_budget
            .max_cpu_cores
            .min(policy.ceiling.max_cpu_cores)
            .max(1);
        let memory_bytes = policy
            .active_budget
            .max_memory_bytes
            .min(policy.ceiling.max_memory_bytes);
        let mut cmd = build_shell_command(
            sandbox,
            validated_image.as_deref(),
            container_name.as_deref(),
            cpu_cores,
            memory_bytes,
        );

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                if let Ok(mut guard) = self.sessions.lock() {
                    guard.remove(&session_id);
                }
                reject(format!("failed to start shell process: {err}"));
                return;
            }
        };

        // Emit ShellReady strictly before any encrypted ShellOutput or ShellClosed frames.
        outgoing.push(NodeClientMessage::ShellReady {
            session_id: session_id.clone(),
            node_ephemeral_x25519_pub_b64: node_pub_b64,
            sandbox,
            node_signature_b64,
        });
        tracing::info!(
            session_id = %session_id,
            requester_device_id = %requester_device_id,
            sandbox = ?sandbox,
            "opened remote shell session"
        );

        let sessions = Arc::clone(&self.sessions);
        let idle_timeout = self.idle_timeout;
        tokio::spawn(async move {
            run_node_shell_session(
                &mut child,
                &session_id,
                cipher,
                input_rx,
                close_rx,
                &outgoing,
                idle_timeout,
                container_name.as_deref(),
            )
            .await;
            if let Ok(mut guard) = sessions.lock() {
                guard.remove(&session_id);
            }
        });
    }

    /// Forwards an encrypted `ShellInput` frame to an active shell session.
    pub fn handle_input(&self, session_id: &str, seq: u64, ciphertext_b64: String) {
        let sender = self
            .sessions
            .lock()
            .ok()
            .and_then(|g| g.get(session_id).map(|e| e.input_tx.clone()));
        if let Some(tx) = sender {
            let _ = tx.try_send((seq, ciphertext_b64));
        }
    }

    /// Closes an active shell session cleanly over its dedicated `watch` channel.
    pub fn close_session(&self, session_id: &str) {
        let sender = self
            .sessions
            .lock()
            .ok()
            .and_then(|g| g.get(session_id).map(|e| e.close_tx.clone()));
        if let Some(tx) = sender {
            let _ = tx.send(true);
        }
    }

    /// Signals all active shell sessions to terminate (e.g. on Pause or WS disconnect).
    pub fn close_all(&self) {
        let senders: Vec<watch::Sender<bool>> = self
            .sessions
            .lock()
            .ok()
            .map(|g| g.values().map(|e| e.close_tx.clone()).collect())
            .unwrap_or_default();
        for tx in senders {
            let _ = tx.send(true);
        }
    }
}

fn sanitize_container_suffix(session_id: &str) -> String {
    session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect()
}

fn build_shell_command(
    sandbox: SandboxKind,
    image: Option<&str>,
    container_name: Option<&str>,
    cpu_cores: u32,
    memory_bytes: u64,
) -> Command {
    let mut cmd = match sandbox {
        SandboxKind::Container => {
            let img = image.unwrap_or(DEFAULT_CONTAINER_IMAGE);
            let cname = container_name.unwrap_or("orbyn-shell");
            let cpu_arg = cpu_cores.max(1).to_string();
            let mem_arg = memory_bytes.max(64 * 1024 * 1024).to_string();
            let mut c = Command::new("docker");
            c.args([
                "run",
                "--rm",
                "-i",
                "--name",
                cname,
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user",
                "65532:65532",
                "--pids-limit=512",
                "--cpus",
                &cpu_arg,
                "--memory",
                &mem_arg,
                "--memory-swap",
                &mem_arg,
                img,
                "sh",
            ]);
            c
        }
        SandboxKind::Process => {
            #[cfg(unix)]
            {
                let mut c = Command::new("sh");
                c.env_clear();
                for key in ["PATH", "HOME", "LANG", "LC_ALL"] {
                    if let Some(val) = std::env::var_os(key) {
                        c.env(key, val);
                    }
                }
                c.env("TERM", "xterm-256color");
                c
            }
            #[cfg(windows)]
            {
                let mut c = Command::new("cmd.exe");
                c.env_clear();
                for key in [
                    "PATH",
                    "SystemRoot",
                    "COMSPEC",
                    "USERPROFILE",
                    "TEMP",
                    "TMP",
                ] {
                    if let Some(val) = std::env::var_os(key) {
                        c.env(key, val);
                    }
                }
                c
            }
        }
    };
    cmd.kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

async fn pump_pipe_chunks<R>(mut reader: R, tx: mpsc::Sender<Vec<u8>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut buf = vec![0u8; SHELL_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send(buf[..n].to_vec()).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_node_shell_session(
    child: &mut tokio::process::Child,
    session_id: &str,
    cipher: ShellCipher,
    mut input_rx: mpsc::Receiver<(u64, String)>,
    mut close_rx: watch::Receiver<bool>,
    outgoing: &OutgoingQueue,
    idle_timeout: Duration,
    container_name: Option<&str>,
) {
    let (mut writer, mut reader) = cipher.into_split();
    let mut stdin_opt = child.stdin.take();
    let (chunk_tx, mut chunk_rx) = mpsc::channel(SHELL_OUTPUT_CHANNEL_CAP);
    if let Some(stdout) = child.stdout.take() {
        tokio::spawn(pump_pipe_chunks(stdout, chunk_tx.clone()));
    }
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(pump_pipe_chunks(stderr, chunk_tx.clone()));
    }
    drop(chunk_tx);

    let mut exit_code: Option<i32> = None;
    let mut reason: Option<String> = None;
    let mut child_exited = false;
    let mut pipes_open = true;

    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    loop {
        if *close_rx.borrow() {
            reason = Some("closed by client".into());
            break;
        }
        tokio::select! {
            () = &mut idle_sleep => {
                reason = Some("idle timeout".into());
                break;
            }
            changed = close_rx.changed() => {
                if changed.is_err() || *close_rx.borrow() {
                    reason = Some("closed by client".into());
                    break;
                }
            }
            inbound = input_rx.recv() => {
                match inbound {
                    Some((seq, ciphertext_b64)) => {
                        if ciphertext_b64.len() > MAX_INBOUND_CIPHERTEXT_B64_LEN {
                            reason = Some("shell input frame too large".into());
                            break;
                        }
                        match reader.decrypt(seq, &ciphertext_b64) {
                            Ok(plain) => {
                                idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                                if let Some(stdin) = stdin_opt.as_mut()
                                    && (stdin.write_all(&plain).await.is_err()
                                        || stdin.flush().await.is_err())
                                {
                                    stdin_opt = None;
                                }
                            }
                            Err(_) => {
                                reason = Some("shell decryption or sequence error".into());
                                break;
                            }
                        }
                    }
                    None => {
                        reason = Some("closed by client".into());
                        break;
                    }
                }
            }
            chunk = chunk_rx.recv(), if pipes_open => {
                match chunk {
                    Some(bytes) if !bytes.is_empty() => {
                        idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                        match writer.encrypt_next(&bytes) {
                            Ok((seq, ciphertext_b64)) => {
                                outgoing.push(NodeClientMessage::ShellOutput {
                                    session_id: session_id.to_owned(),
                                    seq,
                                    ciphertext_b64,
                                });
                            }
                            Err(_) => {
                                reason = Some("shell encryption error".into());
                                break;
                            }
                        }
                    }
                    Some(_) => {}
                    None => {
                        pipes_open = false;
                        if child_exited {
                            break;
                        }
                    }
                }
            }
            status = child.wait(), if !child_exited => {
                child_exited = true;
                exit_code = status.ok().and_then(|s| s.code());
                // Drain remaining buffered stdout/stderr chunks briefly before emitting ShellClosed.
                let drain_deadline = tokio::time::sleep(Duration::from_millis(150));
                tokio::pin!(drain_deadline);
                while pipes_open {
                    tokio::select! {
                        () = &mut drain_deadline => break,
                        chunk = chunk_rx.recv() => match chunk {
                            Some(bytes) if !bytes.is_empty() => {
                                if let Ok((seq, ciphertext_b64)) = writer.encrypt_next(&bytes) {
                                    outgoing.push(NodeClientMessage::ShellOutput {
                                        session_id: session_id.to_owned(),
                                        seq,
                                        ciphertext_b64,
                                    });
                                }
                            }
                            Some(_) => {}
                            None => {
                                pipes_open = false;
                            }
                        }
                    }
                }
                break;
            }
        }
    }

    drop(stdin_opt);
    if !child_exited {
        let _ = child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        if let Some(cname) = container_name {
            let _ = tokio::time::timeout(
                DOCKER_RM_TIMEOUT,
                Command::new("docker")
                    .args(["rm", "-f", cname])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status(),
            )
            .await;
        }
    }

    outgoing.push(NodeClientMessage::ShellClosed {
        session_id: session_id.to_owned(),
        exit_code,
        reason: reason.clone(),
    });
    tracing::info!(
        session_id = %session_id,
        exit_code = ?exit_code,
        reason = ?reason,
        "closed remote shell session"
    );
}

/// Decrypted event emitted by an active [`RemoteShellSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteShellEvent {
    Output(Vec<u8>),
    Closed {
        exit_code: Option<i32>,
        reason: Option<String>,
    },
}

/// Client-side handle to an open E2E-encrypted remote shell session.
#[derive(Clone)]
pub struct RemoteShellSession {
    pub session_id: String,
    pub device_id: String,
    pub sandbox: SandboxKind,
    input_tx: mpsc::Sender<Vec<u8>>,
    close_tx: mpsc::Sender<()>,
}

impl RemoteShellSession {
    /// Encrypts and sends raw terminal input bytes (`\n`-terminated lines or bytes) to the node.
    pub async fn send_input(&self, data: Vec<u8>) -> Result<(), NodeError> {
        self.input_tx
            .send(data)
            .await
            .map_err(|_| NodeError::Transport("shell session is closed".into()))
    }

    /// Gracefully closes the remote shell session.
    pub async fn close(&self) -> Result<(), NodeError> {
        let _ = self.close_tx.send(()).await;
        Ok(())
    }
}

/// Connects to Hub `GET /v1/nodes/{device_id}/shell`, pinning trusted peer keys from Engine.
pub async fn open_remote_shell(
    identity: &StoredDeviceIdentity,
    device_id: &str,
    image: Option<String>,
) -> Result<(RemoteShellSession, mpsc::Receiver<RemoteShellEvent>), NodeError> {
    let engine = Arc::new(HttpEngineClient::new(&identity.engine_url)?);
    let peer_keys = EnginePeerResolver::new(engine, identity)?;
    open_remote_shell_with_resolver(identity, &peer_keys, device_id, image).await
}

/// Connects to Hub `GET /v1/nodes/{device_id}/shell` with an explicit [`PeerKeyResolver`],
/// performing mutual Ed25519 + ephemeral X25519 verification before opening `ShellCipher`.
pub async fn open_remote_shell_with_resolver(
    identity: &StoredDeviceIdentity,
    peer_keys: &dyn PeerKeyResolver,
    device_id: &str,
    image: Option<String>,
) -> Result<(RemoteShellSession, mpsc::Receiver<RemoteShellEvent>), NodeError> {
    validate_scope_id("device_id", device_id)?;
    let validated_image = match image.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            validate_container_image(raw)?;
            Some(raw.to_owned())
        }
        None => None,
    };

    let target_signing_key = peer_keys.resolve_signing_key(device_id).await?;
    let client_keys = identity.decode_keys()?;

    let ws_url = validate_ws_url(&identity.hub_url, &format!("/v1/nodes/{device_id}/shell"))?;
    let mut req = ws_url
        .as_str()
        .into_client_request()
        .map_err(|e| NodeError::Transport(e.to_string()))?;
    let bearer = identity.session_token.trim();
    if bearer.is_empty() {
        return Err(NodeError::Auth(
            "not logged in; run `orbyn-compute login` first".into(),
        ));
    }
    let auth_header = format!("Bearer {bearer}")
        .parse()
        .map_err(|_| NodeError::Auth("invalid session token characters".into()))?;
    req.headers_mut().insert("Authorization", auth_header);

    let (mut ws, _) = tokio::time::timeout(
        SHELL_HANDSHAKE_TIMEOUT,
        tokio_tungstenite::connect_async(req),
    )
    .await
    .map_err(|_| NodeError::Transport("timed out connecting to Hub shell endpoint".into()))?
    .map_err(format_ws_connect_error)?;

    let client_kp = ShellEphemeralKeypair::generate()?;
    let client_pub_b64 = client_kp.public_b64();
    let signed_at_unix = Utc::now().timestamp();
    let client_signature_b64 = sign_shell_open(
        &client_keys,
        &identity.account_id,
        &identity.device_id,
        device_id,
        &client_pub_b64,
        validated_image.as_deref(),
        signed_at_unix,
    );
    let open_msg = ClientShellMessage::Open {
        client_ephemeral_x25519_pub_b64: client_pub_b64.clone(),
        image: validated_image,
        signed_at_unix,
        client_signature_b64,
    };
    let open_json = serde_json::to_string(&open_msg)?;
    ws.send(Message::Text(open_json.into()))
        .await
        .map_err(|e| NodeError::Transport(e.to_string()))?;

    let (session_id, node_pub_b64, sandbox, node_signature_b64) = loop {
        let next = tokio::time::timeout(SHELL_HANDSHAKE_TIMEOUT, ws.next())
            .await
            .map_err(|_| NodeError::Transport("timed out waiting for node ShellReady".into()))?;
        match next {
            Some(Ok(Message::Text(txt))) => match serde_json::from_str::<HubShellMessage>(&txt)? {
                HubShellMessage::Ready {
                    session_id,
                    node_ephemeral_x25519_pub_b64,
                    sandbox,
                    node_signature_b64,
                } => {
                    break (
                        session_id,
                        node_ephemeral_x25519_pub_b64,
                        sandbox,
                        node_signature_b64,
                    );
                }
                HubShellMessage::Closed { reason, .. } => {
                    return Err(NodeError::Transport(
                        reason.unwrap_or_else(|| "node rejected remote shell session".into()),
                    ));
                }
                HubShellMessage::Error { error } => {
                    return Err(NodeError::Transport(error.message));
                }
                HubShellMessage::Output { .. } => {
                    return Err(NodeError::Transport(
                        "received shell output before ShellReady".into(),
                    ));
                }
            },
            Some(Ok(Message::Ping(p))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Close(_))) | None => {
                return Err(NodeError::Transport(
                    "shell WebSocket closed before handshake completed".into(),
                ));
            }
            Some(Ok(Message::Binary(_))) | Some(Ok(Message::Frame(_))) => {}
            Some(Err(err)) => return Err(NodeError::Transport(err.to_string())),
        }
    };

    if verify_shell_ready(
        &target_signing_key,
        &identity.account_id,
        &session_id,
        &identity.device_id,
        device_id,
        &client_pub_b64,
        &node_pub_b64,
        sandbox,
        &node_signature_b64,
    )
    .is_err()
    {
        let _ = ws.close(None).await;
        return Err(NodeError::Auth(
            "target node ShellReady Ed25519 signature verification failed".into(),
        ));
    }

    let cipher =
        ShellCipher::from_handshake(&session_id, ShellRole::Client, client_kp, &node_pub_b64)?;
    let (mut writer, mut reader) = cipher.into_split();

    let (input_tx, mut input_rx) = mpsc::channel::<Vec<u8>>(SHELL_INPUT_QUEUE_CAP);
    let (close_tx, mut close_rx) = mpsc::channel::<()>(2);
    let (event_tx, event_rx) = mpsc::channel::<RemoteShellEvent>(SHELL_OUTPUT_CHANNEL_CAP);

    let session_id_task = session_id.clone();
    tokio::spawn(async move {
        let mut closed_emitted = false;
        loop {
            tokio::select! {
                _ = close_rx.recv() => {
                    if let Ok(json) = serde_json::to_string(&ClientShellMessage::Close) {
                        let _ = ws.send(Message::Text(json.into())).await;
                    }
                    let _ = ws.close(None).await;
                    break;
                }
                input = input_rx.recv() => {
                    let Some(bytes) = input else {
                        if let Ok(json) = serde_json::to_string(&ClientShellMessage::Close) {
                            let _ = ws.send(Message::Text(json.into())).await;
                        }
                        let _ = ws.close(None).await;
                        break;
                    };
                    for chunk in bytes.chunks(SHELL_READ_CHUNK_BYTES) {
                        if chunk.is_empty() {
                            continue;
                        }
                        match writer.encrypt_next(chunk) {
                            Ok((seq, ciphertext_b64)) => {
                                if let Ok(json) = serde_json::to_string(&ClientShellMessage::Input {
                                    seq,
                                    ciphertext_b64,
                                }) && ws.send(Message::Text(json.into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
                inbound = ws.next() => {
                    match inbound {
                        Some(Ok(Message::Text(txt))) => {
                            match serde_json::from_str::<HubShellMessage>(&txt) {
                                Ok(HubShellMessage::Output { session_id: sid, seq, ciphertext_b64 }) => {
                                    if sid != session_id_task {
                                        continue;
                                    }
                                    match reader.decrypt(seq, &ciphertext_b64) {
                                        Ok(plain) => {
                                            if event_tx.send(RemoteShellEvent::Output(plain)).await.is_err() {
                                                break;
                                            }
                                        }
                                        Err(_) => {
                                            let _ = event_tx.send(RemoteShellEvent::Closed {
                                                exit_code: None,
                                                reason: Some("shell decryption or sequence error".into()),
                                            }).await;
                                            closed_emitted = true;
                                            break;
                                        }
                                    }
                                }
                                Ok(HubShellMessage::Closed { exit_code, reason, .. }) => {
                                    let _ = event_tx.send(RemoteShellEvent::Closed { exit_code, reason }).await;
                                    closed_emitted = true;
                                    break;
                                }
                                Ok(HubShellMessage::Error { error }) => {
                                    let _ = event_tx.send(RemoteShellEvent::Closed {
                                        exit_code: None,
                                        reason: Some(error.message),
                                    }).await;
                                    closed_emitted = true;
                                    break;
                                }
                                Ok(HubShellMessage::Ready { .. }) | Err(_) => {}
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = ws.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) | Some(Ok(Message::Frame(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    }
                }
            }
        }
        if !closed_emitted {
            let _ = event_tx
                .send(RemoteShellEvent::Closed {
                    exit_code: None,
                    reason: None,
                })
                .await;
        }
    });

    Ok((
        RemoteShellSession {
            session_id,
            device_id: device_id.to_owned(),
            sandbox,
            input_tx,
            close_tx,
        },
        event_rx,
    ))
}

fn format_ws_connect_error(err: tokio_tungstenite::tungstenite::Error) -> NodeError {
    match err {
        tokio_tungstenite::tungstenite::Error::Http(resp) => {
            let status = resp.status();
            let body_msg = resp
                .body()
                .as_deref()
                .and_then(|b| serde_json::from_slice::<compute_contracts::ApiError>(b).ok())
                .map(|api| api.message);
            NodeError::Transport(format!(
                "shell connection failed ({status}){}",
                body_msg.map(|m| format!(": {m}")).unwrap_or_default()
            ))
        }
        other => NodeError::Transport(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_contracts::{DeviceRole, NodeCeiling};
    use compute_crypto::DeviceKeys;

    use crate::worker::StaticPeerResolver;

    fn test_identity(device_id: &str, keys: &DeviceKeys) -> StoredDeviceIdentity {
        use base64::Engine as _;
        StoredDeviceIdentity {
            account_id: "acct-1".into(),
            device_id: device_id.into(),
            device_name: device_id.into(),
            email: "test@example.com".into(),
            engine_url: "https://api.orbyn.dev".into(),
            hub_url: "https://compute.orbyn.dev".into(),
            session_token: "tok-test".into(),
            device_keys_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(keys.to_bytes().as_slice()),
        }
    }

    fn test_policy(
        allow_shell: bool,
        sandbox: SandboxKind,
        sharing_enabled: bool,
    ) -> NodePolicyFile {
        let mut pol = crate::policy::default_policy("/tmp/orbyn-shell-test");
        pol.role = DeviceRole::Both;
        pol.sharing_enabled = sharing_enabled;
        pol.active_budget.sharing_enabled = sharing_enabled;
        pol.active_budget.sandbox = sandbox;
        pol.ceiling = NodeCeiling {
            allow_shell,
            max_sandbox: sandbox,
            ..NodeCeiling::default()
        };
        pol
    }

    #[tokio::test]
    async fn shell_manager_rejects_disabled_paused_and_untrusted_signatures() {
        let node_keys = DeviceKeys::generate().expect("node keys");
        let client_keys = DeviceKeys::generate().expect("client keys");
        let attacker_keys = DeviceKeys::generate().expect("attacker keys");
        let node_id = test_identity("dev-node", &node_keys);
        let peer_keys =
            StaticPeerResolver::from_public_keys([("dev-client".to_owned(), client_keys.public())]);

        let mgr = ShellManager::default();
        let outgoing = OutgoingQueue::default();
        let kp = ShellEphemeralKeypair::generate().expect("kp");
        let now = Utc::now().timestamp();
        let valid_sig = sign_shell_open(
            &client_keys,
            "acct-1",
            "dev-client",
            "dev-node",
            &kp.public_b64(),
            None,
            now,
        );

        // 1. allow_shell == false rejected.
        mgr.open_session(
            &node_id,
            &peer_keys,
            &test_policy(false, SandboxKind::Process, true),
            outgoing.clone(),
            "sh-disabled".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp.public_b64(),
            None,
            now,
            valid_sig.clone(),
        )
        .await;
        match outgoing.pop_front().expect("disabled msg") {
            NodeClientMessage::ShellClosed { reason, .. } => {
                assert!(
                    reason
                        .as_deref()
                        .unwrap_or_default()
                        .contains("disabled by local hard ceiling")
                );
            }
            other => panic!("expected ShellClosed, got {other:?}"),
        }

        // 2. Paused node (sharing_enabled == false) rejected.
        mgr.open_session(
            &node_id,
            &peer_keys,
            &test_policy(true, SandboxKind::Process, false),
            outgoing.clone(),
            "sh-paused".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp.public_b64(),
            None,
            now,
            valid_sig.clone(),
        )
        .await;
        match outgoing.pop_front().expect("paused msg") {
            NodeClientMessage::ShellClosed { reason, .. } => {
                assert!(reason.as_deref().unwrap_or_default().contains("paused"));
            }
            other => panic!("expected ShellClosed paused, got {other:?}"),
        }

        // 3. Untrusted / tampered signature rejected before opening.
        let bad_sig = sign_shell_open(
            &attacker_keys,
            "acct-1",
            "dev-client",
            "dev-node",
            &kp.public_b64(),
            None,
            now,
        );
        mgr.open_session(
            &node_id,
            &peer_keys,
            &test_policy(true, SandboxKind::Process, true),
            outgoing.clone(),
            "sh-forged".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp.public_b64(),
            None,
            now,
            bad_sig,
        )
        .await;
        assert_eq!(mgr.active_count(), 0);
        match outgoing.pop_front().expect("forged msg") {
            NodeClientMessage::ShellClosed { reason, .. } => {
                assert!(reason.as_deref().unwrap_or_default().contains("signature"));
            }
            other => panic!("expected ShellClosed forged, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn shell_manager_enforces_max_2_sessions_and_e2e_encrypted_round_trip() {
        let node_keys = DeviceKeys::generate().expect("node keys");
        let client_keys = DeviceKeys::generate().expect("client keys");
        let node_id = test_identity("dev-node", &node_keys);
        let peer_keys =
            StaticPeerResolver::from_public_keys([("dev-client".to_owned(), client_keys.public())]);

        let mgr = ShellManager::default();
        let outgoing = OutgoingQueue::default();
        let mut policy = test_policy(true, SandboxKind::Process, true);
        // Verify sandbox clamping keeps Container if active_budget is Container even when ceiling is Process.
        let mut clamp_test_pol = policy.clone();
        clamp_test_pol.ceiling.max_sandbox = SandboxKind::Process;
        clamp_test_pol.active_budget.sandbox = SandboxKind::Container;
        assert_eq!(
            clamp_test_pol
                .active_budget
                .sandbox
                .clamp_to(clamp_test_pol.ceiling.max_sandbox),
            SandboxKind::Container
        );
        policy.sharing_enabled = true;

        let kp1 = ShellEphemeralKeypair::generate().expect("kp1");
        let kp2 = ShellEphemeralKeypair::generate().expect("kp2");
        let kp3 = ShellEphemeralKeypair::generate().expect("kp3");
        let now = Utc::now().timestamp();

        let sig1 = sign_shell_open(
            &client_keys,
            "acct-1",
            "dev-client",
            "dev-node",
            &kp1.public_b64(),
            None,
            now,
        );
        mgr.open_session(
            &node_id,
            &peer_keys,
            &policy,
            outgoing.clone(),
            "sh-one".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp1.public_b64(),
            None,
            now,
            sig1,
        )
        .await;
        let ready1 = outgoing.pop_front().expect("ready1");
        let node_pub1 = match ready1 {
            NodeClientMessage::ShellReady {
                session_id,
                node_ephemeral_x25519_pub_b64,
                sandbox,
                node_signature_b64,
            } => {
                assert_eq!(session_id, "sh-one");
                assert_eq!(sandbox, SandboxKind::Process);
                verify_shell_ready(
                    &node_keys.public().signing,
                    "acct-1",
                    &session_id,
                    "dev-client",
                    "dev-node",
                    &kp1.public_b64(),
                    &node_ephemeral_x25519_pub_b64,
                    sandbox,
                    &node_signature_b64,
                )
                .expect("node ready sig verifies");
                node_ephemeral_x25519_pub_b64
            }
            other => panic!("expected ShellReady, got {other:?}"),
        };

        let sig2 = sign_shell_open(
            &client_keys,
            "acct-1",
            "dev-client",
            "dev-node",
            &kp2.public_b64(),
            None,
            now,
        );
        mgr.open_session(
            &node_id,
            &peer_keys,
            &policy,
            outgoing.clone(),
            "sh-two".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp2.public_b64(),
            None,
            now,
            sig2,
        )
        .await;
        assert!(matches!(
            outgoing.pop_front(),
            Some(NodeClientMessage::ShellReady { .. })
        ));
        assert_eq!(mgr.active_count(), 2);

        // 3rd session must be rejected by MAX_CONCURRENT_SHELLS = 2.
        let sig3 = sign_shell_open(
            &client_keys,
            "acct-1",
            "dev-client",
            "dev-node",
            &kp3.public_b64(),
            None,
            now,
        );
        mgr.open_session(
            &node_id,
            &peer_keys,
            &policy,
            outgoing.clone(),
            "sh-three".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp3.public_b64(),
            None,
            now,
            sig3,
        )
        .await;
        match outgoing.pop_front() {
            Some(NodeClientMessage::ShellClosed {
                session_id, reason, ..
            }) => {
                assert_eq!(session_id, "sh-three");
                assert!(
                    reason
                        .as_deref()
                        .unwrap_or_default()
                        .contains("maximum concurrent shell sessions")
                );
            }
            other => panic!("expected ShellClosed cap error, got {other:?}"),
        }

        // Send encrypted command to session 1 and decrypt output; replay must close session cleanly.
        let mut client1 = ShellCipher::from_handshake("sh-one", ShellRole::Client, kp1, &node_pub1)
            .expect("client1 cipher");
        let (seq0, ct0) = client1.encrypt_next(b"echo unit11-ok\n").expect("enc");
        mgr.handle_input("sh-one", seq0, ct0.clone());

        let mut output_acc = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Some(msg) = outgoing.pop_front() {
                if let NodeClientMessage::ShellOutput {
                    session_id,
                    seq,
                    ciphertext_b64,
                } = msg
                    && session_id == "sh-one"
                {
                    let plain = client1.decrypt(seq, &ciphertext_b64).expect("dec output");
                    output_acc.push_str(&String::from_utf8_lossy(&plain));
                    if output_acc.contains("unit11-ok") {
                        break;
                    }
                }
            } else {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(
            output_acc.contains("unit11-ok"),
            "output was: {output_acc:?}"
        );

        // Replay seq0 to session 1 -> triggers decryption/sequence error and closes session 1.
        mgr.handle_input("sh-one", seq0, ct0);
        let mut saw_closed = false;
        let close_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < close_deadline {
            if let Some(msg) = outgoing.pop_front() {
                if let NodeClientMessage::ShellClosed {
                    session_id, reason, ..
                } = msg
                    && session_id == "sh-one"
                {
                    assert!(
                        reason
                            .as_deref()
                            .unwrap_or_default()
                            .contains("sequence error")
                    );
                    saw_closed = true;
                    break;
                }
            } else {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        assert!(saw_closed, "replay must close session cleanly");

        mgr.close_all();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(mgr.active_count(), 0);
    }

    #[tokio::test]
    async fn shell_manager_rejects_flag_like_container_image() {
        let node_keys = DeviceKeys::generate().expect("node keys");
        let client_keys = DeviceKeys::generate().expect("client keys");
        let node_id = test_identity("dev-node", &node_keys);
        let peer_keys =
            StaticPeerResolver::from_public_keys([("dev-client".to_owned(), client_keys.public())]);

        let mgr = ShellManager::default();
        let outgoing = OutgoingQueue::default();
        let policy = test_policy(true, SandboxKind::Container, true);
        let kp = ShellEphemeralKeypair::generate().expect("kp");
        let now = Utc::now().timestamp();
        let sig = sign_shell_open(
            &client_keys,
            "acct-1",
            "dev-client",
            "dev-node",
            &kp.public_b64(),
            Some("--privileged"),
            now,
        );

        mgr.open_session(
            &node_id,
            &peer_keys,
            &policy,
            outgoing.clone(),
            "sh-bad-img".into(),
            "acct-1".into(),
            "dev-client".into(),
            kp.public_b64(),
            Some("--privileged".into()),
            now,
            sig,
        )
        .await;

        assert_eq!(mgr.active_count(), 0);
        match outgoing.pop_front() {
            Some(NodeClientMessage::ShellClosed {
                session_id, reason, ..
            }) => {
                assert_eq!(session_id, "sh-bad-img");
                assert!(
                    reason
                        .as_deref()
                        .unwrap_or_default()
                        .contains("invalid container image")
                );
            }
            other => panic!("expected ShellClosed, got {other:?}"),
        }
    }
}
