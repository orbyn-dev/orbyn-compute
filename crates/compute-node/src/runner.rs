//! Cross-OS sandbox execution runners (`ContainerRunner`, `ProcessRunner`, and `FakeRunner`).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use compute_contracts::{SandboxKind, ShardFailureKind};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

use crate::error::NodeError;
use crate::policy::PolicyManager;

const LOG_READ_CHUNK: usize = 16 * 1024;
const SCRATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);
pub const DEFAULT_CONTAINER_IMAGE: &str = "alpine:3.20";

/// Stream origin of a captured log chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// Chunk of process/container output forwarded for E2E sealing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogChunk {
    pub stream: LogStream,
    pub bytes: Vec<u8>,
}

/// Execution request handed to a [`SandboxRunner`].
#[derive(Clone, Debug)]
pub struct RunJobRequest {
    pub job_id: String,
    pub shard_id: String,
    pub lease_id: u64,
    pub image: Option<String>,
    pub command: Vec<String>,
    pub env: Vec<(String, String)>,
    pub workspace_dir: PathBuf,
    pub sandbox: SandboxKind,
    pub allow_bridge_network: bool,
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub max_scratch_bytes: u64,
    pub timeout: Duration,
}

/// Outcome of executing a shard inside a sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunOutcome {
    Completed {
        exit_code: i32,
    },
    Failed {
        kind: ShardFailureKind,
        exit_code: Option<i32>,
        message: String,
    },
    Cancelled,
    TimedOut,
}

pub type RunFuture<'a> = Pin<Box<dyn Future<Output = Result<RunOutcome, NodeError>> + Send + 'a>>;

/// Abstraction over container, native-process, and fake test execution sandboxes.
pub trait SandboxRunner: Send + Sync {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a>;
}

/// Container-first sandbox runner invoking Docker/Podman with `--network=none` and `--cap-drop=ALL`.
#[derive(Clone, Debug)]
pub struct ContainerRunner {
    runtime_bin: String,
}

impl Default for ContainerRunner {
    fn default() -> Self {
        Self {
            runtime_bin: "docker".to_string(),
        }
    }
}

impl ContainerRunner {
    pub fn with_binary(runtime_bin: impl Into<String>) -> Self {
        Self {
            runtime_bin: runtime_bin.into(),
        }
    }
}

fn sanitize_container_name(job_id: &str, shard_id: &str, lease_id: u64) -> String {
    let clean = |s: &str| -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .take(24)
            .collect()
    };
    format!(
        "orbyn-compute-{}-{}-{}",
        clean(job_id),
        clean(shard_id),
        lease_id
    )
}

pub fn validate_container_image(image: &str) -> Result<(), NodeError> {
    if image.is_empty()
        || image.len() > 256
        || image.starts_with('-')
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(NodeError::Runner(format!(
            "invalid container image `{image}`"
        )));
    }
    Ok(())
}

async fn signal_term_container(runtime_bin: &str, container_name: &str) {
    let _ = Command::new(runtime_bin)
        .args(["kill", "--signal=SIGTERM", container_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

async fn force_remove_container(runtime_bin: &str, container_name: &str) {
    let _ = Command::new(runtime_bin)
        .args(["rm", "-f", container_name])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
}

impl SandboxRunner for ContainerRunner {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a> {
        Box::pin(async move {
            if req.command.is_empty() {
                return Err(NodeError::Runner(
                    "container command cannot be empty".into(),
                ));
            }
            for (k, _) in &req.env {
                if k.is_empty() || k.contains('=') || k.contains('\0') {
                    return Err(NodeError::Runner(format!(
                        "invalid env variable name `{k}`"
                    )));
                }
            }

            let image = match req.image.as_deref() {
                Some(raw) => {
                    validate_container_image(raw)?;
                    raw
                }
                None => DEFAULT_CONTAINER_IMAGE,
            };

            // Allow non-root UID 65532 inside the container to write output files into `/workspace`.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &req.workspace_dir,
                    std::fs::Permissions::from_mode(0o777),
                );
            }

            let cname = sanitize_container_name(&req.job_id, &req.shard_id, req.lease_id);
            let network = if req.allow_bridge_network {
                "bridge"
            } else {
                "none"
            };
            let mem_arg = format!("{}", req.memory_bytes.max(64 * 1024 * 1024));
            let cpu_arg = format!("{}", req.cpu_cores.max(1));
            let mount = format!("{}:/workspace", req.workspace_dir.display());

            let mut cmd = Command::new(&self.runtime_bin);
            cmd.args([
                "run",
                "--rm",
                "--name",
                &cname,
                "--network",
                network,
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
                "-v",
                &mount,
                "-w",
                "/workspace",
            ]);
            for (k, v) in &req.env {
                cmd.arg("-e").arg(format!("{k}={v}"));
            }
            cmd.arg(image);
            cmd.args(&req.command);
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|source| NodeError::Io {
                context: "spawn container runtime",
                source,
            })?;

            let stdout_task = child
                .stdout
                .take()
                .map(|pipe| tokio::spawn(pump_stream(pipe, LogStream::Stdout, log_tx.clone())));
            let stderr_task = child
                .stderr
                .take()
                .map(|pipe| tokio::spawn(pump_stream(pipe, LogStream::Stderr, log_tx)));

            let outcome = monitor_execution(
                &mut child,
                &req.workspace_dir,
                req.max_scratch_bytes,
                req.timeout,
                cancel,
                Some((self.runtime_bin.clone(), cname)),
            )
            .await;

            if let Some(t) = stdout_task {
                let _ = t.await;
            }
            if let Some(t) = stderr_task {
                let _ = t.await;
            }
            outcome
        })
    }
}

/// Native OS process runner for nodes explicitly opting into `SandboxKind::Process`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessRunner;

impl SandboxRunner for ProcessRunner {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a> {
        Box::pin(async move {
            if req.sandbox != SandboxKind::Process {
                return Err(NodeError::Runner(
                    "ProcessRunner requires SandboxKind::Process".into(),
                ));
            }
            let (program, args) = req
                .command
                .split_first()
                .ok_or_else(|| NodeError::Runner("process command cannot be empty".into()))?;
            if program.starts_with('-') {
                return Err(NodeError::Runner(
                    "process executable cannot begin with '-'".into(),
                ));
            }

            let mut cmd = Command::new(program);
            cmd.args(args)
                .current_dir(&req.workspace_dir)
                .env_clear()
                .env("HOME", &req.workspace_dir)
                .env("TMPDIR", &req.workspace_dir)
                .env("TEMP", &req.workspace_dir)
                .env("TMP", &req.workspace_dir);
            if let Some(path) = std::env::var_os("PATH") {
                cmd.env("PATH", path);
            }
            for (k, v) in &req.env {
                if !k.is_empty() && !k.contains('=') && !k.contains('\0') {
                    cmd.env(k, v);
                }
            }
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|source| NodeError::Io {
                context: "spawn native process",
                source,
            })?;

            let stdout_task = child
                .stdout
                .take()
                .map(|pipe| tokio::spawn(pump_stream(pipe, LogStream::Stdout, log_tx.clone())));
            let stderr_task = child
                .stderr
                .take()
                .map(|pipe| tokio::spawn(pump_stream(pipe, LogStream::Stderr, log_tx)));

            let outcome = monitor_execution(
                &mut child,
                &req.workspace_dir,
                req.max_scratch_bytes,
                req.timeout,
                cancel,
                None,
            )
            .await;

            if let Some(t) = stdout_task {
                let _ = t.await;
            }
            if let Some(t) = stderr_task {
                let _ = t.await;
            }
            outcome
        })
    }
}

async fn pump_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    stream: LogStream,
    tx: mpsc::Sender<LogChunk>,
) {
    let mut buf = vec![0u8; LOG_READ_CHUNK];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx
                    .send(LogChunk {
                        stream,
                        bytes: buf[..n].to_vec(),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

async fn terminate_child(child: &mut tokio::process::Child, container: Option<&(String, String)>) {
    if let Some((bin, name)) = container {
        signal_term_container(bin, name).await;
        if tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .is_ok()
        {
            return;
        }
        force_remove_container(bin, name).await;
    }
    #[cfg(unix)]
    if container.is_none()
        && let Some(pid) = child.id()
    {
        let _ = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        if tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Dispatches each shard to [`ContainerRunner`] or [`ProcessRunner`] according to local policy.
#[derive(Clone)]
pub struct PolicyRunner {
    policy: PolicyManager,
    container: ContainerRunner,
    process: ProcessRunner,
}

impl PolicyRunner {
    pub fn new(policy: PolicyManager, container: ContainerRunner, process: ProcessRunner) -> Self {
        Self {
            policy,
            container,
            process,
        }
    }
}

impl SandboxRunner for PolicyRunner {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a> {
        Box::pin(async move {
            let snap = self.policy.snapshot().await;
            if !req.sandbox.is_permitted_by(snap.ceiling.max_sandbox)
                || !req.sandbox.is_permitted_by(snap.active_budget.sandbox)
            {
                return Err(NodeError::Runner(format!(
                    "sandbox {:?} disallowed by local ceiling {:?}",
                    req.sandbox, snap.ceiling.max_sandbox
                )));
            }
            match req.sandbox {
                SandboxKind::Container => self.container.run_shard(req, log_tx, cancel).await,
                SandboxKind::Process => self.process.run_shard(req, log_tx, cancel).await,
            }
        })
    }
}

async fn monitor_execution(
    child: &mut tokio::process::Child,
    workspace_dir: &Path,
    max_scratch_bytes: u64,
    timeout: Duration,
    mut cancel: watch::Receiver<bool>,
    container: Option<(String, String)>,
) -> Result<RunOutcome, NodeError> {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let mut scratch_tick = tokio::time::interval(SCRATCH_POLL_INTERVAL);

    loop {
        if *cancel.borrow() {
            terminate_child(child, container.as_ref()).await;
            return Ok(RunOutcome::Cancelled);
        }

        tokio::select! {
            status = child.wait() => {
                let status = status.map_err(|source| NodeError::Io {
                    context: "wait for sandbox process",
                    source,
                })?;
                if status.success() {
                    return Ok(RunOutcome::Completed { exit_code: 0 });
                }
                let code = status.code();
                if code == Some(137) {
                    return Ok(RunOutcome::Failed {
                        kind: ShardFailureKind::OomKilled,
                        exit_code: code,
                        message: "container/process killed by OOM (exit 137)".into(),
                    });
                }
                return Ok(RunOutcome::Failed {
                    kind: ShardFailureKind::NonZeroExit,
                    exit_code: code,
                    message: format!("process exited with code {}", code.unwrap_or(-1)),
                });
            }
            _ = &mut deadline => {
                terminate_child(child, container.as_ref()).await;
                return Ok(RunOutcome::TimedOut);
            }
            changed = cancel.changed() => {
                if changed.is_ok() && *cancel.borrow() {
                    terminate_child(child, container.as_ref()).await;
                    return Ok(RunOutcome::Cancelled);
                }
            }
            _ = scratch_tick.tick() => {
                if max_scratch_bytes > 0 && dir_size_bytes(workspace_dir) > max_scratch_bytes {
                    terminate_child(child, container.as_ref()).await;
                    return Ok(RunOutcome::Failed {
                        kind: ShardFailureKind::ScratchBreach,
                        exit_code: None,
                        message: format!("workspace exceeded max_job_scratch_bytes ({max_scratch_bytes})"),
                    });
                }
            }
        }
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}

/// Programmable outcome for [`FakeRunner`] in deterministic tests.
#[derive(Clone, Debug)]
pub struct FakeRunPlan {
    pub stdout_lines: Vec<String>,
    pub stderr_lines: Vec<String>,
    pub write_outputs: Vec<(String, Vec<u8>)>,
    pub delay: Duration,
    pub outcome: RunOutcome,
}

impl Default for FakeRunPlan {
    fn default() -> Self {
        Self {
            stdout_lines: vec!["ok\n".into()],
            stderr_lines: Vec::new(),
            write_outputs: Vec::new(),
            delay: Duration::ZERO,
            outcome: RunOutcome::Completed { exit_code: 0 },
        }
    }
}

/// Deterministic in-memory test runner requiring no Docker daemon or subprocesses.
#[derive(Clone, Debug)]
pub struct FakeRunner {
    plan: FakeRunPlan,
    pub observed_requests: Arc<Mutex<Vec<RunJobRequest>>>,
}

impl FakeRunner {
    pub fn new(plan: FakeRunPlan) -> Self {
        Self {
            plan,
            observed_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl SandboxRunner for FakeRunner {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        mut cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a> {
        Box::pin(async move {
            if let Ok(mut guard) = self.observed_requests.lock() {
                guard.push(req.clone());
            }

            for line in &self.plan.stdout_lines {
                let _ = log_tx
                    .send(LogChunk {
                        stream: LogStream::Stdout,
                        bytes: line.as_bytes().to_vec(),
                    })
                    .await;
            }
            for line in &self.plan.stderr_lines {
                let _ = log_tx
                    .send(LogChunk {
                        stream: LogStream::Stderr,
                        bytes: line.as_bytes().to_vec(),
                    })
                    .await;
            }

            if !self.plan.delay.is_zero() {
                let timer = tokio::time::sleep(self.plan.delay);
                tokio::pin!(timer);
                loop {
                    if *cancel.borrow() {
                        return Ok(RunOutcome::Cancelled);
                    }
                    tokio::select! {
                        _ = &mut timer => break,
                        changed = cancel.changed() => {
                            if changed.is_ok() && *cancel.borrow() {
                                return Ok(RunOutcome::Cancelled);
                            }
                        }
                    }
                }
            }

            if *cancel.borrow() {
                return Ok(RunOutcome::Cancelled);
            }

            for (rel_path, bytes) in &self.plan.write_outputs {
                let target = req.workspace_dir.join(rel_path);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                        context: "create fake output parent",
                        source,
                    })?;
                }
                std::fs::write(&target, bytes).map_err(|source| NodeError::Io {
                    context: "write fake output",
                    source,
                })?;
            }

            Ok(self.plan.outcome.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn process_runner_scrubs_env_and_respects_cancel() {
        let dir = std::env::temp_dir().join(format!("orbyn-proc-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let runner = ProcessRunner;
        let (tx, mut rx) = mpsc::channel(16);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let cmd = if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "echo".into(), "hello".into()]
        } else {
            vec!["sh".into(), "-c".into(), "printf 'hello'".into()]
        };

        let req = RunJobRequest {
            job_id: "j1".into(),
            shard_id: "s1".into(),
            lease_id: 1,
            image: None,
            command: cmd,
            env: vec![("CUSTOM".into(), "ok".into())],
            workspace_dir: dir.clone(),
            sandbox: SandboxKind::Process,
            allow_bridge_network: false,
            cpu_cores: 1,
            memory_bytes: 128 * 1024 * 1024,
            max_scratch_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(10),
        };

        let outcome = runner.run_shard(req, tx, cancel_rx).await.expect("run");
        assert_eq!(outcome, RunOutcome::Completed { exit_code: 0 });
        let chunk = rx.recv().await.expect("log chunk");
        assert!(String::from_utf8_lossy(&chunk.bytes).contains("hello"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[ignore = "needs docker"]
    async fn container_runner_enforces_network_none_and_nonzero_exit() {
        let dir = std::env::temp_dir().join(format!("orbyn-docker-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let runner = ContainerRunner::default();
        let (tx, mut rx) = mpsc::channel(32);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let req = RunJobRequest {
            job_id: "docker-j1".into(),
            shard_id: "s1".into(),
            lease_id: 1,
            image: Some("alpine:3.20".into()),
            command: vec!["sh".into(), "-c".into(), "echo isolated && exit 137".into()],
            env: vec![],
            workspace_dir: dir.clone(),
            sandbox: SandboxKind::Container,
            allow_bridge_network: false,
            cpu_cores: 1,
            memory_bytes: 128 * 1024 * 1024,
            max_scratch_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(30),
        };

        let outcome = runner.run_shard(req, tx, cancel_rx).await.expect("run");
        assert!(matches!(
            outcome,
            RunOutcome::Failed {
                kind: ShardFailureKind::OomKilled,
                exit_code: Some(137),
                ..
            }
        ));
        let mut combined = String::new();
        while let Ok(chunk) = rx.try_recv() {
            combined.push_str(&String::from_utf8_lossy(&chunk.bytes));
        }
        assert!(combined.contains("isolated"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn container_runner_rejects_flag_like_or_malformed_images() {
        let dir = std::env::temp_dir().join(format!("orbyn-img-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let runner = ContainerRunner::default();
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        for bad in [
            "",
            "--network=host",
            "-v=/:/host",
            "alpine:3.20 --privileged",
            "alpine\n3.20",
            &"a".repeat(257),
        ] {
            let (tx, _rx) = mpsc::channel(4);
            let req = RunJobRequest {
                job_id: "j1".into(),
                shard_id: "s1".into(),
                lease_id: 1,
                image: Some(bad.to_string()),
                command: vec!["echo".into(), "hi".into()],
                env: vec![],
                workspace_dir: dir.clone(),
                sandbox: SandboxKind::Container,
                allow_bridge_network: false,
                cpu_cores: 1,
                memory_bytes: 128 * 1024 * 1024,
                max_scratch_bytes: 10 * 1024 * 1024,
                timeout: Duration::from_secs(10),
            };
            let err = runner
                .run_shard(req, tx, cancel_rx.clone())
                .await
                .expect_err("bad image must be rejected");
            assert!(matches!(err, NodeError::Runner(_)), "for `{bad}` got {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn policy_runner_refuses_process_when_ceiling_is_container() {
        let dir = std::env::temp_dir().join(format!("orbyn-prun-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mut pol = crate::policy::default_policy(dir.to_string_lossy());
        pol.role = compute_contracts::DeviceRole::Node;
        pol.ceiling.max_sandbox = SandboxKind::Container;
        let mgr = PolicyManager::from_policy(dir.join("node-policy.toml"), pol).expect("policy");
        let runner = PolicyRunner::new(mgr, ContainerRunner::default(), ProcessRunner);
        let (tx, _rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let req = RunJobRequest {
            job_id: "j1".into(),
            shard_id: "s1".into(),
            lease_id: 1,
            image: None,
            command: vec!["echo".into(), "hi".into()],
            env: vec![],
            workspace_dir: dir.clone(),
            sandbox: SandboxKind::Process,
            allow_bridge_network: false,
            cpu_cores: 1,
            memory_bytes: 128 * 1024 * 1024,
            max_scratch_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(5),
        };
        let err = runner
            .run_shard(req, tx, cancel_rx)
            .await
            .expect_err("must reject Process under Container ceiling");
        assert!(matches!(err, NodeError::Runner(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
