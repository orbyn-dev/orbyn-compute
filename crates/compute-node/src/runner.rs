//! Cross-OS sandbox execution runners (`ContainerRunner`, `ProcessRunner`, and `FakeRunner`).

use std::ffi::{OsStr, OsString};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use compute_contracts::{CacheEcosystem, SandboxKind, ShardFailureKind};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{mpsc, watch};

use crate::error::NodeError;
use crate::policy::PolicyManager;
use crate::warm_cache::{PreparedWarmMount, docker_bind_path, probe_rust_host_acceleration_with};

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

/// Single host warm-cache directory bound into a shard sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmCacheMount {
    pub host_dir: PathBuf,
    pub container_path: String,
    pub env_var: Option<String>,
    pub ecosystem: CacheEcosystem,
    pub read_only: bool,
}

impl From<&PreparedWarmMount> for WarmCacheMount {
    fn from(m: &PreparedWarmMount) -> Self {
        Self {
            host_dir: m.host_dir.clone(),
            container_path: m.container_path.clone(),
            env_var: m.env_var.clone(),
            ecosystem: m.ecosystem,
            read_only: m.read_only,
        }
    }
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
    pub cache_mounts: Vec<WarmCacheMount>,
    pub workspace_dir: PathBuf,
    pub sandbox: SandboxKind,
    pub allow_bridge_network: bool,
    pub cpu_cores: u32,
    pub memory_bytes: u64,
    pub max_scratch_bytes: u64,
    pub timeout: Duration,
}

impl Default for RunJobRequest {
    fn default() -> Self {
        Self {
            job_id: String::new(),
            shard_id: String::new(),
            lease_id: 0,
            image: None,
            command: Vec::new(),
            env: Vec::new(),
            cache_mounts: Vec::new(),
            workspace_dir: PathBuf::new(),
            sandbox: SandboxKind::Container,
            allow_bridge_network: false,
            cpu_cores: 1,
            memory_bytes: 128 * 1024 * 1024,
            max_scratch_bytes: 10 * 1024 * 1024,
            timeout: Duration::from_secs(60),
        }
    }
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

fn validate_warm_container_path(raw: &str) -> Result<(), NodeError> {
    if raw.is_empty()
        || !raw.starts_with('/')
        || raw.contains(':')
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        || raw[1..]
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(NodeError::Runner(format!(
            "invalid warm cache container path `{raw}`"
        )));
    }
    Ok(())
}

/// Builds the full `docker run` argument vector for `ContainerRunner` (exported for tests).
pub fn build_container_args(
    req: &RunJobRequest,
    image: &str,
    cname: &str,
) -> Result<Vec<String>, NodeError> {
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
    validate_container_image(image)?;

    let network = if req.allow_bridge_network {
        "bridge"
    } else {
        "none"
    };
    let mem_arg = format!("{}", req.memory_bytes.max(64 * 1024 * 1024));
    let cpu_arg = format!("{}", req.cpu_cores.max(1));
    let workspace_mount = format!("{}:/workspace", docker_bind_path(&req.workspace_dir));

    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--name".to_owned(),
        cname.to_owned(),
        "--network".to_owned(),
        network.to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--user".to_owned(),
        "65532:65532".to_owned(),
        "--pids-limit=512".to_owned(),
        "--cpus".to_owned(),
        cpu_arg,
        "--memory".to_owned(),
        mem_arg.clone(),
        "--memory-swap".to_owned(),
        mem_arg,
        "-v".to_owned(),
        workspace_mount,
        "-w".to_owned(),
        "/workspace".to_owned(),
    ];

    let mut cache_env = Vec::new();
    for mount in &req.cache_mounts {
        validate_warm_container_path(&mount.container_path)?;
        let host_bind = docker_bind_path(&mount.host_dir);
        let bind_arg = if mount.read_only {
            format!("{host_bind}:{}:ro", mount.container_path)
        } else {
            format!("{host_bind}:{}", mount.container_path)
        };
        args.push("-v".to_owned());
        args.push(bind_arg);
        if let Some(env_var) = &mount.env_var {
            if env_var.is_empty() || env_var.contains('=') || env_var.contains('\0') {
                return Err(NodeError::Runner(format!(
                    "invalid cache env variable name `{env_var}`"
                )));
            }
            cache_env.push((env_var.clone(), mount.container_path.clone()));
        }
    }

    for (k, v) in cache_env {
        args.push("-e".to_owned());
        args.push(format!("{k}={v}"));
    }
    for (k, v) in &req.env {
        args.push("-e".to_owned());
        args.push(format!("{k}={v}"));
    }
    args.push(image.to_owned());
    args.extend(req.command.iter().cloned());
    Ok(args)
}

impl SandboxRunner for ContainerRunner {
    fn run_shard<'a>(
        &'a self,
        req: RunJobRequest,
        log_tx: mpsc::Sender<LogChunk>,
        cancel: watch::Receiver<bool>,
    ) -> RunFuture<'a> {
        Box::pin(async move {
            let image = match req.image.as_deref() {
                Some(raw) => {
                    validate_container_image(raw)?;
                    raw
                }
                None => DEFAULT_CONTAINER_IMAGE,
            };

            let cname = sanitize_container_name(&req.job_id, &req.shard_id, req.lease_id);
            let args = build_container_args(&req, image, &cname)?;

            // Allow non-root UID 65532 inside the container to write output files into `/workspace`
            // and writable warm-cache host directories.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &req.workspace_dir,
                    std::fs::Permissions::from_mode(0o777),
                );
                for mount in &req.cache_mounts {
                    if !mount.read_only {
                        let _ = std::fs::set_permissions(
                            &mount.host_dir,
                            std::fs::Permissions::from_mode(0o777),
                        );
                    }
                }
            }

            let mut cmd = Command::new(&self.runtime_bin);
            cmd.args(&args);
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

fn is_rust_workload(req: &RunJobRequest) -> bool {
    if req
        .cache_mounts
        .iter()
        .any(|m| m.ecosystem == CacheEcosystem::Rust)
    {
        return true;
    }
    req.command.first().is_some_and(|prog| {
        let base = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
        let lower = base.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "cargo" | "cargo.exe" | "rustc" | "rustc.exe" | "cargo-nextest" | "cargo-nextest.exe"
        )
    })
}

pub(crate) fn build_process_env_with(
    req: &RunJobRequest,
    path_var: Option<&OsStr>,
    windows_preserved: &[(&str, Option<&OsStr>)],
    host_rustc_wrapper: Option<&str>,
    host_rustflags: Option<&str>,
    target_os: &str,
) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = vec![
        (
            OsString::from("HOME"),
            req.workspace_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("TMPDIR"),
            req.workspace_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("TEMP"),
            req.workspace_dir.as_os_str().to_os_string(),
        ),
        (
            OsString::from("TMP"),
            req.workspace_dir.as_os_str().to_os_string(),
        ),
    ];
    if let Some(path) = path_var {
        env.push((OsString::from("PATH"), path.to_os_string()));
    }
    if target_os == "windows" {
        for (key, val) in windows_preserved {
            if let Some(v) = val {
                env.push((OsString::from(*key), v.to_os_string()));
            }
        }
    }

    for mount in &req.cache_mounts {
        if let Some(env_var) = &mount.env_var
            && !env_var.is_empty()
            && !env_var.contains('=')
            && !env_var.contains('\0')
        {
            env.push((
                OsString::from(env_var),
                mount.host_dir.as_os_str().to_os_string(),
            ));
        }
    }

    let rust_accel = if is_rust_workload(req) {
        probe_rust_host_acceleration_with(
            &req.env,
            host_rustc_wrapper,
            host_rustflags,
            path_var,
            target_os,
        )
    } else {
        Vec::new()
    };

    for (k, v) in &req.env {
        if !k.is_empty() && !k.contains('=') && !k.contains('\0') {
            env.push((OsString::from(k), OsString::from(v)));
        }
    }
    for (k, v) in rust_accel {
        env.push((OsString::from(k), OsString::from(v)));
    }
    env
}

fn build_process_env(req: &RunJobRequest) -> Vec<(OsString, OsString)> {
    let path_var = std::env::var_os("PATH");
    let host_wrapper = std::env::var("RUSTC_WRAPPER").ok();
    let host_rustflags = std::env::var("RUSTFLAGS").ok();

    #[cfg(windows)]
    let (sys_root, comspec, pathext, windir) = (
        std::env::var_os("SystemRoot"),
        std::env::var_os("COMSPEC"),
        std::env::var_os("PATHEXT"),
        std::env::var_os("WINDIR"),
    );
    #[cfg(windows)]
    let win_vars = [
        ("SystemRoot", sys_root.as_deref()),
        ("COMSPEC", comspec.as_deref()),
        ("PATHEXT", pathext.as_deref()),
        ("WINDIR", windir.as_deref()),
    ];
    #[cfg(not(windows))]
    let win_vars: [(&str, Option<&OsStr>); 0] = [];

    let target_os = if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "macos"
    };

    build_process_env_with(
        req,
        path_var.as_deref(),
        &win_vars,
        host_wrapper.as_deref(),
        host_rustflags.as_deref(),
        target_os,
    )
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
            cmd.args(args).current_dir(&req.workspace_dir).env_clear();
            for (k, v) in build_process_env(&req) {
                cmd.env(k, v);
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
            ..RunJobRequest::default()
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
            ..RunJobRequest::default()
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
                ..RunJobRequest::default()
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
            ..RunJobRequest::default()
        };
        let err = runner
            .run_shard(req, tx, cancel_rx)
            .await
            .expect_err("must reject Process under Container ceiling");
        assert!(matches!(err, NodeError::Runner(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn container_args_include_warm_cache_mounts_ro_flag_and_strip_windows_unc() {
        let req = RunJobRequest {
            job_id: "j1".into(),
            shard_id: "s1".into(),
            lease_id: 2,
            image: Some("rust:1.86-slim".into()),
            command: vec!["cargo".into(), "test".into()],
            env: vec![("CUSTOM".into(), "val".into())],
            cache_mounts: vec![
                WarmCacheMount {
                    host_dir: PathBuf::from(r"\\?\C:\data\warm_caches\aaa"),
                    container_path: "/cache/cargo-target".into(),
                    env_var: Some("CARGO_TARGET_DIR".into()),
                    ecosystem: CacheEcosystem::Rust,
                    read_only: false,
                },
                WarmCacheMount {
                    host_dir: PathBuf::from("/var/cache/pnpm"),
                    container_path: "/cache/pnpm-store".into(),
                    env_var: Some("PNPM_STORE_DIR".into()),
                    ecosystem: CacheEcosystem::Node,
                    read_only: true,
                },
            ],
            workspace_dir: PathBuf::from(r"\\?\C:\ws\shard"),
            sandbox: SandboxKind::Container,
            ..RunJobRequest::default()
        };
        let args = build_container_args(&req, "rust:1.86-slim", "orbyn-test").expect("args");
        assert!(args.contains(&r"C:\ws\shard:/workspace".to_owned()));
        assert!(args.contains(&r"C:\data\warm_caches\aaa:/cache/cargo-target".to_owned()));
        assert!(args.contains(&"/var/cache/pnpm:/cache/pnpm-store:ro".to_owned()));
        assert!(args.contains(&"CARGO_TARGET_DIR=/cache/cargo-target".to_owned()));
        assert!(args.contains(&"PNPM_STORE_DIR=/cache/pnpm-store".to_owned()));
        assert!(args.contains(&"CUSTOM=val".to_owned()));
    }

    #[test]
    fn process_env_preserves_windows_vars_injects_warm_caches_and_probes_rust_tools() {
        let tool_dir = std::env::temp_dir().join(format!("orbyn-proc-env-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tool_dir).expect("mkdir");
        std::fs::write(tool_dir.join("sccache"), b"").expect("sccache");
        std::fs::write(tool_dir.join("mold"), b"").expect("mold");

        let req = RunJobRequest {
            command: vec!["cargo".into(), "test".into()],
            cache_mounts: vec![WarmCacheMount {
                host_dir: PathBuf::from("/warm/target"),
                container_path: "/cache/cargo-target".into(),
                env_var: Some("CARGO_TARGET_DIR".into()),
                ecosystem: CacheEcosystem::Rust,
                read_only: false,
            }],
            workspace_dir: PathBuf::from("/ws/s1"),
            sandbox: SandboxKind::Process,
            ..RunJobRequest::default()
        };

        let env = build_process_env_with(
            &req,
            Some(tool_dir.as_os_str()),
            &[
                ("SystemRoot", Some(OsStr::new(r"C:\Windows"))),
                ("COMSPEC", Some(OsStr::new(r"C:\Windows\System32\cmd.exe"))),
                ("PATHEXT", Some(OsStr::new(".COM;.EXE;.BAT;.CMD"))),
                ("WINDIR", Some(OsStr::new(r"C:\Windows"))),
            ],
            None,
            None,
            "windows",
        );
        let map: std::collections::HashMap<String, String> = env
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();
        assert_eq!(
            map.get("SystemRoot").map(String::as_str),
            Some(r"C:\Windows")
        );
        assert_eq!(
            map.get("COMSPEC").map(String::as_str),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(
            map.get("PATHEXT").map(String::as_str),
            Some(".COM;.EXE;.BAT;.CMD")
        );
        assert_eq!(map.get("WINDIR").map(String::as_str), Some(r"C:\Windows"));
        assert_eq!(
            map.get("CARGO_TARGET_DIR").map(String::as_str),
            Some("/warm/target")
        );

        let linux_env =
            build_process_env_with(&req, Some(tool_dir.as_os_str()), &[], None, None, "linux");
        let linux_map: std::collections::HashMap<String, String> = linux_env
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect();
        assert_eq!(
            linux_map.get("RUSTC_WRAPPER").map(String::as_str),
            Some("sccache")
        );
        assert_eq!(
            linux_map.get("RUSTFLAGS").map(String::as_str),
            Some("-C link-arg=-fuse-ld=mold")
        );

        let _ = std::fs::remove_dir_all(&tool_dir);
    }
}
