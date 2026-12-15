//! Clap CLI definitions and size/argument parsers for `orbyn-compute`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use compute_contracts::{
    CacheEcosystem, CacheMode, CacheMountSpec, DeviceRole, FailurePolicy, JobPriority,
    PolitenessMode, PresetCategory, RetryPolicy, SandboxKind, ShardConstraints, ShardEdge,
};
use compute_core::cache_policy::normalize_and_validate_mount;
use compute_core::workflows::TestFramework;
use serde::Deserialize;

#[derive(Parser, Debug)]
#[command(
    name = "orbyn-compute",
    version,
    about = "Orbyn Compute CLI, worker node daemon, and job client"
)]
pub struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Override config directory containing `node-policy.toml` and `identity.json`.
    #[arg(long, global = true, env = "ORBYN_COMPUTE_CONFIG_DIR")]
    pub config_dir: Option<PathBuf>,

    /// Override local daemon IPC socket/pipe endpoint.
    #[arg(long, global = true, env = "ORBYN_COMPUTE_IPC")]
    pub ipc_endpoint: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Publish checks from an approved workflow using a GitHub App.
    Github(crate::github::Args),
    /// Manage local Git-backed changes. Pass a JSON request with an op field.
    Change {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        request: String,
    },
    /// Verify an immutable candidate against its declared checks.
    Verify {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        candidate: String,
        /// JSON map from check name to a container command, image and platform.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Compare a failure against the pinned base for deterministic checks.
        #[arg(long)]
        compare_base: bool,
        /// Return the subscription immediately after submitting remote checks.
        #[arg(long, conflicts_with = "resume")]
        detach: bool,
        /// Resume a previous subscription against the same policy and candidate.
        #[arg(long)]
        resume: Option<String>,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Inspect live task costs or choose a shard count from a JSON estimate.
    #[command(visible_alias = "estimate")]
    Optimize { estimate: String },
    /// Explain where a job spent time and which results were reused.
    Explain { job_id: String },
    /// Wait for a Hub job, returning the latest status when the deadline expires.
    Wait {
        job_id: String,
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Summarize measured durations and reuse for recent jobs.
    Efficiency {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Create a new Orbyn account via OPAQUE and register this compute device.
    Signup(SignupArgs),
    /// Verify your pending account email code (or resend a fresh code).
    VerifyEmail(VerifyEmailArgs),
    /// Sign in to Orbyn Engine via OPAQUE and register this compute device.
    Login(LoginArgs),
    /// Pair this machine using a 60-second single-use pairing code from another signed-in device.
    Pair(PairArgs),
    /// List or manage trusted devices on your Orbyn account.
    Devices(DevicesArgs),
    /// Sign out locally (and optionally forget device keys).
    Logout(LogoutArgs),
    /// Configure, start, pause, or drain the local worker node.
    Node(NodeArgs),
    /// Instantly toggle compute sharing on or off for `role=both|node`.
    Share(ShareArgs),
    /// Install, inspect, or remove the OS background service.
    Service(ServiceArgs),
    /// Inspect or prune the local CAS blob cache.
    Cache(CacheArgs),
    /// List registered compute nodes on your account.
    Nodes,
    /// Submit an E2E-encrypted job to run on a matching node.
    Run(RunArgs),
    /// Auto-detect Cargo/Pytest/Vitest and run sharded encrypted tests across idle nodes.
    Test(TestArgs),
    /// Watch a directory for content changes and re-run an E2E-encrypted command over CAS.
    Watch(WatchArgs),
    /// List curated build and AI workload presets (images, commands, GPU/VRAM defaults).
    Presets(PresetsArgs),
    /// Submit an E2E-encrypted multi-shard fan-out job (LPT work-stealing).
    Fanout(FanoutArgs),
    /// Submit an E2E-encrypted multi-stage DAG job over BLAKE3 CAS chunks.
    Dag(DagArgs),
    /// List submitted jobs (summary).
    Jobs(JobsArgs),
    /// Inspect a job's status and shards.
    Status { job_id: String },
    /// Fetch sealed logs for a job.
    Logs(LogsArgs),
    /// Download and verify job artifacts into an output directory.
    Artifacts(ArtifactsArgs),
    /// Cancel a running or queued job.
    Cancel { job_id: String },
    /// Open an interactive E2E-encrypted remote shell on an opt-in node.
    Shell(ShellArgs),
    /// Inspect or control the account job queue and job priority.
    Queue(QueueArgs),
    /// Run or migrate the self-hosted Compute Hub coordinator.
    Hub(HubArgs),
    /// Issue, list, or revoke scoped compute-only worker certificates.
    Worker(WorkerArgs),
    /// Manage or rotate account-scoped `compute.objects` encryption keys (submitter devices only).
    Keys(KeysArgs),
    /// Run the local MCP server (stdio by default, or loopback --http) or print client config.
    Mcp(McpArgs),
    /// Run a parallel fleet git bisect across a commit range without mutating the working tree.
    Bisect(BisectArgs),
    /// Inspect local client-side incremental workspace snapshot lineage.
    Snapshots(SnapshotsArgs),
}

#[derive(Args, Debug)]
pub struct SnapshotsArgs {
    #[command(subcommand)]
    pub action: SnapshotsSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum SnapshotsSubcommand {
    /// List recorded client-side incremental workspace snapshots newest-first.
    List {
        /// Optional workspace directory to filter snapshots by.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Maximum number of snapshots to display.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Args, Debug)]
pub struct KeysArgs {
    #[command(subcommand)]
    pub action: KeysSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum KeysSubcommand {
    /// Rotate the account's `compute.objects` Account Object Key and re-wrap for trusted submitter peers.
    Rotate,
}

#[derive(Args, Debug)]
pub struct WorkerArgs {
    #[command(subcommand)]
    pub action: WorkerSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum WorkerSubcommand {
    /// Issue and register a scoped compute-only worker certificate on Compute Hub.
    IssueCert {
        /// Unique scoped worker device identifier (`[A-Za-z0-9_-]`).
        #[arg(long)]
        name: String,
        /// Certificate lifetime in days.
        #[arg(long, default_value_t = 30)]
        ttl_days: u32,
        /// Output credentials file written with restrictive permissions (`0600` on Unix).
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
    },
    /// List scoped workers registered for your account.
    List,
    /// Revoke a scoped worker certificate and disconnect its live session.
    Revoke { worker_device_id: String },
}

#[derive(Args, Debug)]
pub struct QueueArgs {
    #[command(subcommand)]
    pub action: QueueSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum QueueSubcommand {
    /// Show queue pause state, queued counts, and active worker slots.
    Status,
    /// Pause dispatching new queued jobs across this account.
    Pause,
    /// Resume dispatching queued jobs across this account.
    Resume,
    /// Update the priority of a queued or running job.
    Priority {
        job_id: String,
        #[arg(value_enum)]
        priority: CliJobPriority,
    },
}

#[derive(Args, Debug)]
pub struct HubArgs {
    #[command(subcommand)]
    pub action: HubSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum HubSubcommand {
    /// Apply embedded Postgres SQLx migrations for Compute Hub.
    Migrate,
    /// Start the Compute Hub HTTP/WebSocket coordinator and scheduler.
    Serve,
}

#[derive(Args, Debug)]
pub struct SignupArgs {
    #[arg(long, default_value = "https://api.orbyn.dev")]
    pub engine: String,
    #[arg(long, default_value = "https://compute.orbyn.dev")]
    pub hub: String,
    #[arg(long)]
    pub email: String,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long, default_value = "ORBYN_PASSWORD")]
    pub password_env: String,
    #[arg(long)]
    pub invite: Option<String>,
    #[arg(long)]
    pub device_name: Option<String>,
}

#[derive(Args, Debug)]
pub struct VerifyEmailArgs {
    /// 8-character email verification code (`XXXX-XXXX`).
    #[arg(long, required_unless_present = "resend", conflicts_with = "resend")]
    pub code: Option<String>,
    /// Resend a fresh verification code for the pending sign-up.
    #[arg(long, conflicts_with = "code")]
    pub resend: bool,
}

#[derive(Args, Debug)]
pub struct LoginArgs {
    #[arg(long, default_value = "https://api.orbyn.dev")]
    pub engine: String,
    #[arg(long, default_value = "https://compute.orbyn.dev")]
    pub hub: String,
    #[arg(long)]
    pub email: String,
    #[arg(long)]
    pub password: Option<String>,
    #[arg(long, default_value = "ORBYN_PASSWORD")]
    pub password_env: String,
    #[arg(long)]
    pub device_name: Option<String>,
}

#[derive(Args, Debug)]
pub struct PairArgs {
    /// 8-character pairing code (`XXXX-XXXX`) generated in the Desktop app.
    #[arg(long)]
    pub code: String,
    /// Compute Hub base URL.
    #[arg(long, default_value = "https://compute.orbyn.dev")]
    pub hub: String,
    /// Account password (omit to read from --password-env or interactive prompt).
    #[arg(long)]
    pub password: Option<String>,
    /// Environment variable containing the account password.
    #[arg(long, default_value = "ORBYN_PASSWORD")]
    pub password_env: String,
    /// Optional device name override shown in Fleet.
    #[arg(long)]
    pub device_name: Option<String>,
    /// Role for a new policy only. Choose node or both to enable sharing explicitly.
    #[arg(long, value_enum, default_value_t = CliRole::Client)]
    pub role: CliRole,
}

#[derive(Args, Debug)]
pub struct DevicesArgs {
    #[command(subcommand)]
    pub action: Option<DeviceAction>,
}

#[derive(Subcommand, Debug)]
pub enum DeviceAction {
    /// List the account's devices and whether this device verified each one.
    List,
    /// Show whether this device is trusted or pending, and its 6-digit code when pending.
    Status(DeviceStatusArgs),
    /// Approve a pending device from this trusted device by comparing 6-digit codes.
    Approve(DeviceApproveArgs),
    /// Deny a pending device (a signed removal; needs a sign-in in the last 10 minutes).
    Deny {
        id: String,
    },
    Remove {
        id: String,
    },
}

#[derive(Args, Debug)]
pub struct DeviceStatusArgs {
    /// Keep checking until the trusted device confirms the code (up to 10 minutes).
    #[arg(long)]
    pub wait: bool,
    /// The 6-digit code the trusted device shows; it must match this device's code.
    #[arg(long, value_parser = parse_sas)]
    pub sas: Option<String>,
    /// Accept without a prompt once the trusted device confirmed; requires a matching --sas.
    #[arg(long, requires = "sas")]
    pub yes: bool,
}

#[derive(Args, Debug)]
pub struct DeviceApproveArgs {
    /// Device ID from `orbyn-compute devices list`.
    pub id: String,
    /// The 6-digit code the new device shows; it must match this device's code.
    #[arg(long, value_parser = parse_sas)]
    pub sas: Option<String>,
    /// Approve without a prompt; requires a matching --sas.
    #[arg(long, requires = "sas")]
    pub yes: bool,
}

/// Parses a 6-digit short authentication string.
pub fn parse_sas(raw: &str) -> Result<String, String> {
    let code = raw.trim();
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        Ok(code.to_owned())
    } else {
        Err("expected the 6-digit code shown on the other device".into())
    }
}

#[derive(Args, Debug)]
pub struct LogoutArgs {
    #[arg(long)]
    pub forget: bool,
}

#[derive(Args, Debug)]
pub struct NodeArgs {
    #[command(subcommand)]
    pub action: NodeSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum NodeSubcommand {
    /// Initialize local `node-policy.toml` with explicit role and hard ceilings.
    Init(NodeInitArgs),
    /// Show or update local resource limits.
    Limits(LimitsArgs),
    /// Run the local IPC daemon and outbound Hub worker loop.
    Start(NodeStartArgs),
    /// Pause sharing and abort active leases cleanly.
    Pause,
    /// Stop accepting new leases while letting active leases finish.
    Drain,
    /// Set a human-friendly name for this node (`1..=64` printable characters).
    Rename {
        /// New node name.
        name: String,
    },
    /// Send a Wake-on-LAN magic packet to an offline account node via online LAN peers.
    Wake {
        /// Target device ID shown in `orbyn-compute nodes`.
        device_id: String,
    },
    /// Configure local wall-clock quiet hours when compute sharing pauses automatically.
    QuietHours(QuietHoursArgs),
    /// Configure or clear this machine's Wake-on-LAN MAC address.
    Wol(WolArgs),
}

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("toggle").args(["enable", "disable"])))]
pub struct QuietHoursArgs {
    /// Enable automatic quiet-hours pause window.
    #[arg(long)]
    pub enable: bool,
    /// Disable automatic quiet-hours pause window.
    #[arg(long)]
    pub disable: bool,
    /// Local start hour (0..=23).
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=23))]
    pub start: Option<u8>,
    /// Local end hour (0..=23).
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=23))]
    pub end: Option<u8>,
}

#[derive(Args, Debug)]
#[command(group(clap::ArgGroup::new("wol_action").required(true).args(["mac", "clear"])))]
pub struct WolArgs {
    /// Ethernet MAC address for Wake-on-LAN (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`).
    #[arg(long)]
    pub mac: Option<String>,
    /// Clear configured Wake-on-LAN MAC address.
    #[arg(long)]
    pub clear: bool,
}

#[derive(Args, Debug, Default)]
pub struct NodeStartArgs {
    /// Optional LAN bind address (e.g. `127.0.0.1:9443` or `0.0.0.0:9443`) for direct CAS & offline fallback.
    #[arg(long, value_name = "ADDR")]
    pub lan_listen: Option<SocketAddr>,
    /// Advertised LAN endpoint URL (defaults to `http://<lan-listen>`).
    #[arg(long, value_name = "URL")]
    pub lan_advertise: Option<String>,
    /// Path to scoped worker credentials written by `orbyn-compute worker issue-cert`.
    #[arg(long, value_name = "PATH", env = "ORBYN_COMPUTE_SCOPED_CERT")]
    pub scoped_cert: Option<PathBuf>,
    /// User-idle threshold in seconds for `idle-only` politeness mode.
    #[arg(long, default_value_t = 300)]
    pub idle_after_secs: u64,
    /// Preempt shared/idle-only work while host runs on battery power.
    #[arg(long)]
    pub pause_on_battery: bool,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliRole {
    Client,
    Node,
    Both,
}

impl From<CliRole> for DeviceRole {
    fn from(value: CliRole) -> Self {
        match value {
            CliRole::Client => Self::Client,
            CliRole::Node => Self::Node,
            CliRole::Both => Self::Both,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliPoliteness {
    Dedicated,
    Shared,
    IdleOnly,
}

impl From<CliPoliteness> for PolitenessMode {
    fn from(value: CliPoliteness) -> Self {
        match value {
            CliPoliteness::Dedicated => Self::Dedicated,
            CliPoliteness::Shared => Self::Shared,
            CliPoliteness::IdleOnly => Self::IdleOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliSandbox {
    Container,
    Process,
}

impl From<CliSandbox> for SandboxKind {
    fn from(value: CliSandbox) -> Self {
        match value {
            CliSandbox::Container => Self::Container,
            CliSandbox::Process => Self::Process,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum CliFailurePolicy {
    FailFast,
    ContinueOnError,
}

impl From<CliFailurePolicy> for FailurePolicy {
    fn from(value: CliFailurePolicy) -> Self {
        match value {
            CliFailurePolicy::FailFast => Self::FailFast,
            CliFailurePolicy::ContinueOnError => Self::ContinueOnError,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum CliRetryPolicy {
    Idempotent,
    AtMostOnce,
}

impl From<CliRetryPolicy> for RetryPolicy {
    fn from(value: CliRetryPolicy) -> Self {
        match value {
            CliRetryPolicy::Idempotent => Self::Idempotent,
            CliRetryPolicy::AtMostOnce => Self::AtMostOnce,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum CliJobPriority {
    Background,
    #[value(alias = "normal")]
    Batch,
    #[value(alias = "urgent")]
    Interactive,
}

impl From<CliJobPriority> for JobPriority {
    fn from(value: CliJobPriority) -> Self {
        match value {
            CliJobPriority::Background => Self::Background,
            CliJobPriority::Batch => Self::Batch,
            CliJobPriority::Interactive => Self::Interactive,
        }
    }
}

#[derive(Args, Debug)]
pub struct NodeInitArgs {
    #[arg(long, value_enum)]
    pub role: CliRole,
    #[arg(long, value_enum, default_value = "shared")]
    pub mode: CliPoliteness,
    #[arg(long, default_value_t = 4)]
    pub cpu: u32,
    #[arg(long, default_value = "8GiB")]
    pub ram: String,
    #[arg(long, default_value = "20GiB")]
    pub storage: String,
    #[arg(long, default_value = "15GiB")]
    pub min_free_disk: String,
    #[arg(long, value_enum, default_value = "container")]
    pub sandbox: CliSandbox,
    #[arg(long)]
    pub data_dir: Option<PathBuf>,
    /// Do not overwrite an existing `node-policy.toml`.
    #[arg(long)]
    pub if_missing: bool,
}

#[derive(Args, Debug)]
pub struct LimitsArgs {
    #[command(subcommand)]
    pub action: LimitsSubcommand,
}

#[derive(Subcommand, Debug)]
pub enum LimitsSubcommand {
    Show,
    Set(LimitsSetArgs),
}

#[derive(Args, Debug)]
pub struct LimitsSetArgs {
    /// Required locally to modify hard ceiling caps instead of active live budget.
    #[arg(long)]
    pub ceiling: bool,
    #[arg(long)]
    pub cpu: Option<u32>,
    #[arg(long)]
    pub ram: Option<String>,
    #[arg(long)]
    pub storage: Option<String>,
    #[arg(long)]
    pub min_free_disk: Option<String>,
    #[arg(long, value_enum)]
    pub sandbox: Option<CliSandbox>,
    #[arg(long, value_enum)]
    pub mode: Option<CliPoliteness>,
    /// Maximum concurrent shard leases allowed on this node (`1..=64`).
    #[arg(long)]
    pub max_concurrent: Option<u32>,
    /// Explicitly allow or disallow interactive E2E-encrypted remote shells (`--ceiling` only).
    #[arg(long)]
    pub allow_shell: Option<bool>,
}

#[derive(Args, Debug)]
pub struct ShellArgs {
    /// Target device ID (must have `allow_shell = true` in its local hard ceiling).
    pub device_id: String,
    /// Optional container image when the target node enforces `container` sandbox (default `alpine:3.20`).
    #[arg(long)]
    pub image: Option<String>,
}

#[derive(Args, Debug)]
pub struct ShareArgs {
    #[arg(value_enum)]
    pub state: ShareToggle,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ShareToggle {
    On,
    Off,
}

#[derive(Args, Debug)]
pub struct ServiceArgs {
    #[command(subcommand)]
    pub action: ServiceAction,
}

#[derive(Subcommand, Debug)]
pub enum ServiceAction {
    Install,
    Uninstall,
    Status,
    Logs,
}

#[derive(Args, Debug)]
pub struct CacheArgs {
    #[command(subcommand)]
    pub action: CacheAction,
}

#[derive(Subcommand, Debug)]
pub enum CacheAction {
    Status,
    Prune {
        #[arg(long)]
        target_free: Option<String>,
    },
}

#[derive(Args, Debug)]
pub struct JobsArgs {
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliPresetCategory {
    #[value(name = "build-test")]
    BuildTest,
    #[value(name = "ai-batch")]
    AiBatch,
}

impl From<CliPresetCategory> for PresetCategory {
    fn from(value: CliPresetCategory) -> Self {
        match value {
            CliPresetCategory::BuildTest => Self::BuildTest,
            CliPresetCategory::AiBatch => Self::AiBatch,
        }
    }
}

#[derive(Args, Debug, Default)]
pub struct PresetsArgs {
    /// Optional preset category filter (`build-test` or `ai-batch`).
    #[arg(long, value_enum, ignore_case = true)]
    pub category: Option<CliPresetCategory>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliCacheEcosystem {
    Rust,
    Node,
    Python,
    Go,
    Cxx,
    Custom,
}

impl From<CliCacheEcosystem> for CacheEcosystem {
    fn from(value: CliCacheEcosystem) -> Self {
        match value {
            CliCacheEcosystem::Rust => Self::Rust,
            CliCacheEcosystem::Node => Self::Node,
            CliCacheEcosystem::Python => Self::Python,
            CliCacheEcosystem::Go => Self::Go,
            CliCacheEcosystem::Cxx => Self::Cxx,
            CliCacheEcosystem::Custom => Self::Custom,
        }
    }
}

#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct WarmCacheArgs {
    /// Disable persistent warm dependency/build cache mounts for this job.
    #[arg(long)]
    pub no_warm_cache: bool,
    /// Normalized repository/project scope key for warm cache isolation.
    #[arg(long, value_name = "KEY")]
    pub cache_scope: Option<String>,
    /// Mount warm caches in read-only mode (never write back from shards).
    #[arg(long)]
    pub cache_read_only: bool,
    /// Explicit warm cache mount (`[ecosystem:]key=/container/path[:ENV_VAR]`, repeatable).
    #[arg(long = "cache-mount", value_name = "SPEC")]
    pub cache_mounts: Vec<String>,
    /// Warm cache ecosystem to mount (`rust`, `node`, `python`, `go`, `cxx`, `custom`, repeatable).
    #[arg(
        long = "cache-ecosystem",
        value_enum,
        ignore_case = true,
        value_name = "ECOSYSTEM"
    )]
    pub cache_ecosystems: Vec<CliCacheEcosystem>,
}

#[derive(Args, Debug, Clone)]
pub struct SubmitPlacementArgs {
    #[arg(long)]
    pub os: Option<String>,
    #[arg(long)]
    pub arch: Option<String>,
    #[arg(long)]
    pub gpu: bool,
    /// Minimum free GPU VRAM in GiB required on target node (`0..=1024`).
    #[arg(long, value_name = "GIB", value_parser = clap::value_parser!(u32).range(0..=1024))]
    pub vram_gib: Option<u32>,
    #[arg(long)]
    pub node: Option<String>,
    #[arg(long, value_enum, default_value = "container")]
    pub sandbox: CliSandbox,
    #[arg(long)]
    pub image: Option<String>,
    #[arg(long)]
    pub sync: Option<PathBuf>,
    #[arg(long)]
    pub no_wait: bool,
    #[arg(long, default_value_t = 60)]
    pub wait: u64,
    #[arg(long)]
    pub cache: bool,
    #[arg(long, value_enum, default_value = "interactive")]
    pub priority: CliJobPriority,
    #[arg(long, value_enum, default_value = "idempotent")]
    pub retry_policy: CliRetryPolicy,
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Write full submit-side sync telemetry JSON to this file path.
    #[arg(long, value_name = "PATH")]
    pub stats_json: Option<PathBuf>,
    #[command(flatten)]
    pub warm_cache: WarmCacheArgs,
}

#[derive(Args, Debug)]
pub struct RunArgs {
    #[arg(long)]
    pub os: Option<String>,
    #[arg(long)]
    pub arch: Option<String>,
    #[arg(long)]
    pub gpu: bool,
    /// Minimum free GPU VRAM in GiB required on target node (`0..=1024`).
    #[arg(long, value_name = "GIB", value_parser = clap::value_parser!(u32).range(0..=1024))]
    pub vram_gib: Option<u32>,
    /// Pre-configured build or AI preset ID (see `orbyn-compute presets`).
    #[arg(long, value_name = "ID")]
    pub preset: Option<String>,
    /// Number of parallel generic shards (`1..=64`); expands `{shard_index}`, `{shard_zero_index}`, `{shard_count}` and injects `ORBYN_SHARD_*` env vars.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))]
    pub shards: Option<u16>,
    #[arg(long)]
    pub node: Option<String>,
    #[arg(long, value_enum, default_value = "container")]
    pub sandbox: CliSandbox,
    #[arg(long)]
    pub image: Option<String>,
    #[arg(long)]
    pub sync: Option<PathBuf>,
    #[arg(long)]
    pub no_wait: bool,
    #[arg(long, default_value_t = 60)]
    pub wait: u64,
    #[arg(long)]
    pub cache: bool,
    #[arg(long, value_enum, default_value = "interactive")]
    pub priority: CliJobPriority,
    #[arg(long, value_enum, default_value = "idempotent")]
    pub retry_policy: CliRetryPolicy,
    #[arg(long)]
    pub idempotency_key: Option<String>,
    /// Write full submit-side sync telemetry JSON to this file path.
    #[arg(long, value_name = "PATH")]
    pub stats_json: Option<PathBuf>,
    #[command(flatten)]
    pub warm_cache: WarmCacheArgs,
    /// Optional direct LAN peer endpoint URL for offline execution with zero Hub connectivity.
    #[arg(long, requires = "lan_peer_device", value_name = "URL")]
    pub lan_peer: Option<String>,
    /// Trusted peer device ID corresponding to `--lan-peer`.
    #[arg(long, requires = "lan_peer", value_name = "DEVICE_ID")]
    pub lan_peer_device: Option<String>,
    /// Optional directory to extract verified output artifacts from an offline `--lan-peer` run.
    #[arg(long, value_name = "DIR")]
    pub lan_output: Option<PathBuf>,
    /// Sparse checkout path prefixes (repeatable); materializes only matching files and subtrees.
    #[arg(long = "sparse", value_name = "PATH")]
    pub sparse: Vec<String>,
    #[arg(last = true, required_unless_present = "preset")]
    pub command: Vec<String>,
}

impl RunArgs {
    /// Projects `RunArgs` placement, cache, and wait flags into [`SubmitPlacementArgs`].
    pub fn placement(&self) -> SubmitPlacementArgs {
        SubmitPlacementArgs {
            os: self.os.clone(),
            arch: self.arch.clone(),
            gpu: self.gpu,
            vram_gib: self.vram_gib,
            node: self.node.clone(),
            sandbox: self.sandbox,
            image: self.image.clone(),
            sync: self.sync.clone(),
            no_wait: self.no_wait,
            wait: self.wait,
            cache: self.cache,
            priority: self.priority,
            retry_policy: self.retry_policy,
            idempotency_key: self.idempotency_key.clone(),
            stats_json: self.stats_json.clone(),
            warm_cache: self.warm_cache.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliTestFramework {
    Auto,
    Cargo,
    #[value(name = "cargo-nextest", alias = "nextest")]
    CargoNextest,
    Pytest,
    Vitest,
    Playwright,
    #[value(name = "go-test", alias = "go")]
    GoTest,
    Generic,
}

impl CliTestFramework {
    /// Converts CLI flag into an optional framework override (`None` for auto-detect).
    pub fn into_override(self) -> Option<TestFramework> {
        match self {
            Self::Auto => None,
            Self::Cargo => Some(TestFramework::Cargo),
            Self::CargoNextest => Some(TestFramework::CargoNextest),
            Self::Pytest => Some(TestFramework::Pytest),
            Self::Vitest => Some(TestFramework::Vitest),
            Self::Playwright => Some(TestFramework::Playwright),
            Self::GoTest => Some(TestFramework::GoTest),
            Self::Generic => Some(TestFramework::Generic),
        }
    }
}

#[derive(Args, Debug)]
pub struct TestArgs {
    /// Configure affected Cargo input selection. Uses all files unless shadowing or explicitly hermetic.
    #[arg(long, requires_all = ["affected", "image", "os", "arch", "no_warm_cache"], conflicts_with = "sparse")]
    pub cargo_inputs: bool,
    /// Run uncached sparse and full Cargo checks in pairs and compare their verified outputs.
    #[arg(long, requires = "cargo_inputs")]
    pub cargo_shadow: bool,
    /// Assert commands only read inferred inputs, including at runtime. Enables sparse Cargo reuse.
    #[arg(long, requires = "cargo_inputs", conflicts_with = "cargo_shadow")]
    pub cargo_hermetic: bool,
    /// Pin the Cargo input runner's operating system (e.g. linux).
    #[arg(long, requires = "cargo_inputs", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub os: Option<String>,
    /// Pin the Cargo input runner's architecture (e.g. x86_64).
    #[arg(long, requires = "cargo_inputs", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub arch: Option<String>,
    /// Choose fan-out from live capacity and a JSON estimate, or use auto for measured history.
    #[arg(long, conflicts_with = "shards")]
    pub optimize: Option<String>,
    /// Workspace directory to scan and shard (defaults to current working directory).
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Test framework override (`auto`, `cargo`, `cargo-nextest`, `vitest`, `playwright`, `pytest`, `go-test`, or `generic`).
    #[arg(long, value_enum, ignore_case = true, default_value = "auto")]
    pub framework: CliTestFramework,
    /// Maximum number of parallel shards (`1..=64`; defaults to `4` for full runs).
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=64))]
    pub shards: Option<u16>,
    /// Force or prefer `cargo nextest run` for Cargo targets (`--nextest`, `--nextest=true`, or `--nextest=false`).
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub nextest: Option<bool>,
    /// Run static checks (`cargo check`/`clippy`, `tsc`/`tsgo`, `eslint`) instead of executing tests.
    #[arg(long)]
    pub check: bool,
    /// Override container image for all test shards.
    #[arg(long)]
    pub image: Option<String>,
    /// Scheduling priority (`background`, `normal`, or `urgent`).
    #[arg(long, value_enum, default_value = "interactive")]
    pub priority: CliJobPriority,
    /// Print the detected framework and planned shard matrix without submitting.
    #[arg(long)]
    pub dry_run: bool,
    /// Disable E2E action cache hits for this test run.
    #[arg(long)]
    pub no_cache: bool,
    /// Write full submit-side sync telemetry JSON to this file path.
    #[arg(long, value_name = "PATH")]
    pub stats_json: Option<PathBuf>,
    /// Plan and run only targets affected by git changes relative to `--base-ref`.
    #[arg(long)]
    pub affected: bool,
    /// Base git ref for `--affected` diff discovery (default `origin/main`).
    #[arg(long, default_value = "origin/main")]
    pub base_ref: String,
    /// Comma-separated Cargo feature flags passed to `--affected` Cargo targets.
    #[arg(long, value_delimiter = ',')]
    pub features: Vec<String>,
    /// Also run `cargo clippy --all-targets -- -D warnings` on Cargo crates.
    #[arg(long = "clippy", visible_alias = "include-clippy")]
    pub include_clippy: bool,
    /// Filter expression or extra test argument passed to the test runner (repeatable).
    #[arg(long = "filter", value_name = "EXPR", allow_hyphen_values = true)]
    pub filter: Vec<String>,
    /// Sparse checkout path prefixes (repeatable); materializes only matching files and subtrees.
    #[arg(long = "sparse", value_name = "PATH")]
    pub sparse: Vec<String>,
    #[command(flatten)]
    pub warm_cache: WarmCacheArgs,
}

#[derive(Args, Debug)]
pub struct BisectArgs {
    /// Known-good commit/ref (strictly before the regression).
    #[arg(long)]
    pub good: String,
    /// Known-bad commit/ref containing the regression.
    #[arg(long)]
    pub bad: String,
    /// Git repository directory to bisect (defaults to `.`).
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// Follow only the first parent of merge commits (`git rev-list --first-parent`).
    #[arg(long)]
    pub first_parent: bool,
    /// Maximum parallel probe commits evaluated per bisect round (`1..=16`).
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u16).range(1..=16))]
    pub max_parallel: u16,
    /// Number of retries for a failing (`bad`) commit to filter transient flakes (`0..=5`).
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(0..=5))]
    pub retries: u32,
    /// Per-probe execution timeout in seconds.
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(10..=86_400))]
    pub timeout_secs: u64,
    /// Exit code(s) treated as `skip` (default `125`).
    #[arg(long = "skip-exit-code", default_values_t = vec![125i32])]
    pub skip_exit_codes: Vec<i32>,
    /// Optional container image for probe jobs.
    #[arg(long)]
    pub image: Option<String>,
    /// Print commit range and planned first-round probes without submitting jobs.
    #[arg(long)]
    pub dry_run: bool,
    /// Probe command executed at each commit (`-- <CMD>...`).
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct WatchArgs {
    /// Directory to watch and sync via BLAKE3 CAS deduplication (defaults to `.`).
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Override container image.
    #[arg(long)]
    pub image: Option<String>,
    /// Debounce poll/settle interval in milliseconds.
    #[arg(long, default_value_t = 600, value_parser = clap::value_parser!(u64).range(50..=60_000))]
    pub debounce_ms: u64,
    /// Scheduling priority (`background`, `normal`, or `urgent`).
    #[arg(long, value_enum, default_value = "interactive")]
    pub priority: CliJobPriority,
    /// Require a GPU-enabled node.
    #[arg(long)]
    pub gpu: bool,
    /// Minimum free GPU VRAM in GiB (`0..=1024`).
    #[arg(long, value_name = "GIB", value_parser = clap::value_parser!(u32).range(0..=1024))]
    pub vram_gib: Option<u32>,
    /// Run one cycle immediately and exit with the job's exit status (for CI / deterministic tests).
    #[arg(long)]
    pub once: bool,
    /// Write full submit-side sync telemetry JSON to this file path.
    #[arg(long, value_name = "PATH")]
    pub stats_json: Option<PathBuf>,
    /// Command executed inside the encrypted container whenever files change.
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Args, Debug)]
pub struct FanoutArgs {
    #[arg(long, value_name = "PATH")]
    pub spec: Option<PathBuf>,
    #[arg(long = "shard", value_name = "ID=CMD")]
    pub shards: Vec<String>,
    #[arg(long, value_enum, default_value = "fail-fast")]
    pub failure_policy: CliFailurePolicy,
    #[command(flatten)]
    pub placement: SubmitPlacementArgs,
}

#[derive(Args, Debug)]
pub struct DagArgs {
    #[arg(long, value_name = "PATH")]
    pub spec: Option<PathBuf>,
    #[arg(long = "shard", value_name = "ID=CMD")]
    pub shards: Vec<String>,
    #[arg(long = "edge", value_name = "PARENT->CHILD")]
    pub edges: Vec<String>,
    #[arg(long, value_enum, default_value = "fail-fast")]
    pub failure_policy: CliFailurePolicy,
    #[command(flatten)]
    pub placement: SubmitPlacementArgs,
}

#[derive(Debug, Default, Deserialize)]
pub struct SpecConstraintsInput {
    #[serde(default)]
    pub os: Option<String>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub required_runtimes: Vec<String>,
    #[serde(default)]
    pub gpu_required: Option<bool>,
    #[serde(default)]
    pub min_cpu_cores: Option<u32>,
    #[serde(default)]
    pub min_ram_bytes: Option<u64>,
    #[serde(default)]
    pub min_vram_bytes: Option<u64>,
    #[serde(default)]
    pub min_storage_bytes: Option<u64>,
    #[serde(default)]
    pub sandbox: Option<SandboxKind>,
    #[serde(default)]
    pub network_bridge: Option<bool>,
    #[serde(default)]
    pub pinned_node_id: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

impl SpecConstraintsInput {
    /// Applies non-null constraint overrides onto `base`.
    pub fn apply_onto(&self, base: &ShardConstraints) -> ShardConstraints {
        ShardConstraints {
            os: self.os.clone().or_else(|| base.os.clone()),
            arch: self.arch.clone().or_else(|| base.arch.clone()),
            required_runtimes: if self.required_runtimes.is_empty() {
                base.required_runtimes.clone()
            } else {
                self.required_runtimes.clone()
            },
            gpu_required: self.gpu_required.unwrap_or(base.gpu_required),
            min_cpu_cores: self.min_cpu_cores.unwrap_or(base.min_cpu_cores),
            min_ram_bytes: self.min_ram_bytes.unwrap_or(base.min_ram_bytes),
            min_vram_bytes: self.min_vram_bytes.unwrap_or(base.min_vram_bytes),
            min_storage_bytes: self.min_storage_bytes.unwrap_or(base.min_storage_bytes),
            sandbox: self.sandbox.unwrap_or(base.sandbox),
            network_bridge: self.network_bridge.unwrap_or(base.network_bridge),
            pinned_node_id: self
                .pinned_node_id
                .clone()
                .or_else(|| base.pinned_node_id.clone()),
            timeout_secs: self.timeout_secs.or(base.timeout_secs),
            ..base.clone()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SpecShardInput {
    pub id: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub estimated_ms: u64,
    #[serde(default)]
    pub max_attempts: Option<u32>,
    #[serde(default)]
    pub use_action_cache: Option<bool>,
    #[serde(default)]
    pub constraints: Option<SpecConstraintsInput>,
}

#[derive(Debug, Deserialize)]
pub struct FanoutSpecFile {
    pub shards: Vec<SpecShardInput>,
    #[serde(default)]
    pub sync_root: Option<PathBuf>,
    #[serde(default)]
    pub constraints: Option<SpecConstraintsInput>,
    #[serde(default)]
    pub priority: Option<JobPriority>,
    #[serde(default)]
    pub failure_policy: Option<FailurePolicy>,
    #[serde(default)]
    pub retry_policy: Option<RetryPolicy>,
    #[serde(default)]
    pub queue_timeout_secs: Option<u64>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub use_action_cache: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DagSpecFile {
    pub shards: Vec<SpecShardInput>,
    pub edges: Vec<ShardEdge>,
    #[serde(default)]
    pub sync_root: Option<PathBuf>,
    #[serde(default)]
    pub constraints: Option<SpecConstraintsInput>,
    #[serde(default)]
    pub priority: Option<JobPriority>,
    #[serde(default)]
    pub failure_policy: Option<FailurePolicy>,
    #[serde(default)]
    pub retry_policy: Option<RetryPolicy>,
    #[serde(default)]
    pub queue_timeout_secs: Option<u64>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub use_action_cache: Option<bool>,
}

#[derive(Args, Debug)]
pub struct LogsArgs {
    pub job_id: String,
    #[arg(short = 'f', long)]
    pub follow: bool,
}

#[derive(Args, Debug)]
pub struct ArtifactsArgs {
    pub job_id: String,
    #[arg(short = 'o', long)]
    pub output: PathBuf,
}

#[derive(Args, Debug)]
pub struct McpArgs {
    #[command(subcommand)]
    pub action: Option<McpAction>,
    /// Serve newline-delimited JSON-RPC over stdin/stdout (default).
    #[arg(long, conflicts_with = "http")]
    pub stdio: bool,
    /// Serve HTTP strictly on a loopback address (127.0.0.1:<port> or [::1]:<port>).
    #[arg(long, value_name = "LOOPBACK_ADDR")]
    pub http: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum McpAction {
    /// Print ready-to-paste MCP client configuration JSON.
    PrintConfig,
}

/// Parses human byte sizes (`1024`, `512MiB`, `16GiB`, `20GB`, `1TiB`).
pub fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("byte size cannot be empty".into());
    }
    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let num_str = &trimmed[..split_idx];
    let unit = trimmed[split_idx..].trim().to_ascii_lowercase();
    let num: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid byte size `{raw}`"))?;
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1024,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1024 * 1024,
        "g" | "gb" => 1_000_000_000,
        "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" => 1_000_000_000_000,
        "ti" | "tib" => 1024 * 1024 * 1024 * 1024,
        _ => return Err(format!("unknown byte size unit `{unit}` in `{raw}`")),
    };
    num.checked_mul(mult)
        .ok_or_else(|| format!("byte size overflow in `{raw}`"))
}

/// Splits a command string into argv tokens respecting single quotes, double quotes, and escapes.
pub fn split_command_words(raw: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => {
                    if let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        let _ = chars.next();
                        current.push(next);
                    } else {
                        current.push('\\');
                    }
                }
                _ => current.push(ch),
            },
            Some(_) => unreachable!(),
            None => match ch {
                '\'' | '"' => {
                    in_token = true;
                    quote = Some(ch);
                }
                '\\' => {
                    in_token = true;
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err("trailing backslash in command".into());
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        words.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                c => {
                    in_token = true;
                    current.push(c);
                }
            },
        }
    }

    if let Some(q) = quote {
        return Err(format!("unclosed quote `{q}` in command"));
    }
    if in_token {
        words.push(current);
    }
    if words.is_empty() {
        return Err("command cannot be empty".into());
    }
    Ok(words)
}

/// Parses `--shard [ID=]COMMAND` into `(shard_id, argv)`.
pub fn parse_shard_arg(raw: &str, default_index: usize) -> Result<(String, Vec<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--shard value cannot be empty".into());
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=') {
        let id = lhs.trim();
        let rhs_trim = rhs.trim();
        // Only treat `lhs=rhs` as `id=command` if `id` is a valid shard token without whitespace or unsafe path characters.
        if !id.is_empty()
            && !id.chars().any(char::is_whitespace)
            && !id.contains('/')
            && !id.contains('\\')
            && !id.contains(':')
            && !id.contains('\0')
            && id != "."
            && id != ".."
        {
            let cmd = split_command_words(rhs_trim)
                .map_err(|e| format!("invalid command for shard `{id}`: {e}"))?;
            return Ok((id.to_owned(), cmd));
        }
    }
    let id = format!("shard-{default_index}");
    let cmd = split_command_words(trimmed)?;
    Ok((id, cmd))
}

/// Parses `--cache-mount [ECOSYSTEM:]KEY=/CONTAINER/PATH[:ENV_VAR]` and validates it via
/// [`normalize_and_validate_mount`].
pub fn parse_cache_mount_spec(raw: &str) -> Result<CacheMountSpec, String> {
    let trimmed = raw.trim();
    let (lhs, rhs) = trimmed.split_once('=').ok_or_else(|| {
        format!(
            "invalid --cache-mount `{raw}`: expected `[ecosystem:]key=/container/path[:ENV_VAR]`"
        )
    })?;
    let (ecosystem, key) = if let Some((eco_raw, key_raw)) = lhs.split_once(':') {
        let eco = match eco_raw.trim().to_ascii_lowercase().as_str() {
            "rust" => CacheEcosystem::Rust,
            "node" => CacheEcosystem::Node,
            "python" => CacheEcosystem::Python,
            "go" => CacheEcosystem::Go,
            "cxx" => CacheEcosystem::Cxx,
            "custom" => CacheEcosystem::Custom,
            other => {
                return Err(format!(
                    "unknown cache ecosystem `{other}` in --cache-mount `{raw}` (expected rust, node, python, go, cxx, or custom)"
                ));
            }
        };
        (eco, key_raw.trim())
    } else {
        (CacheEcosystem::Custom, lhs.trim())
    };
    let (container_path, env_var) = if let Some((path_raw, env_raw)) = rhs.split_once(':') {
        (path_raw.trim(), Some(env_raw.trim().to_owned()))
    } else {
        (rhs.trim(), None)
    };
    let spec = CacheMountSpec {
        key: key.to_owned(),
        ecosystem,
        container_path: container_path.to_owned(),
        env_var,
        mode: CacheMode::ReadWrite,
    };
    normalize_and_validate_mount(&spec).map_err(|e| e.to_string())
}

/// Parses `--edge PARENT->CHILD` into a validated [`ShardEdge`].
pub fn parse_edge_arg(raw: &str) -> Result<ShardEdge, String> {
    let (parent, child) = raw
        .split_once("->")
        .ok_or_else(|| format!("edge `{raw}` must use `PARENT->CHILD` syntax"))?;
    let parent_id = parent.trim();
    let child_id = child.trim();
    if parent_id.is_empty() || child_id.is_empty() {
        return Err(format!("edge `{raw}` cannot have empty shard IDs"));
    }
    Ok(ShardEdge {
        parent_shard_id: parent_id.to_owned(),
        child_shard_id: child_id.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_device_approval_commands() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["orbyn-compute", "devices"].iter().chain(args).copied())
        };
        let action = |args: &[&str]| match parse(args) {
            Ok(Cli {
                command: Commands::Devices(DevicesArgs { action }),
                ..
            }) => action,
            other => panic!("unexpected parse for {args:?}: {other:?}"),
        };
        assert!(action(&[]).is_none());
        assert!(matches!(action(&["list"]), Some(DeviceAction::List)));
        assert!(matches!(
            action(&["status"]),
            Some(DeviceAction::Status(DeviceStatusArgs {
                wait: false,
                sas: None,
                yes: false
            }))
        ));
        let id = "0b6f6e2e-7d1a-4c3b-9a8e-1f2d3c4b5a69";
        match action(&["approve", id, "--sas", "012345", "--yes"]) {
            Some(DeviceAction::Approve(args)) => {
                assert_eq!(args.id, id);
                assert_eq!(args.sas.as_deref(), Some("012345"));
                assert!(args.yes);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            action(&["deny", id]),
            Some(DeviceAction::Deny { .. })
        ));
        match action(&["status", "--wait", "--sas", "654321", "--yes"]) {
            Some(DeviceAction::Status(args)) => assert!(args.wait && args.yes),
            other => panic!("{other:?}"),
        }
        // --yes needs an explicit code, and the code must be six digits.
        assert!(parse(&["approve", id, "--yes"]).is_err());
        assert!(parse(&["status", "--yes"]).is_err());
        assert!(parse(&["approve", id, "--sas", "12345"]).is_err());
        assert!(parse(&["approve", id, "--sas", "12a456"]).is_err());
        assert!(parse(&["approve"]).is_err());
    }

    #[test]
    fn parses_core_cli_subcommands_and_json_flag() {
        let cli = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "node",
            "init",
            "--role",
            "both",
            "--mode",
            "idle-only",
            "--cpu",
            "8",
            "--ram",
            "16GiB",
            "--sandbox",
            "container",
        ])
        .expect("parse node init");
        assert!(cli.json);
        match cli.command {
            Commands::Node(NodeArgs {
                action: NodeSubcommand::Init(args),
            }) => {
                assert!(matches!(args.role, CliRole::Both));
                assert!(matches!(args.mode, CliPoliteness::IdleOnly));
                assert_eq!(args.cpu, 8);
                assert_eq!(args.ram, "16GiB");
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let run_cli = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--os",
            "linux",
            "--gpu",
            "--no-wait",
            "--",
            "cargo",
            "test",
        ])
        .expect("parse run");
        match run_cli.command {
            Commands::Run(r) => {
                assert_eq!(r.os.as_deref(), Some("linux"));
                assert!(r.gpu);
                assert!(r.no_wait);
                assert_eq!(r.command, vec!["cargo", "test"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert_eq!(parse_byte_size("16GiB"), Ok(16 * 1024 * 1024 * 1024));
        assert_eq!(parse_byte_size("512MiB"), Ok(512 * 1024 * 1024));
        assert!(parse_byte_size("bad").is_err());

        let hub_migrate =
            Cli::try_parse_from(["orbyn-compute", "hub", "migrate"]).expect("parse hub migrate");
        assert!(matches!(
            hub_migrate.command,
            Commands::Hub(HubArgs {
                action: HubSubcommand::Migrate
            })
        ));
        let hub_serve =
            Cli::try_parse_from(["orbyn-compute", "hub", "serve"]).expect("parse hub serve");
        assert!(matches!(
            hub_serve.command,
            Commands::Hub(HubArgs {
                action: HubSubcommand::Serve
            })
        ));

        let init_if_missing = Cli::try_parse_from([
            "orbyn-compute",
            "node",
            "init",
            "--role",
            "client",
            "--if-missing",
        ])
        .expect("parse node init --if-missing");
        match init_if_missing.command {
            Commands::Node(NodeArgs {
                action: NodeSubcommand::Init(init),
            }) => assert!(init.if_missing),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_mcp_subcommands() {
        let stdio = Cli::try_parse_from(["orbyn-compute", "mcp"]).expect("mcp default");
        assert!(matches!(stdio.command, Commands::Mcp(_)));

        let http = Cli::try_parse_from(["orbyn-compute", "mcp", "--http", "127.0.0.1:8787"])
            .expect("http");
        match http.command {
            Commands::Mcp(m) => {
                assert_eq!(m.http.as_deref(), Some("127.0.0.1:8787"));
                assert!(m.action.is_none());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let print_cfg =
            Cli::try_parse_from(["orbyn-compute", "mcp", "print-config"]).expect("print-config");
        match print_cfg.command {
            Commands::Mcp(m) => assert!(matches!(m.action, Some(McpAction::PrintConfig))),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_unit4_fanout_dag_jobs_and_cache_flags() {
        let jobs =
            Cli::try_parse_from(["orbyn-compute", "jobs", "--limit", "25"]).expect("parse jobs");
        match jobs.command {
            Commands::Jobs(j) => assert_eq!(j.limit, Some(25)),
            other => panic!("unexpected: {other:?}"),
        }

        let run_cached = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--cache",
            "--sandbox",
            "process",
            "--",
            "echo",
            "hi",
        ])
        .expect("parse run --cache");
        match run_cached.command {
            Commands::Run(r) => assert!(r.cache),
            other => panic!("unexpected: {other:?}"),
        }

        let fanout = Cli::try_parse_from([
            "orbyn-compute",
            "fanout",
            "--cache",
            "--failure-policy",
            "continue-on-error",
            "--shard",
            "a=echo 'one two'",
            "--shard",
            "echo three",
        ])
        .expect("parse fanout");
        match fanout.command {
            Commands::Fanout(f) => {
                assert!(f.placement.cache);
                assert_eq!(f.failure_policy, CliFailurePolicy::ContinueOnError);
                assert_eq!(f.shards.len(), 2);
                assert_eq!(
                    parse_shard_arg(&f.shards[0], 0).expect("s0"),
                    ("a".into(), vec!["echo".into(), "one two".into()])
                );
                assert_eq!(
                    parse_shard_arg(&f.shards[1], 1).expect("s1"),
                    ("shard-1".into(), vec!["echo".into(), "three".into()])
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        let dag = Cli::try_parse_from([
            "orbyn-compute",
            "dag",
            "--shard",
            "A=echo a",
            "--shard",
            "B=echo b",
            "--edge",
            "A->B",
        ])
        .expect("parse dag");
        match dag.command {
            Commands::Dag(d) => {
                assert_eq!(d.shards.len(), 2);
                assert_eq!(
                    parse_edge_arg(&d.edges[0]).expect("edge"),
                    ShardEdge {
                        parent_shard_id: "A".into(),
                        child_shard_id: "B".into(),
                    }
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert!(split_command_words("").is_err());
        assert!(split_command_words("echo 'unclosed").is_err());
        assert!(parse_edge_arg("A-B").is_err());
        assert!(parse_edge_arg("->B").is_err());
        assert_eq!(
            parse_shard_arg("a:b=echo hi", 3).expect("colon lhs falls back to command"),
            ("shard-3".into(), vec!["a:b=echo".into(), "hi".into()])
        );
        assert_eq!(
            parse_shard_arg("a\0b=echo hi", 4).expect("nul lhs falls back to command"),
            ("shard-4".into(), vec!["a\0b=echo".into(), "hi".into()])
        );
    }

    #[test]
    fn parses_unit6_lan_and_worker_flags() {
        let node_start = Cli::try_parse_from([
            "orbyn-compute",
            "node",
            "start",
            "--lan-listen",
            "127.0.0.1:9443",
            "--scoped-cert",
            "/tmp/worker.json",
            "--idle-after-secs",
            "120",
            "--pause-on-battery",
        ])
        .expect("parse node start");
        match node_start.command {
            Commands::Node(NodeArgs {
                action: NodeSubcommand::Start(s),
            }) => {
                assert_eq!(s.lan_listen, Some("127.0.0.1:9443".parse().expect("addr")));
                assert_eq!(s.scoped_cert, Some(PathBuf::from("/tmp/worker.json")));
                assert_eq!(s.idle_after_secs, 120);
                assert!(s.pause_on_battery);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let lan_run = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--lan-peer",
            "http://192.168.1.42:9443",
            "--lan-peer-device",
            "dev-studio",
            "--",
            "echo",
            "offline",
        ])
        .expect("parse run --lan-peer");
        match lan_run.command {
            Commands::Run(r) => {
                assert_eq!(r.lan_peer.as_deref(), Some("http://192.168.1.42:9443"));
                assert_eq!(r.lan_peer_device.as_deref(), Some("dev-studio"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let issue = Cli::try_parse_from([
            "orbyn-compute",
            "worker",
            "issue-cert",
            "--name",
            "gpu-box-1",
            "--ttl-days",
            "14",
            "--out",
            "/tmp/gpu-box.json",
        ])
        .expect("parse worker issue-cert");
        match issue.command {
            Commands::Worker(WorkerArgs {
                action:
                    WorkerSubcommand::IssueCert {
                        name,
                        ttl_days,
                        out,
                    },
            }) => {
                assert_eq!(name, "gpu-box-1");
                assert_eq!(ttl_days, 14);
                assert_eq!(out, PathBuf::from("/tmp/gpu-box.json"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let revoke = Cli::try_parse_from(["orbyn-compute", "worker", "revoke", "gpu-box-1"])
            .expect("parse worker revoke");
        assert!(matches!(
            revoke.command,
            Commands::Worker(WorkerArgs {
                action: WorkerSubcommand::Revoke { .. }
            })
        ));

        let rename = Cli::try_parse_from(["orbyn-compute", "node", "rename", "studio-m4"])
            .expect("parse node rename");
        match rename.command {
            Commands::Node(NodeArgs {
                action: NodeSubcommand::Rename { name },
            }) => assert_eq!(name, "studio-m4"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_unit7_queue_priority_and_max_concurrent_flags() {
        let q_status =
            Cli::try_parse_from(["orbyn-compute", "queue", "status"]).expect("parse queue status");
        assert!(matches!(
            q_status.command,
            Commands::Queue(QueueArgs {
                action: QueueSubcommand::Status
            })
        ));

        let q_pause =
            Cli::try_parse_from(["orbyn-compute", "queue", "pause"]).expect("parse queue pause");
        assert!(matches!(
            q_pause.command,
            Commands::Queue(QueueArgs {
                action: QueueSubcommand::Pause
            })
        ));

        let q_resume =
            Cli::try_parse_from(["orbyn-compute", "queue", "resume"]).expect("parse queue resume");
        assert!(matches!(
            q_resume.command,
            Commands::Queue(QueueArgs {
                action: QueueSubcommand::Resume
            })
        ));

        let q_prio =
            Cli::try_parse_from(["orbyn-compute", "queue", "priority", "job_123", "urgent"])
                .expect("parse queue priority urgent");
        match q_prio.command {
            Commands::Queue(QueueArgs {
                action: QueueSubcommand::Priority { job_id, priority },
            }) => {
                assert_eq!(job_id, "job_123");
                assert_eq!(priority, CliJobPriority::Interactive);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let run_normal = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--priority",
            "normal",
            "--",
            "echo",
            "ok",
        ])
        .expect("parse run --priority normal");
        match run_normal.command {
            Commands::Run(r) => assert_eq!(r.priority, CliJobPriority::Batch),
            other => panic!("unexpected: {other:?}"),
        }

        let limits = Cli::try_parse_from([
            "orbyn-compute",
            "node",
            "limits",
            "set",
            "--ceiling",
            "--max-concurrent",
            "4",
        ])
        .expect("parse limits set --max-concurrent");
        match limits.command {
            Commands::Node(NodeArgs {
                action:
                    NodeSubcommand::Limits(LimitsArgs {
                        action: LimitsSubcommand::Set(set),
                    }),
            }) => {
                assert!(set.ceiling);
                assert_eq!(set.max_concurrent, Some(4));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let keys_rot =
            Cli::try_parse_from(["orbyn-compute", "keys", "rotate"]).expect("parse keys rotate");
        match keys_rot.command {
            Commands::Keys(KeysArgs {
                action: KeysSubcommand::Rotate,
            }) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_unit12_test_watch_presets_and_vram_flags() {
        let test_cmd = Cli::try_parse_from([
            "orbyn-compute",
            "test",
            "./my-repo",
            "--framework",
            "pytest",
            "--shards",
            "6",
            "--image",
            "python:3.12-slim",
            "--priority",
            "normal",
            "--dry-run",
            "--no-cache",
        ])
        .expect("parse test");
        match test_cmd.command {
            Commands::Test(t) => {
                assert_eq!(t.dir, PathBuf::from("./my-repo"));
                assert_eq!(t.framework, CliTestFramework::Pytest);
                assert_eq!(t.shards, Some(6));
                assert_eq!(t.image.as_deref(), Some("python:3.12-slim"));
                assert_eq!(t.priority, CliJobPriority::Batch);
                assert!(t.dry_run);
                assert!(t.no_cache);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let watch_cmd = Cli::try_parse_from([
            "orbyn-compute",
            "watch",
            ".",
            "--debounce-ms",
            "400",
            "--gpu",
            "--vram-gib",
            "8",
            "--once",
            "--",
            "pytest",
            "-q",
        ])
        .expect("parse watch");
        match watch_cmd.command {
            Commands::Watch(w) => {
                assert_eq!(w.debounce_ms, 400);
                assert!(w.gpu);
                assert_eq!(w.vram_gib, Some(8));
                assert!(w.once);
                assert_eq!(w.command, vec!["pytest", "-q"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let run_preset = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--preset",
            "pytorch-cuda",
            "--vram-gib",
            "16",
        ])
        .expect("parse run --preset without explicit cmd");
        match run_preset.command {
            Commands::Run(r) => {
                assert_eq!(r.preset.as_deref(), Some("pytorch-cuda"));
                assert_eq!(r.vram_gib, Some(16));
                assert!(r.command.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert!(matches!(
            Cli::try_parse_from(["orbyn-compute", "presets"])
                .expect("parse presets")
                .command,
            Commands::Presets(_)
        ));
    }

    #[test]
    fn parses_stats_json_flag_on_submit_commands() {
        let run_cli = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--sync",
            ".",
            "--stats-json",
            "/tmp/run-stats.json",
            "--",
            "true",
        ])
        .expect("parse run --stats-json");
        match run_cli.command {
            Commands::Run(r) => {
                assert_eq!(r.stats_json, Some(PathBuf::from("/tmp/run-stats.json")));
                assert_eq!(
                    r.placement().stats_json,
                    Some(PathBuf::from("/tmp/run-stats.json"))
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        let test_cli = Cli::try_parse_from([
            "orbyn-compute",
            "test",
            ".",
            "--stats-json",
            "/tmp/test-stats.json",
        ])
        .expect("parse test --stats-json");
        match test_cli.command {
            Commands::Test(t) => {
                assert_eq!(t.stats_json, Some(PathBuf::from("/tmp/test-stats.json")));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let watch_cli = Cli::try_parse_from([
            "orbyn-compute",
            "watch",
            ".",
            "--once",
            "--stats-json",
            "/tmp/watch-stats.json",
            "--",
            "true",
        ])
        .expect("parse watch --stats-json");
        match watch_cli.command {
            Commands::Watch(w) => {
                assert_eq!(w.stats_json, Some(PathBuf::from("/tmp/watch-stats.json")));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn cargo_inputs_require_an_explicit_isolated_affected_run() {
        let image = format!("rust@sha256:{}", "a".repeat(64));
        let args = [
            "orbyn-compute",
            "test",
            "--affected",
            "--cargo-inputs",
            "--cargo-shadow",
            "--image",
            image.as_str(),
            "--os",
            "linux",
            "--arch",
            "x86_64",
            "--no-warm-cache",
        ];
        let cli = Cli::try_parse_from(args).expect("parse isolated Cargo input flags");
        assert!(matches!(cli.command, Commands::Test(t) if t.cargo_inputs && t.cargo_shadow));
        let full = args.into_iter().filter(|a| *a != "--cargo-shadow");
        let default = Cli::try_parse_from(full.clone()).expect("full by default");
        assert!(
            matches!(default.command, Commands::Test(t) if !t.cargo_hermetic && !t.cargo_shadow)
        );
        let opted =
            Cli::try_parse_from(full.chain(["--cargo-hermetic"])).expect("explicit contract");
        assert!(matches!(opted.command, Commands::Test(t) if t.cargo_hermetic && !t.cargo_shadow));
        assert!(Cli::try_parse_from(args.into_iter().chain(["--cargo-hermetic"])).is_err());
        assert!(Cli::try_parse_from(["orbyn-compute", "test", "--cargo-hermetic"]).is_err());
        for required in ["--affected", "--cargo-inputs", "--no-warm-cache"] {
            assert!(Cli::try_parse_from(args.into_iter().filter(|a| *a != required)).is_err());
        }
        assert!(Cli::try_parse_from(args.into_iter().chain(["--sparse", "crate"])).is_err());
    }

    #[test]
    fn parses_phase5_affected_test_and_bisect_flags() {
        let aff = Cli::try_parse_from([
            "orbyn-compute",
            "test",
            ".",
            "--affected",
            "--base-ref",
            "main",
            "--features",
            "full,extra",
            "--include-clippy",
            "--dry-run",
        ])
        .expect("parse test --affected");
        match aff.command {
            Commands::Test(t) => {
                assert!(t.affected);
                assert_eq!(t.base_ref, "main");
                assert_eq!(t.features, vec!["full", "extra"]);
                assert!(t.include_clippy);
                assert!(t.dry_run);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let bis = Cli::try_parse_from([
            "orbyn-compute",
            "bisect",
            "--good",
            "v1.0.0",
            "--bad",
            "HEAD",
            "--first-parent",
            "--max-parallel",
            "8",
            "--retries",
            "2",
            "--timeout-secs",
            "300",
            "--skip-exit-code",
            "125",
            "--dry-run",
            "--",
            "cargo",
            "test",
        ])
        .expect("parse bisect");
        match bis.command {
            Commands::Bisect(b) => {
                assert_eq!(b.good, "v1.0.0");
                assert_eq!(b.bad, "HEAD");
                assert!(b.first_parent);
                assert_eq!(b.max_parallel, 8);
                assert_eq!(b.retries, 2);
                assert_eq!(b.timeout_secs, 300);
                assert_eq!(b.skip_exit_codes, vec![125]);
                assert!(b.dry_run);
                assert_eq!(b.command, vec!["cargo", "test"]);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_sparse_flags_on_run_and_test() {
        let run_cli = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--sync",
            ".",
            "--sparse",
            "Cargo.toml",
            "--sparse",
            "crates/compute-core",
            "--",
            "cargo",
            "test",
        ])
        .expect("parse run --sparse");
        match run_cli.command {
            Commands::Run(r) => {
                assert_eq!(r.sparse, vec!["Cargo.toml", "crates/compute-core"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let test_cli = Cli::try_parse_from([
            "orbyn-compute",
            "test",
            ".",
            "--sparse",
            "Cargo.toml",
            "--sparse",
            "crates/compute-core/",
        ])
        .expect("parse test --sparse");
        match test_cli.command {
            Commands::Test(t) => {
                assert_eq!(t.sparse, vec!["Cargo.toml", "crates/compute-core/"]);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let test_default =
            Cli::try_parse_from(["orbyn-compute", "test", "."]).expect("parse default test");
        match test_default.command {
            Commands::Test(t) => assert!(t.sparse.is_empty()),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_phase4_snapshots_list_command() {
        let default_list = Cli::try_parse_from(["orbyn-compute", "snapshots", "list"])
            .expect("parse snapshots list");
        match default_list.command {
            Commands::Snapshots(s) => match s.action {
                SnapshotsSubcommand::List { dir, limit } => {
                    assert!(dir.is_none());
                    assert_eq!(limit, 20);
                }
            },
            other => panic!("unexpected: {other:?}"),
        }

        let filtered = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "snapshots",
            "list",
            "--dir",
            "/tmp/my-repo",
            "--limit",
            "5",
        ])
        .expect("parse snapshots list --dir --limit");
        assert!(filtered.json);
        match filtered.command {
            Commands::Snapshots(s) => match s.action {
                SnapshotsSubcommand::List { dir, limit } => {
                    assert_eq!(dir, Some(PathBuf::from("/tmp/my-repo")));
                    assert_eq!(limit, 5);
                }
            },
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn parses_stage3_polyglot_test_run_presets_and_warm_cache_flags() {
        for (raw, expected) in [
            ("cargo", CliTestFramework::Cargo),
            ("CARGO", CliTestFramework::Cargo),
            ("cargo-nextest", CliTestFramework::CargoNextest),
            ("nextest", CliTestFramework::CargoNextest),
            ("vitest", CliTestFramework::Vitest),
            ("Playwright", CliTestFramework::Playwright),
            ("pytest", CliTestFramework::Pytest),
            ("go", CliTestFramework::GoTest),
            ("go-test", CliTestFramework::GoTest),
            ("generic", CliTestFramework::Generic),
        ] {
            let parsed = Cli::try_parse_from(["orbyn-compute", "test", ".", "--framework", raw])
                .unwrap_or_else(|e| panic!("failed to parse framework {raw}: {e}"));
            match parsed.command {
                Commands::Test(t) => assert_eq!(t.framework, expected, "{raw}"),
                other => panic!("unexpected: {other:?}"),
            }
        }

        let test_flags = Cli::try_parse_from([
            "orbyn-compute",
            "test",
            ".",
            "--nextest",
            "--clippy",
            "--check",
            "--filter",
            "smoke",
            "--filter",
            "--nocapture",
            "--shards",
            "64",
            "--affected",
            "--no-warm-cache",
            "--cache-scope",
            "org/repo",
            "--cache-read-only",
            "--cache-ecosystem",
            "rust",
            "--cache-mount",
            "rust:custom-target=/cache/custom:MY_CARGO_DIR",
        ])
        .expect("parse stage3 test flags");
        match test_flags.command {
            Commands::Test(t) => {
                assert_eq!(t.nextest, Some(true));
                assert!(t.include_clippy);
                assert!(t.check);
                assert_eq!(t.filter, vec!["smoke", "--nocapture"]);
                assert_eq!(t.shards, Some(64));
                assert!(t.affected);
                assert!(t.warm_cache.no_warm_cache);
                assert_eq!(t.warm_cache.cache_scope.as_deref(), Some("org/repo"));
                assert!(t.warm_cache.cache_read_only);
                assert_eq!(t.warm_cache.cache_ecosystems, vec![CliCacheEcosystem::Rust]);
                assert_eq!(
                    t.warm_cache.cache_mounts,
                    vec!["rust:custom-target=/cache/custom:MY_CARGO_DIR"]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        let nextest_false = Cli::try_parse_from(["orbyn-compute", "test", "--nextest=false", "."])
            .expect("parse --nextest=false");
        match nextest_false.command {
            Commands::Test(t) => {
                assert_eq!(t.nextest, Some(false));
                assert_eq!(t.dir, PathBuf::from("."));
            }
            other => panic!("unexpected: {other:?}"),
        }

        for bad_shards in ["0", "65"] {
            assert!(
                Cli::try_parse_from(["orbyn-compute", "test", ".", "--shards", bad_shards])
                    .is_err(),
                "test --shards {bad_shards} must fail"
            );
            assert!(
                Cli::try_parse_from([
                    "orbyn-compute",
                    "run",
                    "--shards",
                    bad_shards,
                    "--",
                    "echo",
                    "hi"
                ])
                .is_err(),
                "run --shards {bad_shards} must fail"
            );
        }

        let run_sharded = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--preset",
            "node-vitest",
            "--shards",
            "3",
            "--cache-scope",
            "my-app",
            "--cache-read-only",
            "--cache-ecosystem",
            "node",
            "--cache-mount",
            "custom=/cache/extra:EXTRA_CACHE",
        ])
        .expect("parse run --preset --shards --cache-*");
        match run_sharded.command {
            Commands::Run(r) => {
                assert_eq!(r.preset.as_deref(), Some("node-vitest"));
                assert_eq!(r.shards, Some(3));
                assert_eq!(r.warm_cache.cache_scope.as_deref(), Some("my-app"));
                assert!(r.warm_cache.cache_read_only);
                assert_eq!(r.warm_cache.cache_ecosystems, vec![CliCacheEcosystem::Node]);
                assert_eq!(
                    r.warm_cache.cache_mounts,
                    vec!["custom=/cache/extra:EXTRA_CACHE"]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        let dag_cache = Cli::try_parse_from([
            "orbyn-compute",
            "dag",
            "--shard",
            "A=echo a",
            "--no-warm-cache",
            "--cache-ecosystem",
            "cxx",
        ])
        .expect("parse dag warm cache flags");
        match dag_cache.command {
            Commands::Dag(d) => {
                assert!(d.placement.warm_cache.no_warm_cache);
                assert_eq!(
                    d.placement.warm_cache.cache_ecosystems,
                    vec![CliCacheEcosystem::Cxx]
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        let presets_bt = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "presets",
            "--category",
            "build-test",
        ])
        .expect("parse presets --category build-test");
        match presets_bt.command {
            Commands::Presets(p) => assert_eq!(p.category, Some(CliPresetCategory::BuildTest)),
            other => panic!("unexpected: {other:?}"),
        }

        let presets_ai =
            Cli::try_parse_from(["orbyn-compute", "presets", "--category", "ai-batch"])
                .expect("parse presets --category ai-batch");
        match presets_ai.command {
            Commands::Presets(p) => assert_eq!(p.category, Some(CliPresetCategory::AiBatch)),
            other => panic!("unexpected: {other:?}"),
        }

        let m1 = parse_cache_mount_spec("cargo-target=/cache/cargo-target:CARGO_TARGET_DIR")
            .expect("parse mount without eco");
        assert_eq!(m1.ecosystem, CacheEcosystem::Custom);
        assert_eq!(m1.key, "cargo-target");
        assert_eq!(m1.container_path, "/cache/cargo-target");
        assert_eq!(m1.env_var.as_deref(), Some("CARGO_TARGET_DIR"));

        let m2 = parse_cache_mount_spec("python:uv=/cache/uv").expect("parse mount with eco");
        assert_eq!(m2.ecosystem, CacheEcosystem::Python);
        assert_eq!(m2.key, "uv");
        assert_eq!(m2.container_path, "/cache/uv");
        assert_eq!(m2.env_var, None);

        for bad in [
            "missing-equals",
            "key=relative/path",
            "key=/cache/../etc",
            "badeco:key=/cache/a",
            "key=/cache/a:1BAD",
        ] {
            assert!(
                parse_cache_mount_spec(bad).is_err(),
                "mount spec {bad:?} must be rejected"
            );
        }
    }
}
