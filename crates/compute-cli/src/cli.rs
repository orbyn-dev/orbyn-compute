//! Clap CLI definitions and size/argument parsers for `orbyn-compute`.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use compute_contracts::{DeviceRole, PolitenessMode, SandboxKind};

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
    /// Sign in to Orbyn Engine via OPAQUE and register this compute device.
    Login(LoginArgs),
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
    /// List submitted jobs (summary).
    Jobs,
    /// Inspect a job's status and shards.
    Status { job_id: String },
    /// Fetch sealed logs for a job.
    Logs(LogsArgs),
    /// Download and verify job artifacts into an output directory.
    Artifacts(ArtifactsArgs),
    /// Cancel a running or queued job.
    Cancel { job_id: String },
    /// Run or migrate the self-hosted Compute Hub coordinator.
    Hub(HubArgs),
    /// Run the local MCP server (stdio by default, or loopback --http) or print client config.
    Mcp(McpArgs),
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
pub struct DevicesArgs {
    #[command(subcommand)]
    pub action: Option<DeviceAction>,
}

#[derive(Subcommand, Debug)]
pub enum DeviceAction {
    List,
    Approve { id: String },
    Remove { id: String },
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
    Start,
    /// Pause sharing and abort active leases cleanly.
    Pause,
    /// Stop accepting new leases while letting active leases finish.
    Drain,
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
pub struct RunArgs {
    #[arg(long)]
    pub os: Option<String>,
    #[arg(long)]
    pub arch: Option<String>,
    #[arg(long)]
    pub gpu: bool,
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
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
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

#[derive(Args, Debug)]
pub struct PlaceholderArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
