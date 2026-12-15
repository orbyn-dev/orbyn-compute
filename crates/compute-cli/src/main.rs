//! Unified `orbyn-compute` CLI entrypoint.

mod cli;
mod devices;
mod github;

use std::collections::HashMap;
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use clap::Parser;
use compute_contracts::{
    CacheEcosystem, CacheMode, CacheMountPolicy, CacheMountSpec, CacheStatusView, DeviceRole,
    FailurePolicy, JobKind, JobPriority, JobSpec, JobState, LocalIpcRequest, LocalIpcResponse,
    NodeBudget, NodeControlAction, PresetCategory, RegisteredNode, RetryPolicy, ScopedWorkerCert,
    ShardConstraints, ShardEdge, ShardSpec, SyncStats, WorkloadPresetView,
};
use compute_core::cache_policy::{
    cache_ecosystems_for_framework, default_mounts_for_ecosystems,
    detect_cache_ecosystems_from_command, normalize_and_validate_policy, normalize_scope_key,
};
use compute_core::dag::DagPlan;
use compute_core::policy::{normalize_mac_address, validate_quiet_hours};
use compute_core::sparse::normalize_sparse_paths;
use compute_core::workflows::{
    PlannedTestShard, ShardedTestPlan, TestFramework, find_workload_preset, plan_generic_shards,
    validate_shard_count, workload_preset_views, workload_presets,
};
use compute_crypto::{DeviceKeys, DevicePublic, ManifestInputFile, sign_scoped_worker_cert};
use compute_node::affected::{
    AffectedRunExtendedOptions, default_image_for_runner,
    plan_affected_tests_for_workspace_with_options,
};
use compute_node::aok::{AokStore, rotate_aok};
use compute_node::approval::current_device_state;
use compute_node::cache::CasStore;
use compute_node::client::{
    EngineAuthClient, FileKeyStore, FilePeerCache, HttpEngineClient, HubHttpClient, KeyStore,
    ScopedTrustedPeer, ScopedWorkerCredentialsFile, redeem_pairing_code,
};
use compute_node::client_ops::{
    LoginDeviceRequest, SignUpDeviceRequest, SubmitEncryptedShardsParams, TestRunScanOptions,
    collect_sync_dir, compute_workspace_fingerprint, format_submit_sync_summary,
    load_saved_job_key, login_device, logout_device, record_completed_job_shard_durations,
    resend_account_verification, resolve_data_dir, signup_device,
    submit_encrypted_shards_with_inputs, validate_scope_id, verify_account_email,
};
use compute_node::daemon::{NodeDaemonOptions, start_node_daemon_exclusive};
use compute_node::ipc::send_ipc_request;
use compute_node::lan::{
    LanPeerClient, decrypt_lan_logs, extract_verified_lan_outputs,
    prepare_lan_job_request_with_stats,
};
use compute_node::platform::{default_config_dir, default_data_dir, default_ipc_endpoint};
use compute_node::policy::{PolicyManager, validate_node_name};
use compute_node::runner::validate_container_image;
use compute_node::service::{install_service, service_status, uninstall_service};
use compute_node::shell::{RemoteShellEvent, open_remote_shell};
use compute_node::snapshots::SnapshotStore;
use compute_node::worker::cargo_inputs::{CargoInputs, pinned_image};
use compute_node::worker::{
    EncryptedShardCommand, EnginePeerResolver, StaticPeerResolver, decrypt_all_job_logs,
    download_and_verify_artifacts_with_keys,
};
use serde::Serialize;
use uuid::Uuid;

use cli::{
    Cli, CliTestFramework, Commands, DagSpecFile, DeviceAction, FanoutSpecFile, HubSubcommand,
    KeysSubcommand, LimitsSubcommand, McpAction, NodeSubcommand, QueueSubcommand, RunArgs,
    ShareToggle, SnapshotsSubcommand, SpecShardInput, SubmitPlacementArgs, WarmCacheArgs,
    WorkerSubcommand, parse_byte_size, parse_cache_mount_spec, parse_edge_arg, parse_shard_arg,
    split_command_words,
};

#[tokio::main]
async fn main() -> ExitCode {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();

    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// A partial estimate could bias fan-out toward a subset of fast targets.
/// Keep the regular planner until every selected target has repeat samples.
async fn adaptive_count<'a>(
    keystore: &Path,
    history: &compute_core::derived::ShardDurationHistory,
    mut labels: impl Iterator<Item = &'a str>,
) -> Result<Option<u32>, Box<dyn std::error::Error>> {
    use compute_core::optimization::{self, Estimate, Preference};
    let total = labels.try_fold(0u64, |sum, t| {
        let (duration, samples) = history.entries.get(t)?;
        (*samples >= 2).then(|| sum.saturating_add(*duration))
    });
    let Some(work_ms) = total.filter(|v| *v > 0) else {
        return Ok(None);
    };
    let hub = load_hub_client(keystore)?;
    let nodes = hub.list_nodes().await?;
    let capacity = optimization::live_capacity(&nodes.nodes, &ShardSpec::default());
    let estimate = Estimate {
        work_ms,
        setup_ms: 0,
        transfer_ms: 0,
        queue_ms: 0,
        target_ms: None,
        max_shards: None,
        preference: Preference::Balanced,
    };
    Ok(optimization::recommend(&estimate, &capacity).map(|r| r.selected.shards))
}

fn login_pending_hint(device_state: Option<&str>, device_id: &str) -> String {
    if device_state == Some("pending") {
        format!(
            "\nthis device is waiting for approval; approve with an 8-digit email code in Settings → Account, or run `orbyn-compute devices approve {device_id}` on a trusted device and `orbyn-compute devices status --wait` here"
        )
    } else {
        String::new()
    }
}

/// Pairing signs in a machine. Its existing local sharing policy always wins.
async fn initialize_pair_policy(
    path: &Path,
    data_dir: &Path,
    role: DeviceRole,
) -> Result<bool, Box<dyn std::error::Error>> {
    if path.try_exists()? {
        return Ok(false);
    }
    let manager = PolicyManager::load_or_init(path.to_owned(), &data_dir.to_string_lossy())?;
    if role.can_share() {
        let policy = manager.snapshot().await;
        manager
            .update_local_ceiling(role, policy.ceiling, Some(true), None)
            .await?;
    }
    Ok(true)
}

async fn run_cli(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let config_dir = cli.config_dir.unwrap_or_else(default_config_dir);
    let data_dir = default_data_dir();
    let policy_path = config_dir.join("node-policy.toml");
    let keystore_path = config_dir.join("identity.json");
    let ipc_endpoint = cli.ipc_endpoint.unwrap_or_else(default_ipc_endpoint);
    let json_mode = cli.json;

    match cli.command {
        Commands::Github(args) => return github::run(args).await,
        command @ (Commands::Change { .. }
        | Commands::Verify { .. }
        | Commands::Optimize { .. }
        | Commands::Wait { .. }
        | Commands::Explain { .. }
        | Commands::Efficiency { .. }) => {
            use serde_json::json;
            let (name, args) = match command {
                Commands::Change { dir, request } => (
                    "compute_change",
                    json!({"dir":dir,"request":serde_json::from_str::<serde_json::Value>(&request)?}),
                ),
                Commands::Verify {
                    dir,
                    candidate,
                    policy,
                    compare_base,
                    detach,
                    resume,
                    timeout_secs,
                } => {
                    let policy = match policy {
                        Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
                        None => json!({}),
                    };
                    (
                        "compute_verify",
                        json!({"dir":dir,"candidate":candidate,"policy":policy,"compare_base":compare_base,"timeout_secs":timeout_secs,"detach":detach,"resume":resume}),
                    )
                }
                Commands::Wait {
                    job_id,
                    timeout_secs,
                } => (
                    "compute_wait",
                    json!({"job_id":job_id,"timeout_secs":timeout_secs}),
                ),
                Commands::Explain { job_id } => ("compute_explain", json!({"job_id":job_id})),
                Commands::Efficiency { limit } => ("compute_efficiency", json!({"limit":limit})),
                Commands::Optimize { estimate } => {
                    ("compute_optimize", serde_json::from_str(&estimate)?)
                }
                _ => unreachable!(),
            };
            let backend =
                compute_mcp::LiveHubBackend::new(Arc::new(FileKeyStore::new(&keystore_path)))
                    .with_local_paths(config_dir, data_dir.clone(), ipc_endpoint);
            let keys =
                compute_mcp::JobKeyStore::with_disk(resolve_data_dir(&policy_path, &data_dir));
            let result = compute_mcp::agent::dispatch(
                &backend,
                &keys,
                &compute_mcp::TaskRegistry::default(),
                name,
                args,
            )
            .await?;
            println!("{}", serde_json::to_string(&result)?);
            if name == "compute_change"
                && matches!(result["status"].as_str(), Some("conflict" | "stale"))
            {
                return Ok(ExitCode::FAILURE);
            }
            if matches!(name, "compute_verify" | "compute_wait")
                && result["passed"] != true
                && result["pending"] != true
            {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Signup(args) => {
            let password = resolve_cli_password(args.password, &args.password_env, true)?;
            let invite = args.invite.map(zeroize::Zeroizing::new);
            let summary = signup_device(
                &config_dir,
                SignUpDeviceRequest {
                    email: args.email,
                    password: password.to_string(),
                    engine_url: args.engine,
                    hub_url: args.hub,
                    device_name: args.device_name,
                    invite_code: invite.as_deref().map(String::from),
                },
            )
            .await?;
            print_output(
                json_mode,
                &serde_json::json!({
                    "logged_in": summary.email_verified,
                    "email_verified": summary.email_verified,
                    "device_name": summary.device_name,
                    "email": summary.email,
                    "engine_url": summary.engine_url,
                    "hub_url": summary.hub_url,
                }),
                &format!(
                    "created pending account for {} — check your inbox and run `orbyn-compute verify-email --code <CODE>`",
                    summary.email
                ),
            );
        }
        Commands::VerifyEmail(args) => {
            if args.resend {
                resend_account_verification(&config_dir).await?;
                print_output(
                    json_mode,
                    &serde_json::json!({ "resent": true }),
                    "sent a fresh verification code to your pending sign-up address",
                );
            } else {
                let code =
                    zeroize::Zeroizing::new(args.code.ok_or("provide --code <CODE> or --resend")?);
                let summary = verify_account_email(&config_dir, code.as_str()).await?;
                print_output(
                    json_mode,
                    &serde_json::json!({
                        "logged_in": true,
                        "email_verified": summary.email_verified,
                        "account_id": summary.account_id,
                        "device_id": summary.device_id,
                        "device_name": summary.device_name,
                        "email": summary.email,
                        "engine_url": summary.engine_url,
                        "hub_url": summary.hub_url,
                    }),
                    &format!(
                        "verified email and signed in as {} (device {} on {})",
                        summary.email, summary.device_id, summary.hub_url
                    ),
                );
            }
        }
        Commands::Login(args) => {
            let password = resolve_cli_password(args.password, &args.password_env, true)?;
            let summary = login_device(
                &config_dir,
                LoginDeviceRequest {
                    email: args.email,
                    password: password.to_string(),
                    engine_url: args.engine,
                    hub_url: args.hub,
                    device_name: args.device_name,
                },
            )
            .await?;
            // Password login now trusts new devices immediately; legacy pending devices can still
            // approve via an 8-digit email code in Settings → Account or via a trusted device.
            let device_state = current_device_state(&config_dir).await.ok();
            let pending_hint = login_pending_hint(device_state.as_deref(), &summary.device_id);
            print_output(
                json_mode,
                &serde_json::json!({
                    "logged_in": true,
                    "account_id": summary.account_id,
                    "device_id": summary.device_id,
                    "device_name": summary.device_name,
                    "device_state": device_state,
                    "email": summary.email,
                    "engine_url": summary.engine_url,
                    "hub_url": summary.hub_url,
                }),
                &format!(
                    "signed in as {} (device {} on {}){pending_hint}",
                    summary.email, summary.device_id, summary.hub_url
                ),
            );
        }
        Commands::Pair(args) => {
            let pre_resolved =
                resolve_non_interactive_password(args.password.clone(), &args.password_env)?;
            if pre_resolved.is_none() && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                return Err(format!(
                    "provide --password or set environment variable {} before redeeming a pairing code",
                    args.password_env
                )
                .into());
            }
            let redeemed = redeem_pairing_code(&args.hub, &args.code).await?;
            let password = match pre_resolved {
                Some(pw) => pw,
                None => {
                    eprintln!(
                        "Pairing machine with {} on {} (hub: {})",
                        redeemed.account_email, redeemed.engine_url, redeemed.hub_url
                    );
                    resolve_cli_password(None, &args.password_env, true)?
                }
            };
            let summary = login_device(
                &config_dir,
                LoginDeviceRequest {
                    email: redeemed.account_email,
                    password: password.to_string(),
                    engine_url: redeemed.engine_url,
                    hub_url: redeemed.hub_url,
                    device_name: args.device_name.or(redeemed.suggested_name),
                },
            )
            .await?;
            let initialized_policy =
                initialize_pair_policy(&policy_path, &data_dir, args.role.into()).await?;
            print_output(
                json_mode,
                &serde_json::json!({
                    "paired": true,
                    "account_id": summary.account_id,
                    "device_id": summary.device_id,
                    "device_name": summary.device_name,
                    "email": summary.email,
                    "engine_url": summary.engine_url,
                    "hub_url": summary.hub_url,
                    "policy_initialized": initialized_policy,
                }),
                &format!(
                    "paired machine as {} (device {} on {})",
                    summary.email, summary.device_id, summary.hub_url
                ),
            );
        }
        Commands::Devices(args) => match args.action.unwrap_or(DeviceAction::List) {
            DeviceAction::List => devices::list(&config_dir, json_mode).await?,
            DeviceAction::Status(status) => devices::status(&config_dir, json_mode, status).await?,
            DeviceAction::Approve(approve) => {
                devices::approve(&config_dir, json_mode, approve).await?;
            }
            DeviceAction::Deny { id: dev_id } => {
                devices::deny(&config_dir, json_mode, &dev_id).await?;
            }
            DeviceAction::Remove { id: dev_id } => {
                println!(
                    "device removal for `{dev_id}` requires signed orbyn/device-removal/v1 via Orbyn Engine"
                );
            }
        },
        Commands::Logout(args) => {
            let _ = logout_device(&config_dir, &ipc_endpoint, args.forget).await?;
            print_output(
                json_mode,
                &serde_json::json!({ "logged_out": true, "keys_forgotten": args.forget }),
                "signed out",
            );
        }
        Commands::Node(node_args) => match node_args.action {
            NodeSubcommand::Init(init) => {
                if init.if_missing && policy_path.exists() {
                    let mgr = PolicyManager::load_or_init(
                        policy_path.clone(),
                        &data_dir.to_string_lossy(),
                    )?;
                    let snap = mgr.snapshot().await;
                    print_output(
                        json_mode,
                        &snap,
                        &format!("existing policy preserved at {}", policy_path.display()),
                    );
                    return Ok(ExitCode::SUCCESS);
                }
                let target_data_dir = init.data_dir.unwrap_or(data_dir);
                let mgr = PolicyManager::load_or_init(
                    policy_path.clone(),
                    &target_data_dir.to_string_lossy(),
                )?;
                let snap = mgr.snapshot().await;
                let mut ceiling = snap.ceiling.clone();
                ceiling.max_cpu_cores = init.cpu;
                ceiling.max_memory_bytes = parse_byte_size(&init.ram)?;
                ceiling.max_storage_bytes = parse_byte_size(&init.storage)?;
                ceiling.min_free_disk_bytes = parse_byte_size(&init.min_free_disk)?;
                ceiling.max_sandbox = init.sandbox.into();
                let mode = init.mode.into();
                if !ceiling.allowed_politeness_modes.contains(&mode) {
                    ceiling.allowed_politeness_modes.push(mode);
                }
                let role: DeviceRole = init.role.into();
                if role == DeviceRole::Node {
                    AokStore::for_config_dir(&config_dir).delete()?;
                    if let Ok(Some(identity)) = FileKeyStore::new(&keystore_path).load()
                        && let Ok(hub) =
                            HubHttpClient::new(&identity.hub_url, &identity.session_token)
                    {
                        let _ = hub.delete_submitter_claim().await;
                    }
                }
                let share = role.can_share();
                let target_dir_str = target_data_dir.to_string_lossy().into_owned();
                let _ = mgr
                    .update_local_ceiling(role, ceiling.clone(), Some(share), Some(target_dir_str))
                    .await?;
                let active_req = NodeBudget {
                    sharing_enabled: share,
                    politeness_mode: mode,
                    max_cpu_cores: ceiling.max_cpu_cores,
                    max_cpu_percent: ceiling.max_cpu_percent,
                    max_memory_bytes: ceiling.max_memory_bytes,
                    gpu_enabled: ceiling.gpu_enabled,
                    max_vram_bytes: ceiling.max_vram_bytes,
                    max_storage_bytes: ceiling.max_storage_bytes,
                    max_job_scratch_bytes: ceiling.max_job_scratch_bytes,
                    sandbox: ceiling.max_sandbox,
                    allow_bridge_network: ceiling.allow_bridge_network,
                    max_job_timeout_secs: ceiling.max_job_timeout_secs,
                    free_cpu_cores: ceiling.max_cpu_cores,
                    free_memory_bytes: ceiling.max_memory_bytes,
                    free_vram_bytes: ceiling.max_vram_bytes,
                    free_storage_bytes: ceiling.max_storage_bytes,
                    ..NodeBudget::default()
                };
                let snap = mgr.apply_budget_update(&active_req).await?;
                print_output(
                    json_mode,
                    &snap,
                    &format!(
                        "initialized {} (role={:?}, sharing_enabled={}, cpu={}, ram={}B)",
                        policy_path.display(),
                        snap.role,
                        snap.sharing_enabled,
                        snap.ceiling.max_cpu_cores,
                        snap.ceiling.max_memory_bytes
                    ),
                );
            }
            NodeSubcommand::Limits(limits) => {
                let mgr =
                    PolicyManager::load_or_init(policy_path.clone(), &data_dir.to_string_lossy())?;
                match limits.action {
                    LimitsSubcommand::Show => {
                        let snap = mgr.snapshot().await;
                        print_output(
                            json_mode,
                            &snap,
                            &format!(
                                "role={:?} sharing={} ceiling_cpu={} active_cpu={} sandbox={:?}",
                                snap.role,
                                snap.sharing_enabled,
                                snap.ceiling.max_cpu_cores,
                                snap.active_budget.max_cpu_cores,
                                snap.active_budget.sandbox
                            ),
                        );
                    }
                    LimitsSubcommand::Set(set) => {
                        let snap = mgr.snapshot().await;
                        if set.ceiling {
                            let mut ceiling = snap.ceiling.clone();
                            if let Some(cpu) = set.cpu {
                                ceiling.max_cpu_cores = cpu;
                            }
                            if let Some(ram) = set.ram {
                                ceiling.max_memory_bytes = parse_byte_size(&ram)?;
                            }
                            if let Some(storage) = set.storage {
                                ceiling.max_storage_bytes = parse_byte_size(&storage)?;
                            }
                            if let Some(min_free) = set.min_free_disk {
                                ceiling.min_free_disk_bytes = parse_byte_size(&min_free)?;
                            }
                            if let Some(sb) = set.sandbox {
                                ceiling.max_sandbox = sb.into();
                            }
                            if let Some(m) = set.mode {
                                let mode = m.into();
                                if !ceiling.allowed_politeness_modes.contains(&mode) {
                                    ceiling.allowed_politeness_modes.push(mode);
                                }
                            }
                            if let Some(max_conc) = set.max_concurrent {
                                ceiling.max_concurrent_leases = max_conc;
                            }
                            if let Some(allow_shell) = set.allow_shell {
                                ceiling.allow_shell = allow_shell;
                            }
                            let updated = mgr
                                .update_local_ceiling(snap.role, ceiling, None, None)
                                .await?;
                            print_output(json_mode, &updated, "updated local hard ceiling");
                        } else {
                            if set.allow_shell.is_some() {
                                return Err(
                                    "--allow-shell requires --ceiling and can only be configured locally"
                                        .into(),
                                );
                            }
                            let mut budget = snap.active_budget.clone();
                            if let Some(cpu) = set.cpu {
                                budget.max_cpu_cores = cpu;
                                budget.free_cpu_cores = cpu;
                            }
                            if let Some(ram) = set.ram {
                                let bytes = parse_byte_size(&ram)?;
                                budget.max_memory_bytes = bytes;
                                budget.free_memory_bytes = bytes;
                            }
                            if let Some(storage) = set.storage {
                                let bytes = parse_byte_size(&storage)?;
                                budget.max_storage_bytes = bytes;
                                budget.free_storage_bytes = bytes;
                            }
                            if let Some(sb) = set.sandbox {
                                budget.sandbox = sb.into();
                            }
                            if let Some(m) = set.mode {
                                budget.politeness_mode = m.into();
                            }
                            if let Some(max_conc) = set.max_concurrent {
                                budget.max_concurrent_leases = max_conc;
                            }
                            let updated = mgr.apply_budget_update(&budget).await?;
                            print_output(json_mode, &updated, "updated active budget (clamped)");
                        }
                    }
                }
            }
            NodeSubcommand::Start(start_args) => {
                let handle = start_node_daemon_exclusive(NodeDaemonOptions {
                    config_dir: config_dir.clone(),
                    fallback_data_dir: data_dir.clone(),
                    ipc_endpoint: ipc_endpoint.clone(),
                    scoped_cert: start_args.scoped_cert,
                    lan_listen: start_args.lan_listen,
                    lan_advertise: start_args.lan_advertise,
                    idle_after_secs: start_args.idle_after_secs,
                    pause_on_battery: start_args.pause_on_battery,
                    docker_available: None,
                })
                .await?;
                tokio::select! {
                    res = wait_for_shutdown_signal() => {
                        res?;
                    }
                    _ = handle.wait_until_stopped() => {}
                }
                handle.shutdown().await;
            }
            NodeSubcommand::Pause => {
                let resp = send_ipc_request(
                    &ipc_endpoint,
                    &LocalIpcRequest::ControlNode {
                        action: NodeControlAction::Pause,
                    },
                )
                .await?;
                print_output(json_mode, &resp, "node paused");
            }
            NodeSubcommand::Drain => {
                let resp = send_ipc_request(
                    &ipc_endpoint,
                    &LocalIpcRequest::ControlNode {
                        action: NodeControlAction::Drain,
                    },
                )
                .await?;
                print_output(json_mode, &resp, "node draining");
            }
            NodeSubcommand::Rename { name } => {
                let validated = validate_node_name(&name)?;
                let req = LocalIpcRequest::SetNodeName {
                    name: validated.clone(),
                };
                match send_ipc_request(&ipc_endpoint, &req).await {
                    Ok(LocalIpcResponse::PolicyUpdated { policy }) => {
                        let shown = policy.node_name.as_deref().unwrap_or(&validated);
                        print_output(json_mode, &policy, &format!("node renamed to `{shown}`"));
                    }
                    Ok(LocalIpcResponse::Error { error }) => {
                        return Err(
                            format!("rename failed ({}): {}", error.code, error.message).into()
                        );
                    }
                    Ok(other) => {
                        return Err(format!("unexpected IPC response: {other:?}").into());
                    }
                    Err(_) => {
                        let mgr =
                            PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                        let updated = mgr.set_node_name(&validated).await?;
                        let shown = updated.node_name.as_deref().unwrap_or(&validated);
                        print_output(
                            json_mode,
                            &updated,
                            &format!("node renamed to `{shown}` (daemon offline)"),
                        );
                    }
                }
            }
            NodeSubcommand::Wake { device_id } => {
                let device_id = validate_scope_id("device_id", &device_id)?;
                let hub = load_hub_client(&keystore_path)?;
                let res = hub.wake_node(device_id).await?;
                print_output(
                    json_mode,
                    &res,
                    &format!(
                        "Wake-on-LAN packet for {} ({}) relayed via {} peer(s)",
                        res.target_device_id, res.mac_address, res.relayed_via_nodes
                    ),
                );
            }
            NodeSubcommand::QuietHours(qh_args) => {
                if !qh_args.enable
                    && !qh_args.disable
                    && qh_args.start.is_none()
                    && qh_args.end.is_none()
                {
                    return Err("specify --enable, --disable, --start, or --end".into());
                }
                let mgr =
                    PolicyManager::load_or_init(policy_path.clone(), &data_dir.to_string_lossy())?;
                let mut next = mgr.snapshot().await.quiet_hours;
                if qh_args.enable {
                    next.enabled = true;
                } else if qh_args.disable {
                    next.enabled = false;
                }
                if let Some(s) = qh_args.start {
                    next.start_hour = s;
                }
                if let Some(e) = qh_args.end {
                    next.end_hour = e;
                }
                validate_quiet_hours(&next)?;
                let req = LocalIpcRequest::SetQuietHours(next);
                match send_ipc_request(&ipc_endpoint, &req).await {
                    Ok(LocalIpcResponse::PolicyUpdated { policy }) => {
                        print_output(
                            json_mode,
                            &policy,
                            &format!(
                                "quiet hours {} ({:02}:00–{:02}:00)",
                                if policy.quiet_hours.enabled {
                                    "enabled"
                                } else {
                                    "disabled"
                                },
                                policy.quiet_hours.start_hour,
                                policy.quiet_hours.end_hour
                            ),
                        );
                    }
                    Ok(LocalIpcResponse::Error { error }) => {
                        return Err(format!(
                            "quiet-hours failed ({}): {}",
                            error.code, error.message
                        )
                        .into());
                    }
                    Ok(other) => {
                        return Err(format!("unexpected IPC response: {other:?}").into());
                    }
                    Err(_) => {
                        let updated = mgr.set_quiet_hours(next).await?;
                        print_output(
                            json_mode,
                            &updated,
                            &format!(
                                "quiet hours {} ({:02}:00–{:02}:00) (daemon offline)",
                                if updated.quiet_hours.enabled {
                                    "enabled"
                                } else {
                                    "disabled"
                                },
                                updated.quiet_hours.start_hour,
                                updated.quiet_hours.end_hour
                            ),
                        );
                    }
                }
            }
            NodeSubcommand::Wol(wol_args) => {
                let mac_address = if wol_args.clear {
                    None
                } else {
                    let raw = wol_args
                        .mac
                        .as_deref()
                        .ok_or("provide --mac <MAC> or --clear")?;
                    Some(normalize_mac_address(raw)?)
                };
                let req = LocalIpcRequest::SetWolMac {
                    mac_address: mac_address.clone(),
                };
                match send_ipc_request(&ipc_endpoint, &req).await {
                    Ok(LocalIpcResponse::PolicyUpdated { policy }) => {
                        let summary = match policy.wol_mac_address.as_deref() {
                            Some(mac) => format!("Wake-on-LAN MAC set to {mac}"),
                            None => "Wake-on-LAN MAC cleared".to_owned(),
                        };
                        print_output(json_mode, &policy, &summary);
                    }
                    Ok(LocalIpcResponse::Error { error }) => {
                        return Err(
                            format!("wol failed ({}): {}", error.code, error.message).into()
                        );
                    }
                    Ok(other) => {
                        return Err(format!("unexpected IPC response: {other:?}").into());
                    }
                    Err(_) => {
                        let mgr =
                            PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                        let updated = mgr.set_wol_mac(mac_address.as_deref()).await?;
                        let summary = match updated.wol_mac_address.as_deref() {
                            Some(mac) => format!("Wake-on-LAN MAC set to {mac} (daemon offline)"),
                            None => "Wake-on-LAN MAC cleared (daemon offline)".to_owned(),
                        };
                        print_output(json_mode, &updated, &summary);
                    }
                }
            }
        },
        Commands::Share(args) => {
            let enabled = matches!(args.state, ShareToggle::On);
            let req = LocalIpcRequest::SetSharing { enabled };
            match send_ipc_request(&ipc_endpoint, &req).await {
                Ok(resp) => {
                    print_output(
                        json_mode,
                        &resp,
                        &format!("sharing set to {}", if enabled { "on" } else { "off" }),
                    );
                }
                Err(_) => {
                    let mgr =
                        PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                    let updated = mgr.set_sharing(enabled).await?;
                    print_output(
                        json_mode,
                        &updated,
                        &format!(
                            "sharing set to {} (daemon offline)",
                            if updated.sharing_enabled { "on" } else { "off" }
                        ),
                    );
                }
            }
        }
        Commands::Service(args) => match args.action {
            cli::ServiceAction::Install => {
                let exe = std::env::current_exe()?;
                let def = install_service(&exe, &data_dir)?;
                print_output(
                    json_mode,
                    &serde_json::json!({
                        "installed": true,
                        "kind": def.kind,
                        "path": def.path,
                    }),
                    &format!("installed {} service", def.kind),
                );
            }
            cli::ServiceAction::Uninstall => {
                uninstall_service(&data_dir)?;
                print_output(
                    json_mode,
                    &serde_json::json!({ "uninstalled": true }),
                    "service uninstalled",
                );
            }
            cli::ServiceAction::Status => {
                let st = service_status(&data_dir);
                print_output(json_mode, &serde_json::json!({ "status": st }), &st);
            }
            cli::ServiceAction::Logs => {
                let log_dir = data_dir;
                print_output(
                    json_mode,
                    &serde_json::json!({ "log_dir": log_dir }),
                    &format!("service logs live under {}", log_dir.display()),
                );
            }
        },
        Commands::Cache(args) => match args.action {
            cli::CacheAction::Status => {
                let st = match send_ipc_request(&ipc_endpoint, &LocalIpcRequest::GetCacheStatus)
                    .await
                {
                    Ok(LocalIpcResponse::CacheStatus { cache }) => cache,
                    Ok(LocalIpcResponse::Error { error }) => {
                        return Err(format!(
                            "cache status failed ({}): {}",
                            error.code, error.message
                        )
                        .into());
                    }
                    _ => {
                        let mgr =
                            PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                        let snap = mgr.snapshot().await;
                        let cache = CasStore::open(&snap.data_dir)?;
                        cache.status(
                            snap.ceiling.max_storage_bytes,
                            snap.ceiling.min_free_disk_bytes,
                        )?
                    }
                };
                print_output(json_mode, &st, &format_cache_status_human(&st));
            }
            cli::CacheAction::Prune { target_free } => {
                let target = target_free.as_deref().map(parse_byte_size).transpose()?;
                let (reclaimed, st) = match send_ipc_request(
                    &ipc_endpoint,
                    &LocalIpcRequest::PruneCache {
                        target_free_bytes: target,
                    },
                )
                .await
                {
                    Ok(LocalIpcResponse::CachePruned {
                        reclaimed_bytes,
                        cache,
                    }) => (reclaimed_bytes, cache),
                    Ok(LocalIpcResponse::Error { error }) => {
                        return Err(format!(
                            "cache prune failed ({}): {}",
                            error.code, error.message
                        )
                        .into());
                    }
                    _ => {
                        let mgr =
                            PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                        let snap = mgr.snapshot().await;
                        let cache = CasStore::open(&snap.data_dir)?;
                        let reclaimed = cache.prune(
                            target,
                            snap.ceiling.max_storage_bytes,
                            snap.ceiling.min_free_disk_bytes,
                        )?;
                        let st = cache.status(
                            snap.ceiling.max_storage_bytes,
                            snap.ceiling.min_free_disk_bytes,
                        )?;
                        (reclaimed, st)
                    }
                };
                print_output(
                    json_mode,
                    &serde_json::json!({
                        "reclaimed_bytes": reclaimed,
                        "cache": st,
                    }),
                    &format!(
                        "pruned {reclaimed} bytes from local CAS + warm caches (cas_used={}B, warm_cache={}B, warm_entries={}, warm_pinned={})",
                        st.used_bytes,
                        st.warm_cache_bytes,
                        st.warm_cache_entries,
                        st.warm_cache_pinned
                    ),
                );
            }
        },
        Commands::Nodes => {
            let hub = load_hub_client(&keystore_path)?;
            let nodes = hub.list_nodes().await?;
            let human = format_nodes_human(&nodes.nodes);
            print_output(json_mode, &nodes, &human);
        }
        Commands::Run(args) => {
            let planned = plan_cli_run_job(&args)?;

            if let (Some(lan_peer), Some(lan_peer_device)) =
                (args.lan_peer.as_deref(), args.lan_peer_device.as_deref())
            {
                if planned.shards.len() > 1 {
                    return Err(
                        "--lan-peer currently supports only single-shard runs (--shards 1)".into(),
                    );
                }
                let shard = planned
                    .shards
                    .into_iter()
                    .next()
                    .ok_or("missing planned shard")?;
                run_offline_lan_job(
                    json_mode,
                    &keystore_path,
                    &config_dir,
                    lan_peer,
                    lan_peer_device,
                    args.lan_output.as_deref(),
                    args.sync.as_deref(),
                    args.stats_json.as_deref(),
                    shard,
                    planned.cmds,
                )
                .await?;
                return Ok(ExitCode::SUCCESS);
            }

            submit_cli_job(
                json_mode,
                &keystore_path,
                &policy_path,
                &data_dir,
                planned.kind,
                args.priority.into(),
                args.retry_policy.into(),
                FailurePolicy::FailFast,
                if args.no_wait { 0 } else { args.wait },
                args.idempotency_key.clone(),
                args.sync.as_deref(),
                args.stats_json.as_deref(),
                planned.shards,
                Vec::new(),
                planned.cmds,
            )
            .await?;
        }
        Commands::Test(mut args) => {
            let mut idle_slots = Vec::new();
            let auto = args.optimize.as_deref() == Some("auto");
            if let Some(raw) = args.optimize.as_deref().filter(|_| !auto) {
                use compute_core::optimization::{self, Estimate, Preference};
                let e: Estimate = serde_json::from_str(raw)?;
                let nodes = load_hub_client(&keystore_path)?.list_nodes().await?;
                let shard = ShardSpec {
                    constraints: ShardConstraints {
                        os: args.os.clone(),
                        arch: args.arch.clone(),
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let capacity = optimization::live_capacity(&nodes.nodes, &shard);
                if e.preference == Preference::IdleOnly {
                    idle_slots = optimization::idle_slots(&nodes.nodes, &shard);
                    if idle_slots.is_empty() {
                        return Err("no ready idle-only nodes on AC power".into());
                    }
                }
                let plan = optimization::recommend(&e, &capacity)
                    .ok_or("no eligible slots or invalid work estimate")?;
                args.shards = Some(u16::try_from(plan.selected.shards)?);
            }
            if args.cargo_inputs && !args.image.as_deref().is_some_and(pinned_image) {
                return Err("--cargo-inputs requires an image pinned with @sha256:<64 lowercase hex digits>".into());
            }
            if args.cargo_shadow {
                args.no_cache = true;
            }
            let sparse_paths = normalize_sparse_paths(&args.sparse)?;
            let filter_args = split_filter_args(&args.filter)?;
            let default_scope = args
                .dir
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.trim().is_empty());
            // Fail fast on malformed `--cache-mount` flags before scanning the workspace.
            let _ = parse_warm_cache_mounts(&args.warm_cache)?;

            let use_nextest = match args.nextest {
                Some(v) => v,
                None => args.framework == CliTestFramework::CargoNextest,
            };
            let nextest_available = match args.nextest {
                Some(true) => Some(true),
                Some(false) => Some(false),
                None if args.framework == CliTestFramework::CargoNextest => Some(true),
                None => None,
            };

            if args.affected {
                if let Some(raw_img) = args.image.as_deref() {
                    validate_container_image(raw_img.trim())?;
                }
                let scan_dir = args.dir.clone();
                let runner_filter = args
                    .framework
                    .into_override()
                    .map(|f| f.as_str().to_owned());
                let cfg = compute_node::affected::AffectedRunConfig {
                    base_ref: args.base_ref.clone(),
                    runner_filter,
                    features: args.features.clone(),
                    include_clippy: args.include_clippy,
                    image: args.image.clone(),
                    priority: args.priority.into(),
                    dry_run: args.dry_run,
                    no_cache: args.no_cache,
                    timeout_secs: None,
                };
                let ext_opts = AffectedRunExtendedOptions {
                    use_nextest,
                    nextest_available,
                    check_only: args.check,
                    shards: args.shards.map(u32::from),
                    ..AffectedRunExtendedOptions::default()
                };
                let cfg_for_plan = cfg.clone();
                let mut adaptive_opts = ext_opts.clone();
                let mut result = tokio::task::spawn_blocking(move || {
                    plan_affected_tests_for_workspace_with_options(
                        &scan_dir,
                        &cfg_for_plan,
                        &ext_opts,
                    )
                })
                .await
                .map_err(|e| format!("affected test planner task failed: {e}"))??;

                if auto {
                    let history =
                        compute_node::client_ops::load_shard_duration_history(&config_dir);
                    let labels = result.affected_targets.iter().map(|t| t.target.as_str());
                    if let Some(count) = adaptive_count(&keystore_path, &history, labels).await? {
                        adaptive_opts.shards = Some(count);
                        let root = args.dir.clone();
                        let config = cfg.clone();
                        result = tokio::task::spawn_blocking(move || {
                            plan_affected_tests_for_workspace_with_options(
                                &root,
                                &config,
                                &adaptive_opts,
                            )
                        })
                        .await??;
                    }
                }
                if !filter_args.is_empty() && !args.check {
                    apply_filter_to_affected_targets(&mut result.affected_targets, &filter_args)?;
                }

                if args.dry_run || result.affected_targets.is_empty() {
                    let rows = result
                        .affected_targets
                        .iter()
                        .map(|t| {
                            let shard_tag = match (t.shard_index, t.shard_count) {
                                (Some(idx), Some(total)) if total > 1 => {
                                    format!(" (shard {}/{total})", idx + 1)
                                }
                                _ => String::new(),
                            };
                            format!(
                                "  [{}] {}{}  cmd=`{}`",
                                t.runner,
                                t.target,
                                shard_tag,
                                t.command.join(" ")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let human = format!(
                        "base_ref={} changed={} targets={} fallback_full_suite={} status={}\n{}",
                        result.base_ref,
                        result.changed_files.len(),
                        result.affected_targets.len(),
                        result.fallback_full_suite,
                        result.status,
                        rows
                    );
                    print_output(json_mode, &result, &human);
                    return Ok(ExitCode::SUCCESS);
                }

                let (mut job, mut cmds) =
                    compute_node::affected::build_affected_job_spec_with_scope(
                        String::new(),
                        String::new(),
                        String::new(),
                        &result.affected_targets,
                        &cfg,
                        args.warm_cache.cache_scope.as_deref().or(default_scope),
                    );
                if !idle_slots.is_empty() {
                    for (idx, shard) in job.shards.iter_mut().enumerate() {
                        shard.constraints.pinned_node_id =
                            Some(idle_slots[idx % idle_slots.len()].clone());
                    }
                }
                let has_warm_override = args.warm_cache.no_warm_cache
                    || args.warm_cache.cache_scope.is_some()
                    || args.warm_cache.cache_read_only
                    || !args.warm_cache.cache_mounts.is_empty()
                    || !args.warm_cache.cache_ecosystems.is_empty();
                for cmd in cmds.values_mut() {
                    if !sparse_paths.is_empty() {
                        cmd.sparse_paths = sparse_paths.clone();
                    }
                    if has_warm_override {
                        let fallback_ecos: Vec<CacheEcosystem> = cmd
                            .cache_policy
                            .as_ref()
                            .map(|p| p.mounts.iter().map(|m| m.ecosystem).collect())
                            .unwrap_or_default();
                        cmd.cache_policy = resolve_warm_cache_policy(
                            &args.warm_cache,
                            &fallback_ecos,
                            &cmd.command,
                            default_scope,
                        )?;
                    }
                }
                let mut cargo_inputs = args.cargo_inputs.then(|| {
                    let inputs = CargoInputs::new(&config_dir, args.cargo_shadow);
                    if args.cargo_hermetic {
                        inputs.with_hermetic_contract()
                    } else {
                        inputs
                    }
                });
                if cargo_inputs.is_some() {
                    for shard in &mut job.shards {
                        shard.constraints.os.clone_from(&args.os);
                        shard.constraints.arch.clone_from(&args.arch);
                    }
                }
                let exec_started = Instant::now();
                let (resp, job_key, hub, sync_stats) = submit_job_with_inputs(
                    &keystore_path,
                    &policy_path,
                    &data_dir,
                    SubmitEncryptedShardsParams {
                        kind: job.kind,
                        priority: job.priority,
                        retry_policy: job.retry_policy,
                        failure_policy: job.failure_policy,
                        queue_timeout_secs: job.queue_timeout_secs,
                        idempotency_key: None,
                        sync_dir: Some(&args.dir),
                        shards: job.shards,
                        edges: Vec::new(),
                        shard_commands: cmds,
                    },
                    cargo_inputs.as_mut(),
                )
                .await?;
                if let Some(inputs) = &cargo_inputs {
                    eprintln!(
                        "Cargo input selection applied to {} of {} commands{}",
                        inputs.selected(),
                        result.affected_targets.len(),
                        if args.cargo_shadow {
                            " with uncached controls"
                        } else if args.cargo_hermetic {
                            " under the declared hermetic input contract"
                        } else {
                            " (full workspace, no hermetic input contract)"
                        }
                    );
                }
                result.job_id = Some(resp.job_id.clone());
                result.status = "submitted".into();
                report_submit_sync_stats(&sync_stats, args.stats_json.as_deref())?;
                let final_status =
                    stream_job_logs(json_mode, true, &hub, &resp.job_id, &job_key).await?;
                let Some(status) = final_status else {
                    return Ok(ExitCode::FAILURE);
                };
                if let Some(inputs) = cargo_inputs {
                    inputs.verify(&hub, &status, &job_key).await?;
                }
                if status.state == JobState::Completed {
                    let elapsed_ms = u64::try_from(exec_started.elapsed().as_millis())
                        .unwrap_or(u64::MAX)
                        .max(1);
                    let history_plan = ShardedTestPlan {
                        framework: TestFramework::Cargo,
                        image: String::new(),
                        idempotent: true,
                        shards: result
                            .affected_targets
                            .iter()
                            .enumerate()
                            .map(|(idx, t)| PlannedTestShard {
                                shard_id: format!("affected-{idx}"),
                                shard_index: u32::try_from(idx).unwrap_or(u32::MAX),
                                targets: vec![t.target.clone()],
                                command: t.command.clone(),
                                image: default_image_for_runner(&t.runner).to_owned(),
                                estimated_ms: 15_000,
                                use_action_cache: !args.no_cache,
                                env: Default::default(),
                            })
                            .collect(),
                    };
                    if let Err(err) = record_completed_job_shard_durations(
                        &config_dir,
                        &history_plan,
                        &status,
                        elapsed_ms,
                    ) {
                        tracing::warn!(error = %err, "failed to record affected shard durations");
                    }
                }
                result.status = if status.state == JobState::Completed {
                    "completed".into()
                } else {
                    "failed".into()
                };
                if json_mode {
                    print_output(true, &result, "");
                }
                if status.state != JobState::Completed {
                    return Ok(ExitCode::FAILURE);
                }
                return Ok(ExitCode::SUCCESS);
            }

            let scan_dir = args.dir.clone();
            let framework_override = args.framework.into_override();
            let shards_cap = usize::from(args.shards.unwrap_or(4));
            let image_override = args.image.clone();
            let no_cache = args.no_cache;
            let scan_opts = TestRunScanOptions {
                config_dir: Some(config_dir.clone()),
                use_nextest,
                nextest_available,
                cargo_check: args.check,
                cargo_clippy: args.include_clippy,
                cargo_filter_args: filter_args,
                ..TestRunScanOptions::default()
            };
            let discovery = tokio::task::spawn_blocking(move || {
                compute_node::client_ops::discover_test_input(&scan_dir, &scan_opts)
            })
            .await??;
            let make_plan = |cap| {
                compute_core::workflows::plan_sharded_test_run(
                    framework_override,
                    &discovery,
                    cap,
                    image_override.as_deref(),
                    !no_cache,
                )
            };
            let mut plan = make_plan(shards_cap)?;
            if auto && let Some(history) = &discovery.duration_history {
                let labels = plan
                    .shards
                    .iter()
                    .flat_map(|s| s.targets.iter().map(String::as_str));
                if let Some(count) = adaptive_count(&keystore_path, history, labels).await? {
                    plan = make_plan(count as usize)?;
                }
            }
            if args.dry_run {
                let human_rows = plan
                    .shards
                    .iter()
                    .map(|s| {
                        format!(
                            "  {}  targets=[{}]  cmd=`{}`",
                            s.shard_id,
                            s.targets.join(", "),
                            s.command.join(" ")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let human = format!(
                    "framework={} image={} shards={} idempotent={}\n{}",
                    plan.framework.as_str(),
                    plan.image,
                    plan.shards.len(),
                    plan.idempotent,
                    human_rows
                );
                print_output(json_mode, &plan, &human);
                return Ok(ExitCode::SUCCESS);
            }

            let fallback_ecosystems = cache_ecosystems_for_framework(plan.framework);
            let mut shards = Vec::with_capacity(plan.shards.len());
            let mut cmds = HashMap::with_capacity(plan.shards.len());
            for s in &plan.shards {
                let cache_policy = resolve_warm_cache_policy(
                    &args.warm_cache,
                    &fallback_ecosystems,
                    &s.command,
                    default_scope,
                )?;
                shards.push(ShardSpec {
                    shard_id: s.shard_id.clone(),
                    shard_index: s.shard_index,
                    estimated_ms: s.estimated_ms,
                    max_attempts: 2,
                    use_action_cache: s.use_action_cache,
                    constraints: ShardConstraints {
                        pinned_node_id: idle_slots
                            .get(shards.len() % idle_slots.len().max(1))
                            .cloned(),
                        ..Default::default()
                    },
                    ..ShardSpec::default()
                });
                cmds.insert(
                    s.shard_id.clone(),
                    EncryptedShardCommand {
                        image: Some(s.image.clone()),
                        command: s.command.clone(),
                        env: s.env.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                        sparse_paths: sparse_paths.clone(),
                        cache_policy,
                    },
                );
            }
            let exec_started = Instant::now();
            let (resp, job_key, hub, sync_stats) = submit_encrypted_job_with_local_config(
                &keystore_path,
                &policy_path,
                &data_dir,
                SubmitEncryptedShardsParams {
                    kind: if shards.len() > 1 {
                        JobKind::Fanout
                    } else {
                        JobKind::Single
                    },
                    priority: args.priority.into(),
                    retry_policy: RetryPolicy::Idempotent,
                    failure_policy: FailurePolicy::ContinueOnError,
                    queue_timeout_secs: 60,
                    idempotency_key: None,
                    sync_dir: Some(&args.dir),
                    shards,
                    edges: Vec::new(),
                    shard_commands: cmds,
                },
            )
            .await?;
            eprintln!(
                "submitted {} test job {} ({} shards, image={})",
                plan.framework.as_str(),
                resp.job_id,
                resp.shards.len(),
                plan.image
            );
            report_submit_sync_stats(&sync_stats, args.stats_json.as_deref())?;
            let final_status =
                stream_job_logs(json_mode, true, &hub, &resp.job_id, &job_key).await?;
            let Some(status) = final_status else {
                return Ok(ExitCode::FAILURE);
            };
            if status.state == JobState::Completed {
                let elapsed_ms = u64::try_from(exec_started.elapsed().as_millis())
                    .unwrap_or(u64::MAX)
                    .max(1);
                if let Err(err) =
                    record_completed_job_shard_durations(&config_dir, &plan, &status, elapsed_ms)
                {
                    tracing::warn!(error = %err, "failed to record test shard durations");
                }
            }
            if json_mode && let Ok(summary) = serde_json::to_string_pretty(&status) {
                println!("{summary}");
            }
            if status.state != JobState::Completed {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Watch(args) => {
            let image = match args.image.as_deref() {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    validate_container_image(&trimmed)?;
                    trimmed
                }
                None => "alpine:3.20".to_owned(),
            };
            let watch_dir = args.dir.clone();
            let mut last_fp =
                tokio::task::spawn_blocking(move || compute_workspace_fingerprint(&watch_dir))
                    .await
                    .map_err(|e| format!("workspace fingerprint task failed: {e}"))??;
            let debounce = std::time::Duration::from_millis(args.debounce_ms);
            let min_vram_bytes = args
                .vram_gib
                .map(|g| u64::from(g) * (1024 * 1024 * 1024))
                .unwrap_or(0);
            let gpu_required = args.gpu || min_vram_bytes > 0;

            loop {
                let shard = ShardSpec {
                    shard_id: "shard-0".to_owned(),
                    shard_index: 0,
                    use_action_cache: true,
                    constraints: ShardConstraints {
                        gpu_required,
                        min_vram_bytes,
                        ..ShardConstraints::default()
                    },
                    ..ShardSpec::default()
                };
                let cmds = HashMap::from([(
                    "shard-0".to_owned(),
                    EncryptedShardCommand {
                        image: Some(image.clone()),
                        command: args.command.clone(),
                        env: Vec::new(),
                        ..EncryptedShardCommand::default()
                    },
                )]);
                let submit_fut = submit_encrypted_job_with_local_config(
                    &keystore_path,
                    &policy_path,
                    &data_dir,
                    SubmitEncryptedShardsParams {
                        kind: JobKind::Single,
                        priority: args.priority.into(),
                        retry_policy: RetryPolicy::Idempotent,
                        failure_policy: FailurePolicy::FailFast,
                        queue_timeout_secs: 60,
                        idempotency_key: None,
                        sync_dir: Some(&args.dir),
                        shards: vec![shard],
                        edges: Vec::new(),
                        shard_commands: cmds,
                    },
                );
                let (resp, job_key, hub, sync_stats) = tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        eprintln!("[watch] stopped");
                        return Ok(ExitCode::SUCCESS);
                    }
                    res = submit_fut => res?,
                };
                report_submit_sync_stats(&sync_stats, args.stats_json.as_deref())?;
                eprintln!(
                    "[watch] running job {} (fingerprint {})",
                    resp.job_id,
                    &last_fp[..12]
                );
                let status = tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        let _ = hub.cancel_job(&resp.job_id).await;
                        eprintln!("[watch] cancelled job {} and stopped", resp.job_id);
                        return Ok(ExitCode::SUCCESS);
                    }
                    res = stream_job_logs(json_mode, true, &hub, &resp.job_id, &job_key) => {
                        res?.ok_or("watch job ended without status")?
                    }
                };
                if args.once {
                    if json_mode && let Ok(summary) = serde_json::to_string_pretty(&status) {
                        println!("{summary}");
                    }
                    return Ok(if status.state == JobState::Completed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    });
                }
                eprintln!(
                    "[watch] job {} finished ({:?}); watching {} for changes (Ctrl-C to stop)",
                    status.job_id,
                    status.state,
                    args.dir.display()
                );

                loop {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {
                            eprintln!("[watch] stopped");
                            return Ok(ExitCode::SUCCESS);
                        }
                        _ = tokio::time::sleep(debounce) => {}
                    }
                    let poll_dir = args.dir.clone();
                    let next_fp = tokio::task::spawn_blocking(move || {
                        compute_workspace_fingerprint(&poll_dir)
                    })
                    .await
                    .map_err(|e| format!("workspace fingerprint task failed: {e}"))??;
                    if next_fp != last_fp {
                        // Coalesce burst edits across one quiet debounce window before submitting.
                        let mut settled_fp = next_fp;
                        loop {
                            tokio::select! {
                                _ = tokio::signal::ctrl_c() => {
                                    eprintln!("[watch] stopped");
                                    return Ok(ExitCode::SUCCESS);
                                }
                                _ = tokio::time::sleep(debounce) => {}
                            }
                            let probe_dir = args.dir.clone();
                            let probe = tokio::task::spawn_blocking(move || {
                                compute_workspace_fingerprint(&probe_dir)
                            })
                            .await
                            .map_err(|e| format!("workspace fingerprint task failed: {e}"))??;
                            if probe == settled_fp {
                                break;
                            }
                            settled_fp = probe;
                        }
                        last_fp = settled_fp;
                        break;
                    }
                }
            }
        }
        Commands::Presets(args) => {
            let mut views = workload_preset_views();
            if let Some(cat) = args.category {
                let target: PresetCategory = cat.into();
                views.retain(|v| v.category == target);
            }
            let human = format_presets_human(&views);
            print_output(json_mode, &views, &human);
        }
        Commands::Fanout(args) => {
            let mut base_constraints = constraints_from_placement(&args.placement);
            let mut priority: JobPriority = args.placement.priority.into();
            let mut retry_policy: RetryPolicy = args.placement.retry_policy.into();
            let mut failure_policy: FailurePolicy = args.failure_policy.into();
            let mut queue_timeout_secs = if args.placement.no_wait {
                0
            } else {
                args.placement.wait
            };
            let mut idempotency_key = args.placement.idempotency_key.clone();
            let mut sync_root = args.placement.sync.clone();

            let (shards, mut cmds) = if let Some(spec_path) = &args.spec {
                if !args.shards.is_empty() {
                    return Err("cannot combine --spec with --shard flags".into());
                }
                let raw = std::fs::read_to_string(spec_path)?;
                let spec: FanoutSpecFile = serde_json::from_str(&raw)?;
                if let Some(c) = &spec.constraints {
                    base_constraints = c.apply_onto(&base_constraints);
                }
                priority = spec.priority.unwrap_or(priority);
                retry_policy = spec.retry_policy.unwrap_or(retry_policy);
                failure_policy = spec.failure_policy.unwrap_or(failure_policy);
                if let Some(qt) = spec.queue_timeout_secs {
                    queue_timeout_secs = qt;
                }
                idempotency_key = spec.idempotency_key.or(idempotency_key);
                sync_root = sync_root.or(spec.sync_root);
                build_shards_from_spec(
                    spec.shards,
                    &base_constraints,
                    args.placement.image.as_deref(),
                    spec.use_action_cache.unwrap_or(args.placement.cache),
                )?
            } else {
                build_shards_from_flags(
                    &args.shards,
                    &base_constraints,
                    args.placement.image.as_deref(),
                    args.placement.cache,
                )?
            };

            apply_warm_cache_to_cmds(&args.placement.warm_cache, sync_root.as_deref(), &mut cmds)?;
            submit_cli_job(
                json_mode,
                &keystore_path,
                &policy_path,
                &data_dir,
                JobKind::Fanout,
                priority,
                retry_policy,
                failure_policy,
                queue_timeout_secs,
                idempotency_key,
                sync_root.as_deref(),
                args.placement.stats_json.as_deref(),
                shards,
                Vec::new(),
                cmds,
            )
            .await?;
        }
        Commands::Dag(args) => {
            let mut base_constraints = constraints_from_placement(&args.placement);
            let mut priority: JobPriority = args.placement.priority.into();
            let mut retry_policy: RetryPolicy = args.placement.retry_policy.into();
            let mut failure_policy: FailurePolicy = args.failure_policy.into();
            let mut queue_timeout_secs = if args.placement.no_wait {
                0
            } else {
                args.placement.wait
            };
            let mut idempotency_key = args.placement.idempotency_key.clone();
            let mut sync_root = args.placement.sync.clone();

            let (shards, edges, mut cmds) = if let Some(spec_path) = &args.spec {
                if !args.shards.is_empty() || !args.edges.is_empty() {
                    return Err("cannot combine --spec with --shard or --edge flags".into());
                }
                let raw = std::fs::read_to_string(spec_path)?;
                let spec: DagSpecFile = serde_json::from_str(&raw)?;
                if let Some(c) = &spec.constraints {
                    base_constraints = c.apply_onto(&base_constraints);
                }
                priority = spec.priority.unwrap_or(priority);
                retry_policy = spec.retry_policy.unwrap_or(retry_policy);
                failure_policy = spec.failure_policy.unwrap_or(failure_policy);
                if let Some(qt) = spec.queue_timeout_secs {
                    queue_timeout_secs = qt;
                }
                idempotency_key = spec.idempotency_key.or(idempotency_key);
                sync_root = sync_root.or(spec.sync_root);
                let (s, c) = build_shards_from_spec(
                    spec.shards,
                    &base_constraints,
                    args.placement.image.as_deref(),
                    spec.use_action_cache.unwrap_or(args.placement.cache),
                )?;
                (s, spec.edges, c)
            } else {
                let (s, c) = build_shards_from_flags(
                    &args.shards,
                    &base_constraints,
                    args.placement.image.as_deref(),
                    args.placement.cache,
                )?;
                let mut e: Vec<ShardEdge> = Vec::with_capacity(args.edges.len());
                for raw in &args.edges {
                    e.push(parse_edge_arg(raw)?);
                }
                (s, e, c)
            };

            let _ = DagPlan::build(&shards, &edges)?;
            apply_warm_cache_to_cmds(&args.placement.warm_cache, sync_root.as_deref(), &mut cmds)?;
            submit_cli_job(
                json_mode,
                &keystore_path,
                &policy_path,
                &data_dir,
                JobKind::Dag,
                priority,
                retry_policy,
                failure_policy,
                queue_timeout_secs,
                idempotency_key,
                sync_root.as_deref(),
                args.placement.stats_json.as_deref(),
                shards,
                edges,
                cmds,
            )
            .await?;
        }
        Commands::Jobs(args) => {
            let hub = load_hub_client(&keystore_path)?;
            let resp = hub.list_jobs(args.limit).await?;
            let human = if resp.jobs.is_empty() {
                "no jobs found".to_owned()
            } else {
                resp.jobs
                    .iter()
                    .map(|j| {
                        format!(
                            "{}  {:?}  {:?}  {}/{} shards  {}",
                            j.job_id,
                            j.kind,
                            j.state,
                            j.completed_shards,
                            j.shard_count,
                            j.created_at
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            print_output(json_mode, &resp, &human);
        }
        Commands::Status { job_id } => {
            let hub = load_hub_client(&keystore_path)?;
            let status = hub.get_job(&job_id).await?;
            print_output(
                json_mode,
                &status,
                &format!("job {} state={:?}", status.job_id, status.state),
            );
        }
        Commands::Logs(args) => {
            let key_dir = resolve_data_dir(&policy_path, &data_dir);
            let job_key = load_saved_job_key(&key_dir, &args.job_id)?
                .ok_or_else(|| {
                    format!(
                        "missing saved job key for `{}` under {}; only jobs submitted from this device can be decrypted",
                        args.job_id,
                        key_dir.display()
                    )
                })?;
            let hub = load_hub_client(&keystore_path)?;
            let _ = stream_job_logs(json_mode, args.follow, &hub, &args.job_id, &job_key).await?;
        }
        Commands::Artifacts(args) => {
            let store = FileKeyStore::new(&keystore_path);
            let identity = store
                .load()?
                .ok_or("not signed in; run `orbyn-compute login` first")?;
            let key_dir = resolve_data_dir(&policy_path, &data_dir);
            let job_key = load_saved_job_key(&key_dir, &args.job_id)?
                .ok_or_else(|| {
                    format!(
                        "missing saved job key for `{}` under {}; only jobs submitted from this device can be decrypted",
                        args.job_id,
                        key_dir.display()
                    )
                })?;
            let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
            let keys = identity.decode_keys()?;
            let engine = Arc::new(HttpEngineClient::new(&identity.engine_url)?);
            let peer_keys = EnginePeerResolver::new(engine, &identity)?;
            let status = hub.get_job(&args.job_id).await?;
            let downloaded = download_and_verify_artifacts_with_keys(
                &hub,
                &identity.account_id,
                &status,
                &job_key,
                &args.output,
                Some((&identity.device_id, &keys, &peer_keys)),
            )
            .await?;
            let total_files: usize = downloaded.iter().map(|s| s.files_written.len()).sum();
            print_output(
                json_mode,
                &serde_json::json!({
                    "job_id": status.job_id,
                    "output_dir": args.output,
                    "shards": downloaded,
                }),
                &format!(
                    "downloaded and verified {total_files} artifact file(s) for {} into {}",
                    status.job_id,
                    args.output.display()
                ),
            );
        }
        Commands::Cancel { job_id } => {
            let hub = load_hub_client(&keystore_path)?;
            hub.cancel_job(&job_id).await?;
            print_output(
                json_mode,
                &serde_json::json!({ "job_id": job_id, "cancelled": true }),
                &format!("cancelled job {job_id}"),
            );
        }
        Commands::Shell(args) => {
            let store = FileKeyStore::new(&keystore_path);
            let identity = store
                .load()?
                .ok_or("not signed in; run `orbyn-compute login` first")?;
            let (session, mut events) =
                open_remote_shell(&identity, &args.device_id, args.image).await?;
            eprintln!(
                "Connected E2E-encrypted shell (session {}, sandbox={:?}). Type commands; Ctrl-D to exit.",
                session.session_id, session.sandbox
            );

            let stdin_is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
            let mut stdin = tokio::io::stdin();
            let mut buf = vec![0u8; 4096];
            let mut stdin_open = true;
            let mut final_exit: Option<i32> = None;

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        let _ = session.close().await;
                        break;
                    }
                    read_res = tokio::io::AsyncReadExt::read(&mut stdin, &mut buf), if stdin_open => {
                        match read_res {
                            Ok(0) => {
                                stdin_open = false;
                                if stdin_is_tty {
                                    let _ = session.close().await;
                                }
                            }
                            Ok(n) => {
                                if session.send_input(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                eprintln!("\n[stdin error: {err}]");
                                let _ = session.close().await;
                                break;
                            }
                        }
                    }
                    ev = events.recv() => {
                        match ev {
                            Some(RemoteShellEvent::Output(bytes)) => {
                                let _ = std::io::stdout().write_all(&bytes);
                                let _ = std::io::stdout().flush();
                            }
                            Some(RemoteShellEvent::Closed { exit_code, reason }) => {
                                final_exit = exit_code;
                                if let Some(r) = reason {
                                    eprintln!("\n[shell closed: {r}]");
                                }
                                break;
                            }
                            None => break,
                        }
                    }
                }
            }

            if let Some(code) = final_exit
                && code != 0
            {
                return Ok(ExitCode::from(
                    u8::try_from(code.clamp(1, 255)).unwrap_or(1),
                ));
            }
        }
        Commands::Queue(queue_args) => {
            let hub = load_hub_client(&keystore_path)?;
            match queue_args.action {
                QueueSubcommand::Status => {
                    let st = hub.get_queue_status().await?;
                    let human = format!(
                        "queue={} queued={}/{} queued_shards={} running_shards={} slots={}/{} active_nodes={}",
                        if st.paused { "paused" } else { "active" },
                        st.queued_jobs,
                        st.max_queued_jobs,
                        st.queued_shards,
                        st.running_shards,
                        st.used_node_slots,
                        st.total_node_slots,
                        st.active_nodes
                    );
                    print_output(json_mode, &st, &human);
                }
                QueueSubcommand::Pause => {
                    let st = hub.pause_queue().await?;
                    print_output(
                        json_mode,
                        &st,
                        &format!(
                            "queue paused (queued={}/{})",
                            st.queued_jobs, st.max_queued_jobs
                        ),
                    );
                }
                QueueSubcommand::Resume => {
                    let st = hub.resume_queue().await?;
                    print_output(
                        json_mode,
                        &st,
                        &format!(
                            "queue resumed (queued={}/{})",
                            st.queued_jobs, st.max_queued_jobs
                        ),
                    );
                }
                QueueSubcommand::Priority { job_id, priority } => {
                    let prio: JobPriority = priority.into();
                    let updated = hub.set_job_priority(&job_id, prio).await?;
                    print_output(
                        json_mode,
                        &updated,
                        &format!(
                            "updated job {} priority to {}",
                            updated.job_id,
                            prio.as_str()
                        ),
                    );
                }
            }
        }
        Commands::Hub(hub_args) => match hub_args.action {
            HubSubcommand::Migrate => {
                let config = compute_hub::HubConfig::from_env()?;
                let pool = compute_hub::connect_pool(&config)
                    .await
                    .map_err(|_| "failed to connect to Compute Hub Postgres database")?;
                compute_hub::migrate(&pool).await?;
                print_output(
                    json_mode,
                    &serde_json::json!({ "migrated": true }),
                    "compute-hub database migrations applied",
                );
            }
            HubSubcommand::Serve => {
                let config = compute_hub::HubConfig::from_env()?;
                compute_hub::serve(config).await.map_err(|err| {
                    std::io::Error::other(format!("compute-hub serve failed: {err}"))
                })?;
            }
        },
        Commands::Worker(worker_args) => match worker_args.action {
            WorkerSubcommand::IssueCert {
                name,
                ttl_days,
                out,
            } => {
                if ttl_days == 0 {
                    return Err("--ttl-days must be at least 1".into());
                }
                let store = FileKeyStore::new(&keystore_path);
                let identity = store
                    .load()?
                    .ok_or("not signed in; run `orbyn-compute login` first")?;
                let issuer_keys = identity.decode_keys()?;
                let worker_keys = DeviceKeys::generate()?;
                let now_unix = i64::try_from(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                )
                .unwrap_or(0);
                let expires_at_unix = now_unix.saturating_add(i64::from(ttl_days) * 86_400);
                let unsigned = ScopedWorkerCert {
                    version: 1,
                    account_id: identity.account_id.clone(),
                    worker_device_id: name.clone(),
                    worker_signing_key_b64: B64.encode(worker_keys.public().signing),
                    worker_agreement_key_b64: B64.encode(worker_keys.public().agreement),
                    issuer_device_id: identity.device_id.clone(),
                    issuer_signing_key_b64: B64.encode(issuer_keys.public().signing),
                    scopes: vec!["compute:worker".into()],
                    issued_at_unix: now_unix,
                    expires_at_unix,
                    issuer_signature_b64: String::new(),
                };
                let cert = sign_scoped_worker_cert(&issuer_keys, &unsigned)?;
                let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
                let view = hub.register_scoped_worker(&cert).await?;

                let mut trusted_peers = vec![ScopedTrustedPeer {
                    device_id: identity.device_id.clone(),
                    signing_key_b64: B64.encode(issuer_keys.public().signing),
                    agreement_key_b64: B64.encode(issuer_keys.public().agreement),
                }];
                if let Ok(engine) = HttpEngineClient::new(&identity.engine_url)
                    && let Ok(devices) = engine.list_devices(&identity.session_token).await
                {
                    let _ = FilePeerCache::new(config_dir.join("known-peers.json"))
                        .save_from_engine_devices(&devices);
                    for dev in devices {
                        if dev.state == "trusted" && dev.id != identity.device_id {
                            trusted_peers.push(ScopedTrustedPeer {
                                device_id: dev.id,
                                signing_key_b64: dev.signing_key,
                                agreement_key_b64: dev.agreement_key,
                            });
                        }
                    }
                }

                let creds = ScopedWorkerCredentialsFile {
                    hub_url: identity.hub_url.clone(),
                    cert,
                    worker_keys_b64: B64.encode(worker_keys.to_bytes().as_slice()),
                    trusted_peers,
                };
                creds.save(&out)?;
                print_output(
                    json_mode,
                    &serde_json::json!({
                        "worker": view,
                        "credentials_file": out,
                    }),
                    &format!(
                        "issued and registered scoped worker `{}` (expires {}), wrote {}",
                        view.worker_device_id,
                        view.expires_at,
                        out.display()
                    ),
                );
            }
            WorkerSubcommand::List => {
                let hub = load_hub_client(&keystore_path)?;
                let workers = hub.list_scoped_workers().await?;
                print_output(
                    json_mode,
                    &workers,
                    &format!("{} scoped worker(s) registered", workers.len()),
                );
            }
            WorkerSubcommand::Revoke { worker_device_id } => {
                let hub = load_hub_client(&keystore_path)?;
                hub.revoke_scoped_worker(&worker_device_id).await?;
                print_output(
                    json_mode,
                    &serde_json::json!({
                        "worker_device_id": worker_device_id,
                        "revoked": true,
                    }),
                    &format!("revoked scoped worker `{worker_device_id}`"),
                );
            }
        },
        Commands::Keys(keys_args) => match keys_args.action {
            KeysSubcommand::Rotate => {
                let store = FileKeyStore::new(&keystore_path);
                let identity = store
                    .load()?
                    .ok_or("not signed in; run `orbyn-compute login` first")?;
                let role = compute_node::policy::load_policy(&policy_path)
                    .map(|p| p.role)
                    .unwrap_or(DeviceRole::Client);
                if role == DeviceRole::Node {
                    return Err("role=node devices do not hold or rotate AOK".into());
                }
                let engine = HttpEngineClient::new(&identity.engine_url)?;
                let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
                let new_aok = rotate_aok(&config_dir, &identity, role, &engine, &hub).await?;
                print_output(
                    json_mode,
                    &serde_json::json!({
                        "rotated": true,
                        "zone": compute_crypto::COMPUTE_OBJECTS_ZONE,
                        "key_id_b64": new_aok.key_id_b64(),
                    }),
                    &format!(
                        "rotated {} AOK (key_id={})",
                        compute_crypto::COMPUTE_OBJECTS_ZONE,
                        new_aok.key_id_b64()
                    ),
                );
            }
        },
        Commands::Bisect(args) => {
            if let Some(raw_img) = args.image.as_deref() {
                validate_container_image(raw_img.trim())?;
            }
            let cfg = compute_node::bisect::BisectRunConfig {
                good_rev: args.good.clone(),
                bad_rev: args.bad.clone(),
                command: args.command.clone(),
                first_parent: args.first_parent,
                max_parallel: usize::from(args.max_parallel),
                retries: args.retries,
                timeout_secs: args.timeout_secs,
                skip_exit_codes: args.skip_exit_codes.clone(),
                image: args.image.clone(),
                dry_run: args.dry_run,
            };
            if args.dry_run {
                let dir = args.dir.clone();
                let cfg_clone = cfg.clone();
                let result = tokio::task::spawn_blocking(move || {
                    compute_node::bisect::plan_bisect_dry_run(&dir, &cfg_clone)
                })
                .await
                .map_err(|e| format!("bisect planner task failed: {e}"))??;
                let human = format!(
                    "bisect_id={} commits_total={} status={} first_round_probes={}",
                    result.bisect_id,
                    result.commits_total,
                    result.status,
                    result.remaining_suspects.join(", ")
                );
                print_output(json_mode, &result, &human);
                return Ok(ExitCode::SUCCESS);
            }

            let ks = keystore_path.clone();
            let pp = policy_path.clone();
            let dd = data_dir.clone();
            let cmd_template = args.command.clone();
            let img_override = args.image.clone();
            let timeout_secs = args.timeout_secs;
            let result = compute_node::bisect::run_parallel_bisect(
                &args.dir,
                &cfg,
                move |sha, archived_dir| {
                    let ks = ks.clone();
                    let pp = pp.clone();
                    let dd = dd.clone();
                    let cmd = cmd_template.clone();
                    let image = img_override
                        .clone()
                        .unwrap_or_else(|| "rust:1.86-slim".into());
                    async move {
                        let shard_id = format!("bisect-{}", &sha[..sha.len().min(8)]);
                        let shards = vec![ShardSpec {
                            shard_id: shard_id.clone(),
                            shard_index: 0,
                            constraints: ShardConstraints {
                                sandbox: compute_contracts::SandboxKind::Container,
                                timeout_secs: Some(timeout_secs),
                                ..ShardConstraints::default()
                            },
                            estimated_ms: 15_000,
                            max_attempts: 1,
                            use_action_cache: false,
                            ..ShardSpec::default()
                        }];
                        let shard_commands = HashMap::from([(
                            shard_id,
                            EncryptedShardCommand {
                                image: Some(image),
                                command: cmd,
                                env: Vec::new(),
                                ..EncryptedShardCommand::default()
                            },
                        )]);
                        let (resp, _job_key, hub, _stats) = submit_encrypted_job_with_local_config(
                            &ks,
                            &pp,
                            &dd,
                            SubmitEncryptedShardsParams {
                                kind: JobKind::Single,
                                priority: JobPriority::Interactive,
                                retry_policy: RetryPolicy::Idempotent,
                                failure_policy: FailurePolicy::FailFast,
                                queue_timeout_secs: 60,
                                idempotency_key: None,
                                sync_dir: Some(&archived_dir),
                                shards,
                                edges: Vec::new(),
                                shard_commands,
                            },
                        )
                        .await
                        .map_err(|e| compute_node::NodeError::InvalidInput(e.to_string()))?;

                        let poll_deadline = std::time::Instant::now()
                            + std::time::Duration::from_secs(timeout_secs.saturating_add(90));
                        loop {
                            let status = hub.get_job(&resp.job_id).await?;
                            match status.state {
                                JobState::Completed
                                | JobState::Failed
                                | JobState::Cancelled
                                | JobState::TimedOut => {
                                    let exit_code =
                                        compute_node::bisect::classify_bisect_job_outcome(&status);
                                    return Ok((exit_code, Some(resp.job_id)));
                                }
                                _ => {
                                    if std::time::Instant::now() >= poll_deadline {
                                        let _ = hub.cancel_job(&resp.job_id).await;
                                        return Ok((None, Some(resp.job_id)));
                                    }
                                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                                }
                            }
                        }
                    }
                },
            )
            .await?;

            let human = match &result.first_bad_commit {
                Some(fb) => format!(
                    "bisect {} status={} rounds={} first_bad={} ({})\nadvisory: {}",
                    result.bisect_id,
                    result.status,
                    result.rounds,
                    fb.sha,
                    fb.subject.as_deref().unwrap_or(""),
                    result.suggested_revert_cmd.as_deref().unwrap_or("")
                ),
                None => format!(
                    "bisect {} status={} rounds={} reason={}",
                    result.bisect_id,
                    result.status,
                    result.rounds,
                    result.reason.as_deref().unwrap_or("none")
                ),
            };
            print_output(json_mode, &result, &human);
            if result.status == "failed" {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Snapshots(args) => match args.action {
            SnapshotsSubcommand::List { dir, limit } => {
                let store = SnapshotStore::for_config_dir(&config_dir);
                let snapshots = tokio::task::spawn_blocking(move || {
                    store.list_snapshots(dir.as_deref(), limit)
                })
                .await
                .map_err(|e| format!("snapshot store task failed: {e}"))??;
                let human = if snapshots.is_empty() {
                    "no snapshots recorded".to_owned()
                } else {
                    let mut lines = Vec::with_capacity(snapshots.len() + 1);
                    lines.push(format!(
                        "{:<42} {:<42} {:<10} {:>8} {:>10} {:>10} {:>12}",
                        "SNAPSHOT_ID", "PARENT", "COMMIT", "CHANGED", "TX", "SAVED", "CREATED"
                    ));
                    for s in &snapshots {
                        let parent = s.parent_snapshot_id.as_deref().unwrap_or("-");
                        let commit: String = s
                            .git_commit_sha
                            .as_deref()
                            .map(|sha| sha.chars().take(8).collect())
                            .unwrap_or_else(|| "-".to_owned());
                        lines.push(format!(
                            "{:<42} {:<42} {:<10} {:>8} {:>10} {:>10} {:>12}",
                            s.snapshot_id,
                            parent,
                            commit,
                            s.changed_files,
                            format_bytes_human(s.bytes_transferred),
                            format_bytes_human(s.bytes_saved),
                            s.created_at_unix,
                        ));
                    }
                    lines.join("\n")
                };
                print_output(
                    json_mode,
                    &serde_json::json!({ "snapshots": snapshots }),
                    &human,
                );
            }
        },
        Commands::Mcp(args) => match args.action {
            Some(McpAction::PrintConfig) => {
                println!("{}", compute_mcp::MCP_CLIENT_CONFIG_JSON);
            }
            None => {
                let store = Arc::new(FileKeyStore::new(&keystore_path));
                let backend = Arc::new(compute_mcp::LiveHubBackend::new(store).with_local_paths(
                    config_dir,
                    data_dir.clone(),
                    ipc_endpoint,
                ));
                let mcp_data_dir = resolve_data_dir(&policy_path, &data_dir);
                if let Some(addr_raw) = args.http {
                    let addr = compute_mcp::parse_loopback_addr(&addr_raw)?;
                    let server = Arc::new(
                        compute_mcp::McpServer::new(backend).with_disk_key_store(&mcp_data_dir),
                    );
                    compute_mcp::serve_http(addr, server).await?;
                } else {
                    compute_mcp::serve_process_stdio_with_data_dir(backend, &mcp_data_dir).await?;
                }
            }
        },
    }

    Ok(ExitCode::SUCCESS)
}

fn constraints_from_placement(p: &SubmitPlacementArgs) -> ShardConstraints {
    let min_vram_bytes = p
        .vram_gib
        .map(|g| u64::from(g) * (1024 * 1024 * 1024))
        .unwrap_or(0);
    ShardConstraints {
        os: p.os.clone(),
        arch: p.arch.clone(),
        gpu_required: p.gpu || min_vram_bytes > 0,
        min_vram_bytes,
        sandbox: p.sandbox.into(),
        pinned_node_id: p.node.clone(),
        ..ShardConstraints::default()
    }
}

fn format_cache_status_human(st: &CacheStatusView) -> String {
    format!(
        "cache used={}B / {}B (blobs={}, warm_cache={}B, warm_entries={}, warm_pinned={}, host_free={}B, disk_pressure={})",
        st.used_bytes,
        st.max_storage_bytes,
        st.blob_count,
        st.warm_cache_bytes,
        st.warm_cache_entries,
        st.warm_cache_pinned,
        st.host_free_bytes,
        st.disk_pressure
    )
}

fn format_presets_human(views: &[WorkloadPresetView]) -> String {
    if views.is_empty() {
        return "no presets matched".to_owned();
    }
    views
        .iter()
        .map(|v| {
            let cat = match v.category {
                PresetCategory::BuildTest => "build-test",
                PresetCategory::AiBatch => "ai-batch",
            };
            let aliases = if v.aliases.is_empty() {
                String::new()
            } else {
                format!(" (aliases: {})", v.aliases.join(", "))
            };
            let ecos = if v.cache_ecosystems.is_empty() {
                "none".to_owned()
            } else {
                v.cache_ecosystems
                    .iter()
                    .map(|e| e.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            format!(
                "{:<18}  [{:<10}]  shards={}  cache=[{}]  image={}  cmd=`{}`{}  — {}",
                v.id,
                cat,
                v.recommended_shards,
                ecos,
                v.default_image,
                v.command_template,
                aliases,
                v.description
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_warm_cache_mounts(
    warm: &WarmCacheArgs,
) -> Result<Vec<CacheMountSpec>, Box<dyn std::error::Error>> {
    let mut mounts = Vec::with_capacity(warm.cache_mounts.len());
    for raw in &warm.cache_mounts {
        mounts.push(parse_cache_mount_spec(raw)?);
    }
    Ok(mounts)
}

fn resolve_warm_cache_policy(
    warm: &WarmCacheArgs,
    fallback_ecosystems: &[CacheEcosystem],
    command: &[String],
    default_scope: Option<&str>,
) -> Result<Option<CacheMountPolicy>, Box<dyn std::error::Error>> {
    if warm.no_warm_cache {
        return Ok(Some(CacheMountPolicy {
            enabled: false,
            ..CacheMountPolicy::default()
        }));
    }

    let explicit_mounts = parse_warm_cache_mounts(warm)?;
    let has_explicit_opts = warm.cache_scope.is_some()
        || warm.cache_read_only
        || !explicit_mounts.is_empty()
        || !warm.cache_ecosystems.is_empty();

    if !has_explicit_opts && fallback_ecosystems.is_empty() {
        return Ok(None);
    }

    let mut ecosystems: Vec<CacheEcosystem> = warm
        .cache_ecosystems
        .iter()
        .copied()
        .map(Into::into)
        .collect();
    if ecosystems.is_empty() && explicit_mounts.is_empty() {
        if !fallback_ecosystems.is_empty() {
            ecosystems.extend_from_slice(fallback_ecosystems);
        } else {
            ecosystems = detect_cache_ecosystems_from_command(command);
        }
    }

    let mut mounts = default_mounts_for_ecosystems(&ecosystems);
    for mut m in explicit_mounts {
        if warm.cache_read_only {
            m.mode = CacheMode::ReadOnly;
        }
        mounts.push(m);
    }

    if mounts.is_empty() && !has_explicit_opts {
        return Ok(None);
    }

    let scope_key = warm
        .cache_scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| default_scope.map(str::trim).filter(|s| !s.is_empty()))
        .map(normalize_scope_key);

    let policy = CacheMountPolicy {
        enabled: true,
        scope_key,
        toolchain_tag: None,
        mounts,
        read_only: warm.cache_read_only,
        max_cache_bytes: None,
    };
    Ok(Some(normalize_and_validate_policy(&policy)?))
}

fn apply_warm_cache_to_cmds(
    warm: &WarmCacheArgs,
    sync_root: Option<&Path>,
    cmds: &mut HashMap<String, EncryptedShardCommand>,
) -> Result<(), Box<dyn std::error::Error>> {
    let has_override = warm.no_warm_cache
        || warm.cache_scope.is_some()
        || warm.cache_read_only
        || !warm.cache_mounts.is_empty()
        || !warm.cache_ecosystems.is_empty();
    if !has_override {
        return Ok(());
    }
    let default_scope = sync_root
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty());
    for cmd in cmds.values_mut() {
        cmd.cache_policy = resolve_warm_cache_policy(warm, &[], &cmd.command, default_scope)?;
    }
    Ok(())
}

fn split_filter_args(raw: &[String]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for item in raw {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err("--filter expression cannot be empty".into());
        }
        let words = split_command_words(trimmed)?;
        out.extend(words);
    }
    Ok(out)
}

fn apply_filter_to_affected_targets(
    targets: &mut [compute_contracts::AffectedTarget],
    filter_args: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    if filter_args.is_empty() {
        return Ok(());
    }
    for tok in filter_args {
        if tok.is_empty() || tok.chars().any(|c| c.is_control() || c == '\0') {
            return Err(format!("unsafe --filter token `{tok}`").into());
        }
    }
    for target in targets {
        if target.target.ends_with(":check") || target.target.ends_with(":clippy") {
            continue;
        }
        match target.runner.as_str() {
            "cargo" | "cargo-nextest" => {
                target.command.push("--".to_owned());
                target.command.extend(filter_args.iter().cloned());
            }
            "vitest" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(format!("unsafe vitest --filter expression `{expr}`").into());
                }
                target.command.push("-t".to_owned());
                target.command.push(expr);
            }
            "playwright" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(format!("unsafe playwright --filter expression `{expr}`").into());
                }
                target.command.push("--grep".to_owned());
                target.command.push(expr);
            }
            "pytest" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(format!("unsafe pytest --filter expression `{expr}`").into());
                }
                target.command.push("-k".to_owned());
                target.command.push(expr);
            }
            "go" | "go-test" => {
                let expr = filter_args.join(" ");
                if expr.starts_with('-') {
                    return Err(format!("unsafe go --filter expression `{expr}`").into());
                }
                target.command.push("-run".to_owned());
                target.command.push(expr);
            }
            _ => {}
        }
    }
    Ok(())
}

struct PlannedCliRun {
    kind: JobKind,
    shards: Vec<ShardSpec>,
    cmds: HashMap<String, EncryptedShardCommand>,
}

fn command_has_shard_placeholders(command: &[String]) -> bool {
    command.iter().any(|tok| {
        tok.contains("{shard_index}")
            || tok.contains("{shard_zero_index}")
            || tok.contains("{shard_count}")
    })
}

fn plan_cli_run_job(args: &RunArgs) -> Result<PlannedCliRun, Box<dyn std::error::Error>> {
    let preset = match args.preset.as_deref() {
        Some(id) => {
            let found = find_workload_preset(id).ok_or_else(|| {
                let valid: Vec<&str> = workload_presets().iter().map(|p| p.id).collect();
                format!(
                    "unknown preset `{id}`; available presets: {}",
                    valid.join(", ")
                )
            })?;
            Some(found)
        }
        None => None,
    };

    let requested_shards = args
        .shards
        .map(usize::from)
        .or_else(|| preset.map(|p| usize::try_from(p.recommended_shards).unwrap_or(1)))
        .unwrap_or(1);
    validate_shard_count(requested_shards)?;

    let command: Vec<String> = if !args.command.is_empty() {
        args.command.clone()
    } else if let Some(p) = preset {
        if requested_shards > 1
            && (p.command_template.contains("{shard_index}")
                || p.command_template.contains("{shard_zero_index}"))
        {
            split_command_words(p.command_template)?
        } else {
            p.default_command.iter().map(|s| (*s).to_owned()).collect()
        }
    } else {
        return Err("specify a command after `--` or pass `--preset <ID>`".into());
    };

    let effective_image = args
        .image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| preset.map(|p| p.image.to_owned()));
    if let Some(ref img) = effective_image {
        validate_container_image(img)?;
    }

    let placement = args.placement();
    let mut constraints = constraints_from_placement(&placement);
    let sparse_paths = normalize_sparse_paths(&args.sparse)?;
    if let Some(p) = preset {
        if p.requires_gpu {
            constraints.gpu_required = true;
        }
        if constraints.gpu_required && constraints.min_vram_bytes == 0 && p.min_vram_bytes > 0 {
            constraints.min_vram_bytes = p.min_vram_bytes;
        }
    }

    let default_scope = args
        .sync
        .as_deref()
        .and_then(|d| d.file_name())
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty());
    let fallback_ecosystems: Vec<CacheEcosystem> = preset
        .map(|p| p.cache_ecosystems.to_vec())
        .unwrap_or_default();
    let cache_policy = resolve_warm_cache_policy(
        &args.warm_cache,
        &fallback_ecosystems,
        &command,
        default_scope,
    )?;

    if requested_shards > 1 || command_has_shard_placeholders(&command) {
        let plan = plan_generic_shards(
            &command,
            requested_shards,
            effective_image.as_deref(),
            placement.cache,
        )?;
        let kind = if plan.shards.len() > 1 {
            JobKind::Fanout
        } else {
            JobKind::Single
        };
        let mut shards = Vec::with_capacity(plan.shards.len());
        let mut cmds = HashMap::with_capacity(plan.shards.len());
        for s in plan.shards {
            let mut env: Vec<(String, String)> = s.env.into_iter().collect();
            env.sort_by(|a, b| a.0.cmp(&b.0));
            shards.push(ShardSpec {
                shard_id: s.shard_id.clone(),
                shard_index: s.shard_index,
                estimated_ms: s.estimated_ms,
                use_action_cache: s.use_action_cache,
                constraints: constraints.clone(),
                ..ShardSpec::default()
            });
            cmds.insert(
                s.shard_id,
                EncryptedShardCommand {
                    image: Some(s.image),
                    command: s.command,
                    env,
                    sparse_paths: sparse_paths.clone(),
                    cache_policy: cache_policy.clone(),
                },
            );
        }
        return Ok(PlannedCliRun { kind, shards, cmds });
    }

    let shard_id = "shard-0".to_string();
    let shard = ShardSpec {
        shard_id: shard_id.clone(),
        shard_index: 0,
        use_action_cache: placement.cache,
        constraints,
        ..ShardSpec::default()
    };
    let cmds = HashMap::from([(
        shard_id,
        EncryptedShardCommand {
            image: effective_image,
            command,
            env: Vec::new(),
            sparse_paths,
            cache_policy,
        },
    )]);
    Ok(PlannedCliRun {
        kind: JobKind::Single,
        shards: vec![shard],
        cmds,
    })
}

async fn stream_job_logs(
    json_mode: bool,
    follow: bool,
    hub: &HubHttpClient,
    job_id: &str,
    job_key: &compute_crypto::JobKey,
) -> Result<Option<compute_contracts::JobStatusResponse>, Box<dyn std::error::Error>> {
    let mut after = None;
    let mut collected = Vec::new();
    let mut draining_terminal = false;
    let mut terminal_status = None;
    loop {
        let (entries, next_cursor, has_more) =
            decrypt_all_job_logs(hub, job_id, job_key, after).await?;
        if let Some(c) = next_cursor {
            after = Some(c);
        }
        if follow || !json_mode {
            for entry in &entries {
                if json_mode {
                    if let Ok(line) = serde_json::to_string(entry) {
                        println!("{line}");
                    }
                } else {
                    print!("{}", entry.text);
                }
            }
            if !json_mode {
                let _ = std::io::stdout().flush();
            }
        } else {
            collected.extend(entries);
        }
        if !follow {
            break;
        }
        if draining_terminal {
            if !has_more {
                break;
            }
            continue;
        }
        let status = hub.get_job(job_id).await?;
        let terminal = matches!(
            status.state,
            JobState::Completed | JobState::Failed | JobState::Cancelled | JobState::TimedOut
        );
        if terminal {
            terminal_status = Some(status);
            draining_terminal = true;
            continue;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    if json_mode
        && !follow
        && let Ok(text) = serde_json::to_string_pretty(&collected)
    {
        println!("{text}");
    }
    Ok(terminal_status)
}

fn report_submit_sync_stats(
    stats: &SyncStats,
    stats_json: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(submit) = &stats.submit {
        let mut line = format_submit_sync_summary(submit);
        if let Some(snap) = &stats.snapshot {
            line.push_str(&format!(
                " | snapshot={} saved={}",
                snap.snapshot_id,
                format_bytes_human(snap.bytes_saved),
            ));
        }
        eprintln!("{line}");
    }
    if let Some(path) = stats_json {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut bytes = serde_json::to_vec_pretty(stats)?;
        bytes.push(b'\n');
        std::fs::write(path, bytes)?;
    }
    Ok(())
}

type Submission = (
    compute_contracts::SubmitJobResponse,
    compute_crypto::JobKey,
    HubHttpClient,
    SyncStats,
);

async fn submit_encrypted_job_with_local_config(
    keystore_path: &Path,
    policy_path: &Path,
    data_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
) -> Result<Submission, Box<dyn std::error::Error>> {
    submit_job_with_inputs(keystore_path, policy_path, data_dir, params, None).await
}

async fn submit_job_with_inputs(
    keystore_path: &Path,
    policy_path: &Path,
    data_dir: &Path,
    params: SubmitEncryptedShardsParams<'_>,
    cargo_inputs: Option<&mut CargoInputs>,
) -> Result<Submission, Box<dyn std::error::Error>> {
    let store = FileKeyStore::new(keystore_path);
    let identity = store
        .load()?
        .ok_or("not signed in; run `orbyn-compute login` first")?;
    let engine = HttpEngineClient::new(&identity.engine_url)?;
    let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
    let peer_cache_path = keystore_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("known-peers.json");
    let key_dir = resolve_data_dir(policy_path, data_dir);
    let (resp, job_key, sync_stats) = submit_encrypted_shards_with_inputs(
        &identity,
        &engine,
        Some(&engine),
        &hub,
        &peer_cache_path,
        &key_dir,
        params,
        cargo_inputs,
    )
    .await?;
    Ok((resp, job_key, hub, sync_stats))
}

type PreparedShards = (Vec<ShardSpec>, HashMap<String, EncryptedShardCommand>);

fn build_shards_from_spec(
    specs: Vec<SpecShardInput>,
    default_constraints: &ShardConstraints,
    default_image: Option<&str>,
    default_use_action_cache: bool,
) -> Result<PreparedShards, Box<dyn std::error::Error>> {
    if specs.is_empty() {
        return Err("spec must contain at least one shard".into());
    }
    let mut shards = Vec::with_capacity(specs.len());
    let mut cmds = HashMap::with_capacity(specs.len());
    for (idx, item) in specs.into_iter().enumerate() {
        if item.id.trim().is_empty() {
            return Err("shard id cannot be empty".into());
        }
        if cmds.contains_key(&item.id) {
            return Err(format!("duplicate shard id `{}`", item.id).into());
        }
        if item.command.is_empty() {
            return Err(format!("shard `{}` command cannot be empty", item.id).into());
        }
        let constraints = item
            .constraints
            .map(|ci| ci.apply_onto(default_constraints))
            .unwrap_or_else(|| default_constraints.clone());
        let mut env_pairs: Vec<(String, String)> = item.env.into_iter().collect();
        env_pairs.sort_by(|a, b| a.0.cmp(&b.0));
        cmds.insert(
            item.id.clone(),
            EncryptedShardCommand {
                image: item.image.or_else(|| default_image.map(str::to_owned)),
                command: item.command,
                env: env_pairs,
                ..EncryptedShardCommand::default()
            },
        );
        shards.push(ShardSpec {
            shard_id: item.id,
            shard_index: u32::try_from(idx).unwrap_or(0),
            estimated_ms: item.estimated_ms,
            max_attempts: item.max_attempts.unwrap_or(2).max(1),
            use_action_cache: item.use_action_cache.unwrap_or(default_use_action_cache),
            constraints,
            ..ShardSpec::default()
        });
    }
    Ok((shards, cmds))
}

fn build_shards_from_flags(
    raw_shards: &[String],
    default_constraints: &ShardConstraints,
    default_image: Option<&str>,
    use_action_cache: bool,
) -> Result<PreparedShards, Box<dyn std::error::Error>> {
    if raw_shards.is_empty() {
        return Err("specify either --spec <file> or one or more --shard entries".into());
    }
    let mut shards = Vec::with_capacity(raw_shards.len());
    let mut cmds = HashMap::with_capacity(raw_shards.len());
    for (idx, raw) in raw_shards.iter().enumerate() {
        let (id, command) = parse_shard_arg(raw, idx)?;
        if cmds.contains_key(&id) {
            return Err(format!("duplicate shard id `{id}`").into());
        }
        cmds.insert(
            id.clone(),
            EncryptedShardCommand {
                image: default_image.map(str::to_owned),
                command,
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        );
        shards.push(ShardSpec {
            shard_id: id,
            shard_index: u32::try_from(idx).unwrap_or(0),
            use_action_cache,
            constraints: default_constraints.clone(),
            ..ShardSpec::default()
        });
    }
    Ok((shards, cmds))
}

#[allow(clippy::too_many_arguments)]
async fn submit_cli_job(
    json_mode: bool,
    keystore_path: &Path,
    policy_path: &Path,
    data_dir: &Path,
    kind: JobKind,
    priority: JobPriority,
    retry_policy: RetryPolicy,
    failure_policy: FailurePolicy,
    queue_timeout_secs: u64,
    idempotency_key: Option<String>,
    sync_root: Option<&Path>,
    stats_json: Option<&Path>,
    shards: Vec<ShardSpec>,
    edges: Vec<ShardEdge>,
    cmds: HashMap<String, EncryptedShardCommand>,
) -> Result<(), Box<dyn std::error::Error>> {
    let params = SubmitEncryptedShardsParams {
        kind,
        priority,
        retry_policy,
        failure_policy,
        queue_timeout_secs,
        idempotency_key,
        sync_dir: sync_root,
        shards,
        edges,
        shard_commands: cmds,
    };
    let (resp, _, _, sync_stats) =
        submit_encrypted_job_with_local_config(keystore_path, policy_path, data_dir, params)
            .await?;
    report_submit_sync_stats(&sync_stats, stats_json)?;
    print_output(
        json_mode,
        &resp,
        &format!("submitted job {} (state={:?})", resp.job_id, resp.state),
    );
    Ok(())
}

fn load_hub_client(keystore_path: &Path) -> Result<HubHttpClient, Box<dyn std::error::Error>> {
    let store = FileKeyStore::new(keystore_path);
    let id = store
        .load()?
        .ok_or("not signed in; run `orbyn-compute login` first")?;
    Ok(HubHttpClient::new(&id.hub_url, &id.session_token)?)
}

#[allow(clippy::too_many_arguments)]
async fn run_offline_lan_job(
    json_mode: bool,
    keystore_path: &Path,
    config_dir: &Path,
    lan_peer: &str,
    lan_peer_device: &str,
    lan_output: Option<&Path>,
    sync_root: Option<&Path>,
    stats_json: Option<&Path>,
    shard: ShardSpec,
    cmds: HashMap<String, EncryptedShardCommand>,
) -> Result<(), Box<dyn std::error::Error>> {
    let total_start = Instant::now();
    let store = FileKeyStore::new(keystore_path);
    let identity = store
        .load()?
        .ok_or("not signed in; run `orbyn-compute login` first")?;
    let keys = identity.decode_keys()?;

    let peer_cache = FilePeerCache::new(config_dir.join("known-peers.json"));
    let mut cached = peer_cache.load().unwrap_or_default();
    if !cached.iter().any(|p| p.device_id == lan_peer_device)
        && let Ok(engine) = HttpEngineClient::new(&identity.engine_url)
        && let Ok(devices) = engine.list_devices(&identity.session_token).await
    {
        let _ = peer_cache.save_from_engine_devices(&devices);
        cached = peer_cache.load().unwrap_or_default();
    }

    let peer = cached
        .into_iter()
        .find(|p| p.device_id == lan_peer_device)
        .ok_or_else(|| {
            format!(
                "trusted peer `{lan_peer_device}` not found in known-peers cache; run `orbyn-compute devices` while online first"
            )
        })?;
    let sig_vec = B64.decode(peer.signing_key_b64.trim())?;
    let agr_vec = B64.decode(peer.agreement_key_b64.trim())?;
    let peer_public = DevicePublic {
        signing: sig_vec
            .as_slice()
            .try_into()
            .map_err(|_| "invalid cached peer signing key")?,
        agreement: agr_vec
            .as_slice()
            .try_into()
            .map_err(|_| "invalid cached peer agreement key")?,
    };

    let scan_start = Instant::now();
    let mut synced: Vec<(String, bool, Vec<u8>)> = Vec::new();
    if let Some(sync_dir) = sync_root {
        collect_sync_dir(sync_dir, sync_dir, &mut synced)?;
    }
    let scan_ms = if sync_root.is_some() {
        u64::try_from(scan_start.elapsed().as_millis()).unwrap_or(u64::MAX)
    } else {
        0
    };
    let input_refs: Vec<ManifestInputFile<'_>> = synced
        .iter()
        .map(|(path, exec, bytes)| ManifestInputFile {
            path,
            executable: *exec,
            data: bytes,
        })
        .collect();

    let job_id = format!("job_{}", Uuid::now_v7());
    let job = JobSpec {
        job_id: job_id.clone(),
        account_id: identity.account_id.clone(),
        submitter_device_id: identity.device_id.clone(),
        kind: JobKind::Single,
        priority: JobPriority::Interactive,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy: FailurePolicy::FailFast,
        queue_timeout_secs: 0,
        shards: vec![shard],
        ..JobSpec::default()
    };

    let (lan_req, job_key, _, mut submit_stats) = prepare_lan_job_request_with_stats(
        &job,
        &keys,
        lan_peer_device,
        peer_public,
        &input_refs,
        &cmds,
    )
    .await?;
    submit_stats.scan_ms = scan_ms;
    submit_stats.total_ms = u64::try_from(total_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let sync_stats = SyncStats {
        job_id: Some(job_id.clone()),
        shard_id: None,
        submit: Some(submit_stats),
        materialize: None,
        snapshot: None,
    };
    report_submit_sync_stats(&sync_stats, stats_json)?;

    let resolver = Arc::new(StaticPeerResolver::from_public_keys([(
        lan_peer_device.to_owned(),
        peer_public,
    )]));
    let lan_client = LanPeerClient::new(&identity.device_id, keys)?.with_peer_keys(resolver);
    let resp = lan_client.run_job_offline(lan_peer, &lan_req).await?;
    let logs = decrypt_lan_logs(&job_id, &job_key, &resp.sealed_logs)?;
    let files_written = if let Some(out_dir) = lan_output {
        extract_verified_lan_outputs(&identity.account_id, &job_id, &job_key, &resp, out_dir)?
    } else {
        Vec::new()
    };

    if json_mode {
        print_output(
            true,
            &serde_json::json!({
                "job_id": job_id,
                "lan_peer": lan_peer,
                "exit_code": resp.exit_code,
                "output_digest": resp.output_digest,
                "logs": logs,
                "files_written": files_written,
            }),
            "",
        );
    } else {
        for entry in &logs {
            print!("{}", entry.text);
        }
        let _ = std::io::stdout().flush();
        println!(
            "offline LAN job {job_id} on {lan_peer_device} exited with code {}",
            resp.exit_code
        );
    }
    Ok(())
}

async fn wait_for_shutdown_signal() -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_nodes_human(nodes: &[RegisteredNode]) -> String {
    if nodes.is_empty() {
        return "0 compute nodes registered".to_owned();
    }
    let mut lines = Vec::with_capacity(nodes.len() + 1);
    lines.push(format!("{} compute nodes registered:", nodes.len()));
    for node in nodes {
        let name = if node.name.trim().is_empty() {
            node.device_id.as_str()
        } else {
            node.name.as_str()
        };
        let cpu_str = node
            .capabilities
            .cpu_usage_percent
            .map_or_else(|| "--".to_owned(), |pct| format!("{pct}%"));
        let mem_total = format_bytes_human(node.capabilities.total_memory_bytes);
        let mem_str = match node.capabilities.memory_used_bytes {
            Some(used) => format!("{} / {}", format_bytes_human(used), mem_total),
            None => format!("-- / {mem_total}"),
        };
        let leases = node.capabilities.active_lease_count.unwrap_or(0);
        lines.push(format!(
            "{name}  status={:?}  role={:?}  cpu={cpu_str}  mem={mem_str}  leases={leases}  id={}",
            node.status, node.role, node.device_id
        ));
    }
    lines.join("\n")
}

fn resolve_non_interactive_password(
    flag: Option<String>,
    password_env: &str,
) -> Result<Option<zeroize::Zeroizing<String>>, Box<dyn std::error::Error>> {
    if let Some(pw) = flag {
        return Ok(Some(zeroize::Zeroizing::new(pw)));
    }
    if let Ok(pw) = std::env::var(password_env)
        && !pw.is_empty()
    {
        return Ok(Some(zeroize::Zeroizing::new(pw)));
    }
    Ok(None)
}

fn resolve_cli_password(
    flag: Option<String>,
    password_env: &str,
    allow_prompt: bool,
) -> Result<zeroize::Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Some(pw) = resolve_non_interactive_password(flag, password_env)? {
        return Ok(pw);
    }
    if allow_prompt && std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprint!("Orbyn account password: ");
        std::io::stderr().flush()?;
        let mut line = zeroize::Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut line)?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_owned();
        if !trimmed.is_empty() {
            return Ok(zeroize::Zeroizing::new(trimmed));
        }
    }
    Err(format!("provide --password or set environment variable {password_env}").into())
}

fn print_output<T: Serialize>(json_mode: bool, value: &T, human_text: &str) {
    if json_mode {
        if let Ok(text) = serde_json::to_string_pretty(value) {
            println!("{text}");
        }
    } else {
        println!("{human_text}");
    }
}

#[cfg(test)]
mod tests {
    use super::{format_nodes_human, report_submit_sync_stats, resolve_cli_password};
    use crate::cli::{Cli, CliRole, Commands, NodeSubcommand};
    use clap::Parser;
    use compute_contracts::{
        DeviceRole, NodeBudget, NodeCapabilities, NodeStatus, RegisteredNode, SyncStats,
    };
    use uuid::Uuid;

    #[tokio::test]
    async fn pair_defaults_to_client_and_never_replaces_existing_policy() {
        for (role, expected) in [
            (None, DeviceRole::Client),
            (Some("client"), DeviceRole::Client),
            (Some("node"), DeviceRole::Node),
            (Some("both"), DeviceRole::Both),
        ] {
            let mut command = vec![
                "orbyn-compute",
                "pair",
                "--code",
                "ABCD-2345",
                "--hub",
                "https://compute.orbyn.dev",
            ];
            if let Some(value) = role {
                command.extend(["--role", value]);
            }
            let Commands::Pair(args) = Cli::try_parse_from(command).expect("pair").command else {
                panic!("pair command")
            };
            let dir = std::env::temp_dir().join(format!("compute-pair-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("temp config");
            let path = dir.join("node-policy.toml");
            assert!(
                super::initialize_pair_policy(&path, &dir, args.role.into())
                    .await
                    .expect("initialize")
            );
            let policy = compute_node::policy::load_policy(&path).expect("policy");
            assert_eq!(policy.role, expected);
            assert_eq!(policy.sharing_enabled, expected.can_share());
            assert_eq!(policy.active_budget.sharing_enabled, expected.can_share());
            let saved = std::fs::read(&path).expect("saved bytes");
            let other = if expected.can_share() {
                DeviceRole::Client
            } else {
                DeviceRole::Both
            };
            assert!(
                !super::initialize_pair_policy(&path, &dir, other)
                    .await
                    .expect("repeat")
            );
            assert_eq!(saved, std::fs::read(&path).expect("unchanged"));
            std::fs::remove_dir_all(dir).expect("cleanup");
        }
        assert!(Cli::try_parse_from(["orbyn-compute", "node", "init"]).is_err());
    }

    #[test]
    fn unit10_node_wake_quiet_hours_and_wol_cli_args_parse() {
        let wake = Cli::try_parse_from(["orbyn-compute", "--json", "node", "wake", "dev_01"])
            .expect("parse wake");
        assert!(wake.json);
        match wake.command {
            Commands::Node(n) => match n.action {
                NodeSubcommand::Wake { device_id } => assert_eq!(device_id, "dev_01"),
                other => panic!("expected Wake, got {other:?}"),
            },
            other => panic!("expected Node, got {other:?}"),
        }

        let qh = Cli::try_parse_from([
            "orbyn-compute",
            "node",
            "quiet-hours",
            "--enable",
            "--start",
            "22",
            "--end",
            "7",
        ])
        .expect("parse quiet-hours");
        match qh.command {
            Commands::Node(n) => match n.action {
                NodeSubcommand::QuietHours(args) => {
                    assert!(args.enable);
                    assert!(!args.disable);
                    assert_eq!(args.start, Some(22));
                    assert_eq!(args.end, Some(7));
                }
                other => panic!("expected QuietHours, got {other:?}"),
            },
            other => panic!("expected Node, got {other:?}"),
        }

        assert!(
            Cli::try_parse_from(["orbyn-compute", "node", "quiet-hours", "--start", "24"]).is_err()
        );

        let wol =
            Cli::try_parse_from(["orbyn-compute", "node", "wol", "--mac", "aa:bb:cc:dd:ee:11"])
                .expect("parse wol");
        match wol.command {
            Commands::Node(n) => match n.action {
                NodeSubcommand::Wol(args) => {
                    assert_eq!(args.mac.as_deref(), Some("aa:bb:cc:dd:ee:11"));
                    assert!(!args.clear);
                }
                other => panic!("expected Wol, got {other:?}"),
            },
            other => panic!("expected Node, got {other:?}"),
        }
    }

    #[test]
    fn pair_cli_args_parse_and_resolve_password() {
        let cli = Cli::try_parse_from([
            "orbyn-compute",
            "pair",
            "--code",
            "ABCD-2345",
            "--hub",
            "http://127.0.0.1:8080",
            "--device-name",
            "gpu-rig",
            "--role",
            "node",
        ])
        .expect("parse pair args");
        match cli.command {
            Commands::Pair(args) => {
                assert_eq!(args.code, "ABCD-2345");
                assert_eq!(args.hub, "http://127.0.0.1:8080");
                assert_eq!(args.device_name.as_deref(), Some("gpu-rig"));
                assert!(matches!(args.role, CliRole::Node));
            }
            other => panic!("expected Pair, got {other:?}"),
        }

        assert_eq!(
            resolve_cli_password(Some("pw".into()), "UNUSED_ENV", false)
                .expect("flag pw")
                .as_str(),
            "pw"
        );
        assert!(resolve_cli_password(None, "ORBYN_MISSING_PW_VAR_9999", false).is_err());
    }

    #[test]
    fn format_nodes_human_includes_name_status_role_cpu_mem_and_leases() {
        assert_eq!(format_nodes_human(&[]), "0 compute nodes registered");
        let gib = 1024 * 1024 * 1024;
        let nodes = vec![RegisteredNode {
            device_id: "dev_uuid_01".into(),
            name: "studio-m4".into(),
            role: DeviceRole::Both,
            status: NodeStatus::Ready,
            capabilities: NodeCapabilities {
                total_memory_bytes: 64 * gib,
                cpu_usage_percent: Some(37),
                memory_used_bytes: Some(24 * gib),
                active_lease_count: Some(2),
                ..NodeCapabilities::default()
            },
            budget: NodeBudget::default(),
        }];
        let out = format_nodes_human(&nodes);
        assert!(out.contains("studio-m4"), "{out}");
        assert!(out.contains("Ready"), "{out}");
        assert!(out.contains("Both"), "{out}");
        assert!(out.contains("cpu=37%"), "{out}");
        assert!(out.contains("24.0 GiB / 64.0 GiB"), "{out}");
        assert!(out.contains("leases=2"), "{out}");
    }

    #[test]
    fn unit11_shell_and_ceiling_allow_shell_cli_args_parse() {
        let shell_cli = Cli::try_parse_from([
            "orbyn-compute",
            "shell",
            "dev-gpu-01",
            "--image",
            "ubuntu:24.04",
        ])
        .expect("parse shell");
        match shell_cli.command {
            Commands::Shell(args) => {
                assert_eq!(args.device_id, "dev-gpu-01");
                assert_eq!(args.image.as_deref(), Some("ubuntu:24.04"));
            }
            other => panic!("expected Shell, got {other:?}"),
        }

        let lim_cli = Cli::try_parse_from([
            "orbyn-compute",
            "node",
            "limits",
            "set",
            "--ceiling",
            "--allow-shell",
            "true",
        ])
        .expect("parse allow-shell ceiling");
        match lim_cli.command {
            Commands::Node(n) => match n.action {
                NodeSubcommand::Limits(l) => match l.action {
                    crate::LimitsSubcommand::Set(s) => {
                        assert!(s.ceiling);
                        assert_eq!(s.allow_shell, Some(true));
                    }
                    other => panic!("expected Set, got {other:?}"),
                },
                other => panic!("expected Limits, got {other:?}"),
            },
            other => panic!("expected Node, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unit12_cli_test_dry_run_presets_and_vram_constraints() {
        use std::process::ExitCode;
        use uuid::Uuid;

        use super::{constraints_from_placement, run_cli};

        let dir = std::env::temp_dir().join(format!("orbyn-cli-unit12-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("src")).expect("mkdir src");
        std::fs::write(
            dir.join("package.json"),
            r#"{"devDependencies":{"vitest":"^3.0.0"}}"#,
        )
        .expect("pkg json");
        std::fs::write(dir.join("src/alpha.test.ts"), b"test('a', () => {});\n").expect("a");
        std::fs::write(dir.join("src/beta.test.ts"), b"test('b', () => {});\n").expect("b");

        let cli_test = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "test",
            dir.to_str().expect("utf8 path"),
            "--shards",
            "2",
            "--dry-run",
        ])
        .expect("parse test dry-run");
        let code = run_cli(cli_test).await.expect("dry-run runs offline");
        assert_eq!(code, ExitCode::SUCCESS);

        let cli_presets =
            Cli::try_parse_from(["orbyn-compute", "--json", "presets"]).expect("parse presets");
        let code2 = run_cli(cli_presets).await.expect("presets runs offline");
        assert_eq!(code2, ExitCode::SUCCESS);

        let cli_vram = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--vram-gib",
            "16",
            "--preset",
            "pytorch-cuda",
        ])
        .expect("parse vram");
        if let Commands::Run(run_args) = cli_vram.command {
            let constraints = constraints_from_placement(&run_args.placement());
            assert!(constraints.gpu_required);
            assert_eq!(constraints.min_vram_bytes, 16 * 1024 * 1024 * 1024);
        } else {
            panic!("expected Commands::Run");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unit14_signup_and_verify_email_cli_args_parse() {
        let signup = Cli::try_parse_from([
            "orbyn-compute",
            "signup",
            "--email",
            "dev@orbyn.dev",
            "--engine",
            "http://127.0.0.1:8080",
            "--hub",
            "http://127.0.0.1:19090",
            "--invite",
            "INVITE-123",
            "--device-name",
            "workstation",
        ])
        .expect("parse signup");
        match signup.command {
            Commands::Signup(args) => {
                assert_eq!(args.email, "dev@orbyn.dev");
                assert_eq!(args.engine, "http://127.0.0.1:8080");
                assert_eq!(args.hub, "http://127.0.0.1:19090");
                assert_eq!(args.invite.as_deref(), Some("INVITE-123"));
                assert_eq!(args.device_name.as_deref(), Some("workstation"));
            }
            other => panic!("expected Signup, got {other:?}"),
        }

        let verify = Cli::try_parse_from(["orbyn-compute", "verify-email", "--code", "K7QM-R4TW"])
            .expect("parse verify-email --code");
        match verify.command {
            Commands::VerifyEmail(args) => {
                assert_eq!(args.code.as_deref(), Some("K7QM-R4TW"));
                assert!(!args.resend);
            }
            other => panic!("expected VerifyEmail, got {other:?}"),
        }

        let resend = Cli::try_parse_from(["orbyn-compute", "verify-email", "--resend"])
            .expect("parse verify-email --resend");
        match resend.command {
            Commands::VerifyEmail(args) => {
                assert!(args.code.is_none());
                assert!(args.resend);
            }
            other => panic!("expected VerifyEmail, got {other:?}"),
        }

        assert!(Cli::try_parse_from(["orbyn-compute", "verify-email"]).is_err());
        assert!(
            Cli::try_parse_from([
                "orbyn-compute",
                "verify-email",
                "--code",
                "ABCD-1234",
                "--resend",
            ])
            .is_err()
        );
    }

    #[test]
    fn report_submit_sync_stats_writes_pretty_json() {
        let dir = std::env::temp_dir().join(format!("orbyn-stats-json-test-{}", Uuid::new_v4()));
        let out_path = dir.join("nested").join("stats.json");
        let stats = SyncStats {
            job_id: Some("job_test_1".into()),
            shard_id: None,
            submit: Some(compute_contracts::SubmitSyncStats {
                files_scanned: 5,
                bytes_scanned: 1024,
                manifest_bytes: 256,
                chunks_total: 2,
                chunks_missing: 1,
                chunks_skipped: 1,
                bytes_uploaded: 512,
                trees_total: 2,
                trees_uploaded: 1,
                request_bytes: 640,
                scan_ms: 1,
                hash_ms: 2,
                seal_ms: 3,
                upload_ms: 4,
                total_ms: 10,
            }),
            materialize: None,
            snapshot: None,
        };
        report_submit_sync_stats(&stats, Some(&out_path)).expect("write stats json");
        let raw = std::fs::read_to_string(&out_path).expect("read stats json");
        let parsed: SyncStats = serde_json::from_str(&raw).expect("parse stats json");
        assert_eq!(parsed, stats);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stage3_plan_cli_run_expands_generic_shards_presets_aliases_and_warm_caches() {
        use super::{format_cache_status_human, format_presets_human, plan_cli_run_job};
        use compute_contracts::{CacheEcosystem, CacheMode, CacheStatusView, JobKind};

        // 1. Generic multi-shard run expands placeholders and injects ORBYN_SHARD_* env vars.
        let generic_cli = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--shards",
            "3",
            "--image",
            "python:3.12-slim",
            "--cache-scope",
            "My/Repo",
            "--cache-read-only",
            "--cache-ecosystem",
            "python",
            "--cache-mount",
            "custom:extra=/cache/extra:EXTRA_DIR",
            "--",
            "python3",
            "worker.py",
            "--part",
            "{shard_index}/{shard_count}",
            "--zero",
            "{shard_zero_index}",
        ])
        .expect("parse generic sharded run");
        let Commands::Run(run_args) = generic_cli.command else {
            panic!("expected Run");
        };
        let planned = plan_cli_run_job(&run_args).expect("plan generic sharded run");
        assert_eq!(planned.kind, JobKind::Fanout);
        assert_eq!(planned.shards.len(), 3);
        assert_eq!(
            planned.cmds["shard-0"].command,
            vec!["python3", "worker.py", "--part", "1/3", "--zero", "0"]
        );
        assert_eq!(
            planned.cmds["shard-2"].command,
            vec!["python3", "worker.py", "--part", "3/3", "--zero", "2"]
        );
        assert_eq!(
            planned.cmds["shard-1"].env,
            vec![
                ("ORBYN_SHARD_COUNT".to_owned(), "3".to_owned()),
                ("ORBYN_SHARD_INDEX".to_owned(), "2".to_owned()),
                ("ORBYN_SHARD_ZERO_INDEX".to_owned(), "1".to_owned()),
            ]
        );
        let pol = planned.cmds["shard-0"]
            .cache_policy
            .as_ref()
            .expect("cache policy");
        assert!(pol.enabled);
        assert!(pol.read_only);
        assert_eq!(pol.scope_key.as_deref(), Some("my-repo"));
        assert!(pol.mounts.iter().all(|m| m.mode == CacheMode::ReadOnly));
        assert!(
            pol.mounts
                .iter()
                .any(|m| m.ecosystem == CacheEcosystem::Python)
        );
        assert!(
            pol.mounts
                .iter()
                .any(|m| m.key == "extra" && m.env_var.as_deref() == Some("EXTRA_DIR"))
        );

        // 2. Preset alias (`node-vitest`) supplies defaults while explicit --image/--shards override.
        let vitest_alias_cli = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--preset",
            "node-vitest",
            "--shards",
            "2",
            "--image",
            "node:22-bookworm",
        ])
        .expect("parse preset alias");
        let Commands::Run(vitest_args) = vitest_alias_cli.command else {
            panic!("expected Run");
        };
        let vitest_plan = plan_cli_run_job(&vitest_args).expect("plan vitest preset");
        assert_eq!(vitest_plan.kind, JobKind::Fanout);
        assert_eq!(vitest_plan.shards.len(), 2);
        assert_eq!(
            vitest_plan.cmds["shard-0"].image.as_deref(),
            Some("node:22-bookworm")
        );
        assert_eq!(
            vitest_plan.cmds["shard-1"].command,
            vec!["npx", "vitest", "run", "--shard=2/2"]
        );
        assert!(
            vitest_plan.cmds["shard-0"]
                .cache_policy
                .as_ref()
                .is_some_and(
                    |p| p.enabled && p.mounts.iter().any(|m| m.ecosystem == CacheEcosystem::Node)
                )
        );

        // 3. Preset alias (`python-pytest`) + --no-warm-cache disables warm cache mounts.
        let pytest_alias_cli = Cli::try_parse_from([
            "orbyn-compute",
            "run",
            "--preset",
            "python-pytest",
            "--no-warm-cache",
            "--shards",
            "1",
            "--",
            "pytest",
            "-q",
        ])
        .expect("parse python-pytest");
        let Commands::Run(py_args) = pytest_alias_cli.command else {
            panic!("expected Run");
        };
        let py_plan = plan_cli_run_job(&py_args).expect("plan pytest override");
        assert_eq!(py_plan.kind, JobKind::Single);
        assert_eq!(py_plan.cmds["shard-0"].command, vec!["pytest", "-q"]);
        assert_eq!(
            py_plan.cmds["shard-0"]
                .cache_policy
                .as_ref()
                .map(|p| p.enabled),
            Some(false)
        );

        // 4. CacheStatusView human formatter surfaces warm_cache_bytes, entries, and pinned.
        let cache_view = CacheStatusView {
            data_dir: "/tmp/cas".into(),
            used_bytes: 1024,
            max_storage_bytes: 2048,
            host_free_bytes: 4096,
            min_free_disk_bytes: 512,
            blob_count: 3,
            disk_pressure: false,
            warm_cache_bytes: 9876,
            warm_cache_entries: 4,
            warm_cache_pinned: 2,
        };
        let cache_text = format_cache_status_human(&cache_view);
        assert!(cache_text.contains("warm_cache=9876B"), "{cache_text}");
        assert!(cache_text.contains("warm_entries=4"), "{cache_text}");
        assert!(cache_text.contains("warm_pinned=2"), "{cache_text}");

        // 5. Presets human formatter includes all 10 curated presets.
        let preset_views = compute_core::workflows::workload_preset_views();
        let presets_text = format_presets_human(&preset_views);
        assert!(presets_text.contains("rust-test"), "{presets_text}");
        assert!(presets_text.contains("playwright-e2e"), "{presets_text}");
        assert!(presets_text.contains("llama-cpp-batch"), "{presets_text}");
    }

    #[tokio::test]
    async fn stage3_cli_presets_category_and_affected_nextest_check_shards_dry_run() {
        use super::run_cli;
        use std::process::Command as StdCommand;
        use std::process::ExitCode;

        // 1. `presets --category build-test` and `presets --category ai-batch` run offline.
        for cat in ["build-test", "ai-batch"] {
            let cli =
                Cli::try_parse_from(["orbyn-compute", "--json", "presets", "--category", cat])
                    .expect("parse presets category");
            let code = run_cli(cli).await.expect("presets category");
            assert_eq!(code, ExitCode::SUCCESS);
        }

        // 2. `test --nextest --clippy --filter` and `test --affected --shards 2 --nextest` dry-run.
        let repo = std::env::temp_dir().join(format!("orbyn-cli-stage3-{}", Uuid::new_v4()));
        std::fs::create_dir_all(repo.join("crates/alpha/src")).expect("mkdir");
        std::fs::write(
            repo.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\nmembers = [\"crates/alpha\"]\n",
        )
        .expect("root toml");
        std::fs::write(
            repo.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\n",
        )
        .expect("alpha toml");
        std::fs::write(
            repo.join("crates/alpha/src/lib.rs"),
            "pub fn a() -> i32 { 1 }\n",
        )
        .expect("lib");

        let git = |args: &[&str]| {
            let status = StdCommand::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .expect("git");
            assert!(status.success(), "git {args:?} failed");
        };
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "test@orbyn.dev"]);
        git(&["config", "user.name", "Test"]);
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        git(&["checkout", "-b", "feat/stage3"]);
        std::fs::write(
            repo.join("crates/alpha/src/lib.rs"),
            "pub fn a() -> i32 { 2 }\n",
        )
        .expect("edit lib");
        git(&["add", "."]);
        git(&["commit", "-m", "edit alpha"]);

        let test_dry = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "test",
            repo.to_str().expect("utf8"),
            "--nextest",
            "--clippy",
            "--filter",
            "smoke",
            "--shards",
            "2",
            "--dry-run",
        ])
        .expect("parse test nextest dry-run");
        assert_eq!(
            run_cli(test_dry).await.expect("test dry-run"),
            ExitCode::SUCCESS
        );

        let aff_dry = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "test",
            repo.to_str().expect("utf8"),
            "--affected",
            "--base-ref",
            "main",
            "--nextest",
            "--clippy",
            "--shards",
            "2",
            "--filter",
            "smoke",
            "--dry-run",
        ])
        .expect("parse affected nextest sharded dry-run");
        assert_eq!(
            run_cli(aff_dry).await.expect("affected dry-run"),
            ExitCode::SUCCESS
        );

        let check_dry = Cli::try_parse_from([
            "orbyn-compute",
            "--json",
            "test",
            repo.to_str().expect("utf8"),
            "--affected",
            "--base-ref",
            "main",
            "--check",
            "--clippy",
            "--dry-run",
        ])
        .expect("parse affected check dry-run");
        assert_eq!(
            run_cli(check_dry).await.expect("check dry-run"),
            ExitCode::SUCCESS
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn login_pending_hint_covers_email_and_trusted_device_approval() {
        let hint = super::login_pending_hint(Some("pending"), "dev-123");
        assert!(hint.contains("8-digit email code"));
        assert!(hint.contains("Settings → Account"));
        assert!(hint.contains("orbyn-compute devices approve dev-123"));
        assert!(hint.contains("orbyn-compute devices status --wait"));
        assert_eq!(super::login_pending_hint(Some("trusted"), "dev-123"), "");
        assert_eq!(super::login_pending_hint(None, "dev-123"), "");
    }
}
