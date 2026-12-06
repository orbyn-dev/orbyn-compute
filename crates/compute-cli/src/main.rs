//! Unified `orbyn-compute` CLI entrypoint.

mod cli;

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use clap::Parser;
use compute_contracts::{
    DeviceRole, JobKind, JobPriority, JobSpec, JobState, LocalIpcRequest, NodeBudget,
    NodeControlAction, NodeStatus, ShardConstraints, ShardSpec,
};
use compute_crypto::{DevicePublic, ManifestInputFile};
use compute_node::cache::CasStore;
use compute_node::client::{
    EngineAuthClient, FileJobKeyStore, FileKeyStore, HttpEngineClient, HubHttpClient, KeyStore,
};
use compute_node::ipc::{DaemonState, send_ipc_request, serve_ipc};
use compute_node::platform::{
    check_docker_available, default_config_dir, default_data_dir, default_ipc_endpoint,
};
use compute_node::policy::PolicyManager;
use compute_node::runner::{ContainerRunner, PolicyRunner, ProcessRunner, SandboxRunner};
use compute_node::service::{install_service, service_status, uninstall_service};
use compute_node::worker::{
    EncryptedShardCommand, EnginePeerResolver, PeerKeyResolver, WorkerConfig, WorkerRuntime,
    decrypt_all_job_logs, download_and_verify_artifacts, new_workspace_scratch_dir,
    prepare_and_upload_job,
};
use serde::Serialize;
use tokio::sync::{RwLock, watch};
use uuid::Uuid;

use cli::{
    Cli, Commands, DeviceAction, HubSubcommand, LimitsSubcommand, McpAction, NodeSubcommand,
    ShareToggle, parse_byte_size,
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

async fn run_cli(cli: Cli) -> Result<ExitCode, Box<dyn std::error::Error>> {
    let config_dir = cli.config_dir.unwrap_or_else(default_config_dir);
    let data_dir = default_data_dir();
    let policy_path = config_dir.join("node-policy.toml");
    let keystore_path = config_dir.join("identity.json");
    let ipc_endpoint = cli.ipc_endpoint.unwrap_or_else(default_ipc_endpoint);
    let json_mode = cli.json;

    match cli.command {
        Commands::Login(args) => {
            let password = match args.password {
                Some(pw) => pw,
                None => std::env::var(&args.password_env).map_err(|_| {
                    format!(
                        "provide --password or set environment variable {}",
                        args.password_env
                    )
                })?,
            };
            let device_name = args
                .device_name
                .unwrap_or_else(|| format!("orbyn-{}", std::env::consts::OS));
            let client = HttpEngineClient::new(&args.engine)?;
            let identity = client
                .login(&args.email, &password, &device_name, &args.hub)
                .await?;
            let store = FileKeyStore::new(&keystore_path);
            store.save(&identity)?;
            print_output(
                json_mode,
                &serde_json::json!({
                    "logged_in": true,
                    "account_id": identity.account_id,
                    "device_id": identity.device_id,
                    "device_name": identity.device_name,
                    "engine_url": identity.engine_url,
                    "hub_url": identity.hub_url,
                }),
                &format!(
                    "signed in as {} (device {} on {})",
                    identity.email, identity.device_id, identity.hub_url
                ),
            );
        }
        Commands::Devices(args) => {
            let store = FileKeyStore::new(&keystore_path);
            let id = store
                .load()?
                .ok_or("not signed in; run `orbyn-compute login` first")?;
            match args.action.unwrap_or(DeviceAction::List) {
                DeviceAction::List => {
                    let engine = HttpEngineClient::new(&id.engine_url)?;
                    let devices = engine.list_devices(&id.session_token).await?;
                    print_output(
                        json_mode,
                        &devices,
                        &format!("{} devices registered on account", devices.len()),
                    );
                }
                DeviceAction::Approve { id: dev_id } => {
                    println!(
                        "device approval for `{dev_id}` uses SAS pairing via Orbyn Engine (pending Unit 6 CLI helper)"
                    );
                }
                DeviceAction::Remove { id: dev_id } => {
                    println!(
                        "device removal for `{dev_id}` requires signed orbyn/device-removal/v1 via Orbyn Engine"
                    );
                }
            }
        }
        Commands::Logout(args) => {
            let store = FileKeyStore::new(&keystore_path);
            if args.forget {
                store.clear()?;
            }
            let _ = send_ipc_request(
                &ipc_endpoint,
                &LocalIpcRequest::Logout {
                    forget_keys: args.forget,
                },
            )
            .await;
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
                            let updated = mgr
                                .update_local_ceiling(snap.role, ceiling, None, None)
                                .await?;
                            print_output(json_mode, &updated, "updated local hard ceiling");
                        } else {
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
                            let updated = mgr.apply_budget_update(&budget).await?;
                            print_output(json_mode, &updated, "updated active budget (clamped)");
                        }
                    }
                }
            }
            NodeSubcommand::Start => {
                let mgr =
                    PolicyManager::load_or_init(policy_path.clone(), &data_dir.to_string_lossy())?;
                let snap = mgr.snapshot().await;
                let cache = CasStore::open(&snap.data_dir)?;
                let keystore = Arc::new(FileKeyStore::new(&keystore_path));
                let docker_available = check_docker_available().await;
                let (shutdown_tx, shutdown_rx) = watch::channel(false);

                let initial_status = if snap.role.can_share() && snap.sharing_enabled {
                    NodeStatus::Ready
                } else {
                    NodeStatus::Paused
                };
                let worker = if let Some(identity) = keystore.load()? {
                    let hub = Arc::new(HubHttpClient::new(
                        &identity.hub_url,
                        &identity.session_token,
                    )?);
                    let engine = Arc::new(HttpEngineClient::new(&identity.engine_url)?);
                    let peer_keys: Arc<dyn PeerKeyResolver> =
                        Arc::new(EnginePeerResolver::new(engine, &identity)?);
                    let runner: Arc<dyn SandboxRunner> = Arc::new(PolicyRunner::new(
                        mgr.clone(),
                        ContainerRunner::default(),
                        ProcessRunner,
                    ));
                    let cfg = WorkerConfig {
                        docker_available,
                        ..WorkerConfig::default()
                    };
                    Some(WorkerRuntime::new(
                        identity,
                        mgr.clone(),
                        cache.clone(),
                        hub,
                        peer_keys,
                        runner,
                        cfg,
                        new_workspace_scratch_dir(),
                    ))
                } else {
                    tracing::info!("daemon starting in local-only mode (not signed in)");
                    None
                };

                let state = DaemonState {
                    policy: mgr,
                    cache,
                    keystore,
                    node_status: Arc::new(RwLock::new(initial_status)),
                    docker_available,
                    shutdown_tx: shutdown_tx.clone(),
                    worker: worker.clone(),
                };

                let ipc_ep = ipc_endpoint.clone();
                let ipc_rx = shutdown_rx.clone();
                let ipc_task = tokio::spawn(async move {
                    if let Err(err) = serve_ipc(&ipc_ep, state, ipc_rx).await {
                        tracing::error!(error = %err, "IPC server stopped with error");
                    }
                });

                let worker_task = worker.map(|w| {
                    let wrx = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let _ = w.run_forever(wrx).await;
                    })
                });

                wait_for_shutdown_signal().await?;
                let _ = shutdown_tx.send(true);
                let _ = ipc_task.await;
                if let Some(wt) = worker_task {
                    let _ = wt.await;
                }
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
                let mgr = PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                let snap = mgr.snapshot().await;
                let cache = CasStore::open(&snap.data_dir)?;
                let st = cache.status(
                    snap.ceiling.max_storage_bytes,
                    snap.ceiling.min_free_disk_bytes,
                )?;
                print_output(
                    json_mode,
                    &st,
                    &format!(
                        "cache used={}B / {}B (blobs={}, host_free={}B, disk_pressure={})",
                        st.used_bytes,
                        st.max_storage_bytes,
                        st.blob_count,
                        st.host_free_bytes,
                        st.disk_pressure
                    ),
                );
            }
            cli::CacheAction::Prune { target_free } => {
                let mgr = PolicyManager::load_or_init(policy_path, &data_dir.to_string_lossy())?;
                let snap = mgr.snapshot().await;
                let cache = CasStore::open(&snap.data_dir)?;
                let target = target_free.as_deref().map(parse_byte_size).transpose()?;
                let reclaimed = cache.prune(
                    target,
                    snap.ceiling.max_storage_bytes,
                    snap.ceiling.min_free_disk_bytes,
                )?;
                print_output(
                    json_mode,
                    &serde_json::json!({ "reclaimed_bytes": reclaimed }),
                    &format!("pruned {reclaimed} bytes from local CAS"),
                );
            }
        },
        Commands::Nodes => {
            let hub = load_hub_client(&keystore_path)?;
            let nodes = hub.list_nodes().await?;
            print_output(
                json_mode,
                &nodes,
                &format!("{} compute nodes registered", nodes.nodes.len()),
            );
        }
        Commands::Run(args) => {
            let store = FileKeyStore::new(&keystore_path);
            let identity = store
                .load()?
                .ok_or("not signed in; run `orbyn-compute login` first")?;
            let keys = identity.decode_keys()?;
            let engine = HttpEngineClient::new(&identity.engine_url)?;
            let devices = engine.list_devices(&identity.session_token).await?;
            let mut recipients: Vec<(String, DevicePublic)> = Vec::new();
            for dev in devices {
                if dev.state != "trusted" {
                    continue;
                }
                if let (Ok(sig), Ok(agr)) =
                    (B64.decode(&dev.signing_key), B64.decode(&dev.agreement_key))
                    && let (Ok(signing), Ok(agreement)) =
                        (sig.as_slice().try_into(), agr.as_slice().try_into())
                {
                    recipients.push((dev.id, DevicePublic { signing, agreement }));
                }
            }
            if !recipients.iter().any(|(id, _)| id == &identity.device_id) {
                recipients.push((identity.device_id.clone(), keys.public()));
            }

            let mut synced: Vec<(String, bool, Vec<u8>)> = Vec::new();
            if let Some(sync_dir) = &args.sync {
                collect_dir(sync_dir, sync_dir, &mut synced)?;
            }
            let input_refs: Vec<ManifestInputFile<'_>> = synced
                .iter()
                .map(|(path, exec, bytes)| ManifestInputFile {
                    path,
                    executable: *exec,
                    data: bytes,
                })
                .collect();

            let job_id = format!("job_{}", Uuid::now_v7());
            let shard_id = "shard-0".to_string();
            let job = JobSpec {
                job_id: job_id.clone(),
                account_id: identity.account_id.clone(),
                submitter_device_id: identity.device_id.clone(),
                kind: JobKind::Single,
                priority: JobPriority::Interactive,
                queue_timeout_secs: if args.no_wait { 0 } else { args.wait },
                shards: vec![ShardSpec {
                    shard_id: shard_id.clone(),
                    shard_index: 0,
                    constraints: ShardConstraints {
                        os: args.os,
                        arch: args.arch,
                        gpu_required: args.gpu,
                        sandbox: args.sandbox.into(),
                        pinned_node_id: args.node,
                        ..ShardConstraints::default()
                    },
                    ..ShardSpec::default()
                }],
                ..JobSpec::default()
            };
            let cmds = HashMap::from([(
                shard_id,
                EncryptedShardCommand {
                    image: args.image,
                    command: args.command,
                    env: Vec::new(),
                },
            )]);

            let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
            let (submit_req, job_key, _) =
                prepare_and_upload_job(&job, &keys, &recipients, &input_refs, &cmds, &hub).await?;
            let resp = hub.submit_job(&submit_req).await?;
            let key_dir = resolve_data_dir(&policy_path, &data_dir).await;
            FileJobKeyStore::new(&key_dir).save_key(&resp.job_id, &job_key)?;
            print_output(
                json_mode,
                &resp,
                &format!("submitted job {} (state={:?})", resp.job_id, resp.state),
            );
        }
        Commands::Jobs => {
            print_output(
                json_mode,
                &serde_json::json!({ "message": "use `orbyn-compute status <job_id>` to inspect a job" }),
                "use `orbyn-compute status <job_id>` to inspect a job",
            );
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
            let key_dir = resolve_data_dir(&policy_path, &data_dir).await;
            let job_key = FileJobKeyStore::new(&key_dir)
                .load_key(&args.job_id)?
                .ok_or_else(|| {
                    format!(
                        "missing saved job key for `{}` under {}; only jobs submitted from this device can be decrypted",
                        args.job_id,
                        key_dir.display()
                    )
                })?;
            let hub = load_hub_client(&keystore_path)?;
            let mut after = None;
            let mut collected = Vec::new();
            let mut draining_terminal = false;
            loop {
                let (entries, next_cursor, has_more) =
                    decrypt_all_job_logs(&hub, &args.job_id, &job_key, after).await?;
                if let Some(c) = next_cursor {
                    after = Some(c);
                }
                if args.follow || !json_mode {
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
                if !args.follow {
                    break;
                }
                if draining_terminal {
                    if !has_more {
                        break;
                    }
                    continue;
                }
                let status = hub.get_job(&args.job_id).await?;
                let terminal = matches!(
                    status.state,
                    JobState::Completed
                        | JobState::Failed
                        | JobState::Cancelled
                        | JobState::TimedOut
                );
                if terminal {
                    // Perform a final drain after terminal state is observed so trailing log frames are not missed.
                    draining_terminal = true;
                    continue;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            if json_mode
                && !args.follow
                && let Ok(text) = serde_json::to_string_pretty(&collected)
            {
                println!("{text}");
            }
        }
        Commands::Artifacts(args) => {
            let store = FileKeyStore::new(&keystore_path);
            let identity = store
                .load()?
                .ok_or("not signed in; run `orbyn-compute login` first")?;
            let key_dir = resolve_data_dir(&policy_path, &data_dir).await;
            let job_key = FileJobKeyStore::new(&key_dir)
                .load_key(&args.job_id)?
                .ok_or_else(|| {
                    format!(
                        "missing saved job key for `{}` under {}; only jobs submitted from this device can be decrypted",
                        args.job_id,
                        key_dir.display()
                    )
                })?;
            let hub = HubHttpClient::new(&identity.hub_url, &identity.session_token)?;
            let status = hub.get_job(&args.job_id).await?;
            let downloaded = download_and_verify_artifacts(
                &hub,
                &identity.account_id,
                &status,
                &job_key,
                &args.output,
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
        Commands::Mcp(args) => match args.action {
            Some(McpAction::PrintConfig) => {
                println!("{}", compute_mcp::MCP_CLIENT_CONFIG_JSON);
            }
            None => {
                let store = Arc::new(FileKeyStore::new(&keystore_path));
                let backend = Arc::new(compute_mcp::LiveHubBackend::new(store));
                let mcp_data_dir = resolve_data_dir(&policy_path, &data_dir).await;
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

fn load_hub_client(keystore_path: &Path) -> Result<HubHttpClient, Box<dyn std::error::Error>> {
    let store = FileKeyStore::new(keystore_path);
    let id = store
        .load()?
        .ok_or("not signed in; run `orbyn-compute login` first")?;
    Ok(HubHttpClient::new(&id.hub_url, &id.session_token)?)
}

async fn resolve_data_dir(policy_path: &Path, fallback_data_dir: &Path) -> PathBuf {
    if policy_path.exists()
        && let Ok(mgr) = PolicyManager::load_or_init(
            policy_path.to_path_buf(),
            &fallback_data_dir.to_string_lossy(),
        )
    {
        return PathBuf::from(mgr.snapshot().await.data_dir);
    }
    fallback_data_dir.to_path_buf()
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

fn print_output<T: Serialize>(json_mode: bool, value: &T, human_text: &str) {
    if json_mode {
        if let Ok(text) = serde_json::to_string_pretty(value) {
            println!("{text}");
        }
    } else {
        println!("{human_text}");
    }
}

fn collect_dir(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, bool, Vec<u8>)>,
) -> Result<(), Box<dyn std::error::Error>> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        if name == ".git" || name == "target" || name == "node_modules" {
            continue;
        }
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect_dir(root, &path, out)?;
        } else if meta.is_file() {
            let rel: PathBuf = path.strip_prefix(root)?.to_path_buf();
            let rel_str = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let data = std::fs::read(&path)?;
            #[cfg(unix)]
            let exec = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o111 != 0
            };
            #[cfg(not(unix))]
            let exec = false;
            out.push((rel_str, exec, data));
        }
    }
    Ok(())
}
