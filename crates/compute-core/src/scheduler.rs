//! Job admission, filter-then-score node placement, and LPT shard ordering.

use std::cmp::Reverse;
use std::collections::HashMap;

use compute_contracts::{
    ApiError, JobPriority, JobSpec, JobState, NodeStatus, PolitenessMode, RegisteredNode,
    SandboxKind, ShardSpec, ShardState,
};
use thiserror::Error;

use crate::dag::{DagError, DagPlan};

/// Summary of a registered node that matches static job constraints but is currently unavailable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineNodeSummary {
    pub device_id: String,
    pub name: String,
    pub status: NodeStatus,
    pub sharing_enabled: bool,
    pub disk_pressure: bool,
}

/// Reasons a submitted job cannot be admitted to the queue.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdmissionError {
    #[error("job must contain at least one shard")]
    EmptyJob,
    #[error("invalid shard dependency graph: {0}")]
    InvalidDag(#[from] DagError),
    #[error("no registered node can satisfy constraints for shard `{shard_id}`")]
    NoCapableNode { shard_id: String },
    #[error("all capable nodes are currently offline, paused, or under disk pressure")]
    MatchingNodesOffline {
        matching_nodes: Vec<OfflineNodeSummary>,
    },
}

impl AdmissionError {
    /// Converts the admission error into a stable HTTP/MCP [`ApiError`].
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::EmptyJob => ApiError::new("invalid_job", self.to_string()),
            Self::InvalidDag(err) => ApiError::new("invalid_dag", err.to_string()),
            Self::NoCapableNode { .. } => ApiError::new("no_capable_node", self.to_string()),
            Self::MatchingNodesOffline { matching_nodes } => {
                let details = matching_nodes
                    .iter()
                    .map(|n| {
                        let reason = if n.disk_pressure {
                            "disk_pressure".to_string()
                        } else if !n.sharing_enabled {
                            "sharing_disabled".to_string()
                        } else {
                            format!("{:?}", n.status).to_ascii_lowercase()
                        };
                        format!("{} ({}): {}", n.name, n.device_id, reason)
                    })
                    .collect();
                ApiError::with_details("matching_nodes_offline", self.to_string(), details)
            }
        }
    }
}

/// Successful admission outcome specifying initial job and per-shard states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionDecision {
    pub job_state: JobState,
    pub shard_states: HashMap<String, ShardState>,
    pub dag: DagPlan,
}

/// Node placement result with deterministic score in milli-points (`1000 == 1.0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSelection {
    pub device_id: String,
    /// Score in milli-points (`100_000` = +100 cache affinity, `40_000` = +40 tier, etc.).
    pub score_millis: i64,
    pub warm_cache_hit: bool,
}

/// Returns true if `node` can *ever* satisfy `shard`'s hard constraints (ignoring transient
/// `Offline`/`Paused`/`Draining`/`disk_pressure` status or currently busy headroom).
pub fn node_can_ever_match(job: &JobSpec, shard: &ShardSpec, node: &RegisteredNode) -> bool {
    if !node.role.can_share() || node.status == NodeStatus::Revoked {
        return false;
    }
    if !job
        .wrapped_key_recipients
        .iter()
        .any(|recipient| recipient == &node.device_id)
    {
        return false;
    }
    if !node
        .capabilities
        .supports_manifest_version(job.effective_manifest_version())
    {
        return false;
    }

    let c = &shard.constraints;
    if let Some(pinned) = &c.pinned_node_id
        && &node.device_id != pinned
    {
        return false;
    }
    if let Some(os) = &c.os
        && !node.capabilities.os.eq_ignore_ascii_case(os)
    {
        return false;
    }
    if let Some(arch) = &c.arch
        && !node.capabilities.arch.eq_ignore_ascii_case(arch)
    {
        return false;
    }
    for req_runtime in &c.required_runtimes {
        let has_rt = node
            .capabilities
            .runtimes
            .iter()
            .any(|rt| rt.eq_ignore_ascii_case(req_runtime));
        if !has_rt {
            return false;
        }
    }
    if c.gpu_required && (!node.budget.gpu_enabled || node.capabilities.gpu_devices.is_empty()) {
        return false;
    }
    if c.min_vram_bytes > 0
        && (!node.budget.gpu_enabled || node.budget.max_vram_bytes < c.min_vram_bytes)
    {
        return false;
    }
    if node.budget.max_memory_bytes < c.min_ram_bytes {
        return false;
    }
    if node.budget.max_cpu_cores < c.min_cpu_cores {
        return false;
    }
    if node.budget.max_storage_bytes < c.min_storage_bytes {
        return false;
    }
    if !c.sandbox.is_permitted_by(node.budget.sandbox) {
        return false;
    }
    if c.sandbox == SandboxKind::Container && !node.capabilities.has_container_runtime {
        return false;
    }
    if c.network_bridge && !node.budget.allow_bridge_network {
        return false;
    }
    if let Some(timeout_secs) = c.timeout_secs
        && timeout_secs > node.budget.max_job_timeout_secs
    {
        return false;
    }

    true
}

fn node_is_currently_available(node: &RegisteredNode) -> bool {
    node.status == NodeStatus::Ready
        && node.budget.sharing_enabled
        && !node.capabilities.disk_pressure
        && !node.capabilities.in_quiet_hours
}

/// Evaluates whether `job` can be admitted given the account's registered nodes.
///
/// - Rejects with [`AdmissionError::NoCapableNode`] if zero registered nodes can ever satisfy a shard.
/// - If capable nodes exist but all matching nodes are currently unavailable (`Offline`, `Paused`,
///   `Draining`, `Connecting`, `!sharing_enabled`, or `disk_pressure`):
///   - Rejects with [`AdmissionError::MatchingNodesOffline`] when `job.queue_timeout_secs == 0`.
///   - Places affected shards into `ShardState::WaitingForNode` when `job.queue_timeout_secs > 0`.
/// - Otherwise admits shards into `ShardState::Queued`.
pub fn admit_job(
    job: &JobSpec,
    nodes: &[RegisteredNode],
) -> Result<AdmissionDecision, AdmissionError> {
    if job.shards.is_empty() {
        return Err(AdmissionError::EmptyJob);
    }
    let dag = DagPlan::build(&job.shards, &job.edges)?;

    let mut shard_states = HashMap::with_capacity(job.shards.len());
    let mut any_queued = false;

    for shard in &job.shards {
        let capable: Vec<&RegisteredNode> = nodes
            .iter()
            .filter(|node| node_can_ever_match(job, shard, node))
            .collect();

        if capable.is_empty() {
            return Err(AdmissionError::NoCapableNode {
                shard_id: shard.shard_id.clone(),
            });
        }

        let any_available = capable.iter().any(|node| node_is_currently_available(node));
        if any_available {
            any_queued = true;
            shard_states.insert(shard.shard_id.clone(), ShardState::Queued);
        } else if job.queue_timeout_secs == 0 {
            let matching_nodes = capable
                .into_iter()
                .map(|n| OfflineNodeSummary {
                    device_id: n.device_id.clone(),
                    name: n.name.clone(),
                    status: n.status,
                    sharing_enabled: n.budget.sharing_enabled,
                    disk_pressure: n.capabilities.disk_pressure,
                })
                .collect();
            return Err(AdmissionError::MatchingNodesOffline { matching_nodes });
        } else {
            shard_states.insert(shard.shard_id.clone(), ShardState::WaitingForNode);
        }
    }

    let job_state = if any_queued {
        JobState::Queued
    } else {
        JobState::WaitingForNode
    };

    Ok(AdmissionDecision {
        job_state,
        shard_states,
        dag,
    })
}

/// Filter-then-score node placement for a single ready shard.
///
/// Hard filter requires:
/// - `Ready`, `role != Client`, `sharing_enabled`, `!disk_pressure`
/// - `device_id` present in `job.wrapped_key_recipients`
/// - All static capability/constraint checks (`os`, `arch`, `runtimes`, `gpu`, `sandbox`, `pinned_node_id`, etc.)
/// - Live free headroom (`free_cpu_cores`, `free_memory_bytes`, `free_vram_bytes`, `free_storage_bytes`)
///
/// Scoring:
/// - `+100` (`+100_000` millis) warm cache affinity
/// - `+40` (`+40_000` millis) tier (`Dedicated` > `IdleOnly` currently idle > `Shared`, penalizing battery unless pinned)
/// - `+30 * free_headroom_ratio` (`0..=30_000` millis)
/// - Deterministic tie-break on `device_id` ascending
pub fn select_node(
    job: &JobSpec,
    shard: &ShardSpec,
    nodes: &[RegisteredNode],
) -> Option<NodeSelection> {
    nodes
        .iter()
        .filter(|node| node_is_eligible_now(job, shard, node))
        .map(|node| score_node(job, shard, node))
        .max_by(|a, b| {
            a.score_millis
                .cmp(&b.score_millis)
                .then_with(|| Reverse(&a.device_id).cmp(&Reverse(&b.device_id)))
        })
}

fn node_is_eligible_now(job: &JobSpec, shard: &ShardSpec, node: &RegisteredNode) -> bool {
    if !node_is_currently_available(node) || !node_can_ever_match(job, shard, node) {
        return false;
    }
    let active_leases = node.capabilities.active_lease_count.unwrap_or(0);
    let max_leases = node.budget.max_concurrent_leases.max(1);
    if active_leases >= max_leases {
        return false;
    }
    let c = &shard.constraints;
    node.budget.free_cpu_cores >= c.min_cpu_cores
        && node.budget.free_memory_bytes >= c.min_ram_bytes
        && node.budget.free_vram_bytes >= c.min_vram_bytes
        && node.budget.free_storage_bytes >= c.min_storage_bytes
}

fn score_node(job: &JobSpec, shard: &ShardSpec, node: &RegisteredNode) -> NodeSelection {
    let warm_cache_hit = has_warm_cache_hit(job, shard, node);
    let cache_bonus: i64 = if warm_cache_hit { 100_000 } else { 0 };

    let tier_score: i64 = match node.budget.politeness_mode {
        PolitenessMode::Dedicated => 40_000,
        PolitenessMode::IdleOnly if node.capabilities.user_idle => 30_000,
        PolitenessMode::IdleOnly => 5_000,
        PolitenessMode::Shared => 20_000,
    };

    let is_pinned = shard.constraints.pinned_node_id.as_deref() == Some(node.device_id.as_str());
    let battery_penalty: i64 = if node.capabilities.on_battery && !is_pinned {
        25_000
    } else {
        0
    };

    let headroom_score = free_headroom_ratio_millis_for_shard(shard, node) * 30;
    let vram_capacity_bonus =
        if shard.constraints.gpu_required || shard.constraints.min_vram_bytes > 0 {
            let free_vram_gib = node.budget.free_vram_bytes / (1024 * 1024 * 1024);
            i64::try_from(free_vram_gib.min(256)).unwrap_or(256) * 10
        } else {
            0
        };

    NodeSelection {
        device_id: node.device_id.clone(),
        score_millis: cache_bonus + tier_score - battery_penalty
            + headroom_score
            + vram_capacity_bonus,
        warm_cache_hit,
    }
}

fn has_warm_cache_hit(job: &JobSpec, shard: &ShardSpec, node: &RegisteredNode) -> bool {
    if node.capabilities.warm_cas_digests.is_empty() {
        return false;
    }
    if let Some(manifest) = &job.manifest_digest
        && node
            .capabilities
            .warm_cas_digests
            .iter()
            .any(|d| d == &manifest.blake3_hex)
    {
        return true;
    }
    shard.constraints.cache_affinity_digests.iter().any(|want| {
        node.capabilities
            .warm_cas_digests
            .iter()
            .any(|have| have == want)
    })
}

fn free_headroom_ratio_millis_for_shard(shard: &ShardSpec, node: &RegisteredNode) -> i64 {
    let cpu_ratio = ratio_millis(
        u64::from(node.budget.free_cpu_cores),
        u64::from(node.budget.max_cpu_cores),
    );
    let mem_ratio = ratio_millis(node.budget.free_memory_bytes, node.budget.max_memory_bytes);
    let storage_ratio = ratio_millis(
        node.budget.free_storage_bytes,
        node.budget.max_storage_bytes,
    );
    if shard.constraints.gpu_required || shard.constraints.min_vram_bytes > 0 {
        let vram_ratio = ratio_millis(node.budget.free_vram_bytes, node.budget.max_vram_bytes);
        (cpu_ratio + mem_ratio + storage_ratio + vram_ratio) / 4
    } else {
        (cpu_ratio + mem_ratio + storage_ratio) / 3
    }
}

fn ratio_millis(free: u64, max: u64) -> i64 {
    if max == 0 {
        return 0;
    }
    let clamped = free.min(max);
    i64::try_from((clamped.saturating_mul(1000)) / max).unwrap_or(1000)
}

/// Orders shards using Longest Processing Time first (`estimated_ms DESC`) with a
/// deterministic tie-break on `(shard_index ASC, shard_id ASC)`.
pub fn order_shards_lpt(shards: &[ShardSpec]) -> Vec<ShardSpec> {
    let mut ordered = shards.to_vec();
    ordered.sort_by(|a, b| {
        b.estimated_ms
            .cmp(&a.estimated_ms)
            .then_with(|| a.shard_index.cmp(&b.shard_index))
            .then_with(|| a.shard_id.cmp(&b.shard_id))
    });
    ordered
}

/// Orders shards across priority tiers (`Interactive` > `Batch` > `Background`) and LPT within
/// each priority tier.
pub fn order_prioritized_shards(
    items: &[(JobPriority, ShardSpec)],
) -> Vec<(JobPriority, ShardSpec)> {
    let mut ordered = items.to_vec();
    ordered.sort_by(|(pa, a), (pb, b)| {
        pb.cmp(pa)
            .then_with(|| b.estimated_ms.cmp(&a.estimated_ms))
            .then_with(|| a.shard_index.cmp(&b.shard_index))
            .then_with(|| a.shard_id.cmp(&b.shard_id))
    });
    ordered
}

/// Queue scheduling key combining job priority, submission timestamp, and shard metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedShardOrderKey {
    pub priority: JobPriority,
    pub created_at_unix_ms: i64,
    pub shard: ShardSpec,
}

/// Orders queued shards across jobs by priority (`Interactive` > `Batch` > `Background`),
/// FIFO (`created_at_unix_ms ASC`) within each priority tier, and LPT (`estimated_ms DESC`)
/// within the same job timestamp.
pub fn order_queued_shards(items: &[QueuedShardOrderKey]) -> Vec<QueuedShardOrderKey> {
    let mut ordered = items.to_vec();
    ordered.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.created_at_unix_ms.cmp(&b.created_at_unix_ms))
            .then_with(|| b.shard.estimated_ms.cmp(&a.shard.estimated_ms))
            .then_with(|| a.shard.shard_index.cmp(&b.shard.shard_index))
            .then_with(|| a.shard.shard_id.cmp(&b.shard.shard_id))
    });
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_contracts::{
        CasDigest, DeviceRole, NodeBudget, NodeCapabilities, ShardConstraints,
    };

    const GIB: u64 = 1024 * 1024 * 1024;

    fn ready_node(id: &str, mode: PolitenessMode) -> RegisteredNode {
        RegisteredNode {
            device_id: id.into(),
            name: format!("name-{id}"),
            role: DeviceRole::Node,
            status: NodeStatus::Ready,
            capabilities: NodeCapabilities {
                os: "linux".into(),
                arch: "x86_64".into(),
                runtimes: vec!["docker".into(), "rust".into()],
                cpu_cores: 16,
                total_memory_bytes: 32 * GIB,
                gpu_devices: vec![],
                total_vram_bytes: 0,
                on_battery: false,
                user_idle: false,
                disk_pressure: false,
                has_container_runtime: true,
                warm_cas_digests: vec![],
                lan_endpoint: None,
                ..NodeCapabilities::default()
            },
            budget: NodeBudget {
                sharing_enabled: true,
                politeness_mode: mode,
                max_cpu_cores: 16,
                max_cpu_percent: 100,
                max_memory_bytes: 32 * GIB,
                gpu_enabled: false,
                max_vram_bytes: 0,
                max_storage_bytes: 100 * GIB,
                max_job_scratch_bytes: 20 * GIB,
                sandbox: SandboxKind::Container,
                allow_bridge_network: false,
                max_job_timeout_secs: 3600,
                free_cpu_cores: 16,
                free_memory_bytes: 32 * GIB,
                free_vram_bytes: 0,
                free_storage_bytes: 100 * GIB,
                ..NodeBudget::default()
            },
        }
    }

    fn base_job(recipients: Vec<&str>) -> JobSpec {
        JobSpec {
            job_id: "job-1".into(),
            account_id: "acct-1".into(),
            submitter_device_id: "laptop-1".into(),
            wrapped_key_recipients: recipients.into_iter().map(String::from).collect(),
            queue_timeout_secs: 60,
            shards: vec![ShardSpec {
                shard_id: "s1".into(),
                shard_index: 0,
                estimated_ms: 5_000,
                constraints: ShardConstraints {
                    os: Some("linux".into()),
                    arch: Some("x86_64".into()),
                    min_ram_bytes: 4 * GIB,
                    min_cpu_cores: 2,
                    sandbox: SandboxKind::Container,
                    ..ShardConstraints::default()
                },
                ..ShardSpec::default()
            }],
            ..JobSpec::default()
        }
    }

    #[test]
    fn admit_job_rejects_no_capable_node() {
        let mut node = ready_node("n1", PolitenessMode::Dedicated);
        node.capabilities.os = "macos".into();
        let job = base_job(vec!["n1"]);
        assert_eq!(
            admit_job(&job, &[node]),
            Err(AdmissionError::NoCapableNode {
                shard_id: "s1".into()
            })
        );
    }

    #[test]
    fn admit_job_waiting_for_node_vs_immediate_503() {
        let mut offline = ready_node("n1", PolitenessMode::Dedicated);
        offline.status = NodeStatus::Offline;

        let wait_job = base_job(vec!["n1"]);
        let decision = admit_job(&wait_job, std::slice::from_ref(&offline)).expect("wait");
        assert_eq!(decision.job_state, JobState::WaitingForNode);
        assert_eq!(
            decision.shard_states.get("s1"),
            Some(&ShardState::WaitingForNode)
        );

        let mut no_wait_job = wait_job;
        no_wait_job.queue_timeout_secs = 0;
        let err = admit_job(&no_wait_job, &[offline]).expect_err("must fail fast");
        assert!(matches!(err, AdmissionError::MatchingNodesOffline { .. }));
        assert_eq!(err.to_api_error().code, "matching_nodes_offline");
    }

    #[test]
    fn admit_job_queues_when_capable_node_ready() {
        let node = ready_node("n1", PolitenessMode::Dedicated);
        let job = base_job(vec!["n1"]);
        let decision = admit_job(&job, &[node]).expect("admit");
        assert_eq!(decision.job_state, JobState::Queued);
        assert_eq!(decision.shard_states.get("s1"), Some(&ShardState::Queued));
    }

    #[test]
    fn select_node_excludes_non_recipients_and_client_role() {
        let mut client = ready_node("client-1", PolitenessMode::Dedicated);
        client.role = DeviceRole::Client;
        let unkeyed = ready_node("new-node", PolitenessMode::Dedicated);
        let job = base_job(vec!["other-node"]);

        assert_eq!(select_node(&job, &job.shards[0], &[client, unkeyed]), None);
    }

    #[test]
    fn select_node_scores_cache_affinity_tier_battery_and_headroom() {
        let mut warm_shared = ready_node("n-warm", PolitenessMode::Shared);
        warm_shared.capabilities.warm_cas_digests = vec!["abc123".into()];
        let dedicated = ready_node("n-ded", PolitenessMode::Dedicated);
        let mut idle = ready_node("n-idle", PolitenessMode::IdleOnly);
        idle.capabilities.user_idle = true;
        let mut battery = ready_node("n-bat", PolitenessMode::Dedicated);
        battery.capabilities.on_battery = true;

        let mut job = base_job(vec!["n-warm", "n-ded", "n-idle", "n-bat"]);
        job.manifest_digest = Some(CasDigest {
            blake3_hex: "abc123".into(),
            size_bytes: 100,
        });

        // Warm cache (+100) beats cold dedicated (+40).
        let picked = select_node(
            &job,
            &job.shards[0],
            &[
                battery.clone(),
                idle.clone(),
                dedicated.clone(),
                warm_shared.clone(),
            ],
        )
        .expect("picked");
        assert_eq!(picked.device_id, "n-warm");
        assert!(picked.warm_cache_hit);

        // Without warm cache: Dedicated > IdleOnly (idle) > Shared > Battery Dedicated.
        job.manifest_digest = None;
        let picked2 = select_node(
            &job,
            &job.shards[0],
            &[battery.clone(), idle.clone(), dedicated.clone()],
        )
        .expect("picked2");
        assert_eq!(picked2.device_id, "n-ded");

        let picked3 =
            select_node(&job, &job.shards[0], &[battery, idle, warm_shared]).expect("picked3");
        assert_eq!(picked3.device_id, "n-idle");
    }

    #[test]
    fn select_node_spreads_by_headroom_and_breaks_ties_deterministically() {
        let mut busy = ready_node("a-busy", PolitenessMode::Dedicated);
        busy.budget.free_cpu_cores = 2;
        busy.budget.free_memory_bytes = 4 * GIB;
        let free = ready_node("b-free", PolitenessMode::Dedicated);
        let job = base_job(vec!["a-busy", "b-free", "a-tie", "b-tie"]);

        let picked = select_node(&job, &job.shards[0], &[busy, free]).expect("picked");
        assert_eq!(picked.device_id, "b-free");

        // Exact tie breaks lexicographically ascending by device_id.
        let tie_b = ready_node("b-tie", PolitenessMode::Dedicated);
        let tie_a = ready_node("a-tie", PolitenessMode::Dedicated);
        let tie_picked = select_node(&job, &job.shards[0], &[tie_b, tie_a]).expect("tie");
        assert_eq!(tie_picked.device_id, "a-tie");
    }

    #[test]
    fn order_shards_lpt_orders_longest_first_with_deterministic_tie_break() {
        let shards = vec![
            ShardSpec {
                shard_id: "c".into(),
                shard_index: 2,
                estimated_ms: 100,
                ..ShardSpec::default()
            },
            ShardSpec {
                shard_id: "a".into(),
                shard_index: 0,
                estimated_ms: 500,
                ..ShardSpec::default()
            },
            ShardSpec {
                shard_id: "b".into(),
                shard_index: 1,
                estimated_ms: 500,
                ..ShardSpec::default()
            },
        ];
        let ordered = order_shards_lpt(&shards);
        let ids: Vec<&str> = ordered.iter().map(|s| s.shard_id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "c"]);
    }

    #[test]
    fn order_prioritized_shards_respects_priority_then_lpt() {
        let items = vec![
            (
                JobPriority::Background,
                ShardSpec {
                    shard_id: "bg-long".into(),
                    estimated_ms: 99_999,
                    ..ShardSpec::default()
                },
            ),
            (
                JobPriority::Batch,
                ShardSpec {
                    shard_id: "batch-short".into(),
                    estimated_ms: 100,
                    ..ShardSpec::default()
                },
            ),
            (
                JobPriority::Interactive,
                ShardSpec {
                    shard_id: "int-short".into(),
                    estimated_ms: 10,
                    ..ShardSpec::default()
                },
            ),
            (
                JobPriority::Interactive,
                ShardSpec {
                    shard_id: "int-long".into(),
                    estimated_ms: 500,
                    ..ShardSpec::default()
                },
            ),
        ];
        let ordered = order_prioritized_shards(&items);
        let ids: Vec<&str> = ordered.iter().map(|(_, s)| s.shard_id.as_str()).collect();
        assert_eq!(ids, vec!["int-long", "int-short", "batch-short", "bg-long"]);
    }

    #[test]
    fn pinned_battery_node_is_not_penalized_and_hard_filters_work() {
        let mut bat_pinned = ready_node("n-bat", PolitenessMode::Dedicated);
        bat_pinned.capabilities.on_battery = true;
        let mains = ready_node("n-mains", PolitenessMode::Dedicated);

        let mut job = base_job(vec!["n-bat", "n-mains"]);
        job.shards[0].constraints.pinned_node_id = Some("n-bat".into());

        // Pinned constraint excludes n-mains even though it is on mains.
        let picked = select_node(&job, &job.shards[0], &[mains, bat_pinned]).expect("pinned");
        assert_eq!(picked.device_id, "n-bat");

        // GPU / runtime / disk_pressure / free_memory_bytes hard filters.
        let mut disk_full = ready_node("n-full", PolitenessMode::Dedicated);
        disk_full.capabilities.disk_pressure = true;
        let mut low_ram = ready_node("n-low-ram", PolitenessMode::Dedicated);
        low_ram.budget.free_memory_bytes = GIB;
        let mut gpu_node = ready_node("n-gpu", PolitenessMode::Dedicated);
        gpu_node.capabilities.gpu_devices = vec!["rtx-4090".into()];
        gpu_node.budget.gpu_enabled = true;
        gpu_node.budget.max_vram_bytes = 24 * GIB;
        gpu_node.budget.free_vram_bytes = 24 * GIB;

        let mut gpu_job = base_job(vec!["n-full", "n-low-ram", "n-gpu"]);
        gpu_job.shards[0].constraints.gpu_required = true;
        gpu_job.shards[0].constraints.min_vram_bytes = 16 * GIB;
        let picked_gpu = select_node(
            &gpu_job,
            &gpu_job.shards[0],
            &[disk_full, low_ram, gpu_node],
        )
        .expect("gpu");
        assert_eq!(picked_gpu.device_id, "n-gpu");
    }

    #[test]
    fn admit_job_mixed_queued_and_waiting_matches_state_machine_job_state() {
        let linux_ready = ready_node("n-linux", PolitenessMode::Dedicated);
        let mut windows_offline = ready_node("n-win", PolitenessMode::Dedicated);
        windows_offline.capabilities.os = "windows".into();
        windows_offline.status = NodeStatus::Offline;

        let job = JobSpec {
            job_id: "job-mixed".into(),
            account_id: "acct-1".into(),
            submitter_device_id: "laptop-1".into(),
            wrapped_key_recipients: vec!["n-linux".into(), "n-win".into()],
            queue_timeout_secs: 60,
            shards: vec![
                ShardSpec {
                    shard_id: "s-linux".into(),
                    constraints: ShardConstraints {
                        os: Some("linux".into()),
                        ..ShardConstraints::default()
                    },
                    ..ShardSpec::default()
                },
                ShardSpec {
                    shard_id: "s-win".into(),
                    constraints: ShardConstraints {
                        os: Some("windows".into()),
                        ..ShardConstraints::default()
                    },
                    ..ShardSpec::default()
                },
            ],
            ..JobSpec::default()
        };

        let decision = admit_job(&job, &[linux_ready, windows_offline]).expect("admit mixed");
        assert_eq!(decision.job_state, JobState::Queued);
        assert_eq!(
            decision.shard_states.get("s-linux"),
            Some(&ShardState::Queued)
        );
        assert_eq!(
            decision.shard_states.get("s-win"),
            Some(&ShardState::WaitingForNode)
        );

        let sm = crate::state::JobStateMachine::new(job, decision.shard_states).expect("sm");
        assert_eq!(sm.job_state(), decision.job_state);
    }

    #[test]
    fn select_node_respects_max_concurrent_leases_cap() {
        let mut busy = ready_node("n-busy", PolitenessMode::Dedicated);
        busy.budget.max_concurrent_leases = 2;
        busy.capabilities.active_lease_count = Some(2);
        busy.capabilities.warm_cas_digests = vec!["digest-hot".into()];

        let mut spare = ready_node("n-spare", PolitenessMode::Shared);
        spare.budget.max_concurrent_leases = 2;
        spare.capabilities.active_lease_count = Some(1);

        let mut job = base_job(vec!["n-busy", "n-spare"]);
        job.manifest_digest = Some(CasDigest {
            blake3_hex: "digest-hot".into(),
            size_bytes: 10,
        });

        let picked = select_node(&job, &job.shards[0], &[busy.clone(), spare]).expect("spare");
        assert_eq!(picked.device_id, "n-spare");

        assert!(select_node(&job, &job.shards[0], &[busy]).is_none());
    }

    #[test]
    fn scheduler_rejects_nodes_in_quiet_hours() {
        let mut quiet = ready_node("n-quiet", PolitenessMode::Dedicated);
        quiet.capabilities.in_quiet_hours = true;
        let spare = ready_node("n-spare", PolitenessMode::Shared);

        let mut job = base_job(vec!["n-quiet", "n-spare"]);
        job.queue_timeout_secs = 0;

        let picked = select_node(&job, &job.shards[0], &[quiet.clone(), spare.clone()])
            .expect("spare selected when quiet peer unavailable");
        assert_eq!(picked.device_id, "n-spare");

        assert!(select_node(&job, &job.shards[0], std::slice::from_ref(&quiet)).is_none());

        let single_quiet_job = base_job(vec!["n-quiet"]);
        let decision = admit_job(&single_quiet_job, &[quiet]).expect("queues waiting_for_node");
        assert_eq!(
            decision.shard_states.get("s1"),
            Some(&ShardState::WaitingForNode)
        );
    }

    #[test]
    fn order_queued_shards_enforces_priority_then_fifo_then_lpt() {
        let items = vec![
            QueuedShardOrderKey {
                priority: JobPriority::Batch,
                created_at_unix_ms: 200,
                shard: ShardSpec {
                    shard_id: "batch-newer".into(),
                    estimated_ms: 5_000,
                    ..ShardSpec::default()
                },
            },
            QueuedShardOrderKey {
                priority: JobPriority::Batch,
                created_at_unix_ms: 100,
                shard: ShardSpec {
                    shard_id: "batch-older-short".into(),
                    estimated_ms: 50,
                    ..ShardSpec::default()
                },
            },
            QueuedShardOrderKey {
                priority: JobPriority::Batch,
                created_at_unix_ms: 100,
                shard: ShardSpec {
                    shard_id: "batch-older-long".into(),
                    estimated_ms: 900,
                    ..ShardSpec::default()
                },
            },
            QueuedShardOrderKey {
                priority: JobPriority::Interactive,
                created_at_unix_ms: 300,
                shard: ShardSpec {
                    shard_id: "urgent-latest".into(),
                    estimated_ms: 10,
                    ..ShardSpec::default()
                },
            },
            QueuedShardOrderKey {
                priority: JobPriority::Background,
                created_at_unix_ms: 50,
                shard: ShardSpec {
                    shard_id: "bg-oldest".into(),
                    estimated_ms: 99_000,
                    ..ShardSpec::default()
                },
            },
        ];

        let ordered = order_queued_shards(&items);
        let ids: Vec<&str> = ordered.iter().map(|i| i.shard.shard_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "urgent-latest",
                "batch-older-long",
                "batch-older-short",
                "batch-newer",
                "bg-oldest",
            ]
        );
    }

    #[test]
    fn select_node_vram_aware_gpu_placement_prefers_sufficient_and_higher_vram() {
        let mut gpu_4g = ready_node("a-gpu-4g", PolitenessMode::Dedicated);
        gpu_4g.capabilities.gpu_devices = vec!["gtx-1650".into()];
        gpu_4g.budget.gpu_enabled = true;
        gpu_4g.budget.max_vram_bytes = 4 * GIB;
        gpu_4g.budget.free_vram_bytes = 4 * GIB;

        let mut gpu_24g = ready_node("b-gpu-24g", PolitenessMode::Dedicated);
        gpu_24g.capabilities.gpu_devices = vec!["rtx-4090".into()];
        gpu_24g.budget.gpu_enabled = true;
        gpu_24g.budget.max_vram_bytes = 24 * GIB;
        gpu_24g.budget.free_vram_bytes = 24 * GIB;

        let mut gpu_busy_24g = ready_node("c-gpu-busy-24g", PolitenessMode::Dedicated);
        gpu_busy_24g.capabilities.gpu_devices = vec!["rtx-4090-busy".into()];
        gpu_busy_24g.budget.gpu_enabled = true;
        gpu_busy_24g.budget.max_vram_bytes = 24 * GIB;
        gpu_busy_24g.budget.free_vram_bytes = 6 * GIB;

        let mut gpu_disabled = ready_node("d-gpu-off", PolitenessMode::Dedicated);
        gpu_disabled.capabilities.gpu_devices = vec!["rtx-5090".into()];
        gpu_disabled.budget.gpu_enabled = false;
        gpu_disabled.budget.max_vram_bytes = 32 * GIB;
        gpu_disabled.budget.free_vram_bytes = 32 * GIB;

        let mut job_8g = base_job(vec!["a-gpu-4g", "b-gpu-24g", "c-gpu-busy-24g", "d-gpu-off"]);
        job_8g.shards[0].constraints.gpu_required = true;
        job_8g.shards[0].constraints.min_vram_bytes = 8 * GIB;

        // Hard filter rejects 4 GiB, busy 6 GiB free, and gpu_enabled=false -> selects 24 GiB node.
        let picked_8g = select_node(
            &job_8g,
            &job_8g.shards[0],
            &[
                gpu_4g.clone(),
                gpu_busy_24g.clone(),
                gpu_disabled.clone(),
                gpu_24g.clone(),
            ],
        )
        .expect("24 GiB GPU satisfies 8 GiB VRAM");
        assert_eq!(picked_8g.device_id, "b-gpu-24g");

        // When 24 GiB is absent for 8 GiB requirement, admission rejects NoCapableNode cleanly.
        assert!(matches!(
            admit_job(&job_8g, &[gpu_4g.clone(), gpu_disabled]),
            Err(AdmissionError::NoCapableNode { .. })
        ));

        // When both 4 GiB and 24 GiB qualify for a 2 GiB VRAM job, 24 GiB wins via higher VRAM headroom
        // unless 4 GiB already has warm CAS cache affinity (+100 dominates).
        let mut job_2g = base_job(vec!["a-gpu-4g", "b-gpu-24g"]);
        job_2g.shards[0].constraints.gpu_required = true;
        job_2g.shards[0].constraints.min_vram_bytes = 2 * GIB;
        let picked_2g = select_node(
            &job_2g,
            &job_2g.shards[0],
            &[gpu_4g.clone(), gpu_24g.clone()],
        )
        .expect("picked 2g");
        assert_eq!(picked_2g.device_id, "b-gpu-24g");

        let digest_hex = "a".repeat(64);
        gpu_4g.capabilities.warm_cas_digests = vec![digest_hex.clone()];
        job_2g.manifest_digest = Some(CasDigest {
            blake3_hex: digest_hex,
            size_bytes: 1024,
        });
        let picked_warm =
            select_node(&job_2g, &job_2g.shards[0], &[gpu_4g, gpu_24g]).expect("warm cache wins");
        assert_eq!(picked_warm.device_id, "a-gpu-4g");
        assert!(picked_warm.warm_cache_hit);
    }

    #[test]
    fn mixed_manifest_version_scheduling_excludes_v1_nodes_for_v2_jobs() {
        let mut v1_legacy = ready_node("a-v1-legacy", PolitenessMode::Dedicated);
        v1_legacy.capabilities.supported_manifest_versions = Vec::new();

        let mut v1_explicit = ready_node("b-v1-explicit", PolitenessMode::Dedicated);
        v1_explicit.capabilities.supported_manifest_versions = vec![1];

        let mut v2_node = ready_node("c-v2-capable", PolitenessMode::Shared);
        v2_node.capabilities.supported_manifest_versions = vec![1, 2];

        let mut v2_job = base_job(vec!["a-v1-legacy", "b-v1-explicit", "c-v2-capable"]);
        v2_job.manifest_version = 2;

        // Only v1 nodes -> v2 job is rejected at admission.
        assert!(matches!(
            admit_job(&v2_job, &[v1_legacy.clone(), v1_explicit.clone()]),
            Err(AdmissionError::NoCapableNode { .. })
        ));
        assert!(
            select_node(
                &v2_job,
                &v2_job.shards[0],
                &[v1_legacy.clone(), v1_explicit.clone()]
            )
            .is_none()
        );

        // Mixed fleet -> v2 job skips dedicated v1 nodes and picks the v2-capable node.
        assert!(
            admit_job(
                &v2_job,
                &[v1_legacy.clone(), v1_explicit.clone(), v2_node.clone()]
            )
            .is_ok()
        );
        let picked_v2 = select_node(
            &v2_job,
            &v2_job.shards[0],
            &[v1_legacy.clone(), v1_explicit, v2_node.clone()],
        )
        .expect("selects v2 node");
        assert_eq!(picked_v2.device_id, "c-v2-capable");

        // v1 job still runs on legacy v1 nodes as well as v2 nodes.
        let v1_job = base_job(vec!["a-v1-legacy", "c-v2-capable"]);
        let picked_v1 = select_node(&v1_job, &v1_job.shards[0], &[v1_legacy, v2_node.clone()])
            .expect("picks v1");
        assert_eq!(picked_v1.device_id, "a-v1-legacy");

        // v3 job excludes v1/v2 nodes and uses top-level subtree object_id affinity in cache_affinity_digests.
        let mut v3_node_cold = ready_node("d-v3-cold", PolitenessMode::Dedicated);
        v3_node_cold.capabilities.supported_manifest_versions = vec![1, 2, 3];
        let subtree_oid = "f".repeat(64);
        let mut v3_node_warm = ready_node("e-v3-warm", PolitenessMode::Shared);
        v3_node_warm.capabilities.supported_manifest_versions = vec![1, 2, 3];
        v3_node_warm.capabilities.warm_cas_digests = vec![subtree_oid.clone()];

        let mut v3_job = base_job(vec!["c-v2-capable", "d-v3-cold", "e-v3-warm"]);
        v3_job.manifest_version = 3;
        v3_job.shards[0].constraints.cache_affinity_digests = vec![subtree_oid];

        assert!(matches!(
            admit_job(&v3_job, &[v2_node.clone()]),
            Err(AdmissionError::NoCapableNode { .. })
        ));
        let picked_v3 = select_node(
            &v3_job,
            &v3_job.shards[0],
            &[v2_node, v3_node_cold, v3_node_warm],
        )
        .expect("picks warm v3 node");
        assert_eq!(picked_v3.device_id, "e-v3-warm");
        assert!(picked_v3.warm_cache_hit);
    }
}
