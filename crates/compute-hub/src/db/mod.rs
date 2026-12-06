//! Postgres persistence layer for Compute Hub (`nodes`, `jobs`, `shards`, `leases`, `sealed_logs`).

mod jobs;
mod leases;
mod nodes;

pub use jobs::{cancel_job, get_job_logs, get_job_status, submit_job};
pub use leases::{
    LeaseSweepOutcome, activate_waiting_shards, append_log_frame, complete_shard, fail_shard,
    grant_lease_for_ready_shard, load_ready_candidates, reattach_leases, renew_leases,
    sweep_expired_leases, sweep_waiting_deadlines, update_shard_progress,
};
pub use nodes::{
    get_account_node, list_account_nodes, revoke_node_and_leases, set_node_budget,
    touch_node_session_checked, update_node_heartbeat, update_node_status, upsert_connected_node,
};

use compute_contracts::{
    DeviceRole, FailurePolicy, JobKind, JobPriority, JobState, NodeStatus, RetryPolicy, ShardEdge,
    ShardSpec, ShardState,
};
use compute_core::dag::DagPlan;
use sqlx::{Postgres, Transaction};

use crate::error::HubError;

/// Active lease on a connected node that must receive `CancelShard` / `LeaseRevoked`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveCancelTarget {
    pub device_id: String,
    pub job_id: String,
    pub shard_id: String,
    pub lease_id: u64,
}

pub(crate) fn role_str(role: DeviceRole) -> &'static str {
    match role {
        DeviceRole::Client => "client",
        DeviceRole::Node => "node",
        DeviceRole::Both => "both",
    }
}

pub(crate) fn parse_role(s: &str) -> Result<DeviceRole, HubError> {
    match s {
        "client" => Ok(DeviceRole::Client),
        "node" => Ok(DeviceRole::Node),
        "both" => Ok(DeviceRole::Both),
        other => Err(HubError::Internal(format!("unknown device role: {other}"))),
    }
}

pub(crate) fn node_status_str(status: NodeStatus) -> &'static str {
    match status {
        NodeStatus::Offline => "offline",
        NodeStatus::Connecting => "connecting",
        NodeStatus::Ready => "ready",
        NodeStatus::Paused => "paused",
        NodeStatus::Draining => "draining",
        NodeStatus::Revoked => "revoked",
    }
}

pub(crate) fn parse_node_status(s: &str) -> Result<NodeStatus, HubError> {
    match s {
        "offline" => Ok(NodeStatus::Offline),
        "connecting" => Ok(NodeStatus::Connecting),
        "ready" => Ok(NodeStatus::Ready),
        "paused" => Ok(NodeStatus::Paused),
        "draining" => Ok(NodeStatus::Draining),
        "revoked" => Ok(NodeStatus::Revoked),
        other => Err(HubError::Internal(format!("unknown node status: {other}"))),
    }
}

pub(crate) fn job_kind_str(kind: JobKind) -> &'static str {
    match kind {
        JobKind::Single => "single",
        JobKind::Fanout => "fanout",
        JobKind::Dag => "dag",
    }
}

pub(crate) fn parse_job_kind(s: &str) -> Result<JobKind, HubError> {
    match s {
        "single" => Ok(JobKind::Single),
        "fanout" => Ok(JobKind::Fanout),
        "dag" => Ok(JobKind::Dag),
        other => Err(HubError::Internal(format!("unknown job kind: {other}"))),
    }
}

pub(crate) fn priority_str(priority: JobPriority) -> &'static str {
    match priority {
        JobPriority::Background => "background",
        JobPriority::Batch => "batch",
        JobPriority::Interactive => "interactive",
    }
}

pub(crate) fn parse_priority(s: &str) -> Result<JobPriority, HubError> {
    match s {
        "background" => Ok(JobPriority::Background),
        "batch" => Ok(JobPriority::Batch),
        "interactive" => Ok(JobPriority::Interactive),
        other => Err(HubError::Internal(format!("unknown priority: {other}"))),
    }
}

pub(crate) fn retry_policy_str(policy: RetryPolicy) -> &'static str {
    match policy {
        RetryPolicy::Idempotent => "idempotent",
        RetryPolicy::AtMostOnce => "at_most_once",
    }
}

pub(crate) fn parse_retry_policy(s: &str) -> Result<RetryPolicy, HubError> {
    match s {
        "idempotent" => Ok(RetryPolicy::Idempotent),
        "at_most_once" => Ok(RetryPolicy::AtMostOnce),
        other => Err(HubError::Internal(format!("unknown retry policy: {other}"))),
    }
}

pub(crate) fn failure_policy_str(policy: FailurePolicy) -> &'static str {
    match policy {
        FailurePolicy::FailFast => "fail_fast",
        FailurePolicy::ContinueOnError => "continue_on_error",
    }
}

pub(crate) fn parse_failure_policy(s: &str) -> Result<FailurePolicy, HubError> {
    match s {
        "fail_fast" => Ok(FailurePolicy::FailFast),
        "continue_on_error" => Ok(FailurePolicy::ContinueOnError),
        other => Err(HubError::Internal(format!(
            "unknown failure policy: {other}"
        ))),
    }
}

pub(crate) fn job_state_str(state: JobState) -> &'static str {
    match state {
        JobState::WaitingForNode => "waiting_for_node",
        JobState::Queued => "queued",
        JobState::Running => "running",
        JobState::Completed => "completed",
        JobState::Failed => "failed",
        JobState::Cancelled => "cancelled",
        JobState::TimedOut => "timed_out",
    }
}

pub(crate) fn parse_job_state(s: &str) -> Result<JobState, HubError> {
    match s {
        "waiting_for_node" => Ok(JobState::WaitingForNode),
        "queued" => Ok(JobState::Queued),
        "running" => Ok(JobState::Running),
        "completed" => Ok(JobState::Completed),
        "failed" => Ok(JobState::Failed),
        "cancelled" => Ok(JobState::Cancelled),
        "timed_out" => Ok(JobState::TimedOut),
        other => Err(HubError::Internal(format!("unknown job state: {other}"))),
    }
}

pub(crate) fn shard_state_str(state: ShardState) -> &'static str {
    match state {
        ShardState::WaitingForNode => "waiting_for_node",
        ShardState::Queued => "queued",
        ShardState::Leased => "leased",
        ShardState::Staging => "staging",
        ShardState::Running => "running",
        ShardState::Uploading => "uploading",
        ShardState::Completed => "completed",
        ShardState::Failed => "failed",
        ShardState::Skipped => "skipped",
        ShardState::UnknownOutcome => "unknown_outcome",
        ShardState::Cancelled => "cancelled",
        ShardState::TimedOut => "timed_out",
    }
}

pub(crate) fn parse_shard_state(s: &str) -> Result<ShardState, HubError> {
    match s {
        "waiting_for_node" => Ok(ShardState::WaitingForNode),
        "queued" => Ok(ShardState::Queued),
        "leased" => Ok(ShardState::Leased),
        "staging" => Ok(ShardState::Staging),
        "running" => Ok(ShardState::Running),
        "uploading" => Ok(ShardState::Uploading),
        "completed" => Ok(ShardState::Completed),
        "failed" => Ok(ShardState::Failed),
        "skipped" => Ok(ShardState::Skipped),
        "unknown_outcome" => Ok(ShardState::UnknownOutcome),
        "cancelled" => Ok(ShardState::Cancelled),
        "timed_out" => Ok(ShardState::TimedOut),
        other => Err(HubError::Internal(format!("unknown shard state: {other}"))),
    }
}

/// Computes aggregate [`JobState`] from shard states matching `compute_core::state::JobStateMachine::job_state`.
pub(crate) fn compute_job_state(states: &[ShardState]) -> JobState {
    let mut any_running = false;
    let mut any_queued = false;
    let mut any_waiting = false;
    let mut any_failed = false;
    let mut any_timed_out = false;
    let mut any_cancelled = false;

    for state in states {
        match state {
            ShardState::Leased
            | ShardState::Staging
            | ShardState::Running
            | ShardState::Uploading => any_running = true,
            ShardState::Queued => any_queued = true,
            ShardState::WaitingForNode => any_waiting = true,
            ShardState::Failed | ShardState::UnknownOutcome => any_failed = true,
            ShardState::TimedOut => any_timed_out = true,
            ShardState::Cancelled => any_cancelled = true,
            ShardState::Completed | ShardState::Skipped => {}
        }
    }

    if any_running {
        JobState::Running
    } else if any_queued {
        JobState::Queued
    } else if any_waiting {
        JobState::WaitingForNode
    } else if any_failed {
        JobState::Failed
    } else if any_timed_out {
        JobState::TimedOut
    } else if any_cancelled {
        JobState::Cancelled
    } else {
        JobState::Completed
    }
}

pub(crate) fn is_terminal_job_state(state: JobState) -> bool {
    matches!(
        state,
        JobState::Completed | JobState::Failed | JobState::Cancelled | JobState::TimedOut
    )
}

/// Propagates `FailurePolicy` (`Skipped` for transitive DAG dependents, and `Cancelled`
/// for siblings under `FailFast`) and recomputes `jobs.state` inside an open transaction.
pub(crate) async fn apply_failure_policy_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    job_id: &str,
    failed_shard_id: &str,
    failure_policy: FailurePolicy,
) -> Result<Vec<ActiveCancelTarget>, HubError> {
    let shard_rows: Vec<(String, String, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT shard_id, state, lease_id, assigned_device_id
         FROM shards WHERE job_id = $1 FOR UPDATE",
    )
    .bind(job_id)
    .fetch_all(&mut **tx)
    .await?;

    let edge_rows: Vec<(String, String)> =
        sqlx::query_as("SELECT parent_shard_id, child_shard_id FROM shard_edges WHERE job_id = $1")
            .bind(job_id)
            .fetch_all(&mut **tx)
            .await?;

    let specs: Vec<ShardSpec> = shard_rows
        .iter()
        .map(|(id, _, _, _)| ShardSpec {
            shard_id: id.clone(),
            ..ShardSpec::default()
        })
        .collect();
    let edges: Vec<ShardEdge> = edge_rows
        .into_iter()
        .map(|(p, c)| ShardEdge {
            parent_shard_id: p,
            child_shard_id: c,
        })
        .collect();

    let dag = DagPlan::build(&specs, &edges)
        .map_err(|e| HubError::Internal(format!("stored DAG invalid for {job_id}: {e}")))?;
    let dependents = dag.transitive_dependents(failed_shard_id);

    let mut cancel_targets = Vec::new();
    let mut to_skip = Vec::new();
    let mut to_cancel = Vec::new();

    for (sid, state_str, lease_id, device_id) in &shard_rows {
        let st = parse_shard_state(state_str)?;
        if st.is_terminal() {
            continue;
        }
        if dependents.iter().any(|d| d == sid) {
            to_skip.push(sid.clone());
        } else if failure_policy == FailurePolicy::FailFast && sid != failed_shard_id {
            to_cancel.push(sid.clone());
        } else {
            continue;
        }
        if let (Some(lid), Some(did)) = (lease_id, device_id)
            && let Ok(lid_u64) = u64::try_from(*lid)
        {
            cancel_targets.push(ActiveCancelTarget {
                device_id: did.clone(),
                job_id: job_id.to_owned(),
                shard_id: sid.clone(),
                lease_id: lid_u64,
            });
        }
    }

    if !to_skip.is_empty() {
        sqlx::query(
            "UPDATE shards SET state = 'skipped', lease_id = NULL, assigned_device_id = NULL
             WHERE job_id = $1 AND shard_id = ANY($2)",
        )
        .bind(job_id)
        .bind(&to_skip)
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "UPDATE leases SET released_at = now()
             WHERE job_id = $1 AND shard_id = ANY($2) AND released_at IS NULL",
        )
        .bind(job_id)
        .bind(&to_skip)
        .execute(&mut **tx)
        .await?;
    }

    if !to_cancel.is_empty() {
        sqlx::query(
            "UPDATE shards SET state = 'cancelled', lease_id = NULL, assigned_device_id = NULL
             WHERE job_id = $1 AND shard_id = ANY($2)",
        )
        .bind(job_id)
        .bind(&to_cancel)
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "UPDATE leases SET released_at = now()
             WHERE job_id = $1 AND shard_id = ANY($2) AND released_at IS NULL",
        )
        .bind(job_id)
        .bind(&to_cancel)
        .execute(&mut **tx)
        .await?;
    }

    recompute_job_state_in_tx(tx, job_id).await?;
    Ok(cancel_targets)
}

pub(crate) async fn recompute_job_state_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    job_id: &str,
) -> Result<JobState, HubError> {
    let states_raw: Vec<String> = sqlx::query_scalar("SELECT state FROM shards WHERE job_id = $1")
        .bind(job_id)
        .fetch_all(&mut **tx)
        .await?;
    let mut states = Vec::with_capacity(states_raw.len());
    for raw in states_raw {
        states.push(parse_shard_state(&raw)?);
    }
    let next = compute_job_state(&states);
    let terminal = is_terminal_job_state(next);
    sqlx::query(
        "UPDATE jobs
         SET state = $2,
             completed_at = CASE WHEN $3 THEN COALESCE(completed_at, now()) ELSE NULL END
         WHERE id = $1",
    )
    .bind(job_id)
    .bind(job_state_str(next))
    .bind(terminal)
    .execute(&mut **tx)
    .await?;
    Ok(next)
}
