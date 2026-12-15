//! Postgres persistence layer for Compute Hub (`nodes`, `jobs`, `shards`, `leases`, `sealed_logs`).

mod jobs;
mod leases;
mod nodes;
mod objects;
pub mod pairing;
mod workers;

pub use jobs::{
    cancel_job, get_job_logs, get_job_status, get_queue_status, list_jobs, set_queue_paused,
    submit_job, submit_job_with_limit, update_job_priority,
};
pub use leases::{
    LeaseSweepOutcome, ParentOutputRow, ResourceReservation, activate_waiting_shards,
    append_log_frame, complete_shard, complete_shard_measured, fail_shard, fail_shard_measured,
    fetch_completed_parent_rows, grant_lease_for_ready_shard, load_active_shard_reservations,
    load_parent_outputs, load_ready_candidates, map_parent_output_refs, reattach_leases,
    renew_leases, sweep_expired_action_cache, sweep_expired_leases, sweep_waiting_deadlines,
    update_shard_progress,
};
pub(crate) use leases::{ReadyCursor, ReadyShardCandidate, load_ready_page};
pub(crate) use nodes::stage_node_control;
pub use nodes::{
    get_account_node, list_account_nodes, revoke_node_and_leases, set_node_budget,
    touch_node_session_checked, update_node_heartbeat, update_node_status, upsert_connected_node,
};
pub use objects::{
    delete_submitter_claim, get_aok_head, get_submitter_claim, has_active_v3_lease,
    list_submitter_claims, put_aok_head, upsert_submitter_claim,
};
pub use pairing::{
    create_pairing_code, generate_pairing_code, hash_pairing_code, normalize_pairing_code,
    redeem_pairing_code,
};
pub use workers::{
    ScopedWorkerRecord, get_active_scoped_worker, list_scoped_workers, register_scoped_worker,
    revoke_scoped_worker,
};

use std::collections::HashSet;

use compute_contracts::{
    CasDigest, DeviceRole, FailurePolicy, JobKind, JobPriority, JobState, NodeStatus, RetryPolicy,
    ShardEdge, ShardSpec, ShardState, WrappedKeyEnvelope,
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

/// An abandoned owner never retries under a cancelled job identity. Its queued
/// subscribers elect a new owner through the ordinary lease path.
async fn retire_detached(
    tx: &mut Transaction<'_, Postgres>,
    lease_id: i64,
) -> Result<bool, HubError> {
    let updated = sqlx::query(
        "UPDATE shards SET state = 'cancelled', lease_id = NULL, assigned_device_id = NULL
         WHERE subscriber_detached AND lease_id = $1",
    )
    .bind(lease_id)
    .execute(&mut **tx)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub(crate) async fn recompute_job_state_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    job_id: &str,
) -> Result<JobState, HubError> {
    let states_raw: Vec<String> = sqlx::query_scalar("SELECT CASE WHEN subscriber_detached THEN 'cancelled' ELSE state END FROM shards WHERE job_id = $1")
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

#[derive(sqlx::FromRow)]
struct ReusableAction {
    producer_device_id: String,
    joined: Option<bool>,
    shard_id: String,
    source_job_id: String,
    source_submitter_device_id: String,
    source_wrapped_keys_json: serde_json::Value,
    output_digest_json: Option<serde_json::Value>,
}

/// Recover completed actions even if the last worker disconnected or the Hub restarted.
/// Each subscriber has its own transaction so cancellation cannot roll back the leader.
pub(crate) async fn resolve_pending_actions(pool: &sqlx::PgPool) -> Result<(), HubError> {
    let jobs: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT account_id, job_id FROM reusable_shard_actions
         ORDER BY account_id, job_id LIMIT 128",
    )
    .fetch_all(pool)
    .await?;
    for (account_id, job_id) in jobs {
        let mut tx = pool.begin().await?;
        resolve_ready_action_cache_hits_in_tx(&mut tx, &account_id, &job_id).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// Resolves ready `use_action_cache = true` shards for `job_id` in a fixed-point loop inside `tx`.
///
/// A cache entry hits only when:
/// - `expires_at > now()`,
/// - `source_wrapped_keys_json` contains envelopes covering `submitter_device_id` and every
///   recipient in `wrapped_key_recipients`, and
/// - when `output_digest_json` is non-null, its CAS manifest blob exists and is unexpired.
pub async fn resolve_ready_action_cache_hits_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    account_id: &str,
    job_id: &str,
) -> Result<JobState, HubError> {
    let job_meta: Option<(String, serde_json::Value)> = sqlx::query_as(
        "SELECT submitter_device_id, wrapped_key_recipients
         FROM jobs
         WHERE id = $1 AND account_id = $2",
    )
    .bind(job_id)
    .bind(account_id)
    .fetch_optional(&mut **tx)
    .await?;

    let Some((submitter_device_id, recipients_json)) = job_meta else {
        return Err(HubError::NotFound);
    };
    let recipients: Vec<String> = serde_json::from_value(recipients_json)
        .map_err(|e| HubError::Internal(format!("invalid wrapped_key_recipients: {e}")))?;
    let mut required_devices: HashSet<String> = recipients.into_iter().collect();
    if !submitter_device_id.is_empty() {
        required_devices.insert(submitter_device_id);
    }

    loop {
        // Serialize the hit with revocation and policy changes. Skip a busy producer
        // instead of waiting with follower locks held in the opposite order.
        let hits: Vec<ReusableAction> = sqlx::query_as(
            "SELECT s.shard_id, a.source_job_id, a.source_submitter_device_id, a.producer_device_id,
                    s.ready_since <= result.created_at AS joined,
                    a.source_wrapped_keys_json, a.output_digest_json
             FROM shards s
             JOIN reusable_shard_actions a ON a.job_id = s.job_id AND a.shard_id = s.shard_id
             JOIN action_cache result ON result.account_id = a.account_id AND result.action_key_hash = s.action_key_hash
             JOIN nodes producer ON producer.device_id = a.producer_device_id
                  AND producer.cache_epoch = a.producer_epoch AND producer.status = 'ready'
             WHERE s.job_id = $1 AND a.account_id = $2
               AND s.state IN ('queued', 'waiting_for_node') AND s.deps_remaining_count = 0
             ORDER BY s.shard_index, s.shard_id
             FOR UPDATE OF s FOR SHARE OF producer SKIP LOCKED",
        )
        .bind(job_id)
        .bind(account_id)
        .fetch_all(&mut **tx)
        .await?;
        if hits.is_empty() {
            break;
        }

        for hit in hits {
            let shard_id = hit.shard_id;
            let source_job_id = hit.source_job_id;
            let source_submitter_device_id = hit.source_submitter_device_id;
            let output_digest_json = hit.output_digest_json;
            let output_digest: Option<CasDigest> = output_digest_json
                .clone()
                .map(serde_json::from_value)
                .transpose()
                .map_err(|e| {
                    HubError::Internal(format!("invalid cached output_digest_json: {e}"))
                })?;
            // The source may have wrapped for a superset. Keep only this job's envelopes.
            let mut envelopes: Vec<WrappedKeyEnvelope> =
                serde_json::from_value(hit.source_wrapped_keys_json).map_err(|e| {
                    HubError::Internal(format!("invalid source_wrapped_keys_json: {e}"))
                })?;
            envelopes.retain(|key| required_devices.contains(&key.device_id));
            let source_wrapped_keys_json =
                serde_json::to_value(envelopes).map_err(|e| HubError::Internal(e.to_string()))?;

            sqlx::query(
                "UPDATE shards
                 SET state = 'completed',
                     lease_id = NULL,
                     assigned_device_id = NULL,
                     output_digest_json = $3,
                     exit_code = 0,
                     cache_hit = TRUE,
                     cached_from_job_id = $4,
                     cached_submitter_device_id = $5,
                     cached_wrapped_keys_json = $6,
                     producer_device_id = $7,
                     delivery = CASE WHEN $8::boolean THEN 'joined' WHEN NOT $8 THEN 'reused' END
                 WHERE job_id = $1 AND shard_id = $2",
            )
            .bind(job_id)
            .bind(&shard_id)
            .bind(&output_digest_json)
            .bind(&source_job_id)
            .bind(&source_submitter_device_id)
            .bind(&source_wrapped_keys_json)
            .bind(hit.producer_device_id)
            .bind(hit.joined)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "UPDATE shards c
                 SET deps_remaining_count = GREATEST(0, c.deps_remaining_count - 1)
                 FROM shard_edges e
                 WHERE e.job_id = $1
                   AND e.parent_shard_id = $2
                   AND c.job_id = e.job_id
                   AND c.shard_id = e.child_shard_id",
            )
            .bind(job_id)
            .bind(&shard_id)
            .execute(&mut **tx)
            .await?;

            if let Some(digest) = &output_digest {
                sqlx::query(
                    "UPDATE cas_scoped_objects
                     SET expires_at = GREATEST(expires_at, now() + interval '7 days')
                     WHERE account_id = $1 AND scope_id = $2",
                )
                .bind(account_id)
                .bind(&source_job_id)
                .execute(&mut **tx)
                .await?;
                sqlx::query(
                    "UPDATE cas_objects
                     SET expires_at = GREATEST(expires_at, now() + interval '7 days')
                     WHERE account_id = $1 AND blake3_hash = $2",
                )
                .bind(account_id)
                .bind(&digest.blake3_hex)
                .execute(&mut **tx)
                .await?;
            }
        }
    }

    recompute_job_state_in_tx(tx, job_id).await
}
