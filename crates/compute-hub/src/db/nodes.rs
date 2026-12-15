//! Node registration, heartbeat updates, listing, budget updates, and revocation.

use compute_contracts::{DeviceRole, NodeBudget, NodeCapabilities, NodeStatus, RegisteredNode};
use compute_core::state::{NodeEvent, transition_node_status};
use sqlx::PgPool;

use super::{
    ActiveCancelTarget, apply_failure_policy_in_tx, node_status_str, parse_failure_policy,
    parse_node_status, parse_retry_policy, parse_role, parse_shard_state, role_str,
};
use crate::error::HubError;

#[derive(sqlx::FromRow)]
struct NodeRow {
    device_id: String,
    name: String,
    role: String,
    status: String,
    capabilities_json: serde_json::Value,
    active_budget_json: serde_json::Value,
}

fn row_to_registered_node(row: NodeRow) -> Result<RegisteredNode, HubError> {
    let role = parse_role(&row.role)?;
    let status = parse_node_status(&row.status)?;
    let capabilities: NodeCapabilities = serde_json::from_value(row.capabilities_json)
        .map_err(|e| HubError::Internal(format!("invalid capabilities_json: {e}")))?;
    let mut budget: NodeBudget = serde_json::from_value(row.active_budget_json)
        .map_err(|e| HubError::Internal(format!("invalid active_budget_json: {e}")))?;
    if !role.can_share() {
        budget.sharing_enabled = false;
    }
    Ok(RegisteredNode {
        device_id: row.device_id,
        name: row.name,
        role,
        status,
        capabilities,
        budget,
    })
}

/// Validates an incoming human-friendly node name (`1..=64` trimmed printable chars, no control chars).
pub fn sanitize_device_name(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Inserts or updates a node on successful WebSocket handshake and returns its derived [`NodeStatus`].
pub async fn upsert_connected_node(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
    device_name: Option<&str>,
    role: DeviceRole,
    capabilities: &NodeCapabilities,
    mut budget: NodeBudget,
) -> Result<NodeStatus, HubError> {
    if !role.can_share() {
        budget.sharing_enabled = false;
    }
    let connecting = transition_node_status(NodeStatus::Offline, NodeEvent::Connect)
        .map_err(|e| HubError::Internal(e.to_string()))?;
    let status = transition_node_status(
        connecting,
        NodeEvent::Authenticated {
            role,
            sharing_enabled: budget.sharing_enabled && !capabilities.disk_pressure,
        },
    )
    .map_err(|e| HubError::Internal(e.to_string()))?;

    let caps_json =
        serde_json::to_value(capabilities).map_err(|e| HubError::Internal(e.to_string()))?;
    let budget_json =
        serde_json::to_value(&budget).map_err(|e| HubError::Internal(e.to_string()))?;

    let validated_name = sanitize_device_name(device_name);
    let insert_name = validated_name.as_deref().unwrap_or(device_id);
    let has_explicit_name = validated_name.is_some();

    sqlx::query(
        "INSERT INTO nodes (
             device_id, account_id, name, platform, role, status,
             capabilities_json, active_budget_json, last_heartbeat_at, session_checked_at, updated_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), now(), now())
         ON CONFLICT (device_id) DO UPDATE
         SET account_id = EXCLUDED.account_id,
             name = CASE WHEN $9 THEN EXCLUDED.name ELSE nodes.name END,
             platform = EXCLUDED.platform,
             role = EXCLUDED.role,
             status = EXCLUDED.status,
             capabilities_json = EXCLUDED.capabilities_json,
             active_budget_json = EXCLUDED.active_budget_json,
             last_heartbeat_at = now(),
             session_checked_at = now(),
             updated_at = now()",
    )
    .bind(device_id)
    .bind(account_id)
    .bind(insert_name)
    .bind(&capabilities.os)
    .bind(role_str(role))
    .bind(node_status_str(status))
    .bind(caps_json)
    .bind(budget_json)
    .bind(has_explicit_name)
    .execute(pool)
    .await?;

    Ok(status)
}

/// Updates capabilities, live budget, optional human name, and heartbeat timestamp for a connected node.
pub async fn update_node_heartbeat(
    pool: &PgPool,
    device_id: &str,
    role: DeviceRole,
    device_name: Option<&str>,
    capabilities: &NodeCapabilities,
    mut budget: NodeBudget,
) -> Result<NodeStatus, HubError> {
    if !role.can_share() {
        budget.sharing_enabled = false;
    }
    let reported_status = if budget.sharing_enabled && !capabilities.disk_pressure {
        NodeStatus::Ready
    } else {
        NodeStatus::Paused
    };

    let caps_json =
        serde_json::to_value(capabilities).map_err(|e| HubError::Internal(e.to_string()))?;
    let budget_json =
        serde_json::to_value(&budget).map_err(|e| HubError::Internal(e.to_string()))?;
    let validated_name = sanitize_device_name(device_name);

    // Evaluate the guard under the row lock so a concurrent control cannot
    // be overwritten by a heartbeat based on a stale status.
    let status: Option<String> = sqlx::query_scalar(
        "UPDATE nodes
         SET status = CASE
                WHEN status = 'revoked' OR (status = 'draining' AND $7) THEN status
                ELSE $2 END,
             platform = $3,
             capabilities_json = $4,
             active_budget_json = $5,
             name = COALESCE($6, name),
             last_heartbeat_at = now(),
             updated_at = now()
         WHERE device_id = $1 RETURNING status",
    )
    .bind(device_id)
    .bind(node_status_str(reported_status))
    .bind(&capabilities.os)
    .bind(caps_json)
    .bind(budget_json)
    .bind(validated_name)
    .bind(budget.sharing_enabled)
    .fetch_optional(pool)
    .await?;

    parse_node_status(status.as_deref().unwrap_or("offline"))
}

/// Serialize controls with heartbeat writes. The caller commits only after
/// successfully queuing the message, so a disconnected worker stays unchanged.
pub(crate) async fn stage_node_control(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    account_id: &str,
    device_id: &str,
    action: compute_contracts::NodeControlAction,
) -> Result<(), HubError> {
    let result = sqlx::query(
        "UPDATE nodes SET status = CASE
            WHEN NOT $3 THEN 'draining'
            WHEN status = 'draining' THEN 'paused'
            ELSE status END, updated_at = now()
         WHERE device_id = $1 AND account_id = $2 AND status <> 'revoked'",
    )
    .bind(device_id)
    .bind(account_id)
    .bind(action == compute_contracts::NodeControlAction::Resume)
    .execute(&mut **tx)
    .await?;
    if result.rows_affected() == 0 {
        return Err(HubError::NodeOffline);
    }
    Ok(())
}

pub async fn update_node_status(
    pool: &PgPool,
    device_id: &str,
    status: NodeStatus,
) -> Result<(), HubError> {
    sqlx::query(
        "UPDATE nodes
         SET status = $2, updated_at = now()
         WHERE device_id = $1 AND status <> 'revoked'",
    )
    .bind(device_id)
    .bind(node_status_str(status))
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn touch_node_session_checked(pool: &PgPool, device_id: &str) -> Result<(), HubError> {
    sqlx::query("UPDATE nodes SET session_checked_at = now() WHERE device_id = $1")
        .bind(device_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn list_account_nodes(
    pool: &PgPool,
    account_id: &str,
) -> Result<Vec<RegisteredNode>, HubError> {
    let rows: Vec<NodeRow> = sqlx::query_as(
        "SELECT device_id, name, role, status, capabilities_json, active_budget_json
         FROM nodes WHERE account_id = $1 ORDER BY device_id ASC",
    )
    .bind(account_id)
    .fetch_all(pool)
    .await?;
    rows.into_iter().map(row_to_registered_node).collect()
}

pub async fn get_account_node(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
) -> Result<Option<RegisteredNode>, HubError> {
    let row: Option<NodeRow> = sqlx::query_as(
        "SELECT device_id, name, role, status, capabilities_json, active_budget_json
         FROM nodes WHERE account_id = $1 AND device_id = $2",
    )
    .bind(account_id)
    .bind(device_id)
    .fetch_optional(pool)
    .await?;
    row.map(row_to_registered_node).transpose()
}

pub async fn set_node_budget(
    pool: &PgPool,
    account_id: &str,
    device_id: &str,
    budget: &NodeBudget,
) -> Result<DeviceRole, HubError> {
    let role_raw: Option<String> =
        sqlx::query_scalar("SELECT role FROM nodes WHERE account_id = $1 AND device_id = $2")
            .bind(account_id)
            .bind(device_id)
            .fetch_optional(pool)
            .await?;
    let role = parse_role(&role_raw.ok_or(HubError::NotFound)?)?;
    if role == DeviceRole::Client && budget.sharing_enabled {
        return Err(HubError::ClientCannotShare);
    }
    let budget_json =
        serde_json::to_value(budget).map_err(|e| HubError::Internal(e.to_string()))?;
    sqlx::query(
        "UPDATE nodes
         SET active_budget_json = $3, updated_at = now()
         WHERE account_id = $1 AND device_id = $2",
    )
    .bind(account_id)
    .bind(device_id)
    .bind(budget_json)
    .execute(pool)
    .await?;
    Ok(role)
}

/// Marks `device_id` as `Revoked`, cancels its active leases, and applies retry/failure rules
/// (`idempotent` -> re-queued up to `max_attempts`; `at_most_once` during execution -> `unknown_outcome`).
pub async fn revoke_node_and_leases(
    pool: &PgPool,
    device_id: &str,
) -> Result<Vec<ActiveCancelTarget>, HubError> {
    let mut tx = pool.begin().await?;
    sqlx::query("UPDATE nodes SET status = 'revoked', updated_at = now() WHERE device_id = $1")
        .bind(device_id)
        .execute(&mut *tx)
        .await?;

    let active_rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT lease_id, job_id, shard_id
         FROM leases
         WHERE device_id = $1 AND released_at IS NULL
         FOR UPDATE",
    )
    .bind(device_id)
    .fetch_all(&mut *tx)
    .await?;

    let mut cancel_targets = Vec::new();
    for (lease_id, job_id, shard_id) in active_rows {
        sqlx::query("UPDATE leases SET released_at = now() WHERE lease_id = $1")
            .bind(lease_id)
            .execute(&mut *tx)
            .await?;

        let shard_info: Option<(String, i32, i32, Option<i64>, String, String)> = sqlx::query_as(
            "SELECT s.state, s.attempt, s.max_attempts, s.lease_id, j.retry_policy, j.failure_policy
             FROM shards s JOIN jobs j ON j.id = s.job_id
             WHERE s.job_id = $1 AND s.shard_id = $2
             FOR UPDATE OF s",
        )
        .bind(&job_id)
        .bind(&shard_id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some((state_raw, attempt, max_attempts, cur_lease, retry_raw, fail_raw)) = shard_info
        else {
            continue;
        };
        if cur_lease != Some(lease_id) {
            continue;
        }
        let state = parse_shard_state(&state_raw)?;
        if state.is_terminal() {
            continue;
        }
        if super::retire_detached(&mut tx, lease_id).await? {
            continue;
        }
        let retry_policy = parse_retry_policy(&retry_raw)?;
        let failure_policy = parse_failure_policy(&fail_raw)?;

        let started_execution = matches!(
            state,
            compute_contracts::ShardState::Running | compute_contracts::ShardState::Uploading
        );
        let next_state =
            if started_execution && retry_policy == compute_contracts::RetryPolicy::AtMostOnce {
                compute_contracts::ShardState::UnknownOutcome
            } else if attempt < max_attempts {
                compute_contracts::ShardState::Queued
            } else {
                compute_contracts::ShardState::Failed
            };

        sqlx::query(
            "UPDATE shards
             SET state = $3, lease_id = NULL, assigned_device_id = NULL
             WHERE job_id = $1 AND shard_id = $2",
        )
        .bind(&job_id)
        .bind(&shard_id)
        .bind(super::shard_state_str(next_state))
        .execute(&mut *tx)
        .await?;

        if matches!(
            next_state,
            compute_contracts::ShardState::Failed | compute_contracts::ShardState::UnknownOutcome
        ) {
            let mut targets =
                apply_failure_policy_in_tx(&mut tx, &job_id, &shard_id, failure_policy).await?;
            cancel_targets.append(&mut targets);
        } else {
            super::recompute_job_state_in_tx(&mut tx, &job_id).await?;
        }
    }

    tx.commit().await?;
    Ok(cancel_targets)
}

#[cfg(test)]
mod tests {
    use super::sanitize_device_name;

    #[test]
    fn sanitize_device_name_trims_and_rejects_invalid() {
        assert_eq!(
            sanitize_device_name(Some("  mac-studio  ")),
            Some("mac-studio".to_string())
        );
        assert_eq!(sanitize_device_name(None), None);
        assert_eq!(sanitize_device_name(Some("")), None);
        assert_eq!(sanitize_device_name(Some("   ")), None);
        assert_eq!(sanitize_device_name(Some("bad\nname")), None);
        assert_eq!(sanitize_device_name(Some("bad\x00name")), None);
        assert_eq!(sanitize_device_name(Some(&"x".repeat(65))), None);
        assert_eq!(
            sanitize_device_name(Some(&"x".repeat(64))),
            Some("x".repeat(64))
        );
    }
}
