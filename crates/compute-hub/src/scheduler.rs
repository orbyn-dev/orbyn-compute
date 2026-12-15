//! Background scheduler loop (`FOR UPDATE SKIP LOCKED` + `select_node`),
//! 30s lease expiry sweeper (with 45s Hub startup grace), `WaitingForNode`
//! activation/deadline sweeper, and 7-day CAS TTL sweeper.

use std::collections::{HashMap, HashSet};

use compute_contracts::{NodeServerMessage, RegisteredNode};
use compute_core::scheduler::select_node;
use tokio::sync::watch;

use crate::HubState;
use crate::db;
use crate::error::HubError;

const READY_BATCH_LIMIT: i64 = 128;

/// Runs one scheduler placement pass over ready queued shards. Returns number of leases granted.
pub async fn schedule_once(state: &HubState) -> Result<u64, HubError> {
    // Serialize placement across HubState clones so concurrent passes cannot spend the
    // same node headroom or overwrite one another's continuation.
    let mut cursor = state.ready_cursor.lock().await;
    let live_ids = state.live_nodes.connected_device_ids();
    if live_ids.is_empty() {
        *cursor = None;
        return Ok(0);
    }

    // Always reconsider the queue head first, including newly promoted work. Only
    // a completely blocked full page warrants one extra page of lookahead.
    let (head, head_end) = db::load_ready_page(&state.pool, READY_BATCH_LIMIT, None).await?;
    let granted = place_page(state, &live_ids, head).await?;
    let previous = cursor.take();
    let Some(head_end) = head_end.filter(|_| granted == 0) else {
        return Ok(granted);
    };
    let after = previous.as_ref().unwrap_or(&head_end);
    let (page, next) = db::load_ready_page(&state.pool, READY_BATCH_LIMIT, Some(after)).await?;
    let granted = place_page(state, &live_ids, page).await?;
    if granted == 0 {
        *cursor = next;
    }
    Ok(granted)
}

async fn place_page(
    state: &HubState,
    live_ids: &HashSet<String>,
    candidates: Vec<db::ReadyShardCandidate>,
) -> Result<u64, HubError> {
    let mut nodes_by_account: HashMap<String, Vec<RegisteredNode>> = HashMap::new();
    let mut granted = 0u64;

    for mut candidate in candidates {
        let nodes = match nodes_by_account.get_mut(&candidate.job.account_id) {
            Some(list) => list,
            None => {
                let mut loaded =
                    db::list_account_nodes(&state.pool, &candidate.job.account_id).await?;
                loaded.retain(|n| live_ids.contains(&n.device_id));
                let reservations =
                    db::load_active_shard_reservations(&state.pool, &candidate.job.account_id)
                        .await?;
                for node in &mut loaded {
                    if let Some(used) = reservations.get(&node.device_id) {
                        node.capabilities.active_lease_count = Some(used.active_leases);
                        node.budget.free_cpu_cores = node
                            .budget
                            .free_cpu_cores
                            .min(node.budget.max_cpu_cores.saturating_sub(used.cpu_cores));
                        node.budget.free_memory_bytes = node.budget.free_memory_bytes.min(
                            node.budget
                                .max_memory_bytes
                                .saturating_sub(used.memory_bytes),
                        );
                        node.budget.free_vram_bytes = node
                            .budget
                            .free_vram_bytes
                            .min(node.budget.max_vram_bytes.saturating_sub(used.vram_bytes));
                        node.budget.free_storage_bytes = node.budget.free_storage_bytes.min(
                            node.budget
                                .max_storage_bytes
                                .saturating_sub(used.storage_bytes),
                        );
                    } else {
                        node.capabilities.active_lease_count = Some(0);
                    }
                }
                nodes_by_account.insert(candidate.job.account_id.clone(), loaded);
                nodes_by_account
                    .get_mut(&candidate.job.account_id)
                    .ok_or_else(|| HubError::Internal("missing cached nodes".into()))?
            }
        };

        let parent_rows = if candidate.has_parents {
            let rows = db::fetch_completed_parent_rows(
                &state.pool,
                &candidate.job.job_id,
                &candidate.shard.shard_id,
            )
            .await?;
            for row in &rows {
                if !candidate
                    .shard
                    .constraints
                    .cache_affinity_digests
                    .contains(&row.output_digest.blake3_hex)
                {
                    candidate
                        .shard
                        .constraints
                        .cache_affinity_digests
                        .push(row.output_digest.blake3_hex.clone());
                }
            }
            rows
        } else {
            Vec::new()
        };

        let Some(selection) = select_node(&candidate.job, &candidate.shard, nodes) else {
            continue;
        };

        let Some(wrapped_key) = candidate
            .wrapped_keys
            .iter()
            .find(|k| k.device_id == selection.device_id)
            .cloned()
        else {
            continue;
        };

        let parent_outputs = if parent_rows.is_empty() {
            Vec::new()
        } else {
            db::map_parent_output_refs(&parent_rows, &selection.device_id)?
        };

        let Some(lease) = db::grant_lease_for_ready_shard(
            &state.pool,
            &candidate.job.job_id,
            &candidate.shard.shard_id,
            &selection.device_id,
            state.config.lease_ttl_secs,
        )
        .await?
        else {
            continue;
        };

        // Optimistically decrement remaining headroom and increment lease count in this pass so bursts spread evenly.
        if let Some(node) = nodes
            .iter_mut()
            .find(|n| n.device_id == selection.device_id)
        {
            node.capabilities.active_lease_count = Some(
                node.capabilities
                    .active_lease_count
                    .unwrap_or(0)
                    .saturating_add(1),
            );
            node.budget.free_cpu_cores = node
                .budget
                .free_cpu_cores
                .saturating_sub(candidate.shard.constraints.min_cpu_cores);
            node.budget.free_memory_bytes = node
                .budget
                .free_memory_bytes
                .saturating_sub(candidate.shard.constraints.min_ram_bytes);
            node.budget.free_vram_bytes = node
                .budget
                .free_vram_bytes
                .saturating_sub(candidate.shard.constraints.min_vram_bytes);
            node.budget.free_storage_bytes = node
                .budget
                .free_storage_bytes
                .saturating_sub(candidate.shard.constraints.min_storage_bytes);
        }

        let assign_msg = NodeServerMessage::LeaseAssign {
            lease: Box::new(lease),
            job: Box::new(candidate.job),
            shard: Box::new(candidate.shard),
            wrapped_key: Box::new(wrapped_key),
            sealed_manifest_b64: candidate.sealed_manifest,
            manifest: candidate.manifest,
            parent_outputs,
        };
        if state.live_nodes.send_to(&selection.device_id, assign_msg) {
            granted += 1;
        }
    }

    Ok(granted)
}

/// Runs one maintenance sweep: waiting-shard activation, waiting-deadline timeout,
/// lease expiry (respecting 45s Hub startup grace), and expired CAS / Action Cache cleanup.
pub async fn sweep_once(state: &HubState) -> Result<(), HubError> {
    let live_ids = state.live_nodes.connected_device_ids();
    let activated = db::activate_waiting_shards(&state.pool, &live_ids).await?;

    db::resolve_pending_actions(&state.pool).await?;
    let waiting_cancels = db::sweep_waiting_deadlines(&state.pool).await?;
    state.live_nodes.send_cancellations(&waiting_cancels);

    let lease_outcome = db::sweep_expired_leases(
        &state.pool,
        state.hub_started_wall,
        state.within_startup_grace(),
    )
    .await?;
    state
        .live_nodes
        .send_cancellations(&lease_outcome.cancel_targets);

    let _ = state.cas.sweep_expired(&state.pool).await?;
    let _ = db::sweep_expired_action_cache(&state.pool).await?;

    if activated > 0 || lease_outcome.requeued_count > 0 {
        state.notify_scheduler();
    }
    Ok(())
}

/// Background scheduler + sweeper task driven by immediate wake-ups and sweep intervals.
pub async fn run_background(state: HubState, mut shutdown_rx: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(state.config.sweep_interval());
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            () = state.scheduler_notify.notified() => {
                if let Err(err) = schedule_once(&state).await {
                    tracing::error!(error = %err, "scheduler placement pass failed");
                }
            }
            _ = interval.tick() => {
                if let Err(err) = sweep_once(&state).await {
                    tracing::error!(error = %err, "hub sweeper pass failed");
                }
                if let Err(err) = schedule_once(&state).await {
                    tracing::error!(error = %err, "scheduler placement pass failed");
                }
            }
        }
    }
}
