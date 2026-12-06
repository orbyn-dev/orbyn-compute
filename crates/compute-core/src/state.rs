//! Job, shard, and node lifecycle statecharts with monotonic lease fencing.

use std::collections::HashMap;

use compute_contracts::{
    CasDigest, DeviceRole, FailurePolicy, JobSpec, JobState, LeaseGrant, NodeStatus, RetryPolicy,
    ShardSpec, ShardState,
};
use thiserror::Error;

use crate::dag::{DagError, DagPlan};
use crate::scheduler::order_shards_lpt;

/// Cause of a workload-level failure reported by a worker node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadFailureReason {
    /// Process/container OOM-killed (exit code 137).
    OomKilled,
    /// Non-zero process exit code.
    NonZeroExit(i32),
    /// Job exceeded `max_job_scratch_bytes`.
    ScratchBreach,
    /// Input or manifest digest failed integrity verification.
    BadDigest,
}

/// Errors returned on invalid or stale state transitions.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StateError {
    #[error("invalid DAG: {0}")]
    InvalidDag(#[from] DagError),
    #[error("unknown shard `{0}`")]
    UnknownShard(String),
    #[error("shard `{shard_id}` is in state {state:?}, cannot perform `{action}`")]
    InvalidShardTransition {
        shard_id: String,
        state: ShardState,
        action: &'static str,
    },
    #[error("shard `{shard_id}` still has {deps_remaining} unfinished dependencies")]
    DependenciesNotSatisfied {
        shard_id: String,
        deps_remaining: u32,
    },
    #[error("lease {got} superseded (active lease: {expected:?})")]
    LeaseSuperseded { expected: Option<u64>, got: u64 },
    #[error("invalid node transition from {status:?} on event {event:?}")]
    InvalidNodeTransition {
        status: NodeStatus,
        event: NodeEvent,
    },
}

/// Runtime state tracked per shard inside [`JobStateMachine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardRuntime {
    pub spec: ShardSpec,
    pub state: ShardState,
    pub deps_remaining: u32,
    pub attempt: u32,
    pub active_lease_id: Option<u64>,
    pub assigned_device_id: Option<String>,
    pub output_digest: Option<CasDigest>,
    pub last_exit_code: Option<i32>,
}

/// In-memory pure state machine for a single job's shards, leases, and DAG progression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobStateMachine {
    job: JobSpec,
    dag: DagPlan,
    shards: HashMap<String, ShardRuntime>,
    next_lease_id: u64,
}

impl JobStateMachine {
    /// Initializes a job state machine with validated DAG dependencies and initial shard states.
    pub fn new(
        job: JobSpec,
        initial_states: HashMap<String, ShardState>,
    ) -> Result<Self, StateError> {
        let dag = DagPlan::build(&job.shards, &job.edges)?;
        let mut shards = HashMap::with_capacity(job.shards.len());
        for spec in &job.shards {
            let state = initial_states
                .get(&spec.shard_id)
                .copied()
                .unwrap_or(ShardState::Queued);
            let deps_remaining = dag.initial_deps_count(&spec.shard_id);
            shards.insert(
                spec.shard_id.clone(),
                ShardRuntime {
                    spec: spec.clone(),
                    state,
                    deps_remaining,
                    attempt: 0,
                    active_lease_id: None,
                    assigned_device_id: None,
                    output_digest: None,
                    last_exit_code: None,
                },
            );
        }
        Ok(Self {
            job,
            dag,
            shards,
            next_lease_id: 1,
        })
    }

    pub fn job(&self) -> &JobSpec {
        &self.job
    }

    pub fn shard(&self, shard_id: &str) -> Option<&ShardRuntime> {
        self.shards.get(shard_id)
    }

    pub fn shard_state(&self, shard_id: &str) -> Option<ShardState> {
        self.shards.get(shard_id).map(|s| s.state)
    }

    /// Computes aggregate [`JobState`] from current shard states.
    pub fn job_state(&self) -> JobState {
        let mut any_running = false;
        let mut any_queued = false;
        let mut any_waiting = false;
        let mut any_failed = false;
        let mut any_timed_out = false;
        let mut any_cancelled = false;

        for shard in self.shards.values() {
            match shard.state {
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

    /// Promotes `WaitingForNode` shards to `Queued` when a capable node becomes `Ready`.
    pub fn activate_waiting_shards(&mut self) -> Vec<String> {
        let mut promoted = Vec::new();
        for (id, rt) in &mut self.shards {
            if rt.state == ShardState::WaitingForNode {
                rt.state = ShardState::Queued;
                promoted.push(id.clone());
            }
        }
        promoted.sort();
        promoted
    }

    /// Fails `WaitingForNode` shards after `queue_timeout_secs` expires, and propagates
    /// downstream DAG skips and `FailFast` sibling cancellations.
    pub fn timeout_waiting_shards(&mut self) -> Vec<String> {
        let mut waiting: Vec<(u32, String)> = self
            .shards
            .iter()
            .filter_map(|(id, rt)| {
                (rt.state == ShardState::WaitingForNode).then_some((rt.deps_remaining, id.clone()))
            })
            .collect();
        waiting.sort();

        let mut failed = Vec::new();
        for (_, id) in waiting {
            let still_waiting = self
                .shards
                .get(&id)
                .is_some_and(|rt| rt.state == ShardState::WaitingForNode);
            if !still_waiting {
                continue;
            }
            if let Some(rt) = self.shards.get_mut(&id) {
                rt.state = ShardState::Failed;
                rt.active_lease_id = None;
            }
            failed.push(id.clone());
            self.apply_failure_policy(&id);
        }
        failed.sort();
        failed
    }

    /// Returns ready-to-lease shards (`Queued` with `deps_remaining == 0`) ordered by LPT.
    pub fn ready_shards_lpt(&self) -> Vec<ShardSpec> {
        let ready: Vec<ShardSpec> = self
            .shards
            .values()
            .filter(|rt| rt.state == ShardState::Queued && rt.deps_remaining == 0)
            .map(|rt| rt.spec.clone())
            .collect();
        order_shards_lpt(&ready)
    }

    /// Grants a monotonically fenced lease on a ready shard (`Queued -> Leased`).
    pub fn grant_lease(
        &mut self,
        shard_id: &str,
        device_id: &str,
        now_ms: u64,
        ttl_secs: u64,
    ) -> Result<LeaseGrant, StateError> {
        let rt = self
            .shards
            .get_mut(shard_id)
            .ok_or_else(|| StateError::UnknownShard(shard_id.into()))?;
        if rt.state != ShardState::Queued {
            return Err(StateError::InvalidShardTransition {
                shard_id: shard_id.into(),
                state: rt.state,
                action: "grant_lease",
            });
        }
        if rt.deps_remaining > 0 {
            return Err(StateError::DependenciesNotSatisfied {
                shard_id: shard_id.into(),
                deps_remaining: rt.deps_remaining,
            });
        }

        let lease_id = self.next_lease_id;
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        rt.attempt = rt.attempt.saturating_add(1);
        rt.state = ShardState::Leased;
        rt.active_lease_id = Some(lease_id);
        rt.assigned_device_id = Some(device_id.into());

        let ttl_ms = ttl_secs.saturating_mul(1000);
        Ok(LeaseGrant {
            lease_id,
            job_id: self.job.job_id.clone(),
            shard_id: shard_id.into(),
            device_id: device_id.into(),
            attempt: rt.attempt,
            ttl_secs,
            issued_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms.saturating_add(ttl_ms),
        })
    }

    /// Renews an active lease if `lease_id` matches the shard's current fencing token.
    pub fn renew_lease(
        &self,
        shard_id: &str,
        lease_id: u64,
        now_ms: u64,
        ttl_secs: u64,
    ) -> Result<LeaseGrant, StateError> {
        let rt = self.require_active_lease(shard_id, lease_id)?;
        let device_id = rt.assigned_device_id.clone().unwrap_or_default();
        Ok(LeaseGrant {
            lease_id,
            job_id: self.job.job_id.clone(),
            shard_id: shard_id.into(),
            device_id,
            attempt: rt.attempt,
            ttl_secs,
            issued_at_unix_ms: now_ms,
            expires_at_unix_ms: now_ms.saturating_add(ttl_secs.saturating_mul(1000)),
        })
    }

    /// `Leased -> Staging`.
    pub fn begin_staging(&mut self, shard_id: &str, lease_id: u64) -> Result<(), StateError> {
        self.transition_fenced(
            shard_id,
            lease_id,
            ShardState::Leased,
            ShardState::Staging,
            "begin_staging",
        )
    }

    /// `Staging -> Running`.
    pub fn begin_running(&mut self, shard_id: &str, lease_id: u64) -> Result<(), StateError> {
        self.transition_fenced(
            shard_id,
            lease_id,
            ShardState::Staging,
            ShardState::Running,
            "begin_running",
        )
    }

    /// `Running -> Uploading`.
    pub fn begin_uploading(&mut self, shard_id: &str, lease_id: u64) -> Result<(), StateError> {
        self.transition_fenced(
            shard_id,
            lease_id,
            ShardState::Running,
            ShardState::Uploading,
            "begin_uploading",
        )
    }

    /// `Uploading -> Completed` (or directly from `Running` when no artifacts are uploaded).
    /// Returns child shard IDs whose `deps_remaining` just reached `0`.
    pub fn complete_shard(
        &mut self,
        shard_id: &str,
        lease_id: u64,
        output_digest: Option<CasDigest>,
    ) -> Result<Vec<String>, StateError> {
        {
            let rt = self.require_active_lease_mut(shard_id, lease_id)?;
            if !matches!(rt.state, ShardState::Uploading | ShardState::Running) {
                return Err(StateError::InvalidShardTransition {
                    shard_id: shard_id.into(),
                    state: rt.state,
                    action: "complete_shard",
                });
            }
            rt.state = ShardState::Completed;
            rt.active_lease_id = None;
            rt.output_digest = output_digest;
            rt.last_exit_code = Some(0);
        }

        let mut unblocked = Vec::new();
        for child_id in self.dag.children(shard_id).to_vec() {
            if let Some(child) = self.shards.get_mut(&child_id) {
                child.deps_remaining = child.deps_remaining.saturating_sub(1);
                if child.deps_remaining == 0 && child.state == ShardState::Queued {
                    unblocked.push(child_id);
                }
            }
        }
        Ok(unblocked)
    }

    /// Handles missed heartbeats, expired 30s leases, or node disconnect/preemption.
    ///
    /// - `at_most_once` during `Running` or `Uploading` transitions directly to `UnknownOutcome`
    ///   without auto-retry.
    /// - Otherwise re-queues to `Queued` if `attempt < max_attempts`, or transitions to `Failed`
    ///   and applies [`FailurePolicy`].
    pub fn on_lease_lost(
        &mut self,
        shard_id: &str,
        lease_id: u64,
    ) -> Result<ShardState, StateError> {
        let retry_policy = self.job.retry_policy;
        let new_state = {
            let rt = self.require_active_lease_mut(shard_id, lease_id)?;
            let started_execution = matches!(rt.state, ShardState::Running | ShardState::Uploading);
            rt.active_lease_id = None;
            rt.assigned_device_id = None;

            if started_execution && retry_policy == RetryPolicy::AtMostOnce {
                rt.state = ShardState::UnknownOutcome;
                ShardState::UnknownOutcome
            } else if rt.attempt < rt.spec.max_attempts {
                rt.state = ShardState::Queued;
                ShardState::Queued
            } else {
                rt.state = ShardState::Failed;
                ShardState::Failed
            }
        };

        if matches!(new_state, ShardState::Failed | ShardState::UnknownOutcome) {
            self.apply_failure_policy(shard_id);
        }

        Ok(new_state)
    }

    /// Handles deterministic workload errors (OOM 137, non-zero exit, scratch breach, bad digest).
    ///
    /// Moves directly to `Failed` without fleet-wide retry unless the caller explicitly opted into
    /// retrying that exit code and attempts remain.
    pub fn on_workload_failed(
        &mut self,
        shard_id: &str,
        lease_id: u64,
        reason: WorkloadFailureReason,
    ) -> Result<ShardState, StateError> {
        let new_state = {
            let rt = self.require_active_lease_mut(shard_id, lease_id)?;
            rt.active_lease_id = None;

            let retryable_exit = match reason {
                WorkloadFailureReason::OomKilled => {
                    rt.last_exit_code = Some(137);
                    false
                }
                WorkloadFailureReason::NonZeroExit(code) => {
                    rt.last_exit_code = Some(code);
                    rt.spec.constraints.retry_on_exit_codes.contains(&code)
                }
                WorkloadFailureReason::ScratchBreach | WorkloadFailureReason::BadDigest => false,
            };

            if retryable_exit && rt.attempt < rt.spec.max_attempts {
                rt.assigned_device_id = None;
                rt.state = ShardState::Queued;
                ShardState::Queued
            } else {
                rt.state = ShardState::Failed;
                ShardState::Failed
            }
        };

        if new_state == ShardState::Failed {
            self.apply_failure_policy(shard_id);
        }

        Ok(new_state)
    }

    /// Transitions an active shard to `TimedOut` and applies [`FailurePolicy`].
    pub fn on_shard_timed_out(
        &mut self,
        shard_id: &str,
        lease_id: Option<u64>,
    ) -> Result<(), StateError> {
        {
            let rt = match lease_id {
                Some(id) => self.require_active_lease_mut(shard_id, id)?,
                None => self
                    .shards
                    .get_mut(shard_id)
                    .ok_or_else(|| StateError::UnknownShard(shard_id.into()))?,
            };
            if rt.state.is_terminal() {
                return Err(StateError::InvalidShardTransition {
                    shard_id: shard_id.into(),
                    state: rt.state,
                    action: "on_shard_timed_out",
                });
            }
            rt.state = ShardState::TimedOut;
            rt.active_lease_id = None;
        }
        self.apply_failure_policy(shard_id);
        Ok(())
    }

    /// Cancels all non-terminal shards in the job.
    pub fn cancel_job(&mut self) -> Vec<String> {
        let mut cancelled = Vec::new();
        for (id, rt) in &mut self.shards {
            if !rt.state.is_terminal() {
                rt.state = ShardState::Cancelled;
                rt.active_lease_id = None;
                cancelled.push(id.clone());
            }
        }
        cancelled.sort();
        cancelled
    }

    /// Cancels a single non-terminal shard and marks its non-terminal DAG dependents `Skipped`.
    pub fn cancel_shard(&mut self, shard_id: &str) -> Result<(), StateError> {
        {
            let rt = self
                .shards
                .get_mut(shard_id)
                .ok_or_else(|| StateError::UnknownShard(shard_id.into()))?;
            if rt.state.is_terminal() {
                return Err(StateError::InvalidShardTransition {
                    shard_id: shard_id.into(),
                    state: rt.state,
                    action: "cancel_shard",
                });
            }
            rt.state = ShardState::Cancelled;
            rt.active_lease_id = None;
        }
        for dep_id in self.dag.transitive_dependents(shard_id) {
            if let Some(rt) = self.shards.get_mut(&dep_id)
                && !rt.state.is_terminal()
            {
                rt.state = ShardState::Skipped;
                rt.active_lease_id = None;
                rt.deps_remaining = 0;
            }
        }
        Ok(())
    }

    fn apply_failure_policy(&mut self, failed_shard_id: &str) {
        // Always mark direct and transitive downstream DAG dependents as Skipped.
        for dep_id in self.dag.transitive_dependents(failed_shard_id) {
            if let Some(rt) = self.shards.get_mut(&dep_id)
                && !rt.state.is_terminal()
            {
                rt.state = ShardState::Skipped;
                rt.active_lease_id = None;
            }
        }

        // Under FailFast, immediately cancel all remaining non-terminal sibling shards.
        if self.job.failure_policy == FailurePolicy::FailFast {
            for (id, rt) in &mut self.shards {
                if id != failed_shard_id && !rt.state.is_terminal() {
                    rt.state = ShardState::Cancelled;
                    rt.active_lease_id = None;
                }
            }
        }
    }

    fn require_active_lease(
        &self,
        shard_id: &str,
        lease_id: u64,
    ) -> Result<&ShardRuntime, StateError> {
        let rt = self
            .shards
            .get(shard_id)
            .ok_or_else(|| StateError::UnknownShard(shard_id.into()))?;
        if rt.active_lease_id != Some(lease_id) {
            return Err(StateError::LeaseSuperseded {
                expected: rt.active_lease_id,
                got: lease_id,
            });
        }
        Ok(rt)
    }

    fn require_active_lease_mut(
        &mut self,
        shard_id: &str,
        lease_id: u64,
    ) -> Result<&mut ShardRuntime, StateError> {
        let rt = self
            .shards
            .get_mut(shard_id)
            .ok_or_else(|| StateError::UnknownShard(shard_id.into()))?;
        if rt.active_lease_id != Some(lease_id) {
            return Err(StateError::LeaseSuperseded {
                expected: rt.active_lease_id,
                got: lease_id,
            });
        }
        Ok(rt)
    }

    fn transition_fenced(
        &mut self,
        shard_id: &str,
        lease_id: u64,
        from: ShardState,
        to: ShardState,
        action: &'static str,
    ) -> Result<(), StateError> {
        let rt = self.require_active_lease_mut(shard_id, lease_id)?;
        if rt.state != from {
            return Err(StateError::InvalidShardTransition {
                shard_id: shard_id.into(),
                state: rt.state,
                action,
            });
        }
        rt.state = to;
        Ok(())
    }
}

/// Lifecycle events for a worker node's Hub connection statechart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    Connect,
    Authenticated {
        role: DeviceRole,
        sharing_enabled: bool,
    },
    PauseOrDrain,
    Drained,
    ResumeSharing {
        role: DeviceRole,
    },
    Disconnect,
    SessionRevoked,
}

/// Transitions a node's [`NodeStatus`] according to the Hub connection statechart.
pub fn transition_node_status(
    status: NodeStatus,
    event: NodeEvent,
) -> Result<NodeStatus, StateError> {
    match (status, event) {
        (NodeStatus::Offline, NodeEvent::Connect) => Ok(NodeStatus::Connecting),
        (
            NodeStatus::Connecting,
            NodeEvent::Authenticated {
                role,
                sharing_enabled,
            },
        ) => {
            if role.can_share() && sharing_enabled {
                Ok(NodeStatus::Ready)
            } else {
                Ok(NodeStatus::Paused)
            }
        }
        (NodeStatus::Ready, NodeEvent::PauseOrDrain) => Ok(NodeStatus::Draining),
        (NodeStatus::Draining, NodeEvent::Drained) => Ok(NodeStatus::Paused),
        (NodeStatus::Paused, NodeEvent::ResumeSharing { role }) if role.can_share() => {
            Ok(NodeStatus::Ready)
        }
        (
            NodeStatus::Connecting | NodeStatus::Ready | NodeStatus::Paused | NodeStatus::Draining,
            NodeEvent::Disconnect,
        ) => Ok(NodeStatus::Offline),
        (
            NodeStatus::Connecting | NodeStatus::Ready | NodeStatus::Paused | NodeStatus::Draining,
            NodeEvent::SessionRevoked,
        ) => Ok(NodeStatus::Revoked),
        _ => Err(StateError::InvalidNodeTransition { status, event }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_contracts::{JobKind, ShardConstraints, ShardEdge};

    fn shard(id: &str) -> ShardSpec {
        ShardSpec {
            shard_id: id.into(),
            max_attempts: 2,
            ..ShardSpec::default()
        }
    }

    fn machine_with(
        shards: Vec<ShardSpec>,
        edges: Vec<ShardEdge>,
        retry_policy: RetryPolicy,
        failure_policy: FailurePolicy,
    ) -> JobStateMachine {
        let initial = shards
            .iter()
            .map(|s| (s.shard_id.clone(), ShardState::Queued))
            .collect();
        let job = JobSpec {
            job_id: "job-1".into(),
            kind: if edges.is_empty() {
                JobKind::Fanout
            } else {
                JobKind::Dag
            },
            retry_policy,
            failure_policy,
            shards,
            edges,
            ..JobSpec::default()
        };
        JobStateMachine::new(job, initial).expect("state machine")
    }

    #[test]
    fn monotonic_lease_fencing_rejects_stale_worker_commits() {
        let mut sm = machine_with(
            vec![shard("s1")],
            vec![],
            RetryPolicy::Idempotent,
            FailurePolicy::FailFast,
        );

        let l1 = sm.grant_lease("s1", "win-rtx", 1_000, 30).expect("lease 1");
        assert_eq!(l1.lease_id, 1);
        assert_eq!(l1.attempt, 1);
        sm.begin_staging("s1", l1.lease_id).expect("stage");
        sm.begin_running("s1", l1.lease_id).expect("run");

        // Lease expires -> requeued -> leased as L2 to linux-srv.
        assert_eq!(
            sm.on_lease_lost("s1", l1.lease_id).expect("lost"),
            ShardState::Queued
        );
        let l2 = sm
            .grant_lease("s1", "linux-srv", 35_000, 30)
            .expect("lease 2");
        assert!(l2.lease_id > l1.lease_id);
        assert_eq!(l2.attempt, 2);

        // Stale worker tries to upload/complete with L1 -> LeaseSuperseded.
        assert_eq!(
            sm.begin_uploading("s1", l1.lease_id),
            Err(StateError::LeaseSuperseded {
                expected: Some(l2.lease_id),
                got: l1.lease_id,
            })
        );
        assert_eq!(
            sm.complete_shard("s1", l1.lease_id, None),
            Err(StateError::LeaseSuperseded {
                expected: Some(l2.lease_id),
                got: l1.lease_id,
            })
        );

        // L2 finishes cleanly.
        sm.begin_staging("s1", l2.lease_id).expect("stage 2");
        sm.begin_running("s1", l2.lease_id).expect("run 2");
        sm.begin_uploading("s1", l2.lease_id).expect("upload 2");
        sm.complete_shard("s1", l2.lease_id, None).expect("done");
        assert_eq!(sm.shard_state("s1"), Some(ShardState::Completed));
        assert_eq!(sm.job_state(), JobState::Completed);
    }

    #[test]
    fn at_most_once_lease_loss_moves_to_unknown_outcome_without_retry() {
        let mut sm = machine_with(
            vec![shard("s1")],
            vec![],
            RetryPolicy::AtMostOnce,
            FailurePolicy::FailFast,
        );
        let l1 = sm.grant_lease("s1", "node-1", 100, 30).expect("lease");
        sm.begin_staging("s1", l1.lease_id).expect("stage");
        sm.begin_running("s1", l1.lease_id).expect("run");

        assert_eq!(
            sm.on_lease_lost("s1", l1.lease_id).expect("lost"),
            ShardState::UnknownOutcome
        );
        assert!(sm.ready_shards_lpt().is_empty());
        assert_eq!(sm.job_state(), JobState::Failed);
    }

    #[test]
    fn oom_137_and_scratch_breach_fail_directly_without_retry() {
        let mut sm = machine_with(
            vec![shard("s1"), shard("s2")],
            vec![],
            RetryPolicy::Idempotent,
            FailurePolicy::ContinueOnError,
        );
        let l1 = sm.grant_lease("s1", "node-1", 100, 30).expect("l1");
        sm.begin_staging("s1", l1.lease_id).expect("stage");
        sm.begin_running("s1", l1.lease_id).expect("run");
        assert_eq!(
            sm.on_workload_failed("s1", l1.lease_id, WorkloadFailureReason::OomKilled)
                .expect("oom"),
            ShardState::Failed
        );
        assert_eq!(sm.shard("s1").expect("rt").last_exit_code, Some(137));
        // Never re-queued despite max_attempts == 2 and Idempotent policy.
        assert!(!sm.ready_shards_lpt().iter().any(|s| s.shard_id == "s1"));

        let l2 = sm.grant_lease("s2", "node-1", 100, 30).expect("l2");
        sm.begin_staging("s2", l2.lease_id).expect("stage2");
        sm.begin_running("s2", l2.lease_id).expect("run2");
        assert_eq!(
            sm.on_workload_failed("s2", l2.lease_id, WorkloadFailureReason::ScratchBreach)
                .expect("scratch"),
            ShardState::Failed
        );
    }

    #[test]
    fn opt_in_retry_on_exit_codes_requeues_until_max_attempts() {
        let mut s = shard("s1");
        s.constraints = ShardConstraints {
            retry_on_exit_codes: vec![75],
            ..ShardConstraints::default()
        };
        let mut sm = machine_with(
            vec![s],
            vec![],
            RetryPolicy::Idempotent,
            FailurePolicy::FailFast,
        );
        let l1 = sm.grant_lease("s1", "n1", 100, 30).expect("l1");
        sm.begin_staging("s1", l1.lease_id).expect("s");
        sm.begin_running("s1", l1.lease_id).expect("r");
        assert_eq!(
            sm.on_workload_failed("s1", l1.lease_id, WorkloadFailureReason::NonZeroExit(75))
                .expect("retryable"),
            ShardState::Queued
        );
        let l2 = sm.grant_lease("s1", "n2", 200, 30).expect("l2");
        sm.begin_staging("s1", l2.lease_id).expect("s2");
        sm.begin_running("s1", l2.lease_id).expect("r2");
        assert_eq!(
            sm.on_workload_failed("s1", l2.lease_id, WorkloadFailureReason::NonZeroExit(75))
                .expect("exhausted"),
            ShardState::Failed
        );
    }

    #[test]
    fn fail_fast_cancels_siblings_and_skips_dag_dependents() {
        let shards = vec![shard("root"), shard("sib"), shard("child"), shard("grand")];
        let edges = vec![
            ShardEdge {
                parent_shard_id: "root".into(),
                child_shard_id: "child".into(),
            },
            ShardEdge {
                parent_shard_id: "child".into(),
                child_shard_id: "grand".into(),
            },
        ];
        let mut sm = machine_with(
            shards,
            edges,
            RetryPolicy::Idempotent,
            FailurePolicy::FailFast,
        );

        let lr = sm.grant_lease("root", "n1", 100, 30).expect("lr");
        let _ls = sm.grant_lease("sib", "n2", 100, 30).expect("ls");
        sm.begin_staging("root", lr.lease_id).expect("st");
        sm.begin_running("root", lr.lease_id).expect("rn");
        sm.on_workload_failed("root", lr.lease_id, WorkloadFailureReason::NonZeroExit(1))
            .expect("fail");

        assert_eq!(sm.shard_state("root"), Some(ShardState::Failed));
        assert_eq!(sm.shard_state("child"), Some(ShardState::Skipped));
        assert_eq!(sm.shard_state("grand"), Some(ShardState::Skipped));
        assert_eq!(sm.shard_state("sib"), Some(ShardState::Cancelled));
        assert_eq!(sm.job_state(), JobState::Failed);
    }

    #[test]
    fn continue_on_error_keeps_independent_siblings_and_skips_only_dependents() {
        let shards = vec![shard("root"), shard("sib"), shard("child"), shard("grand")];
        let edges = vec![
            ShardEdge {
                parent_shard_id: "root".into(),
                child_shard_id: "child".into(),
            },
            ShardEdge {
                parent_shard_id: "child".into(),
                child_shard_id: "grand".into(),
            },
        ];
        let mut sm = machine_with(
            shards,
            edges,
            RetryPolicy::Idempotent,
            FailurePolicy::ContinueOnError,
        );

        let lr = sm.grant_lease("root", "n1", 100, 30).expect("lr");
        let ls = sm.grant_lease("sib", "n2", 100, 30).expect("ls");
        sm.begin_staging("root", lr.lease_id).expect("st");
        sm.begin_running("root", lr.lease_id).expect("rn");
        sm.on_workload_failed("root", lr.lease_id, WorkloadFailureReason::NonZeroExit(2))
            .expect("fail");

        assert_eq!(sm.shard_state("root"), Some(ShardState::Failed));
        assert_eq!(sm.shard_state("child"), Some(ShardState::Skipped));
        assert_eq!(sm.shard_state("grand"), Some(ShardState::Skipped));
        // Independent sibling keeps running and can complete!
        assert_eq!(sm.shard_state("sib"), Some(ShardState::Leased));
        sm.begin_staging("sib", ls.lease_id).expect("s2");
        sm.begin_running("sib", ls.lease_id).expect("r2");
        sm.complete_shard("sib", ls.lease_id, None).expect("c2");
        assert_eq!(sm.shard_state("sib"), Some(ShardState::Completed));
        assert_eq!(sm.job_state(), JobState::Failed);
    }

    #[test]
    fn node_lifecycle_transitions_match_statechart() {
        let s = transition_node_status(NodeStatus::Offline, NodeEvent::Connect).expect("conn");
        assert_eq!(s, NodeStatus::Connecting);
        let s = transition_node_status(
            s,
            NodeEvent::Authenticated {
                role: DeviceRole::Both,
                sharing_enabled: true,
            },
        )
        .expect("ready");
        assert_eq!(s, NodeStatus::Ready);
        let s = transition_node_status(s, NodeEvent::PauseOrDrain).expect("drain");
        assert_eq!(s, NodeStatus::Draining);
        let s = transition_node_status(s, NodeEvent::Drained).expect("paused");
        assert_eq!(s, NodeStatus::Paused);
        let s = transition_node_status(
            s,
            NodeEvent::ResumeSharing {
                role: DeviceRole::Both,
            },
        )
        .expect("resumed");
        assert_eq!(s, NodeStatus::Ready);
        let s = transition_node_status(s, NodeEvent::SessionRevoked).expect("revoked");
        assert_eq!(s, NodeStatus::Revoked);

        // Client role cannot resume sharing into Ready.
        assert_eq!(
            transition_node_status(
                NodeStatus::Paused,
                NodeEvent::ResumeSharing {
                    role: DeviceRole::Client
                }
            ),
            Err(StateError::InvalidNodeTransition {
                status: NodeStatus::Paused,
                event: NodeEvent::ResumeSharing {
                    role: DeviceRole::Client
                }
            })
        );
    }

    #[test]
    fn dag_dependencies_unblock_only_after_all_parents_complete() {
        let shards = vec![shard("p1"), shard("p2"), shard("child")];
        let edges = vec![
            ShardEdge {
                parent_shard_id: "p1".into(),
                child_shard_id: "child".into(),
            },
            ShardEdge {
                parent_shard_id: "p2".into(),
                child_shard_id: "child".into(),
            },
        ];
        let mut sm = machine_with(
            shards,
            edges,
            RetryPolicy::Idempotent,
            FailurePolicy::FailFast,
        );

        assert!(matches!(
            sm.grant_lease("child", "n1", 100, 30),
            Err(StateError::DependenciesNotSatisfied {
                deps_remaining: 2,
                ..
            })
        ));

        let l1 = sm.grant_lease("p1", "n1", 100, 30).expect("l1");
        sm.begin_staging("p1", l1.lease_id).expect("s1");
        sm.begin_running("p1", l1.lease_id).expect("r1");
        assert!(
            sm.complete_shard("p1", l1.lease_id, None)
                .expect("c1")
                .is_empty()
        );

        let l2 = sm.grant_lease("p2", "n1", 200, 30).expect("l2");
        sm.begin_staging("p2", l2.lease_id).expect("s2");
        sm.begin_running("p2", l2.lease_id).expect("r2");
        let unblocked = sm.complete_shard("p2", l2.lease_id, None).expect("c2");
        assert_eq!(unblocked, vec!["child".to_string()]);

        let lc = sm.grant_lease("child", "n1", 300, 30).expect("lc");
        assert_eq!(lc.attempt, 1);
    }

    #[test]
    fn waiting_for_node_activation_and_timeout() {
        let shards = vec![shard("s1")];
        let initial = HashMap::from([("s1".into(), ShardState::WaitingForNode)]);
        let job = JobSpec {
            job_id: "job-wait".into(),
            shards,
            ..JobSpec::default()
        };

        let mut sm = JobStateMachine::new(job.clone(), initial.clone()).expect("sm");
        assert_eq!(sm.job_state(), JobState::WaitingForNode);
        assert_eq!(sm.activate_waiting_shards(), vec!["s1".to_string()]);
        assert_eq!(sm.job_state(), JobState::Queued);

        let mut sm_timeout = JobStateMachine::new(job, initial).expect("sm2");
        assert_eq!(sm_timeout.timeout_waiting_shards(), vec!["s1".to_string()]);
        assert_eq!(sm_timeout.job_state(), JobState::Failed);
    }

    #[test]
    fn at_most_once_before_running_requeues_while_uploading_becomes_unknown() {
        let mut sm = machine_with(
            vec![shard("s1")],
            vec![],
            RetryPolicy::AtMostOnce,
            FailurePolicy::FailFast,
        );
        // Lost during Staging -> safe to re-queue.
        let l1 = sm.grant_lease("s1", "n1", 100, 30).expect("l1");
        sm.begin_staging("s1", l1.lease_id).expect("stage1");
        assert_eq!(
            sm.on_lease_lost("s1", l1.lease_id).expect("lost1"),
            ShardState::Queued
        );

        // Lost during Uploading -> UnknownOutcome.
        let l2 = sm.grant_lease("s1", "n2", 200, 30).expect("l2");
        sm.begin_staging("s1", l2.lease_id).expect("stage2");
        sm.begin_running("s1", l2.lease_id).expect("run2");
        sm.begin_uploading("s1", l2.lease_id).expect("up2");
        assert_eq!(
            sm.on_lease_lost("s1", l2.lease_id).expect("lost2"),
            ShardState::UnknownOutcome
        );
    }

    #[test]
    fn timeout_waiting_shards_propagates_dag_skips_and_fail_fast() {
        let shards = vec![shard("w"), shard("child"), shard("sib")];
        let edges = vec![ShardEdge {
            parent_shard_id: "w".into(),
            child_shard_id: "child".into(),
        }];
        let initial = HashMap::from([
            ("w".into(), ShardState::WaitingForNode),
            ("child".into(), ShardState::WaitingForNode),
            ("sib".into(), ShardState::Queued),
        ]);
        let job = JobSpec {
            job_id: "job-timeout-dag".into(),
            kind: JobKind::Dag,
            failure_policy: FailurePolicy::FailFast,
            shards,
            edges,
            ..JobSpec::default()
        };
        let mut sm = JobStateMachine::new(job, initial).expect("sm");
        assert_eq!(sm.timeout_waiting_shards(), vec!["w".to_string()]);
        assert_eq!(sm.shard_state("w"), Some(ShardState::Failed));
        assert_eq!(sm.shard_state("child"), Some(ShardState::Skipped));
        assert_eq!(sm.shard_state("sib"), Some(ShardState::Cancelled));
        assert_eq!(sm.job_state(), JobState::Failed);
    }

    #[test]
    fn cancel_shard_skips_transitive_dag_dependents() {
        let shards = vec![shard("root"), shard("child"), shard("grand"), shard("sib")];
        let edges = vec![
            ShardEdge {
                parent_shard_id: "root".into(),
                child_shard_id: "child".into(),
            },
            ShardEdge {
                parent_shard_id: "child".into(),
                child_shard_id: "grand".into(),
            },
        ];
        let mut sm = machine_with(
            shards,
            edges,
            RetryPolicy::Idempotent,
            FailurePolicy::ContinueOnError,
        );
        sm.cancel_shard("root").expect("cancel root");
        assert_eq!(sm.shard_state("root"), Some(ShardState::Cancelled));
        assert_eq!(sm.shard_state("child"), Some(ShardState::Skipped));
        assert_eq!(sm.shard_state("grand"), Some(ShardState::Skipped));
        assert_eq!(sm.shard_state("sib"), Some(ShardState::Queued));
    }
}
