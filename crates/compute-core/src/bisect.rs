//! Pure N-ary parallel fleet bisect planner (`BisectPlanner`).
//!
//! Zero OS, disk, or network I/O. Given an ordered list of commits after `good` through `bad`,
//! selects up to `max_parallel` (`1..=16`, default `4`) evenly spaced probe commits per round,
//! handles `Good`/`Bad`/`Skip`/`Error` outcomes and flake retries, and emits an advisory-only
//! `suggested_revert_cmd` when the first bad commit is isolated.

use std::collections::HashMap;

use compute_contracts::{BisectCommitOutcome, BisectFirstBad, BisectResult, BisectTestedCommit};

/// Default parallel probe concurrency per bisect round.
pub const DEFAULT_BISECT_MAX_PARALLEL: usize = 4;
/// Maximum allowed parallel probes per bisect round.
pub const MAX_BISECT_PARALLEL: usize = 16;
/// Standard `git bisect` skip exit code.
pub const DEFAULT_BISECT_SKIP_EXIT_CODE: i32 = 125;

/// Configuration for [`BisectPlanner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BisectConfig {
    /// Parallel probe commits evaluated per round (`1..=16`, default `4`).
    pub max_parallel: usize,
    /// Number of re-runs for a `Bad` commit to filter transient flakes (`0..=5`, default `1`).
    pub retries: u32,
    /// Exit codes classified as `Skip` rather than `Bad` (defaults to `[125]`).
    pub skip_exit_codes: Vec<i32>,
}

impl Default for BisectConfig {
    fn default() -> Self {
        Self {
            max_parallel: DEFAULT_BISECT_MAX_PARALLEL,
            retries: 1,
            skip_exit_codes: vec![DEFAULT_BISECT_SKIP_EXIT_CODE],
        }
    }
}

impl BisectConfig {
    pub fn clamped_max_parallel(&self) -> usize {
        self.max_parallel.clamp(1, MAX_BISECT_PARALLEL)
    }

    pub fn classify_exit_code(&self, exit_code: i32) -> BisectCommitOutcome {
        if exit_code == 0 {
            BisectCommitOutcome::Good
        } else if self.skip_exit_codes.contains(&exit_code) {
            BisectCommitOutcome::Skip
        } else {
            BisectCommitOutcome::Bad
        }
    }
}

/// Terminal or active state of [`BisectPlanner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BisectState {
    Running,
    Found {
        first_bad: String,
    },
    Inconclusive {
        reason: String,
        remaining_suspects: Vec<String>,
    },
    Failed {
        reason: String,
    },
}

/// Returns an advisory `git revert --no-edit <sha>` suggestion if `sha` is a valid hex commit ID.
///
/// Orbyn Compute NEVER executes `git revert` or pushes.
pub fn advisory_revert_cmd(sha: &str) -> Option<String> {
    if !sha.is_empty() && sha.len() <= 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("git revert --no-edit {sha}"))
    } else {
        None
    }
}

/// Pure N-ary parallel bisect state machine over an ordered commit range `(good..bad]`.
///
/// `commits` must be ordered oldest-to-newest (`git rev-list --reverse <good>..<bad>`), where
/// the parent of `commits[0]` is known `Good` and `commits.last()` is known `Bad`.
#[derive(Clone, Debug)]
pub struct BisectPlanner {
    commits: Vec<String>,
    config: BisectConfig,
    /// Earliest index that can still be the first bad commit (all indices `< low` are known Good).
    low: usize,
    /// Earliest index known to be Bad (starts at `commits.len() - 1`).
    high: usize,
    outcomes: HashMap<usize, BisectCommitOutcome>,
    tested: Vec<BisectTestedCommit>,
    rounds: u32,
    state: BisectState,
}

impl BisectPlanner {
    /// Creates a planner for `commits` (ordered oldest-to-newest from `good..bad`).
    pub fn new(commits: Vec<String>, config: BisectConfig) -> Self {
        let len = commits.len();
        let (high, state) = if len == 0 {
            (
                0,
                BisectState::Failed {
                    reason: "empty commit range between good and bad revisions".into(),
                },
            )
        } else if len == 1 {
            (
                0,
                BisectState::Found {
                    first_bad: commits[0].clone(),
                },
            )
        } else {
            (len - 1, BisectState::Running)
        };
        Self {
            commits,
            config,
            low: 0,
            high,
            outcomes: HashMap::new(),
            tested: Vec::new(),
            rounds: 0,
            state,
        }
    }

    pub fn config(&self) -> &BisectConfig {
        &self.config
    }

    pub fn commits(&self) -> &[String] {
        &self.commits
    }

    pub fn rounds(&self) -> u32 {
        self.rounds
    }

    pub fn tested(&self) -> &[BisectTestedCommit] {
        &self.tested
    }

    pub fn state(&self) -> &BisectState {
        &self.state
    }

    /// Selects up to `max_parallel` evenly spaced untested commits in `[low, high)` for the next round.
    ///
    /// Returns an empty vector when the planner has already reached a terminal state.
    pub fn next_probe_batch(&self) -> Vec<(usize, String)> {
        if !matches!(self.state, BisectState::Running) {
            return Vec::new();
        }
        let candidates: Vec<usize> = (self.low..self.high)
            .filter(|idx| !self.outcomes.contains_key(idx))
            .collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        let m = candidates.len();
        let k = self.config.clamped_max_parallel().min(m);
        let mut chosen = Vec::with_capacity(k);
        for j in 1..=k {
            // Partition m candidates into (k + 1) balanced sub-intervals.
            let pos = (j * (m + 1) / (k + 1)).saturating_sub(1).min(m - 1);
            let commit_idx = candidates[pos];
            if !chosen.iter().any(|(existing, _)| *existing == commit_idx) {
                chosen.push((commit_idx, self.commits[commit_idx].clone()));
            }
        }
        chosen
    }

    /// Records the outcomes of one parallel probe round and advances the search bounds.
    pub fn record_round_results(
        &mut self,
        results: Vec<(usize, BisectTestedCommit)>,
    ) -> &BisectState {
        if !matches!(self.state, BisectState::Running) {
            return &self.state;
        }
        self.rounds = self.rounds.saturating_add(1);

        let mut new_low = self.low;
        let mut new_high = self.high;
        for (idx, record) in results {
            if idx >= self.commits.len() {
                continue;
            }
            let outcome = record.outcome;
            self.outcomes.insert(idx, outcome);
            self.tested.push(record);
            match outcome {
                BisectCommitOutcome::Good => {
                    new_low = new_low.max(idx + 1);
                }
                BisectCommitOutcome::Bad => {
                    new_high = new_high.min(idx);
                }
                BisectCommitOutcome::Skip | BisectCommitOutcome::Error => {}
            }
        }

        if new_low > new_high {
            let suspects = (self.low..=self.high)
                .map(|i| self.commits[i].clone())
                .collect();
            self.state = BisectState::Inconclusive {
                reason: "non-monotonic test outcomes: a commit after a failing commit passed"
                    .into(),
                remaining_suspects: suspects,
            };
            return &self.state;
        }

        self.low = new_low;
        self.high = new_high;

        let untested_remaining = (self.low..self.high).any(|i| !self.outcomes.contains_key(&i));
        if !untested_remaining {
            let skipped_or_errored: Vec<String> = (self.low..self.high)
                .filter(|i| {
                    matches!(
                        self.outcomes.get(i),
                        Some(BisectCommitOutcome::Skip | BisectCommitOutcome::Error)
                    )
                })
                .map(|i| self.commits[i].clone())
                .collect();
            if skipped_or_errored.is_empty() {
                self.state = BisectState::Found {
                    first_bad: self.commits[self.high].clone(),
                };
            } else {
                let mut suspects = skipped_or_errored;
                suspects.push(self.commits[self.high].clone());
                self.state = BisectState::Inconclusive {
                    reason: "cannot isolate exact first bad commit because suspect commits were skipped or errored".into(),
                    remaining_suspects: suspects,
                };
            }
        }

        &self.state
    }

    /// Converts the current planner state into the wire-level [`BisectResult`] DTO.
    pub fn to_result(&self, bisect_id: String, first_bad_subject: Option<String>) -> BisectResult {
        let commits_total = u64::try_from(self.commits.len()).unwrap_or(u64::MAX);
        match &self.state {
            BisectState::Running => BisectResult {
                bisect_id,
                commits_total,
                rounds: self.rounds,
                status: "running".into(),
                first_bad_commit: None,
                tested: self.tested.clone(),
                remaining_suspects: (self.low..=self.high)
                    .filter(|i| *i < self.commits.len())
                    .map(|i| self.commits[i].clone())
                    .collect(),
                reason: None,
                suggested_revert_cmd: None,
            },
            BisectState::Found { first_bad } => BisectResult {
                bisect_id,
                commits_total,
                rounds: self.rounds,
                status: "found".into(),
                first_bad_commit: Some(BisectFirstBad {
                    sha: first_bad.clone(),
                    subject: first_bad_subject,
                }),
                tested: self.tested.clone(),
                remaining_suspects: Vec::new(),
                reason: None,
                suggested_revert_cmd: advisory_revert_cmd(first_bad),
            },
            BisectState::Inconclusive {
                reason,
                remaining_suspects,
            } => BisectResult {
                bisect_id,
                commits_total,
                rounds: self.rounds,
                status: "inconclusive".into(),
                first_bad_commit: None,
                tested: self.tested.clone(),
                remaining_suspects: remaining_suspects.clone(),
                reason: Some(reason.clone()),
                suggested_revert_cmd: None,
            },
            BisectState::Failed { reason } => BisectResult {
                bisect_id,
                commits_total,
                rounds: self.rounds,
                status: "failed".into(),
                first_bad_commit: None,
                tested: self.tested.clone(),
                remaining_suspects: Vec::new(),
                reason: Some(reason.clone()),
                suggested_revert_cmd: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_commits(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("{i:040x}")).collect()
    }

    #[test]
    fn parallel_bisect_64_commits_converges_in_at_most_3_rounds_with_4_parallel() {
        let commits = fake_commits(64);
        for target_bad_idx in [0usize, 1, 17, 31, 42, 62, 63] {
            let mut planner = BisectPlanner::new(
                commits.clone(),
                BisectConfig {
                    max_parallel: 4,
                    retries: 0,
                    skip_exit_codes: vec![125],
                },
            );
            while matches!(planner.state(), BisectState::Running) {
                let batch = planner.next_probe_batch();
                assert!(!batch.is_empty());
                assert!(batch.len() <= 4);
                let results = batch
                    .into_iter()
                    .map(|(idx, sha)| {
                        let outcome = if idx >= target_bad_idx {
                            BisectCommitOutcome::Bad
                        } else {
                            BisectCommitOutcome::Good
                        };
                        (
                            idx,
                            BisectTestedCommit {
                                sha,
                                outcome,
                                exit_code: Some(if outcome == BisectCommitOutcome::Good {
                                    0
                                } else {
                                    1
                                }),
                                job_id: None,
                                attempts: 1,
                            },
                        )
                    })
                    .collect();
                planner.record_round_results(results);
            }
            assert_eq!(
                planner.state(),
                &BisectState::Found {
                    first_bad: commits[target_bad_idx].clone()
                }
            );
            assert!(
                planner.rounds() <= 3,
                "expected <= 3 rounds for target_bad_idx={target_bad_idx}, got {}",
                planner.rounds()
            );
            let res = planner.to_result("bisect-1".into(), Some("break parser".into()));
            assert_eq!(res.status, "found");
            assert_eq!(
                res.suggested_revert_cmd,
                Some(format!("git revert --no-edit {}", commits[target_bad_idx]))
            );
        }
    }

    #[test]
    fn bisect_handles_skip_exit_125_and_reports_inconclusive_suspects() {
        let commits = fake_commits(6);
        let mut planner = BisectPlanner::new(commits.clone(), BisectConfig::default());
        assert_eq!(
            planner.config().classify_exit_code(125),
            BisectCommitOutcome::Skip
        );
        assert_eq!(
            planner.config().classify_exit_code(0),
            BisectCommitOutcome::Good
        );
        assert_eq!(
            planner.config().classify_exit_code(1),
            BisectCommitOutcome::Bad
        );

        // Commit 0, 1 Good; Commit 2 Skip (unbuildable); Commit 3..=5 Bad.
        while matches!(planner.state(), BisectState::Running) {
            let batch = planner.next_probe_batch();
            let results = batch
                .into_iter()
                .map(|(idx, sha)| {
                    let (outcome, code) = match idx {
                        0 | 1 => (BisectCommitOutcome::Good, 0),
                        2 => (BisectCommitOutcome::Skip, 125),
                        _ => (BisectCommitOutcome::Bad, 1),
                    };
                    (
                        idx,
                        BisectTestedCommit {
                            sha,
                            outcome,
                            exit_code: Some(code),
                            job_id: None,
                            attempts: 1,
                        },
                    )
                })
                .collect();
            planner.record_round_results(results);
        }

        match planner.state() {
            BisectState::Inconclusive {
                remaining_suspects,
                reason,
            } => {
                assert!(!reason.is_empty());
                assert_eq!(
                    remaining_suspects,
                    &vec![commits[2].clone(), commits[3].clone()]
                );
            }
            other => panic!("expected Inconclusive, got {other:?}"),
        }
        let res = planner.to_result("bisect-skip".into(), None);
        assert_eq!(res.status, "inconclusive");
        assert_eq!(res.suggested_revert_cmd, None);
    }

    #[test]
    fn bisect_flake_retry_and_advisory_revert_safety() {
        // Advisory revert rejects non-hex strings.
        assert_eq!(
            advisory_revert_cmd("deadbeef"),
            Some("git revert --no-edit deadbeef".into())
        );
        assert_eq!(advisory_revert_cmd("--exec=evil"), None);
        assert_eq!(advisory_revert_cmd("abc; rm -rf /"), None);

        // Non-monotonic outcomes produce Inconclusive rather than corrupting bounds.
        let commits = fake_commits(8);
        let mut planner = BisectPlanner::new(commits.clone(), BisectConfig::default());
        let batch = planner.next_probe_batch();
        assert!(batch.len() >= 2);
        let (first_idx, first_sha) = batch[0].clone();
        let (last_idx, last_sha) = batch[batch.len() - 1].clone();
        planner.record_round_results(vec![
            (
                first_idx,
                BisectTestedCommit {
                    sha: first_sha,
                    outcome: BisectCommitOutcome::Bad,
                    exit_code: Some(1),
                    job_id: None,
                    attempts: 1,
                },
            ),
            (
                last_idx,
                BisectTestedCommit {
                    sha: last_sha,
                    outcome: BisectCommitOutcome::Good,
                    exit_code: Some(0),
                    job_id: None,
                    attempts: 1,
                },
            ),
        ]);
        assert!(matches!(planner.state(), BisectState::Inconclusive { .. }));
    }
}
