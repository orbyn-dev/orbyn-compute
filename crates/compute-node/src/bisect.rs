//! Git commit-range discovery, safe `git archive` temp extraction, and parallel fleet bisect runner.
//!
//! Never mutates the user's working tree, never modifies `.git/index`, and never runs `git revert`.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use compute_contracts::{BisectCommitOutcome, BisectResult, BisectTestedCommit};
use compute_core::affected::validate_git_ref;
use compute_core::bisect::{
    BisectConfig, BisectPlanner, BisectState, DEFAULT_BISECT_MAX_PARALLEL,
    DEFAULT_BISECT_SKIP_EXIT_CODE, MAX_BISECT_PARALLEL,
};
use futures_util::future::join_all;
use uuid::Uuid;

use crate::error::NodeError;

/// RAII temporary directory containing an archived commit tree; deleted automatically on drop.
#[derive(Debug)]
pub struct TempArchiveDir {
    path: PathBuf,
}

impl TempArchiveDir {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempArchiveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Configuration for `orbyn-compute bisect` and MCP `compute_bisect`.
#[derive(Clone, Debug)]
pub struct BisectRunConfig {
    pub good_rev: String,
    pub bad_rev: String,
    pub command: Vec<String>,
    pub first_parent: bool,
    pub max_parallel: usize,
    pub retries: u32,
    pub timeout_secs: u64,
    pub skip_exit_codes: Vec<i32>,
    pub image: Option<String>,
    pub dry_run: bool,
}

impl Default for BisectRunConfig {
    fn default() -> Self {
        Self {
            good_rev: String::new(),
            bad_rev: "HEAD".into(),
            command: Vec::new(),
            first_parent: false,
            max_parallel: DEFAULT_BISECT_MAX_PARALLEL,
            retries: 1,
            timeout_secs: 600,
            skip_exit_codes: vec![DEFAULT_BISECT_SKIP_EXIT_CODE],
            image: None,
            dry_run: false,
        }
    }
}

/// Discovers the ordered commit SHAs in `<good_rev>..<bad_rev>` (oldest-to-newest).
///
/// Rejects leading-dash refs to prevent option injection.
pub fn discover_commit_range(
    workspace_dir: &Path,
    good_rev: &str,
    bad_rev: &str,
    first_parent: bool,
) -> Result<Vec<String>, NodeError> {
    validate_git_ref(good_rev).map_err(|e| NodeError::InvalidInput(e.to_string()))?;
    validate_git_ref(bad_rev).map_err(|e| NodeError::InvalidInput(e.to_string()))?;

    let range = format!("{good_rev}..{bad_rev}");
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(workspace_dir)
        .arg("rev-list")
        .arg("--reverse");
    if first_parent {
        cmd.arg("--first-parent");
    }
    cmd.arg(&range).arg("--");

    let output = cmd.output().map_err(|source| NodeError::Io {
        context: "spawn git rev-list",
        source,
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(NodeError::InvalidInput(format!(
            "git rev-list failed for `{range}`: {stderr}"
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

/// Reads the single-line commit subject for `sha` (used for `BisectFirstBad::subject`).
pub fn commit_subject(workspace_dir: &Path, sha: &str) -> Option<String> {
    validate_git_ref(sha).ok()?;
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_dir)
        .args(["show", "-s", "--format=%s", sha, "--"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let subject = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if subject.is_empty() {
        None
    } else {
        Some(subject)
    }
}

/// Extracts `sha` into an isolated temporary directory using `git archive --format=tar <sha>`
/// piped to `tar -xf - -C <tmp_dir>` without mutating `workspace_dir` or `.git/index`.
pub fn materialize_git_archive_to_temp(
    workspace_dir: &Path,
    sha: &str,
) -> Result<TempArchiveDir, NodeError> {
    validate_git_ref(sha).map_err(|e| NodeError::InvalidInput(e.to_string()))?;

    let short = &sha[..sha.len().min(12)];
    let tmp_path = std::env::temp_dir().join(format!("orbyn-bisect-{short}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_path).map_err(|source| NodeError::Io {
        context: "create temp bisect archive dir",
        source,
    })?;
    let guard = TempArchiveDir {
        path: tmp_path.clone(),
    };

    let mut git_child = Command::new("git")
        .arg("-C")
        .arg(workspace_dir)
        .args(["archive", "--format=tar", sha])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| NodeError::Io {
            context: "spawn git archive",
            source,
        })?;

    let git_stdout = git_child.stdout.take().ok_or_else(|| {
        NodeError::InvalidInput("git archive did not provide a stdout pipe".into())
    })?;

    let tar_output = Command::new("tar")
        .arg("-xf")
        .arg("-")
        .arg("-C")
        .arg(&tmp_path)
        .stdin(Stdio::from(git_stdout))
        .output()
        .map_err(|source| NodeError::Io {
            context: "spawn tar extract for bisect archive",
            source,
        })?;

    let git_output = git_child
        .wait_with_output()
        .map_err(|source| NodeError::Io {
            context: "wait on git archive",
            source,
        })?;

    if !git_output.status.success() {
        let stderr = String::from_utf8_lossy(&git_output.stderr)
            .trim()
            .to_owned();
        return Err(NodeError::InvalidInput(format!(
            "git archive failed for `{sha}`: {stderr}"
        )));
    }
    if !tar_output.status.success() {
        let stderr = String::from_utf8_lossy(&tar_output.stderr)
            .trim()
            .to_owned();
        return Err(NodeError::InvalidInput(format!(
            "tar extract failed for `{sha}`: {stderr}"
        )));
    }

    Ok(guard)
}

/// Computes a dry-run [`BisectResult`] showing commit count and first-round probe SHAs without
/// submitting any Compute jobs.
pub fn plan_bisect_dry_run(
    workspace_dir: &Path,
    cfg: &BisectRunConfig,
) -> Result<BisectResult, NodeError> {
    let commits =
        discover_commit_range(workspace_dir, &cfg.good_rev, &cfg.bad_rev, cfg.first_parent)?;
    let planner = BisectPlanner::new(
        commits,
        BisectConfig {
            max_parallel: cfg.max_parallel.clamp(1, MAX_BISECT_PARALLEL),
            retries: cfg.retries.min(5),
            skip_exit_codes: cfg.skip_exit_codes.clone(),
        },
    );
    let bisect_id = format!("bisect_{}", Uuid::now_v7());
    let mut result = planner.to_result(bisect_id, None);
    result.status = "dry_run".into();
    let first_probes: Vec<String> = planner
        .next_probe_batch()
        .into_iter()
        .map(|(_, sha)| sha)
        .collect();
    if !first_probes.is_empty() {
        result.remaining_suspects = first_probes;
    }
    Ok(result)
}

/// Runs a parallel fleet bisect over `cfg.good_rev..cfg.bad_rev`, invoking `eval_commit(sha, archived_dir)`
/// concurrently for up to `max_parallel` probe commits per round and retrying `Bad` outcomes up to
/// `cfg.retries` times to filter transient flakes.
pub async fn run_parallel_bisect<F, Fut>(
    workspace_dir: &Path,
    cfg: &BisectRunConfig,
    eval_commit: F,
) -> Result<BisectResult, NodeError>
where
    F: Fn(String, PathBuf) -> Fut + Sync,
    Fut: Future<Output = Result<(Option<i32>, Option<String>), NodeError>>,
{
    if cfg.dry_run {
        return plan_bisect_dry_run(workspace_dir, cfg);
    }
    let commits =
        discover_commit_range(workspace_dir, &cfg.good_rev, &cfg.bad_rev, cfg.first_parent)?;
    let bisect_cfg = BisectConfig {
        max_parallel: cfg.max_parallel.clamp(1, MAX_BISECT_PARALLEL),
        retries: cfg.retries.min(5),
        skip_exit_codes: cfg.skip_exit_codes.clone(),
    };
    let mut planner = BisectPlanner::new(commits, bisect_cfg.clone());
    let bisect_id = format!("bisect_{}", Uuid::now_v7());

    while matches!(planner.state(), BisectState::Running) {
        let batch = planner.next_probe_batch();
        if batch.is_empty() {
            break;
        }
        let round_futs = batch.into_iter().map(|(idx, sha)| {
            let eval_ref = &eval_commit;
            let cfg_ref = &bisect_cfg;
            async move {
                let archive = match materialize_git_archive_to_temp(workspace_dir, &sha) {
                    Ok(dir) => dir,
                    Err(_) => {
                        return (
                            idx,
                            BisectTestedCommit {
                                sha,
                                outcome: BisectCommitOutcome::Error,
                                exit_code: None,
                                job_id: None,
                                attempts: 1,
                            },
                        );
                    }
                };

                let max_attempts = 1u32.saturating_add(cfg_ref.retries);
                let mut attempts = 0u32;
                let mut final_outcome = BisectCommitOutcome::Error;
                let mut final_exit: Option<i32> = None;
                let mut final_job_id: Option<String> = None;

                while attempts < max_attempts {
                    attempts = attempts.saturating_add(1);
                    match eval_ref(sha.clone(), archive.path().to_path_buf()).await {
                        Ok((exit_code, job_id)) => {
                            final_exit = exit_code;
                            final_job_id = job_id;
                            final_outcome = match exit_code {
                                Some(code) => cfg_ref.classify_exit_code(code),
                                None => BisectCommitOutcome::Error,
                            };
                            // Only retry `Bad` outcomes to filter transient flakes.
                            if final_outcome != BisectCommitOutcome::Bad {
                                break;
                            }
                        }
                        Err(_) => {
                            final_outcome = BisectCommitOutcome::Error;
                            break;
                        }
                    }
                }

                (
                    idx,
                    BisectTestedCommit {
                        sha,
                        outcome: final_outcome,
                        exit_code: final_exit,
                        job_id: final_job_id,
                        attempts,
                    },
                )
            }
        });

        let round_results = join_all(round_futs).await;
        planner.record_round_results(round_results);
    }

    let subject = match planner.state() {
        BisectState::Found { first_bad } => commit_subject(workspace_dir, first_bad),
        _ => None,
    };
    Ok(planner.to_result(bisect_id, subject))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }

    #[tokio::test]
    async fn discover_commit_range_first_parent_and_parallel_bisect_with_flake_retry() {
        let dir = std::env::temp_dir().join(format!("orbyn-bisect-git-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["config", "user.email", "test@orbyn.dev"]);
        git(&dir, &["config", "user.name", "Test"]);

        // Commit 0 (good)
        std::fs::write(dir.join("val.txt"), "0\n").expect("write");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-m", "c0 good"]);
        let good_sha = git(&dir, &["rev-parse", "HEAD"]);

        // Feature branch with 2 commits merged with --no-ff to verify --first-parent
        git(&dir, &["checkout", "-b", "side"]);
        std::fs::write(dir.join("side.txt"), "1\n").expect("write");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-m", "side 1"]);
        git(&dir, &["checkout", "main"]);
        git(&dir, &["merge", "--no-ff", "side", "-m", "merge side"]);

        // Commits 2..=5 where commit 4 introduces `BUG`.
        for i in 2..=5usize {
            let content = if i >= 4 {
                format!("{i} BUG\n")
            } else {
                format!("{i}\n")
            };
            std::fs::write(dir.join("val.txt"), content).expect("write");
            git(&dir, &["add", "."]);
            git(&dir, &["commit", "-m", &format!("c{i}")]);
        }
        let bad_sha = git(&dir, &["rev-parse", "HEAD"]);

        let all_commits =
            discover_commit_range(&dir, &good_sha, &bad_sha, false).expect("all commits");
        let fp_commits =
            discover_commit_range(&dir, &good_sha, &bad_sha, true).expect("first-parent commits");
        assert!(
            fp_commits.len() < all_commits.len(),
            "first-parent should collapse side-branch commits"
        );
        assert_eq!(fp_commits.len(), 5);

        // Reject option injection in good/bad revs.
        assert!(discover_commit_range(&dir, "--exec=evil", &bad_sha, false).is_err());
        assert!(discover_commit_range(&dir, &good_sha, "--all", false).is_err());

        // Simulate a transient flake on commit index 1 (fails on 1st attempt, passes on retry!).
        let flaked_once = Arc::new(AtomicUsize::new(0));
        let flake_sha = fp_commits[1].clone();
        let cfg = BisectRunConfig {
            good_rev: good_sha,
            bad_rev: bad_sha,
            command: vec!["check".into()],
            first_parent: true,
            max_parallel: 2,
            retries: 1,
            timeout_secs: 60,
            skip_exit_codes: vec![125],
            image: None,
            dry_run: false,
        };
        let flaked_clone = flaked_once.clone();
        let result = run_parallel_bisect(&dir, &cfg, move |sha, archived_dir| {
            let flaked = flaked_clone.clone();
            let flake_target = flake_sha.clone();
            async move {
                let text = std::fs::read_to_string(archived_dir.join("val.txt"))
                    .expect("archived val.txt");
                if sha == flake_target && flaked.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Ok((Some(1), Some("job-flake-1".into())));
                }
                let code = if text.contains("BUG") { 1 } else { 0 };
                Ok((Some(code), Some(format!("job-{}", &sha[..8]))))
            }
        })
        .await
        .expect("run parallel bisect");

        assert_eq!(result.status, "found");
        let first_bad = result.first_bad_commit.expect("first bad commit");
        assert_eq!(first_bad.subject.as_deref(), Some("c4"));
        assert_eq!(
            result.suggested_revert_cmd,
            Some(format!("git revert --no-edit {}", first_bad.sha))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
