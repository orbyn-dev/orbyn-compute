//! Git commit-range discovery, pure-Rust bounded `git archive` tar extraction, and parallel fleet
//! bisect runner.
//!
//! Never mutates the user's working tree, never modifies `.git/index`, never spawns an external
//! `tar` binary, and never runs `git revert`.

use std::future::Future;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use compute_contracts::{
    BisectCommitOutcome, BisectResult, BisectTestedCommit, JobState, JobStatusResponse,
};
use compute_core::affected::validate_git_ref;
use compute_core::bisect::{
    BisectConfig, BisectPlanner, BisectState, DEFAULT_BISECT_MAX_PARALLEL,
    DEFAULT_BISECT_SKIP_EXIT_CODE, MAX_BISECT_PARALLEL,
};
use compute_crypto::validate_relative_path;
use futures_util::future::join_all;
use uuid::Uuid;

use crate::error::NodeError;

/// Maximum files extracted from a single `git archive` stream during bisect.
pub const MAX_BISECT_ARCHIVE_FILES: usize = 50_000;
/// Maximum total uncompressed bytes extracted from a single `git archive` stream (512 MiB).
pub const MAX_BISECT_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum PAX / GNU-longname metadata payload size (64 KiB).
const MAX_TAR_META_BYTES: u64 = 64 * 1024;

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

/// RAII guard ensuring a spawned `git archive` child process is always killed and reaped on error.
struct ChildKillGuard {
    child: Option<Child>,
}

impl ChildKillGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn take(&mut self) -> Option<Child> {
        self.child.take()
    }
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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

/// Maps a terminal Hub [`JobStatusResponse`] to an actual process exit code for bisect
/// classification.
///
/// - Returns `Some(0)` ONLY for `JobState::Completed` (or its explicit shard exit code).
/// - Returns `Some(code)` for `JobState::Failed` ONLY when the shard recorded an actual process
///   exit code.
/// - Returns `None` (classified as [`BisectCommitOutcome::Error`]) for `TimedOut`, `Cancelled`, or
///   `Failed` without an exit code so infrastructure/lease failures are never blamed as `Bad`.
pub fn classify_bisect_job_outcome(status: &JobStatusResponse) -> Option<i32> {
    let shard_exit = status.shards.first().and_then(|s| s.exit_code);
    match status.state {
        JobState::Completed => shard_exit.or(Some(0)),
        JobState::Failed => shard_exit,
        JobState::TimedOut | JobState::Cancelled => None,
        _ => None,
    }
}

/// Discovers the ordered commit SHAs in `<good_rev>..<bad_rev>` (oldest-to-newest).
///
/// Rejects leading-dash refs, `..`, and `@{` to prevent option/range injection.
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

fn parse_tar_octal(field: &[u8]) -> Result<u64, NodeError> {
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| NodeError::InvalidInput("invalid UTF-8 in tar octal field".into()))?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| NodeError::InvalidInput(format!("invalid octal value `{s}` in tar header")))
}

fn parse_tar_cstr(field: &[u8]) -> Result<String, NodeError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let s = std::str::from_utf8(&field[..end])
        .map_err(|_| NodeError::InvalidInput("invalid UTF-8 in tar header path".into()))?;
    Ok(s.to_owned())
}

fn parse_pax_records(data: &[u8]) -> (Option<String>, Option<u64>) {
    let mut pax_path = None;
    let mut pax_size = None;
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(space_rel) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = match std::str::from_utf8(&data[pos..pos + space_rel]) {
            Ok(s) => s,
            Err(_) => break,
        };
        let Ok(rec_len) = len_str.parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > data.len() {
            break;
        }
        let body_start = pos + space_rel + 1;
        let body_end = (pos + rec_len).saturating_sub(1); // strip trailing '\n'
        if body_start < body_end
            && let Ok(kv) = std::str::from_utf8(&data[body_start..body_end])
            && let Some((k, v)) = kv.split_once('=')
        {
            match k {
                "path" => pax_path = Some(v.to_owned()),
                "size" => {
                    if let Ok(sz) = v.parse::<u64>() {
                        pax_size = Some(sz);
                    }
                }
                _ => {}
            }
        }
        pos += rec_len;
    }
    (pax_path, pax_size)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        match reader.read(&mut buf[read_total..])? {
            0 => {
                if read_total == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated tar stream",
                ));
            }
            n => read_total += n,
        }
    }
    Ok(true)
}

fn discard_exact<R: Read>(reader: &mut R, mut remaining: u64) -> io::Result<()> {
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(scratch.len() as u64)).unwrap_or(scratch.len());
        reader.read_exact(&mut scratch[..want])?;
        remaining -= want as u64;
    }
    Ok(())
}

/// Pure-Rust bounded ustar/PAX/GNU-longname tar extractor.
///
/// - Extracts ONLY regular files and directories.
/// - Rejects symlinks, hardlinks, FIFOs, devices, and other special file types.
/// - Validates every path with [`validate_relative_path`].
/// - Enforces `max_files` and `max_bytes`.
pub fn extract_tar_stream_bounded<R: Read>(
    mut reader: R,
    dest: &Path,
    max_files: usize,
    max_bytes: u64,
) -> Result<(), NodeError> {
    let mut header = [0u8; 512];
    let mut files_extracted: usize = 0;
    let mut bytes_extracted: u64 = 0;
    let mut next_pax_path: Option<String> = None;
    let mut next_pax_size: Option<u64> = None;
    let mut next_gnu_longname: Option<String> = None;

    loop {
        let got_block =
            read_exact_or_eof(&mut reader, &mut header).map_err(|source| NodeError::Io {
                context: "read tar header",
                source,
            })?;
        if !got_block || header.iter().all(|&b| b == 0) {
            break;
        }

        let typeflag = header[156];
        let header_size = parse_tar_octal(&header[124..136])?;
        let mode = parse_tar_octal(&header[100..108])?;
        let pad_len = |sz: u64| -> u64 {
            let rem = sz % 512;
            if rem == 0 { 0 } else { 512 - rem }
        };

        // Handle PAX global (`g`) and per-file (`x`) extended headers and GNU longname (`L`).
        if matches!(typeflag, b'g' | b'x' | b'L') {
            if header_size > MAX_TAR_META_BYTES {
                return Err(NodeError::InvalidInput(
                    "tar extended header exceeds 64 KiB safety cap".into(),
                ));
            }
            let sz_usize = usize::try_from(header_size).unwrap_or(0);
            let mut meta_buf = vec![0u8; sz_usize];
            reader
                .read_exact(&mut meta_buf)
                .map_err(|source| NodeError::Io {
                    context: "read tar extended header payload",
                    source,
                })?;
            discard_exact(&mut reader, pad_len(header_size)).map_err(|source| NodeError::Io {
                context: "skip tar extended header padding",
                source,
            })?;
            match typeflag {
                b'x' => {
                    let (p, s) = parse_pax_records(&meta_buf);
                    if p.is_some() {
                        next_pax_path = p;
                    }
                    if s.is_some() {
                        next_pax_size = s;
                    }
                }
                b'L' => {
                    let name = parse_tar_cstr(&meta_buf)?;
                    next_gnu_longname = Some(name);
                }
                _ => {} // `b'g'` global PAX header (e.g. git archive commit comment): safely ignored
            }
            continue;
        }

        let size = next_pax_size.take().unwrap_or(header_size);
        let raw_path = if let Some(p) = next_pax_path.take() {
            let _ = next_gnu_longname.take();
            p
        } else if let Some(p) = next_gnu_longname.take() {
            p
        } else {
            let name = parse_tar_cstr(&header[0..100])?;
            let prefix = parse_tar_cstr(&header[345..500])?;
            if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            }
        };

        let normalized = raw_path.trim_start_matches("./").trim_end_matches('/');
        if normalized.is_empty() && typeflag == b'5' {
            discard_exact(&mut reader, size + pad_len(size)).map_err(|source| NodeError::Io {
                context: "skip root dir tar padding",
                source,
            })?;
            continue;
        }

        // Only regular files (`b'0'` or `\0`) and directories (`b'5'`) are permitted.
        match typeflag {
            b'0' | 0 => {
                validate_relative_path(normalized)?;
                files_extracted = files_extracted.saturating_add(1);
                if files_extracted > max_files {
                    return Err(NodeError::InvalidInput(format!(
                        "bisect archive exceeds maximum file count ({max_files})"
                    )));
                }
                bytes_extracted = bytes_extracted.saturating_add(size);
                if bytes_extracted > max_bytes {
                    return Err(NodeError::InvalidInput(format!(
                        "bisect archive exceeds maximum byte limit ({max_bytes})"
                    )));
                }

                let out_path = dest.join(normalized);
                if let Some(parent) = out_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
                        context: "create parent dir for bisect archive file",
                        source,
                    })?;
                }
                let mut out_file =
                    std::fs::File::create(&out_path).map_err(|source| NodeError::Io {
                        context: "create bisect archive file",
                        source,
                    })?;
                let mut limited = (&mut reader).take(size);
                let copied =
                    io::copy(&mut limited, &mut out_file).map_err(|source| NodeError::Io {
                        context: "extract bisect archive file",
                        source,
                    })?;
                if copied != size {
                    return Err(NodeError::InvalidInput(
                        "truncated file payload in git archive stream".into(),
                    ));
                }
                #[cfg(unix)]
                if mode & 0o111 != 0 {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o755));
                }
                discard_exact(&mut reader, pad_len(size)).map_err(|source| NodeError::Io {
                    context: "skip tar file padding",
                    source,
                })?;
            }
            b'5' => {
                validate_relative_path(normalized)?;
                std::fs::create_dir_all(dest.join(normalized)).map_err(|source| NodeError::Io {
                    context: "create bisect archive directory",
                    source,
                })?;
                discard_exact(&mut reader, size + pad_len(size)).map_err(|source| {
                    NodeError::Io {
                        context: "skip tar dir payload",
                        source,
                    }
                })?;
            }
            b'1' | b'2' => {
                return Err(NodeError::InvalidInput(format!(
                    "refusing symlink or hardlink `{raw_path}` in bisect archive"
                )));
            }
            other => {
                return Err(NodeError::InvalidInput(format!(
                    "refusing unsupported tar entry type `{}` for `{raw_path}` in bisect archive",
                    other as char
                )));
            }
        }
    }

    Ok(())
}

/// Extracts `sha` into an isolated temporary directory using `git archive --format=tar <sha> --`
/// and the bounded pure-Rust tar extractor without mutating `workspace_dir` or `.git/index`.
pub fn materialize_git_archive_to_temp(
    workspace_dir: &Path,
    sha: &str,
) -> Result<TempArchiveDir, NodeError> {
    validate_git_ref(sha).map_err(|e| NodeError::InvalidInput(e.to_string()))?;

    let tmp_path = std::env::temp_dir().join(format!("orbyn-bisect-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_path).map_err(|source| NodeError::Io {
        context: "create temp bisect archive dir",
        source,
    })?;
    let dir_guard = TempArchiveDir {
        path: tmp_path.clone(),
    };

    let mut git_child = Command::new("git")
        .arg("-C")
        .arg(workspace_dir)
        .args(["archive", "--format=tar", sha, "--"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| NodeError::Io {
            context: "spawn git archive",
            source,
        })?;

    let git_stdout = git_child.stdout.take().ok_or_else(|| {
        let _ = git_child.kill();
        let _ = git_child.wait();
        NodeError::InvalidInput("git archive did not provide a stdout pipe".into())
    })?;
    let mut child_guard = ChildKillGuard::new(git_child);

    extract_tar_stream_bounded(
        git_stdout,
        &tmp_path,
        MAX_BISECT_ARCHIVE_FILES,
        MAX_BISECT_ARCHIVE_BYTES,
    )?;

    if let Some(child) = child_guard.take() {
        let output = child.wait_with_output().map_err(|source| NodeError::Io {
            context: "wait on git archive",
            source,
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(NodeError::InvalidInput(format!(
                "git archive failed for `{sha}`: {stderr}"
            )));
        }
    }

    Ok(dir_guard)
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

/// Runs a parallel fleet bisect over `cfg.good_rev..cfg.bad_rev`, offloading all blocking Git and
/// temp-archive filesystem I/O onto Tokio's blocking pool.
pub async fn run_parallel_bisect<F, Fut>(
    workspace_dir: &Path,
    cfg: &BisectRunConfig,
    eval_commit: F,
) -> Result<BisectResult, NodeError>
where
    F: Fn(String, PathBuf) -> Fut + Sync,
    Fut: Future<Output = Result<(Option<i32>, Option<String>), NodeError>>,
{
    run_parallel_bisect_with_progress(workspace_dir, cfg, eval_commit, |_, _| {}).await
}

/// Variant of [`run_parallel_bisect`] invoking `on_round(round_num, tested_so_far)` after each
/// completed probe round (used by MCP to emit progress notifications).
pub async fn run_parallel_bisect_with_progress<F, Fut, P>(
    workspace_dir: &Path,
    cfg: &BisectRunConfig,
    eval_commit: F,
    mut on_round: P,
) -> Result<BisectResult, NodeError>
where
    F: Fn(String, PathBuf) -> Fut + Sync,
    Fut: Future<Output = Result<(Option<i32>, Option<String>), NodeError>>,
    P: FnMut(u32, usize),
{
    if cfg.dry_run {
        let dir = workspace_dir.to_path_buf();
        let cfg_clone = cfg.clone();
        return tokio::task::spawn_blocking(move || plan_bisect_dry_run(&dir, &cfg_clone))
            .await
            .map_err(|e| NodeError::InvalidInput(format!("bisect dry-run task failed: {e}")))?;
    }

    let dir_for_rev = workspace_dir.to_path_buf();
    let good_rev = cfg.good_rev.clone();
    let bad_rev = cfg.bad_rev.clone();
    let first_parent = cfg.first_parent;
    let commits = tokio::task::spawn_blocking(move || {
        discover_commit_range(&dir_for_rev, &good_rev, &bad_rev, first_parent)
    })
    .await
    .map_err(|e| NodeError::InvalidInput(format!("git rev-list task failed: {e}")))??;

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
            let repo_dir = workspace_dir.to_path_buf();
            async move {
                let sha_for_archive = sha.clone();
                let archive = match tokio::task::spawn_blocking(move || {
                    materialize_git_archive_to_temp(&repo_dir, &sha_for_archive)
                })
                .await
                {
                    Ok(Ok(dir)) => dir,
                    _ => {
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

                // Offload recursive temp-dir deletion to blocking pool.
                let _ = tokio::task::spawn_blocking(move || drop(archive)).await;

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
        on_round(planner.rounds(), planner.tested().len());
    }

    let subject = match planner.state() {
        BisectState::Found { first_bad } => {
            let repo_dir = workspace_dir.to_path_buf();
            let sha = first_bad.clone();
            tokio::task::spawn_blocking(move || commit_subject(&repo_dir, &sha))
                .await
                .ok()
                .flatten()
        }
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

    fn make_tar_entry(name: &str, typeflag: u8, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        hdr[100..107].copy_from_slice(b"0000644");
        let size_oct = format!("{:011o}", payload.len());
        hdr[124..135].copy_from_slice(size_oct.as_bytes());
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");

        let mut out = Vec::new();
        out.extend_from_slice(&hdr);
        out.extend_from_slice(payload);
        let rem = payload.len() % 512;
        if rem != 0 {
            out.extend_from_slice(&vec![0u8; 512 - rem]);
        }
        out
    }

    #[test]
    fn pure_rust_tar_extractor_rejects_traversal_symlinks_and_caps() {
        let dest = std::env::temp_dir().join(format!("orbyn-tar-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dest).expect("mkdir");

        // 1. Path traversal rejected.
        let mut traversal = make_tar_entry("../escape.txt", b'0', b"evil");
        traversal.extend_from_slice(&[0u8; 1024]);
        assert!(extract_tar_stream_bounded(traversal.as_slice(), &dest, 100, 1024 * 1024).is_err());

        // 2. Symlink rejected.
        let mut symlink = make_tar_entry("link.txt", b'2', b"");
        symlink.extend_from_slice(&[0u8; 1024]);
        assert!(extract_tar_stream_bounded(symlink.as_slice(), &dest, 100, 1024 * 1024).is_err());

        // 3. File count cap enforced.
        let mut two_files = make_tar_entry("a.txt", b'0', b"1");
        two_files.extend_from_slice(&make_tar_entry("b.txt", b'0', b"2"));
        two_files.extend_from_slice(&[0u8; 1024]);
        assert!(extract_tar_stream_bounded(two_files.as_slice(), &dest, 1, 1024).is_err());

        // 4. Byte cap enforced.
        let mut big = make_tar_entry("big.bin", b'0', &[0x41u8; 64]);
        big.extend_from_slice(&[0u8; 1024]);
        assert!(extract_tar_stream_bounded(big.as_slice(), &dest, 100, 32).is_err());

        let _ = std::fs::remove_dir_all(&dest);
    }

    #[test]
    fn classify_bisect_job_outcome_never_blames_infra_failure_as_bad() {
        let mut status = JobStatusResponse {
            state: JobState::TimedOut,
            ..JobStatusResponse::default()
        };
        assert_eq!(classify_bisect_job_outcome(&status), None);

        status.state = JobState::Cancelled;
        assert_eq!(classify_bisect_job_outcome(&status), None);

        status.state = JobState::Failed;
        assert_eq!(classify_bisect_job_outcome(&status), None);

        status.state = JobState::Completed;
        assert_eq!(classify_bisect_job_outcome(&status), Some(0));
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

        // Reject option/range injection in good/bad revs.
        assert!(discover_commit_range(&dir, "--exec=evil", &bad_sha, false).is_err());
        assert!(discover_commit_range(&dir, &good_sha, "--all", false).is_err());
        assert!(discover_commit_range(&dir, "HEAD..main", &bad_sha, false).is_err());
        assert!(discover_commit_range(&dir, "HEAD@{1}", &bad_sha, false).is_err());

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
