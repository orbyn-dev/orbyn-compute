//! Git change discovery and affected-test workspace scanning/planning (`orbyn-compute test --affected`).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

use compute_contracts::{
    AffectedTarget, AffectedTestsResult, FailurePolicy, JobKind, JobPriority, JobSpec, RetryPolicy,
    SandboxKind, ShardConstraints, ShardSpec,
};
use compute_core::affected::{
    AffectedPlanOptions, AffectedWorkspaceInventory, CargoWorkspaceCrate, PytestProject,
    VitestProject, plan_affected_tests, validate_git_ref,
};
use compute_core::workflows::{TestFramework, package_json_uses_vitest, parse_cargo_toml_summary};

use crate::error::NodeError;
use crate::worker::EncryptedShardCommand;

const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "__pycache__",
    ".orbyn",
    ".orbyn-deps",
    "dist",
    "build",
];

/// Configuration for `orbyn-compute test --affected` and MCP `compute_affected_tests`.
#[derive(Clone, Debug)]
pub struct AffectedRunConfig {
    pub base_ref: String,
    pub runner_filter: Option<String>,
    pub features: Vec<String>,
    pub include_clippy: bool,
    pub image: Option<String>,
    pub priority: JobPriority,
    pub dry_run: bool,
    pub no_cache: bool,
    pub timeout_secs: Option<u64>,
}

impl Default for AffectedRunConfig {
    fn default() -> Self {
        Self {
            base_ref: "origin/main".into(),
            runner_filter: None,
            features: Vec::new(),
            include_clippy: false,
            image: None,
            priority: JobPriority::Interactive,
            dry_run: false,
            no_cache: false,
            timeout_secs: None,
        }
    }
}

fn run_git_lines(workspace_dir: &Path, args: &[&str]) -> Result<Vec<String>, NodeError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_dir)
        .args(args)
        .output()
        .map_err(|source| NodeError::Io {
            context: "spawn git",
            source,
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(NodeError::InvalidInput(format!(
            "git {} failed: {}",
            args.join(" "),
            stderr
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

/// Discovers changed files relative to `base_ref` (`git diff --name-only <base_ref>...HEAD`)
/// plus staged, unstaged, and untracked files in `workspace_dir`.
pub fn discover_changed_files(
    workspace_dir: &Path,
    base_ref: &str,
) -> Result<Vec<String>, NodeError> {
    validate_git_ref(base_ref).map_err(|e| NodeError::InvalidInput(e.to_string()))?;

    let mut changed = BTreeSet::new();
    let triple_dot = format!("{base_ref}...HEAD");
    match run_git_lines(
        workspace_dir,
        &["diff", "--name-only", "--relative", &triple_dot, "--"],
    ) {
        Ok(lines) => changed.extend(lines),
        Err(first_err) => {
            // Fall back to two-ref diff when histories have no merge-base (e.g. shallow clone).
            match run_git_lines(
                workspace_dir,
                &["diff", "--name-only", "--relative", base_ref, "HEAD", "--"],
            ) {
                Ok(lines) => changed.extend(lines),
                Err(_) => return Err(first_err),
            }
        }
    }

    // Include local unstaged, staged, and untracked files so dirty working trees are tested too.
    if let Ok(lines) = run_git_lines(workspace_dir, &["diff", "--name-only", "--relative", "--"]) {
        changed.extend(lines);
    }
    if let Ok(lines) = run_git_lines(
        workspace_dir,
        &["diff", "--name-only", "--relative", "--cached", "--"],
    ) {
        changed.extend(lines);
    }
    if let Ok(lines) = run_git_lines(
        workspace_dir,
        &["ls-files", "--others", "--exclude-standard"],
    ) {
        changed.extend(lines);
    }

    Ok(changed.into_iter().collect())
}

fn rel_posix(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() { ".".to_owned() } else { s }
}

fn walk_affected_inventory(
    root: &Path,
    dir: &Path,
    inv: &mut AffectedWorkspaceInventory,
) -> Result<(), NodeError> {
    let cargo_toml = dir.join("Cargo.toml");
    if cargo_toml.is_file()
        && let Ok(contents) = std::fs::read_to_string(&cargo_toml)
    {
        if dir == root {
            inv.has_root_cargo_toml = true;
        }
        let (pkg_name, _members) = parse_cargo_toml_summary(&contents);
        if let Some(name) = pkg_name {
            let dir_rel = rel_posix(root, dir);
            let manifest_path = if dir_rel == "." {
                "Cargo.toml".to_owned()
            } else {
                format!("{dir_rel}/Cargo.toml")
            };
            let is_binary = dir.join("src/main.rs").is_file() || contents.contains("[[bin]]");
            let is_lib = dir.join("src/lib.rs").is_file() || contents.contains("[lib]");
            inv.cargo_crates.push(CargoWorkspaceCrate {
                name,
                dir: dir_rel,
                manifest_path,
                is_binary,
                is_lib,
            });
        }
    }

    let pkg_json = dir.join("package.json");
    if pkg_json.is_file()
        && let Ok(contents) = std::fs::read_to_string(&pkg_json)
        && package_json_uses_vitest(&contents)
    {
        let dir_rel = rel_posix(root, dir);
        let package_json_path = if dir_rel == "." {
            "package.json".to_owned()
        } else {
            format!("{dir_rel}/package.json")
        };
        let name = if dir_rel == "." {
            "root-vitest".to_owned()
        } else {
            dir.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vitest")
                .to_owned()
        };
        inv.vitest_projects.push(VitestProject {
            name,
            dir: dir_rel,
            package_json_path,
            has_tsc: dir.join("tsconfig.json").is_file(),
        });
    }

    let has_pytest = dir.join("pytest.ini").is_file()
        || (dir.join("pyproject.toml").is_file()
            && std::fs::read_to_string(dir.join("pyproject.toml"))
                .map(|c| c.contains("pytest"))
                .unwrap_or(false));
    if has_pytest {
        let dir_rel = rel_posix(root, dir);
        let name = if dir_rel == "." {
            "root-pytest".to_owned()
        } else {
            dir.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("pytest")
                .to_owned()
        };
        inv.pytest_projects
            .push(PytestProject { name, dir: dir_rel });
    }

    let entries = std::fs::read_dir(dir).map_err(|source| NodeError::Io {
        context: "read directory during affected workspace scan",
        source,
    })?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.is_dir()
            && !meta.file_type().is_symlink()
        {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !SKIPPED_DIRS.contains(&name_str.as_ref()) {
                subdirs.push(path);
            }
        }
    }
    subdirs.sort();
    for sub in subdirs {
        walk_affected_inventory(root, &sub, inv)?;
    }
    Ok(())
}

/// Scans `workspace_dir` for Cargo crates, Vitest projects, and Pytest projects.
pub fn scan_affected_workspace(
    workspace_dir: &Path,
) -> Result<AffectedWorkspaceInventory, NodeError> {
    let mut inv = AffectedWorkspaceInventory::default();
    walk_affected_inventory(workspace_dir, workspace_dir, &mut inv)?;
    Ok(inv)
}

/// Discovers changed files vs `cfg.base_ref`, scans `workspace_dir`, and computes the
/// [`AffectedTestsResult`] plan (suitable for `--dry-run` or job submission).
pub fn plan_affected_tests_for_workspace(
    workspace_dir: &Path,
    cfg: &AffectedRunConfig,
) -> Result<AffectedTestsResult, NodeError> {
    let changed_files = discover_changed_files(workspace_dir, &cfg.base_ref)?;
    let inventory = scan_affected_workspace(workspace_dir)?;
    let plan = plan_affected_tests(
        &changed_files,
        &inventory,
        &AffectedPlanOptions {
            runner_filter: cfg.runner_filter.clone(),
            features: cfg.features.clone(),
            include_clippy: cfg.include_clippy,
        },
    )
    .map_err(|e| NodeError::InvalidInput(e.to_string()))?;

    let status = if plan.affected_targets.is_empty() {
        "no_affected_targets"
    } else if cfg.dry_run {
        "dry_run"
    } else {
        "planned"
    };

    Ok(AffectedTestsResult {
        base_ref: cfg.base_ref.clone(),
        changed_files,
        affected_targets: plan.affected_targets,
        fallback_full_suite: plan.fallback_full_suite,
        job_id: None,
        status: status.to_owned(),
    })
}

/// Returns the default container image for an [`AffectedTarget`]'s runner.
pub fn default_image_for_runner(runner: &str) -> &'static str {
    match runner {
        "cargo" => TestFramework::Cargo.default_image(),
        "vitest" | "tsc" => TestFramework::Vitest.default_image(),
        "pytest" => TestFramework::Pytest.default_image(),
        _ => TestFramework::Cargo.default_image(),
    }
}

/// Builds a fan-out [`JobSpec`] and encrypted shard commands for `targets`.
pub fn build_affected_job_spec(
    job_id: String,
    account_id: String,
    submitter_device_id: String,
    targets: &[AffectedTarget],
    cfg: &AffectedRunConfig,
) -> (JobSpec, HashMap<String, EncryptedShardCommand>) {
    let mut shards = Vec::with_capacity(targets.len());
    let mut cmds = HashMap::with_capacity(targets.len());

    for (idx, target) in targets.iter().enumerate() {
        let shard_id = format!("affected-{idx}");
        let image = cfg
            .image
            .clone()
            .unwrap_or_else(|| default_image_for_runner(&target.runner).to_owned());
        shards.push(ShardSpec {
            shard_id: shard_id.clone(),
            shard_index: u32::try_from(idx).unwrap_or(u32::MAX),
            constraints: ShardConstraints {
                sandbox: SandboxKind::Container,
                timeout_secs: cfg.timeout_secs,
                ..ShardConstraints::default()
            },
            estimated_ms: 15_000,
            max_attempts: 2,
            use_action_cache: !cfg.no_cache,
            ..ShardSpec::default()
        });
        cmds.insert(
            shard_id,
            EncryptedShardCommand {
                image: Some(image),
                command: target.command.clone(),
                env: Vec::new(),
                ..EncryptedShardCommand::default()
            },
        );
    }

    let job = JobSpec {
        job_id,
        account_id,
        submitter_device_id,
        kind: if shards.len() > 1 {
            JobKind::Fanout
        } else {
            JobKind::Single
        },
        priority: cfg.priority,
        retry_policy: RetryPolicy::Idempotent,
        failure_policy: FailurePolicy::ContinueOnError,
        queue_timeout_secs: 60,
        shards,
        ..JobSpec::default()
    };

    (job, cmds)
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed");
    }

    #[test]
    fn discover_changed_files_and_reject_ref_injection_in_temp_git_repo() {
        let dir = std::env::temp_dir().join(format!("orbyn-affected-git-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("crates/alpha/src")).expect("mkdir");
        std::fs::write(
            dir.join("crates/alpha/Cargo.toml"),
            "[package]\nname = \"alpha\"\nversion = \"0.1.0\"\n",
        )
        .expect("write cargo");
        std::fs::write(dir.join("crates/alpha/src/lib.rs"), "pub fn a() {}\n").expect("write lib");

        git(&dir, &["init", "-b", "main"]);
        git(&dir, &["config", "user.email", "test@orbyn.dev"]);
        git(&dir, &["config", "user.name", "Test"]);
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-m", "initial"]);

        // Create feature branch and edit alpha/src/lib.rs.
        git(&dir, &["checkout", "-b", "feat/demo"]);
        std::fs::write(
            dir.join("crates/alpha/src/lib.rs"),
            "pub fn a() -> i32 { 1 }\n",
        )
        .expect("edit lib");
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-m", "change alpha"]);

        let changed = discover_changed_files(&dir, "main").expect("discover changed");
        assert_eq!(changed, vec!["crates/alpha/src/lib.rs".to_owned()]);

        let res = plan_affected_tests_for_workspace(
            &dir,
            &AffectedRunConfig {
                base_ref: "main".into(),
                dry_run: true,
                ..AffectedRunConfig::default()
            },
        )
        .expect("plan affected");
        assert_eq!(res.status, "dry_run");
        assert!(!res.fallback_full_suite);
        assert_eq!(res.affected_targets.len(), 1);
        assert_eq!(res.affected_targets[0].target, "alpha");
        assert_eq!(
            res.affected_targets[0].manifest_path.as_deref(),
            Some("crates/alpha/Cargo.toml")
        );

        // Reject option injection in base_ref.
        let err = discover_changed_files(&dir, "--exec=evil").expect_err("reject ref injection");
        assert!(matches!(err, NodeError::InvalidInput(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
