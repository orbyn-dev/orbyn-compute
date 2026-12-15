//! Git change discovery and affected-test workspace scanning/planning (`orbyn-compute test --affected`).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::process::Command;

use compute_contracts::{
    AffectedTarget, AffectedTestsResult, CacheEcosystem, CacheMountPolicy, FailurePolicy, JobKind,
    JobPriority, JobSpec, RetryPolicy, SandboxKind, ShardConstraints, ShardSpec,
};
use compute_core::affected::{
    AffectedPlanOptions, AffectedWorkspaceInventory, CargoWorkspaceCrate, GoModule,
    PlaywrightProject, PytestProject, VitestProject, plan_affected_tests, validate_git_ref,
};
use compute_core::cache_policy::{
    build_cache_policy, detect_cache_ecosystems_from_command, normalize_scope_key,
};
use compute_core::workflows::{
    JsPackageManager, PythonRunner, TestFramework, package_json_uses_playwright,
    package_json_uses_vitest,
};

use crate::error::NodeError;
use crate::platform::current_os;
use crate::warm_cache::find_tool_in_path;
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

const PLAYWRIGHT_CONFIG_FILES: &[&str] = &[
    "playwright.config.ts",
    "playwright.config.mts",
    "playwright.config.js",
    "playwright.config.mjs",
    "playwright.config.cts",
    "playwright.config.cjs",
];

const VITEST_CONFIG_FILES: &[&str] = &[
    "vitest.config.ts",
    "vitest.config.mts",
    "vitest.config.js",
    "vitest.config.mjs",
];

const ESLINT_CONFIG_FILES: &[&str] = &[
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.cjs",
    "eslint.config.ts",
    "eslint.config.mts",
    "eslint.config.cts",
    ".eslintrc",
    ".eslintrc.js",
    ".eslintrc.cjs",
    ".eslintrc.json",
    ".eslintrc.yaml",
    ".eslintrc.yml",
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

/// Additional polyglot & sharding options for [`plan_affected_tests_for_workspace_with_options`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AffectedRunExtendedOptions {
    pub use_nextest: bool,
    pub nextest_available: Option<bool>,
    pub check_only: bool,
    pub shards: Option<u32>,
    pub js_package_manager: Option<JsPackageManager>,
    pub python_runner: Option<PythonRunner>,
}

/// Probes whether `cargo-nextest` is available on `PATH` or in `$CARGO_HOME/bin` / `~/.cargo/bin`.
pub fn detect_cargo_nextest_available() -> bool {
    let target_os = current_os();
    let bin_name = if target_os == "windows" {
        "cargo-nextest.exe"
    } else {
        "cargo-nextest"
    };
    if find_tool_in_path(
        "cargo-nextest",
        std::env::var_os("PATH").as_deref(),
        target_os,
    )
    .is_some()
    {
        return true;
    }
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME")
        && Path::new(&cargo_home).join("bin").join(bin_name).is_file()
    {
        return true;
    }
    if let Some(home) = dirs::home_dir()
        && home.join(".cargo").join("bin").join(bin_name).is_file()
    {
        return true;
    }
    false
}

pub(crate) fn find_playwright_config(dir: &Path) -> Option<&'static str> {
    PLAYWRIGHT_CONFIG_FILES
        .iter()
        .copied()
        .find(|cfg| dir.join(cfg).is_file())
}

pub(crate) fn dir_has_vitest_config(dir: &Path) -> bool {
    VITEST_CONFIG_FILES
        .iter()
        .any(|cfg| dir.join(cfg).is_file())
}

pub(crate) fn dir_has_eslint_config(dir: &Path) -> bool {
    ESLINT_CONFIG_FILES
        .iter()
        .any(|cfg| dir.join(cfg).is_file())
}

pub(crate) fn dir_has_tsgo(root: &Path, dir: &Path, pkg_json_contents: Option<&str>) -> bool {
    let bin_in_dir = dir.join("node_modules/.bin/tsgo").is_file()
        || dir.join("node_modules/.bin/tsgo.cmd").is_file();
    if bin_in_dir {
        return true;
    }
    let has_tsconfig = dir.join("tsconfig.json").is_file();
    if has_tsconfig
        && (root.join("node_modules/.bin/tsgo").is_file()
            || root.join("node_modules/.bin/tsgo.cmd").is_file())
    {
        return true;
    }
    if let Some(contents) = pkg_json_contents {
        let lower = contents.to_ascii_lowercase();
        if lower.contains("\"@typescript/native-preview\"") || lower.contains("\"tsgo\"") {
            return true;
        }
    }
    false
}

pub(crate) fn detect_python_runner(root: &Path, seen_uv_lock: bool) -> PythonRunner {
    if seen_uv_lock || root.join("uv.lock").is_file() {
        PythonRunner::Uv
    } else if root.join(".venv").is_dir() {
        PythonRunner::Venv
    } else {
        PythonRunner::System
    }
}

pub(crate) fn parse_go_module_name(contents: &str) -> Option<String> {
    for raw in contents.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if let Some(rest) = line.strip_prefix("module ") {
            let name = rest.trim().trim_matches('"');
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
    }
    None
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

fn dir_label(dir: &Path, dir_rel: &str, root_default: &str, sub_default: &str) -> String {
    if dir_rel == "." {
        root_default.to_owned()
    } else {
        dir.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(sub_default)
            .to_owned()
    }
}

fn walk_affected_inventory(
    root: &Path,
    dir: &Path,
    inv: &mut AffectedWorkspaceInventory,
    lockfiles: &mut Vec<String>,
    seen_uv_lock: &mut bool,
) -> Result<(), NodeError> {
    let dir_rel = rel_posix(root, dir);

    for lock in [
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lock",
        "bun.lockb",
        "package-lock.json",
    ] {
        if dir.join(lock).is_file() {
            let rel = if dir_rel == "." {
                lock.to_owned()
            } else {
                format!("{dir_rel}/{lock}")
            };
            lockfiles.push(rel);
        }
    }
    if dir.join("uv.lock").is_file() {
        *seen_uv_lock = true;
    }

    let cargo_toml = dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        let contents = std::fs::read_to_string(&cargo_toml).map_err(|source| NodeError::Io {
            context: "read Cargo manifest for affected planning",
            source,
        })?;
        if dir == root {
            inv.has_root_cargo_toml = true;
        }
        let parsed = contents
            .parse::<toml::Value>()
            .map_err(|_| NodeError::InvalidInput(format!("invalid Cargo manifest in {dir_rel}")))?;
        let pkg_name = parsed
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        if let Some(name) = pkg_name {
            let manifest_path = if dir_rel == "." {
                "Cargo.toml".to_owned()
            } else {
                format!("{dir_rel}/Cargo.toml")
            };
            let is_binary = dir.join("src/main.rs").is_file() || contents.contains("[[bin]]");
            let is_lib = dir.join("src/lib.rs").is_file() || contents.contains("[lib]");
            inv.cargo_crates.push(CargoWorkspaceCrate {
                name,
                dir: dir_rel.clone(),
                manifest_path,
                is_binary,
                is_lib,
            });
        }
    }

    let pkg_json = dir.join("package.json");
    let pkg_contents = if pkg_json.is_file() {
        std::fs::read_to_string(&pkg_json).ok()
    } else {
        None
    };

    let has_tsgo = dir_has_tsgo(root, dir, pkg_contents.as_deref());
    let has_eslint = dir_has_eslint_config(dir);
    if dir == root {
        inv.has_root_tsgo = has_tsgo;
        inv.has_root_eslint = has_eslint;
    }

    let uses_vitest = pkg_contents
        .as_deref()
        .is_some_and(package_json_uses_vitest)
        || dir_has_vitest_config(dir);
    if uses_vitest {
        let package_json_path = if dir_rel == "." {
            "package.json".to_owned()
        } else {
            format!("{dir_rel}/package.json")
        };
        let name = dir_label(dir, &dir_rel, "root-vitest", "vitest");
        inv.vitest_projects.push(VitestProject {
            name,
            dir: dir_rel.clone(),
            package_json_path,
            has_tsc: dir.join("tsconfig.json").is_file(),
            has_tsgo,
            has_eslint,
        });
    }

    let playwright_cfg = find_playwright_config(dir);
    let uses_playwright = playwright_cfg.is_some()
        || pkg_contents
            .as_deref()
            .is_some_and(package_json_uses_playwright);
    if uses_playwright {
        let config_path = match playwright_cfg {
            Some(cfg) if dir_rel == "." => cfg.to_owned(),
            Some(cfg) => format!("{dir_rel}/{cfg}"),
            None => String::new(),
        };
        let name = dir_label(dir, &dir_rel, "root-playwright", "playwright");
        inv.playwright_projects.push(PlaywrightProject {
            name,
            dir: dir_rel.clone(),
            config_path,
        });
    }

    let has_pytest = dir.join("pytest.ini").is_file()
        || (dir.join("pyproject.toml").is_file()
            && std::fs::read_to_string(dir.join("pyproject.toml"))
                .map(|c| c.contains("pytest"))
                .unwrap_or(false));
    if has_pytest {
        let name = dir_label(dir, &dir_rel, "root-pytest", "pytest");
        inv.pytest_projects.push(PytestProject {
            name,
            dir: dir_rel.clone(),
        });
    }

    let go_mod = dir.join("go.mod");
    if go_mod.is_file() {
        let go_mod_path = if dir_rel == "." {
            "go.mod".to_owned()
        } else {
            format!("{dir_rel}/go.mod")
        };
        let parsed_name = std::fs::read_to_string(&go_mod)
            .ok()
            .and_then(|c| parse_go_module_name(&c));
        let name = parsed_name.unwrap_or_else(|| dir_label(dir, &dir_rel, "root-go", "go"));
        inv.go_modules.push(GoModule {
            name,
            dir: dir_rel.clone(),
            go_mod_path,
        });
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
        walk_affected_inventory(root, &sub, inv, lockfiles, seen_uv_lock)?;
    }
    Ok(())
}

/// Scans `workspace_dir` for Cargo crates, Vitest/tsc/tsgo/ESLint projects, Playwright projects,
/// Pytest projects, Go modules, JS package manager, and Python runner.
pub fn scan_affected_workspace(
    workspace_dir: &Path,
) -> Result<AffectedWorkspaceInventory, NodeError> {
    let mut inv = AffectedWorkspaceInventory::default();
    let mut lockfiles = Vec::new();
    let mut seen_uv_lock = false;
    walk_affected_inventory(
        workspace_dir,
        workspace_dir,
        &mut inv,
        &mut lockfiles,
        &mut seen_uv_lock,
    )?;
    inv.cargo_dependents = cargo_graph::reverse_edges(workspace_dir, &inv);
    inv.js_package_manager = JsPackageManager::from_lockfiles(&lockfiles);
    inv.python_runner = detect_python_runner(workspace_dir, seen_uv_lock);
    Ok(inv)
}

/// Discovers changed files vs `cfg.base_ref`, scans `workspace_dir`, and computes the
/// [`AffectedTestsResult`] plan (suitable for `--dry-run` or job submission).
pub fn plan_affected_tests_for_workspace(
    workspace_dir: &Path,
    cfg: &AffectedRunConfig,
) -> Result<AffectedTestsResult, NodeError> {
    plan_affected_tests_for_workspace_with_options(
        workspace_dir,
        cfg,
        &AffectedRunExtendedOptions::default(),
    )
}

/// Extended variant of [`plan_affected_tests_for_workspace`] supporting `cargo-nextest`,
/// `--check`, `--shards`, JS package manager override, and Python runner override.
pub fn plan_affected_tests_for_workspace_with_options(
    workspace_dir: &Path,
    cfg: &AffectedRunConfig,
    opts: &AffectedRunExtendedOptions,
) -> Result<AffectedTestsResult, NodeError> {
    let changed_files = discover_changed_files(workspace_dir, &cfg.base_ref)?;
    let inventory = scan_affected_workspace(workspace_dir)?;

    let nextest_available = opts
        .nextest_available
        .unwrap_or_else(detect_cargo_nextest_available);
    let mut runner_filter = cfg.runner_filter.clone();
    let use_nextest = if opts.check_only {
        false
    } else if opts.use_nextest {
        nextest_available
    } else if runner_filter
        .as_deref()
        .is_some_and(|f| f.trim().eq_ignore_ascii_case("cargo-nextest"))
    {
        if !nextest_available {
            runner_filter = Some("cargo".to_owned());
        }
        nextest_available
    } else {
        false
    };

    let plan = plan_affected_tests(
        &changed_files,
        &inventory,
        &AffectedPlanOptions {
            runner_filter,
            features: cfg.features.clone(),
            include_clippy: cfg.include_clippy,
            use_nextest,
            check_only: opts.check_only,
            js_package_manager: opts.js_package_manager,
            python_runner: opts.python_runner,
            shards: opts.shards,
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
        "cargo-nextest" => TestFramework::CargoNextest.default_image(),
        "vitest" | "tsc" | "tsgo" | "eslint" => TestFramework::Vitest.default_image(),
        "playwright" => TestFramework::Playwright.default_image(),
        "pytest" => TestFramework::Pytest.default_image(),
        "go" | "go-test" => TestFramework::GoTest.default_image(),
        _ => TestFramework::Cargo.default_image(),
    }
}

fn cache_ecosystems_for_target(target: &AffectedTarget) -> Vec<CacheEcosystem> {
    let mut ecos = detect_cache_ecosystems_from_command(&target.command);
    if ecos.is_empty() {
        match target.runner.as_str() {
            "cargo" | "cargo-nextest" => ecos.push(CacheEcosystem::Rust),
            "vitest" | "tsc" | "tsgo" | "eslint" | "playwright" => ecos.push(CacheEcosystem::Node),
            "pytest" => ecos.push(CacheEcosystem::Python),
            "go" | "go-test" => ecos.push(CacheEcosystem::Go),
            _ => {}
        }
    }
    ecos
}

fn build_target_cache_policy(target: &AffectedTarget, scope_key: &str) -> Option<CacheMountPolicy> {
    let ecos = cache_ecosystems_for_target(target);
    if ecos.is_empty() {
        return None;
    }
    build_cache_policy(&ecos, Some(scope_key), None, false, None).ok()
}

// Keep timing history across source edits and changes to the set of affected targets.
// Unlike an action key, this digest must never authorize reuse of a result.
fn duration_key(scope: &str, target: &AffectedTarget, image: &str) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("orbyn/affected-duration/v1");
    serde_json::to_writer(&mut hasher, &(scope, target, image))
        .expect("string and integer target fields serialize into an infallible hasher");
    hasher.finalize().to_hex().to_string()
}

/// Builds a fan-out [`JobSpec`] and encrypted shard commands for `targets`.
pub fn build_affected_job_spec(
    job_id: String,
    account_id: String,
    submitter_device_id: String,
    targets: &[AffectedTarget],
    cfg: &AffectedRunConfig,
) -> (JobSpec, HashMap<String, EncryptedShardCommand>) {
    build_affected_job_spec_with_scope(job_id, account_id, submitter_device_id, targets, cfg, None)
}

/// Variant of [`build_affected_job_spec`] accepting an explicit repository/project `scope_key`
/// for E2E-encrypted warm cache policies.
pub fn build_affected_job_spec_with_scope(
    job_id: String,
    account_id: String,
    submitter_device_id: String,
    targets: &[AffectedTarget],
    cfg: &AffectedRunConfig,
    scope_key: Option<&str>,
) -> (JobSpec, HashMap<String, EncryptedShardCommand>) {
    let mut shards = Vec::with_capacity(targets.len());
    let mut cmds = HashMap::with_capacity(targets.len());
    let normalized_scope = normalize_scope_key(
        scope_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                if account_id.trim().is_empty() {
                    "default"
                } else {
                    account_id.trim()
                }
            }),
    );

    for (idx, target) in targets.iter().enumerate() {
        let shard_id = format!("affected-{idx}");
        let image = cfg
            .image
            .clone()
            .unwrap_or_else(|| default_image_for_runner(&target.runner).to_owned());
        let cache_policy = if cfg.no_cache {
            None
        } else {
            build_target_cache_policy(target, &normalized_scope)
        };
        shards.push(ShardSpec {
            shard_id: shard_id.clone(),
            shard_index: u32::try_from(idx).unwrap_or(u32::MAX),
            constraints: ShardConstraints {
                sandbox: SandboxKind::Container,
                timeout_secs: cfg.timeout_secs,
                ..ShardConstraints::default()
            },
            shard_key_hash: duration_key(&normalized_scope, target, &image),
            estimated_ms: 0, // Ask the Hub for the account's recorded duration.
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
                sparse_paths: Vec::new(),
                cache_policy,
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

    #[test]
    fn affected_duration_keys_follow_the_work_across_submissions() {
        let target = AffectedTarget {
            runner: "cargo-nextest".into(),
            target: "alpha".into(),
            command: vec!["cargo".into(), "nextest".into(), "run".into()],
            shard_index: Some(0),
            shard_count: Some(2),
            ..AffectedTarget::default()
        };
        let plan = |scope: &str, targets: &[AffectedTarget], cfg: &AffectedRunConfig| {
            build_affected_job_spec_with_scope(
                Uuid::new_v4().to_string(),
                String::new(),
                String::new(),
                targets,
                cfg,
                Some(scope),
            )
            .0
            .shards
        };
        let cfg = AffectedRunConfig::default();
        let shards = plan("project", std::slice::from_ref(&target), &cfg);
        let key = &shards[0].shard_key_hash;
        assert!(blake3::Hash::from_hex(key).is_ok());
        assert_eq!(shards[0].estimated_ms, 0);

        let mut other = target.clone();
        other.shard_index = Some(1);
        let reordered = plan("project", &[other, target.clone()], &cfg);
        assert_eq!(key, &reordered[1].shard_key_hash);
        assert_ne!(key, &reordered[0].shard_key_hash);

        let mut filtered = target.clone();
        filtered.command.push("some_test".into());
        let custom = AffectedRunConfig {
            image: Some("custom:1".into()),
            ..cfg.clone()
        };
        for different in [
            plan("elsewhere", std::slice::from_ref(&target), &cfg),
            plan("project", &[filtered], &cfg),
            plan("project", &[target], &custom),
        ] {
            assert_ne!(key, &different[0].shard_key_hash);
        }
    }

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

        let (_job, cmds) = build_affected_job_spec_with_scope(
            "job-1".into(),
            "acct-1".into(),
            "dev-1".into(),
            &res.affected_targets,
            &AffectedRunConfig::default(),
            Some("orbyn/alpha"),
        );
        let cmd = cmds.get("affected-0").expect("affected-0 cmd");
        let pol = cmd.cache_policy.as_ref().expect("cache policy attached");
        assert!(pol.enabled);
        assert_eq!(pol.scope_key.as_deref(), Some("orbyn-alpha"));
        assert!(
            pol.mounts
                .iter()
                .any(|m| m.ecosystem == CacheEcosystem::Rust)
        );

        // Reject option injection in base_ref.
        let err = discover_changed_files(&dir, "--exec=evil").expect_err("reject ref injection");
        assert!(matches!(err, NodeError::InvalidInput(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_affected_workspace_discovers_polyglot_toolchains() {
        let dir = std::env::temp_dir().join(format!("orbyn-polyglot-scan-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("web/node_modules/.bin")).expect("mkdir web");
        std::fs::create_dir_all(dir.join("e2e")).expect("mkdir e2e");
        std::fs::create_dir_all(dir.join("services/api")).expect("mkdir go");
        std::fs::create_dir_all(dir.join("py")).expect("mkdir py");

        std::fs::write(dir.join("pnpm-lock.yaml"), "lockfileVersion: '9.0'\n").expect("pnpm");
        std::fs::write(dir.join("uv.lock"), "version = 1\n").expect("uv");
        std::fs::write(
            dir.join("web/package.json"),
            r#"{"devDependencies":{"vitest":"^3.0.0","@typescript/native-preview":"^7.0.0"}}"#,
        )
        .expect("web pkg");
        std::fs::write(dir.join("web/tsconfig.json"), "{}").expect("tsconfig");
        std::fs::write(dir.join("web/eslint.config.mjs"), "export default [];").expect("eslint");
        std::fs::write(dir.join("web/node_modules/.bin/tsgo"), "#!/bin/sh\n").expect("tsgo");

        std::fs::write(dir.join("e2e/playwright.config.ts"), "export default {};").expect("pw cfg");
        std::fs::write(dir.join("py/pytest.ini"), "[pytest]\n").expect("pytest");
        std::fs::write(
            dir.join("services/api/go.mod"),
            "module github.com/orbyn/api\n\ngo 1.24\n",
        )
        .expect("go.mod");

        let inv = scan_affected_workspace(&dir).expect("scan workspace");
        assert_eq!(inv.js_package_manager, JsPackageManager::Pnpm);
        assert_eq!(inv.python_runner, PythonRunner::Uv);
        assert_eq!(inv.vitest_projects.len(), 1);
        assert!(inv.vitest_projects[0].has_tsc);
        assert!(inv.vitest_projects[0].has_tsgo);
        assert!(inv.vitest_projects[0].has_eslint);
        assert_eq!(inv.playwright_projects.len(), 1);
        assert_eq!(
            inv.playwright_projects[0].config_path,
            "e2e/playwright.config.ts"
        );
        assert_eq!(inv.pytest_projects.len(), 1);
        assert_eq!(inv.go_modules.len(), 1);
        assert_eq!(inv.go_modules[0].name, "github.com/orbyn/api");
        assert_eq!(inv.go_modules[0].go_mod_path, "services/api/go.mod");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod cargo_graph;
