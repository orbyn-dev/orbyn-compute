//! Pure affected-test planner supporting mixed toolchains
//! (Cargo / CargoNextest, Vitest / TypeScript / ESLint, Playwright, Pytest, Go).
//!
//! Zero OS, disk, or network I/O; callers supply discovered workspace inventory and changed file paths.

use std::collections::BTreeMap;

use compute_contracts::AffectedTarget;
use serde::{Deserialize, Serialize};

use crate::workflows::{JsPackageManager, PythonRunner, WorkflowPlanError, validate_shard_count};

/// Discovered Cargo crate inside a workspace or single-crate repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CargoWorkspaceCrate {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
    /// Workspace-relative POSIX path to `Cargo.toml` (e.g. `"crates/compute-core/Cargo.toml"`).
    pub manifest_path: String,
    pub is_binary: bool,
    pub is_lib: bool,
}

/// Discovered Vitest / Node package inside a repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VitestProject {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
    pub package_json_path: String,
    pub has_tsc: bool,
    pub has_tsgo: bool,
    pub has_eslint: bool,
}

/// Discovered Playwright E2E project inside a repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PlaywrightProject {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
    /// Workspace-relative POSIX path to `playwright.config.*` (e.g. `"e2e/playwright.config.ts"`).
    pub config_path: String,
}

/// Discovered Pytest project or test directory inside a repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PytestProject {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
}

/// Discovered Go module (`go.mod`) inside a repository.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GoModule {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
    /// Workspace-relative POSIX path to `go.mod` (e.g. `"services/api/go.mod"`).
    pub go_mod_path: String,
}

/// Pure workspace inventory scanned from disk by `compute-node` and fed to [`plan_affected_tests`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AffectedWorkspaceInventory {
    pub has_root_cargo_toml: bool,
    pub cargo_crates: Vec<CargoWorkspaceCrate>,
    /// Package to all direct consumers, including conditional dependencies. None means unknown.
    pub cargo_dependents: Option<BTreeMap<String, Vec<String>>>,
    pub vitest_projects: Vec<VitestProject>,
    pub playwright_projects: Vec<PlaywrightProject>,
    pub pytest_projects: Vec<PytestProject>,
    pub go_modules: Vec<GoModule>,
    pub js_package_manager: JsPackageManager,
    pub python_runner: PythonRunner,
    pub has_root_tsgo: bool,
    pub has_root_eslint: bool,
}

/// Options controlling [`plan_affected_tests`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AffectedPlanOptions {
    /// Optional runner filter (`None` or `Some("auto")` emits targets across all affected toolchains).
    pub runner_filter: Option<String>,
    /// Optional Cargo `--features` list passed to Cargo targets.
    pub features: Vec<String>,
    /// When `true`, also emits `cargo clippy --manifest-path ... --all-targets -- -D warnings`.
    pub include_clippy: bool,
    /// When `true` (or when `runner_filter == Some("cargo-nextest")`), Cargo tests run via `cargo nextest run`.
    pub use_nextest: bool,
    /// When `true`, emits static check targets (`cargo check`/`clippy`, `tsc`/`tsgo`, `eslint`) instead of test execution.
    pub check_only: bool,
    /// Optional JS package manager override (defaults to `inventory.js_package_manager`).
    pub js_package_manager: Option<JsPackageManager>,
    /// Optional Python runner override (defaults to `inventory.python_runner`).
    pub python_runner: Option<PythonRunner>,
    /// Optional shard count (`1..=64`) to split shardable affected targets (`cargo nextest`, `vitest`, `playwright`).
    pub shards: Option<u32>,
}

/// Pure affected-test plan returned by [`plan_affected_tests`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AffectedTestPlan {
    pub affected_targets: Vec<AffectedTarget>,
    pub fallback_full_suite: bool,
}

/// Validates a Git ref/revision string to prevent CLI option injection (e.g. `--exec=...`)
/// and range/reflog injection (`..`, `@{`).
pub fn validate_git_ref(rev: &str) -> Result<(), WorkflowPlanError> {
    if rev.is_empty()
        || rev.len() > 256
        || rev.starts_with('-')
        || rev.contains("..")
        || rev.contains("@{")
        || rev
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(WorkflowPlanError::UnsafeTarget(rev.to_owned()));
    }
    Ok(())
}

fn validate_cargo_feature(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.starts_with('-')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'+' | b'-'))
    {
        return Err(WorkflowPlanError::UnsafeTarget(raw.to_owned()));
    }
    Ok(())
}

fn validate_safe_rel_path(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
        || raw.split('/').any(|seg| seg == "..")
    {
        return Err(WorkflowPlanError::UnsafeTarget(raw.to_owned()));
    }
    Ok(())
}

fn normalize_rel_path(path: &str) -> String {
    let slash = path.replace('\\', "/");
    slash.trim_start_matches("./").to_owned()
}

fn path_in_dir(path: &str, dir: &str) -> bool {
    let norm_dir = normalize_rel_path(dir);
    if norm_dir.is_empty() || norm_dir == "." {
        return true;
    }
    path == norm_dir || path.starts_with(&format!("{norm_dir}/"))
}

fn is_root_cargo_config(path: &str) -> bool {
    matches!(
        path,
        "Cargo.toml"
            | "Cargo.lock"
            | "rust-toolchain"
            | "rust-toolchain.toml"
            | ".cargo/config.toml"
            | ".cargo/config"
            | "clippy.toml"
            | ".clippy.toml"
    )
}

fn is_root_node_config(path: &str) -> bool {
    if matches!(
        path,
        "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "pnpm-workspace.yaml"
            | "yarn.lock"
            | ".yarnrc.yml"
            | "bun.lock"
            | "bun.lockb"
            | "turbo.json"
            | "tsconfig.json"
            | "vitest.config.ts"
            | "vitest.config.mts"
            | "vitest.config.js"
            | "vitest.config.mjs"
            | "eslint.config.js"
            | "eslint.config.mjs"
            | "eslint.config.cjs"
            | "eslint.config.ts"
            | "eslint.config.mts"
            | "eslint.config.cts"
            | ".eslintrc"
    ) {
        return true;
    }
    if !path.contains('/') {
        return (path.starts_with("tsconfig.") && path.ends_with(".json"))
            || path.starts_with(".eslintrc.");
    }
    false
}

fn is_root_playwright_config(path: &str) -> bool {
    matches!(
        path,
        "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "pnpm-workspace.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bun.lockb"
            | "playwright.config.ts"
            | "playwright.config.mts"
            | "playwright.config.js"
            | "playwright.config.mjs"
            | "playwright.config.cts"
            | "playwright.config.cjs"
    )
}

fn is_root_python_config(path: &str) -> bool {
    matches!(
        path,
        "pyproject.toml"
            | "uv.lock"
            | "pytest.ini"
            | "setup.cfg"
            | "setup.py"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "poetry.lock"
            | "Pipfile"
            | "Pipfile.lock"
            | "conftest.py"
    )
}

fn is_root_go_config(path: &str) -> bool {
    matches!(path, "go.mod" | "go.work" | "go.work.sum" | "go.sum")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunnerCategory {
    Cargo,
    Vitest,
    Tsc,
    Tsgo,
    Eslint,
    Playwright,
    Pytest,
    Go,
}

fn runner_category_allowed(filter: Option<&str>, cat: RunnerCategory) -> bool {
    let Some(raw) = filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "auto" => true,
        "cargo" | "cargo-nextest" => cat == RunnerCategory::Cargo,
        "vitest" => matches!(
            cat,
            RunnerCategory::Vitest
                | RunnerCategory::Tsc
                | RunnerCategory::Tsgo
                | RunnerCategory::Eslint
        ),
        "web" => matches!(
            cat,
            RunnerCategory::Vitest
                | RunnerCategory::Tsc
                | RunnerCategory::Tsgo
                | RunnerCategory::Eslint
                | RunnerCategory::Playwright
        ),
        "tsc" => cat == RunnerCategory::Tsc,
        "tsgo" => cat == RunnerCategory::Tsgo,
        "eslint" => cat == RunnerCategory::Eslint,
        "playwright" => cat == RunnerCategory::Playwright,
        "pytest" => cat == RunnerCategory::Pytest,
        "go" | "go-test" => cat == RunnerCategory::Go,
        _ => false,
    }
}

fn any_node_category_allowed(filter: Option<&str>) -> bool {
    runner_category_allowed(filter, RunnerCategory::Vitest)
        || runner_category_allowed(filter, RunnerCategory::Tsc)
        || runner_category_allowed(filter, RunnerCategory::Tsgo)
        || runner_category_allowed(filter, RunnerCategory::Eslint)
}

fn expand_shard_targets(
    base: AffectedTarget,
    shard_count: Option<u32>,
    append_flag: impl Fn(u32, u32) -> Vec<String>,
) -> Vec<AffectedTarget> {
    match shard_count {
        None => vec![base],
        Some(1) => vec![AffectedTarget {
            shard_index: Some(0),
            shard_count: Some(1),
            ..base
        }],
        Some(total) => (0..total)
            .map(|zero_idx| {
                let mut cmd = base.command.clone();
                cmd.extend(append_flag(zero_idx + 1, total));
                AffectedTarget {
                    runner: base.runner.clone(),
                    target: base.target.clone(),
                    manifest_path: base.manifest_path.clone(),
                    command: cmd,
                    features: base.features.clone(),
                    shard_index: Some(zero_idx),
                    shard_count: Some(total),
                }
            })
            .collect(),
    }
}

fn single_shard_metadata(base: AffectedTarget, shard_count: Option<u32>) -> AffectedTarget {
    match shard_count {
        None => base,
        Some(_) => AffectedTarget {
            shard_index: Some(0),
            shard_count: Some(1),
            ..base
        },
    }
}

fn build_cargo_targets(
    c: &CargoWorkspaceCrate,
    options: &AffectedPlanOptions,
    use_nextest: bool,
) -> Result<Vec<AffectedTarget>, WorkflowPlanError> {
    validate_safe_rel_path(&c.manifest_path)?;
    let mut out = Vec::new();

    if options.check_only {
        let mut check_cmd = vec![
            "cargo".to_owned(),
            "check".to_owned(),
            "--manifest-path".to_owned(),
            c.manifest_path.clone(),
            "--all-targets".to_owned(),
        ];
        if !options.features.is_empty() {
            check_cmd.push("--features".to_owned());
            check_cmd.push(options.features.join(","));
        }
        out.push(single_shard_metadata(
            AffectedTarget {
                runner: "cargo".to_owned(),
                target: format!("{}:check", c.name),
                manifest_path: Some(c.manifest_path.clone()),
                command: check_cmd,
                features: options.features.clone(),
                shard_index: None,
                shard_count: None,
            },
            options.shards,
        ));
    } else if use_nextest {
        let mut nextest_cmd = vec![
            "cargo".to_owned(),
            "nextest".to_owned(),
            "run".to_owned(),
            "--manifest-path".to_owned(),
            c.manifest_path.clone(),
        ];
        if !options.features.is_empty() {
            nextest_cmd.push("--features".to_owned());
            nextest_cmd.push(options.features.join(","));
        }
        let base = AffectedTarget {
            runner: "cargo-nextest".to_owned(),
            target: c.name.clone(),
            manifest_path: Some(c.manifest_path.clone()),
            command: nextest_cmd,
            features: options.features.clone(),
            shard_index: None,
            shard_count: None,
        };
        out.extend(expand_shard_targets(
            base,
            options.shards,
            |one_idx, total| vec!["--partition".to_owned(), format!("count:{one_idx}/{total}")],
        ));
    } else {
        let mut test_cmd = vec![
            "cargo".to_owned(),
            "test".to_owned(),
            "--manifest-path".to_owned(),
            c.manifest_path.clone(),
        ];
        if !options.features.is_empty() {
            test_cmd.push("--features".to_owned());
            test_cmd.push(options.features.join(","));
        }
        out.push(single_shard_metadata(
            AffectedTarget {
                runner: "cargo".to_owned(),
                target: c.name.clone(),
                manifest_path: Some(c.manifest_path.clone()),
                command: test_cmd,
                features: options.features.clone(),
                shard_index: None,
                shard_count: None,
            },
            options.shards,
        ));
    }

    if options.include_clippy {
        let mut clippy_cmd = vec![
            "cargo".to_owned(),
            "clippy".to_owned(),
            "--manifest-path".to_owned(),
            c.manifest_path.clone(),
            "--all-targets".to_owned(),
        ];
        if !options.features.is_empty() {
            clippy_cmd.push("--features".to_owned());
            clippy_cmd.push(options.features.join(","));
        }
        clippy_cmd.push("--".to_owned());
        clippy_cmd.push("-D".to_owned());
        clippy_cmd.push("warnings".to_owned());
        out.push(single_shard_metadata(
            AffectedTarget {
                runner: "cargo".to_owned(),
                target: format!("{}:clippy", c.name),
                manifest_path: Some(c.manifest_path.clone()),
                command: clippy_cmd,
                features: options.features.clone(),
                shard_index: None,
                shard_count: None,
            },
            options.shards,
        ));
    }
    Ok(out)
}

fn js_exec_in_dir(pm: JsPackageManager, dir: &str, tool: &str, args: &[&str]) -> Vec<String> {
    let is_root = dir.is_empty() || dir == ".";
    let mut cmd = match pm {
        JsPackageManager::Npm => {
            if is_root {
                vec!["npx".to_owned(), tool.to_owned()]
            } else {
                vec![
                    "npx".to_owned(),
                    "--prefix".to_owned(),
                    dir.to_owned(),
                    tool.to_owned(),
                ]
            }
        }
        JsPackageManager::Pnpm => {
            if is_root {
                vec!["pnpm".to_owned(), "exec".to_owned(), tool.to_owned()]
            } else {
                vec![
                    "pnpm".to_owned(),
                    "--dir".to_owned(),
                    dir.to_owned(),
                    "exec".to_owned(),
                    tool.to_owned(),
                ]
            }
        }
        JsPackageManager::Yarn => {
            if is_root {
                vec!["yarn".to_owned(), tool.to_owned()]
            } else {
                vec![
                    "yarn".to_owned(),
                    "--cwd".to_owned(),
                    dir.to_owned(),
                    tool.to_owned(),
                ]
            }
        }
        JsPackageManager::Bun => {
            if is_root {
                vec!["bunx".to_owned(), tool.to_owned()]
            } else {
                vec![
                    "bun".to_owned(),
                    "--cwd".to_owned(),
                    dir.to_owned(),
                    "x".to_owned(),
                    tool.to_owned(),
                ]
            }
        }
    };
    cmd.extend(args.iter().map(|s| (*s).to_owned()));
    cmd
}

fn build_vitest_targets(
    p: &VitestProject,
    inventory: &AffectedWorkspaceInventory,
    options: &AffectedPlanOptions,
) -> Result<Vec<AffectedTarget>, WorkflowPlanError> {
    let dir = normalize_rel_path(&p.dir);
    let is_root = dir.is_empty() || dir == ".";
    if !is_root {
        validate_safe_rel_path(&dir)?;
    }
    let pm = options
        .js_package_manager
        .unwrap_or(inventory.js_package_manager);
    let filter = options.runner_filter.as_deref();
    let mut out = Vec::new();

    if !options.check_only && runner_category_allowed(filter, RunnerCategory::Vitest) {
        let sharded = options.shards.is_some_and(|n| n > 1);
        let test_cmd = if !sharded && !is_root && pm == JsPackageManager::Npm {
            vec![
                "npm".to_owned(),
                "--prefix".to_owned(),
                dir.clone(),
                "test".to_owned(),
            ]
        } else {
            js_exec_in_dir(pm, &dir, "vitest", &["run"])
        };
        let base = AffectedTarget {
            runner: "vitest".to_owned(),
            target: p.name.clone(),
            manifest_path: Some(p.package_json_path.clone()),
            command: test_cmd,
            features: Vec::new(),
            shard_index: None,
            shard_count: None,
        };
        out.extend(expand_shard_targets(
            base,
            options.shards,
            |one_idx, total| vec![format!("--shard={one_idx}/{total}")],
        ));
    }

    if p.has_tsc && runner_category_allowed(filter, RunnerCategory::Tsc) {
        let tsc_cmd = if is_root {
            js_exec_in_dir(pm, &dir, "tsc", &["--noEmit"])
        } else {
            let tsconfig_path = format!("{dir}/tsconfig.json");
            js_exec_in_dir(pm, &dir, "tsc", &["--noEmit", "-p", &tsconfig_path])
        };
        out.push(single_shard_metadata(
            AffectedTarget {
                runner: "tsc".to_owned(),
                target: format!("{}:tsc", p.name),
                manifest_path: Some(p.package_json_path.clone()),
                command: tsc_cmd,
                features: Vec::new(),
                shard_index: None,
                shard_count: None,
            },
            options.shards,
        ));
    }

    if (p.has_tsgo || (is_root && inventory.has_root_tsgo))
        && runner_category_allowed(filter, RunnerCategory::Tsgo)
    {
        let tsgo_cmd = if is_root {
            js_exec_in_dir(pm, &dir, "tsgo", &["--noEmit"])
        } else {
            let tsconfig_path = format!("{dir}/tsconfig.json");
            js_exec_in_dir(pm, &dir, "tsgo", &["--noEmit", "-p", &tsconfig_path])
        };
        out.push(single_shard_metadata(
            AffectedTarget {
                runner: "tsgo".to_owned(),
                target: format!("{}:tsgo", p.name),
                manifest_path: Some(p.package_json_path.clone()),
                command: tsgo_cmd,
                features: Vec::new(),
                shard_index: None,
                shard_count: None,
            },
            options.shards,
        ));
    }

    if (p.has_eslint || (is_root && inventory.has_root_eslint))
        && runner_category_allowed(filter, RunnerCategory::Eslint)
    {
        let eslint_cmd = js_exec_in_dir(pm, &dir, "eslint", &["--cache", "."]);
        out.push(single_shard_metadata(
            AffectedTarget {
                runner: "eslint".to_owned(),
                target: format!("{}:eslint", p.name),
                manifest_path: Some(p.package_json_path.clone()),
                command: eslint_cmd,
                features: Vec::new(),
                shard_index: None,
                shard_count: None,
            },
            options.shards,
        ));
    }

    Ok(out)
}

fn build_playwright_targets(
    p: &PlaywrightProject,
    inventory: &AffectedWorkspaceInventory,
    options: &AffectedPlanOptions,
) -> Result<Vec<AffectedTarget>, WorkflowPlanError> {
    if options.check_only {
        return Ok(Vec::new());
    }
    let dir = normalize_rel_path(&p.dir);
    let is_root = dir.is_empty() || dir == ".";
    if !is_root {
        validate_safe_rel_path(&dir)?;
    }
    let cfg = normalize_rel_path(&p.config_path);
    if !cfg.is_empty() {
        validate_safe_rel_path(&cfg)?;
    }
    let pm = options
        .js_package_manager
        .unwrap_or(inventory.js_package_manager);
    let mut cmd: Vec<String> = pm.exec_prefix().iter().map(|s| (*s).to_owned()).collect();
    cmd.push("playwright".to_owned());
    cmd.push("test".to_owned());
    if !is_root && !cfg.is_empty() {
        cmd.push("-c".to_owned());
        cmd.push(cfg.clone());
    }

    let base = AffectedTarget {
        runner: "playwright".to_owned(),
        target: p.name.clone(),
        manifest_path: if cfg.is_empty() { None } else { Some(cfg) },
        command: cmd,
        features: Vec::new(),
        shard_index: None,
        shard_count: None,
    };
    Ok(expand_shard_targets(
        base,
        options.shards,
        |one_idx, total| vec![format!("--shard={one_idx}/{total}")],
    ))
}

fn build_pytest_target(
    p: &PytestProject,
    inventory: &AffectedWorkspaceInventory,
    options: &AffectedPlanOptions,
) -> Result<Option<AffectedTarget>, WorkflowPlanError> {
    if options.check_only {
        return Ok(None);
    }
    let dir = normalize_rel_path(&p.dir);
    let runner = options.python_runner.unwrap_or(inventory.python_runner);
    let mut cmd: Vec<String> = runner
        .pytest_prefix()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if !(dir.is_empty() || dir == ".") {
        validate_safe_rel_path(&dir)?;
        cmd.push(dir);
    }
    Ok(Some(single_shard_metadata(
        AffectedTarget {
            runner: "pytest".to_owned(),
            target: p.name.clone(),
            manifest_path: None,
            command: cmd,
            features: Vec::new(),
            shard_index: None,
            shard_count: None,
        },
        options.shards,
    )))
}

fn build_go_target(
    m: &GoModule,
    options: &AffectedPlanOptions,
) -> Result<Option<AffectedTarget>, WorkflowPlanError> {
    if options.check_only {
        return Ok(None);
    }
    let dir = normalize_rel_path(&m.dir);
    let is_root = dir.is_empty() || dir == ".";
    if !is_root {
        validate_safe_rel_path(&dir)?;
    }
    let mod_path = normalize_rel_path(&m.go_mod_path);
    if !mod_path.is_empty() {
        validate_safe_rel_path(&mod_path)?;
    }
    let pkg_arg = if is_root {
        "./...".to_owned()
    } else {
        format!("./{dir}/...")
    };
    Ok(Some(single_shard_metadata(
        AffectedTarget {
            runner: "go".to_owned(),
            target: m.name.clone(),
            manifest_path: if mod_path.is_empty() {
                None
            } else {
                Some(mod_path)
            },
            command: vec!["go".to_owned(), "test".to_owned(), pkg_arg],
            features: Vec::new(),
            shard_index: None,
            shard_count: None,
        },
        options.shards,
    )))
}

fn has_more_specific_other_owner(
    path: &str,
    inventory: &AffectedWorkspaceInventory,
    self_kind: RunnerCategory,
) -> bool {
    let non_root_match = |dir: &str| {
        let norm = normalize_rel_path(dir);
        norm != "." && !norm.is_empty() && path_in_dir(path, &norm)
    };
    if self_kind != RunnerCategory::Cargo
        && inventory
            .cargo_crates
            .iter()
            .any(|c| non_root_match(&c.dir))
    {
        return true;
    }
    if !matches!(
        self_kind,
        RunnerCategory::Vitest
            | RunnerCategory::Tsc
            | RunnerCategory::Tsgo
            | RunnerCategory::Eslint
    ) && inventory
        .vitest_projects
        .iter()
        .any(|p| non_root_match(&p.dir))
    {
        return true;
    }
    if self_kind != RunnerCategory::Playwright
        && inventory
            .playwright_projects
            .iter()
            .any(|p| non_root_match(&p.dir))
    {
        return true;
    }
    if self_kind != RunnerCategory::Pytest
        && inventory
            .pytest_projects
            .iter()
            .any(|p| non_root_match(&p.dir))
    {
        return true;
    }
    if self_kind != RunnerCategory::Go
        && inventory.go_modules.iter().any(|m| non_root_match(&m.dir))
    {
        return true;
    }
    false
}

fn find_most_specific<'a, T>(
    items: &'a [T],
    path: &str,
    dir_of: impl Fn(&T) -> &str,
) -> Option<&'a T> {
    items
        .iter()
        .filter(|item| path_in_dir(path, dir_of(item)))
        .max_by_key(|item| {
            let d = normalize_rel_path(dir_of(item));
            if d == "." { 0 } else { d.len() }
        })
}

/// Maps `changed_files` against `inventory` into deterministic, multi-toolchain affected targets.
///
/// - Uses direct-crate mapping (`--manifest-path <crate>/Cargo.toml`) for Cargo targets.
/// - Supports mixed toolchains when `runner_filter` is `None` or `Some("auto")`.
/// - Sets `fallback_full_suite = true` when a root build/lock config file for an allowed runner changed.
pub fn plan_affected_tests(
    changed_files: &[String],
    inventory: &AffectedWorkspaceInventory,
    options: &AffectedPlanOptions,
) -> Result<AffectedTestPlan, WorkflowPlanError> {
    for feat in &options.features {
        validate_cargo_feature(feat)?;
    }
    if let Some(shards) = options.shards {
        validate_shard_count(shards as usize)?;
    }
    if let Some(filter) = options.runner_filter.as_deref()
        && !filter.trim().is_empty()
        && !matches!(
            filter.trim().to_ascii_lowercase().as_str(),
            "auto"
                | "cargo"
                | "cargo-nextest"
                | "vitest"
                | "tsc"
                | "tsgo"
                | "eslint"
                | "web"
                | "playwright"
                | "pytest"
                | "go"
                | "go-test"
        )
    {
        return Err(WorkflowPlanError::UnsafeTarget(filter.to_owned()));
    }

    let filter = options.runner_filter.as_deref();
    let use_nextest = options.use_nextest
        || filter.is_some_and(|f| f.trim().eq_ignore_ascii_case("cargo-nextest"));

    let normalized: Vec<String> = changed_files
        .iter()
        .map(|p| normalize_rel_path(p))
        .filter(|p| !p.is_empty())
        .collect();

    if normalized.is_empty() {
        return Ok(AffectedTestPlan::default());
    }

    let mut fallback_full_suite = false;
    let mut all_cargo = false;
    let mut all_vitest = false;
    let mut all_playwright = false;
    let mut all_pytest = false;
    let mut all_go = false;

    for path in &normalized {
        if runner_category_allowed(filter, RunnerCategory::Cargo)
            && is_root_cargo_config(path)
            && !inventory.cargo_crates.is_empty()
        {
            fallback_full_suite = true;
            all_cargo = true;
        }
        if any_node_category_allowed(filter)
            && is_root_node_config(path)
            && !inventory.vitest_projects.is_empty()
        {
            fallback_full_suite = true;
            all_vitest = true;
        }
        if runner_category_allowed(filter, RunnerCategory::Playwright)
            && is_root_playwright_config(path)
            && !inventory.playwright_projects.is_empty()
        {
            fallback_full_suite = true;
            all_playwright = true;
        }
        if runner_category_allowed(filter, RunnerCategory::Pytest)
            && is_root_python_config(path)
            && !inventory.pytest_projects.is_empty()
        {
            fallback_full_suite = true;
            all_pytest = true;
        }
        if runner_category_allowed(filter, RunnerCategory::Go)
            && is_root_go_config(path)
            && !inventory.go_modules.is_empty()
        {
            fallback_full_suite = true;
            all_go = true;
        }
    }

    // Keyed by (runner, target, manifest_path, shard_index) for deterministic deduplicated output.
    let mut planned: BTreeMap<(String, String, Option<String>, Option<u32>), AffectedTarget> =
        BTreeMap::new();
    let mut insert_target = |t: AffectedTarget| {
        let key = (
            t.runner.clone(),
            t.target.clone(),
            t.manifest_path.clone(),
            t.shard_index,
        );
        planned.entry(key).or_insert(t);
    };

    if runner_category_allowed(filter, RunnerCategory::Cargo) {
        let mut changed = Vec::new();
        for path in &normalized {
            if is_root_python_config(path)
                || is_root_go_config(path)
                || is_root_node_config(path)
                || is_root_playwright_config(path)
            {
                continue;
            }
            let owner = find_most_specific(&inventory.cargo_crates, path, |c| &c.dir);
            if !path.ends_with(".rs")
                && !path.ends_with("/Cargo.toml")
                && !path.ends_with("/Cargo.lock")
                && owner.is_none_or(|c| c.dir == ".")
                && has_more_specific_other_owner(path, inventory, RunnerCategory::Cargo)
            {
                continue;
            }
            match owner {
                Some(c)
                    if path.ends_with(".rs")
                        && !matches!(
                            path.rsplit('/').next(),
                            Some("build.rs" | "generated.rs")
                        )
                        && !path.ends_with(".generated.rs")
                        && !path.split('/').any(|part| part == "generated") =>
                {
                    changed.push(c.name.as_str())
                }
                _ if !inventory.cargo_crates.is_empty() => all_cargo = true,
                _ => {}
            }
        }
        let mut selected = std::collections::BTreeSet::new();
        while let Some(name) = changed.pop() {
            if !selected.insert(name) {
                continue;
            }
            let Some(consumers) = inventory
                .cargo_dependents
                .as_ref()
                .and_then(|g| g.get(name))
            else {
                all_cargo = true;
                break;
            };
            changed.extend(consumers.iter().map(String::as_str));
        }
        fallback_full_suite |= all_cargo;
        for c in &inventory.cargo_crates {
            if all_cargo || selected.contains(c.name.as_str()) {
                for t in build_cargo_targets(c, options, use_nextest)? {
                    insert_target(t);
                }
            }
        }
    }

    if any_node_category_allowed(filter) {
        if all_vitest {
            for p in &inventory.vitest_projects {
                for t in build_vitest_targets(p, inventory, options)? {
                    insert_target(t);
                }
            }
        } else {
            for path in &normalized {
                if let Some(best) = find_most_specific(&inventory.vitest_projects, path, |p| &p.dir)
                {
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && has_more_specific_other_owner(path, inventory, RunnerCategory::Vitest);
                    if !owned_by_other {
                        for t in build_vitest_targets(best, inventory, options)? {
                            insert_target(t);
                        }
                    }
                }
            }
        }
    }

    if runner_category_allowed(filter, RunnerCategory::Playwright) {
        if all_playwright {
            for p in &inventory.playwright_projects {
                for t in build_playwright_targets(p, inventory, options)? {
                    insert_target(t);
                }
            }
        } else {
            for path in &normalized {
                if let Some(best) =
                    find_most_specific(&inventory.playwright_projects, path, |p| &p.dir)
                {
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && has_more_specific_other_owner(
                            path,
                            inventory,
                            RunnerCategory::Playwright,
                        );
                    if !owned_by_other {
                        for t in build_playwright_targets(best, inventory, options)? {
                            insert_target(t);
                        }
                    }
                }
            }
        }
    }

    if runner_category_allowed(filter, RunnerCategory::Pytest) {
        if all_pytest {
            for p in &inventory.pytest_projects {
                if let Some(t) = build_pytest_target(p, inventory, options)? {
                    insert_target(t);
                }
            }
        } else {
            for path in &normalized {
                if let Some(best) = find_most_specific(&inventory.pytest_projects, path, |p| &p.dir)
                {
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && has_more_specific_other_owner(path, inventory, RunnerCategory::Pytest);
                    if !owned_by_other
                        && let Some(t) = build_pytest_target(best, inventory, options)?
                    {
                        insert_target(t);
                    }
                }
            }
        }
    }

    if runner_category_allowed(filter, RunnerCategory::Go) {
        if all_go {
            for m in &inventory.go_modules {
                if let Some(t) = build_go_target(m, options)? {
                    insert_target(t);
                }
            }
        } else {
            for path in &normalized {
                if let Some(best) = find_most_specific(&inventory.go_modules, path, |m| &m.dir) {
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && has_more_specific_other_owner(path, inventory, RunnerCategory::Go);
                    if !owned_by_other && let Some(t) = build_go_target(best, options)? {
                        insert_target(t);
                    }
                }
            }
        }
    }

    Ok(AffectedTestPlan {
        affected_targets: planned.into_values().collect(),
        fallback_full_suite,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mixed_inventory() -> AffectedWorkspaceInventory {
        AffectedWorkspaceInventory {
            has_root_cargo_toml: true,
            cargo_dependents: Some(BTreeMap::from([
                ("compute-cli".into(), vec![]),
                ("compute-core".into(), vec![]),
            ])),
            cargo_crates: vec![
                CargoWorkspaceCrate {
                    name: "compute-core".into(),
                    dir: "crates/compute-core".into(),
                    manifest_path: "crates/compute-core/Cargo.toml".into(),
                    is_binary: false,
                    is_lib: true,
                },
                CargoWorkspaceCrate {
                    name: "compute-cli".into(),
                    dir: "crates/compute-cli".into(),
                    manifest_path: "crates/compute-cli/Cargo.toml".into(),
                    is_binary: true,
                    is_lib: false,
                },
            ],
            vitest_projects: vec![VitestProject {
                name: "desktop".into(),
                dir: "desktop".into(),
                package_json_path: "desktop/package.json".into(),
                has_tsc: true,
                has_tsgo: false,
                has_eslint: false,
            }],
            playwright_projects: vec![PlaywrightProject {
                name: "e2e".into(),
                dir: "e2e".into(),
                config_path: "e2e/playwright.config.ts".into(),
            }],
            pytest_projects: vec![PytestProject {
                name: "py-tools".into(),
                dir: "scripts/py".into(),
            }],
            go_modules: vec![GoModule {
                name: "gateway".into(),
                dir: "services/gateway".into(),
                go_mod_path: "services/gateway/go.mod".into(),
            }],
            ..AffectedWorkspaceInventory::default()
        }
    }

    #[test]
    fn mixed_toolchain_auto_emits_cargo_and_vitest_targets_together() {
        let inv = mixed_inventory();
        let changed = vec![
            "crates/compute-cli/src/main.rs".to_owned(),
            "desktop/src/App.tsx".to_owned(),
        ];
        let plan = plan_affected_tests(
            &changed,
            &inv,
            &AffectedPlanOptions {
                runner_filter: Some("auto".into()),
                features: vec!["full".into()],
                include_clippy: true,
                ..AffectedPlanOptions::default()
            },
        )
        .expect("plan mixed");

        assert!(!plan.fallback_full_suite);
        let runners: Vec<&str> = plan
            .affected_targets
            .iter()
            .map(|t| t.runner.as_str())
            .collect();
        assert!(runners.contains(&"cargo"));
        assert!(runners.contains(&"vitest"));
        assert!(runners.contains(&"tsc"));

        let cli_test = plan
            .affected_targets
            .iter()
            .find(|t| t.target == "compute-cli")
            .expect("binary crate target");
        assert_eq!(
            cli_test.manifest_path.as_deref(),
            Some("crates/compute-cli/Cargo.toml")
        );
        assert_eq!(
            cli_test.command,
            vec![
                "cargo",
                "test",
                "--manifest-path",
                "crates/compute-cli/Cargo.toml",
                "--features",
                "full"
            ]
        );
        assert!(
            plan.affected_targets
                .iter()
                .any(|t| t.target == "compute-cli:clippy")
        );
        let tsc_target = plan
            .affected_targets
            .iter()
            .find(|t| t.target == "desktop:tsc")
            .expect("nested tsc target");
        assert_eq!(
            tsc_target.command,
            vec![
                "npx",
                "--prefix",
                "desktop",
                "tsc",
                "--noEmit",
                "-p",
                "desktop/tsconfig.json"
            ]
        );
    }

    #[test]
    fn polyglot_affected_supports_nextest_playwright_go_tsgo_eslint_and_sharding() {
        let mut inv = mixed_inventory();
        inv.js_package_manager = JsPackageManager::Pnpm;
        inv.python_runner = PythonRunner::Uv;
        inv.vitest_projects[0].has_tsgo = true;
        inv.vitest_projects[0].has_eslint = true;

        let changed = vec![
            "crates/compute-core/src/lib.rs".to_owned(),
            "desktop/src/App.tsx".to_owned(),
            "e2e/tests/login.spec.ts".to_owned(),
            "scripts/py/test_sync.py".to_owned(),
            "services/gateway/handler.go".to_owned(),
        ];

        let plan = plan_affected_tests(
            &changed,
            &inv,
            &AffectedPlanOptions {
                use_nextest: true,
                shards: Some(2),
                ..AffectedPlanOptions::default()
            },
        )
        .expect("plan polyglot sharded");

        assert!(!plan.fallback_full_suite);

        // Nextest split into 2 shards with --partition count:<i>/2.
        let nextest_shards: Vec<&AffectedTarget> = plan
            .affected_targets
            .iter()
            .filter(|t| t.runner == "cargo-nextest")
            .collect();
        assert_eq!(nextest_shards.len(), 2);
        assert_eq!(nextest_shards[0].shard_index, Some(0));
        assert_eq!(nextest_shards[0].shard_count, Some(2));
        assert_eq!(
            nextest_shards[0].command,
            vec![
                "cargo",
                "nextest",
                "run",
                "--manifest-path",
                "crates/compute-core/Cargo.toml",
                "--partition",
                "count:1/2"
            ]
        );
        assert_eq!(
            nextest_shards[1].command,
            vec![
                "cargo",
                "nextest",
                "run",
                "--manifest-path",
                "crates/compute-core/Cargo.toml",
                "--partition",
                "count:2/2"
            ]
        );

        // Vitest uses pnpm and splits into 2 shards.
        let vitest_shards: Vec<&AffectedTarget> = plan
            .affected_targets
            .iter()
            .filter(|t| t.runner == "vitest")
            .collect();
        assert_eq!(vitest_shards.len(), 2);
        assert_eq!(
            vitest_shards[0].command,
            vec![
                "pnpm",
                "--dir",
                "desktop",
                "exec",
                "vitest",
                "run",
                "--shard=1/2"
            ]
        );

        // tsgo & eslint emitted with pnpm exec.
        let tsgo = plan
            .affected_targets
            .iter()
            .find(|t| t.runner == "tsgo")
            .expect("tsgo target");
        assert_eq!(
            tsgo.command,
            vec![
                "pnpm",
                "--dir",
                "desktop",
                "exec",
                "tsgo",
                "--noEmit",
                "-p",
                "desktop/tsconfig.json"
            ]
        );
        let eslint = plan
            .affected_targets
            .iter()
            .find(|t| t.runner == "eslint")
            .expect("eslint target");
        assert_eq!(
            eslint.command,
            vec!["pnpm", "--dir", "desktop", "exec", "eslint", "--cache", "."]
        );

        // Playwright split into 2 shards with -c config_path.
        let pw_shards: Vec<&AffectedTarget> = plan
            .affected_targets
            .iter()
            .filter(|t| t.runner == "playwright")
            .collect();
        assert_eq!(pw_shards.len(), 2);
        assert_eq!(
            pw_shards[1].command,
            vec![
                "pnpm",
                "exec",
                "playwright",
                "test",
                "-c",
                "e2e/playwright.config.ts",
                "--shard=2/2"
            ]
        );

        // Pytest uses uv run pytest.
        let py = plan
            .affected_targets
            .iter()
            .find(|t| t.runner == "pytest")
            .expect("pytest target");
        assert_eq!(py.command, vec!["uv", "run", "pytest", "scripts/py"]);

        // Go module target.
        let go = plan
            .affected_targets
            .iter()
            .find(|t| t.runner == "go")
            .expect("go target");
        assert_eq!(go.command, vec!["go", "test", "./services/gateway/..."]);
        assert_eq!(go.manifest_path.as_deref(), Some("services/gateway/go.mod"));
    }

    #[test]
    fn root_configs_trigger_fallback_across_ecosystems() {
        let inv = mixed_inventory();

        let cargo_lock = plan_affected_tests(
            &["Cargo.lock".to_owned()],
            &inv,
            &AffectedPlanOptions::default(),
        )
        .expect("plan root lock");
        assert!(cargo_lock.fallback_full_suite);
        assert_eq!(cargo_lock.affected_targets.len(), 2);

        // Filtered to vitest only -> Cargo.lock must NOT trigger fallback_full_suite (N2).
        let vitest_only = plan_affected_tests(
            &["Cargo.lock".to_owned()],
            &inv,
            &AffectedPlanOptions {
                runner_filter: Some("vitest".into()),
                ..AffectedPlanOptions::default()
            },
        )
        .expect("vitest filter");
        assert!(!vitest_only.fallback_full_suite);
        assert!(vitest_only.affected_targets.is_empty());

        for root_node_file in [
            "pnpm-workspace.yaml",
            "tsconfig.base.json",
            "eslint.config.ts",
            ".eslintrc.json",
        ] {
            let p = plan_affected_tests(
                &[root_node_file.to_owned()],
                &inv,
                &AffectedPlanOptions {
                    runner_filter: Some("vitest".into()),
                    ..AffectedPlanOptions::default()
                },
            )
            .expect("node root config");
            assert!(p.fallback_full_suite, "{root_node_file}");
            assert!(!p.affected_targets.is_empty(), "{root_node_file}");
        }

        let pw_root = plan_affected_tests(
            &["playwright.config.ts".to_owned()],
            &inv,
            &AffectedPlanOptions {
                runner_filter: Some("playwright".into()),
                ..AffectedPlanOptions::default()
            },
        )
        .expect("playwright root config");
        assert!(pw_root.fallback_full_suite);
        assert_eq!(pw_root.affected_targets.len(), 1);

        let uv_lock = plan_affected_tests(
            &["uv.lock".to_owned()],
            &inv,
            &AffectedPlanOptions::default(),
        )
        .expect("uv lock");
        assert!(uv_lock.fallback_full_suite);
        assert_eq!(uv_lock.affected_targets[0].runner, "pytest");

        let go_work = plan_affected_tests(
            &["go.work".to_owned()],
            &inv,
            &AffectedPlanOptions::default(),
        )
        .expect("go.work");
        assert!(go_work.fallback_full_suite);
        assert_eq!(go_work.affected_targets[0].runner, "go");
    }

    #[test]
    fn check_only_mode_emits_static_checks_without_test_execution() {
        let mut inv = mixed_inventory();
        inv.vitest_projects[0].has_eslint = true;
        let plan = plan_affected_tests(
            &[
                "crates/compute-core/src/lib.rs".to_owned(),
                "desktop/src/App.tsx".to_owned(),
                "e2e/tests/login.spec.ts".to_owned(),
                "scripts/py/test_sync.py".to_owned(),
                "services/gateway/handler.go".to_owned(),
            ],
            &inv,
            &AffectedPlanOptions {
                check_only: true,
                include_clippy: true,
                ..AffectedPlanOptions::default()
            },
        )
        .expect("check only");

        let targets: Vec<&str> = plan
            .affected_targets
            .iter()
            .map(|t| t.target.as_str())
            .collect();
        assert!(targets.contains(&"compute-core:check"));
        assert!(targets.contains(&"compute-core:clippy"));
        assert!(targets.contains(&"desktop:tsc"));
        assert!(targets.contains(&"desktop:eslint"));
        assert!(!targets.contains(&"desktop"));
        assert!(!targets.contains(&"e2e"));
        assert!(!targets.contains(&"py-tools"));
        assert!(!targets.contains(&"gateway"));
    }

    #[test]
    fn rejects_option_injection_in_refs_features_and_invalid_shards() {
        assert!(validate_git_ref("--exec=evil").is_err());
        assert!(validate_git_ref("-c").is_err());
        assert!(validate_git_ref("main..HEAD").is_err());
        assert!(validate_git_ref("HEAD@{1}").is_err());
        assert!(validate_git_ref("origin/main").is_ok());
        assert!(validate_git_ref("HEAD~10").is_ok());

        let inv = mixed_inventory();
        for bad_feat in ["--all-targets", "a,b", "feat..evil"] {
            let err = plan_affected_tests(
                &["crates/compute-core/src/lib.rs".to_owned()],
                &inv,
                &AffectedPlanOptions {
                    features: vec![bad_feat.into()],
                    ..AffectedPlanOptions::default()
                },
            )
            .expect_err("unsafe feature rejected");
            assert!(matches!(err, WorkflowPlanError::UnsafeTarget(_)));
        }

        for bad_shards in [0, 65] {
            let err = plan_affected_tests(
                &["crates/compute-core/src/lib.rs".to_owned()],
                &inv,
                &AffectedPlanOptions {
                    shards: Some(bad_shards),
                    ..AffectedPlanOptions::default()
                },
            )
            .expect_err("invalid shard count rejected");
            assert!(matches!(
                err,
                WorkflowPlanError::InvalidShardCount { max: 64, .. }
            ));
        }
    }
}
