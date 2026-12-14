//! Pure, deterministic developer-workflow planning (`orbyn-compute test` sharding)
//! and curated build / AI workload presets with zero OS, disk, or network I/O.

use std::collections::BTreeMap;

pub use compute_contracts::{CacheEcosystem, PresetCategory, WorkloadPresetView};
use serde::{Deserialize, Serialize};

use crate::derived::ShardDurationHistory;

const GIB: u64 = 1024 * 1024 * 1024;
pub const MAX_SHARDS_CAP: usize = 64;

/// Supported test runner frameworks auto-detected or selected by `orbyn-compute test`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestFramework {
    Cargo,
    CargoNextest,
    Pytest,
    Vitest,
    Playwright,
    GoTest,
    Generic,
}

impl TestFramework {
    /// Default container image used when the caller does not pass `--image`.
    pub const fn default_image(self) -> &'static str {
        match self {
            Self::Cargo | Self::CargoNextest => "rust:1.86-slim",
            Self::Pytest => "python:3.12-slim",
            Self::Vitest => "node:22-alpine",
            Self::Playwright => "mcr.microsoft.com/playwright:v1.50.0-noble",
            Self::GoTest => "golang:1.24-bookworm",
            Self::Generic => "ubuntu:24.04",
        }
    }

    /// Lowercase identifier for CLI / JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::CargoNextest => "cargo-nextest",
            Self::Pytest => "pytest",
            Self::Vitest => "vitest",
            Self::Playwright => "playwright",
            Self::GoTest => "go-test",
            Self::Generic => "generic",
        }
    }
}

/// JavaScript/TypeScript package manager used to invoke workspace tools (`vitest`, `playwright`, `tsc`, `eslint`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsPackageManager {
    #[default]
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl JsPackageManager {
    /// Command prefix tokens for running a local project binary (e.g. `["npx"]`, `["pnpm", "exec"]`).
    pub const fn exec_prefix(self) -> &'static [&'static str] {
        match self {
            Self::Npm => &["npx"],
            Self::Pnpm => &["pnpm", "exec"],
            Self::Yarn => &["yarn"],
            Self::Bun => &["bunx"],
        }
    }

    /// Detects the JS/TS package manager from lockfile paths (deterministic precedence: pnpm -> yarn -> bun -> npm).
    pub fn from_lockfiles(paths: &[String]) -> Self {
        let has = |needle: &str| {
            paths.iter().any(|p| {
                let norm = p.replace('\\', "/");
                let base = norm.rsplit('/').next().unwrap_or(&norm);
                base.eq_ignore_ascii_case(needle)
            })
        };
        if has("pnpm-lock.yaml") {
            Self::Pnpm
        } else if has("yarn.lock") {
            Self::Yarn
        } else if has("bun.lock") || has("bun.lockb") {
            Self::Bun
        } else {
            Self::Npm
        }
    }
}

/// Python test runner invocation mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PythonRunner {
    #[default]
    System,
    Uv,
    Venv,
}

impl PythonRunner {
    /// Command prefix tokens for invoking `pytest`.
    pub const fn pytest_prefix(self) -> &'static [&'static str] {
        match self {
            Self::System => &["pytest"],
            Self::Uv => &["uv", "run", "pytest"],
            Self::Venv => &[".venv/bin/pytest"],
        }
    }
}

/// Discovered unit (crate, integration test file, Go package, or JS/Python test file) with file-size weight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestTarget {
    /// Crate name, `--test <stem>`, `--lib`, Go package path, or workspace-relative POSIX file path.
    pub label: String,
    /// Approximate byte weight for Longest-Processing-Time bin packing.
    pub weight_bytes: u64,
}

/// Cargo-specific workspace/single-crate breakdown collected by the caller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CargoDiscovery {
    pub workspace_crates: Vec<TestTarget>,
    pub root_package_name: Option<String>,
    pub root_weight_bytes: u64,
    pub integration_tests: Vec<TestTarget>,
}

/// Pure input summary of a scanned workspace directory (with build/VCS caches excluded).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TestDiscoveryInput {
    pub has_cargo_toml: bool,
    pub cargo: CargoDiscovery,
    pub use_nextest: bool,
    /// `Some(false)` signals the caller checked and `cargo-nextest` is unavailable, triggering clean fallback to `cargo test`.
    pub nextest_available: Option<bool>,
    pub cargo_check: bool,
    pub cargo_clippy: bool,
    pub cargo_filter_args: Vec<String>,
    pub has_pytest_config: bool,
    pub pytest_files: Vec<TestTarget>,
    pub python_runner: PythonRunner,
    pub has_vitest_package_json: bool,
    pub vitest_files: Vec<TestTarget>,
    pub has_playwright_config: bool,
    pub playwright_files: Vec<TestTarget>,
    pub js_package_manager: JsPackageManager,
    pub prefer_native_sharding: bool,
    pub has_go_mod: bool,
    pub go_packages: Vec<TestTarget>,
    pub generic_command: Vec<String>,
    pub duration_history: Option<ShardDurationHistory>,
}

/// One deterministic shard emitted by [`plan_sharded_test_run`] or [`plan_generic_shards`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedTestShard {
    pub shard_id: String,
    pub shard_index: u32,
    pub targets: Vec<String>,
    pub command: Vec<String>,
    pub image: String,
    pub estimated_ms: u64,
    pub use_action_cache: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// Complete multi-shard test execution plan ready for CAS upload + Hub submission or `--dry-run`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardedTestPlan {
    pub framework: TestFramework,
    pub image: String,
    pub idempotent: bool,
    pub shards: Vec<PlannedTestShard>,
}

/// Pure errors returned by framework detection or shard planning.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WorkflowPlanError {
    #[error(
        "could not detect Cargo (`Cargo.toml`), Pytest (`pyproject.toml`/`pytest.ini`/`tests/`), Vitest (`package.json`), Playwright (`playwright.config.*`), or Go (`go.mod`) in workspace"
    )]
    UnsupportedWorkspace,
    #[error(
        "selected framework `{0}` found no runnable manifest, command, or test files in workspace"
    )]
    NoTargetsForFramework(&'static str),
    #[error(
        "container image must be 1..=256 non-whitespace printable characters and cannot start with '-'"
    )]
    InvalidImage,
    #[error("shard count must be between 1 and {max} (got {requested})")]
    InvalidShardCount { requested: usize, max: usize },
    #[error("unsafe test target `{0}` rejected")]
    UnsafeTarget(String),
}

/// Validates a container image name (1..=256 printable non-whitespace chars, no leading `-`).
pub fn validate_container_image_name(image: &str) -> Result<(), WorkflowPlanError> {
    if image.is_empty()
        || image.len() > 256
        || image.starts_with('-')
        || image.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(WorkflowPlanError::InvalidImage);
    }
    Ok(())
}

/// Validates a requested shard count is within `1..=MAX_SHARDS_CAP` (`1..=64`).
pub fn validate_shard_count(shards: usize) -> Result<usize, WorkflowPlanError> {
    if shards == 0 || shards > MAX_SHARDS_CAP {
        return Err(WorkflowPlanError::InvalidShardCount {
            requested: shards,
            max: MAX_SHARDS_CAP,
        });
    }
    Ok(shards)
}

fn validate_cargo_ident(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty()
        || raw.starts_with('-')
        || raw
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(WorkflowPlanError::UnsafeTarget(raw.to_owned()));
    }
    Ok(())
}

fn validate_cargo_filter_arg(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty()
        || raw
            .chars()
            .any(|c| c.is_control() || c == '\0' || c.is_whitespace())
    {
        return Err(WorkflowPlanError::UnsafeTarget(raw.to_owned()));
    }
    Ok(())
}

fn validate_test_file_path(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty() || raw.starts_with('-') || raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(WorkflowPlanError::UnsafeTarget(raw.to_owned()));
    }
    Ok(())
}

fn validate_go_package_path(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty()
        || raw.starts_with('-')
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

fn validate_generic_token(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c == '\0') {
        return Err(WorkflowPlanError::UnsafeTarget(raw.to_owned()));
    }
    Ok(())
}

/// Inspects a parsed `package.json` string and returns true if `vitest` is declared in
/// `dependencies`, `devDependencies`, `optionalDependencies`, or `scripts`.
pub fn package_json_uses_vitest(contents: &str) -> bool {
    let lower = contents.to_ascii_lowercase();
    lower.contains("\"vitest\"") || lower.contains("vitest ") || lower.contains("vitest\"")
}

/// Inspects a parsed `package.json` string and returns true if `@playwright/test` or `playwright` is declared.
pub fn package_json_uses_playwright(contents: &str) -> bool {
    let lower = contents.to_ascii_lowercase();
    lower.contains("\"@playwright/test\"")
        || lower.contains("\"playwright\"")
        || lower.contains("playwright test")
}

/// Parses a `Cargo.toml` string (pure line/section scanner) into `(package_name, member_globs)`.
pub fn parse_cargo_toml_summary(contents: &str) -> (Option<String>, Vec<String>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Package,
        Workspace,
    }

    let mut section = Section::Other;
    let mut package_name = None;
    let mut members = Vec::new();
    let mut in_members_array = false;

    for raw_line in contents.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_members_array = false;
            section = match line {
                "[package]" => Section::Package,
                "[workspace]" => Section::Workspace,
                _ => Section::Other,
            };
            continue;
        }

        match section {
            Section::Package => {
                if package_name.is_none()
                    && let Some((k, v)) = line.split_once('=')
                    && k.trim() == "name"
                {
                    let trimmed = unquote_toml_scalar(v);
                    if !trimmed.is_empty() {
                        package_name = Some(trimmed);
                    }
                }
            }
            Section::Workspace => {
                if in_members_array {
                    collect_quoted_strings(line, &mut members);
                    if line.contains(']') {
                        in_members_array = false;
                    }
                } else if let Some((k, v)) = line.split_once('=')
                    && k.trim() == "members"
                {
                    collect_quoted_strings(v, &mut members);
                    if !v.contains(']') {
                        in_members_array = true;
                    }
                }
            }
            Section::Other => {}
        }
    }

    (package_name, members)
}

fn unquote_toml_scalar(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_owned()
    } else {
        t.to_owned()
    }
}

fn collect_quoted_strings(raw: &str, out: &mut Vec<String>) {
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let mut val = String::new();
            for next in chars.by_ref() {
                if next == quote {
                    break;
                }
                val.push(next);
            }
            if !val.trim().is_empty() {
                out.push(val);
            }
        }
    }
}

/// Auto-detects the primary test framework from scanned workspace signals.
pub fn detect_test_framework(
    input: &TestDiscoveryInput,
) -> Result<TestFramework, WorkflowPlanError> {
    if input.has_cargo_toml {
        if input.use_nextest && input.nextest_available != Some(false) && !input.cargo_check {
            return Ok(TestFramework::CargoNextest);
        }
        return Ok(TestFramework::Cargo);
    }
    if input.has_vitest_package_json || !input.vitest_files.is_empty() {
        return Ok(TestFramework::Vitest);
    }
    if input.has_playwright_config || !input.playwright_files.is_empty() {
        return Ok(TestFramework::Playwright);
    }
    if input.has_pytest_config || !input.pytest_files.is_empty() {
        return Ok(TestFramework::Pytest);
    }
    if input.has_go_mod || !input.go_packages.is_empty() {
        return Ok(TestFramework::GoTest);
    }
    if !input.generic_command.is_empty() {
        return Ok(TestFramework::Generic);
    }
    Err(WorkflowPlanError::UnsupportedWorkspace)
}

#[derive(Clone, Debug)]
enum CargoUnit {
    WorkspaceCrate { name: String, weight: u64 },
    LibAndBins { weight: u64 },
    IntegrationTest { stem: String, weight: u64 },
}

impl CargoUnit {
    fn label(&self) -> &str {
        match self {
            Self::WorkspaceCrate { name, .. } => name,
            Self::LibAndBins { .. } => "--lib",
            Self::IntegrationTest { stem, .. } => stem,
        }
    }

    fn weight(&self) -> u64 {
        match self {
            Self::WorkspaceCrate { weight, .. }
            | Self::LibAndBins { weight }
            | Self::IntegrationTest { weight, .. } => *weight,
        }
    }
}

/// Plans a deterministic multi-shard run for an arbitrary custom command (`--shards 1..=64`).
///
/// Expands `{shard_index}` (1-based), `{shard_zero_index}` (0-based), and `{shard_count}` in each
/// command argument and injects `ORBYN_SHARD_INDEX`, `ORBYN_SHARD_ZERO_INDEX`, and
/// `ORBYN_SHARD_COUNT` environment variables per shard.
pub fn plan_generic_shards(
    command_template: &[String],
    requested_shards: usize,
    image_override: Option<&str>,
    use_action_cache: bool,
) -> Result<ShardedTestPlan, WorkflowPlanError> {
    let shard_count = validate_shard_count(requested_shards)?;
    if command_template.is_empty() {
        return Err(WorkflowPlanError::NoTargetsForFramework("generic"));
    }
    for tok in command_template {
        validate_generic_token(tok)?;
    }
    let image = match image_override.map(str::trim) {
        Some(raw) => {
            validate_container_image_name(raw)?;
            raw.to_owned()
        }
        None => TestFramework::Generic.default_image().to_owned(),
    };

    let mut shards = Vec::with_capacity(shard_count);
    for zero_idx in 0..shard_count {
        let one_idx = zero_idx + 1;
        let zero_str = zero_idx.to_string();
        let one_str = one_idx.to_string();
        let count_str = shard_count.to_string();

        let expanded: Vec<String> = command_template
            .iter()
            .map(|arg| {
                arg.replace("{shard_index}", &one_str)
                    .replace("{shard_zero_index}", &zero_str)
                    .replace("{shard_count}", &count_str)
            })
            .collect();

        let mut env = BTreeMap::new();
        env.insert("ORBYN_SHARD_INDEX".to_owned(), one_str.clone());
        env.insert("ORBYN_SHARD_ZERO_INDEX".to_owned(), zero_str);
        env.insert("ORBYN_SHARD_COUNT".to_owned(), count_str.clone());

        shards.push(PlannedTestShard {
            shard_id: format!("shard-{zero_idx}"),
            shard_index: u32::try_from(zero_idx).unwrap_or(0),
            targets: vec![format!("shard-{one_str}/{count_str}")],
            command: expanded,
            image: image.clone(),
            estimated_ms: 10_000,
            use_action_cache,
            env,
        });
    }

    Ok(ShardedTestPlan {
        framework: TestFramework::Generic,
        image,
        idempotent: true,
        shards,
    })
}

/// Plans a deterministic, balanced multi-shard test execution matrix across Rust, JS/TS, Python, Go, or Generic commands.
pub fn plan_sharded_test_run(
    framework_override: Option<TestFramework>,
    input: &TestDiscoveryInput,
    requested_shards: usize,
    image_override: Option<&str>,
    use_action_cache: bool,
) -> Result<ShardedTestPlan, WorkflowPlanError> {
    let mut framework = match framework_override {
        Some(f) => f,
        None => detect_test_framework(input)?,
    };

    if framework == TestFramework::Generic {
        return plan_generic_shards(
            &input.generic_command,
            requested_shards,
            image_override,
            use_action_cache,
        );
    }

    // Cleanly downgrade CargoNextest -> Cargo when caller reports nextest binary absent or --check is requested.
    if framework == TestFramework::CargoNextest
        && (input.nextest_available == Some(false) || input.cargo_check)
    {
        framework = TestFramework::Cargo;
    } else if framework == TestFramework::Cargo
        && input.use_nextest
        && input.nextest_available != Some(false)
        && !input.cargo_check
    {
        framework = TestFramework::CargoNextest;
    }

    let image = match image_override.map(str::trim) {
        Some(raw) => {
            validate_container_image_name(raw)?;
            raw.to_owned()
        }
        None => framework.default_image().to_owned(),
    };

    let max_shards = requested_shards.clamp(1, MAX_SHARDS_CAP);
    let history = input.duration_history.as_ref();

    let shards = match framework {
        TestFramework::CargoNextest => {
            if !input.has_cargo_toml {
                return Err(WorkflowPlanError::NoTargetsForFramework("cargo-nextest"));
            }
            plan_cargo_nextest_shards(input, max_shards, &image, use_action_cache)?
        }
        TestFramework::Cargo => {
            if !input.has_cargo_toml {
                return Err(WorkflowPlanError::NoTargetsForFramework("cargo"));
            }
            plan_cargo_shards(input, max_shards, &image, use_action_cache, history)?
        }
        TestFramework::Pytest => {
            if !input.has_pytest_config && input.pytest_files.is_empty() {
                return Err(WorkflowPlanError::NoTargetsForFramework("pytest"));
            }
            let prefix = input.python_runner.pytest_prefix();
            plan_file_shards(
                &input.pytest_files,
                max_shards,
                &image,
                use_action_cache,
                history,
                |files| {
                    let mut cmd: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
                    cmd.push("--".to_owned());
                    cmd.extend(files.iter().cloned());
                    cmd
                },
                || prefix.iter().map(|s| (*s).to_owned()).collect(),
            )?
        }
        TestFramework::Vitest => {
            if !input.has_vitest_package_json && input.vitest_files.is_empty() {
                return Err(WorkflowPlanError::NoTargetsForFramework("vitest"));
            }
            let prefix = input.js_package_manager.exec_prefix();
            if input.prefer_native_sharding || (input.vitest_files.is_empty() && max_shards > 1) {
                for f in &input.vitest_files {
                    validate_test_file_path(&f.label)?;
                }
                plan_native_shard_flag_runs(
                    max_shards,
                    &image,
                    use_action_cache,
                    |one_idx, count| {
                        let mut cmd: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
                        cmd.push("vitest".to_owned());
                        cmd.push("run".to_owned());
                        if count > 1 {
                            cmd.push(format!("--shard={one_idx}/{count}"));
                        }
                        cmd
                    },
                )
            } else {
                plan_file_shards(
                    &input.vitest_files,
                    max_shards,
                    &image,
                    use_action_cache,
                    history,
                    |files| {
                        let mut cmd: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
                        cmd.push("vitest".to_owned());
                        cmd.push("run".to_owned());
                        cmd.push("--".to_owned());
                        cmd.extend(files.iter().cloned());
                        cmd
                    },
                    || {
                        let mut cmd: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
                        cmd.push("vitest".to_owned());
                        cmd.push("run".to_owned());
                        cmd
                    },
                )?
            }
        }
        TestFramework::Playwright => {
            if !input.has_playwright_config && input.playwright_files.is_empty() {
                return Err(WorkflowPlanError::NoTargetsForFramework("playwright"));
            }
            for f in &input.playwright_files {
                validate_test_file_path(&f.label)?;
            }
            let prefix = input.js_package_manager.exec_prefix();
            if max_shards > 1 {
                plan_native_shard_flag_runs(
                    max_shards,
                    &image,
                    use_action_cache,
                    |one_idx, count| {
                        let mut cmd: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
                        cmd.push("playwright".to_owned());
                        cmd.push("test".to_owned());
                        cmd.push(format!("--shard={one_idx}/{count}"));
                        cmd
                    },
                )
            } else {
                let mut cmd: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
                cmd.push("playwright".to_owned());
                cmd.push("test".to_owned());
                let targets = if input.playwright_files.is_empty() {
                    vec!["all".to_owned()]
                } else {
                    let mut files: Vec<String> = input
                        .playwright_files
                        .iter()
                        .map(|f| f.label.clone())
                        .collect();
                    files.sort();
                    cmd.extend(files.iter().cloned());
                    files
                };
                vec![PlannedTestShard {
                    shard_id: "shard-0".to_owned(),
                    shard_index: 0,
                    targets,
                    command: cmd,
                    image: image.clone(),
                    estimated_ms: 15_000,
                    use_action_cache,
                    env: BTreeMap::new(),
                }]
            }
        }
        TestFramework::GoTest => {
            if !input.has_go_mod && input.go_packages.is_empty() {
                return Err(WorkflowPlanError::NoTargetsForFramework("go-test"));
            }
            plan_go_shards(
                &input.go_packages,
                max_shards,
                &image,
                use_action_cache,
                history,
            )?
        }
        TestFramework::Generic => unreachable!("handled above"),
    };

    Ok(ShardedTestPlan {
        framework,
        image,
        idempotent: true,
        shards,
    })
}

fn plan_native_shard_flag_runs<F>(
    shard_count: usize,
    image: &str,
    use_action_cache: bool,
    build_cmd: F,
) -> Vec<PlannedTestShard>
where
    F: Fn(usize, usize) -> Vec<String>,
{
    (0..shard_count)
        .map(|zero_idx| {
            let one_idx = zero_idx + 1;
            PlannedTestShard {
                shard_id: format!("shard-{zero_idx}"),
                shard_index: u32::try_from(zero_idx).unwrap_or(0),
                targets: vec![format!("shard-{one_idx}/{shard_count}")],
                command: build_cmd(one_idx, shard_count),
                image: image.to_owned(),
                estimated_ms: 10_000,
                use_action_cache,
                env: BTreeMap::new(),
            }
        })
        .collect()
}

fn plan_cargo_nextest_shards(
    input: &TestDiscoveryInput,
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
) -> Result<Vec<PlannedTestShard>, WorkflowPlanError> {
    let cargo = &input.cargo;
    for arg in &input.cargo_filter_args {
        validate_cargo_filter_arg(arg)?;
    }

    let mut package_names = Vec::new();
    for c in &cargo.workspace_crates {
        validate_cargo_ident(&c.label)?;
        package_names.push(c.label.clone());
    }
    if let Some(root_name) = &cargo.root_package_name {
        validate_cargo_ident(root_name)?;
        if !package_names.iter().any(|p| p == root_name) && !package_names.is_empty() {
            package_names.push(root_name.clone());
        }
    }
    package_names.sort();

    let mut shards = Vec::with_capacity(max_shards + usize::from(input.cargo_clippy));
    for zero_idx in 0..max_shards {
        let one_idx = zero_idx + 1;
        let mut command = vec!["cargo".to_owned(), "nextest".to_owned(), "run".to_owned()];
        let targets = if package_names.is_empty() {
            if max_shards > 1 {
                vec![format!("partition:{one_idx}/{max_shards}")]
            } else {
                vec!["all".to_owned()]
            }
        } else {
            for name in &package_names {
                command.push("-p".to_owned());
                command.push(name.clone());
            }
            package_names.clone()
        };
        if max_shards > 1 {
            command.push("--partition".to_owned());
            command.push(format!("count:{one_idx}/{max_shards}"));
        }
        if !input.cargo_filter_args.is_empty() {
            command.push("--".to_owned());
            command.extend(input.cargo_filter_args.iter().cloned());
        }

        shards.push(PlannedTestShard {
            shard_id: format!("shard-{zero_idx}"),
            shard_index: u32::try_from(zero_idx).unwrap_or(0),
            targets,
            command,
            image: image.to_owned(),
            estimated_ms: estimate_ms(
                cargo.root_weight_bytes.max(4096) / (max_shards as u64).max(1),
            ),
            use_action_cache,
            env: BTreeMap::new(),
        });
    }

    if input.cargo_clippy {
        shards.push(build_cargo_clippy_shard(
            shards.len(),
            &package_names,
            image,
            use_action_cache,
        ));
    }

    Ok(shards)
}

fn build_cargo_clippy_shard(
    shard_idx: usize,
    package_names: &[String],
    image: &str,
    use_action_cache: bool,
) -> PlannedTestShard {
    let mut command = vec!["cargo".to_owned(), "clippy".to_owned()];
    if package_names.is_empty() {
        command.push("--workspace".to_owned());
    } else {
        for name in package_names {
            command.push("-p".to_owned());
            command.push(name.clone());
        }
    }
    command.extend([
        "--all-targets".to_owned(),
        "--".to_owned(),
        "-D".to_owned(),
        "warnings".to_owned(),
    ]);
    PlannedTestShard {
        shard_id: format!("shard-{shard_idx}"),
        shard_index: u32::try_from(shard_idx).unwrap_or(0),
        targets: vec!["clippy".to_owned()],
        command,
        image: image.to_owned(),
        estimated_ms: 10_000,
        use_action_cache,
        env: BTreeMap::new(),
    }
}

fn plan_cargo_shards(
    input: &TestDiscoveryInput,
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
    history: Option<&ShardDurationHistory>,
) -> Result<Vec<PlannedTestShard>, WorkflowPlanError> {
    let cargo = &input.cargo;
    for arg in &input.cargo_filter_args {
        validate_cargo_filter_arg(arg)?;
    }

    let mut package_names = Vec::new();
    let mut shards = if !cargo.workspace_crates.is_empty() {
        let mut units: Vec<CargoUnit> = Vec::with_capacity(cargo.workspace_crates.len() + 1);
        for c in &cargo.workspace_crates {
            validate_cargo_ident(&c.label)?;
            package_names.push(c.label.clone());
            let w = target_lpt_weight(&c.label, c.weight_bytes, history);
            units.push(CargoUnit::WorkspaceCrate {
                name: c.label.clone(),
                weight: w,
            });
        }
        if let Some(root_name) = &cargo.root_package_name {
            validate_cargo_ident(root_name)?;
            if !cargo.workspace_crates.iter().any(|c| &c.label == root_name) {
                package_names.push(root_name.clone());
                let w = target_lpt_weight(root_name, cargo.root_weight_bytes.max(1024), history);
                units.push(CargoUnit::WorkspaceCrate {
                    name: root_name.clone(),
                    weight: w,
                });
            }
        }
        pack_cargo_units(
            units,
            max_shards,
            image,
            use_action_cache,
            input.cargo_check,
            input.cargo_clippy,
            &input.cargo_filter_args,
        )
    } else if !input.cargo_check && max_shards > 1 && !cargo.integration_tests.is_empty() {
        let mut units = Vec::with_capacity(cargo.integration_tests.len() + 1);
        units.push(CargoUnit::LibAndBins {
            weight: target_lpt_weight("--lib", cargo.root_weight_bytes.max(1024), history),
        });
        for t in &cargo.integration_tests {
            validate_cargo_ident(&t.label)?;
            units.push(CargoUnit::IntegrationTest {
                stem: t.label.clone(),
                weight: target_lpt_weight(&t.label, t.weight_bytes.max(512), history),
            });
        }
        pack_cargo_units(
            units,
            max_shards,
            image,
            use_action_cache,
            false,
            false,
            &input.cargo_filter_args,
        )
    } else {
        let mut command = vec!["cargo".to_owned()];
        if input.cargo_check {
            if input.cargo_clippy {
                command.push("clippy".to_owned());
                command.push("--workspace".to_owned());
                command.push("--all-targets".to_owned());
                command.push("--".to_owned());
                command.push("-D".to_owned());
                command.push("warnings".to_owned());
            } else {
                command.push("check".to_owned());
                command.push("--workspace".to_owned());
                command.push("--all-targets".to_owned());
            }
        } else {
            command.push("test".to_owned());
            if !input.cargo_filter_args.is_empty() {
                command.push("--".to_owned());
                command.extend(input.cargo_filter_args.iter().cloned());
            }
        }
        vec![PlannedTestShard {
            shard_id: "shard-0".to_owned(),
            shard_index: 0,
            targets: vec!["all".to_owned()],
            command,
            image: image.to_owned(),
            estimated_ms: estimate_ms(cargo.root_weight_bytes.max(4096)),
            use_action_cache,
            env: BTreeMap::new(),
        }]
    };

    if input.cargo_clippy && !input.cargo_check {
        package_names.sort();
        shards.push(build_cargo_clippy_shard(
            shards.len(),
            &package_names,
            image,
            use_action_cache,
        ));
    }

    Ok(shards)
}

fn pack_cargo_units(
    mut units: Vec<CargoUnit>,
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
    check_only: bool,
    check_with_clippy: bool,
    filter_args: &[String],
) -> Vec<PlannedTestShard> {
    units.sort_by(|a, b| {
        b.weight()
            .cmp(&a.weight())
            .then_with(|| a.label().cmp(b.label()))
    });
    let bin_count = max_shards.clamp(1, units.len().max(1));
    let mut bins: Vec<(u64, Vec<CargoUnit>)> = (0..bin_count).map(|_| (0u64, Vec::new())).collect();

    for unit in units {
        let best_idx = min_bin_index(&bins);
        bins[best_idx].0 = bins[best_idx].0.saturating_add(unit.weight().max(512));
        bins[best_idx].1.push(unit);
    }

    bins.into_iter()
        .enumerate()
        .filter(|(_, (_, items))| !items.is_empty())
        .map(|(idx, (weight_ms, mut items))| {
            items.sort_by(|a, b| a.label().cmp(b.label()));
            let subcmd = if check_only {
                if check_with_clippy { "clippy" } else { "check" }
            } else {
                "test"
            };
            let mut command = vec!["cargo".to_owned(), subcmd.to_owned()];
            let mut targets = Vec::with_capacity(items.len());
            let mut has_lib = false;
            let mut crate_names = Vec::new();
            let mut test_stems = Vec::new();
            for item in items {
                targets.push(item.label().to_owned());
                match item {
                    CargoUnit::WorkspaceCrate { name, .. } => crate_names.push(name),
                    CargoUnit::LibAndBins { .. } => has_lib = true,
                    CargoUnit::IntegrationTest { stem, .. } => test_stems.push(stem),
                }
            }
            for name in crate_names {
                command.push("-p".to_owned());
                command.push(name);
            }
            if check_only {
                command.push("--all-targets".to_owned());
                if check_with_clippy {
                    command.push("--".to_owned());
                    command.push("-D".to_owned());
                    command.push("warnings".to_owned());
                }
            } else {
                if has_lib {
                    command.push("--lib".to_owned());
                    command.push("--bins".to_owned());
                }
                for stem in test_stems {
                    command.push("--test".to_owned());
                    command.push(stem);
                }
                if !filter_args.is_empty() {
                    command.push("--".to_owned());
                    command.extend(filter_args.iter().cloned());
                }
            }
            PlannedTestShard {
                shard_id: format!("shard-{idx}"),
                shard_index: u32::try_from(idx).unwrap_or(0),
                targets,
                command,
                image: image.to_owned(),
                estimated_ms: estimate_ms(weight_ms),
                use_action_cache,
                env: BTreeMap::new(),
            }
        })
        .collect()
}

fn plan_go_shards(
    packages: &[TestTarget],
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
    history: Option<&ShardDurationHistory>,
) -> Result<Vec<PlannedTestShard>, WorkflowPlanError> {
    for pkg in packages {
        validate_go_package_path(&pkg.label)?;
    }
    if packages.is_empty() {
        return Ok(vec![PlannedTestShard {
            shard_id: "shard-0".to_owned(),
            shard_index: 0,
            targets: vec!["./...".to_owned()],
            command: vec!["go".to_owned(), "test".to_owned(), "./...".to_owned()],
            image: image.to_owned(),
            estimated_ms: 10_000,
            use_action_cache,
            env: BTreeMap::new(),
        }]);
    }
    plan_weighted_targets(
        packages,
        max_shards,
        image,
        use_action_cache,
        history,
        |pkgs| {
            let mut cmd = vec!["go".to_owned(), "test".to_owned()];
            cmd.extend(pkgs.iter().cloned());
            cmd
        },
    )
}

fn plan_file_shards<F, D>(
    files: &[TestTarget],
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
    history: Option<&ShardDurationHistory>,
    build_cmd: F,
    fallback_cmd: D,
) -> Result<Vec<PlannedTestShard>, WorkflowPlanError>
where
    F: Fn(&[String]) -> Vec<String>,
    D: Fn() -> Vec<String>,
{
    for f in files {
        validate_test_file_path(&f.label)?;
    }
    if files.is_empty() {
        return Ok(vec![PlannedTestShard {
            shard_id: "shard-0".to_owned(),
            shard_index: 0,
            targets: vec!["all".to_owned()],
            command: fallback_cmd(),
            image: image.to_owned(),
            estimated_ms: estimate_ms(4096),
            use_action_cache,
            env: BTreeMap::new(),
        }]);
    }

    plan_weighted_targets(
        files,
        max_shards,
        image,
        use_action_cache,
        history,
        build_cmd,
    )
}

fn plan_weighted_targets<F>(
    targets: &[TestTarget],
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
    history: Option<&ShardDurationHistory>,
    build_cmd: F,
) -> Result<Vec<PlannedTestShard>, WorkflowPlanError>
where
    F: Fn(&[String]) -> Vec<String>,
{
    let mut weighted: Vec<(String, u64)> = targets
        .iter()
        .map(|t| {
            (
                t.label.clone(),
                target_lpt_weight(&t.label, t.weight_bytes.max(512), history),
            )
        })
        .collect();
    weighted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let bin_count = max_shards.clamp(1, weighted.len());
    let mut bins: Vec<(u64, Vec<String>)> = (0..bin_count).map(|_| (0u64, Vec::new())).collect();
    for (label, dur_weight) in weighted {
        let best_idx = min_bin_index(&bins);
        bins[best_idx].0 = bins[best_idx].0.saturating_add(dur_weight.max(512));
        bins[best_idx].1.push(label);
    }

    Ok(bins
        .into_iter()
        .enumerate()
        .filter(|(_, (_, items))| !items.is_empty())
        .map(|(idx, (weight, mut items))| {
            items.sort();
            let command = build_cmd(&items);
            PlannedTestShard {
                shard_id: format!("shard-{idx}"),
                shard_index: u32::try_from(idx).unwrap_or(0),
                targets: items,
                command,
                image: image.to_owned(),
                estimated_ms: estimate_ms(weight),
                use_action_cache,
                env: BTreeMap::new(),
            }
        })
        .collect())
}

fn target_lpt_weight(
    label: &str,
    weight_bytes: u64,
    history: Option<&ShardDurationHistory>,
) -> u64 {
    if let Some(h) = history
        && h.entries.contains_key(label)
    {
        return h
            .estimate_ms(label, estimate_ms(weight_bytes))
            .saturating_mul(64);
    }
    weight_bytes
}

fn min_bin_index<T>(bins: &[(u64, Vec<T>)]) -> usize {
    bins.iter()
        .enumerate()
        .min_by(|(ia, (wa, _)), (ib, (wb, _))| wa.cmp(wb).then_with(|| ia.cmp(ib)))
        .map(|(idx, _)| idx)
        .unwrap_or(0)
}

const fn estimate_ms(weight_bytes: u64) -> u64 {
    let raw = weight_bytes / 64;
    if raw < 1_000 {
        1_000
    } else if raw > 600_000 {
        600_000
    } else {
        raw
    }
}

/// Curated container + command + GPU/VRAM preset shared across CLI (`--preset`), MCP, and Desktop UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkloadPreset {
    pub id: &'static str,
    pub aliases: &'static [&'static str],
    pub label: &'static str,
    pub category: PresetCategory,
    pub image: &'static str,
    pub default_command: &'static [&'static str],
    pub command_template: &'static str,
    pub recommended_shards: u32,
    pub supports_affected: bool,
    pub cache_ecosystems: &'static [CacheEcosystem],
    pub requires_gpu: bool,
    pub min_vram_bytes: u64,
    pub description: &'static str,
}

impl WorkloadPreset {
    /// Converts this static preset into a wire-serializable [`WorkloadPresetView`].
    pub fn to_view(&self) -> WorkloadPresetView {
        WorkloadPresetView {
            id: self.id.to_owned(),
            aliases: self.aliases.iter().map(|s| (*s).to_owned()).collect(),
            category: self.category,
            title: self.label.to_owned(),
            description: self.description.to_owned(),
            command_template: self.command_template.to_owned(),
            default_image: self.image.to_owned(),
            recommended_shards: self.recommended_shards,
            supports_affected: self.supports_affected,
            cache_ecosystems: self.cache_ecosystems.to_vec(),
        }
    }
}

const RUST_CHECK_CMD: &[&str] = &["cargo", "check", "--workspace", "--all-targets"];
const RUST_TEST_CMD: &[&str] = &["cargo", "nextest", "run"];
const WEB_CHECK_CMD: &[&str] = &["npx", "tsc", "--noEmit"];
const WEB_TEST_CMD: &[&str] = &["npx", "vitest", "run"];
const PLAYWRIGHT_E2E_CMD: &[&str] = &["npx", "playwright", "test"];
const PYTHON_TEST_CMD: &[&str] = &["pytest"];
const GO_TEST_CMD: &[&str] = &["go", "test", "./..."];
const WHISPER_CMD: &[&str] = &[
    "sh",
    "-c",
    "whisper audio.wav --model small --output_dir out",
];
const PYTORCH_CUDA_CMD: &[&str] = &[
    "python3",
    "-c",
    "import torch; print(torch.cuda.is_available(), torch.cuda.device_count())",
];
const LLAMA_CPP_CMD: &[&str] = &["llama-cli", "-m", "model.gguf", "-p", "Hello", "-n", "128"];

const RUST_ECOSYSTEMS: &[CacheEcosystem] = &[CacheEcosystem::Rust];
const NODE_ECOSYSTEMS: &[CacheEcosystem] = &[CacheEcosystem::Node];
const PYTHON_ECOSYSTEMS: &[CacheEcosystem] = &[CacheEcosystem::Python];
const GO_ECOSYSTEMS: &[CacheEcosystem] = &[CacheEcosystem::Go];
const CXX_ECOSYSTEMS: &[CacheEcosystem] = &[CacheEcosystem::Cxx];

const WORKLOAD_PRESETS: [WorkloadPreset; 10] = [
    WorkloadPreset {
        id: "rust-check",
        aliases: &[],
        label: "Rust Check",
        category: PresetCategory::BuildTest,
        image: "rust:1.86-slim",
        default_command: RUST_CHECK_CMD,
        command_template: "cargo check --workspace --all-targets",
        recommended_shards: 1,
        supports_affected: true,
        cache_ecosystems: RUST_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run `cargo check --workspace --all-targets` (plus optional `cargo clippy`) with warm Cargo/sccache caches.",
    },
    WorkloadPreset {
        id: "rust-test",
        aliases: &["cargo-nextest", "cargo-test"],
        label: "Rust Test",
        category: PresetCategory::BuildTest,
        image: "rust:1.86-slim",
        default_command: RUST_TEST_CMD,
        command_template: "cargo nextest run --partition count:{shard_index}/{shard_count}",
        recommended_shards: 4,
        supports_affected: true,
        cache_ecosystems: RUST_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run Rust tests via `cargo nextest run` (or `cargo test` fallback) with warm Cargo/sccache caches.",
    },
    WorkloadPreset {
        id: "web-check",
        aliases: &[],
        label: "Web Check",
        category: PresetCategory::BuildTest,
        image: "node:22-alpine",
        default_command: WEB_CHECK_CMD,
        command_template: "npx tsc --noEmit && npx eslint --cache .",
        recommended_shards: 1,
        supports_affected: true,
        cache_ecosystems: NODE_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Typecheck (`tsgo`/`tsc`) and lint (`eslint --cache`) JS/TS workspaces with warm Node caches.",
    },
    WorkloadPreset {
        id: "web-test",
        aliases: &["node-vitest"],
        label: "Web Test (Vitest)",
        category: PresetCategory::BuildTest,
        image: "node:22-alpine",
        default_command: WEB_TEST_CMD,
        command_template: "npx vitest run --shard={shard_index}/{shard_count}",
        recommended_shards: 4,
        supports_affected: true,
        cache_ecosystems: NODE_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run JavaScript/TypeScript unit tests sharded with Vitest in Node 22.",
    },
    WorkloadPreset {
        id: "playwright-e2e",
        aliases: &[],
        label: "Playwright E2E",
        category: PresetCategory::BuildTest,
        image: "mcr.microsoft.com/playwright:v1.50.0-noble",
        default_command: PLAYWRIGHT_E2E_CMD,
        command_template: "npx playwright test --shard={shard_index}/{shard_count}",
        recommended_shards: 4,
        supports_affected: true,
        cache_ecosystems: NODE_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run browser end-to-end tests sharded with Playwright and cached browser binaries.",
    },
    WorkloadPreset {
        id: "python-test",
        aliases: &["python-pytest"],
        label: "Python Test (Pytest)",
        category: PresetCategory::BuildTest,
        image: "python:3.12-slim",
        default_command: PYTHON_TEST_CMD,
        command_template: "pytest",
        recommended_shards: 4,
        supports_affected: true,
        cache_ecosystems: PYTHON_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run duration-balanced Python test suites via pytest (`uv`/`venv`/system) with warm uv/pip caches.",
    },
    WorkloadPreset {
        id: "go-test",
        aliases: &[],
        label: "Go Test",
        category: PresetCategory::BuildTest,
        image: "golang:1.24-bookworm",
        default_command: GO_TEST_CMD,
        command_template: "go test ./...",
        recommended_shards: 4,
        supports_affected: true,
        cache_ecosystems: GO_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run Go package tests (`go test ./...`) with warm GOCACHE and GOMODCACHE mounts.",
    },
    WorkloadPreset {
        id: "whisper-transcribe",
        aliases: &[],
        label: "Whisper",
        category: PresetCategory::AiBatch,
        image: "python:3.12-slim",
        default_command: WHISPER_CMD,
        command_template: "sh -c 'whisper audio.wav --model small --output_dir out'",
        recommended_shards: 1,
        supports_affected: false,
        cache_ecosystems: PYTHON_ECOSYSTEMS,
        requires_gpu: false,
        min_vram_bytes: 4 * GIB,
        description: "Whisper audio transcription (GPU optional; 4 GiB VRAM recommended).",
    },
    WorkloadPreset {
        id: "pytorch-cuda",
        aliases: &[],
        label: "PyTorch GPU",
        category: PresetCategory::AiBatch,
        image: "pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime",
        default_command: PYTORCH_CUDA_CMD,
        command_template: "python3 -c 'import torch; print(torch.cuda.is_available(), torch.cuda.device_count())'",
        recommended_shards: 1,
        supports_affected: false,
        cache_ecosystems: PYTHON_ECOSYSTEMS,
        requires_gpu: true,
        min_vram_bytes: 8 * GIB,
        description: "PyTorch CUDA inference or evals requiring at least 8 GiB VRAM.",
    },
    WorkloadPreset {
        id: "llama-cpp-batch",
        aliases: &[],
        label: "llama.cpp",
        category: PresetCategory::AiBatch,
        image: "ghcr.io/ggml-org/llama.cpp:full-cuda",
        default_command: LLAMA_CPP_CMD,
        command_template: "llama-cli -m model.gguf -p Hello -n 128",
        recommended_shards: 1,
        supports_affected: false,
        cache_ecosystems: CXX_ECOSYSTEMS,
        requires_gpu: true,
        min_vram_bytes: 8 * GIB,
        description: "Quantized GGUF batch inference via llama.cpp CUDA (>= 8 GiB VRAM).",
    },
];

/// Returns all built-in build/test and AI workload presets in display order.
pub fn workload_presets() -> &'static [WorkloadPreset] {
    &WORKLOAD_PRESETS
}

/// Converts all built-in presets into wire-serializable [`WorkloadPresetView`] records.
pub fn workload_preset_views() -> Vec<WorkloadPresetView> {
    WORKLOAD_PRESETS
        .iter()
        .map(WorkloadPreset::to_view)
        .collect()
}

/// Looks up a built-in workload preset by its kebab-case `id` or alias (ASCII case-insensitive).
pub fn find_workload_preset(id: &str) -> Option<&'static WorkloadPreset> {
    let needle = id.trim();
    WORKLOAD_PRESETS.iter().find(|p| {
        p.id.eq_ignore_ascii_case(needle)
            || p.aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(needle))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(label: &str, weight_bytes: u64) -> TestTarget {
        TestTarget {
            label: label.to_owned(),
            weight_bytes,
        }
    }

    #[test]
    fn detects_cargo_vitest_playwright_pytest_and_go_deterministically() {
        let cargo = TestDiscoveryInput {
            has_cargo_toml: true,
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&cargo), Ok(TestFramework::Cargo));

        let nextest = TestDiscoveryInput {
            has_cargo_toml: true,
            use_nextest: true,
            ..TestDiscoveryInput::default()
        };
        assert_eq!(
            detect_test_framework(&nextest),
            Ok(TestFramework::CargoNextest)
        );

        let vitest = TestDiscoveryInput {
            has_vitest_package_json: true,
            vitest_files: vec![target("src/app.test.ts", 2048)],
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&vitest), Ok(TestFramework::Vitest));

        let playwright = TestDiscoveryInput {
            has_playwright_config: true,
            ..TestDiscoveryInput::default()
        };
        assert_eq!(
            detect_test_framework(&playwright),
            Ok(TestFramework::Playwright)
        );

        let pytest = TestDiscoveryInput {
            has_pytest_config: true,
            pytest_files: vec![target("tests/test_api.py", 1024)],
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&pytest), Ok(TestFramework::Pytest));

        let go = TestDiscoveryInput {
            has_go_mod: true,
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&go), Ok(TestFramework::GoTest));

        assert_eq!(
            detect_test_framework(&TestDiscoveryInput::default()),
            Err(WorkflowPlanError::UnsupportedWorkspace)
        );
    }

    #[test]
    fn parses_cargo_toml_and_package_json_vitest() {
        let workspace_toml = r#"
            [workspace]
            resolver = "3"
            members = [
              "crates/alpha",
              'crates/beta',
            ]
        "#;
        let (pkg, members) = parse_cargo_toml_summary(workspace_toml);
        assert_eq!(pkg, None);
        assert_eq!(members, vec!["crates/alpha", "crates/beta"]);

        let pkg_toml = "[package]\nname = \"demo-crate\"\nversion = \"0.1.0\"\n";
        let (pkg2, members2) = parse_cargo_toml_summary(pkg_toml);
        assert_eq!(pkg2.as_deref(), Some("demo-crate"));
        assert!(members2.is_empty());

        assert!(package_json_uses_vitest(
            r#"{"devDependencies": {"vitest": "^3.0.0"}}"#
        ));
        assert!(!package_json_uses_vitest(
            r#"{"dependencies": {"react": "^19"}}"#
        ));
        assert!(package_json_uses_playwright(
            r#"{"devDependencies": {"@playwright/test": "^1.50.0"}}"#
        ));
    }

    #[test]
    fn plans_balanced_cargo_pytest_and_vitest_shards_with_action_cache() {
        let cargo_in = TestDiscoveryInput {
            has_cargo_toml: true,
            cargo: CargoDiscovery {
                workspace_crates: vec![
                    target("crate-a", 100_000),
                    target("crate-b", 40_000),
                    target("crate-c", 30_000),
                    target("crate-d", 20_000),
                ],
                root_package_name: Some("root-app".to_owned()),
                root_weight_bytes: 5_000,
                integration_tests: vec![],
            },
            ..TestDiscoveryInput::default()
        };
        let plan = plan_sharded_test_run(None, &cargo_in, 2, None, true).expect("cargo plan");
        assert_eq!(plan.framework, TestFramework::Cargo);
        assert_eq!(plan.image, "rust:1.86-slim");
        assert!(plan.idempotent);
        assert_eq!(plan.shards.len(), 2);
        assert_eq!(
            plan.shards[0].command,
            vec!["cargo", "test", "-p", "crate-a"]
        );
        assert_eq!(
            plan.shards[1].command,
            vec![
                "cargo", "test", "-p", "crate-b", "-p", "crate-c", "-p", "crate-d", "-p",
                "root-app",
            ]
        );
        assert!(
            plan.shards
                .iter()
                .all(|s| !s.command.contains(&"--lib".to_owned()))
        );
        assert!(plan.shards.iter().all(|s| s.use_action_cache));

        let pytest_in = TestDiscoveryInput {
            has_pytest_config: true,
            pytest_files: vec![
                target("tests/test_a.py", 5000),
                target("tests/test_b.py", 3000),
                target("tests/test_c.py", 2000),
            ],
            ..TestDiscoveryInput::default()
        };
        let py_plan =
            plan_sharded_test_run(Some(TestFramework::Pytest), &pytest_in, 2, None, false)
                .expect("pytest plan");
        assert_eq!(py_plan.shards.len(), 2);
        assert_eq!(
            py_plan.shards[0].command,
            vec!["pytest", "--", "tests/test_a.py"]
        );
        assert_eq!(
            py_plan.shards[1].command,
            vec!["pytest", "--", "tests/test_b.py", "tests/test_c.py"]
        );
        assert!(py_plan.shards.iter().all(|s| !s.use_action_cache));

        let vitest_in = TestDiscoveryInput {
            has_vitest_package_json: true,
            vitest_files: vec![
                target("src/a.test.ts", 4000),
                target("src/b.spec.tsx", 1000),
            ],
            ..TestDiscoveryInput::default()
        };
        let vi_plan = plan_sharded_test_run(None, &vitest_in, 4, Some("node:22-bookworm"), true)
            .expect("vitest plan");
        assert_eq!(vi_plan.framework, TestFramework::Vitest);
        assert_eq!(vi_plan.image, "node:22-bookworm");
        assert_eq!(vi_plan.shards.len(), 2);
        assert_eq!(
            vi_plan.shards[0].command,
            vec!["npx", "vitest", "run", "--", "src/a.test.ts"]
        );
    }

    #[test]
    fn plans_nextest_partition_and_fallback_plus_check_and_clippy() {
        let nextest_in = TestDiscoveryInput {
            has_cargo_toml: true,
            use_nextest: true,
            cargo: CargoDiscovery {
                workspace_crates: vec![target("alpha", 10_000), target("beta", 5_000)],
                ..CargoDiscovery::default()
            },
            cargo_filter_args: vec!["smoke".to_owned()],
            cargo_clippy: true,
            ..TestDiscoveryInput::default()
        };
        let plan = plan_sharded_test_run(None, &nextest_in, 3, None, true).expect("nextest plan");
        assert_eq!(plan.framework, TestFramework::CargoNextest);
        assert_eq!(plan.shards.len(), 4);
        assert_eq!(
            plan.shards[0].command,
            vec![
                "cargo",
                "nextest",
                "run",
                "-p",
                "alpha",
                "-p",
                "beta",
                "--partition",
                "count:1/3",
                "--",
                "smoke"
            ]
        );
        assert_eq!(
            plan.shards[2].command,
            vec![
                "cargo",
                "nextest",
                "run",
                "-p",
                "alpha",
                "-p",
                "beta",
                "--partition",
                "count:3/3",
                "--",
                "smoke"
            ]
        );
        assert_eq!(
            plan.shards[3].command,
            vec![
                "cargo",
                "clippy",
                "-p",
                "alpha",
                "-p",
                "beta",
                "--all-targets",
                "--",
                "-D",
                "warnings"
            ]
        );

        // Clean fallback to `cargo test` when nextest binary is absent.
        let mut fallback_in = nextest_in;
        fallback_in.nextest_available = Some(false);
        fallback_in.cargo_clippy = false;
        let fb_plan = plan_sharded_test_run(
            Some(TestFramework::CargoNextest),
            &fallback_in,
            2,
            None,
            true,
        )
        .expect("fallback plan");
        assert_eq!(fb_plan.framework, TestFramework::Cargo);
        assert_eq!(fb_plan.shards[0].command[0..2], ["cargo", "test"]);

        // `--check` mode uses `cargo check` instead of `cargo test`.
        let check_in = TestDiscoveryInput {
            has_cargo_toml: true,
            cargo_check: true,
            ..TestDiscoveryInput::default()
        };
        let check_plan =
            plan_sharded_test_run(Some(TestFramework::Cargo), &check_in, 1, None, true)
                .expect("check plan");
        assert_eq!(
            check_plan.shards[0].command,
            vec!["cargo", "check", "--workspace", "--all-targets"]
        );
    }

    #[test]
    fn plans_vitest_playwright_with_package_managers_and_native_shards() {
        let pm = JsPackageManager::from_lockfiles(&["pnpm-lock.yaml".to_owned()]);
        assert_eq!(pm, JsPackageManager::Pnpm);
        assert_eq!(
            JsPackageManager::from_lockfiles(&["apps/web/yarn.lock".to_owned()]),
            JsPackageManager::Yarn
        );
        assert_eq!(
            JsPackageManager::from_lockfiles(&["bun.lock".to_owned()]),
            JsPackageManager::Bun
        );

        let vitest_native = TestDiscoveryInput {
            has_vitest_package_json: true,
            js_package_manager: JsPackageManager::Pnpm,
            prefer_native_sharding: true,
            ..TestDiscoveryInput::default()
        };
        let v_plan =
            plan_sharded_test_run(Some(TestFramework::Vitest), &vitest_native, 3, None, true)
                .expect("vitest native shards");
        assert_eq!(v_plan.shards.len(), 3);
        assert_eq!(
            v_plan.shards[1].command,
            vec!["pnpm", "exec", "vitest", "run", "--shard=2/3"]
        );

        let pw_in = TestDiscoveryInput {
            has_playwright_config: true,
            js_package_manager: JsPackageManager::Bun,
            ..TestDiscoveryInput::default()
        };
        let pw_plan = plan_sharded_test_run(None, &pw_in, 4, None, true).expect("playwright plan");
        assert_eq!(pw_plan.framework, TestFramework::Playwright);
        assert_eq!(pw_plan.image, "mcr.microsoft.com/playwright:v1.50.0-noble");
        assert_eq!(pw_plan.shards.len(), 4);
        assert_eq!(
            pw_plan.shards[0].command,
            vec!["bunx", "playwright", "test", "--shard=1/4"]
        );
        assert_eq!(
            pw_plan.shards[3].command,
            vec!["bunx", "playwright", "test", "--shard=4/4"]
        );
    }

    #[test]
    fn plans_pytest_lpt_with_duration_history_and_uv_runner() {
        let mut hist = ShardDurationHistory::default();
        // Make `test_small_but_slow.py` much slower than `test_big_but_fast.py`!
        hist.record_observation("tests/test_small_but_slow.py", 90_000);
        hist.record_observation("tests/test_big_but_fast.py", 2_000);
        hist.record_observation("tests/test_medium.py", 30_000);

        let py_in = TestDiscoveryInput {
            has_pytest_config: true,
            python_runner: PythonRunner::Uv,
            pytest_files: vec![
                target("tests/test_big_but_fast.py", 500_000),
                target("tests/test_small_but_slow.py", 500),
                target("tests/test_medium.py", 10_000),
            ],
            duration_history: Some(hist),
            ..TestDiscoveryInput::default()
        };

        let plan = plan_sharded_test_run(Some(TestFramework::Pytest), &py_in, 2, None, true)
            .expect("pytest lpt");
        assert_eq!(plan.shards.len(), 2);
        // Slowest historical file gets its own shard, other two share the second shard.
        assert_eq!(
            plan.shards[0].command,
            vec!["uv", "run", "pytest", "--", "tests/test_small_but_slow.py"]
        );
        assert_eq!(plan.shards[0].estimated_ms, 90_000);
        assert_eq!(
            plan.shards[1].command,
            vec![
                "uv",
                "run",
                "pytest",
                "--",
                "tests/test_big_but_fast.py",
                "tests/test_medium.py"
            ]
        );
        assert_eq!(plan.shards[1].estimated_ms, 32_000);

        let venv_in = TestDiscoveryInput {
            has_pytest_config: true,
            python_runner: PythonRunner::Venv,
            ..TestDiscoveryInput::default()
        };
        let venv_plan =
            plan_sharded_test_run(Some(TestFramework::Pytest), &venv_in, 1, None, false)
                .expect("venv");
        assert_eq!(venv_plan.shards[0].command, vec![".venv/bin/pytest"]);
    }

    #[test]
    fn plans_go_test_single_and_package_sharded() {
        let single_go = TestDiscoveryInput {
            has_go_mod: true,
            ..TestDiscoveryInput::default()
        };
        let single = plan_sharded_test_run(None, &single_go, 4, None, true).expect("single go");
        assert_eq!(single.framework, TestFramework::GoTest);
        assert_eq!(single.image, "golang:1.24-bookworm");
        assert_eq!(single.shards.len(), 1);
        assert_eq!(single.shards[0].command, vec!["go", "test", "./..."]);

        let multi_go = TestDiscoveryInput {
            has_go_mod: true,
            go_packages: vec![
                target("./pkg/engine", 80_000),
                target("./pkg/api", 40_000),
                target("./pkg/auth", 20_000),
            ],
            ..TestDiscoveryInput::default()
        };
        let multi = plan_sharded_test_run(Some(TestFramework::GoTest), &multi_go, 2, None, true)
            .expect("multi go");
        assert_eq!(multi.shards.len(), 2);
        assert_eq!(multi.shards[0].command, vec!["go", "test", "./pkg/engine"]);
        assert_eq!(
            multi.shards[1].command,
            vec!["go", "test", "./pkg/api", "./pkg/auth"]
        );
    }

    #[test]
    fn plans_generic_shards_with_placeholders_env_vars_and_bounds_validation() {
        assert_eq!(
            plan_generic_shards(&["./run.sh".into()], 0, None, false),
            Err(WorkflowPlanError::InvalidShardCount {
                requested: 0,
                max: 64
            })
        );
        assert_eq!(
            plan_generic_shards(&["./run.sh".into()], 65, None, false),
            Err(WorkflowPlanError::InvalidShardCount {
                requested: 65,
                max: 64
            })
        );

        let generic_in = TestDiscoveryInput {
            generic_command: vec![
                "python3".into(),
                "runner.py".into(),
                "--part={shard_index}/{shard_count}".into(),
                "--zero={shard_zero_index}".into(),
            ],
            ..TestDiscoveryInput::default()
        };
        let plan = plan_sharded_test_run(Some(TestFramework::Generic), &generic_in, 3, None, true)
            .expect("generic plan");
        assert_eq!(plan.framework, TestFramework::Generic);
        assert_eq!(plan.shards.len(), 3);
        assert_eq!(
            plan.shards[0].command,
            vec!["python3", "runner.py", "--part=1/3", "--zero=0"]
        );
        assert_eq!(
            plan.shards[0]
                .env
                .get("ORBYN_SHARD_INDEX")
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            plan.shards[0]
                .env
                .get("ORBYN_SHARD_ZERO_INDEX")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            plan.shards[0]
                .env
                .get("ORBYN_SHARD_COUNT")
                .map(String::as_str),
            Some("3")
        );
        assert_eq!(
            plan.shards[2].command,
            vec!["python3", "runner.py", "--part=3/3", "--zero=2"]
        );
        assert_eq!(
            plan.shards[2]
                .env
                .get("ORBYN_SHARD_INDEX")
                .map(String::as_str),
            Some("3")
        );
        assert_eq!(
            plan.shards[2]
                .env
                .get("ORBYN_SHARD_ZERO_INDEX")
                .map(String::as_str),
            Some("2")
        );
    }

    #[test]
    fn rejects_flag_injection_in_targets_and_invalid_images() {
        let bad_pytest = TestDiscoveryInput {
            has_pytest_config: true,
            pytest_files: vec![target("--k=evil", 1000)],
            ..TestDiscoveryInput::default()
        };
        assert_eq!(
            plan_sharded_test_run(Some(TestFramework::Pytest), &bad_pytest, 2, None, true),
            Err(WorkflowPlanError::UnsafeTarget("--k=evil".into()))
        );

        let bad_cargo = TestDiscoveryInput {
            has_cargo_toml: true,
            cargo: CargoDiscovery {
                workspace_crates: vec![target("-p", 1000)],
                ..CargoDiscovery::default()
            },
            ..TestDiscoveryInput::default()
        };
        assert_eq!(
            plan_sharded_test_run(Some(TestFramework::Cargo), &bad_cargo, 2, None, true),
            Err(WorkflowPlanError::UnsafeTarget("-p".into()))
        );

        let ok_in = TestDiscoveryInput {
            has_pytest_config: true,
            ..TestDiscoveryInput::default()
        };
        for bad_img in ["", "-privileged", "bad image", "bad\nimg"] {
            assert_eq!(
                plan_sharded_test_run(None, &ok_in, 1, Some(bad_img), true),
                Err(WorkflowPlanError::InvalidImage),
                "{bad_img:?}"
            );
        }
        let long_img = "a".repeat(257);
        assert_eq!(
            plan_sharded_test_run(None, &ok_in, 1, Some(&long_img), true),
            Err(WorkflowPlanError::InvalidImage)
        );
    }

    #[test]
    fn workload_presets_contain_all_ten_build_and_ai_presets_and_aliases() {
        let all = workload_presets();
        assert_eq!(all.len(), 10);
        let ids: Vec<&str> = all.iter().map(|p| p.id).collect();
        assert_eq!(
            ids,
            vec![
                "rust-check",
                "rust-test",
                "web-check",
                "web-test",
                "playwright-e2e",
                "python-test",
                "go-test",
                "whisper-transcribe",
                "pytorch-cuda",
                "llama-cpp-batch",
            ]
        );

        // Legacy preset aliases resolve cleanly to new canonical IDs.
        let vitest_alias = find_workload_preset("node-vitest").expect("node-vitest alias");
        assert_eq!(vitest_alias.id, "web-test");
        assert_eq!(vitest_alias.category, PresetCategory::BuildTest);
        assert!(vitest_alias.supports_affected);

        let pytest_alias = find_workload_preset("python-pytest").expect("python-pytest alias");
        assert_eq!(pytest_alias.id, "python-test");
        assert_eq!(pytest_alias.category, PresetCategory::BuildTest);
        assert!(pytest_alias.supports_affected);

        let views = workload_preset_views();
        assert_eq!(views.len(), 10);
        assert_eq!(views[0].id, "rust-check");
        assert_eq!(views[0].cache_ecosystems, vec![CacheEcosystem::Rust]);
        assert_eq!(views[4].id, "playwright-e2e");
        assert_eq!(views[6].id, "go-test");
        assert_eq!(views[6].cache_ecosystems, vec![CacheEcosystem::Go]);

        let pytorch = find_workload_preset("pytorch-cuda").expect("pytorch preset");
        assert_eq!(pytorch.category, PresetCategory::AiBatch);
        assert!(pytorch.requires_gpu);
        assert_eq!(pytorch.min_vram_bytes, 8 * GIB);
        let whisper = find_workload_preset("WHISPER-TRANSCRIBE").expect("case insensitive");
        assert_eq!(whisper.category, PresetCategory::AiBatch);
        assert!(!whisper.requires_gpu);
        assert_eq!(whisper.min_vram_bytes, 4 * GIB);
    }
}
