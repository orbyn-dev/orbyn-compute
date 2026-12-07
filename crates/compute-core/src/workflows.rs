//! Pure, deterministic developer-workflow planning (`orbyn-compute test` sharding)
//! and curated build / AI workload presets with zero OS, disk, or network I/O.

use serde::{Deserialize, Serialize};

const GIB: u64 = 1024 * 1024 * 1024;
const MAX_SHARDS_CAP: usize = 64;

/// Supported test runner frameworks auto-detected by `orbyn-compute test`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestFramework {
    Cargo,
    Pytest,
    Vitest,
}

impl TestFramework {
    /// Default container image used when the caller does not pass `--image`.
    pub const fn default_image(self) -> &'static str {
        match self {
            Self::Cargo => "rust:1.86-slim",
            Self::Pytest => "python:3.12-slim",
            Self::Vitest => "node:22-alpine",
        }
    }

    /// Lowercase identifier for CLI / JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Pytest => "pytest",
            Self::Vitest => "vitest",
        }
    }
}

/// Discovered unit (crate, integration test file, or JS/Python test file) with file-size weight.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestTarget {
    /// Crate name, `--test <stem>`, `--lib`, or workspace-relative POSIX file path.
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
    pub has_pytest_config: bool,
    pub pytest_files: Vec<TestTarget>,
    pub has_vitest_package_json: bool,
    pub vitest_files: Vec<TestTarget>,
}

/// One deterministic shard emitted by [`plan_sharded_test_run`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedTestShard {
    pub shard_id: String,
    pub shard_index: u32,
    pub targets: Vec<String>,
    pub command: Vec<String>,
    pub image: String,
    pub estimated_ms: u64,
    pub use_action_cache: bool,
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
        "could not detect Cargo (`Cargo.toml`), Pytest (`pyproject.toml`/`pytest.ini`/`tests/`), or Vitest (`package.json`) in workspace"
    )]
    UnsupportedWorkspace,
    #[error("selected framework `{0}` found no runnable manifest or test files in workspace")]
    NoTargetsForFramework(&'static str),
    #[error(
        "container image must be 1..=256 non-whitespace printable characters and cannot start with '-'"
    )]
    InvalidImage,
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

fn validate_test_file_path(raw: &str) -> Result<(), WorkflowPlanError> {
    if raw.is_empty() || raw.starts_with('-') || raw.chars().any(|c| c.is_control() || c == '\0') {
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
        return Ok(TestFramework::Cargo);
    }
    if input.has_vitest_package_json || !input.vitest_files.is_empty() {
        return Ok(TestFramework::Vitest);
    }
    if input.has_pytest_config || !input.pytest_files.is_empty() {
        return Ok(TestFramework::Pytest);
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

/// Plans a deterministic, LPT size-balanced multi-shard test execution matrix.
pub fn plan_sharded_test_run(
    framework_override: Option<TestFramework>,
    input: &TestDiscoveryInput,
    requested_shards: usize,
    image_override: Option<&str>,
    use_action_cache: bool,
) -> Result<ShardedTestPlan, WorkflowPlanError> {
    let framework = match framework_override {
        Some(f) => f,
        None => detect_test_framework(input)?,
    };

    let image = match image_override.map(str::trim) {
        Some(raw) => {
            validate_container_image_name(raw)?;
            raw.to_owned()
        }
        None => framework.default_image().to_owned(),
    };

    let max_shards = requested_shards.clamp(1, MAX_SHARDS_CAP);

    let shards = match framework {
        TestFramework::Cargo => {
            if !input.has_cargo_toml {
                return Err(WorkflowPlanError::NoTargetsForFramework("cargo"));
            }
            plan_cargo_shards(&input.cargo, max_shards, &image, use_action_cache)?
        }
        TestFramework::Pytest => {
            if !input.has_pytest_config && input.pytest_files.is_empty() {
                return Err(WorkflowPlanError::NoTargetsForFramework("pytest"));
            }
            plan_file_shards(
                &input.pytest_files,
                max_shards,
                &image,
                use_action_cache,
                |files| {
                    let mut cmd = vec!["pytest".to_owned(), "--".to_owned()];
                    cmd.extend(files.iter().cloned());
                    cmd
                },
                || vec!["pytest".to_owned()],
            )?
        }
        TestFramework::Vitest => {
            if !input.has_vitest_package_json && input.vitest_files.is_empty() {
                return Err(WorkflowPlanError::NoTargetsForFramework("vitest"));
            }
            plan_file_shards(
                &input.vitest_files,
                max_shards,
                &image,
                use_action_cache,
                |files| {
                    let mut cmd = vec![
                        "npx".to_owned(),
                        "vitest".to_owned(),
                        "run".to_owned(),
                        "--".to_owned(),
                    ];
                    cmd.extend(files.iter().cloned());
                    cmd
                },
                || vec!["npx".to_owned(), "vitest".to_owned(), "run".to_owned()],
            )?
        }
    };

    Ok(ShardedTestPlan {
        framework,
        image,
        idempotent: true,
        shards,
    })
}

fn plan_cargo_shards(
    cargo: &CargoDiscovery,
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
) -> Result<Vec<PlannedTestShard>, WorkflowPlanError> {
    if !cargo.workspace_crates.is_empty() {
        let mut units: Vec<CargoUnit> = Vec::with_capacity(cargo.workspace_crates.len() + 1);
        for c in &cargo.workspace_crates {
            validate_cargo_ident(&c.label)?;
            units.push(CargoUnit::WorkspaceCrate {
                name: c.label.clone(),
                weight: c.weight_bytes,
            });
        }
        if let Some(root_name) = &cargo.root_package_name {
            validate_cargo_ident(root_name)?;
            if !cargo.workspace_crates.iter().any(|c| &c.label == root_name) {
                units.push(CargoUnit::WorkspaceCrate {
                    name: root_name.clone(),
                    weight: cargo.root_weight_bytes.max(1024),
                });
            }
        }
        return Ok(pack_cargo_units(units, max_shards, image, use_action_cache));
    }

    if max_shards > 1 && !cargo.integration_tests.is_empty() {
        let mut units = Vec::with_capacity(cargo.integration_tests.len() + 1);
        units.push(CargoUnit::LibAndBins {
            weight: cargo.root_weight_bytes.max(1024),
        });
        for t in &cargo.integration_tests {
            validate_cargo_ident(&t.label)?;
            units.push(CargoUnit::IntegrationTest {
                stem: t.label.clone(),
                weight: t.weight_bytes.max(512),
            });
        }
        return Ok(pack_cargo_units(units, max_shards, image, use_action_cache));
    }

    Ok(vec![PlannedTestShard {
        shard_id: "shard-0".to_owned(),
        shard_index: 0,
        targets: vec!["all".to_owned()],
        command: vec!["cargo".to_owned(), "test".to_owned()],
        image: image.to_owned(),
        estimated_ms: estimate_ms(cargo.root_weight_bytes.max(4096)),
        use_action_cache,
    }])
}

fn pack_cargo_units(
    mut units: Vec<CargoUnit>,
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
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
        .map(|(idx, (weight, mut items))| {
            items.sort_by(|a, b| a.label().cmp(b.label()));
            let mut command = vec!["cargo".to_owned(), "test".to_owned()];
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
            if has_lib {
                command.push("--lib".to_owned());
                command.push("--bins".to_owned());
            }
            for stem in test_stems {
                command.push("--test".to_owned());
                command.push(stem);
            }
            PlannedTestShard {
                shard_id: format!("shard-{idx}"),
                shard_index: u32::try_from(idx).unwrap_or(0),
                targets,
                command,
                image: image.to_owned(),
                estimated_ms: estimate_ms(weight),
                use_action_cache,
            }
        })
        .collect()
}

fn plan_file_shards<F, D>(
    files: &[TestTarget],
    max_shards: usize,
    image: &str,
    use_action_cache: bool,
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
        }]);
    }

    let mut sorted = files.to_vec();
    sorted.sort_by(|a, b| {
        b.weight_bytes
            .cmp(&a.weight_bytes)
            .then_with(|| a.label.cmp(&b.label))
    });

    let bin_count = max_shards.clamp(1, sorted.len());
    let mut bins: Vec<(u64, Vec<String>)> = (0..bin_count).map(|_| (0u64, Vec::new())).collect();
    for item in sorted {
        let best_idx = min_bin_index(&bins);
        bins[best_idx].0 = bins[best_idx].0.saturating_add(item.weight_bytes.max(512));
        bins[best_idx].1.push(item.label);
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
            }
        })
        .collect())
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

/// Curated workload preset category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetCategory {
    Build,
    Ai,
}

/// Curated container + command + GPU/VRAM preset shared across CLI (`--preset`) and Desktop UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WorkloadPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub category: PresetCategory,
    pub image: &'static str,
    pub default_command: &'static [&'static str],
    pub requires_gpu: bool,
    pub min_vram_bytes: u64,
    pub description: &'static str,
}

const RUST_TEST_CMD: &[&str] = &["cargo", "test"];
const NODE_VITEST_CMD: &[&str] = &["npm", "test"];
const PYTHON_PYTEST_CMD: &[&str] = &["pytest"];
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

const WORKLOAD_PRESETS: [WorkloadPreset; 6] = [
    WorkloadPreset {
        id: "rust-test",
        label: "Rust Test",
        category: PresetCategory::Build,
        image: "rust:1.86-slim",
        default_command: RUST_TEST_CMD,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run `cargo test` in the official Rust 1.86 slim image.",
    },
    WorkloadPreset {
        id: "node-vitest",
        label: "Vitest",
        category: PresetCategory::Build,
        image: "node:22-alpine",
        default_command: NODE_VITEST_CMD,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run JavaScript or TypeScript tests with Node 22.",
    },
    WorkloadPreset {
        id: "python-pytest",
        label: "Pytest",
        category: PresetCategory::Build,
        image: "python:3.12-slim",
        default_command: PYTHON_PYTEST_CMD,
        requires_gpu: false,
        min_vram_bytes: 0,
        description: "Run Python test suites via pytest in Python 3.12.",
    },
    WorkloadPreset {
        id: "whisper-transcribe",
        label: "Whisper",
        category: PresetCategory::Ai,
        image: "python:3.12-slim",
        default_command: WHISPER_CMD,
        requires_gpu: false,
        min_vram_bytes: 4 * GIB,
        description: "Whisper audio transcription (GPU optional; 4 GiB VRAM recommended).",
    },
    WorkloadPreset {
        id: "pytorch-cuda",
        label: "PyTorch GPU",
        category: PresetCategory::Ai,
        image: "pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime",
        default_command: PYTORCH_CUDA_CMD,
        requires_gpu: true,
        min_vram_bytes: 8 * GIB,
        description: "PyTorch CUDA inference or evals requiring at least 8 GiB VRAM.",
    },
    WorkloadPreset {
        id: "llama-cpp-batch",
        label: "llama.cpp",
        category: PresetCategory::Ai,
        image: "ghcr.io/ggml-org/llama.cpp:full-cuda",
        default_command: LLAMA_CPP_CMD,
        requires_gpu: true,
        min_vram_bytes: 8 * GIB,
        description: "Quantized GGUF batch inference via llama.cpp CUDA (>= 8 GiB VRAM).",
    },
];

/// Returns all built-in build and AI workload presets in display order.
pub fn workload_presets() -> &'static [WorkloadPreset] {
    &WORKLOAD_PRESETS
}

/// Looks up a built-in workload preset by its kebab-case `id` (ASCII case-insensitive).
pub fn find_workload_preset(id: &str) -> Option<&'static WorkloadPreset> {
    let needle = id.trim();
    WORKLOAD_PRESETS
        .iter()
        .find(|p| p.id.eq_ignore_ascii_case(needle))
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
    fn detects_cargo_vitest_and_pytest_deterministically() {
        let cargo = TestDiscoveryInput {
            has_cargo_toml: true,
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&cargo), Ok(TestFramework::Cargo));

        let vitest = TestDiscoveryInput {
            has_vitest_package_json: true,
            vitest_files: vec![target("src/app.test.ts", 2048)],
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&vitest), Ok(TestFramework::Vitest));

        let pytest = TestDiscoveryInput {
            has_pytest_config: true,
            pytest_files: vec![target("tests/test_api.py", 1024)],
            ..TestDiscoveryInput::default()
        };
        assert_eq!(detect_test_framework(&pytest), Ok(TestFramework::Pytest));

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
        // Root package is planned as `-p root-app` rather than mixing `--lib` with `-p`.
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
    fn workload_presets_contain_all_six_build_and_ai_presets() {
        let all = workload_presets();
        assert_eq!(all.len(), 6);
        let ids: Vec<&str> = all.iter().map(|p| p.id).collect();
        assert_eq!(
            ids,
            vec![
                "rust-test",
                "node-vitest",
                "python-pytest",
                "whisper-transcribe",
                "pytorch-cuda",
                "llama-cpp-batch",
            ]
        );
        let pytorch = find_workload_preset("pytorch-cuda").expect("pytorch preset");
        assert!(pytorch.requires_gpu);
        assert_eq!(pytorch.min_vram_bytes, 8 * GIB);
        let whisper = find_workload_preset("WHISPER-TRANSCRIBE").expect("case insensitive");
        assert!(!whisper.requires_gpu);
        assert_eq!(whisper.min_vram_bytes, 4 * GIB);
    }
}
