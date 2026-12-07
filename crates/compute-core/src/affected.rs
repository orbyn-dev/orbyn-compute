//! Pure affected-test planner supporting mixed toolchains (Cargo, Vitest, Pytest).
//!
//! Zero OS, disk, or network I/O; callers supply discovered workspace inventory and changed file paths.

use std::collections::BTreeMap;

use compute_contracts::AffectedTarget;

use crate::workflows::WorkflowPlanError;

/// Discovered Cargo crate inside a workspace or single-crate repository.
#[derive(Clone, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VitestProject {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
    pub package_json_path: String,
    pub has_tsc: bool,
}

/// Discovered Pytest project or test directory inside a repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PytestProject {
    pub name: String,
    /// Workspace-relative POSIX directory (`"."` for repository root).
    pub dir: String,
}

/// Pure workspace inventory scanned from disk by `compute-node` and fed to [`plan_affected_tests`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AffectedWorkspaceInventory {
    pub has_root_cargo_toml: bool,
    pub cargo_crates: Vec<CargoWorkspaceCrate>,
    pub vitest_projects: Vec<VitestProject>,
    pub pytest_projects: Vec<PytestProject>,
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
    )
}

fn is_root_node_config(path: &str) -> bool {
    matches!(
        path,
        "package.json" | "package-lock.json" | "pnpm-lock.yaml" | "yarn.lock" | "tsconfig.json"
    )
}

fn is_root_python_config(path: &str) -> bool {
    matches!(
        path,
        "pyproject.toml" | "pytest.ini" | "setup.cfg" | "setup.py" | "requirements.txt"
    )
}

fn runner_allowed(filter: Option<&str>, runner: &str) -> bool {
    match filter {
        None | Some("") | Some("auto") => true,
        Some(f) => f.eq_ignore_ascii_case(runner),
    }
}

fn build_cargo_targets(
    c: &CargoWorkspaceCrate,
    features: &[String],
    include_clippy: bool,
) -> Result<Vec<AffectedTarget>, WorkflowPlanError> {
    validate_safe_rel_path(&c.manifest_path)?;
    let mut test_cmd = vec![
        "cargo".to_owned(),
        "test".to_owned(),
        "--manifest-path".to_owned(),
        c.manifest_path.clone(),
    ];
    if !features.is_empty() {
        test_cmd.push("--features".to_owned());
        test_cmd.push(features.join(","));
    }
    let mut out = vec![AffectedTarget {
        runner: "cargo".to_owned(),
        target: c.name.clone(),
        manifest_path: Some(c.manifest_path.clone()),
        command: test_cmd,
        features: features.to_vec(),
    }];

    if include_clippy {
        let mut clippy_cmd = vec![
            "cargo".to_owned(),
            "clippy".to_owned(),
            "--manifest-path".to_owned(),
            c.manifest_path.clone(),
            "--all-targets".to_owned(),
        ];
        if !features.is_empty() {
            clippy_cmd.push("--features".to_owned());
            clippy_cmd.push(features.join(","));
        }
        clippy_cmd.push("--".to_owned());
        clippy_cmd.push("-D".to_owned());
        clippy_cmd.push("warnings".to_owned());
        out.push(AffectedTarget {
            runner: "cargo".to_owned(),
            target: format!("{}:clippy", c.name),
            manifest_path: Some(c.manifest_path.clone()),
            command: clippy_cmd,
            features: features.to_vec(),
        });
    }
    Ok(out)
}

fn build_vitest_targets(p: &VitestProject) -> Result<Vec<AffectedTarget>, WorkflowPlanError> {
    let dir = normalize_rel_path(&p.dir);
    let mut out = Vec::new();
    let test_cmd = if dir.is_empty() || dir == "." {
        vec!["npx".to_owned(), "vitest".to_owned(), "run".to_owned()]
    } else {
        validate_safe_rel_path(&dir)?;
        vec![
            "npm".to_owned(),
            "--prefix".to_owned(),
            dir.clone(),
            "test".to_owned(),
        ]
    };
    out.push(AffectedTarget {
        runner: "vitest".to_owned(),
        target: p.name.clone(),
        manifest_path: Some(p.package_json_path.clone()),
        command: test_cmd,
        features: Vec::new(),
    });
    if p.has_tsc {
        let tsc_cmd = if dir.is_empty() || dir == "." {
            vec!["npx".to_owned(), "tsc".to_owned(), "--noEmit".to_owned()]
        } else {
            let tsconfig_path = format!("{dir}/tsconfig.json");
            vec![
                "npx".to_owned(),
                "--prefix".to_owned(),
                dir,
                "tsc".to_owned(),
                "--noEmit".to_owned(),
                "-p".to_owned(),
                tsconfig_path,
            ]
        };
        out.push(AffectedTarget {
            runner: "tsc".to_owned(),
            target: format!("{}:tsc", p.name),
            manifest_path: Some(p.package_json_path.clone()),
            command: tsc_cmd,
            features: Vec::new(),
        });
    }
    Ok(out)
}

fn build_pytest_target(p: &PytestProject) -> Result<AffectedTarget, WorkflowPlanError> {
    let dir = normalize_rel_path(&p.dir);
    let cmd = if dir.is_empty() || dir == "." {
        vec!["pytest".to_owned()]
    } else {
        validate_safe_rel_path(&dir)?;
        vec!["pytest".to_owned(), dir]
    };
    Ok(AffectedTarget {
        runner: "pytest".to_owned(),
        target: p.name.clone(),
        manifest_path: None,
        command: cmd,
        features: Vec::new(),
    })
}

/// Maps `changed_files` against `inventory` into deterministic, multi-toolchain affected targets.
///
/// - Uses direct-crate mapping (`--manifest-path <crate>/Cargo.toml`) for Cargo targets (avoiding
///   `-p` ambiguity and supporting standalone/binary crates cleanly without invoking `cargo metadata`).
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
    if let Some(filter) = options.runner_filter.as_deref()
        && !filter.is_empty()
        && !matches!(
            filter.to_ascii_lowercase().as_str(),
            "auto" | "cargo" | "vitest" | "pytest"
        )
    {
        return Err(WorkflowPlanError::UnsafeTarget(filter.to_owned()));
    }

    let filter = options.runner_filter.as_deref();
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
    let mut all_pytest = false;

    for path in &normalized {
        if runner_allowed(filter, "cargo")
            && is_root_cargo_config(path)
            && !inventory.cargo_crates.is_empty()
        {
            fallback_full_suite = true;
            all_cargo = true;
        }
        if runner_allowed(filter, "vitest")
            && is_root_node_config(path)
            && !inventory.vitest_projects.is_empty()
        {
            fallback_full_suite = true;
            all_vitest = true;
        }
        if runner_allowed(filter, "pytest")
            && is_root_python_config(path)
            && !inventory.pytest_projects.is_empty()
        {
            fallback_full_suite = true;
            all_pytest = true;
        }
    }

    // Keyed by (runner, target, manifest_path) for deterministic deduplicated output.
    let mut planned: BTreeMap<(String, String, Option<String>), AffectedTarget> = BTreeMap::new();
    let mut insert_target = |t: AffectedTarget| {
        let key = (t.runner.clone(), t.target.clone(), t.manifest_path.clone());
        planned.entry(key).or_insert(t);
    };

    if runner_allowed(filter, "cargo") {
        if all_cargo {
            for c in &inventory.cargo_crates {
                for t in build_cargo_targets(c, &options.features, options.include_clippy)? {
                    insert_target(t);
                }
            }
        } else {
            for path in &normalized {
                if let Some(best) = inventory
                    .cargo_crates
                    .iter()
                    .filter(|c| path_in_dir(path, &c.dir))
                    .max_by_key(|c| {
                        let d = normalize_rel_path(&c.dir);
                        if d == "." { 0 } else { d.len() }
                    })
                {
                    // Avoid matching root Cargo crate for unrelated frontend/python subdirectories
                    // when a more specific non-Cargo project owns the file.
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && (inventory.vitest_projects.iter().any(|p| {
                            normalize_rel_path(&p.dir) != "." && path_in_dir(path, &p.dir)
                        }) || inventory.pytest_projects.iter().any(|p| {
                            normalize_rel_path(&p.dir) != "." && path_in_dir(path, &p.dir)
                        }));
                    if !owned_by_other {
                        for t in
                            build_cargo_targets(best, &options.features, options.include_clippy)?
                        {
                            insert_target(t);
                        }
                    }
                }
            }
        }
    }

    if runner_allowed(filter, "vitest") {
        if all_vitest {
            for p in &inventory.vitest_projects {
                for t in build_vitest_targets(p)? {
                    insert_target(t);
                }
            }
        } else {
            for path in &normalized {
                if let Some(best) = inventory
                    .vitest_projects
                    .iter()
                    .filter(|p| path_in_dir(path, &p.dir))
                    .max_by_key(|p| {
                        let d = normalize_rel_path(&p.dir);
                        if d == "." { 0 } else { d.len() }
                    })
                {
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && (inventory.cargo_crates.iter().any(|c| {
                            normalize_rel_path(&c.dir) != "." && path_in_dir(path, &c.dir)
                        }) || inventory.pytest_projects.iter().any(|py| {
                            normalize_rel_path(&py.dir) != "." && path_in_dir(path, &py.dir)
                        }));
                    if !owned_by_other {
                        for t in build_vitest_targets(best)? {
                            insert_target(t);
                        }
                    }
                }
            }
        }
    }

    if runner_allowed(filter, "pytest") {
        if all_pytest {
            for p in &inventory.pytest_projects {
                insert_target(build_pytest_target(p)?);
            }
        } else {
            for path in &normalized {
                if let Some(best) = inventory
                    .pytest_projects
                    .iter()
                    .filter(|p| path_in_dir(path, &p.dir))
                    .max_by_key(|p| {
                        let d = normalize_rel_path(&p.dir);
                        if d == "." { 0 } else { d.len() }
                    })
                {
                    let owned_by_other = normalize_rel_path(&best.dir) == "."
                        && (inventory.cargo_crates.iter().any(|c| {
                            normalize_rel_path(&c.dir) != "." && path_in_dir(path, &c.dir)
                        }) || inventory.vitest_projects.iter().any(|v| {
                            normalize_rel_path(&v.dir) != "." && path_in_dir(path, &v.dir)
                        }));
                    if !owned_by_other {
                        insert_target(build_pytest_target(best)?);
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
            }],
            pytest_projects: vec![PytestProject {
                name: "py-tools".into(),
                dir: "scripts/py".into(),
            }],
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
    fn root_cargo_lock_triggers_fallback_full_suite() {
        let inv = mixed_inventory();
        let plan = plan_affected_tests(
            &["Cargo.lock".to_owned()],
            &inv,
            &AffectedPlanOptions::default(),
        )
        .expect("plan root lock");

        assert!(plan.fallback_full_suite);
        assert_eq!(plan.affected_targets.len(), 2);
        assert!(
            plan.affected_targets
                .iter()
                .any(|t| t.target == "compute-core")
        );
        assert!(
            plan.affected_targets
                .iter()
                .any(|t| t.target == "compute-cli")
        );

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
    }

    #[test]
    fn rejects_option_injection_in_refs_and_features() {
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
                    runner_filter: None,
                    features: vec![bad_feat.into()],
                    include_clippy: false,
                },
            )
            .expect_err("unsafe feature rejected");
            assert!(matches!(err, WorkflowPlanError::UnsafeTarget(_)));
        }
    }
}
