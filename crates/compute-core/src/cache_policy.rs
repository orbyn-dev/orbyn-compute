//! Pure warm-cache mount profiles, ecosystem auto-detection, and validation.
//!
//! Zero OS, disk, or network I/O; produces normalized [`CacheMountPolicy`] and
//! [`CacheMountSpec`] descriptors for job submission and node execution.

use std::collections::BTreeSet;

use compute_contracts::{CacheEcosystem, CacheMode, CacheMountPolicy, CacheMountSpec};

use crate::workflows::{TestFramework, find_workload_preset};

const MAX_KEY_LEN: usize = 128;
const MAX_PATH_LEN: usize = 512;
const MAX_SCOPE_LEN: usize = 256;
const MAX_TAG_LEN: usize = 128;

/// Validation errors raised when normalizing a [`CacheMountSpec`] or [`CacheMountPolicy`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CachePolicyError {
    #[error("cache mount key cannot be empty")]
    EmptyKey,
    #[error("invalid cache mount key `{0}`")]
    InvalidKey(String),
    #[error(
        "invalid cache mount container_path `{0}` (must be an absolute path without traversal)"
    )]
    InvalidContainerPath(String),
    #[error("invalid cache mount env_var `{0}`")]
    InvalidEnvVar(String),
    #[error("duplicate cache mount key `{0}`")]
    DuplicateKey(String),
    #[error("duplicate cache mount container_path `{0}`")]
    DuplicateContainerPath(String),
    #[error("duplicate cache mount env_var `{0}`")]
    DuplicateEnvVar(String),
    #[error("invalid cache scope_key `{0}`")]
    InvalidScopeKey(String),
    #[error("invalid cache toolchain_tag `{0}`")]
    InvalidToolchainTag(String),
}

fn mount(
    key: &str,
    ecosystem: CacheEcosystem,
    container_path: &str,
    env_var: &str,
) -> CacheMountSpec {
    CacheMountSpec {
        key: key.to_owned(),
        ecosystem,
        container_path: container_path.to_owned(),
        env_var: Some(env_var.to_owned()),
        mode: CacheMode::ReadWrite,
    }
}

/// Returns the default warm cache mount specifications for a single [`CacheEcosystem`].
pub fn default_mounts_for_ecosystem(ecosystem: CacheEcosystem) -> Vec<CacheMountSpec> {
    match ecosystem {
        CacheEcosystem::Rust => vec![
            mount(
                "cargo-target",
                CacheEcosystem::Rust,
                "/cache/cargo-target",
                "CARGO_TARGET_DIR",
            ),
            mount(
                "cargo-home",
                CacheEcosystem::Rust,
                "/cache/cargo-home",
                "CARGO_HOME",
            ),
            mount(
                "sccache",
                CacheEcosystem::Rust,
                "/cache/sccache",
                "SCCACHE_DIR",
            ),
        ],
        CacheEcosystem::Node => vec![
            mount(
                "npm-cache",
                CacheEcosystem::Node,
                "/cache/npm",
                "npm_config_cache",
            ),
            mount(
                "pnpm-store",
                CacheEcosystem::Node,
                "/cache/pnpm-store",
                "PNPM_STORE_DIR",
            ),
            mount(
                "yarn-cache",
                CacheEcosystem::Node,
                "/cache/yarn",
                "YARN_CACHE_FOLDER",
            ),
            mount(
                "bun-cache",
                CacheEcosystem::Node,
                "/cache/bun",
                "BUN_INSTALL_CACHE_DIR",
            ),
            mount(
                "playwright-browsers",
                CacheEcosystem::Node,
                "/cache/ms-playwright",
                "PLAYWRIGHT_BROWSERS_PATH",
            ),
            mount(
                "turbo-cache",
                CacheEcosystem::Node,
                "/cache/turbo",
                "TURBO_CACHE_DIR",
            ),
            mount(
                "xdg-cache",
                CacheEcosystem::Node,
                "/cache/xdg",
                "XDG_CACHE_HOME",
            ),
        ],
        CacheEcosystem::Python => vec![
            mount(
                "uv-cache",
                CacheEcosystem::Python,
                "/cache/uv",
                "UV_CACHE_DIR",
            ),
            mount(
                "pip-cache",
                CacheEcosystem::Python,
                "/cache/pip",
                "PIP_CACHE_DIR",
            ),
            mount(
                "pytest-cache",
                CacheEcosystem::Python,
                "/cache/pytest",
                "PYTEST_CACHE_DIR",
            ),
        ],
        CacheEcosystem::Go => vec![
            mount("go-build", CacheEcosystem::Go, "/cache/go-build", "GOCACHE"),
            mount("go-mod", CacheEcosystem::Go, "/cache/go-mod", "GOMODCACHE"),
        ],
        CacheEcosystem::Cxx => vec![mount(
            "ccache",
            CacheEcosystem::Cxx,
            "/cache/ccache",
            "CCACHE_DIR",
        )],
        CacheEcosystem::Custom => Vec::new(),
    }
}

/// Returns deduplicated default warm cache mounts across all specified ecosystems.
pub fn default_mounts_for_ecosystems(ecosystems: &[CacheEcosystem]) -> Vec<CacheMountSpec> {
    let mut seen_keys = BTreeSet::new();
    let mut out = Vec::new();
    for eco in ecosystems {
        for spec in default_mounts_for_ecosystem(*eco) {
            if seen_keys.insert(spec.key.clone()) {
                out.push(spec);
            }
        }
    }
    out
}

/// Normalizes an arbitrary repository/project name into a safe cache `scope_key` segment.
pub fn normalize_scope_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '_' | '.' | '-') {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') || out.ends_with('.') {
        out.pop();
    }
    while out.starts_with('-') || out.starts_with('.') {
        out.remove(0);
    }
    if out.is_empty() {
        "default".to_owned()
    } else if out.len() > MAX_SCOPE_LEN {
        out[..MAX_SCOPE_LEN].trim_end_matches('-').to_owned()
    } else {
        out
    }
}

/// Builds and validates a [`CacheMountPolicy`] populated with default mounts for `ecosystems`.
pub fn build_cache_policy(
    ecosystems: &[CacheEcosystem],
    scope_key: Option<&str>,
    toolchain_tag: Option<&str>,
    read_only: bool,
    max_cache_bytes: Option<u64>,
) -> Result<CacheMountPolicy, CachePolicyError> {
    let mut mounts = default_mounts_for_ecosystems(ecosystems);
    if read_only {
        for m in &mut mounts {
            m.mode = CacheMode::ReadOnly;
        }
    }
    let policy = CacheMountPolicy {
        enabled: true,
        scope_key: scope_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        toolchain_tag: toolchain_tag
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        mounts,
        read_only,
        max_cache_bytes,
    };
    normalize_and_validate_policy(&policy)
}

/// Maps a [`TestFramework`] to its associated warm cache ecosystems.
pub fn cache_ecosystems_for_framework(framework: TestFramework) -> Vec<CacheEcosystem> {
    match framework {
        TestFramework::Cargo | TestFramework::CargoNextest => vec![CacheEcosystem::Rust],
        TestFramework::Vitest | TestFramework::Playwright => vec![CacheEcosystem::Node],
        TestFramework::Pytest => vec![CacheEcosystem::Python],
        TestFramework::GoTest => vec![CacheEcosystem::Go],
        TestFramework::Generic => Vec::new(),
    }
}

/// Infers cache ecosystems deterministically from workspace-relative file paths.
pub fn detect_cache_ecosystems_from_files(paths: &[String]) -> Vec<CacheEcosystem> {
    let mut detected = BTreeSet::new();
    for raw in paths {
        let norm = raw.replace('\\', "/");
        let base = norm.rsplit('/').next().unwrap_or(&norm);
        let lower = base.to_ascii_lowercase();

        if matches!(
            lower.as_str(),
            "cargo.toml" | "cargo.lock" | "rust-toolchain" | "rust-toolchain.toml"
        ) || lower.ends_with(".rs")
        {
            detected.insert(CacheEcosystem::Rust as u8);
        } else if matches!(
            lower.as_str(),
            "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "pnpm-workspace.yaml"
                | "yarn.lock"
                | "bun.lock"
                | "bun.lockb"
                | "turbo.json"
                | "tsconfig.json"
        ) || lower.starts_with("playwright.config.")
            || lower.starts_with("vitest.config.")
            || lower.starts_with("eslint.config.")
            || lower.starts_with(".eslintrc")
            || (lower.starts_with("tsconfig.") && lower.ends_with(".json"))
        {
            detected.insert(CacheEcosystem::Node as u8);
        } else if matches!(
            lower.as_str(),
            "pyproject.toml"
                | "uv.lock"
                | "pytest.ini"
                | "setup.py"
                | "setup.cfg"
                | "requirements.txt"
                | "requirements-dev.txt"
                | "poetry.lock"
                | "pipfile"
                | "pipfile.lock"
        ) || lower.ends_with(".py")
        {
            detected.insert(CacheEcosystem::Python as u8);
        } else if matches!(lower.as_str(), "go.mod" | "go.work" | "go.sum")
            || lower.ends_with(".go")
        {
            detected.insert(CacheEcosystem::Go as u8);
        } else if matches!(lower.as_str(), "cmakelists.txt" | "meson.build")
            || lower.ends_with(".c")
            || lower.ends_with(".cc")
            || lower.ends_with(".cpp")
            || lower.ends_with(".cxx")
        {
            detected.insert(CacheEcosystem::Cxx as u8);
        }
    }

    let ordered = [
        CacheEcosystem::Rust,
        CacheEcosystem::Node,
        CacheEcosystem::Python,
        CacheEcosystem::Go,
        CacheEcosystem::Cxx,
    ];
    ordered
        .into_iter()
        .filter(|e| detected.contains(&(*e as u8)))
        .collect()
}

/// Infers cache ecosystems deterministically from command argv tokens.
pub fn detect_cache_ecosystems_from_command(command: &[String]) -> Vec<CacheEcosystem> {
    let mut rust = false;
    let mut node = false;
    let mut python = false;
    let mut go = false;
    let mut cxx = false;

    for token in command {
        let base = token
            .rsplit('/')
            .next()
            .unwrap_or(token)
            .to_ascii_lowercase();
        match base.as_str() {
            "cargo" | "rustc" | "rustup" | "sccache" | "cargo-nextest" => rust = true,
            "npm" | "npx" | "pnpm" | "yarn" | "bun" | "bunx" | "node" | "vitest" | "playwright"
            | "tsc" | "tsgo" | "eslint" | "turbo" => node = true,
            "python" | "python3" | "pytest" | "uv" | "pip" | "pip3" | "ruff" | "mypy" => {
                python = true
            }
            "go" => go = true,
            "ccache" | "cmake" | "ninja" | "gcc" | "g++" | "clang" | "clang++" => cxx = true,
            _ => {}
        }
    }

    let mut out = Vec::new();
    if rust {
        out.push(CacheEcosystem::Rust);
    }
    if node {
        out.push(CacheEcosystem::Node);
    }
    if python {
        out.push(CacheEcosystem::Python);
    }
    if go {
        out.push(CacheEcosystem::Go);
    }
    if cxx {
        out.push(CacheEcosystem::Cxx);
    }
    out
}

/// Builds a [`CacheMountPolicy`] for a curated workload preset ID (or alias), returning
/// `Ok(None)` if the preset is unknown or has no cache ecosystems.
pub fn cache_policy_for_preset(
    preset_id: &str,
    scope_key: Option<&str>,
    toolchain_tag: Option<&str>,
    read_only: bool,
) -> Result<Option<CacheMountPolicy>, CachePolicyError> {
    let Some(preset) = find_workload_preset(preset_id) else {
        return Ok(None);
    };
    if preset.cache_ecosystems.is_empty() {
        return Ok(None);
    }
    build_cache_policy(
        preset.cache_ecosystems,
        scope_key,
        toolchain_tag,
        read_only,
        None,
    )
    .map(Some)
}

fn validate_key(raw: &str) -> Result<String, CachePolicyError> {
    let key = raw.trim();
    if key.is_empty() {
        return Err(CachePolicyError::EmptyKey);
    }
    if key.len() > MAX_KEY_LEN
        || key.starts_with('-')
        || key.starts_with('.')
        || key.contains("..")
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CachePolicyError::InvalidKey(raw.to_owned()));
    }
    Ok(key.to_owned())
}

fn validate_container_path(raw: &str) -> Result<String, CachePolicyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PATH_LEN
        || !trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
    {
        return Err(CachePolicyError::InvalidContainerPath(raw.to_owned()));
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        return Err(CachePolicyError::InvalidContainerPath(raw.to_owned()));
    }
    let rel = &stripped[1..];
    if rel
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(CachePolicyError::InvalidContainerPath(raw.to_owned()));
    }
    Ok(stripped.to_owned())
}

fn validate_env_var(raw: &str) -> Result<String, CachePolicyError> {
    let env = raw.trim();
    if env.is_empty() || env.len() > MAX_KEY_LEN {
        return Err(CachePolicyError::InvalidEnvVar(raw.to_owned()));
    }
    let mut bytes = env.bytes();
    let Some(first) = bytes.next() else {
        return Err(CachePolicyError::InvalidEnvVar(raw.to_owned()));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(CachePolicyError::InvalidEnvVar(raw.to_owned()));
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(CachePolicyError::InvalidEnvVar(raw.to_owned()));
    }
    Ok(env.to_owned())
}

/// Validates and normalizes a single [`CacheMountSpec`].
pub fn normalize_and_validate_mount(
    spec: &CacheMountSpec,
) -> Result<CacheMountSpec, CachePolicyError> {
    let key = validate_key(&spec.key)?;
    let container_path = validate_container_path(&spec.container_path)?;
    let env_var = match &spec.env_var {
        Some(raw) => Some(validate_env_var(raw)?),
        None => None,
    };
    Ok(CacheMountSpec {
        key,
        ecosystem: spec.ecosystem,
        container_path,
        env_var,
        mode: spec.mode,
    })
}

/// Validates and normalizes a [`CacheMountPolicy`], rejecting duplicate keys,
/// duplicate container paths, duplicate env vars, path traversal, and invalid identifiers.
pub fn normalize_and_validate_policy(
    policy: &CacheMountPolicy,
) -> Result<CacheMountPolicy, CachePolicyError> {
    let scope_key = match &policy.scope_key {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_SCOPE_LEN
                || trimmed.starts_with('-')
                || trimmed.contains("..")
                || trimmed.contains('\\')
                || trimmed
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
            {
                return Err(CachePolicyError::InvalidScopeKey(raw.clone()));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let toolchain_tag = match &policy.toolchain_tag {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_TAG_LEN
                || trimmed.starts_with('-')
                || trimmed.contains("..")
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '\0')
            {
                return Err(CachePolicyError::InvalidToolchainTag(raw.clone()));
            }
            Some(trimmed.to_owned())
        }
        None => None,
    };

    let mut seen_keys = BTreeSet::new();
    let mut seen_paths = BTreeSet::new();
    let mut seen_envs = BTreeSet::new();
    let mut mounts = Vec::with_capacity(policy.mounts.len());

    for raw_mount in &policy.mounts {
        let mut normalized = normalize_and_validate_mount(raw_mount)?;
        if policy.read_only {
            normalized.mode = CacheMode::ReadOnly;
        }
        if !seen_keys.insert(normalized.key.clone()) {
            return Err(CachePolicyError::DuplicateKey(normalized.key));
        }
        if !seen_paths.insert(normalized.container_path.clone()) {
            return Err(CachePolicyError::DuplicateContainerPath(
                normalized.container_path,
            ));
        }
        if let Some(env) = &normalized.env_var
            && !seen_envs.insert(env.clone())
        {
            return Err(CachePolicyError::DuplicateEnvVar(env.clone()));
        }
        mounts.push(normalized);
    }

    Ok(CacheMountPolicy {
        enabled: policy.enabled,
        scope_key,
        toolchain_tag,
        mounts,
        read_only: policy.read_only,
        max_cache_bytes: policy.max_cache_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ecosystem_mounts_cover_all_polyglot_caches() {
        let rust = default_mounts_for_ecosystem(CacheEcosystem::Rust);
        assert_eq!(rust.len(), 3);
        assert_eq!(rust[0].env_var.as_deref(), Some("CARGO_TARGET_DIR"));
        assert_eq!(rust[0].container_path, "/cache/cargo-target");
        assert_eq!(rust[1].env_var.as_deref(), Some("CARGO_HOME"));
        assert_eq!(rust[2].env_var.as_deref(), Some("SCCACHE_DIR"));

        let node = default_mounts_for_ecosystem(CacheEcosystem::Node);
        let node_envs: Vec<&str> = node.iter().filter_map(|m| m.env_var.as_deref()).collect();
        assert_eq!(
            node_envs,
            vec![
                "npm_config_cache",
                "PNPM_STORE_DIR",
                "YARN_CACHE_FOLDER",
                "BUN_INSTALL_CACHE_DIR",
                "PLAYWRIGHT_BROWSERS_PATH",
                "TURBO_CACHE_DIR",
                "XDG_CACHE_HOME",
            ]
        );

        let py = default_mounts_for_ecosystem(CacheEcosystem::Python);
        assert_eq!(
            py.iter()
                .filter_map(|m| m.env_var.as_deref())
                .collect::<Vec<_>>(),
            vec!["UV_CACHE_DIR", "PIP_CACHE_DIR", "PYTEST_CACHE_DIR"]
        );

        let go = default_mounts_for_ecosystem(CacheEcosystem::Go);
        assert_eq!(
            go.iter()
                .filter_map(|m| m.env_var.as_deref())
                .collect::<Vec<_>>(),
            vec!["GOCACHE", "GOMODCACHE"]
        );

        let cxx = default_mounts_for_ecosystem(CacheEcosystem::Cxx);
        assert_eq!(cxx.len(), 1);
        assert_eq!(cxx[0].env_var.as_deref(), Some("CCACHE_DIR"));
        assert_eq!(cxx[0].container_path, "/cache/ccache");

        assert!(default_mounts_for_ecosystem(CacheEcosystem::Custom).is_empty());
    }

    #[test]
    fn auto_detection_from_files_and_commands_is_deterministic() {
        let files = vec![
            "crates/core/Cargo.toml".to_owned(),
            "web/pnpm-lock.yaml".to_owned(),
            "e2e/playwright.config.ts".to_owned(),
            "ml/uv.lock".to_owned(),
            "svc/go.mod".to_owned(),
            "native/CMakeLists.txt".to_owned(),
        ];
        assert_eq!(
            detect_cache_ecosystems_from_files(&files),
            vec![
                CacheEcosystem::Rust,
                CacheEcosystem::Node,
                CacheEcosystem::Python,
                CacheEcosystem::Go,
                CacheEcosystem::Cxx,
            ]
        );

        let cmd = vec![
            "pnpm".to_owned(),
            "exec".to_owned(),
            "playwright".to_owned(),
            "test".to_owned(),
        ];
        assert_eq!(
            detect_cache_ecosystems_from_command(&cmd),
            vec![CacheEcosystem::Node]
        );
        assert_eq!(
            detect_cache_ecosystems_from_command(&["uv".into(), "run".into(), "pytest".into()]),
            vec![CacheEcosystem::Python]
        );
        assert_eq!(
            detect_cache_ecosystems_from_command(&["go".into(), "test".into(), "./...".into()]),
            vec![CacheEcosystem::Go]
        );
    }

    #[test]
    fn validation_rejects_traversal_bad_env_vars_and_duplicates() {
        let empty_key = CacheMountSpec {
            key: "  ".into(),
            ecosystem: CacheEcosystem::Custom,
            container_path: "/cache/custom".into(),
            env_var: None,
            mode: CacheMode::ReadWrite,
        };
        assert_eq!(
            normalize_and_validate_mount(&empty_key),
            Err(CachePolicyError::EmptyKey)
        );

        for bad_path in [
            "relative/path",
            "/",
            "/cache/../etc",
            "/cache//bad",
            "/cache\\win",
        ] {
            let spec = CacheMountSpec {
                key: "custom-cache".into(),
                ecosystem: CacheEcosystem::Custom,
                container_path: bad_path.into(),
                env_var: None,
                mode: CacheMode::ReadWrite,
            };
            assert!(
                matches!(
                    normalize_and_validate_mount(&spec),
                    Err(CachePolicyError::InvalidContainerPath(_))
                ),
                "expected InvalidContainerPath for {bad_path:?}"
            );
        }

        for bad_env in ["", "1BAD", "BAD-VAR", "BAD VAR", "A=B"] {
            let spec = CacheMountSpec {
                key: "custom-cache".into(),
                ecosystem: CacheEcosystem::Custom,
                container_path: "/cache/custom".into(),
                env_var: Some(bad_env.into()),
                mode: CacheMode::ReadWrite,
            };
            assert!(
                matches!(
                    normalize_and_validate_mount(&spec),
                    Err(CachePolicyError::InvalidEnvVar(_))
                ),
                "expected InvalidEnvVar for {bad_env:?}"
            );
        }

        let dup_key_policy = CacheMountPolicy {
            enabled: true,
            mounts: vec![
                CacheMountSpec {
                    key: "same".into(),
                    ecosystem: CacheEcosystem::Custom,
                    container_path: "/cache/a".into(),
                    env_var: Some("CACHE_A".into()),
                    mode: CacheMode::ReadWrite,
                },
                CacheMountSpec {
                    key: "same".into(),
                    ecosystem: CacheEcosystem::Custom,
                    container_path: "/cache/b".into(),
                    env_var: Some("CACHE_B".into()),
                    mode: CacheMode::ReadWrite,
                },
            ],
            ..CacheMountPolicy::default()
        };
        assert_eq!(
            normalize_and_validate_policy(&dup_key_policy),
            Err(CachePolicyError::DuplicateKey("same".into()))
        );

        let dup_path_policy = CacheMountPolicy {
            enabled: true,
            mounts: vec![
                CacheMountSpec {
                    key: "a".into(),
                    ecosystem: CacheEcosystem::Custom,
                    container_path: "/cache/shared/".into(),
                    env_var: Some("CACHE_A".into()),
                    mode: CacheMode::ReadWrite,
                },
                CacheMountSpec {
                    key: "b".into(),
                    ecosystem: CacheEcosystem::Custom,
                    container_path: "/cache/shared".into(),
                    env_var: Some("CACHE_B".into()),
                    mode: CacheMode::ReadWrite,
                },
            ],
            ..CacheMountPolicy::default()
        };
        assert_eq!(
            normalize_and_validate_policy(&dup_path_policy),
            Err(CachePolicyError::DuplicateContainerPath(
                "/cache/shared".into()
            ))
        );
    }

    #[test]
    fn build_cache_policy_normalizes_read_only_and_scope_key() {
        assert_eq!(
            normalize_scope_key("  Orbyn/Compute App! "),
            "orbyn-compute-app"
        );
        assert_eq!(normalize_scope_key("///"), "default");

        let ro_policy = build_cache_policy(
            &[CacheEcosystem::Rust, CacheEcosystem::Go],
            Some("orbyn/compute"),
            Some("rustc-1.86-x86_64"),
            true,
            Some(10 * 1024 * 1024 * 1024),
        )
        .expect("build read-only policy");
        assert!(ro_policy.enabled);
        assert!(ro_policy.read_only);
        assert_eq!(ro_policy.mounts.len(), 5);
        assert!(
            ro_policy
                .mounts
                .iter()
                .all(|m| m.mode == CacheMode::ReadOnly)
        );
    }
}
