//! Opt-in Cargo input selection from the exact files captured for submission.
use super::*;
use compute_contracts::{JobKind, ShardConstraints};
use toml::Value;

// A workspace dependency graph cannot prove what a test, compiler plugin or macro
// reads. Carry the submitter's independent assertion inside the encrypted command
// so all manifest versions can enforce it when deriving the action key.
const HERMETIC_ENV: &str = "ORBYN_CARGO_HERMETIC";

pub(super) fn allows_sparse_key(cmd: &EncryptedShardCommand) -> bool {
    let cargo = cmd.command.first().is_some_and(|executable| {
        let name = executable.rsplit(['/', '\\']).next().unwrap_or_default();
        name.eq_ignore_ascii_case("cargo") || name.eq_ignore_ascii_case("cargo.exe")
    });
    if !cargo {
        return true;
    }
    let mut markers = cmd
        .env
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(HERMETIC_ENV));
    matches!(markers.next(), Some((key, value)) if key == HERMETIC_ENV && value == "1")
        && markers.next().is_none()
}

fn local_path(base: &str, path: &str) -> Option<String> {
    if path.is_empty() || path.starts_with('/') || path.contains([':', '\\']) {
        return None;
    }
    let mut parts: Vec<_> = base.split('/').filter(|s| !s.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "." | "" => (),
            ".." => {
                parts.pop()?;
            }
            name => parts.push(name),
        }
    }
    Some(parts.join("/"))
}

fn dependencies(table: &Value, root: &Value, base: &str, pending: &mut Vec<String>) -> Option<()> {
    for name in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let Some(deps) = table.get(name) else {
            continue;
        };
        for (alias, spec) in deps.as_table()? {
            let (spec, base) = if spec.get("workspace").is_some() {
                if !spec.get("workspace")?.as_bool()? || spec.get("path").is_some() {
                    return None;
                }
                (root.get("workspace")?.get("dependencies")?.get(alias)?, "")
            } else {
                (spec, base)
            };
            if let Some(path) = spec.get("path") {
                pending.push(local_path(base, path.as_str()?)?);
            }
        }
    }
    Some(())
}

fn cargo_manifest(cmd: &EncryptedShardCommand) -> Option<&str> {
    let args = &cmd.command;
    let mut rest = match args.as_slice() {
        [cargo, verb, tail @ ..]
            if cargo == "cargo" && matches!(verb.as_str(), "check" | "test" | "clippy") =>
        {
            tail
        }
        [cargo, tool, run, tail @ ..] if cargo == "cargo" && tool == "nextest" && run == "run" => {
            tail
        }
        _ => return None,
    };
    let [flag, manifest, tail @ ..] = rest else {
        return None;
    };
    if flag != "--manifest-path" {
        return None;
    }
    rest = tail;
    while let [arg, tail @ ..] = rest {
        rest = match arg.as_str() {
            "--all-targets" => tail,
            "--features" | "--partition" if !tail.first()?.starts_with('-') => &tail[1..],
            "--" => break,
            _ => return None,
        };
    }
    manifest.strip_suffix("/Cargo.toml")
}

/// Keep every file except implementation modules of unrelated workspace members.
/// Cargo still needs all manifests and auto-discovered target roots to load a workspace.
fn closure(files: &[ManifestInputFile<'_>], target: &str) -> Option<Vec<String>> {
    if files.len() > 4096 {
        return None;
    }
    let mut manifests = HashMap::new();
    let mut paths = HashSet::new();
    for file in files {
        if !paths.insert(file.path) {
            return None;
        }
        if let Some(dir) = file
            .path
            .strip_suffix("/Cargo.toml")
            .or_else(|| (file.path == "Cargo.toml").then_some(""))
        {
            let manifest: Value = toml::from_str(std::str::from_utf8(file.data).ok()?).ok()?;
            if manifest.get("patch").is_some()
                || manifest.get("replace").is_some()
                || (!dir.is_empty() && manifest.get("workspace").is_some())
            {
                return None;
            }
            manifests.insert(dir, manifest);
        }
        if file.path.ends_with(".cargo/config") || file.path.ends_with(".cargo/config.toml") {
            let config: Value = toml::from_str(std::str::from_utf8(file.data).ok()?).ok()?;
            if ["paths", "patch", "source", "alias"]
                .iter()
                .any(|name| config.get(*name).is_some())
            {
                return None;
            }
        }
    }
    let root = manifests.get("")?;
    if root.get("package").is_some() || !paths.contains("Cargo.lock") {
        return None;
    }
    let workspace = root.get("workspace")?;
    if workspace.get("exclude").is_some() {
        return None;
    }
    let members = workspace.get("members")?.as_array()?;
    for dir in manifests.keys().copied().filter(|dir| !dir.is_empty()) {
        if !members.iter().any(|m| {
            m.as_str().is_some_and(|p| {
                p == dir
                    || p.strip_suffix("/*").is_some_and(|prefix| {
                        dir.rsplit_once('/')
                            .is_some_and(|(parent, _)| parent == prefix)
                    })
            })
        }) {
            return None;
        }
        if manifests
            .keys()
            .any(|other| !other.is_empty() && *other != dir && is_path_prefix(other, dir))
        {
            return None;
        }
    }
    let mut pending = vec![target.to_owned()];
    let mut needed = HashSet::new();
    while let Some(dir) = pending.pop() {
        if !needed.insert(dir.clone()) {
            continue;
        }
        let manifest = manifests.get(dir.as_str())?;
        let package = manifest.get("package")?;
        if package.get("build").is_some()
            || paths.contains(format!("{dir}/build.rs").as_str())
            || package.get("workspace").is_some()
        {
            return None;
        }
        // Explicit targets may point into a different package's source tree.
        if ["lib", "bin", "test", "bench", "example"]
            .iter()
            .any(|name| manifest.get(*name).is_some())
        {
            return None;
        }
        dependencies(manifest, root, &dir, &mut pending)?;
        if let Some(targets) = manifest.get("target") {
            for table in targets.as_table()?.values() {
                dependencies(table, root, &dir, &mut pending)?;
            }
        }
    }

    let mut selected = Vec::new();
    for file in files {
        let mut keep = true;
        if file.path.ends_with(".rs") {
            let owner = manifests
                .keys()
                .copied()
                .find(|dir| !dir.is_empty() && is_path_prefix(dir, file.path))
                .unwrap_or("");
            if needed.contains(owner) {
                let source = std::str::from_utf8(file.data).ok()?;
                if [
                    "../",
                    "..\\",
                    "include!",
                    "include_str!",
                    "include_bytes!",
                    "CARGO_MANIFEST_DIR",
                    "std::fs",
                    "std::process",
                    "#[path",
                ]
                .iter()
                .any(|token| source.contains(token))
                {
                    return None;
                }
            } else if !owner.is_empty() {
                let rel = file.path.strip_prefix(owner)?.strip_prefix("/src/");
                keep = !rel.is_some_and(|name| {
                    name != "main.rs" && name != "lib.rs" && !name.starts_with("bin/")
                });
            }
        }
        if keep {
            selected.push(file.path.to_owned());
        }
    }
    if selected.len() == files.len() {
        return None;
    }
    normalize_sparse_paths(&selected).ok()
}

pub fn pinned_image(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(name, hash)| {
        !name.is_empty()
            && !name.contains('@')
            && hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

fn eligible(cmd: &EncryptedShardCommand, constraints: &ShardConstraints) -> bool {
    cmd.image.as_deref().is_some_and(pinned_image)
        && cmd.cache_policy.as_ref().is_some_and(|p| !p.enabled)
        && constraints.cache_policy.as_ref().is_none_or(|p| !p.enabled)
        && constraints.sandbox == compute_contracts::SandboxKind::Container
        && !constraints.network_bridge
        && constraints
            .os
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && constraints
            .arch
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && cmd.sparse_paths.is_empty()
}

struct Pair {
    candidate: String,
    control: String,
    omitted: HashMap<String, (bool, String)>,
}

/// Submission-local evidence. No source paths, fingerprints or control metadata go to the Hub in plaintext.
pub struct CargoInputs {
    shadow: bool,
    hermetic: bool,
    disabled: PathBuf,
    account: String,
    pairs: Vec<Pair>,
    selected: usize,
}

impl CargoInputs {
    pub fn new(config: &Path, shadow: bool) -> Self {
        Self {
            shadow,
            hermetic: false,
            disabled: config.join("cargo-inputs-disabled"),
            account: String::new(),
            pairs: Vec::new(),
            selected: 0,
        }
    }

    /// The caller attests that Cargo commands read no omitted workspace inputs.
    /// Without this explicit contract normal runs always use the full workspace.
    pub fn with_hermetic_contract(mut self) -> Self {
        self.hermetic = true;
        self
    }

    /// Number of affected Cargo commands with an enforced sparse input set.
    pub fn selected(&self) -> usize {
        self.selected
    }

    pub(crate) fn prepare(
        &mut self,
        job: &mut JobSpec,
        commands: &mut HashMap<String, EncryptedShardCommand>,
        files: &[ManifestInputFile<'_>],
    ) -> Result<(), NodeError> {
        self.selected = 0;
        self.pairs.clear();
        if self.disabled.try_exists().map_err(|source| NodeError::Io {
            context: "read Cargo input safety marker",
            source,
        })? {
            return Err(NodeError::InvalidInput(
                "Cargo input reuse disabled by a previous shadow mismatch; omit --cargo-inputs"
                    .into(),
            ));
        }
        if (!self.shadow && !self.hermetic) || !job.edges.is_empty() || job.shards.len() > 64 {
            return Ok(());
        }
        self.account = job.account_id.clone();
        let mut controls = Vec::new();
        let original_count = job.shards.len();
        for shard in &mut job.shards {
            let Some(cmd) = commands.get_mut(&shard.shard_id) else {
                continue;
            };
            if !eligible(cmd, &shard.constraints)
                || (!shard.use_action_cache && !self.shadow)
                || cmd
                    .env
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case(HERMETIC_ENV))
            {
                continue;
            }
            let Some(paths) = cargo_manifest(cmd).and_then(|dir| closure(files, dir)) else {
                continue;
            };
            if self.shadow {
                let id = format!("control-{}", shard.shard_index);

                shard.use_action_cache = false;
                let mut control = shard.clone();
                control.shard_id = id.clone();
                control.shard_key_hash.clear();
                control.shard_index =
                    u32::try_from(original_count + controls.len()).expect("bounded control index");
                controls.push((control, cmd.clone()));
                let omitted = files
                    .iter()
                    .filter(|file| {
                        paths
                            .binary_search_by(|path| path.as_str().cmp(file.path))
                            .is_err()
                    })
                    .map(|file| {
                        (
                            file.path.to_owned(),
                            (
                                file.executable,
                                blake3::hash(file.data).to_hex().to_string(),
                            ),
                        )
                    })
                    .collect();
                self.pairs.push(Pair {
                    candidate: shard.shard_id.clone(),
                    control: id,
                    omitted,
                });
            } else {
                cmd.env.push((HERMETIC_ENV.to_owned(), "1".to_owned()));
            }
            cmd.sparse_paths = paths;
            self.selected += 1;
        }
        for (shard, cmd) in controls {
            job.kind = JobKind::Fanout;
            if commands.insert(shard.shard_id.clone(), cmd).is_some() {
                return Err(NodeError::InvalidInput("duplicate Cargo control id".into()));
            }
            job.shards.push(shard);
        }
        Ok(())
    }
}

impl CargoInputs {
    /// Any missing or inconsistent evidence fails closed, including a failed manifest read.
    pub async fn verify(
        &self,
        cas: &dyn CasTransport,
        status: &JobStatusResponse,
        key: &JobKey,
    ) -> Result<(), NodeError> {
        for pair in &self.pairs {
            if let Err(error) = self.compare_pair(cas, status, key, pair).await {
                match std::fs::create_dir(&self.disabled) {
                    Ok(()) => (),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => (),
                    Err(source) => {
                        return Err(NodeError::Io {
                            context: "disable Cargo input reuse",
                            source,
                        });
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }

    async fn compare_pair(
        &self,
        cas: &dyn CasTransport,
        status: &JobStatusResponse,
        key: &JobKey,
        pair: &Pair,
    ) -> Result<(), NodeError> {
        let discrepancy = || {
            NodeError::InvalidInput(
                "Cargo shadow mismatch or incomplete evidence. Cargo input reuse disabled locally"
                    .into(),
            )
        };
        let mut manifests = Vec::new();
        for id in [&pair.candidate, &pair.control] {
            let shard = status
                .shards
                .iter()
                .find(|s| &s.shard_id == id)
                .ok_or_else(discrepancy)?;
            if shard.cache_hit || shard.state != ShardState::Completed || shard.exit_code != Some(0)
            {
                return Err(discrepancy());
            }
            let (_, _, manifest) =
                resolve_shard_output_manifest(cas, &self.account, &status.job_id, shard, key, None)
                    .await?
                    .ok_or_else(discrepancy)?;
            verify_merkle_manifest(&manifest)?;
            if !shard.output_digest.as_ref().is_some_and(|digest| {
                digest.blake3_hex == manifest.root_blake3_hex
                    && digest.size_bytes == manifest.total_bytes
            }) {
                return Err(discrepancy());
            }
            manifests.push(manifest);
        }
        let [candidate, control] = manifests.as_mut_slice() else {
            return Err(discrepancy());
        };
        if !same_outputs(candidate, control, pair) {
            return Err(discrepancy());
        }
        Ok(())
    }
}

// Workers return the materialized workspace, including unchanged source inputs.
// Ignore only files demonstrably identical to the input omitted from the sparse run.
fn same_outputs(candidate: &MerkleManifest, control: &mut MerkleManifest, pair: &Pair) -> bool {
    let count = control.entries.len();
    control.entries.retain(|entry| {
        !pair
            .omitted
            .get(&entry.path)
            .is_some_and(|(exec, hash)| *exec == entry.executable && *hash == entry.file_blake3_hex)
    });
    count - control.entries.len() == pair.omitted.len() && candidate.entries == control.entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::tests::MemoryCas;
    use compute_contracts::ShardStatusView;

    fn file(path: &'static str, data: &'static [u8]) -> ManifestInputFile<'static> {
        ManifestInputFile {
            path,
            data,
            executable: false,
        }
    }

    fn workspace() -> Vec<ManifestInputFile<'static>> {
        vec![
            file("Cargo.toml", b"[workspace]\nmembers=['crates/*']\n[workspace.dependencies]\nlib={path='crates/lib'}"),
            file("Cargo.lock", b"version=4"),
            file(".cargo/config.toml", b"[build]\njobs=2"),
            file("rust-toolchain.toml", b"[toolchain]\nchannel='stable'"),
            file("generated/schema.json", b"{}"),
            file("crates/app/Cargo.toml", b"[package]\nname='app'\n[dependencies]\nlib.workspace=true"),
            file("crates/app/src/main.rs", b"fn main() {}"),
            file("crates/lib/Cargo.toml", b"[package]\nname='lib'\n[target.'cfg(unix)'.dev-dependencies]\nleaf={path='../leaf'}"),
            file("crates/lib/src/lib.rs", b""),
            file("crates/leaf/Cargo.toml", b"[package]\nname='leaf'"),
            file("crates/leaf/src/lib.rs", b"mod implementation;"),
            file("crates/leaf/src/implementation.rs", b"pub fn leaf() {}"),
            file("crates/other/Cargo.toml", b"[package]\nname='other'"),
            file("crates/other/src/lib.rs", b"mod implementation;"),
            file("crates/other/src/implementation.rs", b"pub fn other() {}"),
        ]
    }

    fn submission() -> (JobSpec, HashMap<String, EncryptedShardCommand>) {
        let shard = ShardSpec {
            shard_id: "app".into(),
            use_action_cache: true,
            constraints: ShardConstraints {
                os: Some("linux".into()),
                arch: Some("x86_64".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let cmd = EncryptedShardCommand {
            image: Some(format!("rust@sha256:{}", "a".repeat(64))),
            command: ["cargo", "test", "--manifest-path", "crates/app/Cargo.toml"]
                .map(str::to_owned)
                .to_vec(),
            cache_policy: Some(CacheMountPolicy {
                enabled: false,
                ..Default::default()
            }),
            ..Default::default()
        };
        (
            JobSpec {
                account_id: "acct".into(),
                shards: vec![shard],
                ..Default::default()
            },
            HashMap::from([("app".into(), cmd)]),
        )
    }

    #[test]
    fn cargo_closure_invalidates_every_retained_input_but_ignores_unrelated_module() {
        let files = workspace();
        let key = |files: &[ManifestInputFile<'_>]| {
            let (mut job, mut commands) = submission();
            let mut inputs =
                CargoInputs::new(&new_workspace_scratch_dir(), false).with_hermetic_contract();
            inputs
                .prepare(&mut job, &mut commands, files)
                .expect("select");
            assert_eq!(inputs.selected(), 1);
            assert_eq!(commands["app"].sparse_paths.len(), files.len() - 1);
            populate_action_keys_for_inputs(&mut job.shards, &[], &commands, "full", Some(files))
                .expect("key");
            job.shards[0].action_key_hash.clone()
        };
        let original = key(&files);
        for index in 0..files.len() {
            let mut edited = files.clone();
            edited[index].executable = true;
            assert_eq!(
                key(&edited) == original,
                files[index].path == "crates/other/src/implementation.rs",
                "{}",
                files[index].path
            );
        }
        let mut edited = files.clone();
        edited.last_mut().expect("other").data = b"changed";
        assert_eq!(key(&edited), original);
        edited[11].data = b"changed";
        assert_ne!(key(&edited), original);
    }

    #[test]
    fn runtime_path_reads_cannot_authorize_sparse_reuse_from_a_manifest_alone() {
        let mut files = workspace();
        files.push(file(
            "crates/app/tests/sibling.rs",
            br#"#[test]
            fn sibling_exists() {
                assert!(std::path::Path::new("..").join("other/src/implementation.rs").exists());
            }"#,
        ));
        // This deliberately evades the lexical fallback. An inferred closure is
        // useful for a shadow experiment, but cannot establish hermeticity.
        let proposed = closure(&files, "crates/app").expect("syntactically eligible");
        assert!(
            !proposed
                .iter()
                .any(|p| p == "crates/other/src/implementation.rs")
        );
        for verb in [vec!["test"], vec!["nextest", "run"]] {
            let (mut job, mut commands) = submission();
            commands
                .get_mut("app")
                .expect("app")
                .command
                .splice(1..2, verb.into_iter().map(str::to_owned));
            let before = commands.clone();
            let mut inputs = CargoInputs::new(&new_workspace_scratch_dir(), false);
            inputs
                .prepare(&mut job, &mut commands, &files)
                .expect("full inputs");
            assert_eq!(inputs.selected(), 0);
            assert_eq!(commands, before);
            let cmd = commands.get_mut("app").expect("app");
            cmd.sparse_paths.clone_from(&proposed);
            let root = |cmd: &EncryptedShardCommand| {
                input_root(cmd, &job.shards[0].constraints, Some(&files), "full").expect("root")
            };
            assert_eq!(
                root(cmd),
                "full",
                "worker must reject an undeclared sparse key"
            );
            cmd.env.push((HERMETIC_ENV.into(), "0".into()));
            assert_eq!(root(cmd), "full");
            cmd.env.push((HERMETIC_ENV.into(), "1".into()));
            assert_eq!(root(cmd), "full", "conflicting declarations are ambiguous");
        }
    }

    #[test]
    fn uncertain_cargo_inputs_preserve_full_commands() {
        for extra in [
            file("crates/app/build.rs", b"fn main() {}"),
            file(
                "crates/app/src/external.rs",
                b"include_str!(\"../../other/src/implementation.rs\");",
            ),
            file("nested/Cargo.toml", b"[workspace]"),
            file("crates/leaf/.cargo/config.toml", b"paths=['../other']"),
        ] {
            let mut files = workspace();
            files.push(extra);
            assert!(closure(&files, "crates/app").is_none());
        }
        let mut missing = workspace();
        missing.retain(|f| f.path != "crates/leaf/Cargo.toml");
        assert!(closure(&missing, "crates/app").is_none());
        for scenario in ["mutable", "platform", "warm", "disabled", "unsupported"] {
            let (mut job, mut commands) = submission();
            let cmd = commands.get_mut("app").expect("command");
            match scenario {
                "mutable" => cmd.image = Some("rust:latest".into()),
                "platform" => job.shards[0].constraints.os = None,
                "warm" => cmd.cache_policy.as_mut().expect("cache").enabled = true,
                "disabled" => job.shards[0].use_action_cache = false,
                _ => cmd.command.push("--workspace".into()),
            }
            let before = commands.clone();
            let mut inputs =
                CargoInputs::new(&new_workspace_scratch_dir(), false).with_hermetic_contract();
            inputs
                .prepare(&mut job, &mut commands, &workspace())
                .expect("fallback");
            assert_eq!(commands, before);
            assert_eq!(inputs.selected(), 0);
        }
    }

    #[tokio::test]
    async fn shadow_compares_authenticated_output_and_disables_on_divergence() {
        let dir = new_workspace_scratch_dir();
        std::fs::create_dir_all(&dir).expect("config");
        let (mut job, mut commands) = submission();
        let mut inputs = CargoInputs::new(&dir, true);
        let files = workspace();
        inputs
            .prepare(&mut job, &mut commands, &files)
            .expect("pair");
        assert_eq!(job.shards.len(), 2);
        assert!(job.shards.iter().all(|s| !s.use_action_cache));
        assert!(commands["control-0"].sparse_paths.is_empty());
        let key = JobKey::generate().expect("key");
        let cas = MemoryCas::default();
        for difference in [false, true] {
            let mut status = JobStatusResponse {
                job_id: "job".into(),
                ..Default::default()
            };
            for shard in &job.shards {
                let mut materialized: Vec<_> = files
                    .iter()
                    .filter(|f| {
                        sparse_path_matches(f.path, false, &commands[&shard.shard_id].sparse_paths)
                    })
                    .cloned()
                    .collect();
                let changed = difference && shard.shard_id == "app";
                materialized.push(file("result", if changed { b"bad" } else { b"ok" }));
                let (manifest, _) =
                    build_merkle_manifest(&materialized, MAX_CHUNK_BYTES).expect("manifest");
                let ciphertext = key
                    .seal_manifest("acct", "job", &manifest)
                    .expect("seal")
                    .to_bytes();
                cas.put_chunk(&manifest.root_blake3_hex, ciphertext)
                    .await
                    .expect("write");
                status.shards.push(ShardStatusView {
                    shard_id: shard.shard_id.clone(),
                    state: ShardState::Completed,
                    exit_code: Some(0),
                    output_digest: Some(CasDigest {
                        blake3_hex: manifest.root_blake3_hex,
                        size_bytes: manifest.total_bytes,
                    }),
                    ..Default::default()
                });
            }
            assert_eq!(
                inputs.verify(&cas, &status, &key).await.is_err(),
                difference
            );
            assert_eq!(inputs.disabled.exists(), difference);
        }
        let (mut job, mut commands) = submission();
        assert!(
            CargoInputs::new(&dir, false)
                .prepare(&mut job, &mut commands, &files)
                .is_err()
        );
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
