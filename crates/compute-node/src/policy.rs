//! Local `node-policy.toml` persistence and strict [`clamp_budget`] enforcement.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Timelike as _;
use compute_contracts::{
    DeviceRole, MAX_CONCURRENT_LEASES_LIMIT, NodeBudget, NodeCeiling, NodePolicyFile,
    POLICY_SCHEMA_VERSION, QuietHoursPolicy,
};
pub use compute_core::policy::{
    clamp_budget, is_within_quiet_hours, normalize_mac_address, validate_quiet_hours,
};

/// Returns `true` when `policy` is active for the current local wall-clock hour.
pub fn quiet_hours_active_now(policy: &QuietHoursPolicy) -> bool {
    let hour = u8::try_from(chrono::Local::now().hour()).unwrap_or(0);
    is_within_quiet_hours(policy, hour)
}
use tokio::sync::RwLock;

use crate::error::NodeError;
use crate::platform::set_restrictive_file_permissions;

/// Validates and trims a human-friendly node name (`1..=64` chars, no control characters).
pub fn validate_node_name(name: &str) -> Result<String, NodeError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(NodeError::InvalidInput(
            "node name cannot be empty".to_string(),
        ));
    }
    if trimmed.chars().count() > 64 {
        return Err(NodeError::InvalidInput(
            "node name cannot exceed 64 characters".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(NodeError::InvalidInput(
            "node name cannot contain control characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_name_candidate(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    Some(trimmed.chars().take(64).collect())
}

/// Resolves the effective human-friendly node name:
/// `policy.node_name` -> `identity.device_name` -> OS hostname -> `"orbyn-node"`.
pub fn effective_node_name(policy_name: Option<&str>, identity_name: Option<&str>) -> String {
    normalize_name_candidate(policy_name)
        .or_else(|| normalize_name_candidate(identity_name))
        .or_else(|| normalize_name_candidate(sysinfo::System::host_name().as_deref()))
        .unwrap_or_else(|| "orbyn-node".to_string())
}

/// Creates a safe default [`NodePolicyFile`] (`role = client`, `sharing_enabled = false`).
pub fn default_policy(data_dir: impl Into<String>) -> NodePolicyFile {
    let ceiling = NodeCeiling::default();
    let requested = NodeBudget {
        sharing_enabled: false,
        ..NodeBudget::default()
    };
    let active_budget = clamp_budget(DeviceRole::Client, &ceiling, &requested)
        .unwrap_or_else(|_| NodeBudget::default());
    NodePolicyFile {
        schema_version: POLICY_SCHEMA_VERSION,
        role: DeviceRole::Client,
        ceiling,
        active_budget,
        sharing_enabled: false,
        data_dir: data_dir.into(),
        node_name: None,
        ..NodePolicyFile::default()
    }
}

/// Loads `node-policy.toml`, verifying `schema_version == 1` and clamping `active_budget`.
pub fn load_policy(path: &Path) -> Result<NodePolicyFile, NodeError> {
    let raw = std::fs::read_to_string(path).map_err(|source| NodeError::Io {
        context: "read node-policy.toml",
        source,
    })?;
    let mut policy: NodePolicyFile = toml::from_str(&raw)?;
    if policy.schema_version != POLICY_SCHEMA_VERSION {
        return Err(NodeError::UnsupportedPolicyVersion(policy.schema_version));
    }
    if policy.ceiling.schema_version != POLICY_SCHEMA_VERSION {
        return Err(NodeError::UnsupportedPolicyVersion(
            policy.ceiling.schema_version,
        ));
    }

    policy.ceiling.max_concurrent_leases = policy
        .ceiling
        .max_concurrent_leases
        .clamp(1, MAX_CONCURRENT_LEASES_LIMIT);
    let mut requested = policy.active_budget.clone();
    requested.sharing_enabled = policy.role.can_share() && policy.sharing_enabled;
    let clamped = clamp_budget(policy.role, &policy.ceiling, &requested)?;
    policy.sharing_enabled = clamped.sharing_enabled;
    policy.active_budget = clamped;
    if let Some(raw_name) = policy.node_name.take() {
        match validate_node_name(&raw_name) {
            Ok(valid) => policy.node_name = Some(valid),
            Err(err) => {
                tracing::warn!(error = %err, "ignoring invalid node_name in node-policy.toml");
                policy.node_name = None;
            }
        }
    }
    if let Err(err) = validate_quiet_hours(&policy.quiet_hours) {
        tracing::warn!(error = %err, "resetting invalid quiet_hours in node-policy.toml");
        policy.quiet_hours = QuietHoursPolicy::default();
    }
    if let Some(raw_mac) = policy.wol_mac_address.take() {
        match normalize_mac_address(&raw_mac) {
            Ok(valid) => policy.wol_mac_address = Some(valid),
            Err(err) => {
                tracing::warn!(error = %err, "ignoring invalid wol_mac_address in node-policy.toml");
                policy.wol_mac_address = None;
            }
        }
    }
    Ok(policy)
}

/// Atomically writes `node-policy.toml` after clamping `active_budget` against local ceilings.
pub fn save_policy(path: &Path, policy: &NodePolicyFile) -> Result<NodePolicyFile, NodeError> {
    if policy.schema_version != POLICY_SCHEMA_VERSION {
        return Err(NodeError::UnsupportedPolicyVersion(policy.schema_version));
    }
    let mut sanitized = policy.clone();
    sanitized.ceiling.max_concurrent_leases = sanitized
        .ceiling
        .max_concurrent_leases
        .clamp(1, MAX_CONCURRENT_LEASES_LIMIT);
    if let Some(name) = sanitized.node_name.take() {
        sanitized.node_name = Some(validate_node_name(&name)?);
    }
    validate_quiet_hours(&sanitized.quiet_hours)?;
    if let Some(mac) = sanitized.wol_mac_address.take() {
        let trimmed = mac.trim();
        if !trimmed.is_empty() {
            sanitized.wol_mac_address = Some(normalize_mac_address(trimmed)?);
        }
    }
    let mut requested = sanitized.active_budget.clone();
    requested.sharing_enabled = sanitized.role.can_share() && sanitized.sharing_enabled;
    let clamped = clamp_budget(sanitized.role, &sanitized.ceiling, &requested)?;
    sanitized.sharing_enabled = clamped.sharing_enabled;
    sanitized.active_budget = clamped;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| NodeError::Io {
            context: "create policy directory",
            source,
        })?;
    }

    let encoded = toml::to_string_pretty(&sanitized)?;
    let tmp = path.with_extension("toml.tmp");
    std::fs::write(&tmp, encoded.as_bytes()).map_err(|source| NodeError::Io {
        context: "write temporary node-policy.toml",
        source,
    })?;
    set_restrictive_file_permissions(&tmp)?;
    std::fs::rename(&tmp, path).map_err(|source| NodeError::Io {
        context: "replace node-policy.toml",
        source,
    })?;
    Ok(sanitized)
}

/// Thread-safe local policy manager enforcing local ceilings on every update.
#[derive(Clone)]
pub struct PolicyManager {
    path: PathBuf,
    state: Arc<RwLock<NodePolicyFile>>,
}

impl PolicyManager {
    /// Loads an existing policy file or initializes a safe default (`role = client`) on disk.
    pub fn load_or_init(path: PathBuf, default_data_dir: &str) -> Result<Self, NodeError> {
        let policy = if path.exists() {
            load_policy(&path)?
        } else {
            let init = default_policy(default_data_dir);
            save_policy(&path, &init)?
        };
        Ok(Self {
            path,
            state: Arc::new(RwLock::new(policy)),
        })
    }

    /// Wraps an already-constructed policy (primarily for tests).
    pub fn from_policy(path: PathBuf, policy: NodePolicyFile) -> Result<Self, NodeError> {
        let saved = save_policy(&path, &policy)?;
        Ok(Self {
            path,
            state: Arc::new(RwLock::new(saved)),
        })
    }

    pub async fn snapshot(&self) -> NodePolicyFile {
        self.state.read().await.clone()
    }

    pub(crate) async fn enable_worker(
        &self,
        owner: String,
        budget: NodeBudget,
    ) -> Result<NodePolicyFile, NodeError> {
        let mut guard = self.state.write().await;
        if guard.role != DeviceRole::Client || !budget.sharing_enabled {
            return Err(NodeError::InvalidInput(
                "Review the current client policy before sharing.".into(),
            ));
        }
        let mut next = guard.clone();
        next.role = DeviceRole::Both;
        next.active_budget = clamp_budget(next.role, &guard.ceiling, &budget)?;
        next.sharing_enabled = true;
        next.desktop_owner = Some(owner);
        next.remote_pause_owner = None;
        *guard = save_policy(&self.path, &next)?;
        Ok(guard.clone())
    }

    pub(crate) async fn reconcile_owner(&self, owner: &str) -> Result<(), NodeError> {
        let mut guard = self.state.write().await;
        let mut next = guard.clone();
        if next
            .desktop_owner
            .as_deref()
            .is_some_and(|stored| stored != owner)
        {
            next.role = DeviceRole::Client;
            next.sharing_enabled = false;
            next.desktop_owner = None;
            next.remote_pause_owner = None;
        }
        if next
            .remote_pause_owner
            .as_deref()
            .is_some_and(|stored| stored != owner)
        {
            next.remote_pause_owner = None;
        }
        if next != *guard {
            *guard = save_policy(&self.path, &next)?;
        }
        Ok(())
    }

    pub(crate) async fn remote_sharing(&self, owner: &str, enabled: bool) -> Result<(), NodeError> {
        let mut guard = self.state.write().await;
        if !guard.role.can_share()
            || guard
                .desktop_owner
                .as_deref()
                .is_some_and(|stored| stored != owner)
            || (enabled && guard.remote_pause_owner.as_deref() != Some(owner))
            || (!enabled && !guard.sharing_enabled)
        {
            return Ok(());
        }
        let mut next = guard.clone();
        next.remote_pause_owner = (!enabled).then(|| owner.to_owned());
        next.sharing_enabled = enabled;
        *guard = save_policy(&self.path, &next)?;
        Ok(())
    }

    /// Toggles `sharing_enabled`, refusing to enable sharing on `DeviceRole::Client`.
    pub async fn set_sharing(&self, enabled: bool) -> Result<NodePolicyFile, NodeError> {
        let mut guard = self.state.write().await;
        let mut requested = guard.active_budget.clone();
        requested.sharing_enabled = enabled;
        let clamped = clamp_budget(guard.role, &guard.ceiling, &requested)?;
        let mut next = guard.clone();
        next.remote_pause_owner = None;
        next.sharing_enabled = clamped.sharing_enabled;
        next.active_budget = clamped;
        let saved = save_policy(&self.path, &next)?;
        *guard = saved.clone();
        Ok(saved)
    }

    /// Budget edits never change consent, including stale updates arriving after a stop.
    pub async fn apply_budget_update(
        &self,
        requested: &NodeBudget,
    ) -> Result<NodePolicyFile, NodeError> {
        self.change_budget(requested.clone(), false).await
    }

    pub(crate) async fn tighten_budget(
        &self,
        requested: NodeBudget,
    ) -> Result<NodePolicyFile, NodeError> {
        self.change_budget(requested, true).await
    }

    async fn change_budget(
        &self,
        mut budget: NodeBudget,
        remote: bool,
    ) -> Result<NodePolicyFile, NodeError> {
        let mut guard = self.state.write().await;
        budget.sharing_enabled = guard.sharing_enabled;
        if remote {
            let current = &guard.active_budget;
            budget.max_cpu_cores = budget.max_cpu_cores.min(current.max_cpu_cores);
            budget.max_cpu_percent = budget.max_cpu_percent.min(current.max_cpu_percent);
            budget.max_memory_bytes = budget.max_memory_bytes.min(current.max_memory_bytes);
            budget.max_storage_bytes = budget.max_storage_bytes.min(current.max_storage_bytes);
            budget.max_job_scratch_bytes = budget
                .max_job_scratch_bytes
                .min(current.max_job_scratch_bytes);
            budget.max_job_timeout_secs = budget
                .max_job_timeout_secs
                .min(current.max_job_timeout_secs);
            budget.max_concurrent_leases = budget
                .max_concurrent_leases
                .min(current.max_concurrent_leases);
            budget.max_vram_bytes = budget.max_vram_bytes.min(current.max_vram_bytes);
            budget.gpu_enabled &= current.gpu_enabled;
            budget.allow_bridge_network &= current.allow_bridge_network;
            budget.sandbox = budget.sandbox.min(current.sandbox);
            budget.politeness_mode = budget.politeness_mode.max(current.politeness_mode);
        }
        let mut next = guard.clone();
        next.active_budget = clamp_budget(guard.role, &guard.ceiling, &budget)?;
        *guard = save_policy(&self.path, &next)?;
        Ok(guard.clone())
    }

    /// Persists a validated human-friendly `node_name` atomically into `node-policy.toml`.
    pub async fn set_node_name(&self, name: &str) -> Result<NodePolicyFile, NodeError> {
        let validated = validate_node_name(name)?;
        let mut guard = self.state.write().await;
        let mut next = guard.clone();
        next.node_name = Some(validated);
        let saved = save_policy(&self.path, &next)?;
        *guard = saved.clone();
        Ok(saved)
    }

    /// Validates and persists the local [`QuietHoursPolicy`] schedule in `node-policy.toml`.
    pub async fn set_quiet_hours(
        &self,
        policy: QuietHoursPolicy,
    ) -> Result<NodePolicyFile, NodeError> {
        validate_quiet_hours(&policy)?;
        let mut guard = self.state.write().await;
        let mut next = guard.clone();
        next.quiet_hours = policy;
        let saved = save_policy(&self.path, &next)?;
        *guard = saved.clone();
        Ok(saved)
    }

    /// Validates, normalizes, and persists (or clears) `wol_mac_address` in `node-policy.toml`.
    pub async fn set_wol_mac(&self, mac: Option<&str>) -> Result<NodePolicyFile, NodeError> {
        let normalized = match mac.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(normalize_mac_address(raw)?),
            None => None,
        };
        let mut guard = self.state.write().await;
        let mut next = guard.clone();
        next.wol_mac_address = normalized;
        let saved = save_policy(&self.path, &next)?;
        *guard = saved.clone();
        Ok(saved)
    }

    /// Updates the local role and hard ceiling (`orbyn-compute node init` / `node limits set --ceiling`).
    pub async fn update_local_ceiling(
        &self,
        role: DeviceRole,
        mut ceiling: NodeCeiling,
        sharing_enabled: Option<bool>,
        data_dir: Option<String>,
    ) -> Result<NodePolicyFile, NodeError> {
        ceiling.max_concurrent_leases = ceiling
            .max_concurrent_leases
            .clamp(1, MAX_CONCURRENT_LEASES_LIMIT);
        let mut guard = self.state.write().await;
        let mut next = guard.clone();
        next.role = role;
        next.remote_pause_owner = None;
        if role != guard.role {
            next.desktop_owner = None;
        }
        next.ceiling = ceiling;
        if let Some(dir) = data_dir {
            next.data_dir = dir;
        }
        let want_share = sharing_enabled.unwrap_or(next.sharing_enabled) && role.can_share();
        let mut requested = next.active_budget.clone();
        requested.sharing_enabled = want_share;
        let clamped = clamp_budget(role, &next.ceiling, &requested)?;
        next.sharing_enabled = clamped.sharing_enabled;
        next.active_budget = clamped;
        let saved = save_policy(&self.path, &next)?;
        *guard = saved.clone();
        Ok(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use compute_contracts::{PolitenessMode, SandboxKind};
    use uuid::Uuid;

    fn temp_policy_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!("orbyn-policy-test-{}", Uuid::new_v4()))
            .join("node-policy.toml")
    }

    #[tokio::test]
    async fn desktop_consent_preserves_limits_and_stays_off_after_local_stop() {
        let path = temp_policy_path();
        let mgr = PolicyManager::load_or_init(path.clone(), "saved-data").expect("manager");
        mgr.set_node_name("local").await.expect("name");
        let old = mgr.snapshot().await;
        let mut request = old.active_budget.clone();
        assert!(
            mgr.enable_worker("a".into(), request.clone())
                .await
                .is_err()
        );
        request.sharing_enabled = true;
        request.max_cpu_cores = 1;
        let opted = mgr
            .enable_worker("a".into(), request.clone())
            .await
            .expect("consent");
        assert_eq!(opted.role, DeviceRole::Both);
        assert!(opted.sharing_enabled);
        assert_eq!(opted.ceiling, old.ceiling);
        assert_eq!(opted.node_name, old.node_name);
        assert_eq!(opted.data_dir, old.data_dir);
        assert!(
            mgr.enable_worker("a".into(), request.clone())
                .await
                .is_err()
        );
        mgr.remote_sharing("a", false).await.expect("remote pause");
        let mgr = PolicyManager::load_or_init(path.clone(), "unused").expect("restart");
        mgr.remote_sharing("b", true).await.expect("other account");
        assert!(!mgr.snapshot().await.sharing_enabled);
        mgr.remote_sharing("a", true).await.expect("remote resume");
        assert!(mgr.snapshot().await.sharing_enabled);
        mgr.remote_sharing("a", false).await.expect("pause");
        mgr.set_sharing(false).await.expect("local stop");
        let mgr = PolicyManager::load_or_init(path.clone(), "unused").expect("restart");
        mgr.remote_sharing("a", true).await.expect("stale resume");
        request.max_cpu_cores = 64;
        request.allow_bridge_network = true;
        let stopped = mgr
            .tighten_budget(request.clone())
            .await
            .expect("stale budget");
        assert!(!stopped.sharing_enabled);
        assert_eq!(stopped.active_budget.max_cpu_cores, 1);
        assert!(!stopped.active_budget.allow_bridge_network);
        assert!(
            !mgr.apply_budget_update(&request)
                .await
                .expect("local edit")
                .sharing_enabled
        );
        mgr.set_sharing(true).await.expect("local resume");
        mgr.reconcile_owner("b").await.expect("switch account");
        let changed = load_policy(&path).expect("read");
        assert!(!changed.sharing_enabled);
        assert_eq!(changed.role, DeviceRole::Client);
        assert_eq!(changed.ceiling, old.ceiling);
        assert_eq!(changed.desktop_owner, None);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[tokio::test]
    async fn unbound_worker_keeps_policy_but_does_not_transfer_remote_resume() {
        let path = temp_policy_path();
        let mgr = PolicyManager::load_or_init(path.clone(), "data").expect("init");
        mgr.update_local_ceiling(DeviceRole::Node, NodeCeiling::default(), Some(true), None)
            .await
            .expect("cli");
        mgr.reconcile_owner("a").await.expect("init");
        assert!(mgr.snapshot().await.sharing_enabled);
        mgr.remote_sharing("a", false).await.expect("pause");
        mgr.reconcile_owner("b").await.expect("switch");
        mgr.remote_sharing("a", true).await.expect("old resume");
        let next = mgr.snapshot().await;
        assert!(!next.sharing_enabled);
        assert_eq!(next.role, DeviceRole::Node);
        let _ = std::fs::remove_dir_all(path.parent().expect("parent"));
    }

    #[tokio::test]
    async fn client_default_refuses_sharing_and_remote_budget_cannot_raise_ceiling() {
        let path = temp_policy_path();
        let mgr = PolicyManager::load_or_init(path.clone(), "/tmp/orbyn-data").expect("init");
        let snap = mgr.snapshot().await;
        assert_eq!(snap.role, DeviceRole::Client);
        assert!(!snap.sharing_enabled);

        assert!(mgr.set_sharing(true).await.is_err());

        // Switch locally to Node with Container ceiling
        let ceiling = NodeCeiling {
            max_cpu_cores: 4,
            max_sandbox: SandboxKind::Container,
            ..NodeCeiling::default()
        };
        let node_snap = mgr
            .update_local_ceiling(DeviceRole::Node, ceiling, Some(true), None)
            .await
            .expect("node init");
        assert!(node_snap.sharing_enabled);

        // Remote BudgetUpdate tries to escalate CPU cores and widen sandbox to Process
        let remote_req = NodeBudget {
            sharing_enabled: true,
            politeness_mode: PolitenessMode::Dedicated,
            max_cpu_cores: 64,
            sandbox: SandboxKind::Process,
            free_cpu_cores: 64,
            ..NodeBudget::default()
        };
        let clamped = mgr.apply_budget_update(&remote_req).await.expect("clamp");
        assert_eq!(clamped.active_budget.max_cpu_cores, 4);
        assert_eq!(clamped.active_budget.free_cpu_cores, 4);
        assert_eq!(clamped.active_budget.sandbox, SandboxKind::Container);

        let renamed = mgr.set_node_name("  studio-m4  ").await.expect("rename");
        assert_eq!(renamed.node_name.as_deref(), Some("studio-m4"));
        let reloaded = load_policy(&path).expect("reload");
        assert_eq!(reloaded.node_name.as_deref(), Some("studio-m4"));

        assert!(mgr.set_node_name("   ").await.is_err());
        assert!(mgr.set_node_name("bad\nname").await.is_err());
        assert!(mgr.set_node_name("bad\x00name").await.is_err());
        assert!(mgr.set_node_name(&"a".repeat(65)).await.is_err());
        assert!(validate_node_name(&"a".repeat(64)).is_ok());

        // Invalid hand-edited node_name on disk is ignored on load so unrelated saves succeed.
        let raw_toml = std::fs::read_to_string(&path).expect("read toml");
        let corrupted_toml = raw_toml.replace("studio-m4", "bad\\nname");
        std::fs::write(&path, corrupted_toml).expect("write corrupted toml");
        let loaded_sanitized = load_policy(&path).expect("load_policy tolerates invalid node_name");
        assert_eq!(loaded_sanitized.node_name, None);
        let mgr_reloaded =
            PolicyManager::load_or_init(path.clone(), "/tmp/orbyn-data").expect("reload mgr");
        assert!(mgr_reloaded.set_sharing(false).await.is_ok());

        assert_eq!(
            effective_node_name(Some("custom-node"), Some("id-name")),
            "custom-node"
        );
        assert_eq!(effective_node_name(Some("   "), Some("id-name")), "id-name");
        assert!(!effective_node_name(None, None).is_empty());

        // Older TOML files missing `max_concurrent_leases` default to 2 and persist cleanly.
        let legacy_toml = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.contains("max_concurrent_leases"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&path, legacy_toml).expect("write legacy");
        let legacy_loaded = load_policy(&path).expect("load legacy");
        assert_eq!(legacy_loaded.ceiling.max_concurrent_leases, 2);
        assert_eq!(legacy_loaded.active_budget.max_concurrent_leases, 2);

        // Quiet hours & WoL MAC persistence + validation.
        let qh = QuietHoursPolicy {
            enabled: true,
            start_hour: 23,
            end_hour: 6,
        };
        let saved_qh = mgr_reloaded.set_quiet_hours(qh).await.expect("save qh");
        assert_eq!(saved_qh.quiet_hours, qh);
        assert!(
            mgr_reloaded
                .set_quiet_hours(QuietHoursPolicy {
                    enabled: true,
                    start_hour: 24,
                    end_hour: 6,
                })
                .await
                .is_err()
        );

        let saved_mac = mgr_reloaded
            .set_wol_mac(Some("aa-bb-cc-dd-ee-11"))
            .await
            .expect("save mac");
        assert_eq!(
            saved_mac.wol_mac_address.as_deref(),
            Some("AA:BB:CC:DD:EE:11")
        );
        assert!(
            mgr_reloaded
                .set_wol_mac(Some("FF:FF:FF:FF:FF:FF"))
                .await
                .is_err()
        );

        let reloaded_u10 = load_policy(&path).expect("reload u10");
        assert_eq!(reloaded_u10.quiet_hours, qh);
        assert_eq!(
            reloaded_u10.wol_mac_address.as_deref(),
            Some("AA:BB:CC:DD:EE:11")
        );

        let cleared_mac = mgr_reloaded.set_wol_mac(None).await.expect("clear mac");
        assert_eq!(cleared_mac.wol_mac_address, None);

        if let Some(dir) = path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
