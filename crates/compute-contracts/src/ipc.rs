//! Local policy file, cache status, and local daemon IPC wire DTOs.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{
    ActiveLeaseRef, ApiError, DeviceRole, NodeBudget, NodeCapabilities, NodeCeiling,
    NodeControlAction, NodeStatus, POLICY_SCHEMA_VERSION, QuietHoursPolicy, TelemetrySample,
};

/// Local `node-policy.toml` representation (`schema_version = 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct NodePolicyFile {
    pub schema_version: u32,
    pub role: DeviceRole,
    pub ceiling: NodeCeiling,
    pub active_budget: NodeBudget,
    pub sharing_enabled: bool,
    // Identity that explicitly enabled sharing from the desktop. CLI policies stay unbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub desktop_owner: Option<String>,
    // Only the worker that accepted a remote pause may accept a remote resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub remote_pause_owner: Option<String>,
    pub data_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub quiet_hours: QuietHoursPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub wol_mac_address: Option<String>,
}

impl Default for NodePolicyFile {
    fn default() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            role: DeviceRole::Client,
            ceiling: NodeCeiling::default(),
            active_budget: NodeBudget::default(),
            sharing_enabled: false,
            desktop_owner: None,
            remote_pause_owner: None,
            data_dir: String::new(),
            node_name: None,
            quiet_hours: QuietHoursPolicy::default(),
            wol_mac_address: None,
        }
    }
}

/// Local node CAS cache usage and host disk guard status.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct CacheStatusView {
    pub data_dir: String,
    #[ts(type = "number")]
    pub used_bytes: u64,
    #[ts(type = "number")]
    pub max_storage_bytes: u64,
    #[ts(type = "number")]
    pub host_free_bytes: u64,
    #[ts(type = "number")]
    pub min_free_disk_bytes: u64,
    #[ts(type = "number")]
    pub blob_count: u64,
    pub disk_pressure: bool,
    #[serde(default)]
    #[ts(type = "number")]
    pub warm_cache_bytes: u64,
    #[serde(default)]
    #[ts(type = "number")]
    pub warm_cache_entries: u64,
    #[serde(default)]
    #[ts(type = "number")]
    pub warm_cache_pinned: u64,
}

/// Local Orbyn Engine / Hub authentication state reported over daemon IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct AuthStatusView {
    pub logged_in: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub engine_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hub_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub pending_signup_email: Option<String>,
}

/// Snapshot of local node daemon state returned over IPC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(default)]
#[ts(export)]
pub struct DaemonStatusView {
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub node_name: Option<String>,
    pub role: DeviceRole,
    pub status: NodeStatus,
    pub sharing_enabled: bool,
    pub ceiling: NodeCeiling,
    pub active_budget: NodeBudget,
    pub capabilities: NodeCapabilities,
    pub cache: CacheStatusView,
    pub auth: AuthStatusView,
    pub active_leases: Vec<ActiveLeaseRef>,
    #[serde(default)]
    pub quiet_hours: QuietHoursPolicy,
    #[serde(default)]
    pub telemetry_history: Vec<TelemetrySample>,
}

/// Local daemon IPC requests (Unix socket `0600` on Unix; user-ACL Named Pipe on Windows).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "op", rename_all = "snake_case")]
#[ts(export)]
pub enum LocalIpcRequest {
    GetDaemonStatus,
    EnableWorker {
        account_id: String,
        device_id: String,
        budget: NodeBudget,
    },
    SetSharing {
        enabled: bool,
    },
    SetNodeName {
        name: String,
    },
    UpdateBudget {
        budget: NodeBudget,
    },
    ControlNode {
        action: NodeControlAction,
    },
    SetQuietHours(QuietHoursPolicy),
    SetWolMac {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        mac_address: Option<String>,
    },
    GetCacheStatus,
    PruneCache {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional, type = "number")]
        target_free_bytes: Option<u64>,
    },
    GetAuthStatus,
    Login {
        engine_url: String,
        email: String,
        password: String,
        device_name: String,
    },
    Logout {
        forget_keys: bool,
    },
}

impl fmt::Debug for LocalIpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GetDaemonStatus => f.write_str("GetDaemonStatus"),
            Self::EnableWorker { .. } => f.write_str("EnableWorker"),
            Self::SetSharing { enabled } => f
                .debug_struct("SetSharing")
                .field("enabled", enabled)
                .finish(),
            Self::SetNodeName { name } => {
                f.debug_struct("SetNodeName").field("name", name).finish()
            }
            Self::UpdateBudget { budget } => f
                .debug_struct("UpdateBudget")
                .field("budget", budget)
                .finish(),
            Self::ControlNode { action } => f
                .debug_struct("ControlNode")
                .field("action", action)
                .finish(),
            Self::SetQuietHours(policy) => f
                .debug_struct("SetQuietHours")
                .field("policy", policy)
                .finish(),
            Self::SetWolMac { mac_address } => f
                .debug_struct("SetWolMac")
                .field("mac_address", mac_address)
                .finish(),
            Self::GetCacheStatus => f.write_str("GetCacheStatus"),
            Self::PruneCache { target_free_bytes } => f
                .debug_struct("PruneCache")
                .field("target_free_bytes", target_free_bytes)
                .finish(),
            Self::GetAuthStatus => f.write_str("GetAuthStatus"),
            Self::Login {
                engine_url,
                email,
                password: _,
                device_name,
            } => f
                .debug_struct("Login")
                .field("engine_url", engine_url)
                .field("email", email)
                .field("password", &"[redacted]")
                .field("device_name", device_name)
                .finish(),
            Self::Logout { forget_keys } => f
                .debug_struct("Logout")
                .field("forget_keys", forget_keys)
                .finish(),
        }
    }
}

/// Local daemon IPC responses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "op", rename_all = "snake_case")]
#[ts(export)]
pub enum LocalIpcResponse {
    DaemonStatus {
        status: Box<DaemonStatusView>,
    },
    PolicyUpdated {
        policy: NodePolicyFile,
    },
    CacheStatus {
        cache: CacheStatusView,
    },
    CachePruned {
        #[ts(type = "number")]
        reclaimed_bytes: u64,
        cache: CacheStatusView,
    },
    AuthStatus {
        auth: AuthStatusView,
    },
    Ok {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        message: Option<String>,
    },
    Error {
        error: ApiError,
    },
}
