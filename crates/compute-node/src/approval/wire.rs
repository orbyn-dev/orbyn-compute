//! `orbyn-engine` device and approval wire types (`orbyn-contracts/src/devices.rs`), as JSON.
//!
//! Byte fields are base64url without padding. Unknown fields are ignored so a newer engine
//! keeps working.

use serde::{Deserialize, Serialize};

/// A device of the account (`orbyn_contracts::Device`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineDevice {
    pub id: String,
    pub name: String,
    /// `macos`, `windows`, `linux`, `web`, `ios` or `android`: the word signed into v2 messages.
    pub platform: String,
    #[serde(default)]
    pub app: Option<String>,
    /// `pending` or `trusted`.
    pub state: String,
    pub signing_key: String,
    pub agreement_key: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub approved_by: Option<String>,
    #[serde(default)]
    pub approval_signature: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub approval_created_at: Option<i64>,
    #[serde(default)]
    pub approval_endorsement_hash: Option<String>,
    #[serde(default)]
    pub current: bool,
}

impl EngineDevice {
    pub fn is_trusted(&self) -> bool {
        self.state == "trusted"
    }

    pub fn is_pending(&self) -> bool {
        self.state == "pending"
    }
}

/// A removed device and the remover's signature (`orbyn_contracts::DeviceRemoval`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRemoval {
    pub device_id: String,
    pub signing_key: String,
    pub agreement_key: String,
    pub removed_by: String,
    pub sequence: u64,
    pub signature: String,
}

/// `GET /v1/devices`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineDeviceList {
    pub devices: Vec<EngineDevice>,
    #[serde(default)]
    pub removals: Vec<DeviceRemoval>,
}

/// An approval as either device sees it (`orbyn_contracts::PendingApproval`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    pub id: String,
    pub expires_at: String,
    pub created_at: i64,
    pub approver_id: String,
    pub approver_signing_key: String,
    pub approver_agreement_key: String,
    pub device_id: String,
    pub device_signing_key: String,
    pub device_agreement_key: String,
    pub commitment: String,
    #[serde(default)]
    pub device_nonce: Option<String>,
    #[serde(default)]
    pub approver_nonce: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub endorsement: Option<String>,
}

/// `GET /v1/devices/current`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentDevice {
    pub device: EngineDevice,
    #[serde(default)]
    pub approval: Option<PendingApproval>,
}

/// `POST /v1/devices/approvals`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateApproval {
    pub approval_id: String,
    pub device_id: String,
    pub created_at: i64,
    pub commitment: String,
}

/// The answer to [`CreateApproval`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCreated {
    pub id: String,
    pub expires_at: String,
}

/// `POST /v1/devices/approvals/{id}/nonce` and `/reveal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalNonce {
    pub nonce: String,
}

/// `POST /v1/devices/approvals/{id}/confirm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmApproval {
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endorsement: Option<String>,
}

/// `POST /v1/devices/approvals/{id}/code`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCode {
    pub code: String,
}

/// `DELETE /v1/devices/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveDevice {
    pub sequence: u64,
    pub signature: String,
}
