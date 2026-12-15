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

/// Actions advertised by Engine. An unrecognized explicit contract offers no actions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceActions {
    pub email_code: bool,
    pub email_link: bool,
    pub signed_pairing: bool,
}

impl DeviceActions {
    fn read(value: &serde_json::Value) -> Self {
        let (
            Some(1),
            Some(code @ ("approve" | "status_only" | "unavailable")),
            Some(email_link),
            Some(signed_pairing),
        ) = (
            value["version"].as_u64(),
            value["email_code"].as_str(),
            value["email_link"].as_bool(),
            value["signed_pairing"].as_bool(),
        )
        else {
            return Self::default();
        };
        Self {
            email_code: code == "approve",
            email_link,
            signed_pairing,
        }
    }
}

#[cfg(test)]
#[test]
fn only_complete_v1_capabilities_offer_actions() {
    use serde_json::json;
    let mut value =
        json!({"version":1,"email_code":"status_only","email_link":true,"signed_pairing":true});
    assert_eq!(
        DeviceActions::read(&value),
        DeviceActions {
            email_code: false,
            email_link: true,
            signed_pairing: true
        }
    );
    value["email_code"] = json!("approve");
    assert!(DeviceActions::read(&value).email_code);
    for invalid in [
        json!(null),
        json!({}),
        json!("bad"),
        json!({"version":1,"email_code":"approve"}),
        json!({"version":1,"email_code":"future","email_link":true,"signed_pairing":true}),
    ] {
        assert_eq!(DeviceActions::read(&invalid), DeviceActions::default());
    }
    value["version"] = json!(2);
    assert_eq!(DeviceActions::read(&value), DeviceActions::default());
}

impl CurrentDevice {
    pub fn actions(&self) -> DeviceActions {
        let mut actions = match self.capabilities.as_ref() {
            Some(value) => DeviceActions::read(value),
            // Pre-versioned Engines offer these routes, but a successful code POST
            // may only report account status. Enrollment still needs a live read.
            None => DeviceActions {
                email_code: true,
                email_link: true,
                signed_pairing: true,
            },
        };
        if !self.device.is_pending() {
            actions.email_code = false;
            actions.email_link = false;
        }
        actions
    }
}

// Preserve explicit null as a malformed contract, distinct from an absent field.
fn present_capabilities<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

#[test]
fn legacy_current_device_keeps_routes_but_explicit_null_blocks_them() {
    let mut value = serde_json::json!({"device":{"id":"d","name":"box","platform":"linux","state":"pending","signing_key":"","agreement_key":""}});
    let legacy: CurrentDevice = serde_json::from_value(value.clone()).expect("legacy");
    assert_eq!(
        legacy.actions(),
        DeviceActions {
            email_code: true,
            email_link: true,
            signed_pairing: true
        }
    );
    value["device"]["state"] = serde_json::json!("trusted");
    let enrolled: CurrentDevice = serde_json::from_value(value.clone()).expect("enrolled");
    assert_eq!(
        enrolled.actions(),
        DeviceActions {
            signed_pairing: true,
            ..Default::default()
        }
    );
    value["capabilities"] = serde_json::Value::Null;
    let malformed: CurrentDevice = serde_json::from_value(value).expect("null");
    assert_eq!(malformed.actions(), DeviceActions::default());
}

/// `GET /v1/devices/current`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentDevice {
    #[serde(
        default,
        deserialize_with = "present_capabilities",
        skip_serializing_if = "Option::is_none"
    )]
    pub capabilities: Option<serde_json::Value>,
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
