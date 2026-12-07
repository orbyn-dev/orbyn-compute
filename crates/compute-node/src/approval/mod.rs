//! Approving a new Compute device from a trusted one with `orbyn-engine`'s two-way short
//! authentication string (SAS), and checking device approval chains locally.
//!
//! `protocol` holds the message formats and both sides' steps, `trust` this device's own view of
//! which devices it trusts, `wire` the engine's JSON, and `ops` the config-directory operations
//! the CLI and the desktop app call.

pub mod ops;
pub mod protocol;
pub mod trust;
pub mod wire;

pub use ops::{
    AccountDeviceView, AccountDevicesView, ApproverView, DevicePhase, DeviceStatusView,
    accept_device_approval, cancel_device_approval, clear_approval_state, confirm_device_approval,
    current_device_state, deny_device, device_approval_status, list_account_devices,
    poll_device_approval, reject_device_approval, start_device_approval,
};
pub use protocol::{ApproverSession, JoinedApproval};

#[cfg(test)]
mod tests {
    //! Vectors in `testdata/engine-approval-vectors.json` were made by `orbyn-engine` itself
    //! (commit 3d186cf): `orbyn_auth_client` for the fixed values, and two `orbyn_client::Engine`s
    //! running a whole approval (approver `aaaaaaaa-…`, new Compute device `dddddddd-…`) for the
    //! transcript. Ed25519 signatures are deterministic, so Compute must reproduce them exactly.

    use super::protocol::test_support::{join_with, start_with};
    use super::protocol::*;
    use super::trust::{FileTrustStore, TrustState, removal_fixpoint};
    use super::wire::*;
    use compute_crypto::{DeviceKeys, DevicePublic};
    use serde_json::Value;

    const ACCOUNT: &str = "11111111-1111-4111-8111-111111111111";
    const A_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const D_ID: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
    const C_ID: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const NOW: i64 = 1_800_000_000;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn vectors() -> Result<Value, serde_json::Error> {
        serde_json::from_str(include_str!("../../testdata/engine-approval-vectors.json"))
    }

    fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
        path.iter()
            .fold(v, |v, k| &v[*k])
            .as_str()
            .unwrap_or_default()
    }

    fn keys(signing: u8, agreement: u8) -> Result<DeviceKeys, compute_crypto::CryptoError> {
        let mut bytes = [signing; 64];
        bytes[32..].fill(agreement);
        DeviceKeys::from_bytes(&bytes)
    }

    fn a_keys() -> Result<DeviceKeys, compute_crypto::CryptoError> {
        keys(0x11, 0x12)
    }

    fn d_keys() -> Result<DeviceKeys, compute_crypto::CryptoError> {
        keys(0x21, 0x22)
    }

    fn device(id: &str, k: &DevicePublic, state: &str, name: &str) -> EngineDevice {
        EngineDevice {
            id: id.into(),
            name: name.into(),
            platform: "linux".into(),
            app: Some("compute".into()),
            state: state.into(),
            signing_key: b64(&k.signing),
            agreement_key: b64(&k.agreement),
            created_at: "2027-01-15T08:00:00Z".into(),
            approved_by: None,
            approval_signature: None,
            approval_id: None,
            approval_created_at: None,
            approval_endorsement_hash: None,
            current: false,
        }
    }

    fn engine_view(v: &Value) -> Result<PendingApproval, serde_json::Error> {
        serde_json::from_value(v["transcript"]["view"].clone())
    }

    fn approved_device(v: &Value) -> Result<EngineDevice, serde_json::Error> {
        serde_json::from_value(v["transcript"]["approved_device"].clone())
    }

    fn fixed_pairing(
        descriptor: Option<Descriptor>,
    ) -> Result<Pairing, Box<dyn std::error::Error>> {
        Ok(Pairing {
            account_id: uuid_bytes(ACCOUNT)?,
            approval_id: [0x77; 16],
            created_at: NOW,
            approver_id: uuid_bytes(A_ID)?,
            approver: a_keys()?.public(),
            device_id: uuid_bytes(D_ID)?,
            device: d_keys()?.public(),
            descriptor,
        })
    }

    #[test]
    fn sas_commitment_and_signatures_match_the_engine_vectors() -> TestResult {
        let v = vectors()?;
        let plain = fixed_pairing(None)?;
        let described = fixed_pairing(Some(Descriptor::new(" build-box ", "linux", "compute")))?;
        let (ra, rd) = ([0x01; 32], [0x02; 32]);
        assert_eq!(
            b64(&plain.commitment(&ra)),
            s(&v, &["fixed", "plain_commitment"])
        );
        assert_eq!(plain.sas(&ra, &rd), s(&v, &["fixed", "plain_sas"]));
        assert_eq!(
            b64(&described.commitment(&ra)),
            s(&v, &["fixed", "described_commitment"])
        );
        assert_eq!(described.sas(&ra, &rd), s(&v, &["fixed", "described_sas"]));
        let ak = a_keys()?;
        assert_eq!(
            b64(&ak.sign(DEVICE_APPROVAL_CONTEXT, &plain.message_v1())),
            s(&v, &["fixed", "plain_v1_signature"])
        );
        let v3 = described.message_v3(&[0x33; 32]).ok_or("described")?;
        assert_eq!(
            b64(&ak.sign(DEVICE_APPROVAL_V3_CONTEXT, &v3)),
            s(&v, &["fixed", "described_v3_signature"])
        );
        assert!(plain.message_v3(&[0x33; 32]).is_none());
        assert_eq!(
            device_fingerprint(&d_keys()?.public()),
            s(&v, &["fixed", "fingerprint_d"])
        );
        Ok(())
    }

    #[test]
    fn the_sas_is_six_digits_and_binds_every_input() -> TestResult {
        let base = fixed_pairing(None)?;
        let code = base.sas(&[1; 32], &[2; 32]);
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
        let mut other = base.clone();
        other.created_at += 1;
        assert_ne!(other.sas(&[1; 32], &[2; 32]), code);
        let mut other = base.clone();
        other.device.agreement[0] ^= 1;
        assert_ne!(other.sas(&[1; 32], &[2; 32]), code);
        assert_ne!(base.sas(&[9; 32], &[2; 32]), code);
        assert_ne!(base.sas(&[1; 32], &[9; 32]), code);
        Ok(())
    }

    /// The approver side, from the engine transcript's public values plus A's fixed key: the
    /// commitment, the digits, the endorsement and the approval signature come out byte for
    /// byte as `orbyn_client::Engine` made them.
    #[test]
    fn compute_as_approver_reproduces_the_engine_transcript() -> TestResult {
        let v = vectors()?;
        let view = engine_view(&v)?;
        let (ak, dk) = (a_keys()?, d_keys()?);
        let mut trust = TrustState::new(ACCOUNT, A_ID, ak.public())?;
        let a_dev = device(A_ID, &ak.public(), "trusted", "laptop");
        let d_dev = device(D_ID, &dk.public(), "pending", "build-box");
        let list = EngineDeviceList {
            devices: vec![a_dev, d_dev.clone()],
            removals: vec![],
        };
        let peers = trust.verify(&list);
        assert_eq!(peers, [A_ID]);
        let nonce = key32(view.approver_nonce.as_deref().ok_or("nonce")?).ok_or("nonce")?;
        let (mut session, create) = start_with(&trust, &ak, &d_dev, NOW, nonce, &view.id)?;
        assert_eq!(create.commitment, view.commitment);
        assert_eq!(create.approval_id, view.id);
        assert!(session.sas().is_none());

        let mut joined_view = view.clone();
        joined_view.approver_nonce = None;
        joined_view.signature = None;
        joined_view.endorsement = None;
        let reveal = session.reveal(&joined_view)?;
        assert_eq!(Some(reveal.nonce), view.approver_nonce);
        assert_eq!(
            session.sas().as_deref(),
            Some(s(&v, &["transcript", "sas"]))
        );
        assert_eq!(
            session.device_fingerprint(),
            s(&v, &["transcript", "fingerprint"])
        );

        let confirm = session.confirm(&trust, &ak, &peers)?;
        assert_eq!(confirm.endorsement, view.endorsement);
        assert_eq!(Some(confirm.signature), view.signature);
        Ok(())
    }

    #[test]
    fn the_approver_refuses_a_server_that_swaps_keys_or_ids() -> TestResult {
        let v = vectors()?;
        let view = engine_view(&v)?;
        let (ak, dk) = (a_keys()?, d_keys()?);
        let trust = TrustState::new(ACCOUNT, A_ID, ak.public())?;
        let d_dev = device(D_ID, &dk.public(), "pending", "build-box");
        let nonce = key32(view.approver_nonce.as_deref().ok_or("nonce")?).ok_or("nonce")?;
        let mut joined_view = view.clone();
        joined_view.approver_nonce = None;

        let mut swapped = joined_view.clone();
        swapped.device_signing_key = b64(&[9; 32]);
        let (mut session, _) = start_with(&trust, &ak, &d_dev, NOW, nonce, &view.id)?;
        assert!(matches!(
            session.reveal(&swapped),
            Err(crate::NodeError::ApprovalMismatch(_))
        ));

        let mut moved = joined_view.clone();
        moved.created_at += 1;
        let (mut session, _) = start_with(&trust, &ak, &d_dev, NOW, nonce, &view.id)?;
        assert!(session.reveal(&moved).is_err());

        let (session, _) = start_with(&trust, &ak, &d_dev, NOW, nonce, &view.id)?;
        assert!(
            session.confirm(&trust, &ak, &[]).is_err(),
            "no digits shown yet"
        );

        // A device this device already trusts cannot be approved again.
        assert!(
            ApproverSession::start(
                &trust,
                &ak,
                &device(A_ID, &ak.public(), "trusted", "x"),
                NOW
            )
            .is_err()
        );
        Ok(())
    }

    /// The new-device side against the engine transcript: Compute checks the engine approver's
    /// reveal, digits, v3 signature and format-3 endorsement, then pins the approver.
    #[test]
    fn compute_as_new_device_verifies_the_engine_approver() -> TestResult {
        let v = vectors()?;
        let view = engine_view(&v)?;
        let dk = d_keys()?;
        let mut trust = TrustState::new(ACCOUNT, D_ID, dk.public())?;
        let device_nonce = key32(view.device_nonce.as_deref().ok_or("nonce")?).ok_or("nonce")?;
        let mut fresh_view = view.clone();
        fresh_view.device_nonce = None;
        fresh_view.approver_nonce = None;
        fresh_view.signature = None;
        fresh_view.endorsement = None;
        let descriptor = Descriptor::new("build-box", "linux", "compute");
        let (joined, nonce) = join_with(
            &trust,
            &dk.public(),
            &fresh_view,
            NOW,
            Some(descriptor),
            device_nonce,
        )?;
        assert_eq!(Some(nonce.nonce), view.device_nonce);
        assert_eq!(joined.sas(&view)?, s(&v, &["transcript", "sas"]));

        let typed = s(&v, &["transcript", "sas"]).to_owned();
        let code = joined.finish(&mut trust, &view, Some(&typed), NOW + 30)?;
        assert_eq!(code, typed);
        assert_eq!(trust.pinned(A_ID), Some(a_keys()?.public()));
        assert!(!trust.may_approve(A_ID));
        Ok(())
    }

    #[test]
    fn the_new_device_refuses_forged_or_mismatched_approvals() -> TestResult {
        let v = vectors()?;
        let view = engine_view(&v)?;
        let dk = d_keys()?;
        let trust = TrustState::new(ACCOUNT, D_ID, dk.public())?;
        let device_nonce = key32(view.device_nonce.as_deref().ok_or("nonce")?).ok_or("nonce")?;
        let mut fresh_view = view.clone();
        fresh_view.device_nonce = None;
        fresh_view.approver_nonce = None;
        let descriptor = Descriptor::new("build-box", "linux", "compute");
        let join = || {
            join_with(
                &trust,
                &dk.public(),
                &fresh_view,
                NOW,
                Some(descriptor.clone()),
                device_nonce,
            )
            .map(|(j, _)| j)
        };

        // Wrong digits typed.
        let mut t = trust.clone();
        assert!(join()?.finish(&mut t, &view, Some("000000"), NOW).is_err());
        assert_eq!(t, trust, "a refusal changes nothing");

        // A reveal that does not match the commitment.
        let mut bad = view.clone();
        bad.approver_nonce = Some(b64(&[7; 32]));
        assert!(join()?.sas(&bad).is_err());

        // A forged approval signature.
        let mut forged = view.clone();
        let mut sig = unb64(forged.signature.as_deref().ok_or("sig")?).ok_or("sig")?;
        sig[0] ^= 1;
        forged.signature = Some(b64(&sig));
        assert!(
            join()?
                .finish(&mut trust.clone(), &forged, None, NOW)
                .is_err()
        );

        // A swapped or dropped endorsement breaks the v3 signature.
        let mut swapped = view.clone();
        let mut e = unb64(swapped.endorsement.as_deref().ok_or("e")?).ok_or("e")?;
        let last = e.len() - 70;
        e[last] ^= 1;
        swapped.endorsement = Some(b64(&e));
        assert!(
            join()?
                .finish(&mut trust.clone(), &swapped, None, NOW)
                .is_err()
        );
        let mut dropped = view.clone();
        dropped.endorsement = None;
        assert!(
            join()?
                .finish(&mut trust.clone(), &dropped, None, NOW)
                .is_err()
        );

        // A device that described itself differently fails the commitment, which covers the label.
        let other = join_with(
            &trust,
            &dk.public(),
            &fresh_view,
            NOW,
            Some(Descriptor::new("renamed", "linux", "compute")),
            device_nonce,
        )?
        .0;
        assert!(other.sas(&view).is_err());

        // Too old.
        assert!(
            join()?
                .finish(&mut trust.clone(), &view, None, NOW + 601)
                .is_err()
        );
        // Not this device's approval.
        let mut not_mine = fresh_view.clone();
        not_mine.device_id = C_ID.into();
        assert!(join_with(&trust, &dk.public(), &not_mine, NOW, None, device_nonce).is_err());
        Ok(())
    }

    /// A third device that pins the approver verifies the engine-approved device through its
    /// approval chain, and rejects a forged signature, a missing or replaced approver, and a
    /// relabelled device.
    #[test]
    fn chain_verification_rejects_forged_or_removed_approvers() -> TestResult {
        let v = vectors()?;
        let ak = a_keys()?;
        let ck = keys(0x31, 0x32)?;
        let a_dev = device(A_ID, &ak.public(), "trusted", "laptop");
        let c_dev = device(C_ID, &ck.public(), "trusted", "desk");
        let d_dev = approved_device(&v)?;
        let anchored = || -> Result<TrustState, crate::NodeError> {
            let mut t = TrustState::new(ACCOUNT, C_ID, ck.public())?;
            t.pin_approval(A_ID, ak.public(), vec![])?;
            Ok(t)
        };
        let list = |devices: Vec<EngineDevice>| EngineDeviceList {
            devices,
            removals: vec![],
        };

        let mut t = anchored()?;
        let ok = t.verify(&list(vec![a_dev.clone(), c_dev.clone(), d_dev.clone()]));
        assert!(ok.contains(&D_ID.to_owned()));
        assert_eq!(t.parent(D_ID), Some(A_ID));

        let mut forged = d_dev.clone();
        let mut sig = unb64(forged.approval_signature.as_deref().ok_or("sig")?).ok_or("sig")?;
        sig[10] ^= 1;
        forged.approval_signature = Some(b64(&sig));
        let mut t = anchored()?;
        assert!(
            !t.verify(&list(vec![a_dev.clone(), c_dev.clone(), forged]))
                .contains(&D_ID.to_owned())
        );

        // The approver is gone from the list: nothing links D.
        let mut t = anchored()?;
        assert!(
            !t.verify(&list(vec![c_dev.clone(), d_dev.clone()]))
                .contains(&D_ID.to_owned())
        );

        // The server swaps in another approver id.
        let mut other = d_dev.clone();
        other.approved_by = Some(C_ID.into());
        let mut t = anchored()?;
        assert!(
            !t.verify(&list(vec![a_dev.clone(), c_dev.clone(), other]))
                .contains(&D_ID.to_owned())
        );

        // The approver listed with other keys.
        let mut a_swapped = a_dev.clone();
        a_swapped.signing_key = c_dev.signing_key.clone();
        let mut t = anchored()?;
        assert!(
            !t.verify(&list(vec![a_swapped, c_dev.clone(), d_dev.clone()]))
                .contains(&D_ID.to_owned())
        );

        // The v3 message covers the label: a relabelled device does not verify.
        let mut relabelled = d_dev.clone();
        relabelled.name = "evil".into();
        let mut t = anchored()?;
        assert!(
            !t.verify(&list(vec![a_dev.clone(), c_dev.clone(), relabelled]))
                .contains(&D_ID.to_owned())
        );

        // Dropping the endorsement hash makes the v3 signature fail.
        let mut no_hash = d_dev.clone();
        no_hash.approval_endorsement_hash = None;
        let mut t = anchored()?;
        assert!(
            !t.verify(&list(vec![a_dev, c_dev, no_hash]))
                .contains(&D_ID.to_owned())
        );
        Ok(())
    }

    #[test]
    fn a_signed_removal_revokes_and_matches_the_engine_signature() -> TestResult {
        let v = vectors()?;
        let ak = a_keys()?;
        let ck = keys(0x31, 0x32)?;
        let a_dev = device(A_ID, &ak.public(), "trusted", "laptop");
        let d_dev = approved_device(&v)?;
        let a_trust = TrustState::new(ACCOUNT, A_ID, ak.public())?;
        let removal = a_trust.sign_removal(&ak, &d_dev)?;
        assert_eq!(removal.sequence, 1);
        assert_eq!(
            removal.signature,
            s(&v, &["transcript", "removal", "signature"])
        );

        let mut t = TrustState::new(ACCOUNT, C_ID, ck.public())?;
        t.pin_approval(A_ID, ak.public(), vec![])?;
        let list = EngineDeviceList {
            devices: vec![a_dev.clone(), d_dev.clone()],
            removals: vec![DeviceRemoval {
                device_id: D_ID.into(),
                signing_key: d_dev.signing_key.clone(),
                agreement_key: d_dev.agreement_key.clone(),
                removed_by: A_ID.into(),
                sequence: removal.sequence,
                signature: removal.signature.clone(),
            }],
        };
        assert!(!t.verify(&list).contains(&D_ID.to_owned()));
        assert!(t.is_revoked(D_ID));
        assert_eq!(t.removal_sequence(), 1);
        assert!(!t.may_approve(D_ID));
        Ok(())
    }

    #[test]
    fn removals_resolve_the_same_in_any_order() {
        let revoked_by = |n: usize, edges: &[(usize, usize)]| -> Vec<usize> {
            let (revoked, _) = removal_fixpoint(n, edges);
            (0..n).filter(|&v| revoked[v]).collect()
        };
        let edges = [(0, 1), (1, 2), (2, 1), (3, 4), (4, 5), (5, 3), (1, 6)];
        let expected = revoked_by(7, &edges);
        assert_eq!(expected, [1, 3, 4, 5]);
        let mut shuffled = edges.to_vec();
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        for _ in 0..200 {
            for i in (1..shuffled.len()).rev() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                shuffled.swap(i, (seed % (i as u64 + 1)) as usize);
            }
            assert_eq!(revoked_by(7, &shuffled), expected);
        }
        assert_eq!(revoked_by(4, &[(0, 1), (1, 2), (2, 3), (3, 1)]), [1, 3]);
    }

    #[test]
    fn the_trust_file_round_trips_and_ignores_another_sign_in() -> TestResult {
        let dir = std::env::temp_dir().join(format!("orbyn-trust-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        let store = FileTrustStore::in_config_dir(&dir);
        let (ak, dk) = (a_keys()?, d_keys()?);
        let mut trust = TrustState::new(ACCOUNT, D_ID, dk.public())?;
        trust.pin_approval(
            A_ID,
            ak.public(),
            vec![(C_ID.into(), keys(0x31, 0x32)?.public(), Some(A_ID.into()))],
        )?;
        store.save(&trust)?;
        assert_eq!(store.load_or_new(ACCOUNT, D_ID, dk.public())?, trust);
        let other = store.load_or_new(ACCOUNT, C_ID, keys(0x31, 0x32)?.public())?;
        assert!(other.pinned(A_ID).is_none());
        store.clear()?;
        assert!(
            store
                .load_or_new(ACCOUNT, D_ID, dk.public())?
                .pinned(A_ID)
                .is_none()
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    #[test]
    fn ids_must_be_uuids_and_secrets_stay_out_of_debug() -> TestResult {
        assert!(uuid_bytes("0b6f6e2e-7d1a-4c3b-9a8e-1f2d3c4b5a69").is_ok());
        for bad in [
            "",
            "../x",
            "0b6f6e2e7d1a4c3b9a8e1f2d3c4b5a69----",
            "éééééééé-7d1a-4c3b-9a8e-1f2d3c",
        ] {
            assert!(uuid_bytes(bad).is_err(), "{bad}");
        }
        let (ak, dk) = (a_keys()?, d_keys()?);
        let trust = TrustState::new(ACCOUNT, A_ID, ak.public())?;
        let (session, _) = start_with(
            &trust,
            &ak,
            &device(D_ID, &dk.public(), "pending", "build-box"),
            NOW,
            [0xAB; 32],
            "0b6f6e2e-7d1a-4c3b-9a8e-1f2d3c4b5a69",
        )?;
        let shown = format!("{session:?}");
        assert!(!shown.contains("171") && !shown.to_lowercase().contains("nonce"));
        Ok(())
    }
}
