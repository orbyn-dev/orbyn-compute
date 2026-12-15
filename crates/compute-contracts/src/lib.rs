//! Pure wire DTOs shared across `orbyn-compute` crates and TypeScript UIs.
//!
//! `cargo test -p compute-contracts` regenerates the TypeScript bindings in
//! `bindings/`; commit the bindings in the same change as any contract update.

mod cas;
mod ipc;
mod jobs;
mod mcp;
mod policy;
mod protocol;

pub use cas::*;
pub use ipc::*;
pub use jobs::*;
pub use mcp::*;
pub use policy::*;
pub use protocol::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_role_defaults_to_client() {
        assert_eq!(DeviceRole::default(), DeviceRole::Client);
        let role: DeviceRole = serde_json::from_str(r#""client""#).expect("deserialize");
        assert_eq!(role, DeviceRole::Client);
    }

    #[test]
    fn wire_structs_accept_empty_and_unknown_fields() {
        let ceiling: NodeCeiling =
            serde_json::from_str(r#"{"future_field": true}"#).expect("forward-compat ceiling");
        assert_eq!(ceiling.schema_version, 1);
        assert_eq!(ceiling.max_sandbox, SandboxKind::Container);

        let budget: NodeBudget =
            serde_json::from_str(r#"{"unknown": 42}"#).expect("forward-compat budget");
        assert!(!budget.sharing_enabled);
        assert_eq!(budget.sandbox, SandboxKind::Container);

        let job: JobSpec = serde_json::from_str(r#"{"extra": "ignored"}"#).expect("job");
        assert_eq!(job.kind, JobKind::Single);
        assert_eq!(job.priority, JobPriority::Batch);
        assert_eq!(job.retry_policy, RetryPolicy::Idempotent);
        assert_eq!(job.failure_policy, FailurePolicy::FailFast);
        assert_eq!(job.queue_timeout_secs, 60);

        let error: ApiError = serde_json::from_str("{}").expect("api error");
        assert_eq!(error, ApiError::default());
    }

    #[test]
    fn enums_use_snake_case() {
        assert_eq!(
            serde_json::to_string(&PolitenessMode::IdleOnly).expect("serialize"),
            r#""idle_only""#
        );
        let parsed: PolitenessMode =
            serde_json::from_str(r#""idle_only""#).expect("parse snake_case");
        assert_eq!(parsed, PolitenessMode::IdleOnly);

        assert_eq!(
            serde_json::to_string(&ShardState::UnknownOutcome).expect("serialize"),
            r#""unknown_outcome""#
        );
        assert_eq!(
            serde_json::to_string(&RetryPolicy::AtMostOnce).expect("serialize"),
            r#""at_most_once""#
        );
        assert_eq!(
            serde_json::to_string(&FailurePolicy::ContinueOnError).expect("serialize"),
            r#""continue_on_error""#
        );
    }

    #[test]
    fn sandbox_ordering_forbids_widening_container_to_process() {
        assert!(SandboxKind::Container.is_permitted_by(SandboxKind::Container));
        assert!(SandboxKind::Container.is_permitted_by(SandboxKind::Process));
        assert!(SandboxKind::Process.is_permitted_by(SandboxKind::Process));
        assert!(!SandboxKind::Process.is_permitted_by(SandboxKind::Container));
    }

    #[test]
    fn ts_optional_fields_omit_none_instead_of_serializing_null() {
        let constraints = ShardConstraints::default();
        let constraints_val = serde_json::to_value(&constraints).expect("serialize");
        let obj = constraints_val.as_object().expect("object");
        for key in ["os", "arch", "pinned_node_id", "timeout_secs"] {
            assert!(!obj.contains_key(key), "key `{key}` should be omitted");
        }
        assert_eq!(
            serde_json::from_value::<ShardConstraints>(constraints_val).expect("roundtrip"),
            constraints
        );

        let job = JobSpec::default();
        let job_val = serde_json::to_value(&job).expect("serialize");
        let job_obj = job_val.as_object().expect("object");
        for key in ["manifest_digest", "idempotency_key"] {
            assert!(!job_obj.contains_key(key), "key `{key}` should be omitted");
        }
        assert_eq!(
            serde_json::from_value::<JobSpec>(job_val).expect("roundtrip"),
            job
        );

        let handle = McpTaskHandle::default();
        let handle_val = serde_json::to_value(&handle).expect("serialize");
        let handle_obj = handle_val.as_object().expect("object");
        for key in [
            "status_message",
            "ttl_ms",
            "poll_interval_ms",
            "artifacts_manifest",
        ] {
            assert!(
                !handle_obj.contains_key(key),
                "key `{key}` should be omitted"
            );
        }
        assert_eq!(
            serde_json::from_value::<McpTaskHandle>(handle_val).expect("roundtrip"),
            handle
        );

        let err = ApiError::new("no_capable_node", "none");
        let err_val = serde_json::to_value(&err).expect("serialize");
        assert!(!err_val.as_object().expect("object").contains_key("details"));
        assert_eq!(
            serde_json::from_value::<ApiError>(err_val).expect("roundtrip"),
            err
        );
    }

    #[test]
    fn protocol_and_ipc_messages_round_trip_and_redact_secrets() {
        let client_msg = NodeClientMessage::Authenticate {
            proof: NodeConnectProof {
                account_id: "acct-1".into(),
                device_id: "dev-1".into(),
                device_name: Some("linux-srv".into()),
                nonce_b64: "bm9uY2U".into(),
                signed_at_unix: 1_700_000_000,
                signature_b64: "c2ln".into(),
                bearer_token: Some("super-secret-bearer-token".into()),
                scoped_cert: None,
                role: DeviceRole::Node,
                capabilities: NodeCapabilities::default(),
                active_budget: NodeBudget::default(),
                active_leases: vec![ActiveLeaseRef {
                    job_id: "job-1".into(),
                    shard_id: "s1".into(),
                    lease_id: 42,
                }],
            },
        };
        let debug_str = format!("{client_msg:?}");
        assert!(!debug_str.contains("super-secret-bearer-token"));
        assert!(debug_str.contains("[redacted]"));

        let json = serde_json::to_string(&client_msg).expect("serialize client msg");
        let parsed: NodeClientMessage = serde_json::from_str(&json).expect("roundtrip client msg");
        assert_eq!(parsed, client_msg);

        let server_msg = NodeServerMessage::LeaseAssign {
            lease: Box::new(LeaseGrant {
                lease_id: 7,
                job_id: "job-1".into(),
                shard_id: "s1".into(),
                device_id: "dev-1".into(),
                attempt: 1,
                ttl_secs: 30,
                issued_at_unix_ms: 1000,
                expires_at_unix_ms: 31_000,
            }),
            job: Box::new(JobSpec::default()),
            shard: Box::new(ShardSpec::default()),
            wrapped_key: Box::new(WrappedKeyEnvelope {
                device_id: "dev-1".into(),
                ephemeral_public: "ZXBo".into(),
                ciphertext: "Y3Q".into(),
                sender_signing_key: "c2s".into(),
                signature: "c2ln".into(),
            }),
            sealed_manifest_b64: "bWFuaWZlc3Q".into(),
            manifest: None,
            parent_outputs: Vec::new(),
        };
        let server_json = serde_json::to_string(&server_msg).expect("serialize server msg");
        let parsed_server: NodeServerMessage =
            serde_json::from_str(&server_json).expect("roundtrip server msg");
        assert_eq!(parsed_server, server_msg);

        let submit = SubmitJobRequest {
            job: JobSpec::default(),
            wrapped_keys: vec![WrappedKeyEnvelope::default()],
            sealed_manifest: "bWFuaWZlc3Q".into(),
            manifest: None,
        };
        let submit_json = serde_json::to_string(&submit).expect("serialize submit");
        let parsed_submit: SubmitJobRequest =
            serde_json::from_str(&submit_json).expect("roundtrip submit");
        assert_eq!(parsed_submit, submit);

        let login_req = LocalIpcRequest::Login {
            engine_url: "https://api.orbyn.dev".into(),
            email: "user@example.com".into(),
            password: "correct-horse-battery-staple".into(),
            device_name: "mac-studio".into(),
        };
        let login_dbg = format!("{login_req:?}");
        assert!(!login_dbg.contains("correct-horse-battery-staple"));
        assert!(login_dbg.contains("[redacted]"));
        let login_json = serde_json::to_string(&login_req).expect("serialize ipc");
        let parsed_ipc: LocalIpcRequest = serde_json::from_str(&login_json).expect("roundtrip ipc");
        assert_eq!(parsed_ipc, login_req);

        let policy_file = NodePolicyFile {
            schema_version: POLICY_SCHEMA_VERSION,
            role: DeviceRole::Both,
            ceiling: NodeCeiling::default(),
            active_budget: NodeBudget::default(),
            sharing_enabled: true,
            data_dir: "/var/lib/orbyn-compute".into(),
            node_name: Some("mac-studio".into()),
            ..NodePolicyFile::default()
        };
        let policy_json = serde_json::to_string(&policy_file).expect("serialize policy");
        let parsed_policy: NodePolicyFile =
            serde_json::from_str(&policy_json).expect("roundtrip policy");
        assert_eq!(parsed_policy, policy_file);
    }

    #[test]
    fn unit2_ts_optional_fields_omit_none_instead_of_serializing_null() {
        let proof_val = serde_json::to_value(NodeConnectProof::default()).expect("proof");
        assert!(
            !proof_val
                .as_object()
                .expect("object")
                .contains_key("bearer_token")
        );

        let shard_view_val = serde_json::to_value(ShardStatusView::default()).expect("shard view");
        let shard_obj = shard_view_val.as_object().expect("object");
        for key in [
            "lease_id",
            "timings",
            "queue_ms",
            "delivery",
            "producer_device_id",
            "first_failure_ms",
            "assigned_device_id",
            "output_digest",
            "exit_code",
            "cache_hit",
            "cached_from_job_id",
            "cached_submitter_device_id",
            "cached_wrapped_keys",
        ] {
            assert!(
                !shard_obj.contains_key(key),
                "key `{key}` should be omitted"
            );
        }
        let roundtrip_default_view: ShardStatusView =
            serde_json::from_value(shard_view_val).expect("roundtrip default shard view");
        assert_eq!(roundtrip_default_view, ShardStatusView::default());
        let hit_view = ShardStatusView {
            cache_hit: true,
            ..ShardStatusView::default()
        };
        let hit_view_val = serde_json::to_value(&hit_view).expect("serialize hit view");
        assert_eq!(
            hit_view_val.get("cache_hit"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            serde_json::from_value::<ShardStatusView>(hit_view_val).expect("roundtrip hit view"),
            hit_view
        );

        let shard_spec_val = serde_json::to_value(ShardSpec::default()).expect("shard spec");
        let shard_spec_obj = shard_spec_val.as_object().expect("object");
        for key in ["use_action_cache", "action_key_hash"] {
            assert!(
                !shard_spec_obj.contains_key(key),
                "key `{key}` should be omitted"
            );
        }
        let roundtrip_default_spec: ShardSpec =
            serde_json::from_value(shard_spec_val).expect("roundtrip default shard spec");
        assert_eq!(roundtrip_default_spec, ShardSpec::default());
        let cached_spec = ShardSpec {
            use_action_cache: true,
            action_key_hash: "abc123".into(),
            ..ShardSpec::default()
        };
        let cached_spec_val = serde_json::to_value(&cached_spec).expect("serialize cached spec");
        assert_eq!(
            cached_spec_val.get("use_action_cache"),
            Some(&serde_json::json!(true))
        );
        assert_eq!(
            cached_spec_val.get("action_key_hash"),
            Some(&serde_json::json!("abc123"))
        );
        assert_eq!(
            serde_json::from_value::<ShardSpec>(cached_spec_val).expect("roundtrip cached spec"),
            cached_spec
        );

        let output_ref_val = serde_json::to_value(ShardOutputRef::default()).expect("output ref");
        let output_ref_obj = output_ref_val.as_object().expect("object");
        for key in [
            "source_job_id",
            "source_submitter_device_id",
            "source_wrapped_key",
        ] {
            assert!(
                !output_ref_obj.contains_key(key),
                "key `{key}` should be omitted"
            );
        }

        let job_summary_val = serde_json::to_value(JobSummaryView::default()).expect("job summary");
        assert!(
            !job_summary_val
                .as_object()
                .expect("object")
                .contains_key("completed_at")
        );

        let job_status_val =
            serde_json::to_value(JobStatusResponse::default()).expect("job status");
        let job_obj = job_status_val.as_object().expect("object");
        for key in ["manifest_digest", "completed_at"] {
            assert!(!job_obj.contains_key(key), "key `{key}` should be omitted");
        }

        let logs_val = serde_json::to_value(LogsPageResponse::default()).expect("logs");
        assert!(
            !logs_val
                .as_object()
                .expect("object")
                .contains_key("next_cursor")
        );

        let auth_val = serde_json::to_value(AuthStatusView::default()).expect("auth");
        let auth_obj = auth_val.as_object().expect("object");
        for key in [
            "account_id",
            "device_id",
            "device_name",
            "engine_url",
            "hub_url",
        ] {
            assert!(!auth_obj.contains_key(key), "key `{key}` should be omitted");
        }

        let completed_val = serde_json::to_value(NodeClientMessage::ShardCompleted {
            timings: None,
            job_id: "j".into(),
            shard_id: "s".into(),
            lease_id: 1,
            output_digest: None,
            duration_ms: 10,
        })
        .expect("completed");
        assert!(
            !completed_val
                .as_object()
                .expect("object")
                .contains_key("output_digest")
        );

        let failed_val = serde_json::to_value(NodeClientMessage::ShardFailed {
            timings: None,
            job_id: "j".into(),
            shard_id: "s".into(),
            lease_id: 1,
            failure_kind: ShardFailureKind::OomKilled,
            exit_code: None,
            message: None,
        })
        .expect("failed");
        for legacy in [&completed_val, &failed_val] {
            assert!(legacy.get("timings").is_none());
            let parsed: NodeClientMessage =
                serde_json::from_value(legacy.clone()).expect("legacy worker");
            assert!(matches!(
                parsed,
                NodeClientMessage::ShardCompleted { timings: None, .. }
                    | NodeClientMessage::ShardFailed { timings: None, .. }
            ));
        }
        let failed_obj = failed_val.as_object().expect("object");
        for key in ["exit_code", "message"] {
            assert!(
                !failed_obj.contains_key(key),
                "key `{key}` should be omitted"
            );
        }

        let prune_val = serde_json::to_value(LocalIpcRequest::PruneCache {
            target_free_bytes: None,
        })
        .expect("prune");
        assert!(
            !prune_val
                .as_object()
                .expect("object")
                .contains_key("target_free_bytes")
        );

        let ok_val = serde_json::to_value(LocalIpcResponse::Ok { message: None }).expect("ok");
        assert!(!ok_val.as_object().expect("object").contains_key("message"));
    }

    #[test]
    fn unit6_ts_optional_fields_and_scoped_worker_dtos_round_trip() {
        let caps_val = serde_json::to_value(NodeCapabilities::default()).expect("caps");
        assert!(
            !caps_val
                .as_object()
                .expect("object")
                .contains_key("lan_endpoint")
        );

        let proof_val = serde_json::to_value(NodeConnectProof::default()).expect("proof");
        assert!(
            !proof_val
                .as_object()
                .expect("object")
                .contains_key("scoped_cert")
        );

        let cert = ScopedWorkerCert {
            version: 1,
            account_id: "acct-1".into(),
            worker_device_id: "worker-gpu-1".into(),
            worker_signing_key_b64: "d3Nr".into(),
            worker_agreement_key_b64: "d2Fr".into(),
            issuer_device_id: "dev-trusted".into(),
            issuer_signing_key_b64: "aXNr".into(),
            scopes: vec!["compute:worker".into()],
            issued_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_086_400,
            issuer_signature_b64: "c2ln".into(),
        };
        let req = RegisterScopedWorkerRequest { cert: cert.clone() };
        let req_json = serde_json::to_string(&req).expect("serialize");
        let parsed: RegisterScopedWorkerRequest =
            serde_json::from_str(&req_json).expect("roundtrip");
        assert_eq!(parsed, req);

        let view = ScopedWorkerView {
            worker_device_id: "worker-gpu-1".into(),
            issuer_device_id: "dev-trusted".into(),
            scopes: vec!["compute:worker".into()],
            expires_at: "2026-12-07T00:00:00Z".into(),
            revoked: false,
            cert: Some(cert),
        };
        let view_json = serde_json::to_string(&view).expect("serialize view");
        assert_eq!(
            serde_json::from_str::<ScopedWorkerView>(&view_json).expect("roundtrip view"),
            view
        );
        let default_view_val =
            serde_json::to_value(ScopedWorkerView::default()).expect("default view");
        assert!(
            !default_view_val
                .as_object()
                .expect("object")
                .contains_key("cert")
        );
    }

    #[test]
    fn telemetry_and_node_name_optional_fields_omit_none_and_round_trip() {
        let caps_val = serde_json::to_value(NodeCapabilities::default()).expect("caps");
        let caps_obj = caps_val.as_object().expect("object");
        for key in [
            "cpu_usage_percent",
            "memory_used_bytes",
            "gpu_usage_percent",
            "vram_used_bytes",
            "active_lease_count",
        ] {
            assert!(!caps_obj.contains_key(key), "key `{key}` should be omitted");
        }

        let live_caps = NodeCapabilities {
            cpu_usage_percent: Some(42),
            memory_used_bytes: Some(8 * 1024 * 1024 * 1024),
            gpu_usage_percent: Some(75),
            vram_used_bytes: Some(4 * 1024 * 1024 * 1024),
            active_lease_count: Some(2),
            ..NodeCapabilities::default()
        };
        let caps_json = serde_json::to_string(&live_caps).expect("serialize live caps");
        assert_eq!(
            serde_json::from_str::<NodeCapabilities>(&caps_json).expect("roundtrip live caps"),
            live_caps
        );

        let daemon_val = serde_json::to_value(DaemonStatusView::default()).expect("daemon");
        assert!(
            !daemon_val
                .as_object()
                .expect("object")
                .contains_key("node_name")
        );

        let rename_req = LocalIpcRequest::SetNodeName {
            name: "studio-m4".into(),
        };
        let rename_json = serde_json::to_string(&rename_req).expect("serialize rename");
        assert_eq!(
            serde_json::from_str::<LocalIpcRequest>(&rename_json).expect("roundtrip rename"),
            rename_req
        );

        let hb_default = NodeClientMessage::Heartbeat {
            capabilities: NodeCapabilities::default(),
            active_budget: NodeBudget::default(),
            active_leases: Vec::new(),
            device_name: None,
        };
        let hb_val = serde_json::to_value(&hb_default).expect("hb default");
        assert!(
            !hb_val
                .as_object()
                .expect("object")
                .contains_key("device_name")
        );
    }

    #[test]
    fn unit7_queue_priority_and_concurrency_cap_serde_compat() {
        let ceiling: NodeCeiling = serde_json::from_str("{}").expect("empty ceiling");
        assert_eq!(ceiling.max_concurrent_leases, DEFAULT_MAX_CONCURRENT_LEASES);

        let budget: NodeBudget = serde_json::from_str("{}").expect("empty budget");
        assert_eq!(budget.max_concurrent_leases, DEFAULT_MAX_CONCURRENT_LEASES);

        assert_eq!(JobPriority::Background.rank(), 0);
        assert_eq!(JobPriority::Batch.rank(), 1);
        assert_eq!(JobPriority::Interactive.rank(), 2);
        assert!(JobPriority::Interactive > JobPriority::Batch);
        assert!(JobPriority::Batch > JobPriority::Background);

        let normal_alias: JobPriority = serde_json::from_str(r#""normal""#).expect("normal alias");
        assert_eq!(normal_alias, JobPriority::Batch);
        let urgent_alias: JobPriority = serde_json::from_str(r#""urgent""#).expect("urgent alias");
        assert_eq!(urgent_alias, JobPriority::Interactive);

        let queue_status: QueueStatusResponse =
            serde_json::from_str("{}").expect("default queue status");
        assert_eq!(queue_status, QueueStatusResponse::default());

        let prio_req = UpdateJobPriorityRequest {
            priority: JobPriority::Interactive,
        };
        let prio_json = serde_json::to_string(&prio_req).expect("serialize");
        assert_eq!(
            serde_json::from_str::<UpdateJobPriorityRequest>(&prio_json).expect("roundtrip"),
            prio_req
        );

        let remote_val =
            serde_json::to_value(RemoteBudgetUpdateRequest::default()).expect("remote val");
        assert!(
            !remote_val
                .as_object()
                .expect("object")
                .contains_key("max_concurrent_leases")
        );
    }

    #[test]
    fn unit10_quiet_hours_telemetry_and_wol_serde_compat() {
        // Legacy JSON missing all Unit 10 fields deserializes cleanly with defaults.
        let policy: NodePolicyFile =
            serde_json::from_str(r#"{"role":"both","sharing_enabled":true}"#)
                .expect("backwards-compat policy");
        assert!(!policy.quiet_hours.enabled);
        assert_eq!(policy.quiet_hours.start_hour, 22);
        assert_eq!(policy.quiet_hours.end_hour, 7);
        assert_eq!(policy.wol_mac_address, None);

        let caps: NodeCapabilities =
            serde_json::from_str(r#"{"os":"linux"}"#).expect("backwards-compat caps");
        assert!(!caps.in_quiet_hours);
        assert_eq!(caps.wol_mac_address, None);

        let daemon: DaemonStatusView =
            serde_json::from_str("{}").expect("backwards-compat daemon view");
        assert!(daemon.telemetry_history.is_empty());

        // Roundtrip new IPC & Hub WS variants.
        let quiet_req = LocalIpcRequest::SetQuietHours(QuietHoursPolicy {
            enabled: true,
            start_hour: 23,
            end_hour: 6,
        });
        let quiet_json = serde_json::to_string(&quiet_req).expect("serialize quiet req");
        assert_eq!(
            serde_json::from_str::<LocalIpcRequest>(&quiet_json).expect("roundtrip quiet req"),
            quiet_req
        );

        let wol_req = LocalIpcRequest::SetWolMac {
            mac_address: Some("AA:BB:CC:DD:EE:FF".into()),
        };
        let wol_json = serde_json::to_string(&wol_req).expect("serialize wol req");
        assert_eq!(
            serde_json::from_str::<LocalIpcRequest>(&wol_json).expect("roundtrip wol req"),
            wol_req
        );

        let wake_msg = NodeServerMessage::WakeLanPeer {
            target_device_id: "dev-2".into(),
            mac_address: "AA:BB:CC:DD:EE:11".into(),
        };
        let wake_json = serde_json::to_string(&wake_msg).expect("serialize wake msg");
        assert_eq!(
            serde_json::from_str::<NodeServerMessage>(&wake_json).expect("roundtrip wake msg"),
            wake_msg
        );
    }

    #[test]
    fn unit11_shell_contracts_serde_compat() {
        let ceiling: NodeCeiling = serde_json::from_str("{}").expect("default ceiling");
        assert!(!ceiling.allow_shell);
        let caps: NodeCapabilities = serde_json::from_str("{}").expect("default caps");
        assert!(!caps.allow_shell);

        let client_open = ClientShellMessage::Open {
            client_ephemeral_x25519_pub_b64: "pub".into(),
            image: Some("alpine:3.20".into()),
            signed_at_unix: 1_700_000_000,
            client_signature_b64: "sig".into(),
        };
        let open_json = serde_json::to_string(&client_open).expect("ser client open");
        assert_eq!(
            serde_json::from_str::<ClientShellMessage>(&open_json).expect("de client open"),
            client_open
        );

        let hub_ready = HubShellMessage::Ready {
            session_id: "sh-1".into(),
            node_ephemeral_x25519_pub_b64: "npub".into(),
            sandbox: SandboxKind::Container,
            node_signature_b64: "nsig".into(),
        };
        let ready_json = serde_json::to_string(&hub_ready).expect("ser hub ready");
        assert_eq!(
            serde_json::from_str::<HubShellMessage>(&ready_json).expect("de hub ready"),
            hub_ready
        );

        let node_open = NodeServerMessage::ShellOpen {
            session_id: "sh-1".into(),
            account_id: "acct-1".into(),
            requester_device_id: "dev-1".into(),
            client_ephemeral_x25519_pub_b64: "cpub".into(),
            image: None,
            signed_at_unix: 1_700_000_000,
            client_signature_b64: "csig".into(),
        };
        let node_open_json = serde_json::to_string(&node_open).expect("ser node open");
        assert_eq!(
            serde_json::from_str::<NodeServerMessage>(&node_open_json).expect("de node open"),
            node_open
        );

        let node_closed = NodeClientMessage::ShellClosed {
            session_id: "sh-1".into(),
            exit_code: Some(0),
            reason: None,
        };
        let node_closed_json = serde_json::to_string(&node_closed).expect("ser node closed");
        assert_eq!(
            serde_json::from_str::<NodeClientMessage>(&node_closed_json).expect("de node closed"),
            node_closed
        );
    }

    #[test]
    fn sync_stats_optional_fields_omit_none_and_round_trip() {
        let empty = SyncStats::default();
        let empty_val = serde_json::to_value(&empty).expect("serialize empty sync stats");
        let empty_obj = empty_val.as_object().expect("object");
        for key in ["job_id", "shard_id", "submit", "materialize"] {
            assert!(
                !empty_obj.contains_key(key),
                "key `{key}` should be omitted"
            );
        }
        assert_eq!(
            serde_json::from_value::<SyncStats>(empty_val).expect("roundtrip empty"),
            empty
        );

        let full = SyncStats {
            job_id: Some("job_123".into()),
            shard_id: Some("shard-0".into()),
            submit: Some(SubmitSyncStats {
                files_scanned: 10,
                bytes_scanned: 4096,
                manifest_bytes: 512,
                chunks_total: 4,
                chunks_missing: 1,
                chunks_skipped: 3,
                bytes_uploaded: 1088,
                trees_total: 2,
                trees_uploaded: 1,
                request_bytes: 950,
                scan_ms: 2,
                hash_ms: 3,
                seal_ms: 1,
                upload_ms: 14,
                total_ms: 21,
            }),
            materialize: Some(MaterializeSyncStats {
                chunks_needed: 4,
                chunks_local_hit: 2,
                chunks_lan_hit: 1,
                chunks_hub_fetched: 1,
                trees_needed: 2,
                trees_local_hit: 1,
                trees_lan_hit: 0,
                trees_hub_fetched: 1,
                bytes_fetched_lan: 1080,
                bytes_fetched_hub: 1088,
                fetch_ms: 9,
                verify_decrypt_ms: 2,
                write_ms: 3,
                materialize_ms: 15,
            }),
            snapshot: None,
        };
        let full_json = serde_json::to_string(&full).expect("serialize full sync stats");
        assert_eq!(
            serde_json::from_str::<SyncStats>(&full_json).expect("roundtrip full"),
            full
        );

        let handle_val = serde_json::to_value(McpTaskHandle::default()).expect("handle");
        assert!(
            !handle_val
                .as_object()
                .expect("object")
                .contains_key("sync_stats")
        );
    }

    #[test]
    fn phase1a_tree_and_manifest_version_compat_round_trip() {
        // Legacy NodeCapabilities with empty supported_manifest_versions only supports v1.
        let legacy_caps = NodeCapabilities::default();
        assert!(legacy_caps.supports_manifest_version(MANIFEST_VERSION_V1));
        assert!(!legacy_caps.supports_manifest_version(MANIFEST_VERSION_V2));
        let caps_val = serde_json::to_value(&legacy_caps).expect("caps");
        assert!(
            !caps_val
                .as_object()
                .expect("object")
                .contains_key("supported_manifest_versions")
        );

        let v2_caps = NodeCapabilities {
            supported_manifest_versions: vec![MANIFEST_VERSION_V1, MANIFEST_VERSION_V2],
            ..NodeCapabilities::default()
        };
        assert!(v2_caps.supports_manifest_version(MANIFEST_VERSION_V1));
        assert!(v2_caps.supports_manifest_version(MANIFEST_VERSION_V2));

        // Default JobSpec omits manifest_version and defaults to v1.
        let default_job = JobSpec::default();
        assert_eq!(
            default_job.effective_manifest_version(),
            MANIFEST_VERSION_V1
        );
        let job_val = serde_json::to_value(&default_job).expect("job");
        assert!(
            !job_val
                .as_object()
                .expect("object")
                .contains_key("manifest_version")
        );

        // v2 SubmitJobRequest omits empty sealed_manifest and carries ManifestRef.
        let v2_req = SubmitJobRequest {
            job: JobSpec {
                manifest_version: MANIFEST_VERSION_V2,
                ..JobSpec::default()
            },
            wrapped_keys: vec![WrappedKeyEnvelope::default()],
            sealed_manifest: String::new(),
            manifest: Some(ManifestRef {
                version: MANIFEST_VERSION_V2,
                root_tree: CasDigest {
                    blake3_hex: "a".repeat(64),
                    size_bytes: 128,
                },
                sealed_root_cap: None,
            }),
        };
        let v2_val = serde_json::to_value(&v2_req).expect("serialize v2 submit");
        let v2_obj = v2_val.as_object().expect("object");
        assert!(!v2_obj.contains_key("sealed_manifest"));
        assert!(v2_obj.contains_key("manifest"));
        assert!(
            !v2_obj["manifest"]
                .as_object()
                .expect("m")
                .contains_key("sealed_root_cap")
        );
        assert_eq!(
            serde_json::from_value::<SubmitJobRequest>(v2_val).expect("roundtrip v2 submit"),
            v2_req
        );

        let v3_req = SubmitJobRequest {
            job: JobSpec {
                manifest_version: MANIFEST_VERSION_V3,
                ..JobSpec::default()
            },
            wrapped_keys: vec![WrappedKeyEnvelope::default()],
            sealed_manifest: String::new(),
            manifest: Some(ManifestRef {
                version: MANIFEST_VERSION_V3,
                root_tree: CasDigest {
                    blake3_hex: "e".repeat(64),
                    size_bytes: 256,
                },
                sealed_root_cap: Some("sealed-cap-b64".into()),
            }),
        };
        let v3_val = serde_json::to_value(&v3_req).expect("serialize v3 submit");
        assert_eq!(
            serde_json::from_value::<SubmitJobRequest>(v3_val).expect("roundtrip v3 submit"),
            v3_req
        );

        let v3_caps = NodeCapabilities {
            supported_manifest_versions: vec![
                MANIFEST_VERSION_V1,
                MANIFEST_VERSION_V2,
                MANIFEST_VERSION_V3,
            ],
            ..NodeCapabilities::default()
        };
        assert!(v3_caps.supports_manifest_version(MANIFEST_VERSION_V3));

        let tree = TreeObject {
            schema_version: MANIFEST_VERSION_V2,
            entries: vec![
                TreeEntry {
                    name: "Cargo.toml".into(),
                    kind: TreeEntryKind::File,
                    executable: false,
                    size: 10,
                    file_blake3_hex: Some("b".repeat(64)),
                    chunks: vec![CasDigest {
                        blake3_hex: "c".repeat(64),
                        size_bytes: 10,
                    }],
                    tree: None,
                },
                TreeEntry {
                    name: "src".into(),
                    kind: TreeEntryKind::Dir,
                    executable: false,
                    size: 42,
                    file_blake3_hex: None,
                    chunks: Vec::new(),
                    tree: Some(CasDigest {
                        blake3_hex: "d".repeat(64),
                        size_bytes: 80,
                    }),
                },
            ],
        };
        let tree_json = serde_json::to_string(&tree).expect("ser tree");
        assert_eq!(
            serde_json::from_str::<TreeObject>(&tree_json).expect("de tree"),
            tree
        );
    }

    #[test]
    fn cache_tier_stats_serde_compat_and_omits_none() {
        let legacy: NodeCapabilities =
            serde_json::from_str(r#"{"os":"linux","arch":"x86_64"}"#).expect("legacy caps");
        assert_eq!(legacy.cache_tier_stats, None);

        let val = serde_json::to_value(&legacy).expect("serialize caps");
        assert!(
            !val.as_object()
                .expect("object")
                .contains_key("cache_tier_stats"),
            "cache_tier_stats: None must be omitted on wire"
        );

        let mut with_stats = legacy;
        with_stats.cache_tier_stats = Some(CacheTierStats {
            local_hits: 10,
            lan_hits: 3,
            hub_fetches: 2,
            lan_failures: 1,
            lan_circuit_opens: 0,
            bytes_local: 1024,
            bytes_lan: 512,
            bytes_hub: 256,
        });
        let encoded = serde_json::to_string(&with_stats).expect("ser with stats");
        assert_eq!(
            serde_json::from_str::<NodeCapabilities>(&encoded).expect("de with stats"),
            with_stats
        );
    }

    #[test]
    fn phase5_affected_tests_and_bisect_serde_compat() {
        let aff = AffectedTestsResult {
            base_ref: "origin/main".into(),
            changed_files: vec!["crates/compute-core/src/lib.rs".into()],
            affected_targets: vec![AffectedTarget {
                runner: "cargo".into(),
                target: "compute-core".into(),
                manifest_path: Some("crates/compute-core/Cargo.toml".into()),
                command: vec![
                    "cargo".into(),
                    "test".into(),
                    "--manifest-path".into(),
                    "crates/compute-core/Cargo.toml".into(),
                ],
                features: vec!["full".into()],
                ..AffectedTarget::default()
            }],
            fallback_full_suite: false,
            job_id: None,
            status: "dry_run".into(),
        };
        let aff_val = serde_json::to_value(&aff).expect("ser affected");
        assert!(
            !aff_val.as_object().expect("obj").contains_key("job_id"),
            "job_id: None must be omitted"
        );
        assert_eq!(
            serde_json::from_value::<AffectedTestsResult>(aff_val).expect("de affected"),
            aff
        );

        let bis = BisectResult {
            bisect_id: "bisect_1".into(),
            commits_total: 16,
            rounds: 2,
            status: "found".into(),
            first_bad_commit: Some(BisectFirstBad {
                sha: "a".repeat(40),
                subject: Some("break parser".into()),
            }),
            tested: vec![BisectTestedCommit {
                sha: "a".repeat(40),
                outcome: BisectCommitOutcome::Bad,
                exit_code: Some(1),
                job_id: Some("job_1".into()),
                attempts: 2,
            }],
            remaining_suspects: Vec::new(),
            reason: None,
            suggested_revert_cmd: Some(format!("git revert --no-edit {}", "a".repeat(40))),
        };
        let bis_val = serde_json::to_value(&bis).expect("ser bisect");
        assert!(
            !bis_val.as_object().expect("obj").contains_key("reason"),
            "reason: None must be omitted"
        );
        assert_eq!(
            serde_json::from_value::<BisectResult>(bis_val).expect("de bisect"),
            bis
        );
    }

    #[test]
    fn phase4_snapshot_lineage_serde_compat_and_omits_none() {
        let empty = SyncStats::default();
        let val = serde_json::to_value(&empty).expect("ser empty sync stats");
        assert!(
            !val.as_object().expect("obj").contains_key("snapshot"),
            "snapshot: None must be omitted on wire"
        );

        let with_snap = SyncStats {
            job_id: Some("job_1".into()),
            snapshot: Some(SnapshotLineage {
                snapshot_id: "snap_9d1e04".into(),
                parent_snapshot_id: Some("snap_8a4f2c".into()),
                git_commit_sha: Some("a".repeat(40)),
                changed_files: 14,
                bytes_transferred: 18_400_000,
                bytes_saved: 1_420_000_000,
                created_at_unix: 1_750_000_000,
            }),
            ..SyncStats::default()
        };
        let encoded = serde_json::to_string(&with_snap).expect("ser snapshot");
        assert_eq!(
            serde_json::from_str::<SyncStats>(&encoded).expect("de snapshot"),
            with_snap
        );
    }

    #[test]
    fn phase6_telemetry_summary_serde_compat() {
        let summary = TelemetrySummary {
            generated_at: "2026-12-07T14:30:00Z".into(),
            window_secs: 300,
            queue_depth: 3,
            oldest_queued_secs: 42,
            queue_wait_p95_ms: 42_000,
            active_leases: 2,
            nodes: vec![TelemetryNodeSummary {
                node_id: "node-1".into(),
                display_name: "mac-studio".into(),
                status: NodeStatus::Ready,
                cpu_pct: 24.0,
                ram_pct: 50.0,
                disk_free_gb: 120.5,
                disk_free_pct: 80.0,
                cache_hit_rate_local: 0.75,
                cache_hit_rate_lan: 0.2,
                cache_hit_rate_hub: 0.05,
            }],
            cache_tiers: TelemetryCacheTiers {
                local_hits: 75,
                lan_hits: 20,
                hub_fetches: 5,
                misses: 5,
                errors: 1,
                lan_circuit_open_count: 1,
                bytes_local: 1_000_000,
                bytes_lan: 200_000,
                bytes_hub: 50_000,
            },
            recent_failures: vec![TelemetryFailureItem {
                job_id: "job-fail-1".into(),
                node_id: None,
                category: "shard_failed".into(),
                age_secs: 90,
            }],
        };

        let val = serde_json::to_value(&summary).expect("ser telemetry");
        let failure_obj = val["recent_failures"][0].as_object().expect("failure obj");
        assert!(
            !failure_obj.contains_key("node_id"),
            "node_id: None must be omitted"
        );
        assert_eq!(
            serde_json::from_value::<TelemetrySummary>(val).expect("de telemetry"),
            summary
        );
    }

    #[test]
    fn wave6_cache_policy_presets_and_affected_sharding_serde_compat() {
        // Legacy CacheStatusView without warm_cache_* fields deserializes with zeros.
        let legacy_cache: CacheStatusView =
            serde_json::from_str(r#"{"data_dir":"/tmp/cas","used_bytes":100}"#)
                .expect("legacy cache status");
        assert_eq!(legacy_cache.warm_cache_bytes, 0);
        assert_eq!(legacy_cache.warm_cache_entries, 0);
        assert_eq!(legacy_cache.warm_cache_pinned, 0);

        // Kebab-case enum serialization.
        assert_eq!(
            serde_json::to_string(&CacheEcosystem::Cxx).expect("ser ecosystem"),
            r#""cxx""#
        );
        assert_eq!(
            serde_json::to_string(&CacheMode::WarmOnce).expect("ser cache mode"),
            r#""warm-once""#
        );
        assert_eq!(
            serde_json::to_string(&PresetCategory::BuildTest).expect("ser preset cat"),
            r#""build-test""#
        );
        assert_eq!(
            serde_json::to_string(&PresetCategory::AiBatch).expect("ser ai preset cat"),
            r#""ai-batch""#
        );

        // JobSpec & ShardConstraints omit cache_policy when None.
        let default_job_val = serde_json::to_value(JobSpec::default()).expect("default job");
        assert!(
            !default_job_val
                .as_object()
                .expect("job obj")
                .contains_key("cache_policy")
        );
        let default_constraints_val =
            serde_json::to_value(ShardConstraints::default()).expect("default constraints");
        assert!(
            !default_constraints_val
                .as_object()
                .expect("constraints obj")
                .contains_key("cache_policy")
        );

        // CacheMountPolicy roundtrip & optional omission.
        let policy = CacheMountPolicy {
            enabled: true,
            scope_key: Some("orbyn/compute".into()),
            toolchain_tag: Some("rustc-1.86-x86_64".into()),
            mounts: vec![CacheMountSpec {
                key: "cargo-target".into(),
                ecosystem: CacheEcosystem::Rust,
                container_path: "/cache/cargo-target".into(),
                env_var: Some("CARGO_TARGET_DIR".into()),
                mode: CacheMode::ReadWrite,
            }],
            read_only: false,
            max_cache_bytes: Some(8 * 1024 * 1024 * 1024),
        };
        let policy_json = serde_json::to_string(&policy).expect("ser policy");
        assert_eq!(
            serde_json::from_str::<CacheMountPolicy>(&policy_json).expect("de policy"),
            policy
        );

        // WorkloadPresetView roundtrip.
        let preset_view = WorkloadPresetView {
            id: "web-test".into(),
            aliases: vec!["node-vitest".into()],
            category: PresetCategory::BuildTest,
            title: "Web Test (Vitest)".into(),
            description: "Vitest sharded test runner".into(),
            command_template: "npx vitest run --shard={shard_index}/{shard_count}".into(),
            default_image: "node:22-alpine".into(),
            recommended_shards: 4,
            supports_affected: true,
            cache_ecosystems: vec![CacheEcosystem::Node],
        };
        let preset_json = serde_json::to_string(&preset_view).expect("ser preset");
        assert_eq!(
            serde_json::from_str::<WorkloadPresetView>(&preset_json).expect("de preset"),
            preset_view
        );

        // AffectedTarget omits shard_index/shard_count when None and roundtrips when Some.
        let aff_default = serde_json::to_value(AffectedTarget::default()).expect("aff default");
        let aff_obj = aff_default.as_object().expect("obj");
        assert!(!aff_obj.contains_key("shard_index"));
        assert!(!aff_obj.contains_key("shard_count"));

        let aff_sharded = AffectedTarget {
            runner: "playwright".into(),
            target: "e2e".into(),
            manifest_path: Some("playwright.config.ts".into()),
            command: vec![
                "npx".into(),
                "playwright".into(),
                "test".into(),
                "--shard=1/4".into(),
            ],
            features: Vec::new(),
            shard_index: Some(0),
            shard_count: Some(4),
        };
        let aff_sharded_json = serde_json::to_string(&aff_sharded).expect("ser aff sharded");
        assert_eq!(
            serde_json::from_str::<AffectedTarget>(&aff_sharded_json).expect("de aff sharded"),
            aff_sharded
        );
    }
}
