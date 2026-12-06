//! Pure wire DTOs shared across `orbyn-compute` crates and TypeScript UIs.
//!
//! `cargo test -p compute-contracts` regenerates the TypeScript bindings in
//! `bindings/`; commit the bindings in the same change as any contract update.

mod cas;
mod jobs;
mod mcp;
mod policy;

pub use cas::*;
pub use jobs::*;
pub use mcp::*;
pub use policy::*;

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
}
