//! Local-only `DeviceRole` enforcement and budget clamping against [`NodeCeiling`].

use compute_contracts::{
    DeviceRole, MAX_CONCURRENT_LEASES_LIMIT, NodeBudget, NodeCeiling, POLICY_SCHEMA_VERSION,
    PolitenessMode, SandboxKind,
};
use thiserror::Error;

/// Errors raised when evaluating or validating a node budget against local policy.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("unsupported node policy schema version {0}; expected {POLICY_SCHEMA_VERSION}")]
    UnsupportedSchemaVersion(u32),
    #[error("a device with role=client cannot enable compute sharing")]
    ClientCannotShare,
    #[error("ceiling has no allowed politeness modes")]
    NoAllowedPolitenessMode,
    #[error("requested sandbox {requested:?} exceeds ceiling {ceiling:?}")]
    SandboxExceedsCeiling {
        requested: SandboxKind,
        ceiling: SandboxKind,
    },
    #[error("requested politeness mode {0:?} is not allowed by ceiling")]
    PolitenessNotAllowed(PolitenessMode),
    #[error("requested {field} exceeds local hard ceiling")]
    ExceedsCeiling { field: &'static str },
}

/// Clamps a requested [`NodeBudget`] so it never exceeds local [`NodeCeiling`] or widens
/// permissions.
///
/// Refuses enabling sharing (`sharing_enabled = true`) when `role == DeviceRole::Client`.
/// Clamps CPU, RAM, VRAM, storage, scratch, timeout, network bridge, politeness mode, and
/// sandbox kind (`Process` is clamped down to `Container` when ceiling is `Container`).
pub fn clamp_budget(
    role: DeviceRole,
    ceiling: &NodeCeiling,
    requested: &NodeBudget,
) -> Result<NodeBudget, PolicyError> {
    if ceiling.schema_version != POLICY_SCHEMA_VERSION {
        return Err(PolicyError::UnsupportedSchemaVersion(
            ceiling.schema_version,
        ));
    }
    if role == DeviceRole::Client && requested.sharing_enabled {
        return Err(PolicyError::ClientCannotShare);
    }
    if ceiling.allowed_politeness_modes.is_empty() {
        return Err(PolicyError::NoAllowedPolitenessMode);
    }

    let sharing_enabled = role.can_share() && requested.sharing_enabled;

    let politeness_mode = if ceiling
        .allowed_politeness_modes
        .contains(&requested.politeness_mode)
    {
        requested.politeness_mode
    } else {
        // Pick the most conservative allowed mode (IdleOnly > Shared > Dedicated).
        ceiling
            .allowed_politeness_modes
            .iter()
            .copied()
            .max()
            .ok_or(PolicyError::NoAllowedPolitenessMode)?
    };

    let max_cpu_cores = requested.max_cpu_cores.min(ceiling.max_cpu_cores);
    let max_cpu_percent = requested
        .max_cpu_percent
        .min(ceiling.max_cpu_percent)
        .min(100);
    let max_memory_bytes = requested.max_memory_bytes.min(ceiling.max_memory_bytes);
    let gpu_enabled = requested.gpu_enabled && ceiling.gpu_enabled;
    let max_vram_bytes = if gpu_enabled {
        requested.max_vram_bytes.min(ceiling.max_vram_bytes)
    } else {
        0
    };
    let max_storage_bytes = requested.max_storage_bytes.min(ceiling.max_storage_bytes);
    let max_job_scratch_bytes = requested
        .max_job_scratch_bytes
        .min(ceiling.max_job_scratch_bytes);
    let sandbox = requested.sandbox.clamp_to(ceiling.max_sandbox);
    let allow_bridge_network = requested.allow_bridge_network && ceiling.allow_bridge_network;
    let max_job_timeout_secs = requested
        .max_job_timeout_secs
        .min(ceiling.max_job_timeout_secs);
    let ceiling_leases = ceiling
        .max_concurrent_leases
        .clamp(1, MAX_CONCURRENT_LEASES_LIMIT);
    let max_concurrent_leases = requested.max_concurrent_leases.clamp(1, ceiling_leases);

    let free_cpu_cores = requested.free_cpu_cores.min(max_cpu_cores);
    let free_memory_bytes = requested.free_memory_bytes.min(max_memory_bytes);
    let free_vram_bytes = if gpu_enabled {
        requested.free_vram_bytes.min(max_vram_bytes)
    } else {
        0
    };
    let free_storage_bytes = requested.free_storage_bytes.min(max_storage_bytes);

    Ok(NodeBudget {
        sharing_enabled,
        politeness_mode,
        max_cpu_cores,
        max_cpu_percent,
        max_memory_bytes,
        gpu_enabled,
        max_vram_bytes,
        max_storage_bytes,
        max_job_scratch_bytes,
        sandbox,
        allow_bridge_network,
        max_job_timeout_secs,
        free_cpu_cores,
        free_memory_bytes,
        free_vram_bytes,
        free_storage_bytes,
        max_concurrent_leases,
    })
}

/// Strictly validates that `budget` does not violate `role` or `ceiling`.
pub fn validate_budget(
    role: DeviceRole,
    ceiling: &NodeCeiling,
    budget: &NodeBudget,
) -> Result<(), PolicyError> {
    if ceiling.schema_version != POLICY_SCHEMA_VERSION {
        return Err(PolicyError::UnsupportedSchemaVersion(
            ceiling.schema_version,
        ));
    }
    if role == DeviceRole::Client && budget.sharing_enabled {
        return Err(PolicyError::ClientCannotShare);
    }
    if ceiling.allowed_politeness_modes.is_empty() {
        return Err(PolicyError::NoAllowedPolitenessMode);
    }
    if !ceiling
        .allowed_politeness_modes
        .contains(&budget.politeness_mode)
    {
        return Err(PolicyError::PolitenessNotAllowed(budget.politeness_mode));
    }
    if !budget.sandbox.is_permitted_by(ceiling.max_sandbox) {
        return Err(PolicyError::SandboxExceedsCeiling {
            requested: budget.sandbox,
            ceiling: ceiling.max_sandbox,
        });
    }
    if budget.max_cpu_cores > ceiling.max_cpu_cores {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_cpu_cores",
        });
    }
    if budget.max_cpu_percent > ceiling.max_cpu_percent.min(100) {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_cpu_percent",
        });
    }
    if budget.max_memory_bytes > ceiling.max_memory_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_memory_bytes",
        });
    }
    if budget.gpu_enabled && !ceiling.gpu_enabled {
        return Err(PolicyError::ExceedsCeiling {
            field: "gpu_enabled",
        });
    }
    if budget.max_vram_bytes > ceiling.max_vram_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_vram_bytes",
        });
    }
    if budget.max_storage_bytes > ceiling.max_storage_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_storage_bytes",
        });
    }
    if budget.max_job_scratch_bytes > ceiling.max_job_scratch_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_job_scratch_bytes",
        });
    }
    if budget.allow_bridge_network && !ceiling.allow_bridge_network {
        return Err(PolicyError::ExceedsCeiling {
            field: "allow_bridge_network",
        });
    }
    if budget.max_job_timeout_secs > ceiling.max_job_timeout_secs {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_job_timeout_secs",
        });
    }
    let ceiling_leases = ceiling
        .max_concurrent_leases
        .clamp(1, MAX_CONCURRENT_LEASES_LIMIT);
    if budget.max_concurrent_leases == 0 || budget.max_concurrent_leases > ceiling_leases {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_concurrent_leases",
        });
    }
    if !budget.gpu_enabled && budget.max_vram_bytes > 0 {
        return Err(PolicyError::ExceedsCeiling {
            field: "max_vram_bytes",
        });
    }
    if !budget.gpu_enabled && budget.free_vram_bytes > 0 {
        return Err(PolicyError::ExceedsCeiling {
            field: "free_vram_bytes",
        });
    }
    if budget.free_cpu_cores > budget.max_cpu_cores {
        return Err(PolicyError::ExceedsCeiling {
            field: "free_cpu_cores",
        });
    }
    if budget.free_memory_bytes > budget.max_memory_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "free_memory_bytes",
        });
    }
    if budget.free_vram_bytes > budget.max_vram_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "free_vram_bytes",
        });
    }
    if budget.free_storage_bytes > budget.max_storage_bytes {
        return Err(PolicyError::ExceedsCeiling {
            field: "free_storage_bytes",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn sample_ceiling() -> NodeCeiling {
        NodeCeiling {
            schema_version: 1,
            max_cpu_cores: 8,
            max_cpu_percent: 75,
            max_memory_bytes: 16 * GIB,
            gpu_enabled: false,
            max_vram_bytes: 0,
            max_storage_bytes: 40 * GIB,
            min_free_disk_bytes: 20 * GIB,
            max_job_scratch_bytes: 10 * GIB,
            allowed_politeness_modes: vec![PolitenessMode::Shared, PolitenessMode::IdleOnly],
            max_sandbox: SandboxKind::Container,
            allow_bridge_network: false,
            max_job_timeout_secs: 1800,
            max_concurrent_leases: 4,
        }
    }

    #[test]
    fn client_role_refuses_enabling_sharing() {
        let ceiling = sample_ceiling();
        let req = NodeBudget {
            sharing_enabled: true,
            ..NodeBudget::default()
        };
        assert_eq!(
            clamp_budget(DeviceRole::Client, &ceiling, &req),
            Err(PolicyError::ClientCannotShare)
        );
    }

    #[test]
    fn client_role_allows_disabled_budget_when_sharing_false() {
        let ceiling = sample_ceiling();
        let req = NodeBudget {
            sharing_enabled: false,
            max_cpu_cores: 64,
            ..NodeBudget::default()
        };
        let clamped = clamp_budget(DeviceRole::Client, &ceiling, &req).expect("clamp");
        assert!(!clamped.sharing_enabled);
        assert_eq!(clamped.max_cpu_cores, 8);
    }

    #[test]
    fn remote_request_cannot_raise_ceilings_or_widen_sandbox() {
        let ceiling = sample_ceiling();
        let req = NodeBudget {
            sharing_enabled: true,
            politeness_mode: PolitenessMode::Dedicated, // disallowed by ceiling
            max_cpu_cores: 128,
            max_cpu_percent: 100,
            max_memory_bytes: 256 * GIB,
            gpu_enabled: true,
            max_vram_bytes: 24 * GIB,
            max_storage_bytes: 500 * GIB,
            max_job_scratch_bytes: 100 * GIB,
            sandbox: SandboxKind::Process, // wider than Container ceiling
            allow_bridge_network: true,
            max_job_timeout_secs: 86_400,
            free_cpu_cores: 64,
            free_memory_bytes: 128 * GIB,
            free_vram_bytes: 24 * GIB,
            free_storage_bytes: 500 * GIB,
            max_concurrent_leases: 32,
        };

        let clamped = clamp_budget(DeviceRole::Both, &ceiling, &req).expect("clamp");
        assert!(clamped.sharing_enabled);
        assert_eq!(clamped.politeness_mode, PolitenessMode::IdleOnly);
        assert_eq!(clamped.max_cpu_cores, 8);
        assert_eq!(clamped.max_cpu_percent, 75);
        assert_eq!(clamped.max_memory_bytes, 16 * GIB);
        assert!(!clamped.gpu_enabled);
        assert_eq!(clamped.max_vram_bytes, 0);
        assert_eq!(clamped.max_storage_bytes, 40 * GIB);
        assert_eq!(clamped.max_job_scratch_bytes, 10 * GIB);
        assert_eq!(clamped.sandbox, SandboxKind::Container);
        assert!(!clamped.allow_bridge_network);
        assert_eq!(clamped.max_job_timeout_secs, 1800);
        assert_eq!(clamped.max_concurrent_leases, 4);
        assert_eq!(clamped.free_cpu_cores, 8);
        assert_eq!(clamped.free_memory_bytes, 16 * GIB);
        assert_eq!(clamped.free_vram_bytes, 0);
        assert_eq!(clamped.free_storage_bytes, 40 * GIB);

        // Resulting clamped budget passes strict validation.
        assert_eq!(
            validate_budget(DeviceRole::Both, &ceiling, &clamped),
            Ok(())
        );
    }

    #[test]
    fn validate_budget_rejects_process_under_container_ceiling() {
        let ceiling = sample_ceiling();
        let req = NodeBudget {
            sharing_enabled: true,
            sandbox: SandboxKind::Process,
            ..NodeBudget::default()
        };
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &req),
            Err(PolicyError::SandboxExceedsCeiling {
                requested: SandboxKind::Process,
                ceiling: SandboxKind::Container,
            })
        );
    }

    #[test]
    fn unsupported_schema_version_is_rejected() {
        let mut ceiling = sample_ceiling();
        ceiling.schema_version = 99;
        let req = NodeBudget::default();
        assert_eq!(
            clamp_budget(DeviceRole::Node, &ceiling, &req),
            Err(PolicyError::UnsupportedSchemaVersion(99))
        );
    }

    #[test]
    fn validate_budget_rejects_free_exceeding_max_and_vram_when_gpu_disabled() {
        let mut ceiling = sample_ceiling();
        ceiling.gpu_enabled = true;
        ceiling.max_vram_bytes = 8 * GIB;

        let base = clamp_budget(
            DeviceRole::Node,
            &ceiling,
            &NodeBudget {
                sharing_enabled: true,
                gpu_enabled: true,
                max_vram_bytes: 8 * GIB,
                ..NodeBudget::default()
            },
        )
        .expect("clamp");

        let mut bad_cpu = base.clone();
        bad_cpu.free_cpu_cores = bad_cpu.max_cpu_cores + 1;
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &bad_cpu),
            Err(PolicyError::ExceedsCeiling {
                field: "free_cpu_cores"
            })
        );

        let mut bad_mem = base.clone();
        bad_mem.free_memory_bytes = bad_mem.max_memory_bytes + 1;
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &bad_mem),
            Err(PolicyError::ExceedsCeiling {
                field: "free_memory_bytes"
            })
        );

        let mut bad_vram = base.clone();
        bad_vram.free_vram_bytes = bad_vram.max_vram_bytes + 1;
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &bad_vram),
            Err(PolicyError::ExceedsCeiling {
                field: "free_vram_bytes"
            })
        );

        let mut bad_storage = base.clone();
        bad_storage.free_storage_bytes = bad_storage.max_storage_bytes + 1;
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &bad_storage),
            Err(PolicyError::ExceedsCeiling {
                field: "free_storage_bytes"
            })
        );

        let mut vram_without_gpu = base;
        vram_without_gpu.gpu_enabled = false;
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &vram_without_gpu),
            Err(PolicyError::ExceedsCeiling {
                field: "max_vram_bytes"
            })
        );

        vram_without_gpu.max_vram_bytes = 0;
        vram_without_gpu.free_vram_bytes = 1024;
        assert_eq!(
            validate_budget(DeviceRole::Node, &ceiling, &vram_without_gpu),
            Err(PolicyError::ExceedsCeiling {
                field: "free_vram_bytes"
            })
        );
    }

    #[test]
    fn property_clamped_budget_never_exceeds_ceiling_across_combinations() {
        let roles = [DeviceRole::Client, DeviceRole::Node, DeviceRole::Both];
        let sandboxes = [SandboxKind::Container, SandboxKind::Process];
        let modes = [
            PolitenessMode::Dedicated,
            PolitenessMode::Shared,
            PolitenessMode::IdleOnly,
        ];

        for &role in &roles {
            for &ceiling_sb in &sandboxes {
                for &req_sb in &sandboxes {
                    for &req_mode in &modes {
                        for &sharing in &[false, true] {
                            for &gpu in &[false, true] {
                                let mut ceiling = sample_ceiling();
                                ceiling.max_sandbox = ceiling_sb;
                                ceiling.gpu_enabled = gpu;
                                ceiling.max_vram_bytes = if gpu { 8 * GIB } else { 0 };

                                let req = NodeBudget {
                                    sharing_enabled: sharing,
                                    politeness_mode: req_mode,
                                    max_cpu_cores: 64,
                                    max_cpu_percent: 100,
                                    max_memory_bytes: 128 * GIB,
                                    gpu_enabled: true,
                                    max_vram_bytes: 24 * GIB,
                                    max_storage_bytes: 200 * GIB,
                                    max_job_scratch_bytes: 50 * GIB,
                                    sandbox: req_sb,
                                    allow_bridge_network: true,
                                    max_job_timeout_secs: 10_000,
                                    free_cpu_cores: 64,
                                    free_memory_bytes: 128 * GIB,
                                    free_vram_bytes: 24 * GIB,
                                    free_storage_bytes: 200 * GIB,
                                    max_concurrent_leases: 16,
                                };

                                let res = clamp_budget(role, &ceiling, &req);
                                if role == DeviceRole::Client && sharing {
                                    assert_eq!(res, Err(PolicyError::ClientCannotShare));
                                } else {
                                    let clamped = res.expect("valid clamp");
                                    assert_eq!(validate_budget(role, &ceiling, &clamped), Ok(()));
                                    assert!(clamped.sandbox.is_permitted_by(ceiling.max_sandbox));
                                    if role == DeviceRole::Client {
                                        assert!(!clamped.sharing_enabled);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let sm_test = || {
            let mut c = sample_ceiling();
            c.max_concurrent_leases = 3;
            let clamped = clamp_budget(
                DeviceRole::Node,
                &c,
                &NodeBudget {
                    sharing_enabled: true,
                    max_concurrent_leases: 0,
                    ..NodeBudget::default()
                },
            )
            .expect("clamp zero");
            assert_eq!(clamped.max_concurrent_leases, 1);

            let mut too_high = clamped.clone();
            too_high.max_concurrent_leases = 4;
            assert_eq!(
                validate_budget(DeviceRole::Node, &c, &too_high),
                Err(PolicyError::ExceedsCeiling {
                    field: "max_concurrent_leases"
                })
            );
        };
        sm_test();
    }
}
