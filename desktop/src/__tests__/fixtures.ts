import { vi } from "vitest";
import type { ComputeBridge } from "../lib/bridge";
import type { DaemonStatusView, JobStatusResponse, NodePolicyFile } from "../lib/types";

export const GIB = 1024 ** 3;

export function makeDaemonStatus(overrides: Partial<DaemonStatusView> = {}): DaemonStatusView {
  const base: DaemonStatusView = {
    running: true,
    node_name: "mac-studio",
    role: "both",
    status: "ready",
    sharing_enabled: true,
    ceiling: {
      schema_version: 1,
      max_cpu_cores: 4,
      max_cpu_percent: 60,
      max_memory_bytes: 8 * GIB,
      gpu_enabled: false,
      max_vram_bytes: 0,
      max_storage_bytes: 20 * GIB,
      min_free_disk_bytes: 15 * GIB,
      max_job_scratch_bytes: 10 * GIB,
      allowed_politeness_modes: ["shared", "idle_only"],
      max_sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
      max_concurrent_leases: 4,
    },
    active_budget: {
      sharing_enabled: true,
      politeness_mode: "shared",
      max_cpu_cores: 4,
      max_cpu_percent: 60,
      max_memory_bytes: 8 * GIB,
      gpu_enabled: false,
      max_vram_bytes: 0,
      max_storage_bytes: 20 * GIB,
      max_job_scratch_bytes: 10 * GIB,
      sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
      free_cpu_cores: 4,
      free_memory_bytes: 8 * GIB,
      free_vram_bytes: 0,
      free_storage_bytes: 20 * GIB,
      max_concurrent_leases: 2,
    },
    capabilities: {
      os: "macos",
      arch: "aarch64",
      runtimes: ["docker", "process"],
      cpu_cores: 16,
      total_memory_bytes: 64 * GIB,
      gpu_devices: [],
      total_vram_bytes: 0,
      on_battery: false,
      user_idle: false,
      disk_pressure: false,
      has_container_runtime: true,
      warm_cas_digests: [],
      cpu_usage_percent: 24,
      memory_used_bytes: 16 * GIB,
      active_lease_count: 0,
    },
    cache: {
      data_dir: "/tmp/orbyn-compute",
      used_bytes: 2 * GIB,
      max_storage_bytes: 20 * GIB,
      host_free_bytes: 120 * GIB,
      min_free_disk_bytes: 15 * GIB,
      blob_count: 14,
      disk_pressure: false,
    },
    auth: {
      logged_in: true,
      account_id: "acct_01",
      device_id: "dev_local_01",
      device_name: "mac-studio",
      engine_url: "https://api.orbyn.dev",
      hub_url: "https://compute.orbyn.dev",
    },
    active_leases: [],
  };

  return {
    ...base,
    ...overrides,
    ceiling: { ...base.ceiling, ...overrides.ceiling },
    active_budget: { ...base.active_budget, ...overrides.active_budget },
    capabilities: { ...base.capabilities, ...overrides.capabilities },
    cache: { ...base.cache, ...overrides.cache },
    auth: { ...base.auth, ...overrides.auth },
  };
}

export function makeMockBridge(
  initialStatus: DaemonStatusView = makeDaemonStatus(),
): ComputeBridge {
  const policyFromStatus = (status: DaemonStatusView): NodePolicyFile => ({
    schema_version: 1,
    role: status.role,
    ceiling: status.ceiling,
    active_budget: status.active_budget,
    sharing_enabled: status.sharing_enabled,
    data_dir: status.cache.data_dir,
    node_name: status.node_name,
  });

  return {
    showWindow: vi.fn(async () => undefined),
    openLink: vi.fn(async () => undefined),
    getDaemonStatus: vi.fn(async () => initialStatus),
    setSharing: vi.fn(async (enabled: boolean) => ({
      ...policyFromStatus(initialStatus),
      sharing_enabled: enabled,
    })),
    setNodeName: vi.fn(async (name: string) => ({
      ...policyFromStatus(initialStatus),
      node_name: name,
    })),
    updateBudget: vi.fn(async (budget) => ({
      ...policyFromStatus(initialStatus),
      active_budget: budget,
    })),
    controlLocalNode: vi.fn(async () => policyFromStatus(initialStatus)),
    pruneCache: vi.fn(async () => ({
      reclaimed_bytes: 512 * 1024 * 1024,
      cache: { ...initialStatus.cache, used_bytes: GIB },
    })),
    logout: vi.fn(async () => "signed out"),
    listFleetNodes: vi.fn(async () => ({ nodes: [] })),
    remoteControlNode: vi.fn(async () => undefined),
    remoteUpdateBudget: vi.fn(async () => undefined),
    listTrackedJobs: vi.fn(async () => []),
    getJobStatus: vi.fn(
      async (jobId: string): Promise<JobStatusResponse> => ({
        job_id: jobId,
        submitter_device_id: "dev_local_01",
        state: "completed",
        kind: "single",
        priority: "interactive",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T00:00:00Z",
      }),
    ),
    getJobLogs: vi.fn(async (jobId: string) => ({
      job_id: jobId,
      entries: [],
      next_cursor: null,
      has_more: false,
    })),
    cancelJob: vi.fn(async () => undefined),
    getQueueStatus: vi.fn(async () => ({
      paused: false,
      max_queued_jobs: 64,
      queued_jobs: 0,
      queued_shards: 0,
      running_shards: 0,
      active_nodes: 1,
      total_node_slots: 2,
      used_node_slots: 0,
    })),
    pauseQueue: vi.fn(async () => ({
      paused: true,
      max_queued_jobs: 64,
      queued_jobs: 0,
      queued_shards: 0,
      running_shards: 0,
      active_nodes: 1,
      total_node_slots: 2,
      used_node_slots: 0,
    })),
    resumeQueue: vi.fn(async () => ({
      paused: false,
      max_queued_jobs: 64,
      queued_jobs: 0,
      queued_shards: 0,
      running_shards: 0,
      active_nodes: 1,
      total_node_slots: 2,
      used_node_slots: 0,
    })),
    setJobPriority: vi.fn(async (jobId: string, priority) => ({
      job_id: jobId,
      submitter_device_id: "dev_local_01",
      state: "queued" as const,
      kind: "single" as const,
      priority,
      retry_policy: "idempotent" as const,
      failure_policy: "fail_fast" as const,
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [],
      created_at: "2026-12-06T00:00:00Z",
    })),
    getMcpConfig: vi.fn(async () => ({
      command: "orbyn-compute",
      args: ["mcp"],
      json: JSON.stringify(
        {
          mcpServers: {
            "orbyn-compute": {
              command: "orbyn-compute",
              args: ["mcp"],
            },
          },
        },
        null,
        2,
      ),
    })),
    onPolicyUpdated: vi.fn(async () => () => undefined),
  };
}
