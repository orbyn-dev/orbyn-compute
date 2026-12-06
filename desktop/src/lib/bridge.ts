import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  DaemonStatusView,
  JobStatusResponse,
  NodeBudget,
  NodeControlAction,
  NodeListResponse,
  NodePolicyFile,
} from "./types";
import type { DecryptedLogsPage, McpConfigSnippet, PruneCacheResult } from "./types";

export const POLICY_UPDATED_EVENT = "orbyn://policy-updated";

export interface ComputeBridge {
  showWindow: (background?: string) => Promise<void>;
  openLink: (url: string) => Promise<void>;
  getDaemonStatus: () => Promise<DaemonStatusView>;
  setSharing: (enabled: boolean) => Promise<NodePolicyFile>;
  setNodeName: (name: string) => Promise<NodePolicyFile>;
  updateBudget: (budget: NodeBudget) => Promise<NodePolicyFile>;
  controlLocalNode: (action: NodeControlAction) => Promise<NodePolicyFile>;
  pruneCache: (targetFreeBytes?: number) => Promise<PruneCacheResult>;
  logout: (forgetKeys: boolean) => Promise<string | null>;
  listFleetNodes: () => Promise<NodeListResponse>;
  remoteControlNode: (deviceId: string, action: NodeControlAction) => Promise<void>;
  remoteUpdateBudget: (deviceId: string, budget: NodeBudget) => Promise<void>;
  listTrackedJobs: () => Promise<JobStatusResponse[]>;
  getJobStatus: (jobId: string) => Promise<JobStatusResponse>;
  getJobLogs: (jobId: string, after?: number) => Promise<DecryptedLogsPage>;
  cancelJob: (jobId: string) => Promise<void>;
  getMcpConfig: () => Promise<McpConfigSnippet>;
  onPolicyUpdated: (cb: (policy: NodePolicyFile) => void) => Promise<() => void>;
}

export function isTauriRuntime(
  target: object = typeof window === "undefined" ? {} : window,
): boolean {
  return "__TAURI_INTERNALS__" in target;
}

const PREVIEW_GIB = 1024 ** 3;

export function previewDaemonStatus(): DaemonStatusView {
  return {
    running: false,
    node_name: "mac-local",
    role: "client",
    status: "offline",
    sharing_enabled: false,
    ceiling: {
      schema_version: 1,
      max_cpu_cores: 1,
      max_cpu_percent: 50,
      max_memory_bytes: 2 * PREVIEW_GIB,
      gpu_enabled: false,
      max_vram_bytes: 0,
      max_storage_bytes: 20 * PREVIEW_GIB,
      min_free_disk_bytes: 15 * PREVIEW_GIB,
      max_job_scratch_bytes: 10 * PREVIEW_GIB,
      allowed_politeness_modes: ["idle_only", "shared"],
      max_sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
    },
    active_budget: {
      sharing_enabled: false,
      politeness_mode: "idle_only",
      max_cpu_cores: 1,
      max_cpu_percent: 50,
      max_memory_bytes: 2 * PREVIEW_GIB,
      gpu_enabled: false,
      max_vram_bytes: 0,
      max_storage_bytes: 20 * PREVIEW_GIB,
      max_job_scratch_bytes: 10 * PREVIEW_GIB,
      sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
      free_cpu_cores: 0,
      free_memory_bytes: 0,
      free_vram_bytes: 0,
      free_storage_bytes: 0,
    },
    capabilities: {
      os: "browser",
      arch: "preview",
      runtimes: [],
      cpu_cores: 8,
      total_memory_bytes: 16 * PREVIEW_GIB,
      gpu_devices: ["Apple M4 Pro"],
      total_vram_bytes: 0,
      on_battery: false,
      user_idle: false,
      disk_pressure: false,
      has_container_runtime: false,
      warm_cas_digests: [],
      cpu_usage_percent: 18,
      memory_used_bytes: 6 * PREVIEW_GIB,
      gpu_usage_percent: 12,
      active_lease_count: 0,
    },
    cache: {
      data_dir: "~/.local/share/orbyn-compute",
      used_bytes: 0,
      max_storage_bytes: 20 * PREVIEW_GIB,
      host_free_bytes: 0,
      min_free_disk_bytes: 15 * PREVIEW_GIB,
      blob_count: 0,
      disk_pressure: false,
    },
    auth: {
      logged_in: false,
    },
    active_leases: [],
  };
}

export function standardMcpConfig(): McpConfigSnippet {
  const command = "orbyn-compute";
  const args = ["mcp"];
  return {
    command,
    args,
    json: JSON.stringify(
      {
        mcpServers: {
          "orbyn-compute": {
            command,
            args,
          },
        },
      },
      null,
      2,
    ),
  };
}

export const bridge: ComputeBridge = {
  showWindow: async (background) => {
    if (!isTauriRuntime()) return;
    await invoke<void>("show_window", { background });
  },
  openLink: (url) => invoke<void>("open_link", { url }),
  getDaemonStatus: async () =>
    isTauriRuntime() ? invoke<DaemonStatusView>("get_daemon_status") : previewDaemonStatus(),
  setSharing: (enabled) => invoke<NodePolicyFile>("set_sharing", { enabled }),
  setNodeName: (name) => invoke<NodePolicyFile>("set_node_name", { name }),
  updateBudget: (budget) => invoke<NodePolicyFile>("update_budget", { budget }),
  controlLocalNode: (action) => invoke<NodePolicyFile>("control_local_node", { action }),
  pruneCache: (targetFreeBytes) => invoke<PruneCacheResult>("prune_cache", { targetFreeBytes }),
  logout: (forgetKeys) => invoke<string | null>("logout", { forgetKeys }),
  listFleetNodes: () => invoke<NodeListResponse>("list_fleet_nodes"),
  remoteControlNode: (deviceId, action) =>
    invoke<void>("remote_control_node", { deviceId, action }),
  remoteUpdateBudget: (deviceId, budget) =>
    invoke<void>("remote_update_budget", { deviceId, budget }),
  listTrackedJobs: () => invoke<JobStatusResponse[]>("list_tracked_jobs"),
  getJobStatus: (jobId) => invoke<JobStatusResponse>("get_job_status", { jobId }),
  getJobLogs: (jobId, after) => invoke<DecryptedLogsPage>("get_job_logs", { jobId, after }),
  cancelJob: (jobId) => invoke<void>("cancel_job", { jobId }),
  getMcpConfig: async () =>
    isTauriRuntime() ? invoke<McpConfigSnippet>("get_mcp_config") : standardMcpConfig(),
  onPolicyUpdated: async (cb) => {
    if (!isTauriRuntime()) {
      return () => undefined;
    }
    return listen<NodePolicyFile>(POLICY_UPDATED_EVENT, (event) => {
      cb(event.payload);
    });
  },
};
