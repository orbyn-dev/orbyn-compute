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

export const bridge: ComputeBridge = {
  showWindow: (background) => invoke<void>("show_window", { background }),
  openLink: (url) => invoke<void>("open_link", { url }),
  getDaemonStatus: () => invoke<DaemonStatusView>("get_daemon_status"),
  setSharing: (enabled) => invoke<NodePolicyFile>("set_sharing", { enabled }),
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
  getMcpConfig: () => invoke<McpConfigSnippet>("get_mcp_config"),
  onPolicyUpdated: async (cb) => {
    if (!isTauriRuntime()) {
      return () => undefined;
    }
    return listen<NodePolicyFile>(POLICY_UPDATED_EVENT, (event) => {
      cb(event.payload);
    });
  },
};
