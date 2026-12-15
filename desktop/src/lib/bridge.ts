import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  AccountDeviceView,
  AccountDevicesView,
  ApproverView,
  AuthSummary,
  ConnectWebHubRequest,
  CreatePairingCodeResponse,
  DaemonStatusView,
  DecryptedLogsPage,
  DeviceStatusView,
  DownloadArtifactsResult,
  JobArtifactEntry,
  JobPriority,
  JobStatusResponse,
  JobTelemetryPreview,
  McpClientStatus,
  McpConfigSnippet,
  NodeBudget,
  NodeControlAction,
  NodeListResponse,
  NodePolicyFile,
  PruneCacheResult,
  QueueStatusResponse,
  QuietHoursPolicy,
  RegisteredNode,
  RunJobRequest,
  RuntimeMode,
  ServiceStatusView,
  ShellClosedEvent,
  ShellOutputEvent,
  ShellSessionInfo,
  SignInAccountRequest,
  SignUpAccountRequest,
  TelemetrySample,
  WakeNodeResponse,
  WorkloadPresetView,
} from "./types";
import { toWorkloadPresetViews } from "./presets";
import { createWebBridge, type JobSummary } from "./webBridge";

export const POLICY_UPDATED_EVENT = "orbyn://policy-updated";
export const SHELL_OUTPUT_EVENT = "orbyn://shell-output";
export const SHELL_CLOSED_EVENT = "orbyn://shell-closed";

export interface ComputeBridge {
  showWindow: (background?: string) => Promise<void>;
  openLink: (url: string) => Promise<void>;
  getDaemonStatus: () => Promise<DaemonStatusView>;
  enableWorker?: (accountId: string, deviceId: string, budget: NodeBudget) => Promise<NodePolicyFile>;
  setSharing: (enabled: boolean) => Promise<NodePolicyFile>;
  setNodeName: (name: string) => Promise<NodePolicyFile>;
  updateBudget: (budget: NodeBudget) => Promise<NodePolicyFile>;
  controlLocalNode: (action: NodeControlAction) => Promise<NodePolicyFile>;
  setQuietHours: (quietHours: QuietHoursPolicy) => Promise<NodePolicyFile>;
  setWolMac: (macAddress: string | null) => Promise<NodePolicyFile>;
  wakeNode: (deviceId: string) => Promise<WakeNodeResponse>;
  pruneCache: (targetFreeBytes?: number) => Promise<PruneCacheResult>;
  logout: (forgetKeys: boolean) => Promise<string | null>;
  signUpAccount: (request: SignUpAccountRequest) => Promise<AuthSummary>;
  verifyAccountEmail: (code: string) => Promise<AuthSummary>;
  resendVerificationEmail: () => Promise<void>;
  signInAccount: (request: SignInAccountRequest) => Promise<AuthSummary>;
  signOutAccount: (forgetKeys?: boolean) => Promise<string | null>;
  createPairingCode: (suggestedName?: string, accountEmail?: string) => Promise<CreatePairingCodeResponse>;
  listAccountDevices: () => Promise<AccountDevicesView>;
  requestApprovalEmail: (deviceId: string, method: "link" | "code") => Promise<void>;
  verifyApprovalEmail: (deviceId: string, code: string) => Promise<{ email: string; trusted_devices: number; state?: string }>;
  getDeviceApprovalStatus: () => Promise<DeviceStatusView>;
  acceptDeviceApproval: (sas: string) => Promise<DeviceStatusView>;
  rejectDeviceApproval: () => Promise<void>;
  startDeviceApproval: (deviceId: string) => Promise<ApproverView>;
  pollDeviceApproval: (deviceId: string) => Promise<ApproverView>;
  confirmDeviceApproval: (deviceId: string) => Promise<void>;
  cancelDeviceApproval: (deviceId: string) => Promise<void>;
  denyDevice: (deviceId: string) => Promise<void>;
  listFleetNodes: () => Promise<NodeListResponse>;
  remoteControlNode: (deviceId: string, action: NodeControlAction) => Promise<void>;
  remoteUpdateBudget: (deviceId: string, budget: NodeBudget) => Promise<void>;
  listTrackedSummaries?: () => Promise<JobSummary[]>;
  listTrackedJobs: () => Promise<JobStatusResponse[]>;
  getJobStatus: (jobId: string) => Promise<JobStatusResponse>;
  getJobLogs: (jobId: string, after?: number) => Promise<DecryptedLogsPage>;
  cancelJob: (jobId: string) => Promise<void>;
  getQueueStatus: () => Promise<QueueStatusResponse>;
  pauseQueue: () => Promise<QueueStatusResponse>;
  resumeQueue: () => Promise<QueueStatusResponse>;
  setJobPriority: (jobId: string, priority: JobPriority) => Promise<JobStatusResponse>;
  runJob: (request: RunJobRequest) => Promise<JobStatusResponse>;
  listJobArtifacts: (jobId: string) => Promise<JobArtifactEntry[]>;
  downloadJobArtifacts: (jobId: string, outputDir: string) => Promise<DownloadArtifactsResult>;
  getServiceStatus: () => Promise<ServiceStatusView>;
  setStartOnLogin: (enabled: boolean) => Promise<ServiceStatusView>;
  getMcpConfig: () => Promise<McpConfigSnippet>;
  listMcpClients: () => Promise<McpClientStatus[]>;
  configureMcpClient: (clientId: string) => Promise<McpClientStatus>;
  removeMcpClient: (clientId: string) => Promise<McpClientStatus>;
  openShellSession: (deviceId: string, image?: string) => Promise<ShellSessionInfo>;
  sendShellInput: (sessionId: string, data: string) => Promise<void>;
  closeShellSession: (sessionId: string) => Promise<void>;
  onShellOutput: (cb: (payload: ShellOutputEvent) => void) => Promise<() => void>;
  onShellClosed: (cb: (payload: ShellClosedEvent) => void) => Promise<() => void>;
  onPolicyUpdated: (cb: (policy: NodePolicyFile) => void) => Promise<() => void>;
  connectWebHub?: (request: ConnectWebHubRequest) => Promise<DaemonStatusView>;
  getJobTelemetryPreview?: (jobId: string) => Promise<JobTelemetryPreview | null>;
  listWorkloadPresets?: () => Promise<WorkloadPresetView[]>;
}

export function isTauriRuntime(
  target: object = typeof window === "undefined" ? {} : window,
): boolean {
  return "__TAURI_INTERNALS__" in target;
}

export function isDemoPreview(
  target: { location?: { search?: string } } = typeof window === "undefined" ? {} : window,
): boolean {
  if (isTauriRuntime(target)) return false;
  const search = target.location?.search ?? "";
  return new URLSearchParams(search).get("demo") === "1";
}

export function getRuntimeMode(
  target: { location?: { search?: string } } = typeof window === "undefined" ? {} : window,
): RuntimeMode {
  if (isTauriRuntime(target)) return "desktop";
  if (isDemoPreview(target)) return "demo";
  return "web";
}

const PREVIEW_GIB = 1024 ** 3;

function buildDemoTelemetryHistory(): TelemetrySample[] {
  const now = Date.now();
  const cpuPattern = [18, 22, 26, 31, 29, 34, 42, 38, 30, 27, 24, 29, 35, 44, 41, 36, 32, 28, 25, 22];
  const memPattern = [59, 60, 61, 61, 62, 63, 65, 66, 65, 64, 63, 63, 64, 66, 67, 67, 66, 66, 67, 67];
  const gpuPattern = [8, 12, 16, 22, 19, 25, 34, 29, 21, 16, 12, 18, 26, 32, 28, 23, 19, 16, 15, 14];
  return cpuPattern.map((cpu, idx) => ({
    timestamp_unix_ms: now - (cpuPattern.length - 1 - idx) * 5000,
    cpu_usage_percent: cpu,
    memory_usage_percent: memPattern[idx] ?? 64,
    gpu_usage_percent: gpuPattern[idx],
  }));
}

function buildDemoDaemonStatus(): DaemonStatusView {
  return {
    running: true,
    node_name: "mac-local",
    role: "both",
    status: "ready",
    sharing_enabled: true,
    ceiling: {
      schema_version: 1,
      max_cpu_cores: 8,
      max_cpu_percent: 80,
      max_memory_bytes: 16 * PREVIEW_GIB,
      gpu_enabled: true,
      max_vram_bytes: 0,
      max_storage_bytes: 40 * PREVIEW_GIB,
      min_free_disk_bytes: 15 * PREVIEW_GIB,
      max_job_scratch_bytes: 10 * PREVIEW_GIB,
      allowed_politeness_modes: ["dedicated", "shared", "idle_only"],
      max_sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
      max_concurrent_leases: 4,
      allow_shell: true,
    },
    active_budget: {
      sharing_enabled: true,
      politeness_mode: "shared",
      max_cpu_cores: 4,
      max_cpu_percent: 60,
      max_memory_bytes: 12 * PREVIEW_GIB,
      gpu_enabled: true,
      max_vram_bytes: 0,
      max_storage_bytes: 20 * PREVIEW_GIB,
      max_job_scratch_bytes: 10 * PREVIEW_GIB,
      sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
      free_cpu_cores: 3,
      free_memory_bytes: 8 * PREVIEW_GIB,
      free_vram_bytes: 0,
      free_storage_bytes: 17 * PREVIEW_GIB,
      max_concurrent_leases: 2,
    },
    capabilities: {
      os: "macos",
      arch: "aarch64",
      runtimes: ["docker", "process"],
      cpu_cores: 12,
      total_memory_bytes: 24 * PREVIEW_GIB,
      gpu_devices: ["Apple M6"],
      total_vram_bytes: 0,
      on_battery: false,
      user_idle: false,
      disk_pressure: false,
      has_container_runtime: true,
      warm_cas_digests: [],
      cpu_usage_percent: 22,
      memory_used_bytes: 16 * PREVIEW_GIB,
      gpu_usage_percent: 14,
      active_lease_count: 1,
      in_quiet_hours: false,
      allow_shell: true,
      cache_tier_stats: {
        local_hits: 418,
        lan_hits: 94,
        hub_fetches: 22,
        lan_failures: 1,
        lan_circuit_opens: 0,
        bytes_local: Math.round(1.42 * PREVIEW_GIB),
        bytes_lan: 312 * 1024 * 1024,
        bytes_hub: Math.round(18.4 * 1024 * 1024),
      },
    },
    cache: {
      data_dir: "~/.local/share/orbyn-compute",
      used_bytes: 3 * PREVIEW_GIB,
      max_storage_bytes: 20 * PREVIEW_GIB,
      host_free_bytes: 180 * PREVIEW_GIB,
      min_free_disk_bytes: 15 * PREVIEW_GIB,
      blob_count: 18,
      disk_pressure: false,
      warm_cache_bytes: Math.round(1.6 * PREVIEW_GIB),
      warm_cache_entries: 6,
      warm_cache_pinned: 1,
    },
    auth: {
      logged_in: true,
      account_id: "dev@orbyn.local",
      device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
      device_name: "mac-local",
      engine_url: "http://127.0.0.1:19090",
      hub_url: "http://127.0.0.1:19090",
    },
    active_leases: [{ job_id: "job_demo_01", shard_id: "crate-core", lease_id: 4 }],
    quiet_hours: {
      enabled: false,
      start_hour: 22,
      end_hour: 7,
    },
    telemetry_history: buildDemoTelemetryHistory(),
  };
}

function buildDemoFleetNodes(local: DaemonStatusView): RegisteredNode[] {
  return [
    {
      device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
      name: local.node_name ?? "mac-local",
      role: local.role,
      status: local.status,
      capabilities: { ...local.capabilities },
      budget: { ...local.active_budget },
    },
    {
      device_id: "550e8400-e29b-41d4-a716-446655440001",
      name: "workstation-gpu",
      role: "node",
      status: "paused",
      capabilities: {
        os: "linux",
        arch: "x86_64",
        runtimes: ["docker", "nvidia-container-runtime"],
        cpu_cores: 16,
        total_memory_bytes: 64 * PREVIEW_GIB,
        gpu_devices: ["NVIDIA RTX 4090"],
        total_vram_bytes: 24 * PREVIEW_GIB,
        on_battery: false,
        user_idle: true,
        disk_pressure: false,
        has_container_runtime: true,
        warm_cas_digests: [],
        cpu_usage_percent: 64,
        memory_used_bytes: 28 * PREVIEW_GIB,
        gpu_usage_percent: 78,
        vram_used_bytes: 10 * PREVIEW_GIB,
        active_lease_count: 0,
        in_quiet_hours: true,
        allow_shell: false,
      },
      budget: {
        sharing_enabled: false,
        politeness_mode: "dedicated",
        max_cpu_cores: 12,
        max_cpu_percent: 90,
        max_memory_bytes: 48 * PREVIEW_GIB,
        gpu_enabled: true,
        max_vram_bytes: 20 * PREVIEW_GIB,
        max_storage_bytes: 80 * PREVIEW_GIB,
        max_job_scratch_bytes: 20 * PREVIEW_GIB,
        sandbox: "container",
        allow_bridge_network: false,
        max_job_timeout_secs: 3600,
        free_cpu_cores: 12,
        free_memory_bytes: 48 * PREVIEW_GIB,
        free_vram_bytes: 20 * PREVIEW_GIB,
        free_storage_bytes: 80 * PREVIEW_GIB,
        max_concurrent_leases: 4,
      },
    },
    {
      device_id: "770e8400-e29b-41d4-a716-446655440002",
      name: "gpu-render-box",
      role: "node",
      status: "offline",
      capabilities: {
        os: "linux",
        arch: "x86_64",
        runtimes: ["docker", "nvidia-container-runtime"],
        cpu_cores: 32,
        total_memory_bytes: 128 * PREVIEW_GIB,
        gpu_devices: ["NVIDIA RTX 4090"],
        total_vram_bytes: 24 * PREVIEW_GIB,
        on_battery: false,
        user_idle: true,
        disk_pressure: false,
        has_container_runtime: true,
        warm_cas_digests: [],
        active_lease_count: 0,
        in_quiet_hours: false,
        wol_mac_address: "AA:BB:CC:DD:EE:11",
        allow_shell: false,
      },
      budget: {
        sharing_enabled: false,
        politeness_mode: "dedicated",
        max_cpu_cores: 24,
        max_cpu_percent: 95,
        max_memory_bytes: 96 * PREVIEW_GIB,
        gpu_enabled: true,
        max_vram_bytes: 22 * PREVIEW_GIB,
        max_storage_bytes: 100 * PREVIEW_GIB,
        max_job_scratch_bytes: 20 * PREVIEW_GIB,
        sandbox: "container",
        allow_bridge_network: false,
        max_job_timeout_secs: 3600,
        free_cpu_cores: 24,
        free_memory_bytes: 96 * PREVIEW_GIB,
        free_vram_bytes: 22 * PREVIEW_GIB,
        free_storage_bytes: 100 * PREVIEW_GIB,
        max_concurrent_leases: 4,
      },
    },
  ];
}

export function previewBridge(): ComputeBridge {
  let daemon = buildDemoDaemonStatus();
  let nodes = buildDemoFleetNodes(daemon);
  let queuePaused = false;
  let serviceInstalled = false;
  let demoMcpClients: McpClientStatus[] = defaultMcpClients(true);
  let demoJobSeq = 4;
  let demoDevices: AccountDeviceView[] = [
    {
      id: "dev_demo_mac",
      name: "mac-studio",
      platform: "macos",
      app: "compute",
      state: "trusted",
      verified: true,
      can_approve: false,
      current: true,
      created_at: "2026-12-01T09:00:00Z",
    },
    {
      id: "dev_demo_gpu",
      name: "linux-gpu-box",
      platform: "linux",
      app: "compute",
      state: "pending",
      verified: false,
      can_approve: true,
      current: false,
      created_at: "2026-12-06T18:30:00Z",
    },
  ];
  const demoApprovals = new Map<string, number>();
  const demoApproverView = (id: string, name: string, joined: boolean): ApproverView => ({
    device_id: id,
    device_name: name,
    approval_id: `appr_${id}`,
    phase: joined ? "compare" : "waiting",
    sas: joined ? "482913" : null,
    fingerprint: joined ? "7B14-2AF4-2DAF-FECE" : null,
    expires_at: null,
  });
  let demoShellSeq = 0;
  const demoShellSessions = new Map<string, { deviceId: string }>();
  const demoShellOutputListeners = new Set<(ev: ShellOutputEvent) => void>();
  const demoShellClosedListeners = new Set<(ev: ShellClosedEvent) => void>();
  const demoArtifactsByJob: Record<string, JobArtifactEntry[]> = {
    job_demo_00: [
      {
        path: "out/summary.json",
        size_bytes: 112,
        shard_name: "unit-tests",
        preview_text: JSON.stringify(
          { status: "passed", tests: 42, duration_ms: 1240, target: "mac-local" },
          null,
          2,
        ),
      },
      {
        path: "out/build.log",
        size_bytes: 138,
        shard_name: "unit-tests",
        preview_text:
          "Compiling compute-core v0.1.0\nFinished test profile in 1.42s\n42 passed; 0 failed\n",
      },
    ],
  };
  let demoJobs: JobStatusResponse[] = [
    {
      job_id: "job_demo_00",
      submitter_device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
      state: "completed",
      kind: "single",
      priority: "interactive",
      retry_policy: "idempotent",
      failure_policy: "fail_fast",
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [
        {
          shard_id: "unit-tests",
          shard_index: 0,
          state: "completed",
          attempt: 1,
          max_attempts: 2,
          lease_id: 2,
          assigned_device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
          exit_code: 0,
        },
      ],
      created_at: "2026-12-06T05:57:00.000Z",
      completed_at: "2026-12-06T05:59:12.000Z",
    },
    {
      job_id: "job_demo_01",
      submitter_device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
      state: "running",
      kind: "fanout",
      priority: "interactive",
      retry_policy: "idempotent",
      failure_policy: "fail_fast",
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [
        {
          shard_id: "crate-core",
          shard_index: 0,
          state: "running",
          attempt: 1,
          max_attempts: 2,
          lease_id: 4,
          assigned_device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
        },
        {
          shard_id: "crate-hub",
          shard_index: 1,
          state: "queued",
          attempt: 0,
          max_attempts: 2,
        },
      ],
      created_at: "2026-12-06T06:00:00.000Z",
    },
    {
      job_id: "job_demo_02",
      submitter_device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
      state: "queued",
      kind: "single",
      priority: "batch",
      retry_policy: "idempotent",
      failure_policy: "fail_fast",
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [
        {
          shard_id: "build-release",
          shard_index: 0,
          state: "queued",
          attempt: 0,
          max_attempts: 2,
        },
      ],
      created_at: "2026-12-06T06:01:00.000Z",
    },
    {
      job_id: "job_demo_03",
      submitter_device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
      state: "queued",
      kind: "single",
      priority: "background",
      retry_policy: "idempotent",
      failure_policy: "fail_fast",
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [
        {
          shard_id: "nightly-bench",
          shard_index: 0,
          state: "queued",
          attempt: 0,
          max_attempts: 2,
        },
      ],
      created_at: "2026-12-06T06:02:00.000Z",
    },
  ];

  const computeQueueStatus = (): QueueStatusResponse => {
    const activeNodes = nodes.filter(
      (n) => n.status === "ready" && n.role !== "client" && n.budget.sharing_enabled,
    );
    const queuedJobs = demoJobs.filter(
      (j) => j.state === "queued" || j.state === "waiting_for_node",
    ).length;
    const queuedShards = demoJobs
      .flatMap((j) => j.shards)
      .filter((s) => s.state === "queued" || s.state === "waiting_for_node").length;
    const runningShards = demoJobs
      .flatMap((j) => j.shards)
      .filter(
        (s) =>
          s.state === "leased" ||
          s.state === "staging" ||
          s.state === "running" ||
          s.state === "uploading",
      ).length;
    const totalSlots = activeNodes.reduce(
      (acc, n) => acc + Math.max(1, n.budget.max_concurrent_leases),
      0,
    );
    return {
      paused: queuePaused,
      max_queued_jobs: 64,
      queued_jobs: queuedJobs,
      queued_shards: queuedShards,
      running_shards: runningShards,
      active_nodes: activeNodes.length,
      total_node_slots: totalSlots,
      used_node_slots: runningShards,
    };
  };

  const toPolicy = (): NodePolicyFile => ({
    schema_version: 1,
    role: daemon.role,
    ceiling: daemon.ceiling,
    active_budget: daemon.active_budget,
    sharing_enabled: daemon.sharing_enabled,
    data_dir: daemon.cache.data_dir,
    node_name: daemon.node_name,
    quiet_hours: daemon.quiet_hours,
    wol_mac_address: daemon.capabilities.wol_mac_address,
  });

  const applyActionToStatus = (action: NodeControlAction) => {
    if (action === "pause") return "paused" as const;
    if (action === "drain") return "draining" as const;
    return "ready" as const;
  };

  return {
    showWindow: async () => undefined,
    openLink: async () => undefined,
    getDaemonStatus: async () => structuredClone(daemon),
    setSharing: async (enabled) => {
      daemon = {
        ...daemon,
        sharing_enabled: enabled,
        status: enabled ? "ready" : "paused",
        active_budget: { ...daemon.active_budget, sharing_enabled: enabled },
      };
      return toPolicy();
    },
    setNodeName: async (name) => {
      daemon = { ...daemon, node_name: name };
      nodes = nodes.map((n, i) => (i === 0 ? { ...n, name } : n));
      return toPolicy();
    },
    updateBudget: async (budget) => {
      daemon = { ...daemon, active_budget: { ...budget } };
      nodes = nodes.map((n, i) => (i === 0 ? { ...n, budget: { ...budget } } : n));
      return toPolicy();
    },
    controlLocalNode: async (action) => {
      const nextStatus = applyActionToStatus(action);
      daemon = {
        ...daemon,
        status: nextStatus,
        sharing_enabled: nextStatus === "ready",
      };
      return toPolicy();
    },
    setQuietHours: async (quietHours) => {
      const hour = new Date().getHours();
      const inQuiet =
        quietHours.enabled &&
        quietHours.start_hour !== quietHours.end_hour &&
        (quietHours.start_hour < quietHours.end_hour
          ? hour >= quietHours.start_hour && hour < quietHours.end_hour
          : hour >= quietHours.start_hour || hour < quietHours.end_hour);
      daemon = {
        ...daemon,
        quiet_hours: { ...quietHours },
        capabilities: { ...daemon.capabilities, in_quiet_hours: inQuiet },
      };
      nodes = nodes.map((n, i) =>
        i === 0 ? { ...n, capabilities: { ...n.capabilities, in_quiet_hours: inQuiet } } : n,
      );
      return toPolicy();
    },
    setWolMac: async (macAddress) => {
      const trimmed = macAddress?.trim() ?? "";
      let normalized: string | undefined;
      if (trimmed) {
        const cleaned = trimmed.replace(/-/g, ":").toUpperCase();
        if (
          !/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(cleaned) ||
          cleaned === "FF:FF:FF:FF:FF:FF" ||
          cleaned === "00:00:00:00:00:00"
        ) {
          throw new Error("Invalid MAC address (expected AA:BB:CC:DD:EE:FF).");
        }
        normalized = cleaned;
      }
      daemon = {
        ...daemon,
        capabilities: { ...daemon.capabilities, wol_mac_address: normalized },
      };
      nodes = nodes.map((n, i) =>
        i === 0 ? { ...n, capabilities: { ...n.capabilities, wol_mac_address: normalized } } : n,
      );
      return toPolicy();
    },
    wakeNode: async (deviceId) => {
      const target = nodes.find((n) => n.device_id === deviceId);
      if (!target || !target.capabilities.wol_mac_address) {
        throw new Error("Target node has no Wake-on-LAN MAC address configured.");
      }
      const peers = nodes.filter(
        (n) => n.device_id !== deviceId && n.status !== "offline" && n.status !== "revoked",
      ).length;
      return {
        target_device_id: deviceId,
        mac_address: target.capabilities.wol_mac_address,
        relayed_via_nodes: peers,
      };
    },
    pruneCache: async () => {
      const reclaimed = daemon.cache.used_bytes;
      daemon = {
        ...daemon,
        cache: { ...daemon.cache, used_bytes: 0, blob_count: 0 },
      };
      return { reclaimed_bytes: reclaimed, cache: daemon.cache };
    },
    logout: async (forgetKeys) => {
      if (forgetKeys) {
        daemon = { ...daemon, auth: { logged_in: false } };
      }
      return "Signed out of demo preview.";
    },
    signUpAccount: async (request) => {
      const email = request.email.trim().toLowerCase();
      if (!email.includes("@") || !request.password) {
        throw new Error("Enter a valid email and password.");
      }
      const engineUrl = request.engine_url.trim().replace(/\/+$/, "");
      const hubUrl = request.hub_url.trim().replace(/\/+$/, "");
      const deviceName = request.device_name?.trim() || daemon.node_name || "mac-local";
      daemon = {
        ...daemon,
        node_name: deviceName,
        auth: {
          logged_in: false,
          engine_url: engineUrl,
          hub_url: hubUrl,
          pending_signup_email: email,
        },
      };
      return {
        account_id: "",
        device_id: "",
        device_name: deviceName,
        email,
        engine_url: engineUrl,
        hub_url: hubUrl,
        email_verified: false,
      };
    },
    verifyAccountEmail: async (code) => {
      const email = daemon.auth.pending_signup_email;
      if (!email) {
        throw new Error("No pending account sign-up found.");
      }
      const normalizedCode = code.trim().replace(/[-\s]/g, "");
      if (normalizedCode.length < 6) {
        throw new Error("Enter the 8-character verification code from your inbox.");
      }
      const engineUrl = daemon.auth.engine_url ?? "https://api.orbyn.dev";
      const hubUrl = daemon.auth.hub_url ?? "https://compute.orbyn.dev";
      const deviceName = daemon.node_name ?? "mac-local";
      const deviceId = "0cbda9ba-0176-4a3f-9d12-111122223333";
      const accountId = "acct_demo_01";
      daemon = {
        ...daemon,
        auth: {
          logged_in: true,
          account_id: accountId,
          device_id: deviceId,
          device_name: deviceName,
          engine_url: engineUrl,
          hub_url: hubUrl,
        },
      };
      return {
        account_id: accountId,
        device_id: deviceId,
        device_name: deviceName,
        email,
        engine_url: engineUrl,
        hub_url: hubUrl,
        email_verified: true,
      };
    },
    resendVerificationEmail: async () => {
      if (!daemon.auth.pending_signup_email) {
        throw new Error("No pending account sign-up found.");
      }
    },
    signInAccount: async (request) => {
      const email = request.email.trim().toLowerCase();
      if (!email.includes("@") || !request.password) {
        throw new Error("Enter a valid email and password.");
      }
      const engineUrl = request.engine_url.trim().replace(/\/+$/, "");
      const hubUrl = request.hub_url.trim().replace(/\/+$/, "");
      const deviceName = request.device_name?.trim() || daemon.node_name || "mac-local";
      const deviceId = "0cbda9ba-0176-4a3f-9d12-111122223333";
      const accountId = "acct_demo_01";
      daemon = {
        ...daemon,
        node_name: deviceName,
        auth: {
          logged_in: true,
          account_id: accountId,
          device_id: deviceId,
          device_name: deviceName,
          engine_url: engineUrl,
          hub_url: hubUrl,
        },
      };
      return {
        account_id: accountId,
        device_id: deviceId,
        device_name: deviceName,
        email,
        engine_url: engineUrl,
        hub_url: hubUrl,
        email_verified: true,
      };
    },
    signOutAccount: async (forgetKeys = true) => {
      if (forgetKeys) {
        daemon = { ...daemon, auth: { logged_in: false } };
      }
      return "Signed out of demo preview.";
    },
    createPairingCode: async (_suggestedName) => {
      const hubUrl = daemon.auth.hub_url ?? "https://compute.orbyn.dev";
      const code = "ORBY-7K9M";
      return {
        code,
        expires_at_unix_ms: Date.now() + 60_000,
        cli_command: `orbyn-compute pair --code ${code} --hub ${hubUrl} --role client`,
      };
    },
    listAccountDevices: async () => ({
      this_device_trusted: true,
      devices: structuredClone(demoDevices),
    }),
    requestApprovalEmail: async () => { throw new Error("Desktop required"); },
    verifyApprovalEmail: async () => { throw new Error("Desktop required"); },
    getDeviceApprovalStatus: async () => ({
      device_id: "dev_demo_mac",
      device_name: "mac-studio",
      state: "trusted",
      actions: { email_code: false, email_link: false, signed_pairing: true },
      phase: "trusted",
      sas: null,
      approver_id: null,
      expires_at: null,
    }),
    acceptDeviceApproval: async () => {
      throw new Error("This preview device is already trusted.");
    },
    rejectDeviceApproval: async () => undefined,
    startDeviceApproval: async (deviceId) => {
      const device = demoDevices.find((d) => d.id === deviceId);
      if (!device) throw new Error(`Device ${deviceId} not found in demo preview`);
      demoApprovals.set(deviceId, 0);
      return demoApproverView(device.id, device.name, false);
    },
    pollDeviceApproval: async (deviceId) => {
      const device = demoDevices.find((d) => d.id === deviceId);
      const polls = demoApprovals.get(deviceId);
      if (!device || polls === undefined) throw new Error("No approval in progress.");
      demoApprovals.set(deviceId, polls + 1);
      return demoApproverView(device.id, device.name, polls >= 1);
    },
    confirmDeviceApproval: async (deviceId) => {
      demoApprovals.delete(deviceId);
      demoDevices = demoDevices.map((d) =>
        d.id === deviceId ? { ...d, state: "trusted", verified: true, can_approve: false } : d,
      );
    },
    cancelDeviceApproval: async (deviceId) => {
      demoApprovals.delete(deviceId);
    },
    denyDevice: async (deviceId) => {
      demoApprovals.delete(deviceId);
      demoDevices = demoDevices.filter((d) => d.id !== deviceId);
    },
    listFleetNodes: async () => ({ nodes: structuredClone(nodes) }),
    remoteControlNode: async (deviceId, action) => {
      const nextStatus = applyActionToStatus(action);
      nodes = nodes.map((n) => (n.device_id === deviceId ? { ...n, status: nextStatus } : n));
    },
    remoteUpdateBudget: async (deviceId, budget) => {
      nodes = nodes.map((n) => (n.device_id === deviceId ? { ...n, budget: { ...budget } } : n));
    },
    listTrackedJobs: async () => structuredClone(demoJobs),
    getJobStatus: async (jobId) => {
      const found = demoJobs.find((j) => j.job_id === jobId);
      if (!found) {
        throw new Error(`Job ${jobId} not found in demo preview`);
      }
      return structuredClone(found);
    },
    getJobLogs: async (jobId) => ({
      job_id: jobId,
      entries:
        jobId === "job_demo_01"
          ? [
              {
                shard_id: "crate-core",
                lease_id: 4,
                seq: 1,
                text: "running cargo test -p compute-core...\n33 passed; 0 failed\n",
              },
            ]
          : jobId === "job_demo_00"
            ? [
                {
                  shard_id: "unit-tests",
                  lease_id: 2,
                  seq: 1,
                  text: "running unit test suite...\n42 passed; 0 failed\nwrote out/summary.json and out/build.log\n",
                },
              ]
            : [],
      next_cursor: null,
      has_more: false,
    }),
    cancelJob: async (jobId) => {
      demoJobs = demoJobs.map((j) =>
        j.job_id === jobId ? { ...j, state: "cancelled" } : j,
      );
    },
    getQueueStatus: async () => computeQueueStatus(),
    pauseQueue: async () => {
      queuePaused = true;
      return computeQueueStatus();
    },
    resumeQueue: async () => {
      queuePaused = false;
      return computeQueueStatus();
    },
    setJobPriority: async (jobId, priority) => {
      demoJobs = demoJobs.map((j) => (j.job_id === jobId ? { ...j, priority } : j));
      const updated = demoJobs.find((j) => j.job_id === jobId);
      if (!updated) {
        throw new Error(`Job ${jobId} not found in demo preview`);
      }
      return structuredClone(updated);
    },
    runJob: async (request) => {
      const cmd = request.command.filter((part) => part.trim().length > 0);
      if (cmd.length === 0) {
        throw new Error("Command cannot be empty");
      }
      if (
        request.min_vram_gib !== undefined &&
        (!Number.isInteger(request.min_vram_gib) ||
          request.min_vram_gib < 0 ||
          request.min_vram_gib > 1024)
      ) {
        throw new Error("min_vram_gib must be an integer between 0 and 1024 GiB");
      }
      const nextNum = String(demoJobSeq++).padStart(2, "0");
      const created: JobStatusResponse = {
        job_id: `job_demo_${nextNum}`,
        submitter_device_id: daemon.auth.device_id ?? "0cbda9ba-0176-4a3f-9d12-111122223333",
        state: "queued",
        kind: "single",
        priority: request.priority,
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [
          {
            shard_id: "shard-0",
            shard_index: 0,
            state: "queued",
            attempt: 0,
            max_attempts: 2,
            assigned_device_id:
              request.target_device_id ??
              (request.requires_gpu || (request.min_vram_gib ?? 0) > 0
                ? "550e8400-e29b-41d4-a716-446655440001"
                : undefined),
          },
        ],
        created_at: new Date().toISOString(),
      };
      demoJobs = [created, ...demoJobs];
      return structuredClone(created);
    },
    listJobArtifacts: async (jobId) => structuredClone(demoArtifactsByJob[jobId] ?? []),
    downloadJobArtifacts: async (jobId, outputDir) => {
      const items = demoArtifactsByJob[jobId] ?? [];
      const totalBytes = items.reduce((acc, item) => acc + item.size_bytes, 0);
      return {
        output_dir: outputDir.trim() || `~/Downloads/orbyn-compute-${jobId}`,
        file_count: items.length,
        total_bytes: totalBytes,
      };
    },
    getServiceStatus: async () => ({
      installed: serviceInstalled,
      platform: "launchd",
      detail: serviceInstalled
        ? "installed (launchd: ~/Library/LaunchAgents/dev.orbyn.compute.plist)"
        : "not installed (launchd)",
    }),
    setStartOnLogin: async (enabled) => {
      serviceInstalled = enabled;
      return {
        installed: serviceInstalled,
        platform: "launchd",
        detail: serviceInstalled
          ? "installed (launchd: ~/Library/LaunchAgents/dev.orbyn.compute.plist)"
          : "not installed (launchd)",
      };
    },
    getMcpConfig: async () => standardMcpConfig(),
    listMcpClients: async () => structuredClone(demoMcpClients),
    configureMcpClient: async (clientId) => {
      let updated: McpClientStatus | undefined;
      demoMcpClients = demoMcpClients.map((client) => {
        if (client.id !== clientId) return client;
        updated = {
          ...client,
          detected: true,
          configured: true,
          detail: `Configured in ${client.config_path}`,
        };
        return updated;
      });
      if (!updated) {
        throw new Error(`Unsupported MCP client: ${clientId}`);
      }
      return structuredClone(updated);
    },
    removeMcpClient: async (clientId) => {
      let updated: McpClientStatus | undefined;
      demoMcpClients = demoMcpClients.map((client) => {
        if (client.id !== clientId) return client;
        updated = {
          ...client,
          configured: false,
          detail: client.detected
            ? `Detected (${client.config_path})`
            : `Not detected (${client.config_path})`,
        };
        return updated;
      });
      if (!updated) {
        throw new Error(`Unsupported MCP client: ${clientId}`);
      }
      return structuredClone(updated);
    },
    openShellSession: async (deviceId) => {
      const target = nodes.find((n) => n.device_id === deviceId);
      if (!target || target.status !== "ready" || !target.capabilities.allow_shell) {
        throw new Error("Remote shell is disabled on this node.");
      }
      const sessionId = `sh_demo_${++demoShellSeq}`;
      demoShellSessions.set(sessionId, { deviceId });
      const info: ShellSessionInfo = {
        session_id: sessionId,
        device_id: deviceId,
        sandbox: target.budget.sandbox,
      };
      setTimeout(() => {
        if (!demoShellSessions.has(sessionId)) return;
        const banner = `orbyn-compute E2E shell (${target.name}, ${target.budget.sandbox} sandbox)\nType 'help', 'uname -a', 'whoami', 'ls', or 'exit'.\n`;
        for (const cb of demoShellOutputListeners) {
          cb({ session_id: sessionId, data: banner });
        }
      }, 25);
      return info;
    },
    sendShellInput: async (sessionId, data) => {
      const entry = demoShellSessions.get(sessionId);
      if (!entry) {
        throw new Error("Shell session is closed.");
      }
      const target = nodes.find((n) => n.device_id === entry.deviceId);
      const cmd = data.trim();
      if (cmd === "exit") {
        demoShellSessions.delete(sessionId);
        for (const cb of demoShellClosedListeners) {
          cb({ session_id: sessionId, exit_code: 0, reason: "Exited cleanly" });
        }
        return;
      }
      let reply = "";
      if (cmd === "help") {
        reply = "Demo commands: help, uname -a, whoami, pwd, ls, echo <text>, exit\n";
      } else if (cmd === "uname -a") {
        reply = `Darwin ${target?.name ?? "mac-local"} 25.0.0 Darwin Kernel Version 25.0.0 arm64\n`;
      } else if (cmd === "whoami") {
        reply = "orbyn-worker\n";
      } else if (cmd === "pwd") {
        reply = "/workspace\n";
      } else if (cmd === "ls") {
        reply = "Cargo.toml  Cargo.lock  crates/  desktop/  docs/  migrations/\n";
      } else if (cmd.startsWith("echo ")) {
        reply = `${cmd.slice(5)}\n`;
      } else if (cmd) {
        reply = `${cmd}: command executed in demo sandbox\n`;
      }
      if (reply) {
        for (const cb of demoShellOutputListeners) {
          cb({ session_id: sessionId, data: reply });
        }
      }
    },
    closeShellSession: async (sessionId) => {
      demoShellSessions.delete(sessionId);
    },
    onShellOutput: async (cb) => {
      demoShellOutputListeners.add(cb);
      return () => {
        demoShellOutputListeners.delete(cb);
      };
    },
    onShellClosed: async (cb) => {
      demoShellClosedListeners.add(cb);
      return () => {
        demoShellClosedListeners.delete(cb);
      };
    },
    onPolicyUpdated: async () => () => undefined,
    getJobTelemetryPreview: async (jobId) => {
      const mib = 1024 * 1024;
      const baseSnapshot = {
        from_snapshot_id: "snap_8a4f2c",
        to_snapshot_id: "snap_9d1e04",
        changed_files: 14,
        bytes_transferred: Math.round(18.4 * mib),
        bytes_saved: Math.round(1.42 * PREVIEW_GIB),
        local_bytes: Math.round(1.14 * PREVIEW_GIB),
        lan_bytes: 286 * mib,
        hub_bytes: Math.round(18.4 * mib),
      };
      if (jobId === "job_demo_00" || jobId === "job_demo_01") {
        return {
          snapshot: baseSnapshot,
          bisect: {
            bisect_id: "bisect_demo_01",
            good_rev: "8a4f2c1",
            bad_rev: "e41b09d",
            rounds: 2,
            commits_total: 8,
            first_bad_sha: "d91e04f3a812c4b009e12f4a8d3c112233445566",
            first_bad_subject: "cas: tighten sparse prefix normalization",
            suggested_revert_cmd:
              "git revert --no-edit d91e04f3a812c4b009e12f4a8d3c112233445566",
            commits: [
              {
                sha: "8a4f2c1",
                subject: "scheduler: preserve lpt queue order",
                outcome: "good",
                machine_name: "mac-local",
                job_id: "job_probe_01",
              },
              {
                sha: "b72c910",
                subject: "crypto: reuse aok subkey cache",
                outcome: "good",
                machine_name: "workstation-gpu",
                job_id: "job_probe_02",
              },
              {
                sha: "d91e04f3a812c4b009e12f4a8d3c112233445566",
                subject: "cas: tighten sparse prefix normalization",
                outcome: "bad",
                machine_name: "mac-local",
                job_id: "job_probe_03",
              },
              {
                sha: "e41b09d",
                subject: "cli: add bisect dry-run plan output",
                outcome: "bad",
                machine_name: "workstation-gpu",
                job_id: "job_probe_04",
              },
            ],
          },
        };
      }
      return { snapshot: baseSnapshot, bisect: null };
    },
    listWorkloadPresets: async () => toWorkloadPresetViews(),
  };
}

function defaultMcpClients(forDemo = false): McpClientStatus[] {
  return [
    {
      id: "claude_desktop",
      name: "Claude Desktop",
      config_path: "~/Library/Application Support/Claude/claude_desktop_config.json",
      detected: forDemo,
      configured: false,
      detail: forDemo
        ? "Detected (~/Library/Application Support/Claude/claude_desktop_config.json)"
        : "Launch the desktop app to inspect local config.",
    },
    {
      id: "cursor",
      name: "Cursor",
      config_path: "~/.cursor/mcp.json",
      detected: forDemo,
      configured: forDemo,
      detail: forDemo ? "Configured in ~/.cursor/mcp.json" : "Launch the desktop app to inspect local config.",
    },
    {
      id: "windsurf",
      name: "Windsurf",
      config_path: "~/.codeium/windsurf/mcp_config.json",
      detected: false,
      configured: false,
      detail: forDemo
        ? "Not detected (~/.codeium/windsurf/mcp_config.json)"
        : "Launch the desktop app to inspect local config.",
    },
    {
      id: "antigravity",
      name: "Antigravity",
      config_path: "~/.gemini/antigravity/mcp_config.json",
      detected: forDemo,
      configured: false,
      detail: forDemo
        ? "Detected (~/.gemini/antigravity/mcp_config.json)"
        : "Launch the desktop app to inspect local config.",
    },
  ];
}

let cachedDemoBridge: ComputeBridge | null = null;
function demoBridge(): ComputeBridge {
  if (!cachedDemoBridge) {
    cachedDemoBridge = previewBridge();
  }
  return cachedDemoBridge;
}

let cachedWebBridge: ComputeBridge | null = null;
function webBridge(): ComputeBridge {
  if (!cachedWebBridge) {
    cachedWebBridge = createWebBridge({
      standardMcpConfig,
      defaultMcpClients,
      offlineSnapshot: previewDaemonStatus,
    });
  }
  return cachedWebBridge;
}

function activeNonTauriBridge(): ComputeBridge {
  return getRuntimeMode() === "demo" ? demoBridge() : webBridge();
}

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
      max_concurrent_leases: 2,
      allow_shell: false,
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
      max_concurrent_leases: 2,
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
      in_quiet_hours: false,
      allow_shell: false,
    },
    cache: {
      data_dir: "~/.local/share/orbyn-compute",
      used_bytes: 0,
      max_storage_bytes: 20 * PREVIEW_GIB,
      host_free_bytes: 0,
      min_free_disk_bytes: 15 * PREVIEW_GIB,
      blob_count: 0,
      disk_pressure: false,
      warm_cache_bytes: 0,
      warm_cache_entries: 0,
      warm_cache_pinned: 0,
    },
    auth: {
      logged_in: false,
    },
    active_leases: [],
    quiet_hours: {
      enabled: false,
      start_hour: 22,
      end_hour: 7,
    },
    telemetry_history: [],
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
  openLink: (url) =>
    isTauriRuntime() ? invoke<void>("open_link", { url }) : activeNonTauriBridge().openLink(url),
  connectWebHub: async (request) => {
    if (isTauriRuntime()) {
      throw new Error("Web Hub token connection is only used in web dashboard mode.");
    }
    if (isDemoPreview()) {
      return demoBridge().getDaemonStatus();
    }
    return webBridge().connectWebHub!(request);
  },
  getDaemonStatus: async () =>
    isTauriRuntime()
      ? invoke<DaemonStatusView>("get_daemon_status")
      : activeNonTauriBridge().getDaemonStatus(),
  enableWorker: async (accountId, deviceId, budget) => {
    if (!isTauriRuntime()) throw new Error("Worker consent requires the desktop app.");
    return invoke<NodePolicyFile>("enable_worker", { accountId, deviceId, budget });
  },
  setSharing: (enabled) =>
    isTauriRuntime()
      ? invoke<NodePolicyFile>("set_sharing", { enabled })
      : activeNonTauriBridge().setSharing(enabled),
  setNodeName: (name) =>
    isTauriRuntime()
      ? invoke<NodePolicyFile>("set_node_name", { name })
      : activeNonTauriBridge().setNodeName(name),
  updateBudget: (budget) =>
    isTauriRuntime()
      ? invoke<NodePolicyFile>("update_budget", { budget })
      : activeNonTauriBridge().updateBudget(budget),
  controlLocalNode: (action) =>
    isTauriRuntime()
      ? invoke<NodePolicyFile>("control_local_node", { action })
      : activeNonTauriBridge().controlLocalNode(action),
  setQuietHours: async (quietHours) =>
    isTauriRuntime()
      ? invoke<NodePolicyFile>("set_quiet_hours", { quietHours })
      : activeNonTauriBridge().setQuietHours(quietHours),
  setWolMac: async (macAddress) =>
    isTauriRuntime()
      ? invoke<NodePolicyFile>("set_wol_mac", { macAddress })
      : activeNonTauriBridge().setWolMac(macAddress),
  wakeNode: async (deviceId) =>
    isTauriRuntime()
      ? invoke<WakeNodeResponse>("wake_node", { deviceId })
      : activeNonTauriBridge().wakeNode(deviceId),
  pruneCache: (targetFreeBytes) =>
    isTauriRuntime()
      ? invoke<PruneCacheResult>("prune_cache", { targetFreeBytes })
      : activeNonTauriBridge().pruneCache(targetFreeBytes),
  logout: (forgetKeys) =>
    isTauriRuntime()
      ? invoke<string | null>("logout", { forgetKeys })
      : activeNonTauriBridge().logout(forgetKeys),
  signUpAccount: async (request) =>
    isTauriRuntime()
      ? invoke<AuthSummary>("sign_up_account", {
          email: request.email,
          password: request.password,
          engineUrl: request.engine_url,
          hubUrl: request.hub_url,
          deviceName: request.device_name,
          inviteCode: request.invite_code,
        })
      : activeNonTauriBridge().signUpAccount(request),
  verifyAccountEmail: async (code) =>
    isTauriRuntime()
      ? invoke<AuthSummary>("verify_account_email", { code })
      : activeNonTauriBridge().verifyAccountEmail(code),
  resendVerificationEmail: async () =>
    isTauriRuntime()
      ? invoke<void>("resend_verification_email")
      : activeNonTauriBridge().resendVerificationEmail(),
  signInAccount: async (request) =>
    isTauriRuntime()
      ? invoke<AuthSummary>("sign_in_account", {
          email: request.email,
          password: request.password,
          engineUrl: request.engine_url,
          hubUrl: request.hub_url,
          deviceName: request.device_name,
        })
      : activeNonTauriBridge().signInAccount(request),
  signOutAccount: async (forgetKeys = true) =>
    isTauriRuntime()
      ? invoke<string | null>("sign_out_account", { forgetKeys })
      : activeNonTauriBridge().signOutAccount(forgetKeys),
  createPairingCode: async (suggestedName, accountEmail) =>
    isTauriRuntime()
      ? invoke<CreatePairingCodeResponse>("create_pairing_code", { suggestedName })
      : activeNonTauriBridge().createPairingCode(suggestedName, accountEmail),
  listAccountDevices: () =>
    isTauriRuntime()
      ? invoke<AccountDevicesView>("list_account_devices")
      : activeNonTauriBridge().listAccountDevices(),
  requestApprovalEmail: (deviceId, method) =>
    isTauriRuntime()
      ? invoke<void>("request_approval_email", { deviceId, method })
      : activeNonTauriBridge().requestApprovalEmail(deviceId, method),
  verifyApprovalEmail: (deviceId, code) =>
    isTauriRuntime()
      ? invoke<{ email: string; trusted_devices: number; state?: string }>("verify_approval_email", { deviceId, code })
      : activeNonTauriBridge().verifyApprovalEmail(deviceId, code),
  getDeviceApprovalStatus: () =>
    isTauriRuntime()
      ? invoke<DeviceStatusView>("get_device_approval_status")
      : activeNonTauriBridge().getDeviceApprovalStatus(),
  acceptDeviceApproval: (sas) =>
    isTauriRuntime()
      ? invoke<DeviceStatusView>("accept_device_approval", { sas })
      : activeNonTauriBridge().acceptDeviceApproval(sas),
  rejectDeviceApproval: () =>
    isTauriRuntime()
      ? invoke<void>("reject_device_approval")
      : activeNonTauriBridge().rejectDeviceApproval(),
  startDeviceApproval: (deviceId) =>
    isTauriRuntime()
      ? invoke<ApproverView>("start_device_approval", { deviceId })
      : activeNonTauriBridge().startDeviceApproval(deviceId),
  pollDeviceApproval: (deviceId) =>
    isTauriRuntime()
      ? invoke<ApproverView>("poll_device_approval", { deviceId })
      : activeNonTauriBridge().pollDeviceApproval(deviceId),
  confirmDeviceApproval: (deviceId) =>
    isTauriRuntime()
      ? invoke<void>("confirm_device_approval", { deviceId })
      : activeNonTauriBridge().confirmDeviceApproval(deviceId),
  cancelDeviceApproval: (deviceId) =>
    isTauriRuntime()
      ? invoke<void>("cancel_device_approval", { deviceId })
      : activeNonTauriBridge().cancelDeviceApproval(deviceId),
  denyDevice: (deviceId) =>
    isTauriRuntime()
      ? invoke<void>("deny_device", { deviceId })
      : activeNonTauriBridge().denyDevice(deviceId),
  listFleetNodes: () =>
    isTauriRuntime()
      ? invoke<NodeListResponse>("list_fleet_nodes")
      : activeNonTauriBridge().listFleetNodes(),
  remoteControlNode: (deviceId, action) =>
    isTauriRuntime()
      ? invoke<void>("remote_control_node", { deviceId, action })
      : activeNonTauriBridge().remoteControlNode(deviceId, action),
  remoteUpdateBudget: (deviceId, budget) =>
    isTauriRuntime()
      ? invoke<void>("remote_update_budget", { deviceId, budget })
      : activeNonTauriBridge().remoteUpdateBudget(deviceId, budget),
  listTrackedSummaries: () =>
    isTauriRuntime()
      ? invoke<JobSummary[]>("list_tracked_summaries")
      : activeNonTauriBridge().listTrackedJobs(),
  listTrackedJobs: () =>
    isTauriRuntime()
      ? invoke<JobStatusResponse[]>("list_tracked_jobs")
      : activeNonTauriBridge().listTrackedJobs(),
  getJobStatus: (jobId) =>
    isTauriRuntime()
      ? invoke<JobStatusResponse>("get_job_status", { jobId })
      : activeNonTauriBridge().getJobStatus(jobId),
  getJobLogs: (jobId, after) =>
    isTauriRuntime()
      ? invoke<DecryptedLogsPage>("get_job_logs", { jobId, after })
      : activeNonTauriBridge().getJobLogs(jobId, after),
  cancelJob: (jobId) =>
    isTauriRuntime()
      ? invoke<void>("cancel_job", { jobId })
      : activeNonTauriBridge().cancelJob(jobId),
  getQueueStatus: async () =>
    isTauriRuntime()
      ? invoke<QueueStatusResponse>("get_queue_status")
      : activeNonTauriBridge().getQueueStatus(),
  pauseQueue: () =>
    isTauriRuntime()
      ? invoke<QueueStatusResponse>("pause_queue")
      : activeNonTauriBridge().pauseQueue(),
  resumeQueue: () =>
    isTauriRuntime()
      ? invoke<QueueStatusResponse>("resume_queue")
      : activeNonTauriBridge().resumeQueue(),
  setJobPriority: (jobId, priority) =>
    isTauriRuntime()
      ? invoke<JobStatusResponse>("set_job_priority", { jobId, priority })
      : activeNonTauriBridge().setJobPriority(jobId, priority),
  runJob: (request) =>
    isTauriRuntime()
      ? invoke<JobStatusResponse>("run_job", { request })
      : activeNonTauriBridge().runJob(request),
  listJobArtifacts: (jobId) =>
    isTauriRuntime()
      ? invoke<JobArtifactEntry[]>("list_job_artifacts", { jobId })
      : activeNonTauriBridge().listJobArtifacts(jobId),
  downloadJobArtifacts: (jobId, outputDir) =>
    isTauriRuntime()
      ? invoke<DownloadArtifactsResult>("download_job_artifacts", { jobId, outputDir })
      : activeNonTauriBridge().downloadJobArtifacts(jobId, outputDir),
  getServiceStatus: async () =>
    isTauriRuntime()
      ? invoke<ServiceStatusView>("get_service_status")
      : activeNonTauriBridge().getServiceStatus(),
  setStartOnLogin: async (enabled) =>
    isTauriRuntime()
      ? invoke<ServiceStatusView>("set_start_on_login", { enabled })
      : activeNonTauriBridge().setStartOnLogin(enabled),
  getMcpConfig: async () =>
    isTauriRuntime()
      ? invoke<McpConfigSnippet>("get_mcp_config")
      : activeNonTauriBridge().getMcpConfig(),
  listMcpClients: async () =>
    isTauriRuntime()
      ? invoke<McpClientStatus[]>("list_mcp_clients")
      : activeNonTauriBridge().listMcpClients(),
  configureMcpClient: async (clientId) =>
    isTauriRuntime()
      ? invoke<McpClientStatus>("configure_mcp_client", { clientId })
      : activeNonTauriBridge().configureMcpClient(clientId),
  removeMcpClient: async (clientId) =>
    isTauriRuntime()
      ? invoke<McpClientStatus>("remove_mcp_client", { clientId })
      : activeNonTauriBridge().removeMcpClient(clientId),
  openShellSession: async (deviceId, image) =>
    isTauriRuntime()
      ? invoke<ShellSessionInfo>("open_shell_session", { deviceId, image })
      : activeNonTauriBridge().openShellSession(deviceId, image),
  sendShellInput: async (sessionId, data) =>
    isTauriRuntime()
      ? invoke<void>("send_shell_input", { sessionId, data })
      : activeNonTauriBridge().sendShellInput(sessionId, data),
  closeShellSession: async (sessionId) =>
    isTauriRuntime()
      ? invoke<void>("close_shell_session", { sessionId })
      : activeNonTauriBridge().closeShellSession(sessionId),
  onShellOutput: async (cb) =>
    isTauriRuntime()
      ? listen<ShellOutputEvent>(SHELL_OUTPUT_EVENT, (event) => {
          cb(event.payload);
        })
      : activeNonTauriBridge().onShellOutput(cb),
  onShellClosed: async (cb) =>
    isTauriRuntime()
      ? listen<ShellClosedEvent>(SHELL_CLOSED_EVENT, (event) => {
          cb(event.payload);
        })
      : activeNonTauriBridge().onShellClosed(cb),
  onPolicyUpdated: async (cb) =>
    isTauriRuntime()
      ? listen<NodePolicyFile>(POLICY_UPDATED_EVENT, (event) => {
          cb(event.payload);
        })
      : activeNonTauriBridge().onPolicyUpdated(cb),
  getJobTelemetryPreview: async (jobId) =>
    isTauriRuntime() ? null : (activeNonTauriBridge().getJobTelemetryPreview?.(jobId) ?? null),
  listWorkloadPresets: async () =>
    isTauriRuntime()
      ? invoke<WorkloadPresetView[]>("list_workload_presets")
      : (activeNonTauriBridge().listWorkloadPresets?.() ?? toWorkloadPresetViews()),
};
