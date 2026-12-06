import type { ComputeBridge } from "./bridge";
import type {
  ConnectWebHubRequest,
  CreatePairingCodeResponse,
  DaemonStatusView,
  JobKind,
  JobPriority,
  JobState,
  JobStatusResponse,
  McpClientStatus,
  McpConfigSnippet,
  NodeBudget,
  NodeListResponse,
  QueueStatusResponse,
  WakeNodeResponse,
} from "./types";

interface WebHubSession {
  hubUrl: string;
  engineUrl: string;
  token: string;
  label?: string;
}

interface JobSummaryWire {
  job_id: string;
  state: JobState;
  kind: JobKind;
  priority: JobPriority;
  shard_count: number;
  completed_shards: number;
  failed_shards: number;
  created_at: string;
  completed_at?: string;
}

interface JobListWire {
  jobs?: JobSummaryWire[];
}

interface WebBridgeDeps {
  standardMcpConfig: () => McpConfigSnippet;
  defaultMcpClients: (forDemo: boolean) => McpClientStatus[];
  offlineSnapshot: () => DaemonStatusView;
}

const DEFAULT_ENGINE_URL = "https://api.orbyn.dev";
const DEFAULT_HUB_URL = "https://compute.orbyn.dev";

// Strictly ephemeral in-memory session; never stored in localStorage, sessionStorage, or cookies.
let activeSession: WebHubSession | null = null;

function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return bare === "localhost" || bare === "127.0.0.1" || bare === "::1";
}

export function validateWebOriginUrl(kind: string, raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`${kind} is required.`);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${kind} must be a valid URL.`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`${kind} must be a clean origin URL without credentials, query, or fragment.`);
  }
  if (parsed.pathname !== "/" && parsed.pathname !== "") {
    throw new Error(`${kind} must not contain a path.`);
  }
  const schemeOk =
    parsed.protocol === "https:" ||
    (parsed.protocol === "http:" && isLoopbackHost(parsed.hostname));
  if (!schemeOk) {
    throw new Error(`${kind} must use https:// (or http:// only for loopback hosts).`);
  }
  return parsed.origin;
}

export function defaultWebHubUrl(
  loc: { protocol?: string; host?: string; origin?: string } | undefined =
    typeof window === "undefined" ? undefined : window.location,
): string {
  if (!loc?.origin || !loc.protocol) {
    return DEFAULT_HUB_URL;
  }
  if (loc.protocol !== "http:" && loc.protocol !== "https:") {
    return DEFAULT_HUB_URL;
  }
  const host = (loc.host ?? "").toLowerCase();
  if (
    host === "localhost:5174" ||
    host === "localhost:5175" ||
    host === "127.0.0.1:5174" ||
    host === "127.0.0.1:5175"
  ) {
    return "http://127.0.0.1:19090";
  }
  try {
    return validateWebOriginUrl("Hub URL", loc.origin);
  } catch {
    return DEFAULT_HUB_URL;
  }
}

export function resetWebHubSessionForTests(): void {
  activeSession = null;
}

function emptyQueueStatus(): QueueStatusResponse {
  return {
    paused: false,
    max_queued_jobs: 64,
    queued_jobs: 0,
    queued_shards: 0,
    running_shards: 0,
    active_nodes: 0,
    total_node_slots: 0,
    used_node_slots: 0,
  };
}

function requireWebSession(): WebHubSession {
  if (!activeSession) {
    throw new Error("Connect to Compute Hub in Settings → Account first.");
  }
  return activeSession;
}

async function hubFetchJson<T>(
  session: Pick<WebHubSession, "hubUrl" | "token">,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<T> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${session.token}`,
  };
  let body: string | undefined;
  if (init.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.body);
  }
  const resp = await fetch(`${session.hubUrl}${path}`, {
    method: init.method ?? "GET",
    headers,
    body,
  });

  const text = await resp.text();
  let parsed: unknown = null;
  if (text.trim()) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!resp.ok) {
    const errObj =
      parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
    const nested =
      errObj?.error && typeof errObj.error === "object"
        ? (errObj.error as Record<string, unknown>)
        : null;
    const msg =
      (typeof nested?.message === "string" && nested.message) ||
      (typeof errObj?.message === "string" && errObj.message) ||
      `Hub returned HTTP ${resp.status}`;
    throw new Error(msg);
  }

  return parsed as T;
}

function summaryFallbackToStatus(summary: JobSummaryWire): JobStatusResponse {
  return {
    job_id: summary.job_id,
    submitter_device_id: "remote",
    state: summary.state,
    kind: summary.kind,
    priority: summary.priority,
    retry_policy: "idempotent",
    failure_policy: "fail_fast",
    sealed_manifest: "",
    wrapped_keys: [],
    shards: [],
    created_at: summary.created_at,
    completed_at: summary.completed_at,
  };
}

function buildWebDaemonStatus(deps: WebBridgeDeps): DaemonStatusView {
  const base = deps.offlineSnapshot();
  if (!activeSession) {
    return base;
  }
  const label = activeSession.label || "Web session";
  return {
    ...base,
    node_name: "Web Dashboard",
    auth: {
      logged_in: true,
      account_id: label,
      device_id: "web-dashboard",
      device_name: label,
      engine_url: activeSession.engineUrl,
      hub_url: activeSession.hubUrl,
    },
  };
}

function desktopRequired(action: string): never {
  throw new Error(`Desktop app required: ${action}.`);
}

export function createWebBridge(deps: WebBridgeDeps): ComputeBridge {
  return {
    showWindow: async () => undefined,
    openLink: async (url) => {
      const clean = validateWebOriginUrl("Link URL", url);
      window.open(clean, "_blank", "noopener,noreferrer");
    },
    connectWebHub: async (request: ConnectWebHubRequest) => {
      const cleanHubUrl = validateWebOriginUrl("Hub URL", request.hubUrl);
      const cleanEngineUrl = request.engineUrl?.trim()
        ? validateWebOriginUrl("Engine URL", request.engineUrl)
        : DEFAULT_ENGINE_URL;
      const cleanToken = request.token.trim();
      if (!cleanToken) {
        throw new Error("Session bearer token is required.");
      }
      if (/[\s\u0000-\u001f\u007f]/.test(cleanToken)) {
        throw new Error("Session bearer token contains invalid whitespace or control characters.");
      }
      const cleanLabel = request.label?.trim() || undefined;
      // Live-verify token against Hub before holding it in module memory.
      await hubFetchJson<QueueStatusResponse>(
        { hubUrl: cleanHubUrl, token: cleanToken },
        "/v1/queue",
      );
      activeSession = {
        hubUrl: cleanHubUrl,
        engineUrl: cleanEngineUrl,
        token: cleanToken,
        label: cleanLabel,
      };
      return buildWebDaemonStatus(deps);
    },
    getDaemonStatus: async () => buildWebDaemonStatus(deps),
    setSharing: async () => desktopRequired("toggling local compute sharing"),
    setNodeName: async () => desktopRequired("renaming the local node"),
    updateBudget: async () => desktopRequired("editing local resource budgets"),
    controlLocalNode: async () => desktopRequired("controlling the local worker daemon"),
    setQuietHours: async () => desktopRequired("configuring quiet hours"),
    setWolMac: async () => desktopRequired("configuring Wake-on-LAN MAC"),
    wakeNode: async (deviceId) => {
      const session = requireWebSession();
      return hubFetchJson<WakeNodeResponse>(
        session,
        `/v1/nodes/${encodeURIComponent(deviceId)}/wake`,
        { method: "POST" },
      );
    },
    pruneCache: async () => desktopRequired("pruning local CAS cache"),
    logout: async () => {
      activeSession = null;
      return "Disconnected web session (in-memory token cleared).";
    },
    signInAccount: async () => desktopRequired("OPAQUE device registration"),
    signOutAccount: async () => {
      activeSession = null;
      return "Disconnected web session (in-memory token cleared).";
    },
    createPairingCode: async (suggestedName) => {
      const session = requireWebSession();
      const email = session.label?.trim() ?? "";
      if (!email.includes("@")) {
        throw new Error(
          "Enter your account email in Settings → Account before generating a pairing code.",
        );
      }
      return hubFetchJson<CreatePairingCodeResponse>(session, "/v1/pairing/codes", {
        method: "POST",
        body: {
          engine_url: session.engineUrl,
          hub_url: session.hubUrl,
          account_email: email,
          suggested_name: suggestedName?.trim() || undefined,
        },
      });
    },
    listFleetNodes: async () => {
      const session = requireWebSession();
      return hubFetchJson<NodeListResponse>(session, "/v1/nodes");
    },
    remoteControlNode: async (deviceId, action) => {
      const session = requireWebSession();
      await hubFetchJson<unknown>(
        session,
        `/v1/nodes/${encodeURIComponent(deviceId)}/control`,
        {
          method: "POST",
          body: { action },
        },
      );
    },
    remoteUpdateBudget: async (deviceId, budget: NodeBudget) => {
      const session = requireWebSession();
      await hubFetchJson<unknown>(
        session,
        `/v1/nodes/${encodeURIComponent(deviceId)}/budget`,
        {
          method: "PUT",
          body: {
            sharing_enabled: budget.sharing_enabled,
            politeness_mode: budget.politeness_mode,
            max_cpu_cores: budget.max_cpu_cores,
            max_cpu_percent: budget.max_cpu_percent,
            max_memory_bytes: budget.max_memory_bytes,
            gpu_enabled: budget.gpu_enabled,
            max_vram_bytes: budget.max_vram_bytes,
            max_storage_bytes: budget.max_storage_bytes,
            max_job_scratch_bytes: budget.max_job_scratch_bytes,
            sandbox: budget.sandbox,
            allow_bridge_network: budget.allow_bridge_network,
            max_job_timeout_secs: budget.max_job_timeout_secs,
            max_concurrent_leases: budget.max_concurrent_leases,
          },
        },
      );
    },
    listTrackedJobs: async () => {
      const session = requireWebSession();
      const list = await hubFetchJson<JobListWire>(session, "/v1/jobs?limit=50");
      const summaries = Array.isArray(list?.jobs) ? list.jobs : [];
      const details = await Promise.allSettled(
        summaries.map((item) =>
          hubFetchJson<JobStatusResponse>(session, `/v1/jobs/${encodeURIComponent(item.job_id)}`),
        ),
      );
      return summaries.map((summary, idx) => {
        const res = details[idx];
        return res?.status === "fulfilled" ? res.value : summaryFallbackToStatus(summary);
      });
    },
    getJobStatus: async (jobId) => {
      const session = requireWebSession();
      return hubFetchJson<JobStatusResponse>(
        session,
        `/v1/jobs/${encodeURIComponent(jobId)}`,
      );
    },
    getJobLogs: async () =>
      desktopRequired("decrypting end-to-end encrypted job logs locally"),
    cancelJob: async (jobId) => {
      const session = requireWebSession();
      await hubFetchJson<unknown>(
        session,
        `/v1/jobs/${encodeURIComponent(jobId)}/cancel`,
        { method: "POST" },
      );
    },
    getQueueStatus: async () => {
      if (!activeSession) {
        return emptyQueueStatus();
      }
      return hubFetchJson<QueueStatusResponse>(activeSession, "/v1/queue");
    },
    pauseQueue: async () => {
      const session = requireWebSession();
      return hubFetchJson<QueueStatusResponse>(session, "/v1/queue/pause", { method: "POST" });
    },
    resumeQueue: async () => {
      const session = requireWebSession();
      return hubFetchJson<QueueStatusResponse>(session, "/v1/queue/resume", { method: "POST" });
    },
    setJobPriority: async (jobId, priority) => {
      const session = requireWebSession();
      return hubFetchJson<JobStatusResponse>(
        session,
        `/v1/jobs/${encodeURIComponent(jobId)}/priority`,
        {
          method: "POST",
          body: { priority },
        },
      );
    },
    runJob: async () => desktopRequired("encrypting and submitting new jobs with device keys"),
    listJobArtifacts: async () =>
      desktopRequired("decrypting end-to-end encrypted job artifacts locally"),
    downloadJobArtifacts: async () =>
      desktopRequired("downloading and verifying decrypted job artifacts to disk"),
    getServiceStatus: async () => ({
      installed: false,
      platform: "web",
      detail: "Desktop app required for local daemon login startup.",
    }),
    setStartOnLogin: async () => desktopRequired("configuring OS login startup"),
    getMcpConfig: async () => deps.standardMcpConfig(),
    listMcpClients: async () => deps.defaultMcpClients(false),
    configureMcpClient: async () => desktopRequired("configuring local AI agent MCP files"),
    removeMcpClient: async () => desktopRequired("modifying local AI agent MCP files"),
    openShellSession: async () =>
      desktopRequired("opening an E2E-encrypted interactive remote shell"),
    sendShellInput: async () => desktopRequired("sending remote shell input"),
    closeShellSession: async () => undefined,
    onShellOutput: async () => () => undefined,
    onShellClosed: async () => () => undefined,
    onPolicyUpdated: async () => () => undefined,
  };
}
