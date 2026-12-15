import { finishLogin, isDashboardToken, revokeDashboard } from "./webLogin";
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
  expiresAt?: number;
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
const HUB_FETCH_TIMEOUT_MS = 15_000;
const SAFE_RESOURCE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

// Strictly ephemeral in-memory session; never stored in localStorage, sessionStorage, or cookies.
let activeSession: WebHubSession | null = null;
let sessionSeq = 0;
let expiryTimer: ReturnType<typeof setTimeout> | undefined;
const listeners = new Set<() => void>();

export function onWebSignOut(notify: () => void) {
  listeners.add(notify);
  return () => { listeners.delete(notify); };
}

function clearWebSession() {
  sessionSeq += 1;
  clearTimeout(expiryTimer);
  activeSession = null;
  for (const notify of listeners) notify();
}

export function leaveDashboard() {
  // A browser may keep the whole page alive in its back/forward cache.
  if (activeSession?.expiresAt) clearWebSession();
}

async function disconnect() {
  const previous = activeSession;
  clearWebSession();
  if (previous?.expiresAt) {
    try {
      await revokeDashboard(previous.engineUrl, previous.token);
      return "Signed out of Compute. Your Orbyn Account session is unchanged.";
    } catch {
      return "Signed out locally. Revocation could not be confirmed. Access expires within 15 minutes.";
    }
  }
  return "Disconnected web session (in-memory token cleared).";
}

// Run once before rendering React, so Strict Mode cannot consume a code twice.
export async function acceptDashboardCallback(url: URL, storage: Storage, scrub: () => void) {
  const seq = sessionSeq;
  const session = await finishLogin(url, storage, scrub);
  if (!session) return;
  try {
    const queue = await hubFetchJson<QueueStatusResponse>(session, "/v1/queue");
    if (seq !== sessionSeq || Date.now() >= session.expiresAt || typeof queue?.paused !== "boolean" ||
        typeof queue.max_queued_jobs !== "number") throw new Error("Dashboard session unavailable.");
    activeSession = session;
    expiryTimer = setTimeout(clearWebSession, session.expiresAt - Date.now());
  } catch {
    await revokeDashboard(session.engineUrl, session.token).catch(() => undefined);
    throw new Error("Dashboard session unavailable.");
  }
}

export type FleetSummary = Pick<import("./types").RegisteredNode, "role" | "status">;
export type JobSummary = Pick<JobSummaryWire, "job_id" | "state" | "kind" | "priority" | "created_at">;
export interface ReadOnlyShard {
  shard_index: number;
  state: string;
  attempt: number;
  max_attempts: number;
  duration_ms?: number | null;
  exit_code?: number | null;
  cache_hit: boolean;
}

function dashboardSession() {
  const session = requireWebSession();
  if (!session.expiresAt) throw new Error("A dashboard sign-in is required.");
  return session;
}

export const dashboard = {
  fleet: () => hubFetchJson<{ nodes: FleetSummary[] }>(dashboardSession(), "/v1/nodes"),
  jobs: () => hubFetchJson<{ jobs: JobSummary[] }>(dashboardSession(), "/v1/jobs?limit=50"),
  job: (id: string) => hubFetchJson<{ shards: ReadOnlyShard[] }>(
    dashboardSession(), "/v1/jobs/" + assertSafeResourceId("Job ID", id)),
  queue: () => hubFetchJson<QueueStatusResponse>(dashboardSession(), "/v1/queue"),
};

function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return bare === "localhost" || bare === "127.0.0.1" || bare === "::1";
}

function assertSafeResourceId(kind: string, value: string): string {
  const trimmed = value.trim();
  if (!SAFE_RESOURCE_ID_RE.test(trimmed)) {
    throw new Error(`${kind} must be 1–128 characters of [A-Za-z0-9_-].`);
  }
  return trimmed;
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
  clearWebSession();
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
  if (activeSession?.expiresAt && Date.now() >= activeSession.expiresAt) clearWebSession();
  if (!activeSession) {
    throw new Error("Connect to Compute Hub in Settings → Account first.");
  }
  return activeSession;
}

function extractErrorMessage(text: string, status: number): string {
  if (text.trim()) {
    try {
      const parsed = JSON.parse(text) as unknown;
      const errObj =
        parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
      const nested =
        errObj?.error && typeof errObj.error === "object"
          ? (errObj.error as Record<string, unknown>)
          : null;
      const msg =
        (typeof nested?.message === "string" && nested.message) ||
        (typeof errObj?.message === "string" && errObj.message);
      if (msg) {
        return msg;
      }
    } catch {
      // Non-JSON error body falls back to HTTP status.
    }
  }
  return `Hub returned HTTP ${status}`;
}

async function hubFetchRaw(
  session: Pick<WebHubSession, "hubUrl" | "token">,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<{ status: number; text: string }> {
  if (isDashboardToken(session.token) && (init.method ?? "GET") !== "GET") {
    throw new Error("This dashboard session is read-only.");
  }
  const headers: Record<string, string> = {
    Authorization: `Bearer ${session.token}`,
  };
  let body: string | undefined;
  if (init.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(init.body);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(new Error("Request to Compute Hub timed out."));
  }, HUB_FETCH_TIMEOUT_MS);

  try {
    const resp = await fetch(`${session.hubUrl}${path}`, {
      method: init.method ?? "GET",
      headers,
      body,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    if ((resp.status === 401 || resp.status === 403) && activeSession === session && activeSession?.expiresAt) clearWebSession();
    const text = await resp.text();
    if (!resp.ok) {
      throw new Error(extractErrorMessage(text, resp.status));
    }
    return { status: resp.status, text };
  } finally {
    clearTimeout(timer);
  }
}

async function hubFetchVoid(
  session: Pick<WebHubSession, "hubUrl" | "token">,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<void> {
  await hubFetchRaw(session, path, init);
}

async function hubFetchJson<T>(
  session: Pick<WebHubSession, "hubUrl" | "token">,
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<T> {
  const { text } = await hubFetchRaw(session, path, init);
  if (!text.trim()) {
    throw new Error("Compute Hub returned an empty response where JSON was expected.");
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error("Compute Hub returned invalid JSON.");
  }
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
    webScope: activeSession.expiresAt ? "compute:read" : undefined,
    node_name: "Web Dashboard",
    auth: {
      logged_in: true,
      account_id: label,
      device_id: activeSession.expiresAt ? undefined : "web-dashboard",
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
      const seq = ++sessionSeq;
      const cleanHubUrl = validateWebOriginUrl("Hub URL", request.hubUrl);
      const cleanEngineUrl = request.engineUrl?.trim()
        ? validateWebOriginUrl("Engine URL", request.engineUrl)
        : DEFAULT_ENGINE_URL;
      const cleanToken = request.token.trim();
      if (isDashboardToken(cleanToken) || activeSession?.expiresAt) {
        throw new Error("Use Orbyn Account to start a read-only web session.");
      }
      if (!cleanToken) {
        throw new Error("Session bearer token is required.");
      }
      if (/[\s\u0000-\u001f\u007f]/.test(cleanToken)) {
        throw new Error("Session bearer token contains invalid whitespace or control characters.");
      }
      const cleanLabel = request.label?.trim() || undefined;
      // Live-verify token and expected /v1/queue payload shape before holding token in memory.
      const queue = await hubFetchJson<QueueStatusResponse>(
        { hubUrl: cleanHubUrl, token: cleanToken },
        "/v1/queue",
      );
      if (
        !queue ||
        typeof queue !== "object" ||
        typeof queue.paused !== "boolean" ||
        typeof queue.max_queued_jobs !== "number"
      ) {
        throw new Error("Compute Hub returned an unexpected /v1/queue payload.");
      }
      if (sessionSeq !== seq) {
        throw new Error("Web session connection was cancelled before completing.");
      }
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
      const safeId = assertSafeResourceId("Device ID", deviceId);
      return hubFetchJson<WakeNodeResponse>(
        session,
        `/v1/nodes/${encodeURIComponent(safeId)}/wake`,
        { method: "POST" },
      );
    },
    pruneCache: async () => desktopRequired("pruning local CAS cache"),
    logout: disconnect,
    signUpAccount: async () => desktopRequired("OPAQUE account registration"),
    verifyAccountEmail: async () =>
      desktopRequired("verifying an email code with local device keys"),
    resendVerificationEmail: async () =>
      desktopRequired("resending account verification emails"),
    signInAccount: async () => desktopRequired("OPAQUE device registration"),
    signOutAccount: disconnect,
    createPairingCode: async (suggestedName, accountEmail) => {
      const session = requireWebSession();
      const email = (accountEmail?.trim() || session.label?.trim() || "").trim();
      if (!email.includes("@")) {
        throw new Error(
          "Account email (user@domain) is required to generate a pairing code.",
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
    // The web session holds only a Hub token and no device keys, so it can't verify approval
    // chains or sign approvals; Settings hides device approval in web mode.
    listAccountDevices: async () => desktopRequired("listing devices verified by local device keys"),
    requestApprovalEmail: async () => desktopRequired("requesting a device approval email"),
    verifyApprovalEmail: async () => desktopRequired("verifying a device approval email"),
    getDeviceApprovalStatus: async () =>
      desktopRequired("checking device approval with local device keys"),
    acceptDeviceApproval: async () => desktopRequired("approving a device with local device keys"),
    rejectDeviceApproval: async () => desktopRequired("approving a device with local device keys"),
    startDeviceApproval: async () => desktopRequired("approving a device with local device keys"),
    pollDeviceApproval: async () => desktopRequired("approving a device with local device keys"),
    confirmDeviceApproval: async () => desktopRequired("approving a device with local device keys"),
    cancelDeviceApproval: async () => desktopRequired("approving a device with local device keys"),
    denyDevice: async () => desktopRequired("denying a device with a signed removal"),
    listFleetNodes: async () => {
      const session = requireWebSession();
      return hubFetchJson<NodeListResponse>(session, "/v1/nodes");
    },
    remoteControlNode: async (deviceId, action) => {
      const session = requireWebSession();
      const safeId = assertSafeResourceId("Device ID", deviceId);
      await hubFetchVoid(session, `/v1/nodes/${encodeURIComponent(safeId)}/control`, {
        method: "POST",
        body: { action },
      });
    },
    remoteUpdateBudget: async (deviceId, budget: NodeBudget) => {
      const session = requireWebSession();
      const safeId = assertSafeResourceId("Device ID", deviceId);
      await hubFetchVoid(session, `/v1/nodes/${encodeURIComponent(safeId)}/budget`, {
        method: "PUT",
        body: {
          budget,
          max_concurrent_leases: budget.max_concurrent_leases,
        },
      });
    },
    listTrackedJobs: async () => {
      const session = requireWebSession();
      const list = await hubFetchJson<JobListWire>(session, "/v1/jobs?limit=50");
      const summaries = Array.isArray(list?.jobs) ? list.jobs : [];
      return summaries.map(summaryFallbackToStatus);
    },
    getJobStatus: async (jobId) => {
      const session = requireWebSession();
      const safeId = assertSafeResourceId("Job ID", jobId);
      return hubFetchJson<JobStatusResponse>(
        session,
        `/v1/jobs/${encodeURIComponent(safeId)}`,
      );
    },
    getJobLogs: async () =>
      desktopRequired("decrypting end-to-end encrypted job logs locally"),
    cancelJob: async (jobId) => {
      const session = requireWebSession();
      const safeId = assertSafeResourceId("Job ID", jobId);
      await hubFetchVoid(session, `/v1/jobs/${encodeURIComponent(safeId)}/cancel`, {
        method: "POST",
      });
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
      const safeId = assertSafeResourceId("Job ID", jobId);
      return hubFetchJson<JobStatusResponse>(
        session,
        `/v1/jobs/${encodeURIComponent(safeId)}/priority`,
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
