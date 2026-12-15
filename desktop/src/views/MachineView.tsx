import { useEffect, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { Sparkline } from "../components/Sparkline";
import { Toggle } from "../components/Toggle";
import { bridge, getRuntimeMode, type ComputeBridge } from "../lib/bridge";
import {
  formatBytes,
  formatDurationSecs,
  nodeStatusTone,
  politenessLabel,
  roleLabel,
  sandboxLabel,
  statusLabel,
} from "../lib/format";
import type {
  CacheLayerTelemetrySample,
  CacheTierStats,
  DaemonStatusView,
  NodeBudget,
  NodeControlAction,
  PolitenessMode,
  SandboxKind,
  ServiceStatusView,
} from "../lib/types";

const GIB = 1024 ** 3;
const MIB = 1024 ** 2;
const CONSERVATIVE_POLITENESS_ORDER: readonly PolitenessMode[] = [
  "idle_only",
  "shared",
  "dedicated",
];

function fallbackPolitenessMode(allowedModes: readonly PolitenessMode[]): PolitenessMode {
  for (const mode of CONSERVATIVE_POLITENESS_ORDER) {
    if (allowedModes.includes(mode)) {
      return mode;
    }
  }
  return "idle_only";
}

function clampDraftToCeiling(budget: NodeBudget, daemon: DaemonStatusView): NodeBudget {
  const { ceiling } = daemon;
  const allowedModes = ceiling.allowed_politeness_modes;
  const mode = allowedModes.includes(budget.politeness_mode)
    ? budget.politeness_mode
    : fallbackPolitenessMode(allowedModes);
  const sandbox =
    ceiling.max_sandbox === "container" && budget.sandbox === "process"
      ? "container"
      : budget.sandbox;

  const memFloor = Math.min(MIB, ceiling.max_memory_bytes);
  const storageFloor = Math.min(MIB, ceiling.max_storage_bytes);
  const nextMaxCpu = Math.min(
    Math.max(1, budget.max_cpu_cores),
    Math.max(1, ceiling.max_cpu_cores),
  );
  const nextMaxMem = Math.min(
    Math.max(memFloor, budget.max_memory_bytes),
    ceiling.max_memory_bytes,
  );
  const nextMaxStorage = Math.min(
    Math.max(storageFloor, budget.max_storage_bytes),
    ceiling.max_storage_bytes,
  );

  return {
    ...budget,
    sharing_enabled: daemon.role !== "client" && budget.sharing_enabled,
    politeness_mode: mode,
    max_cpu_cores: nextMaxCpu,
    max_cpu_percent: Math.min(
      Math.max(10, budget.max_cpu_percent),
      Math.max(10, ceiling.max_cpu_percent),
    ),
    max_memory_bytes: nextMaxMem,
    max_storage_bytes: nextMaxStorage,
    free_cpu_cores: Math.min(budget.free_cpu_cores, nextMaxCpu),
    free_memory_bytes: Math.min(budget.free_memory_bytes, nextMaxMem),
    free_storage_bytes: Math.min(budget.free_storage_bytes, nextMaxStorage),
    max_concurrent_leases: Math.min(
      Math.max(1, budget.max_concurrent_leases || 1),
      Math.min(64, Math.max(1, ceiling.max_concurrent_leases || 1)),
    ),
    sandbox,
    gpu_enabled: ceiling.gpu_enabled && budget.gpu_enabled,
    allow_bridge_network: ceiling.allow_bridge_network && budget.allow_bridge_network,
  };
}

const clampPercent = (val: number | undefined): number | undefined =>
  val === undefined || !Number.isFinite(val) ? undefined : Math.min(100, Math.max(0, Math.round(val)));

export function computeCacheTierPcts(stats: CacheTierStats): {
  localPct: number;
  lanPct: number;
  hubPct: number;
} | null {
  const total = stats.local_hits + stats.lan_hits + stats.hub_fetches;
  if (total <= 0) return null;
  const localPct = Math.min(100, Math.max(0, Math.round((stats.local_hits / total) * 100)));
  const lanPct = Math.min(
    100 - localPct,
    Math.max(0, Math.round((stats.lan_hits / total) * 100)),
  );
  const hubPct = 100 - localPct - lanPct;
  return { localPct, lanPct, hubPct };
}

function seedDemoCacheSamples(pcts: {
  localPct: number;
  lanPct: number;
  hubPct: number;
}): CacheLayerTelemetrySample[] {
  const step = (dl: number, dla: number): CacheLayerTelemetrySample => {
    const local_pct = Math.min(100, Math.max(0, pcts.localPct + dl));
    const lan_pct = Math.min(100 - local_pct, Math.max(0, pcts.lanPct + dla));
    return { local_pct, lan_pct, hub_pct: 100 - local_pct - lan_pct };
  };
  return [
    step(-6, 3),
    step(-4, 2),
    step(-2, 1),
    { local_pct: pcts.localPct, lan_pct: pcts.lanPct, hub_pct: pcts.hubPct },
  ];
}

function validateWolMacInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const match = /^([0-9a-fA-F]{2})([-:])(?:[0-9a-fA-F]{2}\2){4}[0-9a-fA-F]{2}$/.exec(trimmed);
  if (!match || !match[2]) {
    return "Wake-on-LAN MAC must use 6 hex octets (AA:BB:CC:DD:EE:FF or AA-BB-CC-DD-EE-FF).";
  }
  const octets = trimmed.split(match[2]).map((part) => Number.parseInt(part, 16));
  if (octets.every((byte) => byte === 0xff)) {
    return "Broadcast MAC FF:FF:FF:FF:FF:FF is not permitted.";
  }
  if (octets.every((byte) => byte === 0x00)) {
    return "All-zero MAC 00:00:00:00:00:00 is not permitted.";
  }
  const first = octets[0];
  if (first !== undefined && (first & 0x01) !== 0) {
    return "Multicast MAC address is not permitted.";
  }
  return null;
}

export function MachineView({
  daemon,
  onDaemonChange,
  bridgeApi = bridge,
}: {
  daemon: DaemonStatusView | null;
  onDaemonChange: (next: DaemonStatusView) => void;
  bridgeApi?: ComputeBridge;
}) {
  const [draft, setDraft] = useState<NodeBudget | null>(
    daemon ? clampDraftToCeiling(daemon.active_budget, daemon) : null,
  );
  const [review, setReview] = useState<string | null>(null);
  const [nameInput, setNameInput] = useState<string>(daemon?.node_name ?? "");
  const [nameDirty, setNameDirty] = useState(false);
  const [busy, setBusy] = useState(false);
  const [serviceStatus, setServiceStatus] = useState<ServiceStatusView | null>(null);
  const [serviceLoading, setServiceLoading] = useState(true);
  const [serviceError, setServiceError] = useState<string | null>(null);
  const [serviceBusy, setServiceBusy] = useState(false);
  const [quietEnabled, setQuietEnabled] = useState<boolean>(
    daemon?.quiet_hours.enabled ?? false,
  );
  const [quietStart, setQuietStart] = useState<number>(daemon?.quiet_hours.start_hour ?? 22);
  const [quietEnd, setQuietEnd] = useState<number>(daemon?.quiet_hours.end_hour ?? 7);
  const [wolMac, setWolMac] = useState<string>(daemon?.capabilities.wol_mac_address ?? "");
  const [scheduleDirty, setScheduleDirty] = useState(false);
  const [scheduleBusy, setScheduleBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const serviceSeqRef = useRef(0);
  const serviceBusyRef = useRef(false);
  const scheduleBusyRef = useRef(false);

  useEffect(() => {
    let active = true;
    const seq = ++serviceSeqRef.current;
    setServiceLoading(true);
    setServiceError(null);
    void bridgeApi
      .getServiceStatus()
      .then((status) => {
        if (active && serviceSeqRef.current === seq) {
          setServiceStatus(status);
          setServiceError(null);
          setServiceLoading(false);
        }
      })
      .catch((err) => {
        if (active && serviceSeqRef.current === seq) {
          setServiceStatus(null);
          setServiceError(err instanceof Error ? err.message : String(err));
          setServiceLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [bridgeApi]);

  const policySyncKey = daemon
    ? JSON.stringify([daemon.role, daemon.ceiling, daemon.auth.device_id, daemon.auth.account_id, { ...daemon.active_budget, free_cpu_cores: undefined, free_memory_bytes: undefined, free_storage_bytes: undefined, free_vram_bytes: undefined }])
    : "";
  const prevPolicyKeyRef = useRef<string>("");

  useEffect(() => {
    if (daemon && policySyncKey !== prevPolicyKeyRef.current) {
      prevPolicyKeyRef.current = policySyncKey;
      setReview(null);
      setDraft(clampDraftToCeiling(daemon.active_budget, daemon));
    }
  }, [daemon, policySyncKey]);

  const daemonNodeName = daemon?.node_name ?? "";
  useEffect(() => {
    if (!nameDirty) {
      setNameInput(daemonNodeName);
    }
  }, [daemonNodeName, nameDirty]);

  const daemonQuietKey = daemon
    ? JSON.stringify([
        daemon.quiet_hours.enabled,
        daemon.quiet_hours.start_hour,
        daemon.quiet_hours.end_hour,
        daemon.capabilities.wol_mac_address ?? "",
      ])
    : "";

  useEffect(() => {
    if (!scheduleDirty && daemon) {
      setQuietEnabled(daemon.quiet_hours.enabled);
      setQuietStart(daemon.quiet_hours.start_hour);
      setQuietEnd(daemon.quiet_hours.end_hour);
      setWolMac(daemon.capabilities.wol_mac_address ?? "");
    }
  }, [daemon, daemonQuietKey, scheduleDirty]);

  const cacheStats = daemon?.capabilities.cache_tier_stats;
  const cacheStatsKey = cacheStats
    ? `${cacheStats.local_hits}:${cacheStats.lan_hits}:${cacheStats.hub_fetches}:${cacheStats.lan_failures}:${cacheStats.lan_circuit_opens}:${cacheStats.bytes_local}:${cacheStats.bytes_lan}:${cacheStats.bytes_hub}`
    : "";
  const [cacheHistory, setCacheHistory] = useState<CacheLayerTelemetrySample[]>(() => {
    if (!cacheStats) return [];
    const pcts = computeCacheTierPcts(cacheStats);
    if (!pcts) return [];
    if (bridgeApi === bridge && getRuntimeMode() === "demo") {
      return seedDemoCacheSamples(pcts);
    }
    return [{ local_pct: pcts.localPct, lan_pct: pcts.lanPct, hub_pct: pcts.hubPct }];
  });
  const prevCacheKeyRef = useRef<string>(cacheStatsKey);

  useEffect(() => {
    if (!cacheStats || cacheStatsKey === prevCacheKeyRef.current) {
      return;
    }
    prevCacheKeyRef.current = cacheStatsKey;
    const pcts = computeCacheTierPcts(cacheStats);
    if (!pcts) return;
    setCacheHistory((prev) => {
      if (prev.length === 0 && bridgeApi === bridge && getRuntimeMode() === "demo") {
        return seedDemoCacheSamples(pcts);
      }
      return [
        ...prev,
        { local_pct: pcts.localPct, lan_pct: pcts.lanPct, hub_pct: pcts.hubPct },
      ].slice(-20);
    });
  }, [bridgeApi, cacheStats, cacheStatsKey]);

  if (!daemon || !draft) {
    return (
      <>
        <div className="ph">
          <h1>This Machine</h1>
        </div>
        <div className="empty">
          <h3>Loading machine policy…</h3>
        </div>
      </>
    );
  }

  const isClient = daemon.role === "client";
  const isRevoked = daemon.status === "revoked";
  const canShare = daemon.running && !isClient && !isRevoked && !daemon.webScope;
  const canEditBudget = daemon.running && !isRevoked && !daemon.webScope;
  const ceiling = daemon.ceiling;

  const ceilingCpuMax = Math.max(1, ceiling.max_cpu_cores);
  const ceilingCpuPctMax = Math.max(10, ceiling.max_cpu_percent);
  const ceilingMemGib = Math.max(1, Math.floor(ceiling.max_memory_bytes / GIB));
  const draftMemGib = Math.min(ceilingMemGib, Math.max(1, Math.round(draft.max_memory_bytes / GIB)));

  const ceilingStorageGib = Math.max(1, Math.floor(ceiling.max_storage_bytes / GIB));
  const draftStorageGib = Math.min(
    ceilingStorageGib,
    Math.max(1, Math.round(draft.max_storage_bytes / GIB)),
  );
  const ceilingLeasesMax = Math.min(64, Math.max(1, ceiling.max_concurrent_leases || 1));
  const draftLeases = Math.min(ceilingLeasesMax, Math.max(1, draft.max_concurrent_leases || 1));

  const cachePct =
    daemon.cache.max_storage_bytes > 0
      ? Math.min(
          100,
          Math.round((daemon.cache.used_bytes / daemon.cache.max_storage_bytes) * 100),
        )
      : 0;

  const syncAfterAction = async (msg: string) => {
    const fresh = await bridgeApi.getDaemonStatus();
    onDaemonChange(fresh);
    setNotice(msg);
  };

  const consent = JSON.stringify([daemon.auth.account_id, daemon.auth.device_id, daemon.auth.engine_url,
    daemon.auth.hub_url, daemon.ceiling, draft]);
  const eligibility = !daemon.auth.logged_in || !daemon.auth.account_id || !daemon.auth.device_id
    ? "Sign in before sharing this machine."
    : !canEditBudget || !bridgeApi.enableWorker || daemon.webScope
      ? "Connect the local desktop daemon to share this machine."
      : daemon.cache.disk_pressure ? "Free disk space before sharing."
      : draft.sandbox === "container" && !daemon.capabilities.has_container_runtime
        ? "Start the container runtime before sharing." : null;

  const enableWorker = async () => {
    if (!isClient || busy || eligibility || review !== consent || !bridgeApi.enableWorker ||
        !daemon.auth.account_id || !daemon.auth.device_id) return;
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const policy = await bridgeApi.enableWorker(daemon.auth.account_id, daemon.auth.device_id,
        { ...clampDraftToCeiling(draft, daemon), sharing_enabled: true });
      if (!policy.sharing_enabled || policy.role !== "both") throw new Error("Sharing was not acknowledged.");
      const fresh = await bridgeApi.getDaemonStatus();
      onDaemonChange(fresh);
      if (fresh.auth.device_id !== daemon.auth.device_id || fresh.role !== "both" || !fresh.sharing_enabled) {
        throw new Error("Check this machine’s current sharing status before retrying.");
      }
      setReview(null);
      setNotice("Sharing enabled with your selected limits.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleSharing = async (next: boolean) => {
    if (!canShare) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await bridgeApi.setSharing(next);
      await syncAfterAction(next ? "Sharing enabled." : "Sharing paused.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleStartOnLogin = async (next: boolean) => {
    if (serviceBusyRef.current || !serviceStatus || serviceStatus.platform === "browser") {
      return;
    }
    serviceBusyRef.current = true;
    const seq = ++serviceSeqRef.current;
    setServiceBusy(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await bridgeApi.setStartOnLogin(next);
      if (serviceSeqRef.current === seq) {
        setServiceStatus(updated);
        setServiceError(null);
        setNotice(
          updated.installed
            ? "Daemon auto-start on login enabled."
            : "Daemon auto-start on login disabled.",
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      serviceBusyRef.current = false;
      setServiceBusy(false);
    }
  };

  const handleNodeControl = async (action: NodeControlAction) => {
    if (!canShare) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await bridgeApi.controlLocalNode(action);
      await syncAfterAction(`Local node action applied: ${action}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApplyBudget = async () => {
    if (!canEditBudget) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const clamped = clampDraftToCeiling(draft, daemon);
      await bridgeApi.updateBudget(clamped);
      await syncAfterAction("Active resource budget updated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handlePruneCache = async () => {
    if (!daemon.running) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await bridgeApi.pruneCache();
      await syncAfterAction(`Pruned ${formatBytes(res.reclaimed_bytes)} from local CAS cache.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRenameNode = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!daemon.running || isRevoked) return;
    const trimmed = nameInput.trim();
    if (!trimmed) {
      setError("Node name cannot be empty.");
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const policy = await bridgeApi.setNodeName(trimmed);
      setNameDirty(false);
      setNameInput(policy.node_name ?? trimmed);
      await syncAfterAction(`Node renamed to "${policy.node_name ?? trimmed}".`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSaveScheduleAndWol = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isRevoked || scheduleBusyRef.current) return;
    if (quietEnabled && quietStart === quietEnd) {
      setError("Quiet hours start and end hour cannot be the same when enabled.");
      setNotice(null);
      return;
    }
    const macError = validateWolMacInput(wolMac);
    if (macError) {
      setError(macError);
      setNotice(null);
      return;
    }

    scheduleBusyRef.current = true;
    setScheduleBusy(true);
    setError(null);
    setNotice(null);
    let mutated = false;
    try {
      await bridgeApi.setQuietHours({
        enabled: quietEnabled,
        start_hour: quietStart,
        end_hour: quietEnd,
      });
      mutated = true;
      const macVal = wolMac.trim() ? wolMac.trim() : null;
      const updated = await bridgeApi.setWolMac(macVal);
      setScheduleDirty(false);
      setWolMac(updated.wol_mac_address ?? "");
      await syncAfterAction("Quiet hours and Wake-on-LAN settings saved.");
    } catch (err) {
      if (mutated) {
        try {
          const fresh = await bridgeApi.getDaemonStatus();
          onDaemonChange(fresh);
          setScheduleDirty(false);
        } catch {
          // Preserve the primary error message if resync also fails.
        }
      }
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      scheduleBusyRef.current = false;
      setScheduleBusy(false);
    }
  };

  const telemetryHistory = daemon.telemetry_history ?? [];
  const cpuSeries = telemetryHistory.map((s) => s.cpu_usage_percent);
  const memSeries = telemetryHistory.map((s) => s.memory_usage_percent);
  const gpuSeries = telemetryHistory
    .map((s) => s.gpu_usage_percent)
    .filter((v): v is number => v !== undefined);

  const tone = nodeStatusTone(daemon.status);
  const processAllowed = ceiling.max_sandbox === "process";
  const cpuPct = clampPercent(daemon.capabilities.cpu_usage_percent);
  const memUsed = daemon.capabilities.memory_used_bytes;
  const memTotal = daemon.capabilities.total_memory_bytes;
  const memPct =
    memUsed !== undefined && memTotal > 0
      ? Math.min(100, Math.max(0, Math.round((memUsed / memTotal) * 100)))
      : undefined;
  const gpuDevices = daemon.capabilities.gpu_devices;
  const gpuPct = clampPercent(daemon.capabilities.gpu_usage_percent);
  const vramUsed = daemon.capabilities.vram_used_bytes;
  const vramTotal = daemon.capabilities.total_vram_bytes;
  const leaseCount = daemon.capabilities.active_lease_count ?? daemon.active_leases.length;
  const isAppleUnifiedGpu = gpuDevices.length > 0 && vramTotal === 0 && daemon.capabilities.os === "macos";

  const tierLocalHits = cacheStats?.local_hits ?? 0;
  const tierLanHits = cacheStats?.lan_hits ?? 0;
  const tierHubFetches = cacheStats?.hub_fetches ?? 0;
  const tierTotalReads = tierLocalHits + tierLanHits + tierHubFetches;
  const tierPcts = cacheStats ? computeCacheTierPcts(cacheStats) : null;
  const tierLocalPct = tierPcts?.localPct;
  const tierLanPct = tierPcts?.lanPct;
  const tierHubPct = tierPcts?.hubPct;
  const tierCircuitOpens = cacheStats?.lan_circuit_opens ?? 0;
  const tierLocalSeries = cacheHistory.map((s) => s.local_pct);
  const tierLanSeries = cacheHistory.map((s) => s.lan_pct);
  const tierHubSeries = cacheHistory.map((s) => s.hub_pct);

  return (
    <>
      <div className="ph">
        <h1>This Machine</h1>
        <span className={`pillx ${tone === "neutral" ? "" : tone}`}>
          {daemon.running ? statusLabel(daemon.status) : "Daemon Offline"}
        </span>
        {daemon.capabilities.in_quiet_hours && (
          <span className="pillx amber">Quiet</span>
        )}
        <div className="acts">
          <button
            type="button"
            className="ghost"
            disabled={!canShare || busy}
            onClick={() => void handleNodeControl("pause")}
          >
            <Icon name="pause" small />
            Pause
          </button>
          <button
            type="button"
            className="ghost"
            disabled={!canShare || busy}
            onClick={() => void handleNodeControl("drain")}
          >
            Drain
          </button>
          <button
            type="button"
            className="btn"
            disabled={!canShare || busy}
            onClick={() => void handleNodeControl("resume")}
          >
            <Icon name="play" small />
            Resume
          </button>
        </div>
      </div>

      <div className="pad">
        {error && (
          <div className="ask error" role="alert">
            <span className="lab">
              <Icon name="alert" small />
              Error
            </span>
            <span className="msg">{error}</span>
          </div>
        )}

        {notice && (
          <div className="ask" role="status">
            <span className="lab">
              <Icon name="ok" small />
              Saved
            </span>
            <span className="msg">{notice}</span>
          </div>
        )}

        {isClient && (
          <div className="ask" role="note">
            <span className="lab">
              <Icon name="shield" small />
              Client-only role
            </span>
            <span className="msg">
              You can submit jobs without sharing this machine. {eligibility ?? "Review resource limits below to opt in."}
            </span>
          </div>
        )}

        {daemon.cache.disk_pressure && (
          <div className="ask" role="status">
            <span className="lab">
              <Icon name="alert" small />
              Disk pressure
            </span>
            <span className="msg">
              Free space ({formatBytes(daemon.cache.host_free_bytes)}) below{" "}
              {formatBytes(daemon.cache.min_free_disk_bytes)} guard · leases paused.
            </span>
          </div>
        )}

        <div className="blk">
          <div className="bh">
            <b>Node Name</b>
          </div>
          <div className="srow">
            <div className="lab2">
              <b>Display Name</b>
            </div>
            <div className="ctrl">
              <form className="rename-form" onSubmit={(e) => void handleRenameNode(e)}>
                <input
                  aria-label="Node name"
                  className="field"
                  type="text"
                  maxLength={64}
                  placeholder="e.g. studio-m4"
                  value={nameInput}
                  disabled={!daemon.running || isRevoked || busy}
                  onChange={(e) => {
                    setNameInput(e.target.value);
                    setNameDirty(true);
                  }}
                />
                <button
                  type="submit"
                  className="btn"
                  disabled={
                    !daemon.running ||
                    isRevoked ||
                    busy ||
                    !nameInput.trim() ||
                    nameInput.trim() === (daemon.node_name ?? "")
                  }
                >
                  Rename
                </button>
              </form>
            </div>
          </div>
        </div>

        <div className="blk">
          <div className="bh">
            <b>Live Telemetry</b>
          </div>
          <div className="grid4" aria-label="Live telemetry">
            <div className="tele-card">
              <div className="tele-head">
                <span>CPU Usage</span>
                <span className="mono">
                  {daemon.capabilities.cpu_cores}{" "}
                  {daemon.capabilities.cpu_cores === 1 ? "core" : "cores"}
                </span>
              </div>
              <b className="tele-val">{cpuPct !== undefined ? `${cpuPct}%` : "—"}</b>
              <div
                className="meter"
                role="progressbar"
                aria-label="CPU usage"
                aria-valuenow={cpuPct ?? 0}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <i style={{ width: `${cpuPct ?? 0}%` }} />
              </div>
              <Sparkline values={cpuSeries} max={100} label="CPU usage trend" tone="accent" />
              <span className="tele-sub">
                Budget: {daemon.active_budget.free_cpu_cores}/{daemon.active_budget.max_cpu_cores}{" "}
                free {daemon.active_budget.max_cpu_cores === 1 ? "core" : "cores"}
              </span>
            </div>

            <div className="tele-card">
              <div className="tele-head">
                <span>Memory</span>
                <span className="mono">{memPct !== undefined ? `${memPct}%` : "—"}</span>
              </div>
              <b className="tele-val">
                {memUsed !== undefined
                  ? `${formatBytes(memUsed)} / ${formatBytes(memTotal)}`
                  : formatBytes(memTotal)}
              </b>
              <div
                className="meter"
                role="progressbar"
                aria-label="Memory usage"
                aria-valuenow={memPct ?? 0}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <i style={{ width: `${memPct ?? 0}%` }} />
              </div>
              <Sparkline values={memSeries} max={100} label="Memory usage trend" />
              <span className="tele-sub">
                Budget: {formatBytes(daemon.active_budget.free_memory_bytes)} free
              </span>
            </div>

            <div className="tele-card">
              <div className="tele-head">
                <span>GPU</span>
                <span className="mono">
                  {gpuPct !== undefined
                    ? `${gpuPct}%`
                    : gpuDevices.length > 0
                      ? isAppleUnifiedGpu
                        ? "Unified"
                        : "Ready"
                      : "None"}
                </span>
              </div>
              <b className="tele-val" title={gpuDevices.join(", ") || "No GPU detected"}>
                {gpuDevices.length > 0 ? gpuDevices.join(", ") : "No GPU detected"}
              </b>
              {gpuPct !== undefined && (
                <div
                  className="meter"
                  role="progressbar"
                  aria-label="GPU usage"
                  aria-valuenow={gpuPct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <i style={{ width: `${gpuPct}%` }} />
                </div>
              )}
              {gpuDevices.length > 0 && (
                <Sparkline values={gpuSeries} max={100} label="GPU usage trend" tone="amber" />
              )}
              <span className="tele-sub">
                {vramTotal > 0
                  ? `${vramUsed !== undefined ? formatBytes(vramUsed) : "—"} / ${formatBytes(vramTotal)} VRAM`
                  : isAppleUnifiedGpu
                    ? `Unified Memory (${formatBytes(memTotal)})`
                    : gpuDevices.length > 0
                      ? "Shared / Integrated GPU"
                      : "CPU execution only"}
              </span>
            </div>

            <div className="tele-card">
              <div className="tele-head">
                <span>Active Leases</span>
                <span className="pillx">{leaseCount}</span>
              </div>
              <b className="tele-val">
                {leaseCount} active lease{leaseCount === 1 ? "" : "s"}
              </b>
              <span className="tele-sub">
                {daemon.active_leases.length > 0
                  ? daemon.active_leases.map((lease) => lease.shard_id).join(", ")
                  : "Idle · no shards running"}
              </span>
            </div>
          </div>
        </div>

        <div className="blk" id="compute-telemetry-cache-layers">
          <div className="bh">
            <b>Cache Layers</b>
            <span className="mono">{tierTotalReads > 0 ? `${tierTotalReads} reads` : "Idle"}</span>
          </div>
          <div className="grid3" aria-label="Cache layers">
            <div className="tele-card">
              <div className="tele-head">
                <span>This Machine CAS</span>
                <span className="mono">{tierLocalHits} hits</span>
              </div>
              <b className="tele-val">{tierLocalPct !== undefined ? `${tierLocalPct}%` : "—"}</b>
              <Sparkline
                values={tierLocalSeries}
                max={100}
                label="This Machine CAS hit rate trend"
                tone="accent"
              />
              <span className="tele-sub mono">
                {formatBytes(cacheStats?.bytes_local ?? 0)} served
              </span>
            </div>

            <div className="tele-card">
              <div className="tele-head">
                <span>LAN Peer Cache</span>
                <span className={`mono${tierCircuitOpens > 0 ? " pillx amber" : ""}`}>
                  {tierCircuitOpens > 0 ? `${tierCircuitOpens} circuit open` : `${tierLanHits} hits`}
                </span>
              </div>
              <b className="tele-val">{tierLanPct !== undefined ? `${tierLanPct}%` : "—"}</b>
              <Sparkline
                values={tierLanSeries}
                max={100}
                label="LAN Peer Cache hit rate trend"
                tone={tierCircuitOpens > 0 ? "amber" : "default"}
              />
              <span className="tele-sub mono">
                {formatBytes(cacheStats?.bytes_lan ?? 0)} served
              </span>
            </div>

            <div className="tele-card">
              <div className="tele-head">
                <span>Hub Cache</span>
                <span className="mono">{tierHubFetches} fetches</span>
              </div>
              <b className="tele-val">{tierHubPct !== undefined ? `${tierHubPct}%` : "—"}</b>
              <Sparkline values={tierHubSeries} max={100} label="Hub Cache fetch share trend" />
              <span className="tele-sub mono">
                {formatBytes(cacheStats?.bytes_hub ?? 0)} transferred
              </span>
            </div>
          </div>
        </div>

        <div className="blk">
          <div className="bh">
            <b>Role &amp; Sharing</b>
            <span>{roleLabel(daemon.role)}</span>
          </div>
          <div className="srow srow-toggle">
            <div className="lab2">
              <b>Share local compute</b>
              {!isClient && <small>Drain stops new jobs and lets active work finish. Pause or switch off to cancel active work and close shells. Both persist after restart.</small>}
              {(isClient || !daemon.running) && (
                <small>{isClient ? "Sharing is optional. Set limits below." : "Daemon offline."}</small>
              )}
            </div>
            <div className="ctrl">
              <span className="mono t3">{daemon.sharing_enabled ? "On" : "Off"}</span>
              <Toggle
                label="Share local compute"
                on={daemon.sharing_enabled}
                disabled={!canShare || busy}
                onChange={(next) => void handleToggleSharing(next)}
              />
            </div>
          </div>

          <div className="srow srow-toggle">
            <div className="lab2">
              <b>Start daemon on login</b>
              <small>
                {serviceLoading
                  ? "Checking OS service configuration..."
                  : serviceError
                    ? `Service status unavailable (${serviceError})`
                    : serviceStatus?.detail}
              </small>
            </div>
            <div className="ctrl">
              <span className="mono t3">{serviceStatus?.installed ? "On" : "Off"}</span>
              <Toggle
                label="Start daemon on login"
                on={Boolean(serviceStatus?.installed)}
                disabled={
                  serviceLoading ||
                  serviceBusy ||
                  serviceStatus === null ||
                  serviceStatus.platform === "browser"
                }
                onChange={(next) => void handleToggleStartOnLogin(next)}
              />
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Local Hard Ceiling</b>
              <small>
                <span className="mono">node-policy.toml</span> · CLI{" "}
                <span className="mono">--ceiling</span> only
              </small>
            </div>
            <div className="ctrl mono t2">
              {ceiling.max_cpu_cores} {ceiling.max_cpu_cores === 1 ? "core" : "cores"} (
              {ceiling.max_cpu_percent}%) · {formatBytes(ceiling.max_memory_bytes)} RAM ·{" "}
              {sandboxLabel(ceiling.max_sandbox)} max ·{" "}
              {ceiling.allow_shell ? "Shell allowed" : "Shell disabled"}
            </div>
          </div>
        </div>

        <div className="blk">
          <div className="bh">
            <b>Active Resource Budget</b>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>CPU Cores</b>
              <small>
                Max {ceilingCpuMax} {ceilingCpuMax === 1 ? "core" : "cores"}
              </small>
            </div>
            <div className="ctrl slider-row">
              <input
                aria-label="CPU cores"
                className="range"
                type="range"
                min={1}
                max={ceilingCpuMax}
                value={Math.min(draft.max_cpu_cores, ceilingCpuMax)}
                disabled={!canEditBudget || busy}
                onChange={(e) => {
                  const nextMaxCpu = Math.min(ceilingCpuMax, Math.max(1, Number(e.target.value)));
                  setDraft({
                    ...draft,
                    max_cpu_cores: nextMaxCpu,
                    free_cpu_cores: nextMaxCpu,
                  });
                }}
              />
              <span className="mono slider-val">
                {Math.min(draft.max_cpu_cores, ceilingCpuMax)} / {ceilingCpuMax}
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>CPU Share (%)</b>
              <small>Max {ceilingCpuPctMax}%</small>
            </div>
            <div className="ctrl slider-row">
              <input
                aria-label="CPU percent"
                className="range"
                type="range"
                min={10}
                max={ceilingCpuPctMax}
                step={5}
                value={Math.min(draft.max_cpu_percent, ceilingCpuPctMax)}
                disabled={!canEditBudget || busy}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    max_cpu_percent: Math.min(
                      ceilingCpuPctMax,
                      Math.max(10, Number(e.target.value)),
                    ),
                  })
                }
              />
              <span className="mono slider-val">
                {Math.min(draft.max_cpu_percent, ceilingCpuPctMax)}%
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Memory Cap</b>
              <small>Max {formatBytes(ceiling.max_memory_bytes)}</small>
            </div>
            <div className="ctrl slider-row">
              <input
                aria-label="Memory GiB"
                className="range"
                type="range"
                min={1}
                max={ceilingMemGib}
                value={draftMemGib}
                disabled={!canEditBudget || busy}
                onChange={(e) => {
                  const nextMaxMem = Math.min(
                    ceiling.max_memory_bytes,
                    Math.max(1, Number(e.target.value)) * GIB,
                  );
                  setDraft({
                    ...draft,
                    max_memory_bytes: nextMaxMem,
                    free_memory_bytes: nextMaxMem,
                  });
                }}
              />
              <span className="mono slider-val">
                {draftMemGib} / {ceilingMemGib} GiB
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Storage Cache Quota</b>
              <small>Max {formatBytes(ceiling.max_storage_bytes)}</small>
            </div>
            <div className="ctrl slider-row">
              <input
                aria-label="Storage GiB"
                className="range"
                type="range"
                min={1}
                max={ceilingStorageGib}
                value={draftStorageGib}
                disabled={!canEditBudget || busy}
                onChange={(e) => {
                  const nextMaxStorage = Math.min(
                    ceiling.max_storage_bytes,
                    Math.max(1, Number(e.target.value)) * GIB,
                  );
                  setDraft({
                    ...draft,
                    max_storage_bytes: nextMaxStorage,
                    free_storage_bytes: nextMaxStorage,
                  });
                }}
              />
              <span className="mono slider-val">
                {draftStorageGib} / {ceilingStorageGib} GiB
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Max Concurrent Leases</b>
              <small>
                Max {ceilingLeasesMax} {ceilingLeasesMax === 1 ? "lease" : "leases"}
              </small>
            </div>
            <div className="ctrl slider-row">
              <input
                aria-label="Max concurrent leases"
                className="range"
                type="range"
                min={1}
                max={ceilingLeasesMax}
                value={draftLeases}
                disabled={!canEditBudget || busy}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    max_concurrent_leases: Math.min(
                      ceilingLeasesMax,
                      Math.max(1, Number(e.target.value)),
                    ),
                  })
                }
              />
              <span className="mono slider-val">
                {draftLeases} / {ceilingLeasesMax}
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Politeness Mode</b>
            </div>
            <div className="ctrl">
              <div className="segx" role="group" aria-label="Politeness mode">
                {(["dedicated", "shared", "idle_only"] as const).map((mode: PolitenessMode) => {
                  const allowed = ceiling.allowed_politeness_modes.includes(mode);
                  return (
                    <button
                      key={mode}
                      type="button"
                      aria-pressed={draft.politeness_mode === mode}
                      disabled={!canEditBudget || !allowed || busy}
                      onClick={() => setDraft({ ...draft, politeness_mode: mode })}
                    >
                      {politenessLabel(mode)}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Sandbox Isolation</b>
              {!processAllowed && <small>Container only</small>}
            </div>
            <div className="ctrl">
              <div className="segx" role="group" aria-label="Sandbox isolation">
                {(["container", "process"] as const).map((kind: SandboxKind) => {
                  const allowed = kind === "container" || processAllowed;
                  return (
                    <button
                      key={kind}
                      type="button"
                      aria-pressed={draft.sandbox === kind}
                      disabled={!canEditBudget || !allowed || busy}
                      onClick={() => setDraft({ ...draft, sandbox: kind })}
                    >
                      {sandboxLabel(kind)}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", alignItems: "center", paddingTop: "8px" }}>
            <button
              type="button"
              className="btn"
              disabled={!canEditBudget || busy}
              onClick={() => void handleApplyBudget()}
            >
              Apply Budget
            </button>
            <button
              type="button"
              className="ghost"
              disabled={!canEditBudget || busy}
              onClick={() => setDraft(clampDraftToCeiling(daemon.active_budget, daemon))}
            >
              Reset
            </button>
            <span className="inline-note">
              Timeout {formatDurationSecs(ceiling.max_job_timeout_secs)} · Containers{" "}
              {daemon.capabilities.has_container_runtime ? "Available" : "Unavailable"}
            </span>
          </div>
          {isClient && !eligibility && (
            <div className="card">
              <h3>Share this machine</h3>
              <p className="inline-note">Applying a budget alone leaves sharing off.</p>
              {review !== consent ? (
                <button type="button" className="ghost" disabled={busy} onClick={() => setReview(consent)}>Review sharing</button>
              ) : (
                <>
                  <p>Allow jobs from this account to run here and read their decrypted inputs. Sharing stays on after restart until you stop it.</p>
                  <p className="mono">{draft.max_cpu_cores} cores · {draft.max_cpu_percent}% CPU · {formatBytes(draft.max_memory_bytes)} RAM · {formatBytes(draft.max_storage_bytes)} storage · {draftLeases} concurrent jobs</p>
                  <p>{sandboxLabel(draft.sandbox)} · {draft.gpu_enabled ? "GPU allowed" : "GPU off"} · {draft.allow_bridge_network ? "Bridge network allowed" : "Bridge network off"} · {ceiling.allow_shell ? "Remote shell allowed" : "Remote shell off"}</p>
                  {draft.sandbox === "process" && <p role="alert">Process jobs run directly on this host. Use only workloads you trust.</p>}
                  <button type="button" className="btn" disabled={busy} onClick={() => void enableWorker()}>Enable sharing</button>
                  <button type="button" className="ghost" disabled={busy} onClick={() => setReview(null)}>Keep client only</button>
                </>
              )}
            </div>
          )}
        </div>

        <div className="blk">
          <div className="bh">
            <b>Quiet Hours &amp; Wake-on-LAN</b>
          </div>
          <form className="card" onSubmit={(e) => void handleSaveScheduleAndWol(e)}>
            <div className="srow srow-toggle" style={{ borderTop: 0, paddingTop: 0 }}>
              <div className="lab2">
                <b>Enable quiet hours</b>
              </div>
              <div className="ctrl">
                <span className="mono t3">{quietEnabled ? "On" : "Off"}</span>
                <Toggle
                  label="Enable quiet hours"
                  on={quietEnabled}
                  disabled={isRevoked || scheduleBusy}
                  onChange={(next) => {
                    setQuietEnabled(next);
                    setScheduleDirty(true);
                  }}
                />
              </div>
            </div>

            <div className="quiet-wol-grid">
              <label>
                <span>Start Hour</span>
                <select
                  aria-label="Quiet hours start"
                  className="field"
                  value={quietStart}
                  disabled={isRevoked || scheduleBusy}
                  onChange={(e) => {
                    setQuietStart(Number(e.target.value));
                    setScheduleDirty(true);
                  }}
                >
                  {Array.from({ length: 24 }, (_, hr) => (
                    <option key={hr} value={hr}>
                      {String(hr).padStart(2, "0")}:00
                    </option>
                  ))}
                </select>
              </label>
              <label>
                <span>End Hour</span>
                <select
                  aria-label="Quiet hours end"
                  className="field"
                  value={quietEnd}
                  disabled={isRevoked || scheduleBusy}
                  onChange={(e) => {
                    setQuietEnd(Number(e.target.value));
                    setScheduleDirty(true);
                  }}
                >
                  {Array.from({ length: 24 }, (_, hr) => (
                    <option key={hr} value={hr}>
                      {String(hr).padStart(2, "0")}:00
                    </option>
                  ))}
                </select>
              </label>
              <label className="quiet-wol-mac">
                <span>Wake-on-LAN MAC (optional)</span>
                <input
                  aria-label="Wake-on-LAN MAC"
                  className="field mono"
                  type="text"
                  placeholder="AA:BB:CC:DD:EE:FF"
                  value={wolMac}
                  disabled={isRevoked || scheduleBusy}
                  onChange={(e) => {
                    setWolMac(e.target.value);
                    setScheduleDirty(true);
                  }}
                />
              </label>
            </div>

            <div className="auth-form-foot">
              <button type="submit" className="btn" disabled={isRevoked || scheduleBusy}>
                {scheduleBusy ? "Saving..." : "Save Schedule & WoL"}
              </button>
            </div>
          </form>
        </div>

        <div className="grid2">
          <div className="card">
            <div className="card-h">
              <h3>Local CAS Cache</h3>
              <button
                type="button"
                className="ghost"
                disabled={!daemon.running || busy}
                onClick={() => void handlePruneCache()}
              >
                <Icon name="trash" small />
                Prune Cache
              </button>
            </div>
            <div
              className="meter"
              role="progressbar"
              aria-label="Cache usage"
              aria-valuenow={cachePct}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <i style={{ width: `${cachePct}%` }} />
            </div>
            <div className="kv">
              <span>Used / Quota</span>
              <b className="mono">
                {formatBytes(daemon.cache.used_bytes)} /{" "}
                {formatBytes(daemon.cache.max_storage_bytes)}
              </b>
            </div>
            <div className="kv">
              <span>Blobs</span>
              <b className="mono">{daemon.cache.blob_count}</b>
            </div>
            <div className="kv">
              <span>Warm Cache Volumes</span>
              <b className="mono">
                {formatBytes(daemon.cache.warm_cache_bytes)} · {daemon.cache.warm_cache_entries}{" "}
                {daemon.cache.warm_cache_entries === 1 ? "entry" : "entries"} ·{" "}
                {daemon.cache.warm_cache_pinned} pinned
              </b>
            </div>
            <div className="kv">
              <span>Host Free / Min Guard</span>
              <b className="mono">
                {formatBytes(daemon.cache.host_free_bytes)} /{" "}
                {formatBytes(daemon.cache.min_free_disk_bytes)}
              </b>
            </div>
            <div className="kv">
              <span>Directory</span>
              <b className="mono path-wrap">{daemon.cache.data_dir}</b>
            </div>
          </div>

          <div className="card">
            <div className="card-h">
              <h3>Active Leases</h3>
              <span className="pillx">{daemon.active_leases.length}</span>
            </div>
            {daemon.active_leases.length === 0 ? (
              <p className="t3" style={{ fontSize: "12.5px" }}>
                No active leases
              </p>
            ) : (
              <div className="tbl">
                {daemon.active_leases.map((lease) => (
                  <div className="kv" key={`${lease.job_id}-${lease.lease_id}`}>
                    <span className="mono">
                      {lease.job_id} · {lease.shard_id}
                    </span>
                    <b className="mono">lease #{lease.lease_id}</b>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
