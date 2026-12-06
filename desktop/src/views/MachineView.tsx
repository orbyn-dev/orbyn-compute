import { useEffect, useState } from "react";
import { Icon } from "../components/Icon";
import { Toggle } from "../components/Toggle";
import { bridge, type ComputeBridge } from "../lib/bridge";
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
  DaemonStatusView,
  NodeBudget,
  NodeControlAction,
  PolitenessMode,
  SandboxKind,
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
    sandbox,
    gpu_enabled: ceiling.gpu_enabled && budget.gpu_enabled,
    allow_bridge_network: ceiling.allow_bridge_network && budget.allow_bridge_network,
  };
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (daemon) {
      setDraft(clampDraftToCeiling(daemon.active_budget, daemon));
    }
  }, [daemon]);

  if (!daemon || !draft) {
    return (
      <>
        <div className="ph">
          <h1>This Machine</h1>
          <span className="sub">Loading local node policy…</span>
        </div>
        <div className="empty">
          <h3>Loading machine policy…</h3>
          <p>Inspecting local node daemon IPC and hardware capabilities.</p>
        </div>
      </>
    );
  }

  const isClient = daemon.role === "client";
  const isRevoked = daemon.status === "revoked";
  const canShare = daemon.running && !isClient && !isRevoked;
  const canEditBudget = daemon.running && !isRevoked;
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

  const tone = nodeStatusTone(daemon.status);
  const processAllowed = ceiling.max_sandbox === "process";

  return (
    <>
      <div className="ph">
        <h1>This Machine</h1>
        <span className="sub">
          {daemon.capabilities.os}/{daemon.capabilities.arch} · {daemon.capabilities.cpu_cores}{" "}
          detected cores · {formatBytes(daemon.capabilities.total_memory_bytes)} RAM
        </span>
        <div className="acts">
          <span className={`pillx ${tone === "neutral" ? "" : tone}`}>
            {daemon.running ? statusLabel(daemon.status) : "Daemon Offline"}
          </span>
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
              This machine is configured as <b>Client</b>. Remote job execution is disabled locally;
              run <span className="mono">orbyn-compute node init --role both</span> on this host to
              allow sharing.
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
              Host free space ({formatBytes(daemon.cache.host_free_bytes)}) is below the minimum
              guard ({formatBytes(daemon.cache.min_free_disk_bytes)}). New leases are paused.
            </span>
          </div>
        )}

        <div className="blk">
          <div className="bh">
            <b>Role &amp; Sharing</b>
            <span>Local-only policy · {roleLabel(daemon.role)}</span>
          </div>
          <div className="srow">
            <div className="lab2">
              <b>Share local compute</b>
              <small>
                {isClient
                  ? "Blocked while local role is Client."
                  : daemon.running
                    ? "Accept encrypted shard leases up to the active budget below."
                    : "Start the local daemon to toggle sharing."}
              </small>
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

          <div className="srow">
            <div className="lab2">
              <b>Local Hard Ceiling</b>
              <small>
                Enforced by <span className="mono">node-policy.toml</span>. Editable only via local
                CLI (<span className="mono">orbyn-compute node limits set --ceiling</span>).
              </small>
            </div>
            <div className="ctrl mono t2">
              {ceiling.max_cpu_cores} cores ({ceiling.max_cpu_percent}%) ·{" "}
              {formatBytes(ceiling.max_memory_bytes)} RAM ·{" "}
              {sandboxLabel(ceiling.max_sandbox)} max
            </div>
          </div>
        </div>

        <div className="blk">
          <div className="bh">
            <b>Active Resource Budget</b>
            <span>Capped at local ceiling</span>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>CPU Cores</b>
              <small>Up to {ceilingCpuMax} core(s) allowed by local ceiling.</small>
            </div>
            <div className="ctrl" style={{ width: "260px" }}>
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
              <span className="mono" style={{ minWidth: "56px", textAlign: "right" }}>
                {Math.min(draft.max_cpu_cores, ceilingCpuMax)} / {ceilingCpuMax}
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>CPU Share (%)</b>
              <small>Ceiling cap: {ceilingCpuPctMax}%.</small>
            </div>
            <div className="ctrl" style={{ width: "260px" }}>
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
              <span className="mono" style={{ minWidth: "56px", textAlign: "right" }}>
                {Math.min(draft.max_cpu_percent, ceilingCpuPctMax)}%
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Memory Cap</b>
              <small>Ceiling cap: {formatBytes(ceiling.max_memory_bytes)}.</small>
            </div>
            <div className="ctrl" style={{ width: "260px" }}>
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
              <span className="mono" style={{ minWidth: "74px", textAlign: "right" }}>
                {draftMemGib} / {ceilingMemGib} GiB
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Storage Cache Quota</b>
              <small>Ceiling cap: {formatBytes(ceiling.max_storage_bytes)}.</small>
            </div>
            <div className="ctrl" style={{ width: "260px" }}>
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
              <span className="mono" style={{ minWidth: "74px", textAlign: "right" }}>
                {draftStorageGib} / {ceilingStorageGib} GiB
              </span>
            </div>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Politeness Mode</b>
              <small>Allowed modes are restricted by your local ceiling.</small>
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
              <small>
                {processAllowed
                  ? "Process sandbox opted in by local ceiling."
                  : "Locked to Container by local ceiling."}
              </small>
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

          <div style={{ display: "flex", gap: "8px", alignItems: "center", paddingTop: "8px" }}>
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
              Max timeout: {formatDurationSecs(ceiling.max_job_timeout_secs)} · Container runtime:{" "}
              {daemon.capabilities.has_container_runtime ? "Available" : "Unavailable"}
            </span>
          </div>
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
              <span>Host Free / Min Guard</span>
              <b className="mono">
                {formatBytes(daemon.cache.host_free_bytes)} /{" "}
                {formatBytes(daemon.cache.min_free_disk_bytes)}
              </b>
            </div>
            <div className="kv">
              <span>Directory</span>
              <b className="mono" style={{ maxWidth: "220px", overflow: "hidden", textOverflow: "ellipsis" }}>
                {daemon.cache.data_dir}
              </b>
            </div>
          </div>

          <div className="card">
            <div className="card-h">
              <h3>Active Leases</h3>
              <span className="pillx">{daemon.active_leases.length}</span>
            </div>
            {daemon.active_leases.length === 0 ? (
              <p className="t3" style={{ fontSize: "12.5px" }}>
                No active shard leases running on this machine.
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
