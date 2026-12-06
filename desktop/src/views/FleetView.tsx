import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { bridge, type ComputeBridge } from "../lib/bridge";
import {
  formatBytes,
  nodeStatusTone,
  politenessLabel,
  roleLabel,
  sandboxLabel,
  shortId,
  statusLabel,
} from "../lib/format";
import type {
  DaemonStatusView,
  NodeBudget,
  NodeControlAction,
  PolitenessMode,
  RegisteredNode,
  SandboxKind,
} from "../lib/types";

const GIB = 1024 ** 3;

const clampPercent = (val: number | undefined): number | undefined =>
  val === undefined || !Number.isFinite(val) ? undefined : Math.min(100, Math.max(0, Math.round(val)));

export function FleetView({
  daemon,
  bridgeApi = bridge,
}: {
  daemon: DaemonStatusView | null;
  bridgeApi?: ComputeBridge;
}) {
  const [nodes, setNodes] = useState<RegisteredNode[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [budgetDraft, setBudgetDraft] = useState<NodeBudget | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const inFlightCountRef = useRef(0);

  const loggedIn = Boolean(daemon?.auth.logged_in);

  const refresh = useCallback(
    async (silent = false) => {
      if (!loggedIn) {
        requestSeqRef.current += 1;
        setNodes([]);
        setError(null);
        setLoading(false);
        return;
      }
      if (silent && inFlightCountRef.current > 0) {
        return;
      }
      const seq = ++requestSeqRef.current;
      inFlightCountRef.current += 1;
      if (!silent) {
        setLoading(true);
        setError(null);
      }
      try {
        const resp = await bridgeApi.listFleetNodes();
        if (seq !== requestSeqRef.current) return;
        setNodes(resp.nodes);
        setError(null);
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        inFlightCountRef.current = Math.max(0, inFlightCountRef.current - 1);
        if (!silent && seq === requestSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [bridgeApi, loggedIn],
  );

  useEffect(() => {
    void refresh(false);
  }, [refresh]);

  useEffect(() => {
    if (!loggedIn) return;
    const poll = () => {
      if (document.visibilityState === "visible") {
        void refresh(true);
      }
    };
    const timer = window.setInterval(poll, 3000);
    document.addEventListener("visibilitychange", poll);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", poll);
    };
  }, [loggedIn, refresh]);

  const handleControl = async (deviceId: string, action: NodeControlAction) => {
    setActionBusyId(deviceId);
    setError(null);
    setNotice(null);
    try {
      await bridgeApi.remoteControlNode(deviceId, action);
      setNotice(`Sent ${action} to ${shortId(deviceId, 10)}`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusyId(null);
    }
  };

  const openBudgetEditor = (node: RegisteredNode) => {
    if (editingId === node.device_id) {
      setEditingId(null);
      setBudgetDraft(null);
      return;
    }
    setEditingId(node.device_id);
    setBudgetDraft({ ...node.budget });
  };

  const handleSaveBudget = async (deviceId: string) => {
    if (!budgetDraft) return;
    setActionBusyId(deviceId);
    setError(null);
    setNotice(null);
    try {
      await bridgeApi.remoteUpdateBudget(deviceId, budgetDraft);
      setEditingId(null);
      setBudgetDraft(null);
      setNotice(`Updated remote budget for ${shortId(deviceId, 10)}`);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusyId(null);
    }
  };

  const readyCount = nodes.filter((n) => n.status === "ready").length;
  const totalCpu = nodes.reduce((acc, n) => acc + n.budget.max_cpu_cores, 0);
  const freeCpu = nodes.reduce((acc, n) => acc + n.budget.free_cpu_cores, 0);
  const totalRam = nodes.reduce((acc, n) => acc + n.budget.max_memory_bytes, 0);
  const freeRam = nodes.reduce((acc, n) => acc + n.budget.free_memory_bytes, 0);

  return (
    <>
      <div className="ph">
        <h1>Fleet</h1>
        <span className="sub">
          {loggedIn
            ? `${nodes.length} node${nodes.length === 1 ? "" : "s"} on ${daemon?.auth.hub_url ?? "Hub"}`
            : "Signed out"}
        </span>
        <div className="acts">
          {loggedIn && (
            <span className="pillx on" aria-label="Live fleet updates">
              <span className="dot on" aria-hidden="true" />
              Live
            </span>
          )}
          <button
            type="button"
            className="ghost"
            onClick={() => void refresh(false)}
            disabled={!loggedIn || loading}
          >
            <Icon name="refresh" small />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {!loggedIn ? (
        <div className="empty">
          <h3>Sign in to view your compute fleet</h3>
          <p>
            Authenticate locally with <span className="mono">orbyn-compute login</span> to list
            registered nodes, inspect capacity, and pause or drain workers across your account.
          </p>
        </div>
      ) : (
        <div className="pad">
          {error && (
            <div className="ask error" role="alert">
              <span className="lab">
                <Icon name="alert" small />
                Hub unreachable
              </span>
              <span className="msg">{error}</span>
              <div className="acts">
                <button type="button" className="ghost" onClick={() => void refresh()}>
                  Retry
                </button>
              </div>
            </div>
          )}

          {notice && (
            <div className="ask" role="status">
              <span className="lab">
                <Icon name="ok" small />
                Updated
              </span>
              <span className="msg">{notice}</span>
            </div>
          )}

          <div className="grid4">
            <div className="stat">
              <small>Registered Nodes</small>
              <b>{nodes.length}</b>
            </div>
            <div className="stat">
              <small>Ready</small>
              <b>{readyCount}</b>
            </div>
            <div className="stat">
              <small>Free / Max CPU</small>
              <b>
                {freeCpu} / {totalCpu} cores
              </b>
            </div>
            <div className="stat">
              <small>Free / Max RAM</small>
              <b>
                {formatBytes(freeRam)} / {formatBytes(totalRam)}
              </b>
            </div>
          </div>

          {nodes.length === 0 && !error ? (
            <div className="empty">
              <h3>No nodes registered yet</h3>
              <p>
                Initialize a machine as <span className="mono">node</span> or{" "}
                <span className="mono">both</span> and start the daemon with{" "}
                <span className="mono">orbyn-compute node start</span>.
              </p>
            </div>
          ) : (
            <div className="blk">
              <div className="bh">
                <b>Connected &amp; Registered Machines</b>
                <span>Remote controls obey each node&apos;s local ceiling</span>
              </div>
              <div className="table-wrap">
                <table className="data-table fleet-table">
                  <colgroup>
                    <col />
                    <col style={{ width: "72px" }} />
                    <col style={{ width: "96px" }} />
                    <col />
                    <col />
                    <col />
                    <col style={{ width: "244px" }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>CPU</th>
                      <th>Memory</th>
                      <th>GPU &amp; Leases</th>
                      <th className="col-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody>
                    {nodes.map((node) => {
                      const canControl = node.role !== "client" && node.status !== "revoked";
                      const busy = actionBusyId === node.device_id;
                      const tone = nodeStatusTone(node.status);
                      const isEditing = editingId === node.device_id && budgetDraft !== null;
                      const displayName = node.name.trim()
                        ? node.name
                        : shortId(node.device_id, 14);
                      const cpuPct = clampPercent(node.capabilities.cpu_usage_percent);
                      const memUsed = node.capabilities.memory_used_bytes;
                      const memTotal = node.capabilities.total_memory_bytes;
                      const memPct =
                        memUsed !== undefined && memTotal > 0
                          ? Math.min(100, Math.max(0, Math.round((memUsed / memTotal) * 100)))
                          : undefined;
                      const gpus = node.capabilities.gpu_devices;
                      const gpuPct = clampPercent(node.capabilities.gpu_usage_percent);
                      const vramUsed = node.capabilities.vram_used_bytes;
                      const vramTotal = node.capabilities.total_vram_bytes;
                      const leaseCount = node.capabilities.active_lease_count ?? 0;
                      const gpuSummary =
                        gpus.length > 0
                          ? `${gpus[0]}${gpus.length > 1 ? ` +${gpus.length - 1}` : ""}`
                          : "No GPU";
                      return (
                        <Fragment key={node.device_id}>
                          <tr className="data-row">
                            <td>
                              <div className="truncate" style={{ fontWeight: 500 }} title={displayName}>
                                {displayName}
                              </div>
                              <div className="mono t3 truncate">
                                {shortId(node.device_id, 14)} · {node.capabilities.os}/
                                {node.capabilities.arch}
                              </div>
                            </td>
                            <td>{roleLabel(node.role)}</td>
                            <td>
                              <span className={`pillx ${tone === "neutral" ? "" : tone}`}>
                                {statusLabel(node.status)}
                              </span>
                            </td>
                            <td className="num">
                              {cpuPct !== undefined ? (
                                <div className="meter-row" style={{ marginBottom: "4px" }}>
                                  <div
                                    className="meter"
                                    role="progressbar"
                                    aria-label={`CPU usage ${displayName}`}
                                    aria-valuenow={cpuPct}
                                    aria-valuemin={0}
                                    aria-valuemax={100}
                                  >
                                    <i style={{ width: `${cpuPct}%` }} />
                                  </div>
                                  <span className="mono">{cpuPct}%</span>
                                </div>
                              ) : null}
                              <div className="truncate" style={{ fontSize: "12px" }}>
                                {node.budget.free_cpu_cores}/{node.budget.max_cpu_cores} cores (
                                {node.budget.max_cpu_percent}%)
                              </div>
                              <div className="t3 truncate" style={{ fontSize: "11.5px" }}>
                                {politenessLabel(node.budget.politeness_mode)}
                                {node.capabilities.disk_pressure ? " · Disk pressure" : ""}
                              </div>
                            </td>
                            <td className="num">
                              {memPct !== undefined && memUsed !== undefined ? (
                                <>
                                  <div className="truncate" style={{ fontSize: "12px" }}>
                                    {formatBytes(memUsed)} / {formatBytes(memTotal)}
                                  </div>
                                  <div className="meter-row" style={{ margin: "4px 0" }}>
                                    <div
                                      className="meter"
                                      role="progressbar"
                                      aria-label={`Memory usage ${displayName}`}
                                      aria-valuenow={memPct}
                                      aria-valuemin={0}
                                      aria-valuemax={100}
                                    >
                                      <i style={{ width: `${memPct}%` }} />
                                    </div>
                                    <span className="mono">{memPct}%</span>
                                  </div>
                                </>
                              ) : (
                                <div className="truncate">
                                  {formatBytes(node.budget.free_memory_bytes)} /{" "}
                                  {formatBytes(node.budget.max_memory_bytes)}
                                </div>
                              )}
                              <div className="t3 truncate" style={{ fontSize: "11.5px" }}>
                                {sandboxLabel(node.budget.sandbox)}
                              </div>
                            </td>
                            <td className="num">
                              <div className="truncate" style={{ fontSize: "12px" }} title={gpus.join(", ")}>
                                {gpuSummary}
                                {gpuPct !== undefined ? ` · ${gpuPct}%` : ""}
                              </div>
                              {vramTotal > 0 ? (
                                <div className="t3 truncate" style={{ fontSize: "11.5px" }}>
                                  {vramUsed !== undefined ? formatBytes(vramUsed) : "—"} /{" "}
                                  {formatBytes(vramTotal)} VRAM
                                </div>
                              ) : gpus.length > 0 && node.capabilities.os === "macos" ? (
                                <div className="t3 truncate" style={{ fontSize: "11.5px" }}>
                                  Unified Memory
                                </div>
                              ) : null}
                              <div className="t3 mono truncate" style={{ fontSize: "11.5px" }}>
                                {leaseCount} active lease{leaseCount === 1 ? "" : "s"}
                              </div>
                            </td>
                            <td className="col-right">
                              <div className="row-acts">
                                {canControl ? (
                                  <>
                                    {node.status === "ready" ? (
                                      <>
                                        <button
                                          type="button"
                                          className="ghost"
                                          disabled={busy}
                                          onClick={() => void handleControl(node.device_id, "pause")}
                                        >
                                          <Icon name="pause" small />
                                          Pause
                                        </button>
                                        <button
                                          type="button"
                                          className="ghost"
                                          disabled={busy}
                                          onClick={() => void handleControl(node.device_id, "drain")}
                                        >
                                          Drain
                                        </button>
                                      </>
                                    ) : (
                                      <button
                                        type="button"
                                        className="ghost"
                                        disabled={busy}
                                        onClick={() => void handleControl(node.device_id, "resume")}
                                      >
                                        <Icon name="play" small />
                                        Resume
                                      </button>
                                    )}
                                    <button
                                      type="button"
                                      className="ghost"
                                      disabled={busy}
                                      onClick={() => openBudgetEditor(node)}
                                    >
                                      <Icon name="sliders" small />
                                      Budget
                                    </button>
                                  </>
                                ) : (
                                  <span className="t3" style={{ fontSize: "12px" }}>
                                    Local-only
                                  </span>
                                )}
                              </div>
                            </td>
                          </tr>
                          {isEditing && budgetDraft && (
                            <tr className="drawer-row">
                              <td colSpan={7}>
                                <div className="budget-drawer">
                                  <label>
                                    CPU cores
                                    <input
                                      className="field"
                                      type="number"
                                      min={1}
                                      max={Math.max(1, node.capabilities.cpu_cores || 64)}
                                      value={budgetDraft.max_cpu_cores}
                                      onChange={(e) => {
                                        const nextMaxCpu = Math.max(1, Number(e.target.value) || 1);
                                        setBudgetDraft({
                                          ...budgetDraft,
                                          max_cpu_cores: nextMaxCpu,
                                          free_cpu_cores: nextMaxCpu,
                                        });
                                      }}
                                    />
                                  </label>
                                  <label>
                                    CPU %
                                    <input
                                      className="field"
                                      type="number"
                                      min={10}
                                      max={100}
                                      value={budgetDraft.max_cpu_percent}
                                      onChange={(e) =>
                                        setBudgetDraft({
                                          ...budgetDraft,
                                          max_cpu_percent: Math.min(
                                            100,
                                            Math.max(10, Number(e.target.value) || 10),
                                          ),
                                        })
                                      }
                                    />
                                  </label>
                                  <label>
                                    RAM (GiB)
                                    <input
                                      className="field"
                                      type="number"
                                      min={1}
                                      max={1024}
                                      value={Math.max(
                                        1,
                                        Math.round(budgetDraft.max_memory_bytes / GIB),
                                      )}
                                      onChange={(e) => {
                                        const nextMaxMem =
                                          Math.max(1, Number(e.target.value) || 1) * GIB;
                                        setBudgetDraft({
                                          ...budgetDraft,
                                          max_memory_bytes: nextMaxMem,
                                          free_memory_bytes: nextMaxMem,
                                        });
                                      }}
                                    />
                                  </label>
                                  <label>
                                    Mode
                                    <select
                                      className="field"
                                      value={budgetDraft.politeness_mode}
                                      onChange={(e) =>
                                        setBudgetDraft({
                                          ...budgetDraft,
                                          politeness_mode: e.target.value as PolitenessMode,
                                        })
                                      }
                                    >
                                      <option value="dedicated">Dedicated</option>
                                      <option value="shared">Shared</option>
                                      <option value="idle_only">Idle-only</option>
                                    </select>
                                  </label>
                                  <label>
                                    Sandbox
                                    <select
                                      className="field"
                                      value={budgetDraft.sandbox}
                                      onChange={(e) =>
                                        setBudgetDraft({
                                          ...budgetDraft,
                                          sandbox: e.target.value as SandboxKind,
                                        })
                                      }
                                    >
                                      <option value="container">Container</option>
                                      <option value="process">Process</option>
                                    </select>
                                  </label>
                                  <button
                                    type="button"
                                    className="btn"
                                    disabled={busy}
                                    onClick={() => void handleSaveBudget(node.device_id)}
                                  >
                                    Apply Remote Budget
                                  </button>
                                  <button
                                    type="button"
                                    className="ghost"
                                    onClick={() => {
                                      setEditingId(null);
                                      setBudgetDraft(null);
                                    }}
                                  >
                                    Cancel
                                  </button>
                                  <span className="inline-note">
                                    Target node clamps requests to its local hard ceiling.
                                  </span>
                                </div>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </>
  );
}
