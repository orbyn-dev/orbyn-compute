import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { TerminalDrawer } from "../components/TerminalDrawer";
import { bridge, getRuntimeMode, type ComputeBridge } from "../lib/bridge";
import {
  formatBytes,
  nodeStatusTone,
  shortId,
  statusLabel,
} from "../lib/format";
import type {
  DaemonStatusView,
  NodeBudget,
  NodeControlAction,
  PolitenessMode,
  RegisteredNode,
  RuntimeMode,
  SandboxKind,
} from "../lib/types";

const GIB = 1024 ** 3;

const clampPercent = (val: number | undefined): number | undefined =>
  val === undefined || !Number.isFinite(val) ? undefined : Math.min(100, Math.max(0, Math.round(val)));

export function FleetView({
  daemon,
  bridgeApi = bridge,
  runtimeMode,
  onConnectHub,
}: {
  daemon: DaemonStatusView | null;
  bridgeApi?: ComputeBridge;
  runtimeMode?: RuntimeMode;
  onConnectHub?: () => void;
}) {
  const effectiveMode: RuntimeMode =
    runtimeMode ?? (bridgeApi === bridge ? getRuntimeMode() : "desktop");
  const webMode = effectiveMode === "web";
  const [nodes, setNodes] = useState<RegisteredNode[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [actionBusyId, setActionBusyId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [budgetDraft, setBudgetDraft] = useState<NodeBudget | null>(null);
  const [shellNode, setShellNode] = useState<RegisteredNode | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const requestSeqRef = useRef(0);
  const inFlightCountRef = useRef(0);
  const actionBusyRef = useRef(false);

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
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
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
      actionBusyRef.current = false;
      setActionBusyId(null);
    }
  };

  const handleWake = async (deviceId: string) => {
    if (actionBusyRef.current) return;
    actionBusyRef.current = true;
    setActionBusyId(deviceId);
    setError(null);
    setNotice(null);
    try {
      const res = await bridgeApi.wakeNode(deviceId);
      setNotice(
        `Wake packet relayed via ${res.relayed_via_nodes} peer${res.relayed_via_nodes === 1 ? "" : "s"} (${res.mac_address})`,
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      actionBusyRef.current = false;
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
    if (!budgetDraft || actionBusyRef.current) return;
    actionBusyRef.current = true;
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
      actionBusyRef.current = false;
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
          <h3>
            {webMode ? "Connect to Compute Hub to inspect your fleet" : "Sign in to view your compute fleet"}
          </h3>
          <p>
            {webMode ? (
              "Connect with a session bearer token in memory (never written to browser storage) to monitor nodes, toggle sharing limits, and send Wake-on-LAN."
            ) : (
              <>
                Authenticate locally with <span className="mono">orbyn-compute login</span> to list
                registered nodes, inspect capacity, and pause or drain workers across your account.
              </>
            )}
          </p>
          {webMode && onConnectHub && (
            <button type="button" className="btn" onClick={onConnectHub}>
              Connect to Compute Hub
            </button>
          )}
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
                    <col style={{ width: "84px" }} />
                    <col />
                    <col />
                    <col />
                    <col style={{ width: "286px" }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Status</th>
                      <th>CPU</th>
                      <th>Memory</th>
                      <th>GPU</th>
                      <th className="col-right">Controls</th>
                    </tr>
                  </thead>
                  <tbody>
                    {nodes.map((node) => {
                      const canControl = node.role !== "client" && node.status !== "revoked";
                      const busy = actionBusyId !== null;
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
                          : null;
                      return (
                        <Fragment key={node.device_id}>
                          <tr className="data-row">
                            <td data-label="Device" title={node.device_id}>
                              <div className="truncate" style={{ fontWeight: 500 }}>
                                {displayName}
                              </div>
                              <div className="mono t3 truncate">
                                {node.capabilities.os}/{node.capabilities.arch}
                              </div>
                            </td>
                            <td data-label="Status">
                              <div className="fleet-status-cell">
                                <span className={`pillx ${tone === "neutral" ? "" : tone}`}>
                                  {statusLabel(node.status)}
                                </span>
                                {node.capabilities.in_quiet_hours && (
                                  <span className="pillx amber">Quiet</span>
                                )}
                              </div>
                            </td>
                            <td data-label="CPU" className="num">
                              {cpuPct !== undefined ? (
                                <div className="cell-metric">
                                  <div className="cell-metric-h">
                                    <b>{cpuPct}%</b>
                                  </div>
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
                                </div>
                              ) : (
                                <span className="t3">—</span>
                              )}
                            </td>
                            <td data-label="Memory" className="num">
                              {memPct !== undefined && memUsed !== undefined ? (
                                <div className="cell-metric">
                                  <div className="cell-metric-h">
                                    <b>
                                      {formatBytes(memUsed)} / {formatBytes(memTotal)}
                                    </b>
                                    <span className="t3">{memPct}%</span>
                                  </div>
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
                                </div>
                              ) : (
                                <span className="t3">—</span>
                              )}
                            </td>
                            <td data-label="GPU" className="num">
                              {gpuSummary ? (
                                <div className="truncate" style={{ fontSize: "12px" }} title={gpus.join(", ")}>
                                  {gpuSummary}
                                  {gpuPct !== undefined ? ` · ${gpuPct}%` : ""}
                                </div>
                              ) : (
                                <span className="t3">—</span>
                              )}
                              {vramTotal > 0 && (
                                <div className="t3 truncate" style={{ fontSize: "11.5px" }}>
                                  {vramUsed !== undefined ? formatBytes(vramUsed) : "—"} /{" "}
                                  {formatBytes(vramTotal)} VRAM
                                </div>
                              )}
                              {leaseCount > 0 && (
                                <div className="t3 mono truncate" style={{ fontSize: "11.5px" }}>
                                  {leaseCount} active
                                </div>
                              )}
                            </td>
                            <td data-label="Controls" className="col-right">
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
                                        {!webMode && node.capabilities.allow_shell && (
                                          <button
                                            type="button"
                                            className="btn"
                                            disabled={busy}
                                            aria-label={`Shell ${displayName}`}
                                            onClick={() => setShellNode(node)}
                                          >
                                            <Icon name="term" small />
                                            Shell
                                          </button>
                                        )}
                                      </>
                                    ) : node.status === "offline" &&
                                      node.capabilities.wol_mac_address ? (
                                      <button
                                        type="button"
                                        className="btn"
                                        disabled={busy}
                                        aria-label={`Wake ${displayName}`}
                                        onClick={() => void handleWake(node.device_id)}
                                      >
                                        Wake
                                      </button>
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
                              <td colSpan={6}>
                                <div className="budget-drawer">
                                  <div className="budget-editor">
                                    <div className="budget-editor-fields">
                                      <label>
                                        <span>CPU cores</span>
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
                                        <span>CPU %</span>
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
                                        <span>RAM (GiB)</span>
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
                                        <span>Mode</span>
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
                                        <span>Sandbox</span>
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
                                    </div>
                                    <div className="budget-editor-foot">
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
                                  </div>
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
      {shellNode && (
        <TerminalDrawer
          node={shellNode}
          bridgeApi={bridgeApi}
          onClose={() => setShellNode(null)}
        />
      )}
    </>
  );
}
