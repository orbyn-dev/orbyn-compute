import { useCallback, useEffect, useState } from "react";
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

  const loggedIn = Boolean(daemon?.auth.logged_in);

  const refresh = useCallback(async () => {
    if (!loggedIn) {
      setNodes([]);
      setError(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const resp = await bridgeApi.listFleetNodes();
      setNodes(resp.nodes);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [bridgeApi, loggedIn]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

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
          <button
            type="button"
            className="ghost"
            onClick={() => void refresh()}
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
              <div className="tbl">
                <div className="tr tr-fleet h">
                  <span>Device</span>
                  <span>Role</span>
                  <span>Status</span>
                  <span>CPU &amp; Mode</span>
                  <span>RAM &amp; Sandbox</span>
                  <span>Controls</span>
                </div>
                {nodes.map((node) => {
                  const canControl = node.role !== "client" && node.status !== "revoked";
                  const busy = actionBusyId === node.device_id;
                  const tone = nodeStatusTone(node.status);
                  const isEditing = editingId === node.device_id && budgetDraft !== null;
                  return (
                    <div key={node.device_id}>
                      <div className="tr tr-fleet">
                        <div>
                          <div style={{ fontWeight: 500 }}>{node.name}</div>
                          <div className="mono t3">
                            {shortId(node.device_id, 14)} · {node.capabilities.os}/
                            {node.capabilities.arch}
                            {node.capabilities.gpu_devices.length > 0
                              ? ` · GPU×${node.capabilities.gpu_devices.length}`
                              : ""}
                          </div>
                        </div>
                        <span>{roleLabel(node.role)}</span>
                        <span>
                          <span className={`pillx ${tone === "neutral" ? "" : tone}`}>
                            {statusLabel(node.status)}
                          </span>
                        </span>
                        <div className="num">
                          <div>
                            {node.budget.free_cpu_cores}/{node.budget.max_cpu_cores} cores (
                            {node.budget.max_cpu_percent}%)
                          </div>
                          <div className="t3" style={{ fontSize: "11.5px" }}>
                            {politenessLabel(node.budget.politeness_mode)}
                            {node.capabilities.disk_pressure ? " · Disk pressure" : ""}
                          </div>
                        </div>
                        <div className="num">
                          <div>
                            {formatBytes(node.budget.free_memory_bytes)} /{" "}
                            {formatBytes(node.budget.max_memory_bytes)}
                          </div>
                          <div className="t3" style={{ fontSize: "11.5px" }}>
                            {sandboxLabel(node.budget.sandbox)}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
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
                      </div>
                      {isEditing && budgetDraft && (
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
                              value={Math.max(1, Math.round(budgetDraft.max_memory_bytes / GIB))}
                              onChange={(e) => {
                                const nextMaxMem = Math.max(1, Number(e.target.value) || 1) * GIB;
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
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </>
  );
}
