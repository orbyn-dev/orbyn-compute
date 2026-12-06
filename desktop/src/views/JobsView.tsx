import { useCallback, useEffect, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { bridge, type ComputeBridge } from "../lib/bridge";
import { jobStateTone, priorityLabel, shardStateTone, shortId, statusLabel } from "../lib/format";
import type {
  DaemonStatusView,
  DecryptedLogEntry,
  JobPriority,
  JobStatusResponse,
  QueueStatusResponse,
} from "../lib/types";

function isTerminalJob(state: JobStatusResponse["state"]): boolean {
  return (
    state === "completed" || state === "failed" || state === "cancelled" || state === "timed_out"
  );
}

export function JobsView({
  daemon,
  bridgeApi = bridge,
}: {
  daemon: DaemonStatusView | null;
  bridgeApi?: ComputeBridge;
}) {
  const [jobs, setJobs] = useState<JobStatusResponse[]>([]);
  const [queueStatus, setQueueStatus] = useState<QueueStatusResponse | null>(null);
  const [queueBusy, setQueueBusy] = useState(false);
  const [priorityBusy, setPriorityBusy] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [lookupId, setLookupId] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [logs, setLogs] = useState<DecryptedLogEntry[]>([]);
  const [logCursor, setLogCursor] = useState<number | undefined>(undefined);
  const [logsHasMore, setLogsHasMore] = useState(false);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const refreshSeqRef = useRef(0);
  const loggedIn = Boolean(daemon?.auth.logged_in);

  const refresh = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    if (!loggedIn) {
      setJobs([]);
      setQueueStatus(null);
      setSelectedId(null);
      setError(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const [listResult, queueResult] = await Promise.allSettled([
        bridgeApi.listTrackedJobs(),
        bridgeApi.getQueueStatus(),
      ]);
      if (refreshSeqRef.current !== seq) {
        return;
      }

      const errors: string[] = [];
      if (listResult.status === "fulfilled") {
        const list = listResult.value;
        setJobs(list);
        setSelectedId((prev) => {
          if (prev && list.some((j) => j.job_id === prev)) return prev;
          return list[0]?.job_id ?? null;
        });
      } else {
        errors.push(
          listResult.reason instanceof Error
            ? listResult.reason.message
            : String(listResult.reason),
        );
      }

      if (queueResult.status === "fulfilled") {
        setQueueStatus(queueResult.value);
      } else {
        errors.push(
          queueResult.reason instanceof Error
            ? queueResult.reason.message
            : String(queueResult.reason),
        );
      }

      setError(errors.length > 0 ? errors.join(" · ") : null);
    } finally {
      if (refreshSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, [bridgeApi, loggedIn]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const selectedJob = jobs.find((j) => j.job_id === selectedId) ?? null;

  const logRequestIdRef = useRef(0);
  const activeJobIdRef = useRef<string | null>(null);
  activeJobIdRef.current = selectedId;

  const loadLogs = useCallback(
    async (jobId: string, append: boolean, afterCursor?: number) => {
      const requestId = ++logRequestIdRef.current;
      setLogsLoading(true);
      setLogsError(null);
      try {
        const page = await bridgeApi.getJobLogs(jobId, append ? afterCursor : undefined);
        if (logRequestIdRef.current !== requestId || activeJobIdRef.current !== jobId) {
          return;
        }
        setLogs((prev) => (append ? [...prev, ...page.entries] : page.entries));
        setLogCursor(page.next_cursor ?? undefined);
        setLogsHasMore(page.has_more);
      } catch (err) {
        if (logRequestIdRef.current !== requestId || activeJobIdRef.current !== jobId) {
          return;
        }
        setLogsError(err instanceof Error ? err.message : String(err));
      } finally {
        if (logRequestIdRef.current === requestId && activeJobIdRef.current === jobId) {
          setLogsLoading(false);
        }
      }
    },
    [bridgeApi],
  );

  useEffect(() => {
    activeJobIdRef.current = selectedId;
    logRequestIdRef.current += 1;
    setLogs([]);
    setLogCursor(undefined);
    setLogsHasMore(false);
    setLogsError(null);
    setLogsLoading(false);
    if (selectedId && loggedIn) {
      void loadLogs(selectedId, false);
    }
    return () => {
      logRequestIdRef.current += 1;
    };
  }, [selectedId, loggedIn, loadLogs]);

  const handleInspectLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = lookupId.trim();
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const job = await bridgeApi.getJobStatus(id);
      setJobs((prev) => [job, ...prev.filter((j) => j.job_id !== job.job_id)]);
      setSelectedId(job.job_id);
      setLookupId("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleCancel = async (jobId: string) => {
    refreshSeqRef.current += 1;
    setCancelling(true);
    setError(null);
    try {
      await bridgeApi.cancelJob(jobId);
      const [jobResult, queueResult] = await Promise.allSettled([
        bridgeApi.getJobStatus(jobId),
        bridgeApi.getQueueStatus(),
      ]);
      if (jobResult.status === "fulfilled") {
        setJobs((prev) => prev.map((j) => (j.job_id === jobId ? jobResult.value : j)));
      }
      if (queueResult.status === "fulfilled") {
        setQueueStatus(queueResult.value);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setCancelling(false);
    }
  };

  const handleToggleQueue = async () => {
    if (!queueStatus) return;
    refreshSeqRef.current += 1;
    setQueueBusy(true);
    setError(null);
    try {
      const next = queueStatus.paused
        ? await bridgeApi.resumeQueue()
        : await bridgeApi.pauseQueue();
      setQueueStatus(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setQueueBusy(false);
    }
  };

  const handlePriorityChange = async (jobId: string, priority: JobPriority) => {
    refreshSeqRef.current += 1;
    setPriorityBusy(true);
    setError(null);
    try {
      const updated = await bridgeApi.setJobPriority(jobId, priority);
      setJobs((prev) => prev.map((j) => (j.job_id === jobId ? updated : j)));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPriorityBusy(false);
    }
  };

  return (
    <>
      <div className="ph">
        <h1>Jobs &amp; Logs</h1>
        <span className="sub">
          {loggedIn ? `${jobs.length} tracked job${jobs.length === 1 ? "" : "s"}` : "Signed out"}
        </span>
        <div className="acts">
          {loggedIn && (
            <form
              onSubmit={(e) => void handleInspectLookup(e)}
              style={{ display: "flex", alignItems: "center", gap: "6px" }}
            >
              <input
                aria-label="Inspect job ID"
                className="field mono"
                placeholder="job_..."
                value={lookupId}
                onChange={(e) => setLookupId(e.target.value)}
                style={{ width: "180px", height: "30px" }}
              />
              <button type="submit" className="ghost" disabled={loading || !lookupId.trim()}>
                Inspect
              </button>
            </form>
          )}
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
          <h3>Sign in to inspect jobs and E2E logs</h3>
          <p>
            Authenticate with <span className="mono">orbyn-compute login</span> to query job state
            from the Hub and decrypt log streams using local job keys.
          </p>
        </div>
      ) : (
        <>
          {queueStatus && (
            <div className="queue-bar" aria-label="Account queue status">
              <div className="queue-bar-stats">
                <span className={`pillx ${queueStatus.paused ? "amber" : "on"}`}>
                  <span
                    className={`dot ${queueStatus.paused ? "amber" : "green"}`}
                    aria-hidden="true"
                  />
                  {queueStatus.paused ? "Paused" : "Active"}
                </span>
                <span className="mono t2">
                  {queueStatus.queued_jobs} / {queueStatus.max_queued_jobs} queued
                </span>
                <span className="t3" aria-hidden="true">
                  ·
                </span>
                <span className="mono t3">
                  {queueStatus.used_node_slots} / {queueStatus.total_node_slots} slots
                </span>
              </div>
              <button
                type="button"
                className="ghost"
                disabled={queueBusy}
                onClick={() => void handleToggleQueue()}
              >
                <Icon name={queueStatus.paused ? "play" : "pause"} small />
                {queueStatus.paused ? "Resume Queue" : "Pause Queue"}
              </button>
            </div>
          )}

          {error && (
            <div className="banner-wrap" style={{ paddingBottom: "10px" }}>
              <div className="ask error" role="alert">
                <span className="lab">
                  <Icon name="alert" small />
                  Error
                </span>
                <span className="msg">{error}</span>
                <div className="acts">
                  <button type="button" className="ghost" onClick={() => void refresh()}>
                    Retry
                  </button>
                </div>
              </div>
            </div>
          )}

          {jobs.length === 0 && !error ? (
            <div className="empty">
              <h3>No local job keys found</h3>
              <p>
                Jobs submitted from this machine via <span className="mono">orbyn-compute run</span>{" "}
                or MCP store a local <span className="mono">JobKey</span> so only your devices can
                decrypt their logs.
              </p>
            </div>
          ) : (
            <div className="split">
              <div className="l" aria-label="Tracked jobs">
                {jobs.map((job) => {
                  const doneCount = job.shards.filter((s) => s.state === "completed").length;
                  const tone = jobStateTone(job.state);
                  return (
                    <button
                      key={job.job_id}
                      type="button"
                      className={`job-item ${selectedId === job.job_id ? "on" : ""}`}
                      onClick={() => setSelectedId(job.job_id)}
                    >
                      <div className="job-item-top">
                        <span className="mono truncate">{shortId(job.job_id, 16)}</span>
                        <div className="job-item-badges">
                          {job.priority === "interactive" && (
                            <span className="pillx amber">Urgent</span>
                          )}
                          {job.priority === "background" && (
                            <span className="pillx">Background</span>
                          )}
                          <span className={`pillx ${tone === "neutral" ? "" : tone}`}>
                            {statusLabel(job.state)}
                          </span>
                        </div>
                      </div>
                      <div
                        className="t3"
                        style={{ display: "flex", justifyContent: "space-between", fontSize: "11.5px" }}
                      >
                        <span>{statusLabel(job.kind)}</span>
                        <span className="num">
                          {doneCount}/{job.shards.length} shards
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="r">
                {selectedJob ? (
                  <>
                    <div className="card">
                      <div className="card-h">
                        <div>
                          <div className="mono" style={{ fontSize: "13px", fontWeight: 500 }}>
                            {selectedJob.job_id}
                          </div>
                          <div className="t3" style={{ fontSize: "12px", marginTop: "2px" }}>
                            {statusLabel(selectedJob.kind)} · {priorityLabel(selectedJob.priority)} ·{" "}
                            {statusLabel(selectedJob.retry_policy)} ·{" "}
                            {statusLabel(selectedJob.failure_policy)}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                          {(selectedJob.state === "queued" ||
                            selectedJob.state === "waiting_for_node") && (
                            <select
                              aria-label="Job priority"
                              className="field priority-select"
                              value={selectedJob.priority}
                              disabled={priorityBusy}
                              onChange={(e) =>
                                void handlePriorityChange(
                                  selectedJob.job_id,
                                  e.target.value as JobPriority,
                                )
                              }
                            >
                              <option value="interactive">Urgent</option>
                              <option value="batch">Normal</option>
                              <option value="background">Background</option>
                            </select>
                          )}
                          <span
                            className={`pillx ${
                              jobStateTone(selectedJob.state) === "neutral"
                                ? ""
                                : jobStateTone(selectedJob.state)
                            }`}
                          >
                            {statusLabel(selectedJob.state)}
                          </span>
                          {!isTerminalJob(selectedJob.state) && (
                            <button
                              type="button"
                              className="danger"
                              disabled={cancelling}
                              onClick={() => void handleCancel(selectedJob.job_id)}
                            >
                              <Icon name="stop" small />
                              {cancelling ? "Cancelling..." : "Cancel Job"}
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="kv">
                        <span>Created</span>
                        <b className="mono">{selectedJob.created_at}</b>
                      </div>
                      {selectedJob.completed_at && (
                        <div className="kv">
                          <span>Completed</span>
                          <b className="mono">{selectedJob.completed_at}</b>
                        </div>
                      )}
                    </div>

                    <div className="blk">
                      <div className="bh">
                        <b>Shards</b>
                        <span>{selectedJob.shards.length} total</span>
                      </div>
                      <div className="table-wrap">
                        <table className="data-table shards-table">
                          <colgroup>
                            <col />
                            <col style={{ width: "120px" }} />
                            <col />
                            <col style={{ width: "84px" }} />
                            <col style={{ width: "64px" }} />
                          </colgroup>
                          <thead>
                            <tr>
                              <th>Shard</th>
                              <th>State</th>
                              <th>Worker</th>
                              <th>Attempt</th>
                              <th className="col-right">Exit</th>
                            </tr>
                          </thead>
                          <tbody>
                            {selectedJob.shards.map((shard) => {
                              const sTone = shardStateTone(shard.state);
                              return (
                                <tr className="data-row" key={shard.shard_id}>
                                  <td className="mono truncate">{shard.shard_id}</td>
                                  <td>
                                    <span className={`pillx ${sTone === "neutral" ? "" : sTone}`}>
                                      {statusLabel(shard.state)}
                                    </span>
                                  </td>
                                  <td className="mono t3 truncate">
                                    {shard.assigned_device_id
                                      ? shortId(shard.assigned_device_id, 12)
                                      : "—"}
                                  </td>
                                  <td className="mono">
                                    {shard.attempt}/{shard.max_attempts}
                                  </td>
                                  <td className="mono col-right">
                                    {shard.exit_code !== undefined ? shard.exit_code : "—"}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    <div className="blk">
                      <div className="bh">
                        <b>Decrypted Output Logs</b>
                        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
                          <button
                            type="button"
                            className="ghost"
                            disabled={logsLoading}
                            onClick={() => void loadLogs(selectedJob.job_id, false)}
                          >
                            <Icon name="refresh" small />
                            {logsLoading ? "Decrypting..." : "Reload Logs"}
                          </button>
                          {logsHasMore && (
                            <button
                              type="button"
                              className="ghost"
                              disabled={logsLoading}
                              onClick={() => void loadLogs(selectedJob.job_id, true, logCursor)}
                            >
                              Load More
                            </button>
                          )}
                        </div>
                      </div>

                      {logsError ? (
                        <div className="ask" role="note">
                          <span className="lab">
                            <Icon name="lock" small />
                            Encrypted
                          </span>
                          <span className="msg">{logsError}</span>
                        </div>
                      ) : logs.length === 0 ? (
                        <pre className="term t3">
                          {logsLoading ? "Decrypting sealed log frames..." : "No log frames emitted yet."}
                        </pre>
                      ) : (
                        <pre className="term" aria-label="Decrypted logs">
                          {logs
                            .map((entry) => `[${entry.shard_id} #${entry.seq}] ${entry.text}`)
                            .join("")}
                        </pre>
                      )}
                    </div>
                  </>
                ) : (
                  <div className="empty">
                    <p>Select a job to inspect its shards and decrypted logs.</p>
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </>
  );
}
