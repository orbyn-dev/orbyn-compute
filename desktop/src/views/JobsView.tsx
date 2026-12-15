import { JobEvidence } from "../components/JobEvidence";
import { AccountLogin } from "../components/AccountLogin";
import { ExecutionSummary, executionLabel } from "../components/ExecutionSummary";
import { useCallback, useEffect, useRef, useState } from "react";
import { Icon } from "../components/Icon";
import { bridge, getRuntimeMode, type ComputeBridge } from "../lib/bridge";
import {
  WORKLOAD_PRESETS,
  cacheEcosystemLabel,
  findWorkloadPreset,
  mergeWorkloadPresetViews,
  presetCategoryLabel,
  type WorkloadPresetOption,
} from "../lib/presets";
import {
  formatBytes,
  jobStateTone,
  priorityLabel,
  shardStateTone,
  shortId,
  statusLabel,
} from "../lib/format";
import type {
  DaemonStatusView,
  DecryptedLogEntry,
  DownloadArtifactsResult,
  JobArtifactEntry,
  JobBisectTimelineView,
  JobPriority,
  JobSourceSnapshotView,
  JobStatusResponse,
  JobTelemetryPreview,
  QueueStatusResponse,
  RegisteredNode,
  RuntimeMode,
} from "../lib/types";

const IMAGE_PRESETS = [
  "alpine:3.20",
  "node:22-alpine",
  "python:3.12-slim",
  "rust:1.86-slim",
  "golang:1.24-bookworm",
] as const;

export function parseCommandArgs(raw: string, wrapInShell: boolean): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (wrapInShell) {
    return ["sh", "-c", trimmed];
  }
  const args: string[] = [];
  let current = "";
  let inToken = false;
  let quote: "'" | '"' | null = null;
  let escaped = false;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed.charAt(i);
    if (escaped) {
      current += ch;
      inToken = true;
      escaped = false;
      continue;
    }
    if (ch === "\\" && quote !== "'") {
      escaped = true;
      inToken = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      inToken = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (inToken) {
        args.push(current);
        current = "";
        inToken = false;
      }
      continue;
    }
    current += ch;
    inToken = true;
  }
  if (inToken) {
    args.push(current);
  }
  return args;
}

function isTerminalJob(state: JobStatusResponse["state"]): boolean {
  return (
    state === "completed" || state === "failed" || state === "cancelled" || state === "timed_out"
  );
}

export function JobsView({
  daemon,
  bridgeApi = bridge,
  initialJob = null,
  openRunModalSignal = 0,
  runtimeMode,
  onConnectHub,
  sourceSnapshot,
  bisectTimeline,
}: {
  daemon: DaemonStatusView | null;
  bridgeApi?: ComputeBridge;
  initialJob?: string | null;
  openRunModalSignal?: number;
  runtimeMode?: RuntimeMode;
  onConnectHub?: () => void;
  sourceSnapshot?: JobSourceSnapshotView | null;
  bisectTimeline?: JobBisectTimelineView | null;
}) {
  const effectiveMode: RuntimeMode =
    runtimeMode ?? (bridgeApi === bridge ? getRuntimeMode() : "desktop");
  const webMode = effectiveMode === "web";
  const [jobs, setJobs] = useState<JobStatusResponse[]>([]);
  const [queueStatus, setQueueStatus] = useState<QueueStatusResponse | null>(null);
  const [queueBusy, setQueueBusy] = useState(false);
  const [priorityBusy, setPriorityBusy] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(initialJob);
  const [lookupId, setLookupId] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [logs, setLogs] = useState<DecryptedLogEntry[]>([]);
  const [logCursor, setLogCursor] = useState<number | undefined>(undefined);
  const [logsHasMore, setLogsHasMore] = useState(false);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const [artifacts, setArtifacts] = useState<JobArtifactEntry[]>([]);
  const [artifactsLoading, setArtifactsLoading] = useState(false);
  const [artifactsError, setArtifactsError] = useState<string | null>(null);
  const [selectedArtifactKey, setSelectedArtifactKey] = useState<string | null>(null);
  const [downloadDir, setDownloadDir] = useState("");
  const [downloadingArtifacts, setDownloadingArtifacts] = useState(false);
  const [downloadResult, setDownloadResult] = useState<DownloadArtifactsResult | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  const [runModalOpen, setRunModalOpen] = useState(false);
  const [workloadPresets, setWorkloadPresets] =
    useState<readonly WorkloadPresetOption[]>(WORKLOAD_PRESETS);
  const [runPresetId, setRunPresetId] = useState<string | null>(null);
  const [runCommand, setRunCommand] = useState("");
  const [runWrapShell, setRunWrapShell] = useState(false);
  const [runImage, setRunImage] = useState("alpine:3.20");
  const [runSyncDir, setRunSyncDir] = useState("");
  const [runPriority, setRunPriority] = useState<JobPriority>("batch");
  const [runTargetNode, setRunTargetNode] = useState("");
  const [runRequiresGpu, setRunRequiresGpu] = useState(false);
  const [runMinVramGib, setRunMinVramGib] = useState("");
  const [fleetNodes, setFleetNodes] = useState<RegisteredNode[]>([]);
  const [runBusy, setRunBusy] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<JobTelemetryPreview | null>(null);
  const [revertNotice, setRevertNotice] = useState<string | null>(null);

  const refreshSeqRef = useRef(0);
  const detailSeqRef = useRef(0);
  const previewSeqRef = useRef(0);
  const attemptedHydrateIdsRef = useRef<Set<string>>(new Set());
  const lastOpenSignalRef = useRef(0);
  const runBusyRef = useRef(false);
  const loggedIn = Boolean(daemon?.auth.logged_in);

  const refresh = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    attemptedHydrateIdsRef.current.clear();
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
        setQueueStatus(null);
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
  const canCancel = !webMode && loggedIn && !!daemon?.auth.device_id &&
    selectedJob?.submitter_device_id === daemon.auth.device_id && !isTerminalJob(selectedJob.state);
  const selectedHasShards = (selectedJob?.shards.length ?? 0) > 0;

  useEffect(() => {
    if (!webMode || !loggedIn || !selectedId || !selectedJob || selectedHasShards) {
      return;
    }
    if (attemptedHydrateIdsRef.current.has(selectedId)) {
      return;
    }
    attemptedHydrateIdsRef.current.add(selectedId);
    const seq = ++detailSeqRef.current;
    const targetId = selectedId;
    void bridgeApi
      .getJobStatus(targetId)
      .then((full) => {
        if (detailSeqRef.current !== seq || activeJobIdRef.current !== targetId) {
          return;
        }
        setJobs((prev) => prev.map((item) => (item.job_id === full.job_id ? full : item)));
      })
      .catch(() => {
        // Keep summary row if on-demand hydration fails; user can click Refresh or Inspect.
      });
  }, [bridgeApi, loggedIn, selectedHasShards, selectedId, selectedJob, webMode]);

  const logRequestIdRef = useRef(0);
  const artifactRequestIdRef = useRef(0);
  const downloadRequestIdRef = useRef(0);
  const activeJobIdRef = useRef<string | null>(null);
  activeJobIdRef.current = selectedId;

  const loadArtifacts = useCallback(
    async (jobId: string) => {
      const requestId = ++artifactRequestIdRef.current;
      setArtifactsLoading(true);
      setArtifactsError(null);
      try {
        const items = await bridgeApi.listJobArtifacts(jobId);
        if (artifactRequestIdRef.current !== requestId || activeJobIdRef.current !== jobId) {
          return;
        }
        setArtifacts(items);
        setSelectedArtifactKey((prev) => {
          if (prev && items.some((a) => `${a.shard_name}:${a.path}` === prev)) {
            return prev;
          }
          const first = items.find((a) => a.preview_text != null) ?? items[0];
          return first ? `${first.shard_name}:${first.path}` : null;
        });
      } catch (err) {
        if (artifactRequestIdRef.current !== requestId || activeJobIdRef.current !== jobId) {
          return;
        }
        setArtifactsError(err instanceof Error ? err.message : String(err));
      } finally {
        if (artifactRequestIdRef.current === requestId && activeJobIdRef.current === jobId) {
          setArtifactsLoading(false);
        }
      }
    },
    [bridgeApi],
  );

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
    artifactRequestIdRef.current += 1;
    downloadRequestIdRef.current += 1;
    setLogs([]);
    setLogCursor(undefined);
    setLogsHasMore(false);
    setLogsError(null);
    setLogsLoading(false);
    setArtifacts([]);
    setArtifactsError(null);
    setArtifactsLoading(false);
    setSelectedArtifactKey(null);
    setDownloadDir("");
    setDownloadingArtifacts(false);
    setDownloadResult(null);
    setDownloadError(null);
    setPreviewData(null);
    setRevertNotice(null);
    const previewSeq = ++previewSeqRef.current;
    if (selectedId && loggedIn && bridgeApi.getJobTelemetryPreview) {
      void bridgeApi
        .getJobTelemetryPreview(selectedId)
        .then((res) => {
          if (previewSeqRef.current === previewSeq) {
            setPreviewData(res);
          }
        })
        .catch(() => {
          if (previewSeqRef.current === previewSeq) {
            setPreviewData(null);
          }
        });
    }
    if (selectedId && loggedIn && !webMode) {
      void loadLogs(selectedId, false);
      void loadArtifacts(selectedId);
    }
    return () => {
      logRequestIdRef.current += 1;
      artifactRequestIdRef.current += 1;
      downloadRequestIdRef.current += 1;
      previewSeqRef.current += 1;
    };
  }, [selectedId, loggedIn, loadLogs, loadArtifacts, webMode, bridgeApi]);

  const openRunModal = useCallback(() => {
    if (!loggedIn || webMode) return;
    setRunError(null);
    setRunModalOpen(true);
    void bridgeApi
      .listFleetNodes()
      .then((res) => setFleetNodes(res.nodes.filter((n) => n.role !== "client")))
      .catch(() => undefined);
    if (bridgeApi.listWorkloadPresets) {
      void bridgeApi
        .listWorkloadPresets()
        .then((views) => {
          if (views.length > 0) {
            setWorkloadPresets(mergeWorkloadPresetViews(views));
          }
        })
        .catch(() => undefined);
    }
  }, [bridgeApi, loggedIn, webMode]);

  useEffect(() => {
    if (openRunModalSignal > lastOpenSignalRef.current) {
      lastOpenSignalRef.current = openRunModalSignal;
      openRunModal();
    }
  }, [openRunModalSignal, openRunModal]);

  useEffect(() => {
    if (!runModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !runBusyRef.current && !document.querySelector(".cmdk")) {
        e.preventDefault();
        setRunModalOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [runModalOpen]);

  const handleInspectLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    const id = lookupId.trim();
    if (!id) return;
    setLoading(true);
    setError(null);
    try {
      const job = await bridgeApi.getJobStatus(id);
      attemptedHydrateIdsRef.current.add(job.job_id);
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
    if (!canCancel || cancelling || selectedJob?.job_id !== jobId) return;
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

  const handleCopyRevertCommand = async (cmd: string) => {
    try {
      if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(cmd);
        setRevertNotice("Copied advisory command — never auto-runs git revert.");
        return;
      }
    } catch {
      // Fallback status message when clipboard permission is unavailable.
    }
    setRevertNotice("Advisory command ready — never auto-runs git revert.");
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

  const applyWorkloadPreset = (preset: WorkloadPresetOption) => {
    setRunPresetId(preset.id);
    setRunImage(preset.default_image);
    setRunCommand(preset.command);
    setRunWrapShell(false);
    setRunRequiresGpu(preset.requiresGpu);
    setRunMinVramGib(preset.minVramGib > 0 ? String(preset.minVramGib) : "");
    setRunError(null);
  };

  const handleRunJobSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (runBusyRef.current) return;
    const commandArgs = parseCommandArgs(runCommand, runWrapShell);
    if (commandArgs.length === 0) {
      setRunError("Enter a command to execute.");
      return;
    }
    let minVramGib: number | undefined;
    if (runRequiresGpu && runMinVramGib.trim() !== "") {
      const parsed = Number(runMinVramGib.trim());
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 1024) {
        setRunError("Min VRAM must be an integer between 0 and 1024 GiB.");
        return;
      }
      minVramGib = parsed;
    }
    runBusyRef.current = true;
    const seq = ++refreshSeqRef.current;
    setRunBusy(true);
    setRunError(null);
    try {
      const created = await bridgeApi.runJob({
        command: commandArgs,
        image: runImage.trim() || undefined,
        sync_dir: runSyncDir.trim() || undefined,
        priority: runPriority,
        target_device_id: runTargetNode || undefined,
        ...(runRequiresGpu
          ? {
              requires_gpu: true,
              ...(minVramGib !== undefined ? { min_vram_gib: minVramGib } : {}),
            }
          : {}),
      });
      setJobs((prev) => [created, ...prev.filter((j) => j.job_id !== created.job_id)]);
      setSelectedId(created.job_id);
      setRunModalOpen(false);
      setRunPresetId(null);
      setRunCommand("");
      setRunSyncDir("");
      setRunTargetNode("");
      setRunRequiresGpu(false);
      setRunMinVramGib("");
      void bridgeApi
        .getQueueStatus()
        .then((q) => {
          if (refreshSeqRef.current === seq) {
            setQueueStatus(q);
          }
        })
        .catch(() => undefined);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : String(err));
    } finally {
      runBusyRef.current = false;
      setRunBusy(false);
    }
  };

  const handleDownloadArtifacts = async (jobId: string) => {
    const requestId = ++downloadRequestIdRef.current;
    setDownloadingArtifacts(true);
    setDownloadError(null);
    setDownloadResult(null);
    try {
      const res = await bridgeApi.downloadJobArtifacts(jobId, downloadDir.trim());
      if (downloadRequestIdRef.current !== requestId || activeJobIdRef.current !== jobId) {
        return;
      }
      setDownloadResult(res);
    } catch (err) {
      if (downloadRequestIdRef.current !== requestId || activeJobIdRef.current !== jobId) {
        return;
      }
      setDownloadError(err instanceof Error ? err.message : String(err));
    } finally {
      if (downloadRequestIdRef.current === requestId && activeJobIdRef.current === jobId) {
        setDownloadingArtifacts(false);
      }
    }
  };

  const selectedArtifact =
    artifacts.find((a) => `${a.shard_name}:${a.path}` === selectedArtifactKey) ?? null;
  const selectedPreset = runPresetId ? findWorkloadPreset(runPresetId, workloadPresets) : undefined;
  const presetGroups = [
    {
      category: "build-test" as const,
      label: presetCategoryLabel("build-test"),
      items: workloadPresets.filter((preset) => preset.category === "build-test"),
    },
    {
      category: "ai-batch" as const,
      label: presetCategoryLabel("ai-batch"),
      items: workloadPresets.filter((preset) => preset.category === "ai-batch"),
    },
  ].filter((group) => group.items.length > 0);

  return (
    <>
      <div className="ph">
        <h1>Jobs &amp; Logs</h1>
        <div className="acts">
          {loggedIn && (
            <form
              className="inspect-form"
              onSubmit={(e) => void handleInspectLookup(e)}
            >
              <input
                aria-label="Inspect job ID"
                className="field mono inspect-input"
                placeholder="job_..."
                value={lookupId}
                onChange={(e) => setLookupId(e.target.value)}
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
          {!webMode && (
            <button
              type="button"
              className="btn"
              onClick={openRunModal}
              disabled={!loggedIn}
            >
              <Icon name="plus" small />
              Run Job
            </button>
          )}
        </div>
      </div>

      {!loggedIn ? (
        <div className="empty">
          <h3>{webMode ? "Connect to manage jobs" : "Sign in to view jobs"}</h3>
          {webMode && <AccountLogin />}
          {onConnectHub && (
            <button type="button" className="btn" onClick={onConnectHub}>
              {webMode ? "Connect" : "Sign In"}
            </button>
          )}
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

          <ExecutionSummary jobs={jobs} />
          {jobs.length === 0 && !error ? (
            <div className="empty">
              <h3>{webMode ? "No account jobs" : "No local jobs"}</h3>
              <p className="mono">orbyn-compute run</p>
            </div>
          ) : (
            <div className="split jobs-split">
              <div className="l" aria-label="Tracked jobs">
                {jobs.map((job) => {
                  const doneCount = job.shards.filter((s) => s.state === "completed").length;
                  const tone = jobStateTone(job.state);
                  return (
                    <button
                      key={job.job_id}
                      type="button"
                      aria-pressed={selectedId === job.job_id}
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
                          {webMode && job.shards.length === 0
                            ? "Summary"
                            : `${doneCount}/${job.shards.length} shards`}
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
                        <div style={{ display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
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
                          {canCancel && (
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

                    {!webMode && <JobEvidence job={selectedJob} queue={queueStatus} own={canCancel} />}
                    {(() => {
                      const activeSnapshot =
                        sourceSnapshot !== undefined ? sourceSnapshot : (previewData?.snapshot ?? null);
                      const activeBisect =
                        bisectTimeline !== undefined ? bisectTimeline : (previewData?.bisect ?? null);
                      const validFallbackSha =
                        activeBisect?.first_bad_sha &&
                        /^[0-9a-fA-F]{7,64}$/.test(activeBisect.first_bad_sha)
                          ? activeBisect.first_bad_sha
                          : null;
                      const revertCmd =
                        activeBisect?.suggested_revert_cmd ??
                        (validFallbackSha ? `git revert --no-edit ${validFallbackSha}` : null);

                      return (
                        <>
                          {activeSnapshot && (
                            <div className="card" id="compute-job-snapshot-lineage">
                              <div className="card-h">
                                <h3>Source Snapshot</h3>
                                <span className="pillx mono">
                                  {activeSnapshot.from_snapshot_id
                                    ? `${activeSnapshot.from_snapshot_id} → ${activeSnapshot.to_snapshot_id}`
                                    : activeSnapshot.to_snapshot_id}
                                </span>
                              </div>
                              <div className="kv">
                                <span>Delta</span>
                                <b className="mono">
                                  {activeSnapshot.changed_files} changed{" "}
                                  {activeSnapshot.changed_files === 1 ? "file" : "files"}
                                </b>
                              </div>
                              <div className="kv">
                                <span>Transfer</span>
                                <b className="mono">
                                  {formatBytes(activeSnapshot.bytes_transferred)} transferred ·{" "}
                                  {formatBytes(activeSnapshot.bytes_saved)} saved
                                </b>
                              </div>
                              <div className="source-pills" aria-label="Source cache origins">
                                <span className="pillx">
                                  This machine
                                  {activeSnapshot.local_bytes !== undefined
                                    ? ` · ${formatBytes(activeSnapshot.local_bytes)}`
                                    : ""}
                                </span>
                                <span className="pillx">
                                  LAN peer
                                  {activeSnapshot.lan_bytes !== undefined
                                    ? ` · ${formatBytes(activeSnapshot.lan_bytes)}`
                                    : ""}
                                </span>
                                <span className="pillx">
                                  Hub
                                  {activeSnapshot.hub_bytes !== undefined
                                    ? ` · ${formatBytes(activeSnapshot.hub_bytes)}`
                                    : ""}
                                </span>
                              </div>
                            </div>
                          )}

                          {activeBisect && (
                            <div className="card" id="compute-bisect-timeline">
                              <div className="card-h">
                                <h3>Bisect Timeline</h3>
                                <span className="mono t3">
                                  {activeBisect.good_rev}..{activeBisect.bad_rev} ·{" "}
                                  {activeBisect.rounds} rounds
                                </span>
                              </div>
                              <div className="bisect-rail" role="list" aria-label="Bisect commits">
                                {activeBisect.commits.map((commit) => {
                                  const isFirstBad = Boolean(
                                    activeBisect.first_bad_sha &&
                                      activeBisect.first_bad_sha === commit.sha,
                                  );
                                  return (
                                    <div
                                      key={commit.sha}
                                      role="listitem"
                                      className={`bisect-step${isFirstBad ? " bad" : ""}`}
                                    >
                                      <div className="bisect-step-main">
                                        <span
                                          className={`bisect-dot ${commit.outcome}`}
                                          aria-hidden="true"
                                        />
                                        <span className="mono">{shortId(commit.sha, 10)}</span>
                                        {commit.subject && (
                                          <span className="t2 truncate">{commit.subject}</span>
                                        )}
                                      </div>
                                      <div className="bisect-step-meta">
                                        {commit.machine_name && (
                                          <span className="t3 mono">{commit.machine_name}</span>
                                        )}
                                        {isFirstBad ? (
                                          <span className="pillx red">First bad</span>
                                        ) : (
                                          <span
                                            className={`pillx${
                                              commit.outcome === "good"
                                                ? " on"
                                                : commit.outcome === "skip"
                                                  ? " amber"
                                                  : commit.outcome === "error" ||
                                                      commit.outcome === "bad"
                                                    ? " red"
                                                    : ""
                                            }`}
                                          >
                                            {commit.outcome}
                                          </span>
                                        )}
                                      </div>
                                    </div>
                                  );
                                })}
                              </div>
                              {revertCmd && (
                                <div className="bisect-revert">
                                  <code className="mono truncate">{revertCmd}</code>
                                  <button
                                    type="button"
                                    className="ghost"
                                    onClick={() => void handleCopyRevertCommand(revertCmd)}
                                  >
                                    <Icon name="copy" small />
                                    Suggest revert in Orbyn Engineering ↗
                                  </button>
                                </div>
                              )}
                              {revertNotice && (
                                <div className="ask" role="status">
                                  <span className="lab">
                                    <Icon name="ok" small />
                                    Advisory
                                  </span>
                                  <span className="msg">{revertNotice}</span>
                                </div>
                              )}
                            </div>
                          )}
                        </>
                      );
                    })()}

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
                              <th>Time</th>
                              <th>Attempt</th>
                              <th className="col-right">Exit</th>
                            </tr>
                          </thead>
                          <tbody>
                            {selectedJob.shards.map((shard) => {
                              const sTone = shardStateTone(shard.state);
                              return (
                                <tr className="data-row" key={shard.shard_id}>
                                  <td data-label="Shard" className="mono truncate">
                                    {shard.shard_id}
                                  </td>
                                  <td data-label="State">
                                    <span className={`pillx ${sTone === "neutral" ? "" : sTone}`}>
                                      {statusLabel(shard.state)}
                                    </span>
                                  </td>
                                  <td data-label="Worker" className="mono t3 truncate">
                                    {shard.assigned_device_id
                                      ? shortId(shard.assigned_device_id, 12)
                                      : "—"}
                                  </td>
                                  <td data-label="Time" className="mono">{executionLabel(shard)}</td>
                                  <td data-label="Attempt" className="mono">
                                    {shard.attempt}/{shard.max_attempts}
                                  </td>
                                  <td data-label="Exit" className="mono col-right">
                                    {shard.exit_code !== undefined ? shard.exit_code : "—"}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {webMode ? (
                      <div className="ask" role="note">
                        <span className="lab">
                          <Icon name="lock" small />
                          End-to-end encrypted
                        </span>
                        <span className="msg">
                          Decrypts locally in Desktop or CLI.
                        </span>
                      </div>
                    ) : (
                      <>
                        <div className="blk">
                          <div className="bh">
                            <b>Artifacts</b>
                            <div className="artifact-acts">
                              <span className="t3">
                                {artifactsLoading
                                  ? "Loading..."
                                  : `${artifacts.length} file${artifacts.length === 1 ? "" : "s"}`}
                              </span>
                              <input
                                aria-label="Artifact destination directory"
                                className="field mono artifact-dest"
                                placeholder={`~/Downloads/orbyn-compute-${selectedJob.job_id}`}
                                value={downloadDir}
                                disabled={downloadingArtifacts}
                                onChange={(e) => setDownloadDir(e.target.value)}
                              />
                              <button
                                type="button"
                                className="ghost"
                                disabled={artifacts.length === 0 || downloadingArtifacts}
                                onClick={() => void handleDownloadArtifacts(selectedJob.job_id)}
                              >
                                <Icon name="download" small />
                                {downloadingArtifacts ? "Saving..." : "Download All"}
                              </button>
                            </div>
                          </div>

                          {artifactsError && (
                            <div className="ask" role="note">
                              <span className="lab">
                                <Icon name="lock" small />
                                Artifacts unavailable
                              </span>
                              <span className="msg">{artifactsError}</span>
                            </div>
                          )}

                          {downloadError && (
                            <div className="ask error" role="alert">
                              <span className="lab">
                                <Icon name="alert" small />
                                Download failed
                              </span>
                              <span className="msg">{downloadError}</span>
                            </div>
                          )}

                          {downloadResult && (
                            <div className="ask" role="status">
                              <span className="lab">
                                <Icon name="ok" small />
                                Saved
                              </span>
                              <span className="msg">
                                Verified {downloadResult.file_count} file
                                {downloadResult.file_count === 1 ? "" : "s"} (
                                {formatBytes(downloadResult.total_bytes)}) to{" "}
                                <span className="mono">{downloadResult.output_dir}</span>
                              </span>
                            </div>
                          )}

                          {!artifactsError && artifacts.length === 0 ? (
                            <div className="term t3">
                              {artifactsLoading ? "Loading artifacts..." : "No artifacts"}
                            </div>
                          ) : (
                            <>
                              <ul className="artifact-list" aria-label="Job artifacts">
                                {artifacts.map((entry) => {
                                  const key = `${entry.shard_name}:${entry.path}`;
                                  const active = key === selectedArtifactKey;
                                  return (
                                    <li key={key}>
                                      <button
                                        type="button"
                                        aria-pressed={active}
                                        className={`artifact-row${active ? " on" : ""}`}
                                        onClick={() => setSelectedArtifactKey(key)}
                                      >
                                        <Icon name="files" small />
                                        <span className="mono truncate">{entry.path}</span>
                                        <span className="t3 artifact-shard">{entry.shard_name}</span>
                                        <span className="mono t3 num">
                                          {formatBytes(entry.size_bytes)}
                                        </span>
                                      </button>
                                    </li>
                                  );
                                })}
                              </ul>

                              {selectedArtifact &&
                                (selectedArtifact.preview_text !== undefined &&
                                selectedArtifact.preview_text !== null ? (
                                  <pre
                                    className="term artifact-preview"
                                    aria-label="Artifact preview"
                                  >
                                    {selectedArtifact.preview_text}
                                  </pre>
                                ) : (
                                  <div className="term t3">
                                    Binary or &gt; 16 KiB — download to view.
                                  </div>
                                ))}
                            </>
                          )}
                        </div>

                        <div className="blk">
                          <div className="bh">
                            <b id="job-logs" tabIndex={-1}>Decrypted Output Logs</b>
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
                              {logsLoading ? "Decrypting logs..." : "No logs"}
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
                    )}
                  </>
                ) : (
                  <div className="empty">
                    <p>Select a job</p>
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}

      {runModalOpen && (
        <div
          className="modal-backdrop"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget && !runBusy) {
              setRunModalOpen(false);
            }
          }}
        >
          <div
            className="modal-card"
            role="dialog"
            aria-modal="true"
            aria-label="Run encrypted job"
          >
            <div className="modal-head">
              <div>
                <h2>Run Encrypted Job</h2>
              </div>
              <button
                type="button"
                className="ghost"
                aria-label="Close modal"
                disabled={runBusy}
                onClick={() => setRunModalOpen(false)}
              >
                <Icon name="x" small />
              </button>
            </div>

            <form className="modal-body" noValidate onSubmit={(e) => void handleRunJobSubmit(e)}>
              {runError && (
                <div className="ask error" role="alert">
                  <span className="lab">
                    <Icon name="alert" small />
                    Error
                  </span>
                  <span className="msg">{runError}</span>
                </div>
              )}

              <div className="modal-field">
                <span>Preset</span>
                <div className="preset-groups" aria-label="Workload presets">
                  {presetGroups.map((group) => (
                    <div
                      key={group.category}
                      className="preset-group"
                      role="group"
                      aria-label={group.label}
                    >
                      <span className="preset-group-label t3">{group.label}</span>
                      <div className="preset-pills">
                        {group.items.map((preset) => (
                          <button
                            key={preset.id}
                            type="button"
                            className={`preset-pill${runPresetId === preset.id ? " on" : ""}`}
                            title={`${preset.description}${preset.aliases.length > 0 ? ` (aliases: ${preset.aliases.join(", ")})` : ""}`}
                            disabled={runBusy}
                            onClick={() => applyWorkloadPreset(preset)}
                          >
                            {preset.title}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
                {selectedPreset && (
                  <div className="preset-meta" aria-label="Selected preset details">
                    <span className="pillx">{presetCategoryLabel(selectedPreset.category)}</span>
                    {selectedPreset.cache_ecosystems.length > 0 && (
                      <span
                        className="pillx"
                        title={selectedPreset.cache_ecosystems.map(cacheEcosystemLabel).join(", ")}
                      >
                        Warm cache: {selectedPreset.cache_ecosystems.join(", ")}
                      </span>
                    )}
                    {selectedPreset.recommended_shards > 1 && (
                      <span className="pillx mono">{selectedPreset.recommended_shards} shards</span>
                    )}
                    {selectedPreset.supports_affected && (
                      <span className="pillx">Affected-aware</span>
                    )}
                    {selectedPreset.aliases.length > 0 && (
                      <span className="t3 mono">
                        Aliases: {selectedPreset.aliases.join(", ")}
                      </span>
                    )}
                  </div>
                )}
              </div>

              <div className="modal-field">
                <label htmlFor="run-job-command-input">Command</label>
                <input
                  id="run-job-command-input"
                  autoFocus
                  aria-label="Job command"
                  className="field mono"
                  type="text"
                  placeholder='sh -c "echo hello && uname -a"'
                  value={runCommand}
                  disabled={runBusy}
                  onChange={(e) => {
                    setRunPresetId(null);
                    setRunCommand(e.target.value);
                  }}
                />
                <label className="modal-check">
                  <input
                    aria-label="Run inside sh -c"
                    type="checkbox"
                    checked={runWrapShell}
                    disabled={runBusy}
                    onChange={(e) => setRunWrapShell(e.target.checked)}
                  />
                  <span>
                    Wrap command in <span className="mono">sh -c</span>
                  </span>
                </label>
              </div>

              <div className="modal-field">
                <span>Container image</span>
                <input
                  aria-label="Container image"
                  className="field mono"
                  type="text"
                  placeholder="alpine:3.20"
                  value={runImage}
                  disabled={runBusy}
                  onChange={(e) => {
                    setRunPresetId(null);
                    setRunImage(e.target.value);
                  }}
                />
                <div className="preset-pills" aria-label="Container image presets">
                  {IMAGE_PRESETS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      className={`preset-pill mono${runImage.trim() === preset ? " on" : ""}`}
                      disabled={runBusy}
                      onClick={() => {
                        setRunPresetId(null);
                        setRunImage(preset);
                      }}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <label className="modal-field">
                <span>Workspace folder (optional)</span>
                <input
                  aria-label="Workspace folder"
                  className="field mono"
                  type="text"
                  placeholder="/path/to/project"
                  value={runSyncDir}
                  disabled={runBusy}
                  onChange={(e) => setRunSyncDir(e.target.value)}
                />
              </label>

              <div className="modal-grid">
                <label className="modal-field">
                  <span>Priority</span>
                  <select
                    aria-label="New job priority"
                    className="field"
                    value={runPriority}
                    disabled={runBusy}
                    onChange={(e) => setRunPriority(e.target.value as JobPriority)}
                  >
                    <option value="batch">Normal</option>
                    <option value="interactive">Urgent</option>
                    <option value="background">Background</option>
                  </select>
                </label>

                <label className="modal-field">
                  <span>Target node</span>
                  <select
                    aria-label="Target node"
                    className="field"
                    value={runTargetNode}
                    disabled={runBusy}
                    onChange={(e) => setRunTargetNode(e.target.value)}
                  >
                    <option value="">Auto (best available)</option>
                    {fleetNodes.map((node) => (
                      <option key={node.device_id} value={node.device_id}>
                        {node.name || shortId(node.device_id, 12)} ({statusLabel(node.status)})
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="modal-grid modal-gpu-row">
                <div className="modal-field">
                  <span>Accelerator</span>
                  <label className="modal-check modal-check-box">
                    <input
                      aria-label="Require GPU"
                      type="checkbox"
                      checked={runRequiresGpu}
                      disabled={runBusy}
                      onChange={(e) => setRunRequiresGpu(e.target.checked)}
                    />
                    <span>Require GPU</span>
                  </label>
                </div>

                <label className="modal-field">
                  <span>Min VRAM (GiB)</span>
                  <input
                    aria-label="Min VRAM (GiB)"
                    className="field mono"
                    type="number"
                    min={0}
                    max={1024}
                    placeholder={runRequiresGpu ? "8" : "Optional"}
                    value={runMinVramGib}
                    disabled={!runRequiresGpu || runBusy}
                    onChange={(e) => setRunMinVramGib(e.target.value)}
                  />
                </label>
              </div>

              <div className="modal-foot">
                <button
                  type="button"
                  className="ghost"
                  disabled={runBusy}
                  onClick={() => setRunModalOpen(false)}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn"
                  disabled={runBusy || !runCommand.trim()}
                >
                  <Icon name="play" small />
                  {runBusy ? "Encrypting & Submitting..." : "Run Job"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
