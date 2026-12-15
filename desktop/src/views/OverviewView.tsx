import { useEffect, useRef, useState } from "react";
import type { ComputeBridge } from "../lib/bridge";
import type { DaemonStatusView, QueueStatusResponse } from "../lib/types";
import { dashboard, type JobSummary } from "../lib/webBridge";
import { statusLabel } from "../lib/format";
import { Icon } from "../components/Icon";

type Snapshot = { queue?: QueueStatusResponse | null; jobs?: JobSummary[] | null };

function hubName(url?: string) {
  try { return new URL(url ?? "").host; } catch { return "Connected Hub"; }
}

export function OverviewView({ daemon, api, delegated, web, navigate, openJob, connect }: {
  daemon: DaemonStatusView | null;
  api: ComputeBridge;
  delegated: boolean;
  web: boolean;
  navigate: (target: "fleet" | "jobs" | "machine") => void;
  openJob: (id: string) => void;
  connect: () => void;
}) {
  const [snapshot, setSnapshot] = useState<Snapshot>({});
  const refresh = useRef<() => void>(() => {});
  const connected = daemon?.auth.logged_in === true;
  useEffect(() => {
    if (!connected) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    let readingQueue = false;
    let readingJobs = false;
    async function readQueue() {
      if (readingQueue) return;
      readingQueue = true;
      try {
        const queue = await (delegated ? dashboard.queue() : api.getQueueStatus());
        if (live) setSnapshot((old) => ({ ...old, queue }));
      } catch {
        if (live) setSnapshot((old) => ({ ...old, queue: null }));
      } finally {
        readingQueue = false;
      }
    }
    async function readJobs() {
      if (readingJobs) return;
      readingJobs = true;
      try {
        const jobs = delegated ? (await dashboard.jobs()).jobs
          : await (api.listTrackedSummaries?.() ?? api.listTrackedJobs());
        if (live) setSnapshot((old) => ({ ...old, jobs }));
      } catch {
        if (live) setSnapshot((old) => ({ ...old, jobs: null }));
      } finally {
        readingJobs = false;
      }
    }
    function load() {
      clearTimeout(timer);
      if (!live || document.visibilityState !== "visible") return;
      void readQueue();
      void readJobs();
      timer = setTimeout(load, 5000);
    }
    refresh.current = load;
    document.addEventListener("visibilitychange", load);
    load();
    return () => {
      live = false;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", load);
    };
  }, [api, connected, delegated]);

  const queue = snapshot?.queue;
  const jobs = snapshot?.jobs;
  const failed = jobs?.find((job) => job.state === "failed" || job.state === "timed_out");
  const active = jobs?.filter((job) => ["running", "queued", "waiting_for_node"].includes(job.state));
  const slots = queue && Number.isFinite(queue.total_node_slots) && Number.isFinite(queue.used_node_slots)
    ? Math.max(0, queue.total_node_slots - queue.used_node_slots) : null;
  const metrics = [
    ["Active nodes", queue?.active_nodes],
    ["Free slots", slots],
    ["Queued jobs", queue?.queued_jobs],
    ["Running shards", queue?.running_shards],
  ] as const;

  return <>
    <div className="ph">
      <h1>Overview</h1>
      <div className="acts">
        {delegated && <span className="pillx">Read only</span>}
        {connected && <button className="ghost" onClick={() => refresh.current()}><Icon name="refresh" small />Refresh</button>}
      </div>
    </div>
    <div className="pad overview">
      {!daemon ? <p role="status">Checking connection…</p> : !connected ? (
        <section className="card">
          <h2>Connect to Orbyn Compute</h2>
          <p>{web ? "Sign in through Orbyn Account to view fleet and job progress." : "Use your existing workers. Signing in leaves this machine’s sharing settings unchanged."}</p>
          <button className="btn" onClick={connect}>Connect</button>
          {!web && <button className="ghost" onClick={() => navigate("machine")}>View this machine</button>}
        </section>
      ) : <>
        <p className="t3">{hubName(daemon.auth.hub_url)} · {delegated ? "Open Compute desktop for worker details and verification evidence." : "Connected"}</p>
        {queue === undefined && jobs === undefined && <p role="status">Loading activity…</p>}
        {(queue === null || jobs === null) && <p role="alert">Some activity is unavailable. Retrying automatically.</p>}
        <div className="grid4">
          {metrics.map(([label, value]) => <div key={label} className="stat">
            <small>{label}</small><b>{value ?? "—"}</b>
          </div>)}
        </div>
        {failed && <section className="card overview-failure">
          <span className="pillx">{statusLabel(failed.state)}</span>
          <h2>{statusLabel(failed.kind)} · <span className="mono">{failed.job_id}</span></h2>
          <button className="btn" onClick={() => openJob(failed.job_id)}>{delegated ? "View progress" : "Inspect failure"}</button>
        </section>}
        <div className="grid2">
          <section className="card"><h3>Fleet capacity</h3>
            <p>{!queue ? "Waiting for capacity." : queue.active_nodes === 0 ? "No active nodes. Check which workers are connected." : "Each job must fit on a compatible worker."}</p>
            <button className="ghost" onClick={() => navigate("fleet")}>View fleet</button>
          </section>
          <section className="card"><h3>Queue</h3>
            <p>{queue ? queue.paused ? "Paused" : "Active" : "Status unavailable"}</p>
            <button className="ghost" onClick={() => navigate("jobs")}>View jobs</button>
          </section>
        </div>
        <section className="card">
          <h3>Active work</h3>
          {active?.length === 0 && <p>No active jobs in recent work.</p>}
          {active?.slice(0, 6).map((job) => <div className="kv" key={job.job_id}>
            <button className="ghost mono" onClick={() => openJob(job.job_id)}>{job.job_id}</button>
            <span>{statusLabel(job.state)}</span>
          </div>)}
        </section>
        {!web && <section className="card">
          <h3>This machine</h3>
          <p>{daemon.role === "client" ? "Client only. You can submit work without sharing this machine." : daemon.sharing_enabled ? "Sharing enabled" : "Sharing off"}</p>
          <button className="ghost" onClick={() => navigate("machine")}>{daemon.role === "client" ? "Review sharing and limits" : "View local limits"}</button>
        </section>}
      </>}
    </div>
  </>;
}
