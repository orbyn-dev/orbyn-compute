import { QueueHint } from "../components/JobEvidence";
import { useEffect, useState } from "react";
import { dashboard, type FleetSummary, type JobSummary, type ReadOnlyShard } from "../lib/webBridge";
import { statusLabel } from "../lib/format";
import type { QueueStatusResponse } from "../lib/types";

function Shards({ id }: { id: string }) {
  const [shards, setShards] = useState<ReadOnlyShard[] | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      try {
        const result = await dashboard.job(id);
        if (live) { setShards(result.shards); setFailed(false); }
      } catch {
        if (live) setFailed(true);
      } finally {
        if (live) timer = setTimeout(() => void poll(), 5000);
      }
    }
    void poll();
    return () => { live = false; clearTimeout(timer); };
  }, [id]);
  if (failed) return <p role="alert">Could not load job details.</p>;
  if (!shards) return <p role="status">Loading shards…</p>;
  if (!shards.length) return <p>No shards yet.</p>;
  return shards.map((shard) => (
    <div className="kv" key={shard.shard_index}>
      <span>Shard {shard.shard_index} · {statusLabel(shard.state)}</span>
      <span className="mono">Attempt {shard.attempt}/{shard.max_attempts}
        {shard.duration_ms != null && " · " + shard.duration_ms + " ms"}
        {shard.exit_code != null && " · exit " + shard.exit_code}
        {shard.cache_hit && " · cached"}
      </span>
    </div>
  ));
}

// A delegated response has no device identifiers, budgets, key material or encrypted manifests.
export function DashboardView({ tab, initialJob = null }: { tab: "fleet" | "jobs"; initialJob?: string | null }) {
  const [nodes, setNodes] = useState<FleetSummary[]>([]);
  const [jobs, setJobs] = useState<JobSummary[]>([]);
  const [queue, setQueue] = useState<QueueStatusResponse | null>(null);
  const [selected, setSelected] = useState<string | null>(initialJob);
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    async function load() {
      try {
        const [next, data] = await Promise.all([
          dashboard.queue(), tab === "fleet" ? dashboard.fleet() : dashboard.jobs(),
        ]);
        if (!live) return;
        setQueue(next);
        if ("nodes" in data) setNodes(data.nodes);
        else setJobs(data.jobs);
        setFailed(false);
      } catch {
        if (live) setFailed(true);
      } finally {
        if (live) timer = setTimeout(() => void load(), 5000);
      }
    }
    void load();
    return () => { live = false; clearTimeout(timer); };
  }, [tab, refresh]);
  const counts = new Map<string, FleetSummary & { count: number }>();
  for (const node of nodes) {
    const key = node.role + "/" + node.status;
    counts.set(key, { role: node.role, status: node.status, count: (counts.get(key)?.count ?? 0) + 1 });
  }
  return (
    <>
      <div className="ph">
        <h1>{tab === "fleet" ? "Fleet" : "Jobs"}</h1>
        <div className="acts">
          <span className="pillx">Read only</span>
          <button className="ghost" onClick={() => setRefresh((value) => value + 1)}>Refresh</button>
        </div>
      </div>
      <div className="pad">
        <p className="t3">Open Compute desktop for machine details, logs and verification evidence.</p>
        {failed && <p role="alert">Unable to refresh the dashboard. Retrying…</p>}
        {!queue && !failed && <p role="status">Loading dashboard…</p>}
        {queue && <>
          <div className="grid4">
            <div className="stat"><small>Queue</small><b>{queue.paused ? "Paused" : "Active"}</b></div>
            <div className="stat"><small>Queued jobs</small><b>{queue.queued_jobs}</b></div>
            <div className="stat"><small>Active nodes</small><b>{queue.active_nodes}</b></div>
            <div className="stat"><small>Slots in use</small><b>{queue.used_node_slots} / {queue.total_node_slots}</b></div>
          </div>
          {tab === "fleet" ? (
            <div className="card">
              <h3>Registered nodes</h3>
              {!nodes.length && <p>No registered nodes.</p>}
              {Array.from(counts, ([key, node]) => (
                <div className="kv" key={key}><span>{statusLabel(node.role)}</span><b>{statusLabel(node.status)}</b><span>{node.count}</span></div>
              ))}
            </div>
          ) : (
            <div className="card">
              <h3>Recent jobs</h3>
              {!jobs.length && <p>No jobs yet.</p>}
              {jobs.map((job) => (
                <div key={job.job_id}>
                  <div className="kv">
                    <button className="ghost mono" aria-expanded={selected === job.job_id}
                      onClick={() => setSelected(selected === job.job_id ? null : job.job_id)}>{job.job_id}</button>
                    <span>{statusLabel(job.kind)} · {statusLabel(job.state)}</span>
                  </div>
                  {selected === job.job_id && <>
                    <QueueHint state={job.state} queue={queue} />
                    {(job.state === "failed" || job.state === "timed_out") &&
                      <p className="inline-note">Open this job on the submitting computer to inspect decrypted logs.</p>}
                    <Shards id={job.job_id} key={job.state + refresh} />
                  </>}
                </div>
              ))}
            </div>
          )}
        </>}
      </div>
    </>
  );
}
