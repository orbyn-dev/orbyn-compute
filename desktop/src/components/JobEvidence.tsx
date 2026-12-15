import { statusLabel } from "../lib/format";
import type { JobStatusResponse, QueueStatusResponse } from "../lib/types";

export function QueueHint({ state, queue }: {
  state: JobStatusResponse["state"];
  queue: QueueStatusResponse | null;
}) {
  if (state !== "queued" && state !== "waiting_for_node") return null;
  const message = queue?.paused ? "The account queue is paused."
    : !queue ? "Queue status is unavailable."
    : !queue.active_nodes ? "No active nodes are reporting."
    : queue.used_node_slots >= queue.total_node_slots ? "No free slots are reported."
    : state === "waiting_for_node" ? "Waiting for a compatible worker. A free slot alone may not fit this job."
    : "Waiting for scheduling. The Hub has not reported a specific reason.";
  return <p className="inline-note">{message}</p>;
}

export function JobEvidence({ job, queue, own }: {
  job: JobStatusResponse;
  queue: QueueStatusResponse | null;
  own: boolean;
}) {
  const failed = job.shards.filter(s => ["failed", "timed_out", "unknown_outcome"].includes(s.state));
  const reused = job.shards.filter(s => s.cache_hit);
  const measured = job.shards.filter(s => !s.cache_hit && s.duration_ms != null);
  return (
    <section className="card" aria-label="Execution evidence" style={{ overflowWrap: "anywhere" }}>
      <h3>{failed.length ? "Check these shards" : "Execution evidence"}</h3>
      {failed.map(s => (
        <div className="kv" key={s.shard_id}>
          <b className="mono">{s.shard_id}</b>
          <span>{statusLabel(s.state)}{s.exit_code != null && " · exit " + s.exit_code}</span>
        </div>
      ))}
      {(failed.length > 0 || job.state === "failed" || job.state === "timed_out") &&
        <a href="#job-logs">Inspect decrypted logs for the failure location</a>}
      <QueueHint state={job.state} queue={queue} />
      {measured.length > 0 && <p className="inline-note">
        {measured.reduce((total, s) => total + (s.duration_ms ?? 0), 0)} ms of worker time across {measured.length} measured of {job.shards.length} shards.
      </p>}
      {reused.map(s => (
        <div className="kv" key={s.shard_id}>
          <span className="mono">{s.shard_id}</span>
          <span>{s.cached_from_job_id ? "Reused from job " + s.cached_from_job_id : "Reused · source unavailable"}</span>
        </div>
      ))}
      <p className="inline-note">Job status alone cannot confirm a revision passed all required checks.</p>
      {own && <p className="inline-note">Cancelling removes your request. Shared work continues for other subscribers.</p>}
    </section>
  );
}
