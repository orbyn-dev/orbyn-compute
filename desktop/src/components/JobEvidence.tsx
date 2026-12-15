import { formatBytes, statusLabel } from "../lib/format";
import type { JobStatusResponse, QueueStatusResponse, ShardStatusView } from "../lib/types";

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

function shared(s: ShardStatusView) {
  return s.cache_hit || s.delivery === "joined" || s.delivery === "reused";
}

function ShardEvidence({ shard }: { shard: ShardStatusView }) {
  const { delivery, cached_from_job_id: source, producer_device_id: producer } = shard;
  const details: string[] = [];
  if (shared(shard)) {
    const label = delivery === "joined" ? "Joined work" : delivery === "reused" ? "Reused" : "Cached result";
    details.push(source ? label + " from job " + source : label + " · source unavailable");
  } else if (delivery === "executed") {
    details.push("Executed");
  }
  if (producer) details.push("Worker " + producer);
  const timings = shared(shard) ? undefined : shard.timings;
  const phases = [
    ["Queue", shard.queue_ms],
    ["Setup", timings?.setup_ms],
    ["Input fetch within setup", timings?.input_fetch_ms],
    ["Execution", timings?.execution_ms],
    ["Output publishing", timings?.output_publish_ms],
    ["CPU", timings?.cpu_ms],
  ] as const;
  for (const [label, ms] of phases) {
    if (ms != null) details.push(label + " " + ms + " ms");
  }
  if (timings?.peak_memory_bytes != null) details.push("Peak memory " + formatBytes(timings.peak_memory_bytes));
  if (!details.length) return null;
  return (
    <div className="kv">
      <span className="mono">{shard.shard_id}</span>
      <div>{details.map(detail => <div key={detail}>{detail}</div>)}</div>
    </div>
  );
}

export function JobEvidence({ job, queue, own }: {
  job: JobStatusResponse;
  queue: QueueStatusResponse | null;
  own: boolean;
}) {
  const failed = job.shards.filter(s => ["failed", "timed_out", "unknown_outcome"].includes(s.state));
  const first = failed.reduce<ShardStatusView | undefined>((earliest, shard) =>
    shard.first_failure_ms != null && shard.first_failure_ms < (earliest?.first_failure_ms ?? Infinity)
      ? shard : earliest, undefined);
  const measured = job.shards.filter(s => !shared(s) && s.duration_ms != null);
  return (
    <section className="card" aria-label="Execution evidence" style={{ overflowWrap: "anywhere" }}>
      <h3>{failed.length ? "Check these shards" : "Execution evidence"}</h3>
      {first && <p className="inline-note">
        {failed.every(s => s.first_failure_ms != null) ? "First failure" : "Earliest measured failure"} · {first.shard_id} · {first.first_failure_ms} ms after submission
      </p>}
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
      {job.shards.map(s => <ShardEvidence key={s.shard_id} shard={s} />)}
      <p className="inline-note">Job status alone cannot confirm a revision passed all required checks.</p>
      {own && <p className="inline-note">Cancelling removes your request. Shared work continues for other subscribers.</p>}
    </section>
  );
}
