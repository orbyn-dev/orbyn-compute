import type { JobStatusResponse, ShardStatusView } from "../lib/types";

function duration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${Number((ms / 1000).toFixed(1))} s`;
  const seconds = Math.floor(ms / 1000);
  return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

export function executionLabel(shard: ShardStatusView): string {
  if (shard.cache_hit) return "Reused";
  return shard.duration_ms == null ? "—" : duration(shard.duration_ms);
}

export function ExecutionSummary({ jobs }: { jobs: JobStatusResponse[] }) {
  const loaded = jobs.filter((job) => job.shards.length > 0);
  if (!loaded.length) return null;
  let reused = 0;
  let measured = 0;
  let unknown = 0;
  let workerMs = 0;
  for (const job of loaded) {
    for (const shard of job.shards) {
      if (shard.cache_hit) reused++;
      else if (shard.duration_ms != null) {
        workerMs += shard.duration_ms;
        measured++;
      } else unknown++;
    }
  }
  return (
    <section className="queue-bar" aria-label="Execution summary">
      <div className="queue-bar-stats">
        <span className="t2">Loaded jobs {loaded.length} / {jobs.length}</span>
        <span className="mono t2">Worker time {measured ? duration(workerMs) : "—"}</span>
        <span className="mono t3">{measured} measured</span>
        <span className="mono t3">{reused} reused</span>
        {unknown > 0 && <span className="mono t3">{unknown} without timing</span>}
      </div>
    </section>
  );
}
