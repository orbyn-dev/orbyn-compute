import { FleetView } from "../views/FleetView";
import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { JobEvidence, QueueHint } from "../components/JobEvidence";
import { JobsView } from "../views/JobsView";
import { makeDaemonStatus, makeMockBridge } from "./fixtures";

it("shows failures alongside reused shards without attributing cached time to this job", async () => {
  const api = makeMockBridge(makeDaemonStatus());
  const job = await api.getJobStatus("request");
  const base = { attempt: 1, max_attempts: 2, cached_wrapped_keys: [] };
  job.shards = [
    { ...base, shard_id: "tests", shard_index: 0, state: "failed", exit_code: 3, duration_ms: 240, cache_hit: false },
    { ...base, shard_id: "lint", shard_index: 1, state: "completed", duration_ms: 960, cache_hit: true, delivery: "reused", cached_from_job_id: "previous" },
  ];
  render(<JobEvidence job={job} queue={null} own={false} />);
  expect(screen.getByText(/exit 3/)).toBeVisible();
  expect(screen.getByText("Reused from job previous")).toBeVisible();
  expect(screen.getByText(/240 ms of worker time/)).toBeVisible();
});

it("distinguishes unknown capacity from a paused queue", async () => {
  const queue = await makeMockBridge(makeDaemonStatus()).getQueueStatus();
  const view = render(<QueueHint state="queued" queue={null} />);
  expect(screen.getByText(/status is unavailable/)).toBeVisible();
  view.rerender(<QueueHint state="queued" queue={{ ...queue, paused: true }} />);
  expect(screen.getByText(/queue is paused/)).toBeVisible();
});

it("never offers to cancel another device’s job", async () => {
  const daemon = makeDaemonStatus();
  const bridgeApi = makeMockBridge(daemon);
  const job = await bridgeApi.getJobStatus("remote");
  vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValue([{ ...job, submitter_device_id: "other", state: "running" }]);
  render(<JobsView daemon={daemon} bridgeApi={bridgeApi} />);
  expect(await screen.findByLabelText("Execution evidence")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Cancel Job" })).toBeNull();
});

it("counts only ready workers in capacity totals", async () => {
  const daemon = makeDaemonStatus();
  const bridgeApi = makeMockBridge(daemon);
  const node = { capabilities: daemon.capabilities, budget: { ...daemon.active_budget, free_cpu_cores: 3, max_cpu_cores: 7 } };
  vi.mocked(bridgeApi.listFleetNodes).mockResolvedValue({ nodes: [
    { ...node, device_id: "a", name: "Client", role: "client", status: "ready" },
    { ...node, device_id: "b", name: "Worker", role: "both", status: "ready" },
    { ...node, device_id: "c", name: "Away", role: "node", status: "offline" },
  ] });
  render(<FleetView daemon={daemon} bridgeApi={bridgeApi} />);
  expect(await screen.findByText("3 / 7 cores")).toBeVisible();
});

it("distinguishes joining shared work from a warm result and shows only reported measurements", async () => {
  const job = await makeMockBridge(makeDaemonStatus()).getJobStatus("joined");
  const base = { attempt: 1, max_attempts: 1, cached_wrapped_keys: [], cache_hit: true };
  job.shards = [
    { ...base, shard_id: "lint", shard_index: 0, state: "completed", delivery: "joined",
      cached_from_job_id: "active", producer_device_id: "builder", duration_ms: 880 },
    { ...base, shard_id: "older", shard_index: 1, state: "completed" },
  ];
  render(<JobEvidence job={job} queue={null} own={false} />);
  expect(screen.getByText("Joined work from job active")).toBeVisible();
  expect(screen.getByText("Worker builder")).toBeVisible();
  expect(screen.getByText("Cached result · source unavailable")).toBeVisible();
  expect(screen.queryByText(/ms of worker time|Reused|Peak memory|Queue 0/)).toBeNull();
});

it("orders failures by measured time, preserves zero, and qualifies incomplete evidence", async () => {
  const job = await makeMockBridge(makeDaemonStatus()).getJobStatus("failed");
  const base = { attempt: 1, max_attempts: 1, cached_wrapped_keys: [], cache_hit: false };
  job.shards = [
    { ...base, shard_id: "later", shard_index: 0, state: "timed_out", first_failure_ms: 300 },
    { ...base, shard_id: "earlier", shard_index: 1, state: "failed", first_failure_ms: 190,
      delivery: "executed", queue_ms: 0, timings: { setup_ms: 40, input_fetch_ms: 20, execution_ms: 150 } },
  ];
  const view = render(<JobEvidence job={job} queue={null} own={false} />);
  expect(screen.getByText("First failure · earlier · 190 ms after submission")).toBeVisible();
  expect(screen.getByText("Queue 0 ms")).toBeVisible();
  expect(screen.getByText("Input fetch within setup 20 ms")).toBeVisible();
  expect(screen.getByText("Execution 150 ms")).toBeVisible();
  job.shards.push({ ...base, shard_id: "unknown", shard_index: 2, state: "failed" });
  view.rerender(<JobEvidence job={job} queue={null} own={false} />);
  expect(screen.getByText(/Earliest measured failure/)).toBeVisible();
});
