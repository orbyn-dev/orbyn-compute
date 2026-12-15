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
    { ...base, shard_id: "lint", shard_index: 1, state: "completed", duration_ms: 960, cache_hit: true, cached_from_job_id: "previous" },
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
