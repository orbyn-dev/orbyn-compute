import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App, SIDEBAR_WIDTH_KEY } from "../App";
import { TerminalDrawer } from "../components/TerminalDrawer";
import { bridge, getRuntimeMode, isDemoPreview, isTauriRuntime } from "../lib/bridge";
import { findWorkloadPreset } from "../lib/presets";
import {
  createWebBridge,
  defaultWebHubUrl,
  resetWebHubSessionForTests,
  validateWebOriginUrl,
} from "../lib/webBridge";
import { OverviewView } from "../views/OverviewView";
import { FleetView } from "../views/FleetView";
import { JobsView, parseCommandArgs } from "../views/JobsView";
import { MachineView } from "../views/MachineView";
import { SettingsView } from "../views/SettingsView";
import { GIB, makeDaemonStatus, makeMockBridge } from "./fixtures";

describe("FleetView, JobsView, SettingsView, and offline handling", () => {
  it("pauses overview while hidden and coalesces slow summaries independently of the queue", async () => {
    const visibility = vi.spyOn(document, "visibilityState", "get").mockReturnValue("hidden");
    const api = makeMockBridge();
    let finish!: () => void;
    api.listTrackedSummaries = vi.fn(() => new Promise<never[]>((resolve) => { finish = () => resolve([]); }));
    try {
      render(<OverviewView daemon={makeDaemonStatus()} api={api} delegated={false} web={false}
        navigate={vi.fn()} openJob={vi.fn()} connect={vi.fn()} />);
      expect(api.getQueueStatus).not.toHaveBeenCalled();
      expect(api.listTrackedSummaries).not.toHaveBeenCalled();
      visibility.mockReturnValue("visible");
      fireEvent(document, new Event("visibilitychange"));
      await waitFor(() => expect(screen.getByText("Free slots").parentElement).toHaveTextContent("2"));
      fireEvent.click(screen.getByText("Refresh"));
      expect(api.getQueueStatus).toHaveBeenCalledTimes(2);
      expect(api.listTrackedSummaries).toHaveBeenCalledTimes(1);
      expect(api.listTrackedJobs).not.toHaveBeenCalled();
      await act(async () => finish());
      expect(await screen.findByText(/No active jobs/)).toBeInTheDocument();
    } finally {
      visibility.mockRestore();
    }
  });

  it("opens the failing job from overview and distinguishes missing capacity from zero", async () => {
    const api = makeMockBridge();
    const first = await api.getJobStatus("job_first");
    const failed = { ...first, job_id: "job_failure", state: "failed" as const };
    vi.mocked(api.listTrackedJobs).mockResolvedValue([first, failed]);
    vi.mocked(api.getQueueStatus).mockRejectedValueOnce(new Error("offline"));
    render(<App bridgeApi={api} />);
    await screen.findByText(/Some activity is unavailable/);
    expect(screen.getByText("Free slots").parentElement).toHaveTextContent("—");
    await userEvent.click(screen.getByText("Inspect failure"));
    expect(await screen.findByRole("heading", { level: 1, name: "Jobs & Logs" })).toHaveFocus();
    expect(await screen.findByRole("button", { name: /job_failure/, pressed: true })).toBeInTheDocument();
    expect(api.setSharing).not.toHaveBeenCalled();
  });

  it("renders bottom-pinned Settings nav without Account & MCP", async () => {
    const bridgeApi = makeMockBridge();
    render(<App bridgeApi={bridgeApi} />);

    expect(await screen.findByRole("button", { name: /^Fleet$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /This Machine/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Jobs & Logs/i })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Account & MCP/i })).not.toBeInTheDocument();

    const settingsBtn = screen.getByRole("button", { name: /^Settings$/i });
    expect(settingsBtn).toHaveClass("nav", "bottom");
  });

  it("renders App offline daemon banner when local daemon is stopped", async () => {
    const offline = makeDaemonStatus({
      running: false,
      status: "offline",
      sharing_enabled: false,
    });
    const bridgeApi = makeMockBridge(offline);

    render(<App bridgeApi={bridgeApi} />);

    expect(await screen.findByText(/Daemon IPC unreachable/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
  });

  it("handles FleetView signed-out, error, and online remote actions", async () => {
    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const { rerender } = render(<FleetView daemon={signedOut} bridgeApi={bridgeOut} />);
    expect(screen.getByText(/Sign in to view fleet/i)).toBeInTheDocument();
    expect(bridgeOut.listFleetNodes).not.toHaveBeenCalled();

    const online = makeDaemonStatus();
    const bridgeErr = makeMockBridge(online);
    vi.mocked(bridgeErr.listFleetNodes).mockRejectedValueOnce(new Error("connect ECONNREFUSED"));
    rerender(<FleetView daemon={online} bridgeApi={bridgeErr} />);
    expect(await screen.findByText(/Hub unreachable/i)).toBeInTheDocument();
    expect(screen.getByText(/connect ECONNREFUSED/i)).toBeInTheDocument();

    const bridgeOnline = makeMockBridge(online);
    vi.mocked(bridgeOnline.listFleetNodes).mockResolvedValue({
      nodes: [
        {
          device_id: "550e8400-e29b-41d4-a716-446655440001",
          name: "linux-srv",
          role: "node",
          status: "ready",
          capabilities: {
            ...online.capabilities,
            os: "linux",
            arch: "x86_64",
            cpu_usage_percent: 65,
            memory_used_bytes: 24 * GIB,
            total_memory_bytes: 64 * GIB,
            gpu_devices: ["NVIDIA RTX 4090"],
            total_vram_bytes: 24 * GIB,
            vram_used_bytes: 8 * GIB,
            gpu_usage_percent: 72,
            active_lease_count: 3,
          },
          budget: { ...online.active_budget, max_cpu_cores: 16, free_cpu_cores: 12 },
        },
        {
          device_id: "0cbda9ba-0176-4a3f-9d12-111122223333",
          name: "mac-local",
          role: "both",
          status: "ready",
          capabilities: {
            ...online.capabilities,
            os: "macos",
            arch: "aarch64",
            cpu_usage_percent: 40,
            memory_used_bytes: 16 * GIB,
            total_memory_bytes: 24 * GIB,
            gpu_devices: ["Apple M6"],
            total_vram_bytes: 0,
            active_lease_count: 0,
          },
          budget: { ...online.active_budget, max_cpu_cores: 4, free_cpu_cores: 4 },
        },
        {
          device_id: "dev_laptop_02",
          name: "mac-air",
          role: "client",
          status: "offline",
          capabilities: {
            ...online.capabilities,
            cpu_usage_percent: 12,
            memory_used_bytes: 6 * GIB,
            total_memory_bytes: 16 * GIB,
            active_lease_count: 0,
          },
          budget: { ...online.active_budget, max_cpu_cores: 1, free_cpu_cores: 0 },
        },
      ],
    });
    rerender(<FleetView daemon={online} bridgeApi={bridgeOnline} />);

    expect(await screen.findByText("linux-srv")).toBeInTheDocument();
    expect(screen.getByText("mac-local")).toBeInTheDocument();
    expect(screen.getByText("mac-air")).toBeInTheDocument();
    expect(screen.getByText("Local-only")).toBeInTheDocument();
    expect(screen.getByText("Live")).toBeInTheDocument();

    // 6 clean columns, flexible Device/CPU/Memory/GPU and fixed Status/Controls.
    const table = screen.getByRole("table");
    const cols = Array.from(table.querySelectorAll("colgroup col")).map((col) =>
      (col as HTMLElement).style.width || "auto",
    );
    expect(cols).toEqual(["auto", "84px", "auto", "auto", "auto", "286px"]);
    const headers = within(table)
      .getAllByRole("columnheader")
      .map((th) => th.textContent);
    expect(headers).toEqual(["Device", "Status", "CPU", "Memory", "GPU", "Controls"]);
    expect(within(table).getByRole("columnheader", { name: "Controls" })).toHaveClass("col-right");

    expect(within(table).queryByText("Shared")).not.toBeInTheDocument();
    expect(within(table).queryByText("Container")).not.toBeInTheDocument();
    expect(within(table).queryByText("Unified Memory")).not.toBeInTheDocument();
    expect(within(table).queryByText(/0 active/)).not.toBeInTheDocument();
    expect(within(table).queryByText(/cores \(/)).not.toBeInTheDocument();
    expect(within(table).queryByText(/550e8400/)).not.toBeInTheDocument();
    expect(within(table).queryByText(/0cbda9ba/)).not.toBeInTheDocument();

    // Full device_id stays available on title for hover inspection.
    expect(screen.getByTitle("550e8400-e29b-41d4-a716-446655440001")).toBeInTheDocument();
    expect(screen.getByTitle("0cbda9ba-0176-4a3f-9d12-111122223333")).toBeInTheDocument();

    // Live CPU, Memory, GPU, VRAM, and non-zero active leases render cleanly.
    const linuxRow = screen.getByTitle("550e8400-e29b-41d4-a716-446655440001").closest("tr")!;
    const macLocalRow = screen.getByTitle("0cbda9ba-0176-4a3f-9d12-111122223333").closest("tr")!;

    expect(within(linuxRow).getByText("65%")).toBeInTheDocument();
    expect(within(linuxRow).getByText("24 GiB / 64 GiB")).toBeInTheDocument();
    expect(within(linuxRow).getByText("38%")).toBeInTheDocument();
    expect(linuxRow.querySelectorAll(".cell-metric")).toHaveLength(2);
    expect(linuxRow.querySelectorAll(".cell-metric-h")).toHaveLength(2);
    expect(within(linuxRow).getByText(/NVIDIA RTX 4090 · 72%/)).toBeInTheDocument();
    expect(within(linuxRow).getByText(/8 GiB \/ 24 GiB VRAM/)).toBeInTheDocument();
    expect(within(linuxRow).getByText("3 active")).toBeInTheDocument();

    expect(within(macLocalRow).getByText("40%")).toBeInTheDocument();
    expect(within(macLocalRow).getByText("16 GiB / 24 GiB")).toBeInTheDocument();
    expect(within(macLocalRow).getByText("67%")).toBeInTheDocument();
    expect(within(macLocalRow).getByText("Apple M6")).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "CPU usage linux-srv" })).toHaveAttribute(
      "aria-valuenow",
      "65",
    );

    await userEvent.click(within(linuxRow).getByRole("button", { name: "Pause" }));
    expect(bridgeOnline.remoteControlNode).toHaveBeenCalledWith(
      "550e8400-e29b-41d4-a716-446655440001",
      "pause",
    );

    await userEvent.click(within(linuxRow).getByRole("button", { name: "Budget" }));
    const drawerCell = table.querySelector("tr.drawer-row td");
    expect(drawerCell).toHaveAttribute("colspan", "6");
    expect(drawerCell?.querySelector(".budget-editor-fields")).not.toBeNull();
    expect(drawerCell?.querySelector(".budget-editor-foot")).not.toBeNull();
    fireEvent.change(screen.getByLabelText("CPU cores"), { target: { value: "8" } });
    fireEvent.change(screen.getByLabelText("RAM (GiB)"), { target: { value: "4" } });
    await userEvent.click(screen.getByRole("button", { name: "Apply Remote Budget" }));
    expect(bridgeOnline.remoteUpdateBudget).toHaveBeenCalledWith(
      "550e8400-e29b-41d4-a716-446655440001",
      expect.objectContaining({
        max_cpu_cores: 8,
        free_cpu_cores: 8,
        max_memory_bytes: 4 * GIB,
        free_memory_bytes: 4 * GIB,
      }),
    );
  });

  it("handles JobsView signed-out, decrypted logs, pagination, and job cancellation", async () => {
    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const { rerender } = render(<JobsView daemon={signedOut} bridgeApi={bridgeOut} />);
    expect(screen.getByText(/Sign in to view jobs/i)).toBeInTheDocument();

    const online = makeDaemonStatus();
    const bridgeOnline = makeMockBridge(online);
    vi.mocked(bridgeOnline.listTrackedJobs).mockResolvedValue([
      {
        job_id: "job_0194_alpha",
        submitter_device_id: "dev_local_01",
        state: "running",
        kind: "fanout",
        priority: "interactive",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [
          {
            shard_id: "crate-core",
            shard_index: 0,
            state: "running",
            attempt: 1,
            max_attempts: 2,
            lease_id: 9,
            assigned_device_id: "dev_linux_srv_01",
          },
        ],
        created_at: "2026-12-06T03:00:00Z",
      },
    ]);
    vi.mocked(bridgeOnline.getJobLogs)
      .mockResolvedValueOnce({
        job_id: "job_0194_alpha",
        entries: [{ shard_id: "crate-core", lease_id: 9, seq: 1, text: "cargo test ok\n" }],
        next_cursor: 2,
        has_more: true,
      })
      .mockResolvedValueOnce({
        job_id: "job_0194_alpha",
        entries: [{ shard_id: "crate-core", lease_id: 9, seq: 2, text: "all 14 tests passed\n" }],
        next_cursor: null,
        has_more: false,
      });

    rerender(<JobsView daemon={online} bridgeApi={bridgeOnline} />);

    await waitFor(() =>
      expect(screen.getByLabelText("Decrypted logs")).toHaveTextContent("cargo test ok"),
    );

    await userEvent.click(screen.getByRole("button", { name: "Load More" }));
    await waitFor(() =>
      expect(screen.getByLabelText("Decrypted logs")).toHaveTextContent("all 14 tests passed"),
    );
    expect(bridgeOnline.getJobLogs).toHaveBeenNthCalledWith(2, "job_0194_alpha", 2);

    await userEvent.click(screen.getByRole("button", { name: "Cancel Job" }));
    expect(bridgeOnline.cancelJob).toHaveBeenCalledWith("job_0194_alpha");
  });

  it("renders Queue bar pause/resume, priority badges, and priority selector on queued jobs", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    vi.mocked(bridgeApi.getQueueStatus).mockResolvedValue({
      paused: false,
      max_queued_jobs: 64,
      queued_jobs: 2,
      queued_shards: 3,
      running_shards: 1,
      active_nodes: 1,
      total_node_slots: 4,
      used_node_slots: 2,
    });
    vi.mocked(bridgeApi.pauseQueue).mockResolvedValue({
      paused: true,
      max_queued_jobs: 64,
      queued_jobs: 2,
      queued_shards: 3,
      running_shards: 1,
      active_nodes: 1,
      total_node_slots: 4,
      used_node_slots: 2,
    });
    vi.mocked(bridgeApi.resumeQueue).mockResolvedValue({
      paused: false,
      max_queued_jobs: 64,
      queued_jobs: 2,
      queued_shards: 3,
      running_shards: 1,
      active_nodes: 1,
      total_node_slots: 4,
      used_node_slots: 2,
    });
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValue([
      {
        job_id: "job_urgent_1",
        submitter_device_id: "dev_local_01",
        state: "running",
        kind: "single",
        priority: "interactive",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:00:00Z",
      },
      {
        job_id: "job_normal_2",
        submitter_device_id: "dev_local_01",
        state: "queued",
        kind: "single",
        priority: "batch",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:01:00Z",
      },
      {
        job_id: "job_bg_3",
        submitter_device_id: "dev_local_01",
        state: "queued",
        kind: "single",
        priority: "background",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:02:00Z",
      },
    ]);

    render(<JobsView daemon={online} bridgeApi={bridgeApi} />);

    const queueBar = await screen.findByLabelText("Account queue status");
    expect(within(queueBar).getByText("Active")).toBeInTheDocument();
    expect(within(queueBar).getByText("2 / 64 queued")).toBeInTheDocument();
    expect(within(queueBar).getByText("·")).toBeInTheDocument();
    expect(within(queueBar).getByText("2 / 4 slots")).toBeInTheDocument();

    await userEvent.click(within(queueBar).getByRole("button", { name: "Pause Queue" }));
    expect(bridgeApi.pauseQueue).toHaveBeenCalledTimes(1);
    expect(within(queueBar).getByText("Paused")).toBeInTheDocument();

    await userEvent.click(within(queueBar).getByRole("button", { name: "Resume Queue" }));
    expect(bridgeApi.resumeQueue).toHaveBeenCalledTimes(1);
    expect(within(queueBar).getByText("Active")).toBeInTheDocument();

    // Left pane shows Urgent and Background badges, omitting default Normal/Batch badge, with truncatable IDs.
    const jobList = screen.getByLabelText("Tracked jobs");
    expect(within(jobList).getByText("job_urgent_1")).toHaveClass("truncate");
    expect(within(jobList).getByText("Urgent")).toBeInTheDocument();
    expect(within(jobList).getByText("Background")).toBeInTheDocument();
    expect(within(jobList).queryByText("Normal")).not.toBeInTheDocument();

    // Running job does not render queued priority selector; queued job does and calls setJobPriority.
    expect(screen.queryByLabelText("Job priority")).not.toBeInTheDocument();
    await userEvent.click(within(jobList).getByRole("button", { name: /job_normal_2/i }));
    const prioSelect = screen.getByLabelText("Job priority");
    expect(prioSelect).toHaveValue("batch");

    await userEvent.selectOptions(prioSelect, "interactive");
    expect(bridgeApi.setJobPriority).toHaveBeenCalledWith("job_normal_2", "interactive");
    expect(await within(jobList).findAllByText("Urgent")).toHaveLength(2);
  });

  it("preserves partial refresh data and discards stale refresh overwritten by queue mutation", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValueOnce([
      {
        job_id: "job_partial_ok",
        submitter_device_id: "dev_local_01",
        state: "queued",
        kind: "single",
        priority: "batch",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:00:00Z",
      },
    ]);
    vi.mocked(bridgeApi.getQueueStatus).mockRejectedValueOnce(new Error("queue temporarily unavailable"));

    render(<JobsView daemon={online} bridgeApi={bridgeApi} />);

    // Partial failure keeps tracked jobs while surfacing the queue error banner.
    const jobList = await screen.findByLabelText("Tracked jobs");
    expect(await within(jobList).findByText("job_partial_ok")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("queue temporarily unavailable");

    // Retry loads both jobs and queue status cleanly.
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValueOnce([
      {
        job_id: "job_race_ok",
        submitter_device_id: "dev_local_01",
        state: "queued",
        kind: "single",
        priority: "batch",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:00:00Z",
      },
    ]);
    vi.mocked(bridgeApi.getQueueStatus).mockResolvedValueOnce({
      paused: false,
      max_queued_jobs: 64,
      queued_jobs: 1,
      queued_shards: 1,
      running_shards: 0,
      active_nodes: 1,
      total_node_slots: 2,
      used_node_slots: 0,
    });

    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    const retryQueueBar = await screen.findByLabelText("Account queue status");
    expect(within(retryQueueBar).getByText("1 / 64 queued")).toBeInTheDocument();

    // Now test mutation invalidating an in-flight refresh (both jobs and queue status).
    let resolveInFlightList!: (value: Awaited<ReturnType<typeof bridgeApi.listTrackedJobs>>) => void;
    let resolveInFlightQueue!: (value: Awaited<ReturnType<typeof bridgeApi.getQueueStatus>>) => void;
    vi.mocked(bridgeApi.listTrackedJobs).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveInFlightList = resolve;
        }),
    );
    vi.mocked(bridgeApi.getQueueStatus).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveInFlightQueue = resolve;
        }),
    );
    vi.mocked(bridgeApi.pauseQueue).mockResolvedValueOnce({
      paused: true,
      max_queued_jobs: 64,
      queued_jobs: 1,
      queued_shards: 1,
      running_shards: 0,
      active_nodes: 1,
      total_node_slots: 2,
      used_node_slots: 0,
    });

    await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await userEvent.click(within(retryQueueBar).getByRole("button", { name: "Pause Queue" }));
    expect(within(retryQueueBar).getByText("Paused")).toBeInTheDocument();

    // Late resolution of the pre-mutation refresh must be discarded.
    resolveInFlightList([
      {
        job_id: "job_stale_overwrite",
        submitter_device_id: "dev_local_01",
        state: "queued",
        kind: "single",
        priority: "batch",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:00:00Z",
      },
    ]);
    resolveInFlightQueue({
      paused: false,
      max_queued_jobs: 64,
      queued_jobs: 99,
      queued_shards: 99,
      running_shards: 0,
      active_nodes: 1,
      total_node_slots: 2,
      used_node_slots: 0,
    });
    await waitFor(() => {
      expect(within(retryQueueBar).getByText("Paused")).toBeInTheDocument();
      expect(within(retryQueueBar).getByText("1 / 64 queued")).toBeInTheDocument();
      expect(screen.queryByText("job_stale_overwrite")).not.toBeInTheDocument();
    });
  });

  it("discards stale out-of-order log responses when switching jobs", async () => {
    const online = makeDaemonStatus();
    const bridgeOnline = makeMockBridge(online);
    vi.mocked(bridgeOnline.listTrackedJobs).mockResolvedValue([
      {
        job_id: "job_alpha",
        submitter_device_id: "dev_local_01",
        state: "running",
        kind: "single",
        priority: "interactive",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:00:00Z",
      },
      {
        job_id: "job_beta",
        submitter_device_id: "dev_local_01",
        state: "running",
        kind: "single",
        priority: "interactive",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [],
        created_at: "2026-12-06T03:01:00Z",
      },
    ]);

    let resolveAlpha!: (value: {
      job_id: string;
      entries: Array<{ shard_id: string; lease_id: number; seq: number; text: string }>;
      next_cursor: number | null;
      has_more: boolean;
    }) => void;
    let resolveBeta!: typeof resolveAlpha;

    vi.mocked(bridgeOnline.getJobLogs).mockImplementation((jobId) => {
      if (jobId === "job_alpha") {
        return new Promise((resolve) => {
          resolveAlpha = resolve;
        });
      }
      return new Promise((resolve) => {
        resolveBeta = resolve;
      });
    });

    render(<JobsView daemon={online} bridgeApi={bridgeOnline} />);

    // Wait for both jobs to load and initial job_alpha log request to start.
    const betaButton = await screen.findByRole("button", { name: /job_beta/i });
    await waitFor(() => expect(bridgeOnline.getJobLogs).toHaveBeenCalledWith("job_alpha", undefined));

    // Switch to job_beta before job_alpha's logs resolve.
    await userEvent.click(betaButton);
    await waitFor(() => expect(bridgeOnline.getJobLogs).toHaveBeenCalledWith("job_beta", undefined));

    // Resolve job_beta first.
    resolveBeta({
      job_id: "job_beta",
      entries: [{ shard_id: "beta-0", lease_id: 2, seq: 1, text: "beta fresh output\n" }],
      next_cursor: 2,
      has_more: false,
    });
    await waitFor(() =>
      expect(screen.getByLabelText("Decrypted logs")).toHaveTextContent("beta fresh output"),
    );

    // Now resolve the stale job_alpha request out-of-order; it must be discarded.
    resolveAlpha({
      job_id: "job_alpha",
      entries: [{ shard_id: "alpha-0", lease_id: 1, seq: 1, text: "stale alpha output\n" }],
      next_cursor: 99,
      has_more: true,
    });
    await new Promise((r) => setTimeout(r, 20));

    expect(screen.getByLabelText("Decrypted logs")).toHaveTextContent("beta fresh output");
    expect(screen.getByLabelText("Decrypted logs")).not.toHaveTextContent("stale alpha output");
    expect(screen.queryByRole("button", { name: "Load More" })).not.toBeInTheDocument();
  });

  it("handles SettingsView split categories, Find a setting filter, and clears banners on switch", async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const onRefresh = vi.fn(async () => undefined);
    const onThemeChange = vi.fn();
    const onDarkThemeChange = vi.fn();

    const { rerender } = render(
      <SettingsView
        daemon={signedOut}
        themeChoice="system"
        darkTheme="dark"
        onThemeChange={onThemeChange}
        onDarkThemeChange={onDarkThemeChange}
        onRefreshDaemon={onRefresh}
        bridgeApi={bridgeOut}
      />,
    );

    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2, name: "Account" })).toBeInTheDocument();

    const categories = screen.getByLabelText("Settings categories");
    expect(within(categories).getByRole("button", { name: "Account" })).toHaveAttribute(
      "aria-current",
      "true",
    );
    expect(within(categories).getByRole("button", { name: "Appearance" })).toBeInTheDocument();
    expect(within(categories).getByRole("button", { name: "MCP & Agents" })).toBeInTheDocument();
    expect(within(categories).getByRole("button", { name: "About" })).toBeInTheDocument();

    expect(screen.getByText(/Not signed in/i)).toBeInTheDocument();
    expect(screen.getByText(/orbyn-compute login/i)).toBeInTheDocument();

    const online = makeDaemonStatus();
    const bridgeOnline = makeMockBridge(online);
    rerender(
      <SettingsView
        daemon={online}
        themeChoice="dark"
        darkTheme="dark"
        onThemeChange={onThemeChange}
        onDarkThemeChange={onDarkThemeChange}
        onRefreshDaemon={onRefresh}
        bridgeApi={bridgeOnline}
      />,
    );

    expect(screen.getByText("mac-studio")).toBeInTheDocument();
    expect(screen.getByText(/Authenticated via Orbyn Engine/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Sign Out & Forget Keys/i }));
    expect(bridgeOnline.signOutAccount).toHaveBeenCalledWith(true);
    expect(onRefresh).toHaveBeenCalled();
    expect(screen.getByRole("status")).toHaveTextContent("signed out");

    // Switching categories clears prior notice/error banners.
    await userEvent.click(within(categories).getByRole("button", { name: "Appearance" }));
    expect(screen.getByRole("heading", { level: 2, name: "Appearance" })).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(within(categories).getByRole("button", { name: "Appearance" })).toHaveAttribute(
      "aria-current",
      "true",
    );

    await userEvent.click(
      within(screen.getByRole("group", { name: "Theme" })).getByRole("button", { name: "Dim" }),
    );
    expect(onThemeChange).toHaveBeenCalledWith("dim");
    await userEvent.click(
      within(screen.getByRole("group", { name: "System dark palette" })).getByRole("button", {
        name: "Dim",
      }),
    );
    expect(onDarkThemeChange).toHaveBeenCalledWith("dim");

    // Live "Find a setting" filtering narrows the category list.
    const findInput = screen.getByLabelText("Find a setting");
    await userEvent.type(findInput, "mcp");
    expect(within(categories).getByRole("button", { name: "MCP & Agents" })).toBeInTheDocument();
    expect(within(categories).queryByRole("button", { name: "Account" })).not.toBeInTheDocument();
    expect(within(categories).queryByRole("button", { name: "Appearance" })).not.toBeInTheDocument();
    expect(within(categories).queryByRole("button", { name: "About" })).not.toBeInTheDocument();

    await userEvent.click(within(categories).getByRole("button", { name: "MCP & Agents" }));
    expect(screen.getByRole("heading", { level: 2, name: "MCP & Agents" })).toBeInTheDocument();
    expect(await screen.findByLabelText("MCP configuration JSON")).toHaveTextContent(
      '"orbyn-compute"',
    );
    await userEvent.click(screen.getByRole("button", { name: "Copy JSON" }));
    expect(writeText).toHaveBeenCalledTimes(1);

    await userEvent.clear(findInput);
    await userEvent.type(findInput, "zzzz");
    expect(within(categories).getByText("No matching settings")).toBeInTheDocument();
    expect(within(categories).queryByRole("button")).not.toBeInTheDocument();

    await userEvent.clear(findInput);
    await userEvent.click(within(categories).getByRole("button", { name: "About" }));
    expect(screen.getByRole("heading", { level: 2, name: "About" })).toBeInTheDocument();
    expect(screen.getByText("Orbyn Compute")).toBeInTheDocument();
    expect(screen.getByText("0.1.0")).toBeInTheDocument();
    expect(screen.getByText("MIT OR Apache-2.0")).toBeInTheDocument();
    expect(screen.getByText(/Local-Only DeviceRole & Privacy/i)).toBeInTheDocument();

    // Verify error banner also clears when switching categories.
    vi.mocked(bridgeOnline.signOutAccount).mockRejectedValueOnce(new Error("keyring locked"));
    await userEvent.click(within(categories).getByRole("button", { name: "Account" }));
    await userEvent.click(screen.getByRole("button", { name: /Sign Out & Forget Keys/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("keyring locked");

    await userEvent.click(within(categories).getByRole("button", { name: "About" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("supports Unit 9 in-app sign-in, 60s pairing code generation, and one-click MCP setup", async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const onRefresh = vi.fn(async () => undefined);

    const { rerender } = render(
      <SettingsView
        daemon={signedOut}
        themeChoice="system"
        darkTheme="dark"
        onThemeChange={vi.fn()}
        onDarkThemeChange={vi.fn()}
        onRefreshDaemon={onRefresh}
        bridgeApi={bridgeOut}
      />,
    );

    // 1. Signed-out inline Sign In form uses `.btn`, invokes signInAccount, and clears password input.
    const emailInput = screen.getByLabelText("Email");
    const passwordInput = screen.getByLabelText("Password");
    const deviceInput = screen.getByLabelText("Device Name (optional)");
    const signInBtn = screen.getByRole("button", { name: /^Sign In$/i });
    expect(signInBtn).toHaveClass("btn");
    await userEvent.type(emailInput, "user@orbyn.dev");
    await userEvent.type(passwordInput, "s3cret-passphrase");
    await userEvent.type(deviceInput, "mac-studio");
    await userEvent.click(signInBtn);

    expect(bridgeOut.signInAccount).toHaveBeenCalledWith({
      email: "user@orbyn.dev",
      password: "s3cret-passphrase",
      engine_url: "https://api.orbyn.dev",
      hub_url: "https://compute.orbyn.dev",
      device_name: "mac-studio",
    });
    expect(onRefresh).toHaveBeenCalledTimes(1);
    expect(passwordInput).toHaveValue("");
    expect(await screen.findByRole("status")).toHaveTextContent("Signed in as user@orbyn.dev");

    // 2. Signed-in view can generate a 60s pairing code with `.btn`, live countdown & expiry, and copyable CLI command.
    const online = makeDaemonStatus();
    const bridgeOnline = makeMockBridge(online);
    rerender(
      <SettingsView
        daemon={online}
        themeChoice="system"
        darkTheme="dark"
        onThemeChange={vi.fn()}
        onDarkThemeChange={vi.fn()}
        onRefreshDaemon={onRefresh}
        bridgeApi={bridgeOnline}
      />,
    );

    const pairBtn = screen.getByRole("button", { name: /Generate 60s Pairing Code/i });
    expect(pairBtn).toHaveClass("btn");
    await userEvent.type(screen.getByLabelText("Suggested Device Name (optional)"), "gpu-box");
    await userEvent.click(pairBtn);
    expect(bridgeOnline.createPairingCode).toHaveBeenCalledWith("gpu-box");
    expect(await screen.findByLabelText("Pairing code")).toHaveTextContent("ABCD-2345");
    expect(screen.getByLabelText("Pairing code countdown")).toHaveTextContent(/Expires in \d+s/);
    expect(screen.getByLabelText("Pairing CLI command")).toHaveTextContent(
      "orbyn-compute pair --code ABCD-2345 --hub https://compute.orbyn.dev --role client",
    );
    await userEvent.click(screen.getByRole("button", { name: /Copy CLI Command/i }));
    expect(writeText).toHaveBeenCalledWith(
      "orbyn-compute pair --code ABCD-2345 --hub https://compute.orbyn.dev --role client",
    );

    // Expired pairing code transitions badge cleanly to "Expired".
    vi.mocked(bridgeOnline.createPairingCode).mockResolvedValueOnce({
      code: "EXPD-1234",
      expires_at_unix_ms: Date.now() - 1000,
      cli_command: "orbyn-compute pair --code EXPD-1234 --hub https://compute.orbyn.dev --role client",
    });
    await userEvent.click(pairBtn);
    expect(await screen.findByLabelText("Pairing code")).toHaveTextContent("EXPD-1234");
    expect(screen.getByLabelText("Pairing code countdown")).toHaveTextContent("Expired");

    // 3. MCP & Agents lists all 4 clients, uses `.btn` on Configure, and runs one-click Configure / Remove.
    const categories = screen.getByLabelText("Settings categories");
    await userEvent.click(within(categories).getByRole("button", { name: "MCP & Agents" }));
    expect(await screen.findByText("Claude Desktop")).toBeInTheDocument();
    expect(screen.getByText("Cursor")).toBeInTheDocument();
    expect(screen.getByText("Windsurf")).toBeInTheDocument();
    expect(screen.getByText("Antigravity")).toBeInTheDocument();

    const configureClaudeBtn = screen.getByRole("button", { name: "Configure Claude Desktop" });
    expect(configureClaudeBtn).toHaveClass("btn");
    await userEvent.click(configureClaudeBtn);
    expect(bridgeOnline.configureMcpClient).toHaveBeenCalledWith("claude_desktop");
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Configured Orbyn Compute MCP for Claude Desktop",
    );
    expect(screen.getByRole("button", { name: "Remove Claude Desktop" })).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Remove Cursor" }));
    expect(bridgeOnline.removeMcpClient).toHaveBeenCalledWith("cursor");
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Removed Orbyn Compute MCP from Cursor",
    );
    expect(screen.getByRole("button", { name: "Configure Cursor" })).toBeInTheDocument();
  });

  it("shows MCP inspection error with working Retry fallback and blocks desktop-only ops in web mode", async () => {
    await expect(bridge.configureMcpClient("cursor")).rejects.toThrow(
      /Desktop app required/i,
    );
    await expect(bridge.openShellSession("node_1")).rejects.toThrow(
      /Desktop app required/i,
    );

    const online = makeDaemonStatus();
    const bridgeErr = makeMockBridge(online);
    vi.mocked(bridgeErr.listMcpClients).mockRejectedValueOnce(new Error("permission denied"));

    render(
      <SettingsView
        daemon={online}
        themeChoice="system"
        darkTheme="dark"
        onThemeChange={vi.fn()}
        onDarkThemeChange={vi.fn()}
        onRefreshDaemon={vi.fn(async () => undefined)}
        initialSection="mcp"
        bridgeApi={bridgeErr}
      />,
    );

    expect(
      await screen.findByText(/Could not inspect installed AI agents: permission denied/i),
    ).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Claude Desktop")).toBeInTheDocument();
    expect(bridgeErr.listMcpClients).toHaveBeenCalledTimes(2);
  });

  it("renders clean Web Dashboard mode without browser-preview offline banner or This Machine nav", async () => {
    expect(isTauriRuntime()).toBe(false);
    expect(getRuntimeMode()).toBe("web");

    const status = await bridge.getDaemonStatus();
    expect(status.running).toBe(false);
    expect(status.role).toBe("client");
    expect(status.status).toBe("offline");
    expect(status.auth.logged_in).toBe(false);

    const mcp = await bridge.getMcpConfig();
    expect(mcp.command).toBe("orbyn-compute");
    expect(mcp.args).toEqual(["mcp"]);
    expect(mcp.json).toContain('"orbyn-compute"');

    render(<App />);
    expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
    expect(screen.queryByText(/Daemon offline \(browser preview\)/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /This Machine/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/IPC error/i)).not.toBeInTheDocument();
  });

  it("provides signed-in Fleet demo data in browser preview when ?demo=1 is present", async () => {
    const prevHref = window.location.pathname + window.location.search;
    window.history.replaceState(null, "", "/?demo=1");
    try {
      expect(isDemoPreview()).toBe(true);
      const status = await bridge.getDaemonStatus();
      expect(status.running).toBe(true);
      expect(status.auth.logged_in).toBe(true);
      expect(status.auth.account_id).toBe("dev@orbyn.local");
      expect(status.auth.hub_url).toBe("http://127.0.0.1:19090");

      const fleet = await bridge.listFleetNodes();
      expect(fleet.nodes).toHaveLength(3);
      expect(fleet.nodes[0]).toMatchObject({
        name: "mac-local",
        status: "ready",
        capabilities: expect.objectContaining({ gpu_devices: ["Apple M6"] }),
      });
      expect(fleet.nodes[1]).toMatchObject({
        name: "workstation-gpu",
        status: "paused",
        capabilities: expect.objectContaining({ gpu_devices: ["NVIDIA RTX 4090"] }),
      });
      expect(fleet.nodes[2]).toMatchObject({
        name: "gpu-render-box",
        status: "offline",
        capabilities: expect.objectContaining({
          gpu_devices: ["NVIDIA RTX 4090"],
          wol_mac_address: "AA:BB:CC:DD:EE:11",
        }),
      });
    } finally {
      window.history.replaceState(null, "", prevHref || "/");
    }
    expect(isDemoPreview()).toBe(false);
  });

  it("uses h3 headings in empty FleetView and JobsView states", async () => {
    const online = makeDaemonStatus();
    const bridgeEmpty = makeMockBridge(online);

    const { unmount } = render(<FleetView daemon={online} bridgeApi={bridgeEmpty} />);
    expect(
      await screen.findByRole("heading", { level: 3, name: "No nodes registered" }),
    ).toBeInTheDocument();
    unmount();

    render(<JobsView daemon={online} bridgeApi={bridgeEmpty} />);
    expect(
      await screen.findByRole("heading", { level: 3, name: "No local jobs" }),
    ).toBeInTheDocument();
  });

  it("resets sheet scroll position and transient view state when switching tabs", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    const originalScrollTo = Object.getOwnPropertyDescriptor(HTMLElement.prototype, "scrollTo");
    const scrolledElements: HTMLElement[] = [];
    const scrollToSpy = vi.fn(function (this: HTMLElement) {
      scrolledElements.push(this);
    });
    Object.defineProperty(HTMLElement.prototype, "scrollTo", {
      configurable: true,
      writable: true,
      value: scrollToSpy,
    });

    try {
      const { container } = render(<App bridgeApi={bridgeApi} />);
      fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));

      expect(
        await screen.findByRole("switch", { name: "Share local compute" }),
      ).toBeInTheDocument();

      const sheet = container.querySelector("main.sheet");
      expect(sheet).not.toBeNull();
      expect(scrolledElements).toContain(sheet);

      scrollToSpy.mockClear();
      scrolledElements.length = 0;

      await userEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
      expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
      expect(screen.getByRole("heading", { level: 2, name: "Account" })).toBeInTheDocument();
      expect(scrollToSpy).toHaveBeenCalledWith({ top: 0 });
      expect(scrolledElements).toContain(sheet);
      expect(scrolledElements).toContain(sheet!.querySelector(":scope > .split > .l"));
      expect(scrolledElements).toContain(sheet!.querySelector(":scope > .split > .r"));

      // Enter a filter in Settings, switch through tabs, then back to Settings to verify resets.
      const findInput = screen.getByLabelText("Find a setting");
      await userEvent.type(findInput, "nonexistent");
      expect(screen.getByText("No matching settings")).toBeInTheDocument();

      scrolledElements.length = 0;
      await userEvent.click(screen.getByRole("button", { name: /Jobs & Logs/i }));
      expect(await screen.findByRole("heading", { level: 1, name: "Jobs & Logs" })).toBeInTheDocument();
      expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });
      expect(scrolledElements).toContain(sheet);

      scrolledElements.length = 0;
      await userEvent.click(screen.getByRole("button", { name: /^Fleet$/i }));
      expect(await screen.findByRole("heading", { level: 1, name: "Fleet" })).toBeInTheDocument();
      expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });
      expect(scrolledElements).toContain(sheet);
      expect(scrolledElements).toContain(sheet!.querySelector(":scope > .pad"));

      scrolledElements.length = 0;
      await userEvent.click(screen.getByRole("button", { name: /This Machine/i }));
      expect(await screen.findByRole("switch", { name: "Share local compute" })).toBeInTheDocument();
      expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });
      expect(scrolledElements).toContain(sheet);
      expect(scrolledElements).toContain(sheet!.querySelector(":scope > .pad"));

      scrolledElements.length = 0;
      await userEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
      expect(screen.getByLabelText("Find a setting")).toHaveValue("");
      expect(screen.queryByText("No matching settings")).not.toBeInTheDocument();
      expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });
      expect(scrolledElements).toContain(sheet);
      expect(scrolledElements).toContain(sheet!.querySelector(":scope > .split > .l"));
      expect(scrolledElements).toContain(sheet!.querySelector(":scope > .split > .r"));
    } finally {
      if (originalScrollTo) {
        Object.defineProperty(HTMLElement.prototype, "scrollTo", originalScrollTo);
      } else {
        delete (HTMLElement.prototype as { scrollTo?: unknown }).scrollTo;
      }
    }
  });

  it("renders Engineering sidebar without brand/footer boxes, hides zero lease count, and shows status dot + active leases", async () => {
    const idleStatus = makeDaemonStatus({
      capabilities: {
        ...makeDaemonStatus().capabilities,
        active_lease_count: 0,
      },
      active_leases: [],
    });
    const bridgeIdle = makeMockBridge(idleStatus);
    const { container, rerender } = render(<App bridgeApi={bridgeIdle} />);

    const aside = await screen.findByLabelText("Primary navigation");
    expect(container.querySelector(".side-brand")).toBeNull();
    expect(container.querySelector(".side-foot")).toBeNull();
    expect(container.querySelector(".side-status")).toBeNull();

    expect(within(aside).getByText("Compute")).toBeInTheDocument();
    const machineBtn = within(aside).getByRole("button", { name: /This Machine/i });
    expect(machineBtn.querySelector(".n")).toBeNull();
    expect(machineBtn.querySelector(".dot.green")).not.toBeNull();
    expect(within(aside).queryByText("Both")).not.toBeInTheDocument();

    const settingsBtn = within(aside).getByRole("button", { name: /^Settings$/i });
    expect(settingsBtn).toHaveClass("nav", "bottom");

    // When paused/offline with active leases, dot turns amber and lease count appears in .n.
    const busyPaused = makeDaemonStatus({
      running: true,
      status: "paused",
      sharing_enabled: false,
      capabilities: {
        ...makeDaemonStatus().capabilities,
        active_lease_count: 3,
      },
    });
    const bridgeBusy = makeMockBridge(busyPaused);
    rerender(<App bridgeApi={bridgeBusy} />);
    await waitFor(() => {
      const updatedMachine = within(aside).getByRole("button", { name: /This Machine/i });
      expect(updatedMachine.querySelector(".dot.amber")).not.toBeNull();
      expect(updatedMachine.querySelector(".n")).toHaveTextContent("3");
    });

    // When node status is revoked, dot turns red with Node revoked label.
    const revokedStatus = makeDaemonStatus({
      running: false,
      status: "revoked",
      sharing_enabled: false,
      capabilities: {
        ...makeDaemonStatus().capabilities,
        active_lease_count: 0,
      },
    });
    rerender(<App bridgeApi={makeMockBridge(revokedStatus)} />);
    await waitFor(() => {
      const updatedMachine = within(aside).getByRole("button", { name: /This Machine/i });
      const redDot = updatedMachine.querySelector(".dot.red");
      expect(redDot).not.toBeNull();
      expect(redDot).toHaveAttribute("aria-label", "Node revoked");
    });
  });

  it("toggles sidebar collapse via top-bar button and Cmd/Ctrl+Backslash shortcut", async () => {
    const bridgeApi = makeMockBridge();
    const { container } = render(<App bridgeApi={bridgeApi} />);
    fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));

    const appRoot = container.querySelector(".app");
    expect(appRoot).not.toBeNull();
    expect(appRoot).not.toHaveClass("side-hidden");

    const toggleBtn = await screen.findByRole("button", { name: "Toggle sidebar" });
    expect(toggleBtn).toHaveAttribute("aria-expanded", "true");

    await userEvent.click(toggleBtn);
    expect(appRoot).toHaveClass("side-hidden");
    expect(toggleBtn).toHaveAttribute("aria-expanded", "false");

    // Shortcut Cmd+\ restores sidebar, but is ignored when focus is inside an input.
    const nodeNameInput = screen.getByLabelText("Node name");
    nodeNameInput.focus();
    fireEvent.keyDown(nodeNameInput, { key: "\\", metaKey: true });
    expect(appRoot).toHaveClass("side-hidden");

    nodeNameInput.blur();
    fireEvent.keyDown(window, { key: "\\", metaKey: true });
    expect(appRoot).not.toHaveClass("side-hidden");
    expect(toggleBtn).toHaveAttribute("aria-expanded", "true");
  });

  it("resizes sidebar via rail, persists width, and resets to 224px on double-click", async () => {
    localStorage.setItem(SIDEBAR_WIDTH_KEY, "300");
    try {
      const bridgeApi = makeMockBridge();
      const { container } = render(<App bridgeApi={bridgeApi} />);

      const appRoot = container.querySelector(".app") as HTMLElement;
      expect(appRoot.style.getPropertyValue("--side-w")).toBe("300px");

      const rail = await screen.findByRole("separator", { name: "Resize sidebar" });
      fireEvent.keyDown(rail, { key: "ArrowRight" });
      expect(appRoot.style.getPropertyValue("--side-w")).toBe("312px");
      expect(localStorage.getItem(SIDEBAR_WIDTH_KEY)).toBe("312");

      // Pointer drag clamps between 180px and 420px and persists on pointerup.
      fireEvent.pointerDown(rail, { button: 0, clientX: 312 });
      fireEvent.pointerMove(window, { clientX: 100 });
      expect(appRoot.style.getPropertyValue("--side-w")).toBe("180px");
      fireEvent.pointerMove(window, { clientX: 600 });
      expect(appRoot.style.getPropertyValue("--side-w")).toBe("420px");
      fireEvent.pointerUp(window);
      expect(localStorage.getItem(SIDEBAR_WIDTH_KEY)).toBe("420");

      fireEvent.doubleClick(rail);
      expect(appRoot.style.getPropertyValue("--side-w")).toBe("224px");
      expect(localStorage.getItem(SIDEBAR_WIDTH_KEY)).toBe("224");
    } finally {
      localStorage.removeItem(SIDEBAR_WIDTH_KEY);
    }
  });

  it("opens Cmd+K Quick Jump palette, filters, navigates, runs actions, and closes on Escape", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    render(<App bridgeApi={bridgeApi} />);
    fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));

    await screen.findByRole("heading", { level: 1, name: "This Machine" });

    // Open via Quick jump button in sidebar.
    await userEvent.click(screen.getByRole("button", { name: /Quick jump/i }));
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    const searchInput = within(dialog).getByLabelText("Quick jump search");
    expect(searchInput).toHaveFocus();

    // Filter to Fleet and press Enter to navigate.
    await userEvent.type(searchInput, "fleet");
    fireEvent.keyDown(dialog, { key: "Enter" });
    expect(screen.queryByRole("dialog", { name: "Quick jump palette" })).not.toBeInTheDocument();
    expect(await screen.findByRole("heading", { level: 1, name: "Fleet" })).toBeInTheDocument();

    // Re-open with Cmd+K, run Pause, and check error surfacing on rejection.
    vi.mocked(bridgeApi.controlLocalNode).mockRejectedValueOnce(new Error("Daemon IPC refused"));
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog2 = screen.getByRole("dialog", { name: "Quick jump palette" });
    const searchInput2 = within(dialog2).getByLabelText("Quick jump search");
    await userEvent.type(searchInput2, "pause");
    fireEvent.keyDown(dialog2, { key: "Enter" });
    expect(bridgeApi.controlLocalNode).toHaveBeenCalledWith("pause");
    expect(await screen.findByRole("alert")).toHaveTextContent("Daemon IPC refused");

    // Global Escape on window closes the palette even when focus is outside .cmdk.
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog3 = screen.getByRole("dialog", { name: "Quick jump palette" });
    expect(dialog3).toBeInTheDocument();
    (document.activeElement as HTMLElement | null)?.blur();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Quick jump palette" })).not.toBeInTheDocument();
  });

  it("auto-polls daemon every 2s in Tauri runtime and fleet every 3s while visible", async () => {
    vi.useFakeTimers();
    const originalTauri = (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      value: {},
    });

    try {
      const online = makeDaemonStatus();
      const bridgeApi = makeMockBridge(online);

      const { unmount } = render(<App bridgeApi={bridgeApi} />);
      await vi.advanceTimersByTimeAsync(1);
      expect(bridgeApi.getDaemonStatus).toHaveBeenCalledTimes(1);

      await vi.advanceTimersByTimeAsync(2000);
      expect(bridgeApi.getDaemonStatus).toHaveBeenCalledTimes(2);
      unmount();
      vi.mocked(bridgeApi.listFleetNodes).mockClear();

      render(<FleetView daemon={online} bridgeApi={bridgeApi} />);
      await vi.advanceTimersByTimeAsync(1);
      expect(bridgeApi.listFleetNodes).toHaveBeenCalledTimes(1);

      await vi.advanceTimersByTimeAsync(3000);
      expect(bridgeApi.listFleetNodes).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
      if (originalTauri === undefined) {
        delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
      } else {
        Object.defineProperty(window, "__TAURI_INTERNALS__", {
          configurable: true,
          value: originalTauri,
        });
      }
    }
  });

  it("pauses polling when hidden, cleans up timers on unmount, and prevents stale poll races", async () => {
    vi.useFakeTimers();
    const originalTauri = (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
    const originalVisibility = Object.getOwnPropertyDescriptor(document, "visibilityState");
    let visibility: DocumentVisibilityState = "visible";

    Object.defineProperty(window, "__TAURI_INTERNALS__", {
      configurable: true,
      value: {},
    });
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get: () => visibility,
    });

    try {
      const online = makeDaemonStatus({ node_name: "initial-node" });
      const bridgeApi = makeMockBridge(online);
      const { unmount } = render(<App bridgeApi={bridgeApi} />);
      await vi.advanceTimersByTimeAsync(1);
      expect(bridgeApi.getDaemonStatus).toHaveBeenCalledTimes(1);

      // Hidden tab pauses 2s polling.
      visibility = "hidden";
      await vi.advanceTimersByTimeAsync(6000);
      expect(bridgeApi.getDaemonStatus).toHaveBeenCalledTimes(1);

      // Returning to visible triggers immediate refresh and resumes polling.
      visibility = "visible";
      document.dispatchEvent(new Event("visibilitychange"));
      await vi.advanceTimersByTimeAsync(1);
      expect(bridgeApi.getDaemonStatus).toHaveBeenCalledTimes(2);

      // Unmount stops all timers cleanly.
      unmount();
      await vi.advanceTimersByTimeAsync(6000);
      expect(bridgeApi.getDaemonStatus).toHaveBeenCalledTimes(2);

      // FleetView: silent 3s poll does not clear existing Hub unreachable banner before resolving,
      // and stale in-flight silent poll cannot overwrite a newer explicit refresh.
      let resolveStaleSilent!: (val: { nodes: [] }) => void;
      vi.mocked(bridgeApi.listFleetNodes)
        .mockRejectedValueOnce(new Error("hub down"))
        .mockImplementationOnce(
          () =>
            new Promise((resolve) => {
              resolveStaleSilent = resolve;
            }),
        )
        .mockResolvedValueOnce({
          nodes: [
            {
              device_id: "dev_fresh_01",
              name: "fresh-node",
              role: "node",
              status: "ready",
              capabilities: online.capabilities,
              budget: online.active_budget,
            },
          ],
        });

      const fleet = render(<FleetView daemon={online} bridgeApi={bridgeApi} />);
      await act(async () => {
        await vi.advanceTimersByTimeAsync(20);
      });
      expect(fleet.getByRole("alert")).toHaveTextContent("hub down");

      // Advance 3s to fire silent poll (stays pending); alert must NOT flicker away while pending.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3000);
      });
      expect(fleet.getByRole("alert")).toHaveTextContent("hub down");

      // Trigger manual Refresh (non-silent) while silent poll is still pending.
      await act(async () => {
        fireEvent.click(fleet.getByRole("button", { name: "Refresh" }));
        await vi.advanceTimersByTimeAsync(20);
      });
      expect(fleet.getByText("fresh-node")).toBeInTheDocument();

      // Now resolve the older silent poll with empty nodes; it must be discarded.
      await act(async () => {
        resolveStaleSilent({ nodes: [] });
        await vi.advanceTimersByTimeAsync(20);
      });
      expect(fleet.getByText("fresh-node")).toBeInTheDocument();
      fleet.unmount();
    } finally {
      vi.useRealTimers();
      if (originalTauri === undefined) {
        delete (window as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
      } else {
        Object.defineProperty(window, "__TAURI_INTERNALS__", {
          configurable: true,
          value: originalTauri,
        });
      }
      if (originalVisibility) {
        Object.defineProperty(document, "visibilityState", originalVisibility);
      }
    }
  });

  it("submits encrypted jobs from Run Job modal, handles 429 backpressure, and opens from Cmd+K", async () => {
    expect(parseCommandArgs('sh -c "echo hello && uname -a"', false)).toEqual([
      "sh",
      "-c",
      "echo hello && uname -a",
    ]);
    expect(parseCommandArgs("echo hello && uname -a", true)).toEqual([
      "sh",
      "-c",
      "echo hello && uname -a",
    ]);

    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    vi.mocked(bridgeApi.listFleetNodes).mockResolvedValue({
      nodes: [
        {
          device_id: "node_gpu_1",
          name: "linux-rtx",
          role: "node",
          status: "ready",
          capabilities: online.capabilities,
          budget: online.active_budget,
        },
        {
          device_id: "client_only_1",
          name: "air",
          role: "client",
          status: "offline",
          capabilities: online.capabilities,
          budget: online.active_budget,
        },
      ],
    });
    vi.mocked(bridgeApi.runJob)
      .mockRejectedValueOnce(new Error("hub/engine error (429): queue is full"))
      .mockResolvedValueOnce({
        job_id: "job_launched_99",
        submitter_device_id: "dev_local_01",
        state: "queued",
        kind: "single",
        priority: "interactive",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [
          {
            shard_id: "shard-0",
            shard_index: 0,
            state: "queued",
            attempt: 0,
            max_attempts: 2,
            assigned_device_id: "node_gpu_1",
          },
        ],
        created_at: "2026-12-06T07:00:00Z",
      });

    render(<App bridgeApi={bridgeApi} />);
    fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));
    await screen.findByRole("heading", { level: 1, name: "This Machine" });

    // Open via Cmd+K "Run new job…" action.
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const palette = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.type(within(palette).getByLabelText("Quick jump search"), "run new job");
    fireEvent.keyDown(palette, { key: "Enter" });

    const modal = await screen.findByRole("dialog", { name: "Run encrypted job" });
    await userEvent.type(within(modal).getByLabelText("Job command"), "cargo test --workspace");
    await userEvent.click(within(modal).getByRole("button", { name: "rust:1.86-slim" }));
    await userEvent.type(within(modal).getByLabelText("Workspace folder"), "/tmp/project");
    await userEvent.selectOptions(within(modal).getByLabelText("New job priority"), "interactive");

    const targetSelect = within(modal).getByLabelText("Target node");
    expect(within(targetSelect).getByRole("option", { name: /linux-rtx/i })).toBeInTheDocument();
    expect(within(targetSelect).queryByRole("option", { name: /air/i })).not.toBeInTheDocument();
    await userEvent.selectOptions(targetSelect, "node_gpu_1");

    // 1st attempt hits 429 queue full -> error stays inside modal without closing.
    await userEvent.click(within(modal).getByRole("button", { name: "Run Job" }));
    expect(await within(modal).findByRole("alert")).toHaveTextContent("429");
    expect(screen.getByRole("dialog", { name: "Run encrypted job" })).toBeInTheDocument();

    // 2nd attempt succeeds -> closes modal, selects new job, and passes exact payload.
    await userEvent.click(within(modal).getByRole("button", { name: "Run Job" }));
    expect(bridgeApi.runJob).toHaveBeenLastCalledWith({
      command: ["cargo", "test", "--workspace"],
      image: "rust:1.86-slim",
      sync_dir: "/tmp/project",
      priority: "interactive",
      target_device_id: "node_gpu_1",
    });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "Run encrypted job" })).not.toBeInTheDocument();
    });
    const list = screen.getByLabelText("Tracked jobs");
    expect(await within(list).findByText("job_launched_99")).toBeInTheDocument();
  });

  it("lists job artifacts, previews UTF-8 vs binary entries, and downloads all artifacts", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValue([
      {
        job_id: "job_art_10",
        submitter_device_id: "dev_local_01",
        state: "completed",
        kind: "single",
        priority: "batch",
        retry_policy: "idempotent",
        failure_policy: "fail_fast",
        sealed_manifest: "",
        wrapped_keys: [],
        shards: [
          {
            shard_id: "shard-0",
            shard_index: 0,
            state: "completed",
            attempt: 1,
            max_attempts: 2,
            exit_code: 0,
          },
        ],
        created_at: "2026-12-06T06:00:00Z",
      },
    ]);
    vi.mocked(bridgeApi.listJobArtifacts).mockResolvedValue([
      {
        path: "out/summary.json",
        size_bytes: 28,
        shard_name: "shard-0",
        preview_text: '{"status":"ok","passed":12}',
      },
      {
        path: "out/archive.tar.gz",
        size_bytes: 2 * 1024 * 1024,
        shard_name: "shard-0",
        preview_text: null,
      },
    ]);
    vi.mocked(bridgeApi.downloadJobArtifacts).mockResolvedValue({
      output_dir: "/tmp/saved-artifacts",
      file_count: 2,
      total_bytes: 2 * 1024 * 1024 + 28,
    });

    render(<JobsView daemon={online} bridgeApi={bridgeApi} />);

    const artifactsList = await screen.findByRole("list", { name: "Job artifacts" });
    expect(within(artifactsList).getByText("out/summary.json")).toBeInTheDocument();
    expect(within(artifactsList).getByText("out/archive.tar.gz")).toBeInTheDocument();
    expect(screen.getByLabelText("Artifact preview")).toHaveTextContent('{"status":"ok","passed":12}');

    // Clicking binary/large artifact hides text preview and shows fallback note.
    await userEvent.click(within(artifactsList).getByRole("button", { name: /out\/archive\.tar\.gz/i }));
    expect(screen.queryByLabelText("Artifact preview")).not.toBeInTheDocument();
    expect(screen.getByText(/Binary or > 16 KiB/i)).toBeInTheDocument();

    // Download All uses specified destination directory and shows verified summary.
    await userEvent.type(
      screen.getByLabelText("Artifact destination directory"),
      "/tmp/saved-artifacts",
    );
    await userEvent.click(screen.getByRole("button", { name: "Download All" }));
    expect(bridgeApi.downloadJobArtifacts).toHaveBeenCalledWith("job_art_10", "/tmp/saved-artifacts");
    expect(await screen.findByText(/Verified 2 files/i)).toBeInTheDocument();
  });

  it("loads and toggles Start daemon on login in MachineView", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    vi.mocked(bridgeApi.getServiceStatus).mockResolvedValue({
      installed: false,
      platform: "launchd",
      detail: "not installed (launchd)",
    });
    vi.mocked(bridgeApi.setStartOnLogin)
      .mockResolvedValueOnce({
        installed: true,
        platform: "launchd",
        detail: "installed (launchd: ~/Library/LaunchAgents/dev.orbyn.compute.plist)",
      })
      .mockResolvedValueOnce({
        installed: false,
        platform: "launchd",
        detail: "not installed (launchd)",
      });

    render(
      <MachineView daemon={online} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    const loginSwitch = await screen.findByRole("switch", { name: "Start daemon on login" });
    await waitFor(() => expect(loginSwitch).not.toBeDisabled());
    expect(loginSwitch).toHaveAttribute("aria-checked", "false");

    await userEvent.click(loginSwitch);
    expect(bridgeApi.setStartOnLogin).toHaveBeenCalledWith(true);
    await waitFor(() => expect(loginSwitch).toHaveAttribute("aria-checked", "true"));
    expect(screen.getByText(/Daemon auto-start on login enabled/i)).toBeInTheDocument();

    await userEvent.click(loginSwitch);
    expect(bridgeApi.setStartOnLogin).toHaveBeenCalledWith(false);
    await waitFor(() => expect(loginSwitch).toHaveAttribute("aria-checked", "false"));
  });

  it("gates Cmd+K Run new job when signed out and guards MachineView browser/error service status", async () => {
    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    vi.mocked(bridgeOut.getServiceStatus).mockResolvedValue({
      installed: false,
      platform: "browser",
      detail: "Launch the desktop app to configure login startup.",
    });

    const app = render(<App bridgeApi={bridgeOut} />);
    fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));
    const browserSwitch = await screen.findByRole("switch", { name: "Start daemon on login" });
    await waitFor(() =>
      expect(screen.getByText(/Launch the desktop app to configure login startup/i)).toBeInTheDocument(),
    );
    expect(browserSwitch).toBeDisabled();

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const palette = screen.getByRole("dialog", { name: "Quick jump palette" });
    expect(within(palette).queryByRole("option", { name: /Run encrypted job/i })).not.toBeInTheDocument();
    app.unmount();

    const online = makeDaemonStatus();
    const bridgeErr = makeMockBridge(online);
    vi.mocked(bridgeErr.getServiceStatus).mockRejectedValueOnce(new Error("service probe failed"));
    render(<MachineView daemon={online} onDaemonChange={vi.fn()} bridgeApi={bridgeErr} />);
    expect(await screen.findByText(/Service status unavailable \(service probe failed\)/i)).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Start daemon on login" })).toBeDisabled();
  });

  it("renders telemetry Sparklines, configures Quiet Hours & WoL MAC, and triggers Fleet Wake & Quiet pills", async () => {
    const withHistory = makeDaemonStatus({
      telemetry_history: [
        { timestamp_unix_ms: 1000, cpu_usage_percent: 20, memory_usage_percent: 45, gpu_usage_percent: 10 },
        { timestamp_unix_ms: 6000, cpu_usage_percent: 42, memory_usage_percent: 50, gpu_usage_percent: 30 },
        { timestamp_unix_ms: 11000, cpu_usage_percent: 35, memory_usage_percent: 52, gpu_usage_percent: 25 },
      ],
      capabilities: {
        ...makeDaemonStatus().capabilities,
        gpu_devices: ["Apple M6"],
        in_quiet_hours: true,
        wol_mac_address: "AA:BB:CC:DD:EE:11",
      },
      quiet_hours: {
        enabled: true,
        start_hour: 22,
        end_hour: 7,
      },
    });
    const bridgeApi = makeMockBridge(withHistory);

    const { unmount } = render(
      <MachineView daemon={withHistory} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    const cpuTrend = screen.getByRole("img", { name: "CPU usage trend" });
    expect(cpuTrend.tagName.toLowerCase()).toBe("svg");
    expect(screen.getByRole("img", { name: "Memory usage trend" }).tagName.toLowerCase()).toBe("svg");
    expect(screen.getByRole("img", { name: "GPU usage trend" }).tagName.toLowerCase()).toBe("svg");
    expect(screen.getByText("Quiet")).toBeInTheDocument();

    const startSelect = screen.getByLabelText("Quiet hours start");
    const endSelect = screen.getByLabelText("Quiet hours end");
    const macInput = screen.getByLabelText("Wake-on-LAN MAC");
    await userEvent.selectOptions(startSelect, "23");
    await userEvent.selectOptions(endSelect, "6");
    await userEvent.clear(macInput);
    await userEvent.type(macInput, "aa-bb-cc-dd-ee-22");
    await userEvent.click(screen.getByRole("button", { name: /Save Schedule & WoL/i }));

    expect(bridgeApi.setQuietHours).toHaveBeenCalledWith({
      enabled: true,
      start_hour: 23,
      end_hour: 6,
    });
    expect(bridgeApi.setWolMac).toHaveBeenCalledWith("aa-bb-cc-dd-ee-22");
    expect(await screen.findByRole("status")).toHaveTextContent(
      /Quiet hours and Wake-on-LAN settings saved/i,
    );
    unmount();

    // FleetView renders Quiet pill + Wake button on offline node with wol_mac_address.
    const fleetBridge = makeMockBridge(withHistory);
    vi.mocked(fleetBridge.listFleetNodes).mockResolvedValue({
      nodes: [
        {
          device_id: "node_quiet",
          name: "quiet-mac",
          role: "node",
          status: "paused",
          capabilities: {
            ...withHistory.capabilities,
            in_quiet_hours: true,
          },
          budget: withHistory.active_budget,
        },
        {
          device_id: "node_sleep",
          name: "gpu-render-box",
          role: "node",
          status: "offline",
          capabilities: {
            ...withHistory.capabilities,
            in_quiet_hours: false,
            wol_mac_address: "AA:BB:CC:DD:EE:11",
          },
          budget: withHistory.active_budget,
        },
      ],
    });

    render(<FleetView daemon={withHistory} bridgeApi={fleetBridge} />);
    expect(await screen.findByText("Quiet")).toBeInTheDocument();
    const wakeBtn = screen.getByRole("button", { name: "Wake gpu-render-box" });
    expect(wakeBtn).toHaveClass("btn");
    await userEvent.click(wakeBtn);
    expect(fleetBridge.wakeNode).toHaveBeenCalledWith("node_sleep");
    expect(await screen.findByRole("status")).toHaveTextContent(/Wake packet relayed via 2 peers/i);
  });

  it("validates MachineView schedule/WoL before mutating and resyncs on partial failure", async () => {
    const initial = makeDaemonStatus({
      quiet_hours: { enabled: true, start_hour: 22, end_hour: 7 },
    });
    const bridgeApi = makeMockBridge(initial);
    const onDaemonChange = vi.fn();

    const { rerender } = render(
      <MachineView daemon={initial} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />,
    );

    const endSelect = screen.getByLabelText("Quiet hours end");
    await userEvent.selectOptions(endSelect, "22");
    await userEvent.click(screen.getByRole("button", { name: /Save Schedule & WoL/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/cannot be the same/i);
    expect(bridgeApi.setQuietHours).not.toHaveBeenCalled();
    expect(bridgeApi.setWolMac).not.toHaveBeenCalled();

    // Fix end hour, enter multicast MAC -> rejected client-side before mutating either.
    await userEvent.selectOptions(endSelect, "6");
    const macInput = screen.getByLabelText("Wake-on-LAN MAC");
    await userEvent.type(macInput, "01:00:5E:00:00:01");
    await userEvent.click(screen.getByRole("button", { name: /Save Schedule & WoL/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/multicast/i);
    expect(bridgeApi.setQuietHours).not.toHaveBeenCalled();
    expect(bridgeApi.setWolMac).not.toHaveBeenCalled();

    // Partial failure (setQuietHours succeeds, setWolMac fails) must resync daemon state.
    await userEvent.clear(macInput);
    await userEvent.type(macInput, "AA:BB:CC:DD:EE:11");
    const resynced = makeDaemonStatus({
      quiet_hours: { enabled: true, start_hour: 22, end_hour: 6 },
    });
    vi.mocked(bridgeApi.getDaemonStatus).mockResolvedValueOnce(resynced);
    vi.mocked(bridgeApi.setWolMac).mockRejectedValueOnce(new Error("disk write failed"));
    await userEvent.click(screen.getByRole("button", { name: /Save Schedule & WoL/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent(/disk write failed/i);
    expect(bridgeApi.getDaemonStatus).toHaveBeenCalled();
    expect(onDaemonChange).toHaveBeenCalledWith(resynced);
    rerender(<MachineView daemon={resynced} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />);
  });

  it("emits toast notifications on completion/timed_out/offline transitions, shows Quiet Hours dot, and persists Appearance toggle", async () => {
    vi.useFakeTimers();
    try {
      const online = makeDaemonStatus({
        capabilities: {
          ...makeDaemonStatus().capabilities,
          in_quiet_hours: true,
        },
      });
      const bridgeApi = makeMockBridge(online);
      let pollCount = 0;
      vi.mocked(bridgeApi.listTrackedJobs).mockImplementation(async () => {
        pollCount += 1;
        return [
          {
            job_id: "job_notify_1",
            submitter_device_id: "dev_local_01",
            state: pollCount === 1 ? "running" : "completed",
            kind: "single",
            priority: "interactive",
            retry_policy: "idempotent",
            failure_policy: "fail_fast",
            sealed_manifest: "",
            wrapped_keys: [],
            shards: [],
            created_at: "2026-12-06T00:00:00Z",
          },
          {
            job_id: "job_notify_2",
            submitter_device_id: "dev_local_01",
            state: pollCount === 1 ? "running" : "timed_out",
            kind: "single",
            priority: "batch",
            retry_policy: "idempotent",
            failure_policy: "fail_fast",
            sealed_manifest: "",
            wrapped_keys: [],
            shards: [],
            created_at: "2026-12-06T00:00:00Z",
          },
        ];
      });
      let nodePoll = 0;
      vi.mocked(bridgeApi.listFleetNodes).mockImplementation(async () => {
        nodePoll += 1;
        return {
          nodes: [
            {
              device_id: "node_watch_1",
              name: "render-rig",
              role: "node",
              status: nodePoll === 1 ? "ready" : "offline",
              capabilities: online.capabilities,
              budget: online.active_budget,
            },
          ],
        };
      });

      const app = render(<App bridgeApi={bridgeApi} />);
      fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));
      await act(async () => {
        await Promise.resolve();
      });

      // Quiet hours forces amber sidebar dot even when daemon status is ready.
      const quietDot = screen.getByLabelText("Node in quiet hours");
      expect(quietDot).toHaveClass("amber");

      // Immediate baseline already seeded on mount; first 5s poll catches transitions.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });

      const toastRegion = screen.getByLabelText("Notifications");
      expect(within(toastRegion).getByText("Job completed")).toBeInTheDocument();
      expect(within(toastRegion).getByText("Job timed out")).toBeInTheDocument();
      expect(within(toastRegion).getByText("Node went offline")).toBeInTheDocument();

      // Dismiss notification toast cleanly.
      fireEvent.click(within(toastRegion).getByRole("button", { name: "Dismiss Job completed" }));
      expect(within(toastRegion).queryByText("Job completed")).not.toBeInTheDocument();

      // Toggle Notifications off in Settings -> Appearance.
      fireEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
      fireEvent.click(screen.getByRole("button", { name: "Appearance" }));
      const notifSwitch = screen.getByRole("switch", { name: "Job & Fleet Notifications" });
      expect(notifSwitch).toHaveAttribute("aria-checked", "true");
      fireEvent.click(notifSwitch);
      expect(notifSwitch).toHaveAttribute("aria-checked", "false");
      app.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it("gates Shell button on Ready + allow_shell, displays Local Hard Ceiling shell status, and drives TerminalDrawer", async () => {
    const allowedDaemon = makeDaemonStatus({
      ceiling: {
        ...makeDaemonStatus().ceiling,
        allow_shell: true,
      },
      capabilities: {
        ...makeDaemonStatus().capabilities,
        allow_shell: true,
      },
    });
    const mvBridge = makeMockBridge(allowedDaemon);
    const { unmount: unmountMachine } = render(
      <MachineView daemon={allowedDaemon} onDaemonChange={vi.fn()} bridgeApi={mvBridge} />,
    );
    expect(screen.getByText(/Shell allowed/i)).toBeInTheDocument();
    unmountMachine();

    const fleetBridge = makeMockBridge(allowedDaemon);
    let emitOut: ((ev: { session_id: string; data: string }) => void) | null = null;
    vi.mocked(fleetBridge.onShellOutput).mockImplementation(async (cb) => {
      emitOut = cb;
      return () => {
        emitOut = null;
      };
    });
    vi.mocked(fleetBridge.openShellSession).mockResolvedValue({
      session_id: "sh_ui_1",
      device_id: "node_shell_ok",
      sandbox: "container",
    });
    vi.mocked(fleetBridge.sendShellInput).mockImplementation(async (sid, data) => {
      emitOut?.({ session_id: sid, data: `out:${data}` });
    });
    vi.mocked(fleetBridge.listFleetNodes).mockResolvedValue({
      nodes: [
        {
          device_id: "node_shell_ok",
          name: "opt-in-box",
          role: "node",
          status: "ready",
          capabilities: { ...allowedDaemon.capabilities, allow_shell: true },
          budget: allowedDaemon.active_budget,
        },
        {
          device_id: "node_shell_off",
          name: "locked-box",
          role: "node",
          status: "ready",
          capabilities: { ...allowedDaemon.capabilities, allow_shell: false },
          budget: allowedDaemon.active_budget,
        },
        {
          device_id: "node_shell_paused",
          name: "paused-box",
          role: "node",
          status: "paused",
          capabilities: { ...allowedDaemon.capabilities, allow_shell: true },
          budget: allowedDaemon.active_budget,
        },
      ],
    });

    render(<FleetView daemon={allowedDaemon} bridgeApi={fleetBridge} />);
    const shellBtn = await screen.findByRole("button", { name: "Shell opt-in-box" });
    expect(shellBtn).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Shell locked-box" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Shell paused-box" })).not.toBeInTheDocument();

    await userEvent.click(shellBtn);
    const dialog = await screen.findByRole("dialog", { name: /Remote shell — opt-in-box/i });
    expect(within(dialog).getByText("X25519 + XChaCha20")).toBeInTheDocument();
    expect(within(dialog).getByText("Container")).toBeInTheDocument();
    expect(fleetBridge.openShellSession).toHaveBeenCalledWith("node_shell_ok");

    const cmdInput = within(dialog).getByLabelText("Shell command");
    await userEvent.type(cmdInput, "uname -a{Enter}");
    expect(fleetBridge.sendShellInput).toHaveBeenCalledWith("sh_ui_1", "uname -a\n");
    const outputEl = within(dialog).getByLabelText("Terminal output");
    expect(outputEl).toHaveTextContent("$ uname -a");
    expect(outputEl).toHaveTextContent("out:uname -a");

    // ArrowUp recalls previous command; Clear clears transcript; Disconnect closes session.
    fireEvent.keyDown(cmdInput, { key: "ArrowUp" });
    expect(cmdInput).toHaveValue("uname -a");
    fireEvent.keyDown(cmdInput, { key: "ArrowDown" });
    expect(cmdInput).toHaveValue("");

    await userEvent.click(within(dialog).getByRole("button", { name: "Clear" }));
    expect(outputEl).not.toHaveTextContent("out:uname -a");

    await userEvent.click(within(dialog).getByRole("button", { name: "Disconnect" }));
    expect(fleetBridge.closeShellSession).toHaveBeenCalledWith("sh_ui_1");
    expect(screen.queryByRole("dialog", { name: /Remote shell/i })).not.toBeInTheDocument();
  });

  it("TerminalDrawer buffers early output, allows retry after transient send errors, respects Escape + Cmd-K guard, and caps transcript at 256 KiB", async () => {
    const allowedDaemon = makeDaemonStatus({
      ceiling: {
        ...makeDaemonStatus().ceiling,
        allow_shell: true,
      },
      capabilities: {
        ...makeDaemonStatus().capabilities,
        allow_shell: true,
      },
    });
    const drawerBridge = makeMockBridge(allowedDaemon);
    let emitOut: ((ev: { session_id: string; data: string }) => void) | null = null;
    vi.mocked(drawerBridge.onShellOutput).mockImplementation(async (cb) => {
      emitOut = cb;
      return () => {
        emitOut = null;
      };
    });

    let resolveOpen!: (v: {
      session_id: string;
      device_id: string;
      sandbox: "container" | "process";
    }) => void;
    vi.mocked(drawerBridge.openShellSession).mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveOpen = resolve;
        }),
    );

    const onClose = vi.fn();
    render(
      <TerminalDrawer
        node={{
          device_id: "node_shell_ok",
          name: "opt-in-box",
          role: "node",
          status: "ready",
          capabilities: { ...allowedDaemon.capabilities, allow_shell: true },
          budget: allowedDaemon.active_budget,
        }}
        bridgeApi={drawerBridge}
        onClose={onClose}
      />,
    );

    // Emit early output before openShellSession resolves -> must be buffered and flushed once ready.
    await waitFor(() => expect(emitOut).not.toBeNull());
    act(() => {
      emitOut?.({ session_id: "sh_early_1", data: "welcome-banner\n" });
    });
    await act(async () => {
      resolveOpen({
        session_id: "sh_early_1",
        device_id: "node_shell_ok",
        sandbox: "container",
      });
    });

    const outputEl = await screen.findByLabelText("Terminal output");
    await waitFor(() => expect(outputEl).toHaveTextContent("welcome-banner"));

    // Transient sendShellInput failure shows alert without permanently locking the input/Send button.
    vi.mocked(drawerBridge.sendShellInput)
      .mockRejectedValueOnce(new Error("transient relay drop"))
      .mockResolvedValueOnce(undefined);

    const cmdInput = screen.getByLabelText("Shell command");
    await userEvent.type(cmdInput, "ls{Enter}");
    expect(await screen.findByRole("alert")).toHaveTextContent("transient relay drop");
    expect(cmdInput).toBeEnabled();
    expect(screen.getByRole("button", { name: "Send" })).toBeEnabled();

    await userEvent.type(cmdInput, "pwd{Enter}");
    await waitFor(() =>
      expect(drawerBridge.sendShellInput).toHaveBeenLastCalledWith("sh_early_1", "pwd\n"),
    );

    // 256 KiB cap trims older transcript bytes while retaining latest tail.
    const bigChunk = "x".repeat(260 * 1024);
    act(() => {
      emitOut?.({ session_id: "sh_early_1", data: `${bigChunk}TAIL_MARKER` });
    });
    await waitFor(() => {
      const txt = outputEl.textContent ?? "";
      expect(txt.length).toBeLessThanOrEqual(256 * 1024);
      expect(txt.endsWith("TAIL_MARKER")).toBe(true);
    });

    // Escape does not close drawer when Cmd-K backdrop is open or defaultPrevented.
    const cmdkBackdrop = document.createElement("div");
    cmdkBackdrop.className = "cmdk-backdrop";
    document.body.appendChild(cmdkBackdrop);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).not.toHaveBeenCalled();
    cmdkBackdrop.remove();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("applies workload presets and validates Require GPU + Min VRAM in Run Encrypted Job modal", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    vi.mocked(bridgeApi.listFleetNodes).mockResolvedValue({
      nodes: [
        {
          device_id: "node_gpu_24g",
          name: "rtx-box",
          role: "node",
          status: "ready",
          capabilities: {
            ...online.capabilities,
            gpu_devices: ["NVIDIA RTX 4090"],
            total_vram_bytes: 24 * GIB,
          },
          budget: {
            ...online.active_budget,
            gpu_enabled: true,
            max_vram_bytes: 24 * GIB,
            free_vram_bytes: 24 * GIB,
          },
        },
      ],
    });

    render(<JobsView daemon={online} bridgeApi={bridgeApi} />);
    await userEvent.click(await screen.findByRole("button", { name: "Run Job" }));
    const modal = await screen.findByRole("dialog", { name: "Run encrypted job" });

    // All 10 curated build/test (7) and AI batch (3) preset pills render grouped by category.
    expect(findWorkloadPreset("cargo-nextest")?.id).toBe("rust-test");
    expect(findWorkloadPreset("node-vitest")?.id).toBe("web-test");
    expect(findWorkloadPreset("python-pytest")?.id).toBe("python-test");

    const presetGroup = within(modal).getByLabelText("Workload presets");
    const buildGroup = within(presetGroup).getByRole("group", { name: "Build & Test" });
    const aiGroup = within(presetGroup).getByRole("group", { name: "AI Batch" });
    for (const label of [
      "Rust Check",
      "Rust Test",
      "Web Check",
      "Web Test (Vitest)",
      "Playwright E2E",
      "Python Test (Pytest)",
      "Go Test",
    ]) {
      expect(within(buildGroup).getByRole("button", { name: label })).toBeInTheDocument();
    }
    for (const label of ["Whisper", "PyTorch GPU", "llama.cpp"]) {
      expect(within(aiGroup).getByRole("button", { name: label })).toBeInTheDocument();
    }

    // Selecting a build preset displays category, warm-cache ecosystem, shards, affected flag, and aliases.
    await userEvent.click(within(buildGroup).getByRole("button", { name: "Rust Test" }));
    const presetMeta = within(modal).getByLabelText("Selected preset details");
    expect(within(presetMeta).getByText("Build & Test")).toBeInTheDocument();
    expect(within(presetMeta).getByText("Warm cache: rust")).toBeInTheDocument();
    expect(within(presetMeta).getByText("4 shards")).toBeInTheDocument();
    expect(within(presetMeta).getByText("Affected-aware")).toBeInTheDocument();
    expect(within(presetMeta).getByText(/cargo-nextest, cargo-test/)).toBeInTheDocument();

    // Initially Require GPU is unchecked and Min VRAM is disabled.
    const gpuCheck = within(modal).getByLabelText("Require GPU") as HTMLInputElement;
    const vramInput = within(modal).getByLabelText("Min VRAM (GiB)") as HTMLInputElement;
    expect(gpuCheck).not.toBeChecked();
    expect(vramInput).toBeDisabled();

    // Selecting Whisper keeps GPU optional (unchecked) while surfacing Python warm-cache ecosystem.
    await userEvent.click(within(aiGroup).getByRole("button", { name: "Whisper" }));
    expect(within(modal).getByLabelText("Container image")).toHaveValue("python:3.12-slim");
    expect(within(modal).getByLabelText("Selected preset details")).toHaveTextContent(
      "Warm cache: python",
    );
    expect(gpuCheck).not.toBeChecked();
    expect(vramInput).toBeDisabled();

    // Selecting PyTorch GPU enables Require GPU + 8 GiB VRAM + CUDA image.
    const pytorchPill = within(aiGroup).getByRole("button", { name: "PyTorch GPU" });
    await userEvent.click(pytorchPill);
    expect(pytorchPill).toHaveClass("on");
    expect(within(modal).getByLabelText("Container image")).toHaveValue(
      "pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime",
    );
    expect(gpuCheck).toBeChecked();
    expect(vramInput).toBeEnabled();
    expect(vramInput).toHaveValue(8);

    // Manually editing command clears the highlighted preset pill without wiping GPU/image fields.
    const cmdField = within(modal).getByLabelText("Job command");
    await userEvent.type(cmdField, " ");
    expect(pytorchPill).not.toHaveClass("on");

    // Submitting excessive VRAM (> 1024 GiB) shows inline error without closing.
    await userEvent.clear(vramInput);
    await userEvent.type(vramInput, "2048");
    await userEvent.click(within(modal).getByRole("button", { name: "Run Job" }));
    expect(await within(modal).findByRole("alert")).toHaveTextContent("1024");
    expect(bridgeApi.runJob).not.toHaveBeenCalled();

    // Valid GPU + 12 GiB VRAM submits cleanly through bridgeApi.runJob.
    await userEvent.clear(vramInput);
    await userEvent.type(vramInput, "12");
    await userEvent.click(within(modal).getByRole("button", { name: "Run Job" }));
    await waitFor(() =>
      expect(bridgeApi.runJob).toHaveBeenCalledWith({
        command: [
          "python3",
          "-c",
          "import torch; print(torch.cuda.is_available(), torch.cuda.device_count())",
        ],
        image: "pytorch/pytorch:2.6.0-cuda12.4-cudnn9-runtime",
        sync_dir: undefined,
        priority: "batch",
        target_device_id: undefined,
        requires_gpu: true,
        min_vram_gib: 12,
      }),
    );
  });

  it("Unit 13 webBridge keeps sessions strictly in memory, calls Hub HTTP endpoints, and hides desktop-only UI", async () => {
    resetWebHubSessionForTests();
    localStorage.clear();
    sessionStorage.clear();

    expect(getRuntimeMode({})).toBe("web");
    expect(getRuntimeMode({ location: { search: "?demo=1" } })).toBe("demo");
    expect(getRuntimeMode({ __TAURI_INTERNALS__: {} } as unknown as { location?: { search?: string } })).toBe("desktop");

    expect(defaultWebHubUrl({ protocol: "http:", host: "localhost:5174", origin: "http://localhost:5174" })).toBe(
      "http://127.0.0.1:19090",
    );
    expect(defaultWebHubUrl({ protocol: "https:", host: "compute.orbyn.dev", origin: "https://compute.orbyn.dev" })).toBe(
      "https://compute.orbyn.dev",
    );
    expect(validateWebOriginUrl("Hub URL", "https://compute.orbyn.dev/")).toBe("https://compute.orbyn.dev");
    expect(validateWebOriginUrl("Hub URL", "http://127.0.0.1:8080")).toBe("http://127.0.0.1:8080");
    expect(() => validateWebOriginUrl("Hub URL", "http://remote.example.com")).toThrow(/https:\/\//i);
    expect(() => validateWebOriginUrl("Hub URL", "https://compute.orbyn.dev/v1")).toThrow(/path/i);

    let budgetPayload: unknown = null;
    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const auth = (init?.headers as Record<string, string> | undefined)?.Authorization;
      if (auth === "Bearer non-json-tok") {
        return new Response("<html>not json</html>", { status: 200 });
      }
      if (auth === "Bearer bad-shape-tok") {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      if (auth !== "Bearer tok-web-secret") {
        return new Response(
          JSON.stringify({ code: "unauthorized", message: "Invalid bearer token." }),
          { status: 401 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/queue") {
        return new Response(
          JSON.stringify({
            paused: false,
            max_queued_jobs: 64,
            queued_jobs: 2,
            queued_shards: 2,
            running_shards: 0,
            active_nodes: 1,
            total_node_slots: 4,
            used_node_slots: 0,
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/queue/pause" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            paused: true,
            max_queued_jobs: 64,
            queued_jobs: 2,
            queued_shards: 2,
            running_shards: 0,
            active_nodes: 1,
            total_node_slots: 4,
            used_node_slots: 0,
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/queue/resume" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            paused: false,
            max_queued_jobs: 64,
            queued_jobs: 2,
            queued_shards: 2,
            running_shards: 0,
            active_nodes: 1,
            total_node_slots: 4,
            used_node_slots: 0,
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/nodes") {
        return new Response(
          JSON.stringify({
            nodes: [
              {
                device_id: "node_rtx",
                name: "linux-rtx",
                role: "node",
                status: "ready",
                capabilities: {
                  ...makeDaemonStatus().capabilities,
                  allow_shell: true,
                },
                budget: makeDaemonStatus().active_budget,
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/nodes/node_rtx/control" && init?.method === "POST") {
        return new Response(null, { status: 204 });
      }
      if (url === "https://compute.orbyn.dev/v1/nodes/node_rtx/budget" && init?.method === "PUT") {
        budgetPayload = JSON.parse(String(init.body));
        return new Response(null, { status: 204 });
      }
      if (url === "https://compute.orbyn.dev/v1/nodes/node_rtx/wake" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            device_id: "node_rtx",
            sent: true,
            relayed_by_device_id: "peer-1",
            detail: "Magic packet relayed.",
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/jobs?limit=50") {
        return new Response(
          JSON.stringify({
            jobs: [
              {
                job_id: "job_web_1",
                state: "queued",
                kind: "single",
                priority: "batch",
                shard_count: 1,
                completed_shards: 0,
                failed_shards: 0,
                created_at: "2026-12-06T00:00:00Z",
              },
              {
                job_id: "job_web_2",
                state: "completed",
                kind: "single",
                priority: "background",
                shard_count: 1,
                completed_shards: 1,
                failed_shards: 0,
                created_at: "2026-12-06T00:00:01Z",
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/jobs/job_web_1") {
        return new Response(
          JSON.stringify({
            job_id: "job_web_1",
            submitter_device_id: "laptop-1",
            state: "queued",
            kind: "single",
            priority: "batch",
            retry_policy: "idempotent",
            failure_policy: "fail_fast",
            sealed_manifest: "",
            wrapped_keys: [],
            shards: [
              {
                shard_id: "shard-0",
                shard_index: 0,
                state: "queued",
                attempt: 0,
                max_attempts: 2,
              },
            ],
            created_at: "2026-12-06T00:00:00Z",
          }),
          { status: 200 },
        );
      }
      if (
        url === "https://compute.orbyn.dev/v1/jobs/job_web_1/priority" &&
        init?.method === "POST"
      ) {
        return new Response(
          JSON.stringify({
            job_id: "job_web_1",
            submitter_device_id: "laptop-1",
            state: "queued",
            kind: "single",
            priority: "interactive",
            retry_policy: "idempotent",
            failure_policy: "fail_fast",
            sealed_manifest: "",
            wrapped_keys: [],
            shards: [],
            created_at: "2026-12-06T00:00:00Z",
          }),
          { status: 200 },
        );
      }
      if (url === "https://compute.orbyn.dev/v1/jobs/job_web_1/cancel" && init?.method === "POST") {
        return new Response(null, { status: 204 });
      }
      if (url === "https://compute.orbyn.dev/v1/pairing/codes" && init?.method === "POST") {
        return new Response(
          JSON.stringify({
            code: "WXYZ-2345",
            expires_at_unix_ms: Date.now() + 60_000,
            cli_command: "orbyn-compute pair --code WXYZ-2345 --hub https://compute.orbyn.dev --role client",
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({ code: "not_found", message: "missing" }), {
        status: 404,
      });
    });
    vi.stubGlobal("fetch", mockFetch);

    try {
      const wb = createWebBridge({
        standardMcpConfig: () => ({ command: "orbyn-compute", args: ["mcp"], json: "{}" }),
        defaultMcpClients: () => [],
        offlineSnapshot: () =>
          makeDaemonStatus({
            running: false,
            role: "client",
            status: "offline",
            sharing_enabled: false,
            auth: { logged_in: false },
          }),
      });

      // Rejected token, non-JSON 200 OK, and malformed /v1/queue payload must all fail without storing session.
      await expect(
        wb.connectWebHub!({
          hubUrl: "https://compute.orbyn.dev",
          token: "bad-tok",
        }),
      ).rejects.toThrow(/Invalid bearer token/i);
      await expect(
        wb.connectWebHub!({
          hubUrl: "https://compute.orbyn.dev",
          token: "non-json-tok",
        }),
      ).rejects.toThrow(/invalid JSON/i);
      await expect(
        wb.connectWebHub!({
          hubUrl: "https://compute.orbyn.dev",
          token: "bad-shape-tok",
        }),
      ).rejects.toThrow(/unexpected \/v1\/queue payload/i);
      expect((await wb.getDaemonStatus()).auth.logged_in).toBe(false);

      // Verify hardened fetch options on call.
      expect(mockFetch).toHaveBeenCalledWith(
        "https://compute.orbyn.dev/v1/queue",
        expect.objectContaining({
          credentials: "omit",
          redirect: "error",
          cache: "no-store",
          referrerPolicy: "no-referrer",
        }),
      );

      // Verify in-flight connectWebHub cannot resurrect a session after signOutAccount().
      let releaseSlowQueue!: () => void;
      vi.stubGlobal(
        "fetch",
        vi.fn(
          () =>
            new Promise<Response>((resolve) => {
              releaseSlowQueue = () =>
                resolve(
                  new Response(
                    JSON.stringify({
                      paused: false,
                      max_queued_jobs: 64,
                      queued_jobs: 0,
                      queued_shards: 0,
                      running_shards: 0,
                      active_nodes: 0,
                      total_node_slots: 0,
                      used_node_slots: 0,
                    }),
                    { status: 200 },
                  ),
                );
            }),
        ),
      );
      const pendingConnect = wb.connectWebHub!({
        hubUrl: "https://compute.orbyn.dev",
        token: "tok-web-secret",
      });
      await wb.signOutAccount();
      releaseSlowQueue();
      await expect(pendingConnect).rejects.toThrow(/cancelled/i);
      expect((await wb.getDaemonStatus()).auth.logged_in).toBe(false);
      vi.stubGlobal("fetch", mockFetch);

      // Verify Desktop-only operations fail loudly with clean messages.
      await expect(wb.setSharing(true)).rejects.toThrow(/Desktop app required/i);
      await expect(wb.runJob({ command: ["echo"], priority: "batch" })).rejects.toThrow(
        /Desktop app required/i,
      );
      await expect(wb.getJobLogs("job_web_1")).rejects.toThrow(/Desktop app required/i);
      await expect(wb.listJobArtifacts("job_web_1")).rejects.toThrow(/Desktop app required/i);
      await expect(wb.downloadJobArtifacts("job_web_1", "/tmp")).rejects.toThrow(
        /Desktop app required/i,
      );
      await expect(wb.configureMcpClient("claude_code")).rejects.toThrow(/Desktop app required/i);
      await expect(wb.openShellSession("node_rtx")).rejects.toThrow(/Desktop app required/i);
      await expect(wb.setQuietHours({ enabled: true, start_hour: 22, end_hour: 7 })).rejects.toThrow(
        /Desktop app required/i,
      );

      // Direct webBridge remote RPCs & exact RemoteBudgetUpdateRequest wire shape (B1 + N3).
      await wb.connectWebHub!({
        hubUrl: "https://compute.orbyn.dev",
        token: "tok-web-secret",
      });
      const sampleBudget = makeDaemonStatus().active_budget;
      await wb.remoteUpdateBudget("node_rtx", sampleBudget);
      expect(budgetPayload).toEqual({
        budget: sampleBudget,
        max_concurrent_leases: sampleBudget.max_concurrent_leases,
      });
      await wb.remoteControlNode("node_rtx", "pause");
      expect(await wb.wakeNode("node_rtx")).toMatchObject({ sent: true });
      expect((await wb.pauseQueue()).paused).toBe(true);
      expect((await wb.resumeQueue()).paused).toBe(false);
      expect((await wb.setJobPriority("job_web_1", "interactive")).priority).toBe("interactive");
      await expect(wb.getJobStatus("../evil")).rejects.toThrow(/1–128 characters/i);
      await expect(wb.remoteControlNode("bad/id", "pause")).rejects.toThrow(/1–128 characters/i);
      await wb.signOutAccount();

      render(<App bridgeApi={wb} runtimeMode="web" />);

      // Default tab is Overview, This Machine is hidden in sidebar & Cmd+K, Connect button jumps to Settings -> Account.
      await screen.findByRole("button", { name: "Connect" });
      expect(screen.getByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /This Machine/i })).not.toBeInTheDocument();
      fireEvent.keyDown(window, { key: "k", metaKey: true });
      const palette = screen.getByRole("dialog", { name: "Quick jump palette" });
      expect(within(palette).queryByRole("option", { name: /This Machine/i })).not.toBeInTheDocument();
      fireEvent.keyDown(palette, { key: "Escape" });

      await userEvent.click(screen.getByRole("button", { name: "Connect" }));
      expect(await screen.findByText("Connect Web Dashboard")).toBeInTheDocument();
      expect(screen.getAllByText(/stays in memory only/i).length).toBeGreaterThanOrEqual(1);
      const tokenInput = screen.getByLabelText("Session Bearer Token");
      expect(tokenInput).toHaveAttribute("autocomplete", "off");
      expect(tokenInput).toHaveAttribute("spellcheck", "false");

      // Connect WITHOUT email first to exercise inline pairing email prompt (N2).
      await userEvent.clear(screen.getByLabelText("Compute Hub URL"));
      await userEvent.type(screen.getByLabelText("Compute Hub URL"), "https://compute.orbyn.dev");
      await userEvent.type(tokenInput, "tok-web-secret");
      await userEvent.click(screen.getByRole("button", { name: "Connect" }));

      expect(await screen.findByText(/Connected to Compute Hub/i)).toBeInTheDocument();
      // Ephemeral session only: nothing written to localStorage, sessionStorage, or cookies.
      expect(localStorage.length).toBe(0);
      expect(sessionStorage.length).toBe(0);
      expect(document.cookie).toBe("");

      // Inline pairing email is requested in Pair card when missing from session.
      await userEvent.type(screen.getByLabelText("Pairing account email"), "dev@orbyn.dev");
      await userEvent.click(screen.getByRole("button", { name: "Generate 60s Pairing Code" }));
      expect(await screen.findByLabelText("Pairing code")).toHaveTextContent("WXYZ-2345");

      // MCP tab shows Desktop-only note without local client write rows.
      await userEvent.click(screen.getByRole("button", { name: "MCP & Agents" }));
      expect(await screen.findByText(/One-click MCP setup/i)).toBeInTheDocument();
      expect(screen.getByText("Desktop only")).toBeInTheDocument();

      // Fleet hides Shell button in web mode.
      await userEvent.click(screen.getByRole("button", { name: /^Fleet$/i }));
      expect(await screen.findByText("linux-rtx")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: /Shell linux-rtx/i })).not.toBeInTheDocument();

      // Jobs hides + Run Job, hydrates ONLY selected job_web_1 (never job_web_2), and Cancel Job works.
      mockFetch.mockClear();
      await userEvent.click(screen.getByRole("button", { name: /Jobs & Logs/i }));
      expect((await screen.findAllByText("job_web_1")).length).toBeGreaterThanOrEqual(1);
      expect(await screen.findByText("shard-0")).toBeInTheDocument();
      expect(mockFetch).toHaveBeenCalledWith(
        "https://compute.orbyn.dev/v1/jobs/job_web_1",
        expect.anything(),
      );
      expect(mockFetch).not.toHaveBeenCalledWith(
        "https://compute.orbyn.dev/v1/jobs/job_web_2",
        expect.anything(),
      );
      expect(screen.queryByRole("button", { name: /Run Job/i })).not.toBeInTheDocument();
      expect(screen.getByText(/Decrypts locally in Desktop or CLI/i)).toBeInTheDocument();
      await userEvent.click(screen.getByRole("button", { name: "Cancel Job" }));
      await waitFor(() =>
        expect(mockFetch).toHaveBeenCalledWith(
          "https://compute.orbyn.dev/v1/jobs/job_web_1/cancel",
          expect.objectContaining({ method: "POST" }),
        ),
      );

      // Disconnect clears ephemeral in-memory session.
      await userEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
      await userEvent.click(screen.getByRole("button", { name: "Account" }));
      await userEvent.click(screen.getByRole("button", { name: "Disconnect" }));
      expect(await screen.findByText("Connect Web Dashboard")).toBeInTheDocument();
      expect((await wb.getDaemonStatus()).auth.logged_in).toBe(false);
    } finally {
      vi.unstubAllGlobals();
      resetWebHubSessionForTests();
    }
  });

  it("Unit 14 switches Sign In / Create Account, submits invite signup, resends code, and verifies email", async () => {
    resetWebHubSessionForTests();
    const signedOutDaemon = makeDaemonStatus({
      auth: { logged_in: false },
    });
    const verifiedDaemon = makeDaemonStatus({
      node_name: "staging-box",
      auth: {
        logged_in: true,
        account_id: "acct_new_1",
        device_id: "dev_new_1",
        device_name: "staging-box",
        engine_url: "http://127.0.0.1:8080",
        hub_url: "http://127.0.0.1:19090",
      },
    });

    const bridgeSignup = makeMockBridge(signedOutDaemon);
    let currentDaemon = signedOutDaemon;
    bridgeSignup.getDaemonStatus = vi.fn(async () => currentDaemon);
    bridgeSignup.signUpAccount = vi.fn(async (req) => ({
      account_id: "",
      device_id: "",
      device_name: req.device_name || "staging-box",
      email: req.email,
      engine_url: req.engine_url,
      hub_url: req.hub_url,
      email_verified: false,
    }));
    bridgeSignup.verifyAccountEmail = vi.fn(async (_code) => {
      currentDaemon = verifiedDaemon;
      return {
        account_id: "acct_new_1",
        device_id: "dev_new_1",
        device_name: "staging-box",
        email: "newuser@orbyn.dev",
        engine_url: "http://127.0.0.1:8080",
        hub_url: "http://127.0.0.1:19090",
        email_verified: true,
      };
    });

    // Web bridge must reject native OPAQUE signup / verify-email cleanly.
    const wb = createWebBridge({
      standardMcpConfig: () => ({ command: "orbyn-compute", args: ["mcp"], json: "{}" }),
      defaultMcpClients: () => [],
      offlineSnapshot: () => signedOutDaemon,
    });
    await expect(
      wb.signUpAccount({
        email: "newuser@orbyn.dev",
        password: "pw",
        engine_url: "https://api.orbyn.dev",
        hub_url: "https://compute.orbyn.dev",
      }),
    ).rejects.toThrow(/Desktop app required/i);
    await expect(wb.verifyAccountEmail("K7QM-R4TW")).rejects.toThrow(/Desktop app required/i);
    await expect(wb.resendVerificationEmail()).rejects.toThrow(/Desktop app required/i);

    const onRefresh = vi.fn(async () => undefined);
    const { rerender } = render(
      <SettingsView
        daemon={currentDaemon}
        themeChoice="light"
        darkTheme="dark"
        onThemeChange={() => {}}
        onDarkThemeChange={() => {}}
        onRefreshDaemon={onRefresh}
        initialSection="account"
        bridgeApi={bridgeSignup}
      />,
    );

    // Defaults to Sign In tab, clears secrets when toggling Sign In <-> Create Account or leaving Account.
    const signInTab = screen.getByRole("tab", { name: "Sign In" });
    const createTab = screen.getByRole("tab", { name: "Create Account" });
    expect(signInTab).toHaveAttribute("aria-selected", "true");
    await userEvent.click(createTab);
    expect(createTab).toHaveAttribute("aria-selected", "true");
    expect(screen.getByText("Create Orbyn Account")).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText("Password"), "secret-to-clear");
    await userEvent.type(screen.getByLabelText("Invite Code (optional)"), "INV-TO-CLEAR");
    await userEvent.click(signInTab);
    expect(screen.getByText("Sign In to Orbyn")).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveValue("");
    await userEvent.click(createTab);
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Invite Code (optional)")).toHaveValue("");

    // Leaving Account section also clears typed credentials & codes.
    await userEvent.type(screen.getByLabelText("Password"), "leave-secret");
    await userEvent.click(screen.getByRole("button", { name: "Appearance" }));
    await userEvent.click(screen.getByRole("button", { name: "Account" }));
    expect(screen.getByLabelText("Password")).toHaveValue("");

    await userEvent.type(screen.getByLabelText("Email"), "newuser@orbyn.dev");
    await userEvent.type(screen.getByLabelText("Password"), "unit14-secret-pw");
    await userEvent.type(screen.getByLabelText("Invite Code (optional)"), "STAGING-42");
    await userEvent.type(screen.getByLabelText("Device Name (optional)"), "staging-box");
    await userEvent.clear(screen.getByLabelText("Engine URL"));
    await userEvent.type(screen.getByLabelText("Engine URL"), "http://127.0.0.1:8080");
    await userEvent.clear(screen.getByLabelText("Hub URL"));
    await userEvent.type(screen.getByLabelText("Hub URL"), "http://127.0.0.1:19090");
    await userEvent.click(screen.getByRole("button", { name: "Create Account" }));

    expect(bridgeSignup.signUpAccount).toHaveBeenCalledWith({
      email: "newuser@orbyn.dev",
      password: "unit14-secret-pw",
      engine_url: "http://127.0.0.1:8080",
      hub_url: "http://127.0.0.1:19090",
      device_name: "staging-box",
      invite_code: "STAGING-42",
    });

    // Transitions to Verify Email step; Back cancels pending signup via signOutAccount(true).
    expect(
      await screen.findByText(/Enter the 8-character verification code sent to newuser@orbyn\.dev/i),
    ).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(bridgeSignup.signOutAccount).toHaveBeenCalledWith(true);
    expect(await screen.findByText("Create Orbyn Account")).toBeInTheDocument();

    // Sign up again and complete Resend Code + Verify Email.
    await userEvent.type(screen.getByLabelText("Password"), "unit14-secret-pw");
    await userEvent.click(screen.getByRole("button", { name: "Create Account" }));
    expect(
      await screen.findByText(/Enter the 8-character verification code sent to newuser@orbyn\.dev/i),
    ).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Resend Code" }));
    expect(bridgeSignup.resendVerificationEmail).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/Sent a fresh 8-character verification code/i)).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText("Verification Code"), "K7QM-R4TW");
    await userEvent.click(screen.getByRole("button", { name: "Verify Email" }));
    expect(bridgeSignup.verifyAccountEmail).toHaveBeenCalledWith("K7QM-R4TW");

    rerender(
      <SettingsView
        daemon={currentDaemon}
        themeChoice="light"
        darkTheme="dark"
        onThemeChange={() => {}}
        onDarkThemeChange={() => {}}
        onRefreshDaemon={onRefresh}
        initialSection="account"
        bridgeApi={bridgeSignup}
      />,
    );
    expect(await screen.findByText(/Email verified!/i)).toBeInTheDocument();
    expect(screen.getByText("staging-box")).toBeInTheDocument();
  });

  it("collapses sidebar into a narrow overlay drawer on <= 767px viewports and restores focus on close", async () => {
    const origMatchMedia = window.matchMedia;
    const listeners = new Set<(ev: MediaQueryListEvent) => void>();
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      writable: true,
      value: vi.fn().mockImplementation((query: string) => ({
        matches: query.includes("767px"),
        media: query,
        addEventListener: (_: string, cb: (ev: MediaQueryListEvent) => void) => listeners.add(cb),
        removeEventListener: (_: string, cb: (ev: MediaQueryListEvent) => void) =>
          listeners.delete(cb),
      })),
    });

    try {
      const bridgeApi = makeMockBridge();
      const { container } = render(<App bridgeApi={bridgeApi} />);

      const appShell = container.querySelector(".app") as HTMLElement;
      expect(appShell).toHaveClass("side-narrow", "side-hidden");

      const toggleBtn = screen.getByRole("button", { name: "Toggle sidebar" });
      expect(toggleBtn).toHaveAttribute("aria-expanded", "false");

      // Opening drawer reveals overlay backdrop and nav.
      await userEvent.click(toggleBtn);
      expect(appShell).not.toHaveClass("side-hidden");
      expect(toggleBtn).toHaveAttribute("aria-expanded", "true");
      expect(container.querySelector(".side-backdrop")).toBeInTheDocument();

      // Escape closes drawer and returns focus to toggle button.
      fireEvent.keyDown(window, { key: "Escape" });
      expect(appShell).toHaveClass("side-hidden");
      expect(container.querySelector(".side-backdrop")).not.toBeInTheDocument();
      expect(document.activeElement).toBe(toggleBtn);

      // Re-opening and clicking backdrop also closes and returns focus.
      await userEvent.click(toggleBtn);
      const backdrop = container.querySelector(".side-backdrop") as HTMLElement;
      await userEvent.click(backdrop);
      expect(appShell).toHaveClass("side-hidden");
      expect(document.activeElement).toBe(toggleBtn);

      // Selecting a nav item closes the drawer automatically.
      await userEvent.click(toggleBtn);
      await userEvent.click(screen.getByRole("button", { name: /^Fleet$/i }));
      expect(appShell).toHaveClass("side-hidden");
      expect(await screen.findByRole("heading", { level: 1, name: "Fleet" })).toBeInTheDocument();
    } finally {
      Object.defineProperty(window, "matchMedia", {
        configurable: true,
        writable: true,
        value: origMatchMedia,
      });
    }
  });

  it("renders Source Snapshot lineage, Bisect Timeline rail, and copies advisory revert command without executing git", async () => {
    const daemon = makeDaemonStatus();
    const bridgeApi = makeMockBridge(daemon);
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    const sampleJob = {
      job_id: "job_bisect_demo",
      submitter_device_id: "dev_local_01",
      state: "failed" as const,
      kind: "fanout" as const,
      priority: "interactive" as const,
      retry_policy: "idempotent" as const,
      failure_policy: "fail_fast" as const,
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [
        {
          shard_id: "probe-0",
          shard_index: 0,
          state: "failed" as const,
          attempt: 1,
          max_attempts: 2,
          assigned_device_id: "dev_local_01",
          exit_code: 1,
        },
      ],
      created_at: "2026-12-06T06:00:00.000Z",
    };
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValue([sampleJob]);
    vi.mocked(bridgeApi.getJobStatus).mockResolvedValue(sampleJob);

    const { container } = render(<JobsView daemon={daemon} bridgeApi={bridgeApi} />);

    const snapCard = await screen.findByText("Source Snapshot");
    expect(snapCard).toBeInTheDocument();
    const snapBlock = container.querySelector("#compute-job-snapshot-lineage") as HTMLElement;
    expect(within(snapBlock).getByText("snap_8a4f2c → snap_9d1e04")).toBeInTheDocument();
    expect(within(snapBlock).getByText("14 changed files")).toBeInTheDocument();
    expect(within(snapBlock).getByText(/18 MiB transferred · 1\.4 GiB saved/)).toBeInTheDocument();
    expect(within(snapBlock).getByText(/This machine/)).toBeInTheDocument();
    expect(within(snapBlock).getByText(/LAN peer/)).toBeInTheDocument();
    expect(within(snapBlock).getByText(/Hub/)).toBeInTheDocument();

    const bisectBlock = container.querySelector("#compute-bisect-timeline") as HTMLElement;
    expect(bisectBlock).toBeInTheDocument();
    expect(within(bisectBlock).getByText("First bad")).toBeInTheDocument();
    expect(within(bisectBlock).getByText("cas: tighten sparse prefix normalization")).toBeInTheDocument();

    const revertBtn = within(bisectBlock).getByRole("button", {
      name: /Suggest revert in Orbyn Engineering/i,
    });
    await userEvent.click(revertBtn);
    expect(writeText).toHaveBeenCalledWith(
      "git revert --no-edit d91e04f3a812c4b009e12f4a8d3c112233445566",
    );
    expect(
      await within(bisectBlock).findByText(/Copied advisory command — never auto-runs git revert/i),
    ).toBeInTheDocument();
  });

  it("bridges getJobTelemetryPreview only in ?demo=1 and omits First bad/revert on inconclusive or invalid-sha bisects", async () => {
    const prevHref = window.location.href;
    try {
      window.history.replaceState({}, "", "/?demo=1");
      const demoPreview = await bridge.getJobTelemetryPreview?.("job_demo_00");
      expect(demoPreview?.snapshot?.to_snapshot_id).toBe("snap_9d1e04");
      expect(demoPreview?.bisect?.first_bad_sha).toBeTruthy();

      window.history.replaceState({}, "", "/");
      const webPreview = await bridge.getJobTelemetryPreview?.("job_demo_00");
      expect(webPreview).toBeNull();
    } finally {
      window.history.replaceState({}, "", prevHref);
    }

    const daemon = makeDaemonStatus();
    const bridgeApi = makeMockBridge(daemon);
    const sampleJob = {
      job_id: "job_bisect_inconclusive",
      submitter_device_id: "dev_local_01",
      state: "completed" as const,
      kind: "fanout" as const,
      priority: "batch" as const,
      retry_policy: "idempotent" as const,
      failure_policy: "fail_fast" as const,
      sealed_manifest: "",
      wrapped_keys: [],
      shards: [],
      created_at: "2026-12-06T06:00:00.000Z",
    };
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValue([sampleJob]);
    vi.mocked(bridgeApi.getJobStatus).mockResolvedValue(sampleJob);
    vi.mocked(bridgeApi.getJobTelemetryPreview!).mockResolvedValue({
      snapshot: null,
      bisect: {
        bisect_id: "bisect_inc",
        good_rev: "1111111",
        bad_rev: "2222222",
        rounds: 1,
        commits_total: 2,
        first_bad_sha: null,
        first_bad_subject: null,
        suggested_revert_cmd: null,
        commits: [
          { sha: "1111111", outcome: "bad", subject: "ambiguous 1" },
          { sha: "2222222", outcome: "bad", subject: "ambiguous 2" },
        ],
      },
    });

    const { container, rerender } = render(
      <JobsView daemon={daemon} bridgeApi={bridgeApi} />,
    );
    const bisectBlock = await waitFor(() => {
      const el = container.querySelector("#compute-bisect-timeline") as HTMLElement | null;
      expect(el).toBeInTheDocument();
      return el!;
    });
    expect(within(bisectBlock).queryByText("First bad")).not.toBeInTheDocument();
    expect(
      within(bisectBlock).queryByRole("button", { name: /Suggest revert/i }),
    ).not.toBeInTheDocument();

    // Non-hex first_bad_sha without suggested_revert_cmd must never construct a fallback git revert cmd.
    rerender(
      <JobsView
        daemon={daemon}
        bridgeApi={bridgeApi}
        bisectTimeline={{
          bisect_id: "bisect_bad_sha",
          good_rev: "1111111",
          bad_rev: "2222222",
          rounds: 1,
          commits_total: 1,
          first_bad_sha: "not-a-hex;rm -rf /",
          suggested_revert_cmd: null,
          commits: [{ sha: "1111111", outcome: "good", subject: "safe" }],
        }}
      />,
    );
    expect(
      within(container.querySelector("#compute-bisect-timeline") as HTMLElement).queryByRole(
        "button",
        { name: /Suggest revert/i },
      ),
    ).not.toBeInTheDocument();
  });
});
