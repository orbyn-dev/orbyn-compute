import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AccountView } from "../views/AccountView";
import { FleetView } from "../views/FleetView";
import { JobsView } from "../views/JobsView";
import { GIB, makeDaemonStatus, makeMockBridge } from "./fixtures";

describe("FleetView, JobsView, AccountView, and offline handling", () => {
  it("renders App offline daemon banner when local daemon is stopped", async () => {
    const offline = makeDaemonStatus({
      running: false,
      status: "offline",
      sharing_enabled: false,
    });
    const bridgeApi = makeMockBridge(offline);

    render(<App bridgeApi={bridgeApi} />);

    expect(await screen.findByText(/Local daemon IPC is unreachable/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reconnect" })).toBeInTheDocument();
  });

  it("handles FleetView signed-out, error, and online remote actions", async () => {
    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const { rerender } = render(<FleetView daemon={signedOut} bridgeApi={bridgeOut} />);
    expect(screen.getByText(/Sign in to view your compute fleet/i)).toBeInTheDocument();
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
          device_id: "dev_linux_srv_01",
          name: "linux-srv",
          role: "node",
          status: "ready",
          capabilities: online.capabilities,
          budget: { ...online.active_budget, max_cpu_cores: 16, free_cpu_cores: 12 },
        },
        {
          device_id: "dev_laptop_02",
          name: "mac-air",
          role: "client",
          status: "offline",
          capabilities: online.capabilities,
          budget: { ...online.active_budget, max_cpu_cores: 1, free_cpu_cores: 0 },
        },
      ],
    });
    rerender(<FleetView daemon={online} bridgeApi={bridgeOnline} />);

    expect(await screen.findByText("linux-srv")).toBeInTheDocument();
    expect(screen.getByText("mac-air")).toBeInTheDocument();
    expect(screen.getByText("Local-only")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Pause" }));
    expect(bridgeOnline.remoteControlNode).toHaveBeenCalledWith("dev_linux_srv_01", "pause");

    await userEvent.click(screen.getByRole("button", { name: "Budget" }));
    await userEvent.click(screen.getByRole("button", { name: "Apply Remote Budget" }));
    expect(bridgeOnline.remoteUpdateBudget).toHaveBeenCalledWith(
      "dev_linux_srv_01",
      expect.objectContaining({ max_cpu_cores: 16, max_memory_bytes: 8 * GIB }),
    );
  });

  it("handles JobsView signed-out, decrypted logs, pagination, and job cancellation", async () => {
    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const { rerender } = render(<JobsView daemon={signedOut} bridgeApi={bridgeOut} />);
    expect(screen.getByText(/Sign in to inspect jobs and E2E logs/i)).toBeInTheDocument();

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

  it("handles AccountView signed-in, signed-out, logout, and MCP config copy", async () => {
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const signedOut = makeDaemonStatus({ auth: { logged_in: false } });
    const bridgeOut = makeMockBridge(signedOut);
    const onRefresh = vi.fn(async () => undefined);

    const { rerender } = render(
      <AccountView
        daemon={signedOut}
        themeChoice="system"
        darkTheme="dark"
        onThemeChange={vi.fn()}
        onDarkThemeChange={vi.fn()}
        onRefreshDaemon={onRefresh}
        bridgeApi={bridgeOut}
      />,
    );

    expect(screen.getByText(/Not signed in/i)).toBeInTheDocument();
    expect(await screen.findByLabelText("MCP configuration JSON")).toHaveTextContent(
      '"orbyn-compute"',
    );

    await userEvent.click(screen.getByRole("button", { name: "Copy JSON" }));
    expect(writeText).toHaveBeenCalledTimes(1);

    const online = makeDaemonStatus();
    const bridgeOnline = makeMockBridge(online);
    rerender(
      <AccountView
        daemon={online}
        themeChoice="dark"
        darkTheme="dark"
        onThemeChange={vi.fn()}
        onDarkThemeChange={vi.fn()}
        onRefreshDaemon={onRefresh}
        bridgeApi={bridgeOnline}
      />,
    );

    expect(screen.getByText("mac-studio")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Sign Out & Forget Keys/i }));
    expect(bridgeOnline.logout).toHaveBeenCalledWith(true);
    expect(onRefresh).toHaveBeenCalled();
  });
});
