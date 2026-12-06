import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { bridge, isTauriRuntime } from "../lib/bridge";
import { FleetView } from "../views/FleetView";
import { JobsView } from "../views/JobsView";
import { SettingsView } from "../views/SettingsView";
import { GIB, makeDaemonStatus, makeMockBridge } from "./fixtures";

describe("FleetView, JobsView, SettingsView, and offline handling", () => {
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
    fireEvent.change(screen.getByLabelText("CPU cores"), { target: { value: "8" } });
    fireEvent.change(screen.getByLabelText("RAM (GiB)"), { target: { value: "4" } });
    await userEvent.click(screen.getByRole("button", { name: "Apply Remote Budget" }));
    expect(bridgeOnline.remoteUpdateBudget).toHaveBeenCalledWith(
      "dev_linux_srv_01",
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
    expect(bridgeOnline.logout).toHaveBeenCalledWith(true);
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
    vi.mocked(bridgeOnline.logout).mockRejectedValueOnce(new Error("keyring locked"));
    await userEvent.click(within(categories).getByRole("button", { name: "Account" }));
    await userEvent.click(screen.getByRole("button", { name: /Sign Out & Forget Keys/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("keyring locked");

    await userEvent.click(within(categories).getByRole("button", { name: "About" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("provides clean offline DaemonStatusView and MCP config in browser preview", async () => {
    expect(isTauriRuntime()).toBe(false);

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
    expect(
      (await screen.findAllByText(/Daemon offline \(browser preview\)/i)).length,
    ).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/IPC error/i)).not.toBeInTheDocument();
  });

  it("uses h3 headings in empty FleetView and JobsView states", async () => {
    const online = makeDaemonStatus();
    const bridgeEmpty = makeMockBridge(online);

    const { unmount } = render(<FleetView daemon={online} bridgeApi={bridgeEmpty} />);
    expect(
      await screen.findByRole("heading", { level: 3, name: "No nodes registered yet" }),
    ).toBeInTheDocument();
    unmount();

    render(<JobsView daemon={online} bridgeApi={bridgeEmpty} />);
    expect(
      await screen.findByRole("heading", { level: 3, name: "No local job keys found" }),
    ).toBeInTheDocument();
  });

  it("resets sheet scroll position and transient view state when switching tabs", async () => {
    const online = makeDaemonStatus();
    const bridgeApi = makeMockBridge(online);
    const scrollToSpy = vi.fn();
    const { container } = render(<App bridgeApi={bridgeApi} />);

    expect(
      await screen.findByRole("heading", { level: 1, name: "This Machine" }),
    ).toBeInTheDocument();

    const sheet = container.querySelector("main.sheet");
    expect(sheet).not.toBeNull();
    Object.defineProperty(sheet!, "scrollTo", {
      configurable: true,
      value: scrollToSpy,
    });
    scrollToSpy.mockClear();

    await userEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
    expect(screen.getByRole("heading", { level: 1, name: "Settings" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2, name: "Account" })).toBeInTheDocument();
    expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });

    // Enter a filter in Settings, switch to Jobs & Logs, then back to Settings to verify state resets.
    const findInput = screen.getByLabelText("Find a setting");
    await userEvent.type(findInput, "nonexistent");
    expect(screen.getByText("No matching settings")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: /Jobs & Logs/i }));
    expect(await screen.findByRole("heading", { level: 1, name: "Jobs & Logs" })).toBeInTheDocument();
    expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });

    await userEvent.click(screen.getByRole("button", { name: /^Fleet$/i }));
    expect(await screen.findByRole("heading", { level: 1, name: "Fleet" })).toBeInTheDocument();
    expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });

    await userEvent.click(screen.getByRole("button", { name: /^Settings$/i }));
    expect(screen.getByLabelText("Find a setting")).toHaveValue("");
    expect(screen.queryByText("No matching settings")).not.toBeInTheDocument();
    expect(scrollToSpy).toHaveBeenLastCalledWith({ top: 0 });
    expect(scrollToSpy).toHaveBeenCalledTimes(4);
  });
});
