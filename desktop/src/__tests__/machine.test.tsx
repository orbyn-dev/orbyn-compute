import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { bridge } from "../lib/bridge";
import { SettingsView } from "../views/SettingsView";
import { MachineView, computeCacheTierPcts } from "../views/MachineView";
import { GIB, makeDaemonStatus, makeMockBridge } from "./fixtures";

describe("MachineView role guards, ceiling clamping, and local IPC", () => {
  it("copies only diagnostic flags without account, paths or machine identifiers", async () => {
    const user = userEvent.setup();
    const status = makeDaemonStatus();
    const api = makeMockBridge(status);
    render(<SettingsView daemon={status} bridgeApi={api} initialSection="about"
      themeChoice="system" darkTheme="dark" onThemeChange={vi.fn()} onDarkThemeChange={vi.fn()}
      onRefreshDaemon={vi.fn()} />);
    await user.click(screen.getByText("Copy diagnostics"));
    expect(JSON.parse(await navigator.clipboard.readText())).toEqual({
      running: true, sharing: true, containers: true, diskPressure: false,
    });
  });

  it("requires review of the exact client budget, and keeps the draft after rejection", async () => {
    const original = makeDaemonStatus();
    const status = makeDaemonStatus({ role: "client", status: "paused", sharing_enabled: false,
      active_budget: { ...original.active_budget, sharing_enabled: false } });
    const api = makeMockBridge(status);
    const enabled = makeDaemonStatus({ role: "both", sharing_enabled: true });
    const policy = await api.setSharing(true);
    api.enableWorker = vi.fn().mockRejectedValueOnce(new Error("Consent rejected"))
      .mockResolvedValueOnce({ ...policy, role: "both", sharing_enabled: true });
    const onDaemonChange = vi.fn();
    render(<MachineView daemon={status} bridgeApi={api} onDaemonChange={onDaemonChange} />);
    expect(screen.queryByText("Enable sharing")).toBeNull();
    await userEvent.click(screen.getByText("Review sharing"));
    fireEvent.change(screen.getByLabelText("CPU cores"), { target: { value: "1" } });
    expect(screen.queryByText("Enable sharing")).toBeNull();
    expect(api.enableWorker).not.toHaveBeenCalled();
    await userEvent.click(screen.getByText("Review sharing"));
    await userEvent.click(screen.getByText("Enable sharing"));
    expect(await screen.findByText("Consent rejected")).toBeInTheDocument();
    expect(screen.getByLabelText("CPU cores")).toHaveValue("1");
    expect(api.enableWorker).toHaveBeenCalledWith(status.auth.account_id, status.auth.device_id,
      expect.objectContaining({ sharing_enabled: true, max_cpu_cores: 1 }));
    expect(onDaemonChange).not.toHaveBeenCalled();
    vi.mocked(api.getDaemonStatus).mockResolvedValueOnce(enabled);
    await userEvent.click(screen.getByText("Enable sharing"));
    expect(onDaemonChange).toHaveBeenCalledWith(enabled);
  });

  it("does not expose opt-in to a scoped browser or an offline runtime", async () => {
    const status = makeDaemonStatus({ role: "client", webScope: "compute:read", sharing_enabled: false });
    const api = makeMockBridge(status);
    api.enableWorker = vi.fn();
    const props = { bridgeApi: api, onDaemonChange: vi.fn() };
    const view = render(<MachineView daemon={status} {...props} />);
    expect(screen.queryByText("Review sharing")).toBeNull();
    view.rerender(<MachineView daemon={{ ...status, webScope: undefined,
      capabilities: { ...status.capabilities, has_container_runtime: false } }} {...props} />);
    expect(screen.queryByText("Review sharing")).toBeNull();
    await expect(bridge.enableWorker!("account", "device", status.active_budget)).rejects.toThrow(/desktop app/);
  });

  it("disables sharing toggle and node controls when role is client", async () => {
    const status = makeDaemonStatus({
      role: "client",
      status: "paused",
      sharing_enabled: false,
      active_budget: {
        ...makeDaemonStatus().active_budget,
        sharing_enabled: false,
      },
    });
    const bridgeApi = makeMockBridge(status);
    const onDaemonChange = vi.fn();

    render(
      <MachineView daemon={status} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />,
    );

    const toggle = screen.getByRole("switch", { name: "Share local compute" });
    expect(toggle).toBeDisabled();
    expect(toggle).toHaveAttribute("aria-checked", "false");
    expect(screen.getByText(/Client-only role/i)).toBeInTheDocument();

    expect(screen.getByRole("button", { name: "Pause" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Drain" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Resume" })).toBeDisabled();

    await userEvent.click(toggle);
    expect(bridgeApi.setSharing).not.toHaveBeenCalled();
  });

  it("caps UI budget controls to local ceiling and forwards IPC updates", async () => {
    const status = makeDaemonStatus({
      role: "both",
      sharing_enabled: true,
      ceiling: {
        ...makeDaemonStatus().ceiling,
        max_cpu_cores: 4,
        max_cpu_percent: 60,
        max_memory_bytes: 8 * GIB,
        max_storage_bytes: 20 * GIB,
        allowed_politeness_modes: ["shared", "idle_only"],
        max_sandbox: "container",
      },
      active_budget: {
        ...makeDaemonStatus().active_budget,
        max_cpu_cores: 12,
        max_cpu_percent: 95,
        max_memory_bytes: 32 * GIB,
        sandbox: "process",
      },
    });
    const bridgeApi = makeMockBridge(status);
    const onDaemonChange = vi.fn();

    render(
      <MachineView daemon={status} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />,
    );

    const cpuSlider = screen.getByRole("slider", { name: "CPU cores" });
    const pctSlider = screen.getByRole("slider", { name: "CPU percent" });
    const memSlider = screen.getByRole("slider", { name: "Memory GiB" });
    const storageSlider = screen.getByRole("slider", { name: "Storage GiB" });

    expect(cpuSlider).toHaveAttribute("max", "4");
    expect(pctSlider).toHaveAttribute("max", "60");
    expect(memSlider).toHaveAttribute("max", "8");
    expect(storageSlider).toHaveAttribute("max", "20");

    const politenessGroup = screen.getByRole("group", { name: "Politeness mode" });
    expect(within(politenessGroup).getByRole("button", { name: "Dedicated" })).toBeDisabled();
    expect(within(politenessGroup).getByRole("button", { name: "Shared" })).toBeEnabled();
    expect(within(politenessGroup).getByRole("button", { name: "Idle-only" })).toBeEnabled();

    const sandboxGroup = screen.getByRole("group", { name: "Sandbox isolation" });
    expect(within(sandboxGroup).getByRole("button", { name: "Process" })).toBeDisabled();

    fireEvent.change(cpuSlider, { target: { value: "2" } });
    await userEvent.click(within(politenessGroup).getByRole("button", { name: "Idle-only" }));
    await userEvent.click(screen.getByRole("button", { name: "Apply Budget" }));

    expect(bridgeApi.updateBudget).toHaveBeenCalledTimes(1);
    const sentBudget = vi.mocked(bridgeApi.updateBudget).mock.calls[0]![0];
    expect(sentBudget.max_cpu_cores).toBe(2);
    expect(sentBudget.max_cpu_percent).toBeLessThanOrEqual(60);
    expect(sentBudget.max_memory_bytes).toBeLessThanOrEqual(8 * GIB);
    expect(sentBudget.sandbox).toBe("container");
    expect(sentBudget.politeness_mode).toBe("idle_only");
    expect(onDaemonChange).toHaveBeenCalled();

    await userEvent.click(screen.getByRole("switch", { name: "Share local compute" }));
    expect(bridgeApi.setSharing).toHaveBeenCalledWith(false);

    await userEvent.click(screen.getByRole("button", { name: "Drain" }));
    expect(bridgeApi.controlLocalNode).toHaveBeenCalledWith("drain");

    await userEvent.click(screen.getByRole("button", { name: "Prune Cache" }));
    expect(bridgeApi.pruneCache).toHaveBeenCalled();
    expect(screen.getByText(/Pruned 512 MiB/i)).toBeInTheDocument();
  });

  it("disables mutation controls when daemon is offline", () => {
    const offline = makeDaemonStatus({
      running: false,
      role: "both",
      status: "offline",
      sharing_enabled: false,
    });
    const bridgeApi = makeMockBridge(offline);

    render(
      <MachineView daemon={offline} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    expect(screen.getByText("Daemon Offline")).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: "Share local compute" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Apply Budget" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Prune Cache" })).toBeDisabled();
  });

  it("disables Apply Budget and sharing controls when node is revoked", () => {
    const revoked = makeDaemonStatus({
      running: true,
      role: "both",
      status: "revoked",
      sharing_enabled: false,
    });
    const bridgeApi = makeMockBridge(revoked);

    render(
      <MachineView daemon={revoked} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    expect(screen.getByRole("switch", { name: "Share local compute" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Pause" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Drain" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Resume" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Apply Budget" })).toBeDisabled();
    expect(screen.getByRole("slider", { name: "CPU cores" })).toBeDisabled();
  });

  it("syncs free_* headroom when lowering then raising local budget", async () => {
    let current = makeDaemonStatus({
      ceiling: {
        ...makeDaemonStatus().ceiling,
        max_cpu_cores: 8,
        max_memory_bytes: 16 * GIB,
        max_storage_bytes: 40 * GIB,
      },
      active_budget: {
        ...makeDaemonStatus().active_budget,
        max_cpu_cores: 8,
        free_cpu_cores: 8,
        max_memory_bytes: 16 * GIB,
        free_memory_bytes: 16 * GIB,
        max_storage_bytes: 40 * GIB,
        free_storage_bytes: 40 * GIB,
      },
    });
    const bridgeApi = makeMockBridge(current);
    vi.mocked(bridgeApi.updateBudget).mockImplementation(async (budget) => {
      current = {
        ...current,
        active_budget: {
          ...budget,
          free_cpu_cores: Math.min(budget.free_cpu_cores, budget.max_cpu_cores),
          free_memory_bytes: Math.min(budget.free_memory_bytes, budget.max_memory_bytes),
          free_storage_bytes: Math.min(budget.free_storage_bytes, budget.max_storage_bytes),
        },
      };
      return {
        schema_version: 1,
        role: current.role,
        ceiling: current.ceiling,
        active_budget: current.active_budget,
        sharing_enabled: current.sharing_enabled,
        data_dir: current.cache.data_dir,
        quiet_hours: current.quiet_hours,
      };
    });
    vi.mocked(bridgeApi.getDaemonStatus).mockImplementation(async () => current);

    const onDaemonChange = vi.fn();
    const { rerender } = render(
      <MachineView daemon={current} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />,
    );

    // Lower budget first.
    fireEvent.change(screen.getByRole("slider", { name: "CPU cores" }), { target: { value: "2" } });
    fireEvent.change(screen.getByRole("slider", { name: "Memory GiB" }), { target: { value: "4" } });
    fireEvent.change(screen.getByRole("slider", { name: "Storage GiB" }), {
      target: { value: "10" },
    });
    await userEvent.click(screen.getByRole("button", { name: "Apply Budget" }));

    const lowered = vi.mocked(bridgeApi.updateBudget).mock.calls[0]![0];
    expect(lowered.max_cpu_cores).toBe(2);
    expect(lowered.free_cpu_cores).toBe(2);
    expect(lowered.max_memory_bytes).toBe(4 * GIB);
    expect(lowered.free_memory_bytes).toBe(4 * GIB);
    expect(lowered.max_storage_bytes).toBe(10 * GIB);
    expect(lowered.free_storage_bytes).toBe(10 * GIB);

    rerender(<MachineView daemon={current} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />);

    // Raise budget back up and verify free_* headroom rises too.
    fireEvent.change(screen.getByRole("slider", { name: "CPU cores" }), { target: { value: "6" } });
    fireEvent.change(screen.getByRole("slider", { name: "Memory GiB" }), {
      target: { value: "12" },
    });
    fireEvent.change(screen.getByRole("slider", { name: "Storage GiB" }), {
      target: { value: "30" },
    });
    await userEvent.click(screen.getByRole("button", { name: "Apply Budget" }));

    const raised = vi.mocked(bridgeApi.updateBudget).mock.calls[1]![0];
    expect(raised.max_cpu_cores).toBe(6);
    expect(raised.free_cpu_cores).toBe(6);
    expect(raised.max_memory_bytes).toBe(12 * GIB);
    expect(raised.free_memory_bytes).toBe(12 * GIB);
    expect(raised.max_storage_bytes).toBe(30 * GIB);
    expect(raised.free_storage_bytes).toBe(30 * GIB);
  });

  it("uses conservative politeness fallback order and accessible cache progressbar", async () => {
    const status = makeDaemonStatus({
      ceiling: {
        ...makeDaemonStatus().ceiling,
        allowed_politeness_modes: ["shared", "idle_only"],
      },
      active_budget: {
        ...makeDaemonStatus().active_budget,
        politeness_mode: "dedicated",
      },
      cache: {
        ...makeDaemonStatus().cache,
        used_bytes: 5 * GIB,
        max_storage_bytes: 20 * GIB,
      },
    });
    const bridgeApi = makeMockBridge(status);

    render(<MachineView daemon={status} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />);

    // Conservative fallback prefers idle_only over shared when dedicated is disallowed.
    const politenessGroup = screen.getByRole("group", { name: "Politeness mode" });
    expect(within(politenessGroup).getByRole("button", { name: "Idle-only" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );

    const meter = screen.getByRole("progressbar", { name: "Cache usage" });
    expect(meter).toHaveAttribute("aria-valuenow", "25");
    expect(meter).toHaveAttribute("aria-valuemin", "0");
    expect(meter).toHaveAttribute("aria-valuemax", "100");
  });

  it("displays persistent warm cache volume stats alongside local CAS cache", () => {
    const status = makeDaemonStatus({
      cache: {
        ...makeDaemonStatus().cache,
        warm_cache_bytes: 1.5 * GIB,
        warm_cache_entries: 4,
        warm_cache_pinned: 2,
      },
    });
    const bridgeApi = makeMockBridge(status);
    const { rerender } = render(
      <MachineView daemon={status} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    expect(screen.getByText("Warm Cache Volumes")).toBeInTheDocument();
    expect(screen.getByText("1.5 GiB · 4 entries · 2 pinned")).toBeInTheDocument();

    const single = makeDaemonStatus({
      cache: {
        ...makeDaemonStatus().cache,
        warm_cache_bytes: 256 * 1024 * 1024,
        warm_cache_entries: 1,
        warm_cache_pinned: 0,
      },
    });
    rerender(<MachineView daemon={single} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />);
    expect(screen.getByText("256 MiB · 1 entry · 0 pinned")).toBeInTheDocument();
  });

  it("renders live CPU/RAM/GPU/lease telemetry and renames node via setNodeName", async () => {
    let current = makeDaemonStatus({
      node_name: "studio-m4",
      capabilities: {
        ...makeDaemonStatus().capabilities,
        os: "macos",
        cpu_cores: 14,
        total_memory_bytes: 48 * GIB,
        cpu_usage_percent: 42,
        memory_used_bytes: 18 * GIB,
        gpu_devices: ["Apple M4 Pro"],
        total_vram_bytes: 0,
        active_lease_count: 2,
      },
      active_leases: [
        { job_id: "job_01", shard_id: "shard-alpha", lease_id: 11 },
        { job_id: "job_01", shard_id: "shard-beta", lease_id: 12 },
      ],
    });
    const bridgeApi = makeMockBridge(current);
    vi.mocked(bridgeApi.setNodeName).mockImplementation(async (name) => {
      current = { ...current, node_name: name };
      return {
        schema_version: 1,
        role: current.role,
        ceiling: current.ceiling,
        active_budget: current.active_budget,
        sharing_enabled: current.sharing_enabled,
        data_dir: current.cache.data_dir,
        node_name: name,
        quiet_hours: current.quiet_hours,
        wol_mac_address: current.capabilities.wol_mac_address,
      };
    });
    vi.mocked(bridgeApi.getDaemonStatus).mockImplementation(async () => current);

    const onDaemonChange = vi.fn();
    render(
      <MachineView daemon={current} onDaemonChange={onDaemonChange} bridgeApi={bridgeApi} />,
    );

    const telemetry = screen.getByLabelText("Live telemetry");
    expect(within(telemetry).getByText("42%")).toBeInTheDocument();
    expect(within(telemetry).getByText("18 GiB / 48 GiB")).toBeInTheDocument();
    expect(within(telemetry).getByText("Apple M4 Pro")).toBeInTheDocument();
    expect(within(telemetry).getByText(/Unified Memory \(48 GiB\)/)).toBeInTheDocument();
    expect(within(telemetry).getByText("2 active leases")).toBeInTheDocument();
    expect(within(telemetry).getByText("shard-alpha, shard-beta")).toBeInTheDocument();

    const cpuMeter = screen.getByRole("progressbar", { name: "CPU usage" });
    expect(cpuMeter).toHaveAttribute("aria-valuenow", "42");
    const memMeter = screen.getByRole("progressbar", { name: "Memory usage" });
    expect(memMeter).toHaveAttribute("aria-valuenow", "38");

    const nameInput = screen.getByLabelText("Node name");
    expect(nameInput).toHaveValue("studio-m4");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "studio-main");
    await userEvent.click(screen.getByRole("button", { name: "Rename" }));

    expect(bridgeApi.setNodeName).toHaveBeenCalledWith("studio-main");
    expect(onDaemonChange).toHaveBeenCalledWith(expect.objectContaining({ node_name: "studio-main" }));
    expect(screen.getByRole("status")).toHaveTextContent('Node renamed to "studio-main".');
  });

  it("preserves unsaved inline node name input across live telemetry refreshes", async () => {
    const initial = makeDaemonStatus({
      node_name: "studio-m4",
      capabilities: {
        ...makeDaemonStatus().capabilities,
        cpu_usage_percent: 20,
      },
    });
    const bridgeApi = makeMockBridge(initial);
    const { rerender } = render(
      <MachineView daemon={initial} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    const nameInput = screen.getByLabelText("Node name");
    await userEvent.clear(nameInput);
    await userEvent.type(nameInput, "unsaved-draft");
    expect(nameInput).toHaveValue("unsaved-draft");

    // Simulate a 2s telemetry refresh arriving while the user is still typing.
    const refreshed = makeDaemonStatus({
      node_name: "studio-m4",
      capabilities: {
        ...makeDaemonStatus().capabilities,
        cpu_usage_percent: 58,
      },
    });
    rerender(<MachineView daemon={refreshed} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />);

    expect(screen.getByLabelText("Node name")).toHaveValue("unsaved-draft");
    expect(within(screen.getByLabelText("Live telemetry")).getByText("58%")).toBeInTheDocument();
  });

  it("renders singular 1 core ceiling grammar, max concurrent leases slider, and non-wrapping slider-val readouts", async () => {
    const singleCore = makeDaemonStatus({
      ceiling: {
        ...makeDaemonStatus().ceiling,
        max_cpu_cores: 1,
        max_storage_bytes: 20 * GIB,
        max_concurrent_leases: 4,
      },
      active_budget: {
        ...makeDaemonStatus().active_budget,
        max_cpu_cores: 1,
        free_cpu_cores: 1,
        max_storage_bytes: 20 * GIB,
        max_concurrent_leases: 2,
      },
    });
    const bridgeApi = makeMockBridge(singleCore);
    const { container } = render(
      <MachineView daemon={singleCore} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    expect(screen.getByText(/1 core \(60%\)/)).toBeInTheDocument();
    expect(screen.getByText("Max 1 core")).toBeInTheDocument();
    const storageReadout = screen.getByText("20 / 20 GiB");
    expect(storageReadout).toHaveClass("mono", "slider-val");
    expect(container.querySelectorAll(".slider-val")).toHaveLength(5);

    const leasesSlider = screen.getByRole("slider", { name: "Max concurrent leases" });
    expect(leasesSlider).toHaveAttribute("max", "4");
    fireEvent.change(leasesSlider, { target: { value: "3" } });
    await userEvent.click(screen.getByRole("button", { name: "Apply Budget" }));
    expect(vi.mocked(bridgeApi.updateBudget).mock.calls[0]![0].max_concurrent_leases).toBe(3);
  });

  it("renders Cache Layers telemetry cards, rolling sparklines, and LAN circuit-open status", async () => {
    const first = makeDaemonStatus({
      capabilities: {
        ...makeDaemonStatus().capabilities,
        cache_tier_stats: {
          local_hits: 80,
          lan_hits: 15,
          hub_fetches: 5,
          lan_failures: 0,
          lan_circuit_opens: 0,
          bytes_local: 512 * 1024 * 1024,
          bytes_lan: 64 * 1024 * 1024,
          bytes_hub: 16 * 1024 * 1024,
        },
      },
    });
    const bridgeApi = makeMockBridge(first);
    const { container, rerender } = render(
      <MachineView daemon={first} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />,
    );

    const layersBlock = container.querySelector("#compute-telemetry-cache-layers") as HTMLElement;
    expect(layersBlock).toBeInTheDocument();
    expect(within(layersBlock).getByText("This Machine CAS")).toBeInTheDocument();
    expect(within(layersBlock).getByText("LAN Peer Cache")).toBeInTheDocument();
    expect(within(layersBlock).getByText("Hub Cache")).toBeInTheDocument();
    expect(within(layersBlock).getByText("80%")).toBeInTheDocument();
    expect(within(layersBlock).getByText("15%")).toBeInTheDocument();
    expect(within(layersBlock).getByText("5%")).toBeInTheDocument();
    expect(within(layersBlock).getByText("512 MiB served")).toBeInTheDocument();

    // Second sample triggers rolling Sparkline SVG rendering + circuit-open pill.
    const second = makeDaemonStatus({
      capabilities: {
        ...makeDaemonStatus().capabilities,
        cache_tier_stats: {
          local_hits: 82,
          lan_hits: 15,
          hub_fetches: 13,
          lan_failures: 2,
          lan_circuit_opens: 1,
          bytes_local: 600 * 1024 * 1024,
          bytes_lan: 64 * 1024 * 1024,
          bytes_hub: 32 * 1024 * 1024,
        },
      },
    });
    rerender(<MachineView daemon={second} onDaemonChange={vi.fn()} bridgeApi={bridgeApi} />);

    expect(within(layersBlock).getByText("1 circuit open")).toBeInTheDocument();
    expect(
      within(layersBlock).getByRole("img", { name: "This Machine CAS hit rate trend" }).tagName.toLowerCase(),
    ).toBe("svg");
  });

  it("seeds Cache Layers sparklines on daemon null -> populated in ?demo=1 and keeps pcts summing to 100", async () => {
    const pcts = computeCacheTierPcts({
      local_hits: 1,
      lan_hits: 2,
      hub_fetches: 0,
      lan_failures: 0,
      lan_circuit_opens: 0,
      bytes_local: 100,
      bytes_lan: 200,
      bytes_hub: 0,
    });
    expect(pcts).toEqual({ localPct: 33, lanPct: 67, hubPct: 0 });
    expect(pcts!.localPct + pcts!.lanPct + pcts!.hubPct).toBe(100);

    const prevHref = window.location.href;
    window.history.replaceState({}, "", "/?demo=1");
    try {
      const { container, rerender } = render(
        <MachineView daemon={null} onDaemonChange={vi.fn()} bridgeApi={bridge} />,
      );
      expect(screen.getByText("Loading machine policy…")).toBeInTheDocument();

      const populated = await bridge.getDaemonStatus();
      rerender(<MachineView daemon={populated} onDaemonChange={vi.fn()} bridgeApi={bridge} />);

      const layersBlock = container.querySelector("#compute-telemetry-cache-layers") as HTMLElement;
      expect(layersBlock).toBeInTheDocument();
      expect(
        within(layersBlock).getByRole("img", { name: "This Machine CAS hit rate trend" }).tagName.toLowerCase(),
      ).toBe("svg");
      expect(
        within(layersBlock).getByRole("img", { name: "LAN Peer Cache hit rate trend" }).tagName.toLowerCase(),
      ).toBe("svg");
      expect(
        within(layersBlock).getByRole("img", { name: "Hub Cache fetch share trend" }).tagName.toLowerCase(),
      ).toBe("svg");
    } finally {
      window.history.replaceState({}, "", prevHref);
    }
  });
});
