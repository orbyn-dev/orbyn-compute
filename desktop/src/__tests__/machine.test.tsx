import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { MachineView } from "../views/MachineView";
import { GIB, makeDaemonStatus, makeMockBridge } from "./fixtures";

describe("MachineView role guards, ceiling clamping, and local IPC", () => {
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
});
