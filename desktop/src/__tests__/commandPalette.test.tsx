import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { NOTIFICATIONS_KEY, writeNotificationsEnabled } from "../lib/notifications";
import { chooseTheme, DARK_KEY, THEME_KEY } from "../lib/theme";
import type { JobStatusResponse, RegisteredNode } from "../lib/types";
import { GIB, makeDaemonStatus, makeMockBridge } from "./fixtures";

function makeNode(deviceId: string, name: string, status: RegisteredNode["status"] = "ready"): RegisteredNode {
  return {
    device_id: deviceId,
    name,
    role: "both",
    status,
    capabilities: {
      os: "linux",
      arch: "x86_64",
      runtimes: ["docker"],
      cpu_cores: 16,
      total_memory_bytes: 32 * GIB,
      gpu_devices: [],
      total_vram_bytes: 0,
      on_battery: false,
      user_idle: true,
      disk_pressure: false,
      has_container_runtime: true,
      warm_cas_digests: [],
      in_quiet_hours: false,
      allow_shell: false,
    },
    budget: {
      sharing_enabled: status === "ready",
      politeness_mode: "dedicated",
      max_cpu_cores: 16,
      max_cpu_percent: 100,
      max_memory_bytes: 24 * GIB,
      gpu_enabled: false,
      max_vram_bytes: 0,
      max_storage_bytes: 40 * GIB,
      max_job_scratch_bytes: 10 * GIB,
      sandbox: "container",
      allow_bridge_network: false,
      max_job_timeout_secs: 1800,
      free_cpu_cores: 16,
      free_memory_bytes: 24 * GIB,
      free_vram_bytes: 0,
      free_storage_bytes: 40 * GIB,
      max_concurrent_leases: 4,
    },
  };
}

function makeJob(jobId: string, state: JobStatusResponse["state"] = "running"): JobStatusResponse {
  return {
    job_id: jobId,
    submitter_device_id: "dev_local_01",
    state,
    kind: "single",
    priority: "interactive",
    retry_policy: "idempotent",
    failure_policy: "fail_fast",
    sealed_manifest: "",
    wrapped_keys: [],
    shards: [],
    created_at: "2026-12-08T00:00:00Z",
  };
}

afterEach(() => {
  cleanup();
  localStorage.removeItem(THEME_KEY);
  localStorage.removeItem(DARK_KEY);
  document.documentElement.removeAttribute("data-theme");
});

describe("CommandPalette", () => {
  it("renders grouped sections, ARIA semantics, placeholder, and keycap footer hints", async () => {
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    render(<App bridgeApi={bridgeApi} />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    expect(dialog).toHaveAttribute("aria-modal", "true");

    const input = within(dialog).getByRole("combobox", { name: "Quick jump search" });
    expect(input).toHaveAttribute("placeholder", "Search or jump…");
    expect(input).toHaveAttribute("aria-expanded", "true");
    expect(input).toHaveAttribute("aria-autocomplete", "list");
    expect(input).toHaveAttribute("aria-controls", "cmdk-listbox");
    expect(input).toHaveAttribute("aria-activedescendant", "cmdk-opt-act-toggle-theme");

    const listbox = within(dialog).getByRole("listbox", { name: "Quick jump results" });
    expect(within(listbox).getByRole("group", { name: "Actions" })).toBeInTheDocument();
    expect(within(listbox).getByRole("group", { name: "Navigate" })).toBeInTheDocument();
    expect(within(listbox).getByRole("group", { name: "Settings" })).toBeInTheDocument();

    const options = within(listbox).getAllByRole("option");
    expect(options.length).toBeGreaterThan(0);
    for (const option of options) {
      expect(option).toHaveAttribute("tabindex", "-1");
    }

    const firstOption = within(listbox).getByRole("option", { name: /Toggle theme/i });
    expect(firstOption).toHaveAttribute("aria-selected", "true");

    // Tab is trapped inside the modal dialog so focus remains on the combobox input.
    const tabEv = new KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true });
    input.dispatchEvent(tabEv);
    expect(tabEv.defaultPrevented).toBe(true);
    expect(input).toHaveFocus();

    const footer = within(dialog).getByLabelText("Keyboard shortcuts");
    expect(footer).toHaveTextContent("↑");
    expect(footer).toHaveTextContent("↓");
    expect(footer).toHaveTextContent("Navigate");
    expect(footer).toHaveTextContent("Enter");
    expect(footer).toHaveTextContent("Select");
    expect(footer).toHaveTextContent("Esc");
    expect(footer).toHaveTextContent("Close");
  });

  it("toggles theme between Light and Dark (and Dim -> Light)", async () => {
    chooseTheme("light");
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    render(<App bridgeApi={bridgeApi} />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    // Light -> Dark
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    let dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.click(within(dialog).getByRole("option", { name: /Toggle theme/i }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(localStorage.getItem(THEME_KEY)).toBe("dark");

    // Dark -> Light
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.click(within(dialog).getByRole("option", { name: /Toggle theme/i }));
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(localStorage.getItem(THEME_KEY)).toBe("light");

    // Dim -> Light
    chooseTheme("dim");
    cleanup();
    render(<App bridgeApi={bridgeApi} />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.click(within(dialog).getByRole("option", { name: /Toggle theme/i }));
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("jumps directly to Settings sections from the Settings group", async () => {
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    render(<App bridgeApi={bridgeApi} />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.click(within(dialog).getByRole("option", { name: "MCP & Agents" }));

    expect(await screen.findByRole("heading", { level: 2, name: "MCP & Agents" })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog2 = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.click(within(dialog2).getByRole("option", { name: "Appearance" }));

    expect(await screen.findByRole("heading", { level: 2, name: "Appearance" })).toBeInTheDocument();
  });

  it("lazily loads live Machines and Jobs, caps at 5 matching items, and routes local vs remote nodes", async () => {
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    const nodes = [
      makeNode("dev_local_01", "mac-studio", "ready"),
      makeNode("dev_gpu_02", "linux-rtx", "ready"),
      makeNode("dev_srv_03", "build-03", "ready"),
      makeNode("dev_srv_04", "build-04", "paused"),
      makeNode("dev_srv_05", "build-05", "ready"),
      makeNode("dev_srv_06", "build-06-extra", "offline"),
    ];
    const jobs = [
      makeJob("job_alpha_01", "running"),
      makeJob("job_alpha_02", "queued"),
      makeJob("job_alpha_03", "completed"),
      makeJob("job_alpha_04", "completed"),
      makeJob("job_alpha_05", "failed"),
      makeJob("job_zeta_06", "completed"),
    ];
    vi.mocked(bridgeApi.listFleetNodes).mockResolvedValue({ nodes });
    vi.mocked(bridgeApi.listTrackedJobs).mockResolvedValue(jobs);

    render(<App bridgeApi={bridgeApi} />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    // Open palette -> lazily loads fleet and jobs.
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });

    const machinesGroup = await within(dialog).findByRole("group", { name: "Machines" });
    const jobsGroup = await within(dialog).findByRole("group", { name: "Jobs" });
    expect(within(machinesGroup).getAllByRole("option")).toHaveLength(5);
    expect(within(jobsGroup).getAllByRole("option")).toHaveLength(5);
    expect(within(machinesGroup).queryByRole("option", { name: /build-06-extra/i })).not.toBeInTheDocument();

    // Searching finds items beyond the initial 5 cap and hides empty groups.
    const input = within(dialog).getByLabelText("Quick jump search");
    await userEvent.type(input, "build-06-extra");
    expect(within(dialog).getByRole("option", { name: /build-06-extra/i })).toBeInTheDocument();
    expect(within(dialog).queryByRole("group", { name: "Actions" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("group", { name: "Jobs" })).not.toBeInTheDocument();

    // Clicking a remote machine navigates to Fleet.
    await userEvent.click(within(dialog).getByRole("option", { name: /build-06-extra/i }));
    expect(await screen.findByRole("heading", { level: 1, name: "Fleet" })).toBeInTheDocument();

    // Re-open and click the local machine -> navigates back to This Machine.
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog2 = screen.getByRole("dialog", { name: "Quick jump palette" });
    const machinesGroup2 = await within(dialog2).findByRole("group", { name: "Machines" });
    await userEvent.click(within(machinesGroup2).getByRole("option", { name: /mac-studio/i }));
    expect(await screen.findByRole("heading", { level: 1, name: "This Machine" })).toBeInTheDocument();

    // Re-open, filter for 6th job, click it -> navigates to Jobs & Logs.
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog3 = screen.getByRole("dialog", { name: "Quick jump palette" });
    await within(dialog3).findByRole("group", { name: "Jobs" });
    await userEvent.type(within(dialog3).getByLabelText("Quick jump search"), "job_zeta_06");
    await userEvent.click(within(dialog3).getByRole("option", { name: /job_zeta_06/i }));
    expect(await screen.findByRole("heading", { level: 1, name: "Jobs & Logs" })).toBeInTheDocument();
  });

  it("supports ArrowDown/ArrowUp wrapping, scrollIntoView, and contextual Resume sharing when paused", async () => {
    const pausedDaemon = makeDaemonStatus({ sharing_enabled: false, status: "paused" });
    const bridgeApi = makeMockBridge(pausedDaemon);
    const originalDescriptor = Object.getOwnPropertyDescriptor(Element.prototype, "scrollIntoView");
    const scrollSpy = vi.fn();
    Object.defineProperty(Element.prototype, "scrollIntoView", {
      configurable: true,
      writable: true,
      value: scrollSpy,
    });

    try {
      render(<App bridgeApi={bridgeApi} />);
      await screen.findByRole("heading", { level: 1, name: "Overview" });

      fireEvent.keyDown(window, { key: "k", metaKey: true });
      const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
      const input = within(dialog).getByLabelText("Quick jump search");

      // Contextual sharing action shows Resume sharing when paused.
      expect(within(dialog).getByRole("option", { name: "Resume sharing" })).toBeInTheDocument();
      expect(within(dialog).queryByRole("option", { name: "Pause sharing" })).not.toBeInTheDocument();

      // ArrowDown moves selection to 2nd option; ArrowUp wraps back and then to last option.
      fireEvent.keyDown(dialog, { key: "ArrowDown" });
      expect(input).toHaveAttribute("aria-activedescendant", "cmdk-opt-act-run-job");
      expect(scrollSpy).toHaveBeenCalledWith({ block: "nearest" });

      fireEvent.keyDown(dialog, { key: "ArrowUp" });
      expect(input).toHaveAttribute("aria-activedescendant", "cmdk-opt-act-toggle-theme");

      fireEvent.keyDown(dialog, { key: "ArrowUp" });
      expect(input).toHaveAttribute("aria-activedescendant", "cmdk-opt-settings-about");

      // Empty search state when nothing matches.
      await userEvent.type(input, "zzzz-nonexistent-query");
      await waitFor(() => {
        expect(within(dialog).getByText("No matching views or actions")).toBeInTheDocument();
      });
      expect(input).not.toHaveAttribute("aria-activedescendant");
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(Element.prototype, "scrollIntoView", originalDescriptor);
      } else {
        delete (Element.prototype as { scrollIntoView?: unknown }).scrollIntoView;
      }
    }
  });

  it("restores focus to trigger on dismiss and does not steal focus when executing an action", async () => {
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    render(<App bridgeApi={bridgeApi} />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    const trigger = screen.getByRole("button", { name: /Quick jump/i });
    await userEvent.click(trigger);
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    expect(within(dialog).getByRole("combobox", { name: "Quick jump search" })).toHaveFocus();

    // Dismiss via Escape restores focus to the trigger button.
    fireEvent.keyDown(dialog, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Quick jump palette" })).not.toBeInTheDocument();
    expect(trigger).toHaveFocus();

    // Re-open and execute "Run encrypted job" -> opens Run encrypted job modal without stealing focus back to trigger.
    await userEvent.click(trigger);
    const dialog2 = screen.getByRole("dialog", { name: "Quick jump palette" });
    await userEvent.click(within(dialog2).getByRole("option", { name: "Run encrypted job" }));
    expect(await screen.findByRole("dialog", { name: "Run encrypted job" })).toBeInTheDocument();
    expect(trigger).not.toHaveFocus();
  });

  it("adapts items for webMode and routes local machine clicks to Fleet", async () => {
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    vi.mocked(bridgeApi.listFleetNodes).mockResolvedValue({
      nodes: [makeNode("dev_local_01", "mac-studio", "ready")],
    });

    render(<App bridgeApi={bridgeApi} runtimeMode="web" />);
    await screen.findByRole("heading", { level: 1, name: "Overview" });

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });

    expect(within(dialog).getByRole("option", { name: "Refresh session status" })).toBeInTheDocument();
    expect(within(dialog).queryByRole("option", { name: "This Machine" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("option", { name: "Run encrypted job" })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole("option", { name: /Pause sharing|Resume sharing/i })).not.toBeInTheDocument();

    const machinesGroup = await within(dialog).findByRole("group", { name: "Machines" });
    await userEvent.click(within(machinesGroup).getByRole("option", { name: /mac-studio/i }));
    expect(await screen.findByRole("heading", { level: 1, name: "Fleet" })).toBeInTheDocument();
  });

  it("resolves system theme when toggling theme from themeChoice='system'", async () => {
    const originalMatchMedia = window.matchMedia;
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query === "(prefers-color-scheme: dark)",
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));

    try {
      chooseTheme("system");
      const bridgeApi = makeMockBridge(makeDaemonStatus());
      render(<App bridgeApi={bridgeApi} />);
      await screen.findByRole("heading", { level: 1, name: "Overview" });
      expect(document.documentElement.dataset.theme).toBe("dark");

      fireEvent.keyDown(window, { key: "k", metaKey: true });
      const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
      await userEvent.click(within(dialog).getByRole("option", { name: /Toggle theme/i }));
      expect(document.documentElement.dataset.theme).toBe("light");
      expect(localStorage.getItem(THEME_KEY)).toBe("light");
    } finally {
      window.matchMedia = originalMatchMedia;
    }
  });

  it("ignores stale listFleetNodes/listTrackedJobs responses that resolve after close", async () => {
    let resolveFleet!: (value: { nodes: RegisteredNode[] }) => void;
    let resolveJobs!: (value: JobStatusResponse[]) => void;

    // Notification polling uses the same bridge methods on login and every five seconds.
    const previous = localStorage.getItem(NOTIFICATIONS_KEY);
    writeNotificationsEnabled(false);
    const bridgeApi = makeMockBridge(makeDaemonStatus());
    try {
      render(<App bridgeApi={bridgeApi} />);
    } finally {
      if (previous === null) localStorage.removeItem(NOTIFICATIONS_KEY);
      else localStorage.setItem(NOTIFICATIONS_KEY, previous);
    }
    fireEvent.click(screen.getByRole("button", { name: /This Machine/i }));
    await screen.findByRole("heading", { level: 1, name: "This Machine" });
    // The heading is also visible while the daemon and policy are still loading.
    await waitFor(() => expect(screen.queryByText("Loading machine policy…")).not.toBeInTheDocument());

    vi.mocked(bridgeApi.listFleetNodes).mockImplementationOnce(
      () => new Promise((resolve) => { resolveFleet = resolve; }),
    );
    vi.mocked(bridgeApi.listTrackedJobs).mockImplementationOnce(
      () => new Promise((resolve) => { resolveJobs = resolve; }),
    );

    // Open then immediately close before promises resolve.
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog = screen.getByRole("dialog", { name: "Quick jump palette" });
    fireEvent.keyDown(dialog, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "Quick jump palette" })).not.toBeInTheDocument();

    // Flush the stale responses while closed, before the next request can replace them.
    await act(async () => {
      resolveFleet({ nodes: [makeNode("dev_stale", "stale-node", "ready")] });
      resolveJobs([makeJob("job_stale_99", "running")]);
    });

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const dialog2 = screen.getByRole("dialog", { name: "Quick jump palette" });
    expect(bridgeApi.listFleetNodes).toHaveBeenCalledTimes(2);
    expect(bridgeApi.listTrackedJobs).toHaveBeenCalledTimes(2);
    expect(within(dialog2).queryByRole("option", { name: /stale-node/i })).not.toBeInTheDocument();
    expect(within(dialog2).queryByRole("option", { name: /job_stale_99/i })).not.toBeInTheDocument();
  });
});
