import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { APPROVER_POLL_MS, DeviceApprovalPanel, spacedCode } from "../components/DeviceApprovalPanel";
import type { DeviceStatusView } from "../lib/types";
import { SettingsView } from "../views/SettingsView";
import { makeDaemonStatus, makeMockBridge } from "./fixtures";

function pendingStatus(overrides: Partial<DeviceStatusView> = {}): DeviceStatusView {
  return {
    device_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    device_name: "build-box",
    state: "pending",
    phase: "no_request",
    sas: null,
    approver_id: null,
    expires_at: null,
    ...overrides,
  };
}

const pendingDevice = {
  id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
  name: "linux-gpu-box",
  platform: "linux",
  app: "compute",
  state: "pending",
  verified: false,
  can_approve: true,
  current: false,
  created_at: "2026-12-06T18:30:00Z",
};

afterEach(() => {
  vi.useRealTimers();
});

describe("DeviceApprovalPanel", () => {
  it("formats codes for reading aloud", () => {
    expect(spacedCode("482913")).toBe("482 913");
    expect(spacedCode(null)).toBe("");
  });

  it("shows the waiting banner on a new device and checks again", async () => {
    const api = makeMockBridge();
    vi.mocked(api.getDeviceApprovalStatus).mockResolvedValue(pendingStatus());
    render(<DeviceApprovalPanel bridgeApi={api} />);

    expect(await screen.findByText("Waiting for approval")).toBeInTheDocument();
    expect(screen.getByText("Pending")).toBeInTheDocument();
    expect(screen.getByText(/Orbyn Account in the browser profile you used to sign up/)).toHaveTextContent("Devices → Approve");
    expect(screen.getByText(/If that profile is unavailable/)).toHaveTextContent("Settings → Account");
    expect(screen.getByText(/orbyn-compute devices approve dddddddd/)).toBeInTheDocument();
    expect(screen.queryByLabelText("Approval code")).not.toBeInTheDocument();
    expect(api.listAccountDevices).not.toHaveBeenCalled();

    vi.mocked(api.getDeviceApprovalStatus).mockResolvedValue(
      pendingStatus({ phase: "compare", sas: "053631" }),
    );
    await userEvent.click(screen.getByRole("button", { name: /Check again/ }));
    expect(await screen.findByLabelText("Approval code")).toHaveTextContent("053 631");
    expect(screen.getByText(/Compare all six digits/)).toHaveTextContent("They match");
    expect(screen.getByText("Check it matches your trusted device.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Codes match" })).not.toBeInTheDocument();
    expect(api.getDeviceApprovalStatus).toHaveBeenCalledTimes(2);
  });

  it("finishes on the new device once the trusted device confirmed", async () => {
    const api = makeMockBridge();
    const onTrusted = vi.fn(async () => undefined);
    vi.mocked(api.getDeviceApprovalStatus).mockResolvedValueOnce(
      pendingStatus({ phase: "confirm", sas: "053631" }),
    );
    render(<DeviceApprovalPanel bridgeApi={api} onTrusted={onTrusted} />);

    await userEvent.click(await screen.findByRole("button", { name: /Codes match/ }));
    expect(api.acceptDeviceApproval).toHaveBeenCalledTimes(1);
    expect(onTrusted).toHaveBeenCalled();
    expect(await screen.findByText("Pending Devices")).toBeInTheDocument();
  });

  it("cancels on the new device when the codes differ", async () => {
    const api = makeMockBridge();
    vi.mocked(api.getDeviceApprovalStatus).mockResolvedValueOnce(
      pendingStatus({ phase: "confirm", sas: "053631" }),
    );
    render(<DeviceApprovalPanel bridgeApi={api} />);
    await userEvent.click(await screen.findByRole("button", { name: /Don't match/ }));
    expect(api.rejectDeviceApproval).toHaveBeenCalledTimes(1);
    expect(api.acceptDeviceApproval).not.toHaveBeenCalled();
  });

  it("shows a short empty state with one action on a trusted device", async () => {
    const api = makeMockBridge();
    render(<DeviceApprovalPanel bridgeApi={api} />);
    expect(await screen.findByText("No devices waiting")).toBeInTheDocument();
    const card = screen.getByLabelText("Pending devices");
    expect(within(card).getAllByRole("button")).toHaveLength(1);
  });

  it("approves a pending device after the codes match", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = makeMockBridge();
    vi.mocked(api.listAccountDevices).mockResolvedValue({
      this_device_trusted: true,
      devices: [pendingDevice],
    });
    render(<DeviceApprovalPanel bridgeApi={api} />);
    const row = await screen.findByLabelText("Device linux-gpu-box");
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });

    await user.click(within(row).getByRole("button", { name: "Approve" }));
    expect(api.startDeviceApproval).toHaveBeenCalledWith(pendingDevice.id);
    expect(await within(row).findByText(/Open Settings on linux-gpu-box/)).toBeInTheDocument();

    await act(async () => {
      vi.advanceTimersByTime(APPROVER_POLL_MS + 10);
    });
    expect(api.pollDeviceApproval).toHaveBeenCalledWith(pendingDevice.id);
    expect(await within(row).findByLabelText("Approval code")).toHaveTextContent("482 913");
    expect(screen.getByText("7B14-2AF4-2DAF-FECE")).toBeInTheDocument();

    vi.mocked(api.listAccountDevices).mockResolvedValue({
      this_device_trusted: true,
      devices: [],
    });
    await user.click(within(row).getByRole("button", { name: "Codes match" }));
    expect(api.confirmDeviceApproval).toHaveBeenCalledWith(pendingDevice.id);
    const statusNote = await screen.findByRole("status");
    expect(statusNote).toHaveTextContent(/Approved. Confirm the code on linux-gpu-box/);
  });

  it("uses wrapping approval layout classes and non-settings-card padding", async () => {
    const api = makeMockBridge();
    vi.mocked(api.listAccountDevices).mockResolvedValue({
      this_device_trusted: true,
      devices: [pendingDevice],
    });
    render(<DeviceApprovalPanel bridgeApi={api} />);
    const card = await screen.findByLabelText("Pending devices");
    expect(card).toHaveClass("card", "approval-card");
    expect(card).not.toHaveClass("settings-card");

    const row = screen.getByLabelText("Device linux-gpu-box");
    expect(row).toHaveClass("approval-row");
    const approveBtn = within(row).getByRole("button", { name: "Approve" });
    expect(approveBtn.parentElement).toHaveClass("approval-actions");
    expect(approveBtn.parentElement?.tagName).toBe("DIV");
  });

  it("cancels an approval when the codes differ and denies a device", async () => {
    const api = makeMockBridge();
    vi.mocked(api.listAccountDevices).mockResolvedValue({
      this_device_trusted: true,
      devices: [pendingDevice],
    });
    vi.mocked(api.startDeviceApproval).mockResolvedValueOnce({
      device_id: pendingDevice.id,
      device_name: "linux-gpu-box",
      approval_id: "appr_01",
      phase: "compare",
      sas: "482913",
      fingerprint: "7B14-2AF4-2DAF-FECE",
      expires_at: null,
    });
    render(<DeviceApprovalPanel bridgeApi={api} />);
    const row = await screen.findByLabelText("Device linux-gpu-box");
    await userEvent.click(within(row).getByRole("button", { name: "Approve" }));
    await userEvent.click(await within(row).findByRole("button", { name: "Don't match" }));
    expect(api.cancelDeviceApproval).toHaveBeenCalledWith(pendingDevice.id);
    expect(api.confirmDeviceApproval).not.toHaveBeenCalled();

    await userEvent.click(within(row).getByRole("button", { name: "Deny" }));
    expect(api.denyDevice).toHaveBeenCalledWith(pendingDevice.id);
    await waitFor(() => expect(screen.getByText("Denied linux-gpu-box.")).toBeInTheDocument());
  });

  it("shows engine errors without losing the list", async () => {
    const api = makeMockBridge();
    vi.mocked(api.listAccountDevices).mockResolvedValue({
      this_device_trusted: true,
      devices: [pendingDevice],
    });
    vi.mocked(api.denyDevice).mockRejectedValueOnce(
      new Error("sign in again within ten minutes to deny a device"),
    );
    render(<DeviceApprovalPanel bridgeApi={api} />);
    const row = await screen.findByLabelText("Device linux-gpu-box");
    await userEvent.click(within(row).getByRole("button", { name: "Deny" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/sign in again/);
    expect(screen.getByLabelText("Device linux-gpu-box")).toBeInTheDocument();
  });
});

describe("SettingsView device approval", () => {
  const props = {
    themeChoice: "system" as const,
    darkTheme: "dark" as const,
    onThemeChange: vi.fn(),
    onDarkThemeChange: vi.fn(),
    onRefreshDaemon: vi.fn(async () => undefined),
  };

  it("shows the panel on the desktop when signed in", async () => {
    const api = makeMockBridge();
    render(<SettingsView {...props} daemon={makeDaemonStatus()} bridgeApi={api} />);
    expect(await screen.findByText("Pending Devices")).toBeInTheDocument();
  });

  it("hides approval in the web dashboard, which can't sign", async () => {
    const api = makeMockBridge();
    render(
      <SettingsView
        {...props}
        daemon={makeDaemonStatus()}
        bridgeApi={api}
        runtimeMode="web"
      />,
    );
    expect(screen.getByText("Approve new devices in the desktop app or CLI.")).toBeInTheDocument();
    expect(screen.queryByText("Pending Devices")).not.toBeInTheDocument();
    expect(api.getDeviceApprovalStatus).not.toHaveBeenCalled();
  });
});
