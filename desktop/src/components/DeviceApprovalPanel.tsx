import { useCallback, useEffect, useRef, useState } from "react";
import type { ComputeBridge } from "../lib/bridge";
import type { AccountDeviceView, ApproverView, DeviceStatusView } from "../lib/types";
import { ApprovalEmail } from "./ApprovalEmail";
import { Icon } from "./Icon";

/** How often an approval this device started is checked while the new device joins. */
export const APPROVER_POLL_MS = 2000;

/** Shows a 6-digit code as `482 913` so it reads aloud easily. */
export function spacedCode(code: string | null | undefined): string {
  if (!code) return "";
  return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Settings → Account device approval. A pending device shows its approval banner and code; a
 * trusted device lists pending devices and approves or denies them after comparing codes.
 * Desktop only: the web session has no device keys to verify or sign with.
 */
export function DeviceApprovalPanel({
  bridgeApi,
  onTrusted,
}: {
  bridgeApi: ComputeBridge;
  onTrusted?: () => Promise<void> | void;
}) {
  const [status, setStatus] = useState<DeviceStatusView | null>(null);
  const [pending, setPending] = useState<AccountDeviceView[] | null>(null);
  const [approval, setApproval] = useState<ApproverView | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const pollingRef = useRef(false);
  const mountedRef = useRef(true);
  const refreshSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      refreshSeqRef.current += 1;
    };
  }, []);

  const refresh = useCallback(async (throwOnError = false) => {
    const seq = ++refreshSeqRef.current;
    setError(null);
    try {
      const next = await bridgeApi.getDeviceApprovalStatus();
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      setStatus(next);
      if (next.phase === "trusted") {
        const list = await bridgeApi.listAccountDevices();
        if (!mountedRef.current || seq !== refreshSeqRef.current) return;
        setPending(list.devices.filter((d) => d.state === "pending" && d.can_approve));
      } else {
        setPending(null);
      }
    } catch (err) {
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      setError(message(err));
      if (throwOnError) throw err;
    }
  }, [bridgeApi]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // While the new device joins, check the approval this device started.
  useEffect(() => {
    if (!approval || approval.phase !== "waiting") return;
    const timer = window.setInterval(() => {
      if (pollingRef.current) return;
      pollingRef.current = true;
      void bridgeApi
        .pollDeviceApproval(approval.device_id)
        .then((next) => setApproval(next))
        .catch((err) => {
          setApproval(null);
          setError(message(err));
        })
        .finally(() => {
          pollingRef.current = false;
        });
    }, APPROVER_POLL_MS);
    return () => window.clearInterval(timer);
  }, [approval, bridgeApi]);

  const run = async (action: () => Promise<void>) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      await action();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };

  const errorLine = error && (
    <p className="inline-note" role="alert" style={{ color: "var(--red)" }}>
      {error}
    </p>
  );

  if (!status) {
    return errorLine || null;
  }

  if (status.phase !== "trusted") {
    const code = spacedCode(status.sas);
    const detail =
      status.phase === "confirm"
        ? "Your trusted device confirmed this code."
        : status.phase === "compare"
          ? "Check it matches your trusted device."
          : "Approve this computer with an email code or a trusted device.";
    return (
      <>
        <div className="bh">
          <b>Waiting for approval</b>
          <span>{detail}</span>
        </div>
        <div className="card approval-card" aria-label="Device approval">
          <div className="pair-code-head">
            {code ? (
              <code className="mono pair-code-value" aria-label="Approval code">
                {code}
              </code>
            ) : (
              <span className="pillx amber">Pending</span>
            )}
            {status.phase === "confirm" && (
              <>
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      const next = await bridgeApi.acceptDeviceApproval();
                      setStatus(next);
                      await onTrusted?.();
                      await refresh();
                    })
                  }
                >
                  <Icon name="check2" small />
                  Codes match
                </button>
                <button
                  type="button"
                  className="ghost"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      await bridgeApi.rejectDeviceApproval();
                      await refresh();
                    })
                  }
                >
                  Don&apos;t match
                </button>
              </>
            )}
            <button
              type="button"
              className="ghost"
              disabled={busy}
              onClick={() => void run(() => refresh())}
            >
              <Icon name="refresh" small />
              Check again
            </button>
          </div>
          {!code ? (
            <>
              <p className="inline-note">
                Approve this computer right away using the 8-digit email code below.
              </p>
              <p className="inline-note">
                Or use another trusted device (Settings → Account or{" "}
                <code className="mono">orbyn-compute devices approve {status.device_id}</code>) to
                confirm a 6-digit pairing code when sharing encrypted account keys.
              </p>
            </>
          ) : (
            <p className="inline-note">
              Compare all six digits on both screens. Only if they match, confirm on the trusted device
              (They match in Orbyn Account), then select Check again and Codes match here.
            </p>
          )}
          {status.phase === "no_request" && status.state === "pending" && (
            <ApprovalEmail
              key={status.device_id}
              api={bridgeApi}
              deviceId={status.device_id}
              onApproved={async () => {
                await onTrusted?.();
                if (!mountedRef.current) return;
                await refresh(true);
              }}
            />
          )}
          {errorLine}
        </div>
      </>
    );
  }

  const devices = pending ?? [];
  return (
    <>
      <div className="bh">
        <b>Pending Devices</b>
        <span>Compare the 6-digit code on both screens</span>
      </div>
      <div className="card approval-card" aria-label="Pending devices">
        {devices.length === 0 ? (
          <div className="pair-code-head">
            <span className="t3">No devices waiting</span>
            <button
              type="button"
              className="ghost"
              disabled={busy}
              onClick={() => void run(() => refresh())}
            >
              <Icon name="refresh" small />
              Check again
            </button>
          </div>
        ) : (
          devices.map((device) => {
            const active = approval?.device_id === device.id ? approval : null;
            return (
              <div
                key={device.id}
                className="kv settings-row approval-row"
                aria-label={`Device ${device.name}`}
              >
                <span>
                  {device.name}{" "}
                  <span className="t3 mono">{device.platform}</span>
                </span>
                <div className="approval-actions">
                  {active?.phase === "compare" ? (
                    <>
                      <code className="mono pair-code-value" aria-label="Approval code">
                        {spacedCode(active.sas)}
                      </code>
                      <button
                        type="button"
                        className="btn"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            await bridgeApi.confirmDeviceApproval(device.id);
                            setApproval(null);
                            setNote(`Approved. Confirm the code on ${device.name}.`);
                            await refresh();
                          })
                        }
                      >
                        Codes match
                      </button>
                      <button
                        type="button"
                        className="ghost"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            await bridgeApi.cancelDeviceApproval(device.id);
                            setApproval(null);
                          })
                        }
                      >
                        Don&apos;t match
                      </button>
                    </>
                  ) : active ? (
                    <>
                      <span className="t3">Open Settings on {device.name}…</span>
                      <button
                        type="button"
                        className="ghost"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            await bridgeApi.cancelDeviceApproval(device.id);
                            setApproval(null);
                          })
                        }
                      >
                        Cancel
                      </button>
                    </>
                  ) : (
                    <>
                      <button
                        type="button"
                        className="btn"
                        disabled={busy || approval !== null}
                        onClick={() =>
                          void run(async () => {
                            setApproval(await bridgeApi.startDeviceApproval(device.id));
                          })
                        }
                      >
                        Approve
                      </button>
                      <button
                        type="button"
                        className="ghost"
                        disabled={busy || approval !== null}
                        onClick={() =>
                          void run(async () => {
                            await bridgeApi.denyDevice(device.id);
                            setNote(`Denied ${device.name}.`);
                            await refresh();
                          })
                        }
                      >
                        Deny
                      </button>
                    </>
                  )}
                </div>
              </div>
            );
          })
        )}
        {approval?.phase === "compare" && approval.fingerprint && (
          <p className="inline-note">
            Key fingerprint <code className="mono">{approval.fingerprint}</code>
          </p>
        )}
        {note && (
          <p className="inline-note" role="status">
            {note}
          </p>
        )}
        {errorLine}
      </div>
    </>
  );
}
