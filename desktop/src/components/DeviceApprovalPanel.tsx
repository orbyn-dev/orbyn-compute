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
 * trusted device can approve pending peers or pair with other enrolled devices.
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
  const [verifiedPeers, setVerifiedPeers] = useState<number | null>(null);
  const [peers, setPeers] = useState<AccountDeviceView[] | null>(null);
  const [approval, setApproval] = useState<ApproverView | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const lastState = useRef<string | null>(null);
  const trustedCallback = useRef(onTrusted);
  useEffect(() => { trustedCallback.current = onTrusted; }, [onTrusted]);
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

  const refresh = useCallback(async () => {
    const seq = ++refreshSeqRef.current;
    setError(null);
    try {
      const next = await bridgeApi.getDeviceApprovalStatus();
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      if ((next.state !== "pending" && next.state !== "trusted") ||
          (next.phase === "trusted" && next.state !== "trusted")) {
        throw new Error("Access removed or unknown. Sign in again.");
      }
      const enrolled = lastState.current === "pending" && next.state === "trusted";
      lastState.current = next.state;
      setStatus(next);
      if (enrolled) await trustedCallback.current?.();
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      if (next.phase === "trusted") {
        const list = await bridgeApi.listAccountDevices();
        if (!mountedRef.current || seq !== refreshSeqRef.current) return;
        if (!list.this_device_trusted) throw new Error("Device access changed. Check again.");
        setVerifiedPeers(list.devices.filter((d) => !d.current && d.verified && d.state === "trusted").length);
        const eligible = list.devices.filter((d) =>
          next.actions?.signed_pairing === true &&
          !d.current && !d.verified && d.can_approve && (d.state === "pending" || d.state === "trusted"),
        );
        setPeers(eligible);
        setApproval((active) => eligible.some((d) => d.id === active?.device_id) ? active : null);
      } else {
        setPeers(null);
        setApproval(null);
      }
    } catch (err) {
      if (!mountedRef.current || seq !== refreshSeqRef.current) return;
      setPeers(null);
      setApproval(null);
      setStatus(null);
      setNote(null);
      setError(message(err));
    }
  }, [bridgeApi]);

  useEffect(() => {
    const resume = () => {
      if (document.visibilityState !== "hidden") void refresh();
    };
    void refresh();
    window.addEventListener("focus", resume);
    window.addEventListener("online", resume);
    document.addEventListener("visibilitychange", resume);
    return () => {
      window.removeEventListener("focus", resume);
      window.removeEventListener("online", resume);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [refresh]);

  // While the new device joins, check the approval this device started.
  useEffect(() => {
    if (!approval || approval.phase !== "waiting") return;
    let cancelled = false;
    const timer = window.setInterval(() => {
      if (pollingRef.current) return;
      pollingRef.current = true;
      void bridgeApi
        .pollDeviceApproval(approval.device_id)
        .then((next) => { if (!cancelled) setApproval(next); })
        .catch((err) => {
          if (cancelled) return;
          setApproval(null);
          setError(message(err));
        })
        .finally(() => {
          pollingRef.current = false;
        });
    }, APPROVER_POLL_MS);
    return () => { cancelled = true; window.clearInterval(timer); };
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
    return error ? (
      <div className="card approval-card">
        {errorLine}
        <button type="button" className="ghost" onClick={() => void refresh()}>Check again</button>
      </div>
    ) : null;
  }

  const allowCode = status.actions?.email_code === true;
  const allowLink = status.actions?.email_link === true;
  const pairing = status.actions?.signed_pairing === true;
  if (status.phase !== "trusted") {
    const enrolled = status.state === "trusted";
    const code = pairing ? spacedCode(status.sas) : "";
    const detail =
      status.phase === "confirm"
        ? "Your trusted device confirmed this code."
        : status.phase === "compare"
          ? "Check it matches your trusted device."
          : enrolled ? "Signed in. Waiting for the other device."
          : allowCode && pairing ? "Approve this computer with an email code or a trusted device."
          : allowCode || allowLink || pairing ? "Choose an available approval method."
          : "No supported approval method. Check your Engine version and try again.";
    return (
      <>
        <div className="bh">
          <b>{enrolled ? "Connect encrypted data" : "Waiting for approval"}</b>
          <span>{detail}</span>
        </div>
        <div className="card approval-card" aria-label="Device approval">
          <div className="pair-code-head">
            {code ? (
              <code className="mono pair-code-value" aria-label="Approval code">
                {code}
              </code>
            ) : (
              <span className="pillx amber">{enrolled ? "Pairing" : "Pending"}</span>
            )}
            {pairing && status.phase === "confirm" && status.sas && (
              <>
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      await bridgeApi.acceptDeviceApproval(status.sas ?? "");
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
              {!enrolled && allowCode && <p className="inline-note">
                Enter an 8-digit email code here, then check device status.
              </p>}
              {pairing && <p className="inline-note">
                Use another trusted device (Settings → Account or{" "}
                <code className="mono">orbyn-compute devices approve {status.device_id}</code>) to
                confirm a 6-digit pairing code when sharing encrypted account keys.
              </p>}
            </>
          ) : (
            <p className="inline-note">
              Compare all six digits on both screens. Only if they match, confirm on the trusted device
              (They match in Orbyn Account), then select Check again and Codes match here.
            </p>
          )}
          {status.phase === "no_request" && status.state === "pending" && (allowCode || allowLink) && (
            <ApprovalEmail
              key={status.device_id}
              allowCode={allowCode}
              allowLink={allowLink}
              api={bridgeApi}
              deviceId={status.device_id}
              onApproved={refresh}
            />
          )}
          {errorLine}
        </div>
      </>
    );
  }

  const devices = peers ?? [];
  return (
    <>
      <div className="bh">
        <b>Device connections</b>
        {pairing && <span>Compare the 6-digit code on both screens</span>}
      </div>
      <div className="card approval-card" aria-label="Device connections">
        <p className="inline-note">{pairing
          ? "Signed in. Pair a device to share encrypted data. Pairing alone does not confirm key receipt or grant worker access."
          : "Signed in. This Engine has not offered signed pairing. Check the server version and retry."}</p>
        {import.meta.env.VITE_COMPUTE_KEY_STATUS === "true" && verifiedPeers !== null && (
          <p className="inline-note">Verified peers: {verifiedPeers}. Encrypted object access is unconfirmed. Compute checks keys during submission.</p>
        )}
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
                            setNote(`Signed. Confirm the code on ${device.name}.`);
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
                        {device.state === "trusted" ? "Connect encrypted data" : "Approve"}
                      </button>
                      {device.state === "pending" && <button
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
                      </button>}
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
