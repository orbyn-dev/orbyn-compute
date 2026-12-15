import { useEffect, useRef, useState } from "react";
import type { ComputeBridge } from "../lib/bridge";

type LimitedStatus = Awaited<ReturnType<ComputeBridge["verifyApprovalEmail"]>>;

export function ApprovalEmail({
  api,
  deviceId,
  onApproved,
}: {
  api: ComputeBridge;
  deviceId: string;
  onApproved?: () => Promise<void> | void;
}) {
  const [sent, setSent] = useState<"link" | "code" | null>(null);
  const [code, setCode] = useState("");
  const [limited, setLimited] = useState<LimitedStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [cooldown, setCooldown] = useState(false);
  const [error, setError] = useState("");
  const generation = useRef(0);

  useEffect(() => () => { generation.current += 1; }, []);
  useEffect(() => {
    if (!cooldown) return;
    const timeout = window.setTimeout(() => setCooldown(false), 60_000);
    return () => window.clearTimeout(timeout);
  }, [cooldown]);

  async function submit(action: "link" | "code" | "verify") {
    if (busy || (action !== "verify" && cooldown)) return;
    const request = ++generation.current;
    setError("");
    setBusy(true);
    try {
      if (action === "verify") {
        const status = await api.verifyApprovalEmail(deviceId, code);
        if (request !== generation.current) return;
        setLimited(status);
        try {
          await onApproved?.();
        } catch {
          if (request === generation.current) {
            setError("Approved, but couldn’t refresh device status. Select Check again.");
          }
        }
      } else {
        await api.requestApprovalEmail(deviceId, action);
        if (request === generation.current) {
          setCooldown(true);
          setSent(action);
        }
      }
    } catch {
      if (request === generation.current) setError(action === "verify"
        ? "Couldn’t verify the code. Try again."
        : "Couldn’t send the email. Try again later.");
    } finally {
      if (request === generation.current) {
        setCode("");
        setBusy(false);
      }
    }
  }

  const approved = limited?.state === "trusted" && !error;

  return (
    <div className="approval-card">
      <p className="inline-note">
        Select Email an 8-digit code and enter it here to approve this computer right away, or email
        an approval link. Optional 6-digit pairing from another trusted device remains available if
        sharing encrypted account keys.
      </p>
      <div className="approval-actions">
        <button type="button" className="ghost" disabled={busy || cooldown} onClick={() => void submit("link")}>Email approval link</button>
        {!approved && <button type="button" className="ghost" disabled={busy || cooldown} onClick={() => void submit("code")}>Email an 8-digit code</button>}
      </div>
      {cooldown && <p className="inline-note">You can request another email in one minute.</p>}
      {sent === "link" && (
        <p role="status" className="inline-note">
          Open the email link in a trusted browser. Choose Approve, then Check again here.
          Compare all six digits and confirm on both screens only if they match.
        </p>
      )}
      {sent === "code" && !approved && (
        <form className="approval-actions" onSubmit={(event) => {
          event.preventDefault();
          if (/^[0-9]{8}$/.test(code)) void submit("verify");
        }}>
          <label>Eight-digit email code{" "}
            <input className="field mono" inputMode="numeric" autoComplete="one-time-code" maxLength={8}
              value={code} disabled={busy} onChange={(event) => setCode(event.target.value)} />
          </label>
          <button type="submit" className="btn" disabled={busy || !/^[0-9]{8}$/.test(code)}>Approve this computer</button>
        </form>
      )}
      {limited && !error && (
        <p role="status" className="inline-note">
          {limited.state === "trusted"
            ? `Approved for ${limited.email}. Updating device status…`
            : `${limited.email} · Trusted devices: ${limited.trusted_devices}. Waiting for device approval…`}
        </p>
      )}
      {error && <p className="inline-note" role="alert">{error}</p>}
    </div>
  );
}
