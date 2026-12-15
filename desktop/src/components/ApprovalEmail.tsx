import { useEffect, useRef, useState } from "react";
import type { ComputeBridge } from "../lib/bridge";

type LimitedStatus = Awaited<ReturnType<ComputeBridge["verifyApprovalEmail"]>>;

export function ApprovalEmail({
  api,
  deviceId,
  allowCode,
  allowLink,
  onApproved,
}: {
  api: ComputeBridge;
  deviceId: string;
  allowCode: boolean;
  allowLink: boolean;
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
            setError("Couldn’t refresh device status. Select Check again.");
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
        ? "Couldn’t verify the code. Select Check again before retrying."
        : "Couldn’t send the email. Try again later.");
    } finally {
      if (request === generation.current) {
        setCode("");
        setBusy(false);
      }
    }
  }

  return (
    <div className="approval-card">
      {allowLink && <p className="inline-note">
        An email link opens Devices in a trusted browser. The link itself does not approve this computer.
      </p>}
      <div className="approval-actions">
        {allowLink && <button type="button" className="ghost" disabled={busy || cooldown} onClick={() => void submit("link")}>Email approval link</button>}
        {allowCode && <button type="button" className="ghost" disabled={busy || cooldown} onClick={() => void submit("code")}>Email an 8-digit code</button>}
      </div>
      {cooldown && <p className="inline-note">You can request another email in one minute.</p>}
      {allowLink && sent === "link" && (
        <p role="status" className="inline-note">
          Open the email link in a trusted browser. Choose Approve, then Check again here.
          The link alone does not grant access.
        </p>
      )}
      {allowCode && sent === "code" && (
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
          {limited.email} · Trusted devices: {limited.trusted_devices}. Waiting for device approval…
        </p>
      )}
      {error && <p className="inline-note" role="alert">{error}</p>}
    </div>
  );
}
