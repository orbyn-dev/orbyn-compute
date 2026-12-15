import { useEffect, useRef, useState } from "react";
import type { ComputeBridge } from "../lib/bridge";

type LimitedStatus = Awaited<ReturnType<ComputeBridge["verifyApprovalEmail"]>>;

export function ApprovalEmail({ api, deviceId }: { api: ComputeBridge; deviceId: string }) {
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
        if (request === generation.current) setLimited(status);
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

  return (
    <div className="approval-card">
      <p className="inline-note">
        Email a link to open Devices in your trusted browser, or use an eight-digit email code
        to check account status. The email code can’t approve this computer or unlock encrypted data.
      </p>
      <div className="approval-actions">
        <button type="button" className="ghost" disabled={busy || cooldown} onClick={() => void submit("link")}>Email approval link</button>
        {!limited && <button type="button" className="ghost" disabled={busy || cooldown} onClick={() => void submit("code")}>Email status code</button>}
      </div>
      {cooldown && <p className="inline-note">You can request another email in one minute.</p>}
      {sent === "link" && (
        <p role="status" className="inline-note">
          Open the email link in your trusted signup browser. Choose Approve, then Check again here.
          Compare all six digits and confirm on both screens only if they match.
        </p>
      )}
      {sent === "code" && !limited && (
        <form className="approval-actions" onSubmit={(event) => {
          event.preventDefault();
          if (/^[0-9]{8}$/.test(code)) void submit("verify");
        }}>
          <label>Eight-digit email code{" "}
            <input className="field mono" inputMode="numeric" autoComplete="one-time-code" maxLength={8}
              value={code} disabled={busy} onChange={(event) => setCode(event.target.value)} />
          </label>
          <button type="submit" className="btn" disabled={busy || !/^[0-9]{8}$/.test(code)}>Check account status</button>
        </form>
      )}
      {limited && <p role="status" className="inline-note">
        {limited.email} · Trusted devices: {limited.trusted_devices}. This computer still needs approval.
      </p>}
      {error && <p className="inline-note" role="alert">{error}</p>}
    </div>
  );
}
