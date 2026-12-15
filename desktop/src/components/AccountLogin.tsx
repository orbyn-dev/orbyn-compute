import { useState } from "react";
import { loginUrl, webEnvironment } from "../lib/webLogin";

export function AccountLogin() {
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState(false);
  if (!webEnvironment(window.location.origin)) return null;
  async function signIn() {
    setBusy(true);
    try {
      const url = await loginUrl(window.location.origin, window.sessionStorage);
      window.location.assign(url);
    } catch {
      setBusy(false);
      setProblem(true);
    }
  }
  return (
    <>
      <button type="button" className="btn" disabled={busy} onClick={() => void signIn()}>
        {busy ? "Opening Account…" : "Sign in with Orbyn"}
      </button>
      <p className="inline-note">Read-only access for 15 minutes. Sign in again after a reload.</p>
      {problem && <p role="alert">Unable to start sign-in. Allow temporary tab storage and try again.</p>}
    </>
  );
}
