import { AccountLogin } from "../components/AccountLogin";
import { webEnvironment } from "../lib/webLogin";
import { useCallback, useEffect, useRef, useState } from "react";
import { DeviceApprovalPanel } from "../components/DeviceApprovalPanel";
import { Icon } from "../components/Icon";
import { Toggle } from "../components/Toggle";
import {
  bridge,
  getRuntimeMode,
  isDemoPreview,
  isTauriRuntime,
  type ComputeBridge,
} from "../lib/bridge";
import { CHOICES, type DarkTheme, type ThemeChoice } from "../lib/theme";
import type {
  CreatePairingCodeResponse,
  DaemonStatusView,
  McpClientStatus,
  McpConfigSnippet,
  RuntimeMode,
} from "../lib/types";
import { defaultWebHubUrl } from "../lib/webBridge";

export type SettingsSection = "account" | "appearance" | "mcp" | "about";

const SETTINGS_SECTIONS: ReadonlyArray<{ id: SettingsSection; label: string }> = [
  { id: "account", label: "Account" },
  { id: "appearance", label: "Appearance" },
  { id: "mcp", label: "MCP & Agents" },
  { id: "about", label: "About" },
];

const CHOICE_LABELS: Record<ThemeChoice, string> = {
  system: "System",
  light: "Light",
  dark: "Dark",
  dim: "Dim",
};

export function SettingsView({
  daemon,
  themeChoice,
  darkTheme,
  onThemeChange,
  onDarkThemeChange,
  onRefreshDaemon,
  notificationsEnabled = true,
  onNotificationsChange,
  initialSection = "account",
  sectionNonce = 0,
  runtimeMode,
  bridgeApi = bridge,
}: {
  daemon: DaemonStatusView | null;
  themeChoice: ThemeChoice;
  darkTheme: DarkTheme;
  onThemeChange: (choice: ThemeChoice) => void;
  onDarkThemeChange: (dark: DarkTheme) => void;
  onRefreshDaemon: () => Promise<void>;
  notificationsEnabled?: boolean;
  onNotificationsChange?: (enabled: boolean) => void;
  initialSection?: SettingsSection;
  sectionNonce?: number;
  runtimeMode?: RuntimeMode;
  bridgeApi?: ComputeBridge;
}) {
  const effectiveMode: RuntimeMode =
    runtimeMode ?? (bridgeApi === bridge ? getRuntimeMode() : "desktop");
  const webMode = effectiveMode === "web";
  const [section, setSection] = useState<SettingsSection>(initialSection);
  const [find, setFind] = useState("");
  const [mcpConfig, setMcpConfig] = useState<McpConfigSnippet | null>(null);
  const [mcpClients, setMcpClients] = useState<McpClientStatus[] | null>(null);
  const [mcpLoading, setMcpLoading] = useState(false);
  const [mcpError, setMcpError] = useState<string | null>(null);
  const [mcpBusyId, setMcpBusyId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copiedPairCmd, setCopiedPairCmd] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [authMode, setAuthMode] = useState<"signin" | "signup">("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [inviteCode, setInviteCode] = useState("");
  const [engineUrl, setEngineUrl] = useState("https://api.orbyn.dev");
  const [hubUrl, setHubUrl] = useState(() =>
    webMode ? defaultWebHubUrl() : "https://compute.orbyn.dev",
  );
  const [webToken, setWebToken] = useState("");
  const [deviceName, setDeviceName] = useState("");
  const [pendingVerifyEmail, setPendingVerifyEmail] = useState<string | null>(null);
  const [verifyCode, setVerifyCode] = useState("");

  const [pairingSuggestedName, setPairingSuggestedName] = useState("");
  const [pairingBusy, setPairingBusy] = useState(false);
  const [pairing, setPairing] = useState<CreatePairingCodeResponse | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const authLockRef = useRef(false);
  const pairingLockRef = useRef(false);
  const pairingSeqRef = useRef(0);
  const mcpWriteLockRef = useRef(false);
  const mcpLoadSeqRef = useRef(0);
  const copyMcpTimerRef = useRef<number | null>(null);
  const copyPairTimerRef = useRef<number | null>(null);

  const canWriteLocal = bridgeApi !== bridge || isTauriRuntime() || isDemoPreview();
  const canManageSession = webMode || canWriteLocal;

  useEffect(() => {
    if (sectionNonce > 0) {
      setSection(initialSection);
      setError(null);
      setNotice(null);
    }
  }, [initialSection, sectionNonce]);

  const loadMcpClients = useCallback(async () => {
    const seq = ++mcpLoadSeqRef.current;
    setMcpLoading(true);
    setMcpError(null);
    try {
      const clients = await bridgeApi.listMcpClients();
      if (mcpLoadSeqRef.current === seq) {
        setMcpClients(clients);
      }
    } catch (err) {
      if (mcpLoadSeqRef.current === seq) {
        setMcpError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (mcpLoadSeqRef.current === seq) {
        setMcpLoading(false);
      }
    }
  }, [bridgeApi]);

  useEffect(() => {
    if (section !== "mcp") return;
    let active = true;
    if (!mcpConfig) {
      void bridgeApi
        .getMcpConfig()
        .then((snippet) => {
          if (active) setMcpConfig(snippet);
        })
        .catch((err) => {
          if (active) setError(err instanceof Error ? err.message : String(err));
        });
    }
    if (mcpClients === null && !mcpLoading && !mcpError && !webMode) {
      void loadMcpClients();
    }
    return () => {
      active = false;
    };
  }, [bridgeApi, loadMcpClients, mcpClients, mcpConfig, mcpError, mcpLoading, section, webMode]);

  useEffect(() => {
    if (!pairing) return;
    setNowMs(Date.now());
    if (Date.now() >= pairing.expires_at_unix_ms) {
      return;
    }
    const timer = window.setInterval(() => {
      const nextNow = Date.now();
      setNowMs(nextNow);
      if (nextNow >= pairing.expires_at_unix_ms) {
        window.clearInterval(timer);
      }
    }, 1000);
    return () => {
      window.clearInterval(timer);
    };
  }, [pairing]);

  useEffect(() => {
    return () => {
      if (copyMcpTimerRef.current !== null) {
        window.clearTimeout(copyMcpTimerRef.current);
      }
      if (copyPairTimerRef.current !== null) {
        window.clearTimeout(copyPairTimerRef.current);
      }
    };
  }, []);

  const selectSection = (next: SettingsSection) => {
    if (next !== "account") {
      setPassword("");
      setInviteCode("");
      setVerifyCode("");
      setWebToken("");
    }
    setSection(next);
    setError(null);
    setNotice(null);
  };

  const switchAuthMode = (next: "signin" | "signup") => {
    setAuthMode(next);
    setPassword("");
    setInviteCode("");
    setError(null);
    setNotice(null);
  };

  const handleCopyMcp = async () => {
    if (!mcpConfig) return;
    try {
      await navigator.clipboard.writeText(mcpConfig.json);
      setCopied(true);
      if (copyMcpTimerRef.current !== null) {
        window.clearTimeout(copyMcpTimerRef.current);
      }
      copyMcpTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        copyMcpTimerRef.current = null;
      }, 1800);
    } catch {
      setError("Clipboard permission unavailable in this environment.");
    }
  };

  const handleCopyPairingCommand = async () => {
    if (!pairing) return;
    try {
      await navigator.clipboard.writeText(pairing.cli_command);
      setCopiedPairCmd(true);
      if (copyPairTimerRef.current !== null) {
        window.clearTimeout(copyPairTimerRef.current);
      }
      copyPairTimerRef.current = window.setTimeout(() => {
        setCopiedPairCmd(false);
        copyPairTimerRef.current = null;
      }, 1800);
    } catch {
      setError("Clipboard permission unavailable in this environment.");
    }
  };

  const handleSignIn = async (event: React.FormEvent) => {
    event.preventDefault();
    if (authLockRef.current) return;
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const summary = await bridgeApi.signInAccount({
        email: email.trim(),
        password,
        engine_url: engineUrl.trim(),
        hub_url: hubUrl.trim(),
        device_name: deviceName.trim() || undefined,
      });
      setPassword("");
      setPendingVerifyEmail(null);
      setVerifyCode("");
      await onRefreshDaemon();
      setNotice(`Signed in as ${summary.email} (${summary.device_name}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleSignUp = async (event: React.FormEvent) => {
    event.preventDefault();
    if (authLockRef.current) return;
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const summary = await bridgeApi.signUpAccount({
        email: email.trim(),
        password,
        engine_url: engineUrl.trim(),
        hub_url: hubUrl.trim(),
        device_name: deviceName.trim() || undefined,
        invite_code: inviteCode.trim() || undefined,
      });
      setPassword("");
      setInviteCode("");
      if (summary.email_verified) {
        setPendingVerifyEmail(null);
        setVerifyCode("");
        await onRefreshDaemon();
        setNotice(`Account created and signed in as ${summary.email} (${summary.device_name}).`);
      } else {
        setPendingVerifyEmail(summary.email);
        setVerifyCode("");
        await onRefreshDaemon();
        setNotice(
          `Verification code sent to ${summary.email}. Enter the 8-character code from your inbox.`,
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleVerifyEmail = async (event: React.FormEvent) => {
    event.preventDefault();
    if (authLockRef.current) return;
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const summary = await bridgeApi.verifyAccountEmail(verifyCode.trim());
      setVerifyCode("");
      setPendingVerifyEmail(null);
      await onRefreshDaemon();
      setNotice(`Email verified! Signed in as ${summary.email} (${summary.device_name}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleResendVerification = async () => {
    if (authLockRef.current) return;
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await bridgeApi.resendVerificationEmail();
      setNotice("Sent a fresh 8-character verification code to your email.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleCancelVerification = async () => {
    if (authLockRef.current) return;
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await bridgeApi.signOutAccount(true);
      setPendingVerifyEmail(null);
      setVerifyCode("");
      await onRefreshDaemon();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleConnectWeb = async (event: React.FormEvent) => {
    event.preventDefault();
    if (authLockRef.current) return;
    if (!bridgeApi.connectWebHub) {
      setError("Web Hub connection helper is unavailable.");
      return;
    }
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const next = await bridgeApi.connectWebHub({
        hubUrl: hubUrl.trim(),
        token: webToken,
        engineUrl: engineUrl.trim() || undefined,
        label: email.trim() || undefined,
      });
      setWebToken("");
      await onRefreshDaemon();
      setNotice(`Connected to Compute Hub (${next.auth.hub_url ?? hubUrl.trim()}).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    if (authLockRef.current) return;
    authLockRef.current = true;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const msg = await bridgeApi.signOutAccount(true);
      pairingSeqRef.current += 1;
      setPairing(null);
      await onRefreshDaemon();
      setNotice(msg ?? "Signed out and cleared local device keys.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      authLockRef.current = false;
      setBusy(false);
    }
  };

  const handleCreatePairingCode = async () => {
    if (pairingLockRef.current) return;
    pairingLockRef.current = true;
    const seq = ++pairingSeqRef.current;
    setPairingBusy(true);
    setError(null);
    setNotice(null);
    try {
      const suggested = pairingSuggestedName.trim() || undefined;
      const pairingEmail =
        webMode && (!auth?.account_id || !auth.account_id.includes("@"))
          ? email.trim() || undefined
          : undefined;
      const next = pairingEmail
        ? await bridgeApi.createPairingCode(suggested, pairingEmail)
        : await bridgeApi.createPairingCode(suggested);
      if (pairingSeqRef.current === seq) {
        setPairing(next);
        setCopiedPairCmd(false);
        setNowMs(Date.now());
      }
    } catch (err) {
      if (pairingSeqRef.current === seq) {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      pairingLockRef.current = false;
      setPairingBusy(false);
    }
  };

  const handleConfigureMcpClient = async (clientId: string) => {
    if (mcpWriteLockRef.current) return;
    mcpWriteLockRef.current = true;
    setMcpBusyId(clientId);
    setError(null);
    setNotice(null);
    try {
      const updated = await bridgeApi.configureMcpClient(clientId);
      setMcpClients((prev) =>
        prev ? prev.map((c) => (c.id === updated.id ? updated : c)) : [updated],
      );
      setNotice(`Configured Orbyn Compute MCP for ${updated.name}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      mcpWriteLockRef.current = false;
      setMcpBusyId(null);
    }
  };

  const handleRemoveMcpClient = async (clientId: string) => {
    if (mcpWriteLockRef.current) return;
    mcpWriteLockRef.current = true;
    setMcpBusyId(clientId);
    setError(null);
    setNotice(null);
    try {
      const updated = await bridgeApi.removeMcpClient(clientId);
      setMcpClients((prev) =>
        prev ? prev.map((c) => (c.id === updated.id ? updated : c)) : [updated],
      );
      setNotice(`Removed Orbyn Compute MCP from ${updated.name}.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      mcpWriteLockRef.current = false;
      setMcpBusyId(null);
    }
  };

  const mcpBusy = mcpBusyId !== null;

  const pairingRemainingSecs = pairing
    ? Math.max(0, Math.ceil((pairing.expires_at_unix_ms - nowMs) / 1000))
    : 0;

  const auth = daemon?.auth;
  const effectivePendingEmail =
    !auth?.logged_in && !webMode
      ? (pendingVerifyEmail ?? auth?.pending_signup_email ?? null)
      : null;
  const pairingEmailMissing =
    webMode && Boolean(auth?.logged_in) && !(auth?.account_id?.includes("@") ?? false);
  const query = find.trim().toLowerCase();
  const shown = SETTINGS_SECTIONS.filter((item) => item.label.toLowerCase().includes(query));
  const activeCategory =
    SETTINGS_SECTIONS.find((item) => item.id === section) ?? {
      id: "account" as const,
      label: "Account",
    };

  return (
    <div className="split settings-split">
      <div className="l settings-nav" aria-label="Settings categories">
        <label className="search">
          <Icon name="search" small />
          <input
            placeholder="Find a setting"
            aria-label="Find a setting"
            value={find}
            onChange={(e) => setFind(e.target.value)}
          />
        </label>
        {shown.length === 0 ? (
          <p className="t3" style={{ padding: "var(--sp-8)" }}>
            No matching settings
          </p>
        ) : (
          <div className="settings-nav-tabs">
            {shown.map((item) => {
              const active = section === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={active ? "nav on" : "nav"}
                  aria-current={active ? "true" : undefined}
                  onClick={() => selectSection(item.id)}
                >
                  {item.label}
                </button>
              );
            })}
          </div>
        )}
      </div>

      <div className="r">
        <h1 className="sr-only">Settings</h1>
        <div className="ph">
          <h2>{activeCategory.label}</h2>
        </div>

        <div className="pad">
          {error && (
            <div className="ask error" role="alert">
              <span className="lab">
                <Icon name="alert" small />
                Error
              </span>
              <span className="msg">{error}</span>
            </div>
          )}

          {notice && (
            <div className="ask" role="status">
              <span className="lab">
                <Icon name="ok" small />
                Done
              </span>
              <span className="msg">{notice}</span>
            </div>
          )}

          {section === "account" && (
            <>
              <div className="bh">
                <b>{webMode ? "Compute Hub Session" : "Orbyn Engine"}</b>
                <span>
                  {webMode ? "Memory only · clears on tab close" : "OPAQUE · local OS storage"}
                </span>
              </div>

              <div className="card settings-card">
                <div className="kv settings-row">
                  <span>Status</span>
                  <b style={{ display: "inline-flex", alignItems: "center", gap: "var(--sp-8)" }}>
                    {auth?.logged_in
                      ? "Connected"
                      : webMode
                        ? "Disconnected"
                        : "Not signed in"}
                    <span className={`pillx ${auth?.logged_in ? "on" : webMode ? "" : "amber"}`}>
                      {auth?.logged_in
                        ? webMode
                          ? "Connected"
                          : "Signed in"
                        : webMode
                          ? "Web"
                          : "Local-only"}
                    </span>
                    {webMode && auth?.logged_in && <span className="pillx">Web</span>}
                  </b>
                </div>

                {auth?.logged_in ? (
                  <>
                    {!webMode && (
                      <>
                        <div className="kv settings-row">
                          <span>Engine Connection</span>
                          <b>Authenticated via Orbyn Engine</b>
                        </div>
                        <div className="kv settings-row">
                          <span>Device Name</span>
                          <b>{auth.device_name ?? "—"}</b>
                        </div>
                        <div className="kv settings-row">
                          <span>Device ID</span>
                          <b className="mono">{auth.device_id ?? "—"}</b>
                        </div>
                        <div className="kv settings-row">
                          <span>Account ID</span>
                          <b className="mono">{auth.account_id ?? "—"}</b>
                        </div>
                      </>
                    )}
                    {webMode && auth.account_id && auth.account_id !== "Web session" && (
                      <div className="kv settings-row">
                        <span>Account Email</span>
                        <b className="mono">{auth.account_id}</b>
                      </div>
                    )}
                    <div className="kv settings-row">
                      <span>Engine URL</span>
                      <b className="mono">{auth.engine_url ?? "—"}</b>
                    </div>
                    <div className="kv settings-row">
                      <span>Compute Hub URL</span>
                      <b className="mono">{auth.hub_url ?? "—"}</b>
                    </div>
                  </>
                ) : (
                  <div className="kv settings-row">
                    <span>{webMode ? "Hub Connection" : "Engine Connection"}</span>
                    <b>Not connected</b>
                  </div>
                )}
              </div>

              {auth?.logged_in && !webMode && canWriteLocal && (
                <DeviceApprovalPanel key={JSON.stringify([auth.account_id, auth.device_id, auth.engine_url])} bridgeApi={bridgeApi} onTrusted={onRefreshDaemon} />
              )}
              {auth?.logged_in && webMode && (
                <p className="inline-note">Approve new devices in the desktop app or CLI.</p>
              )}

              {auth?.logged_in ? (
                <>
                  {daemon?.webScope !== "compute:read" && <>
                  <div className="bh">
                    <b>Pair Another Machine</b>
                    <span>Single-use 60-second bootstrap code (hashed with BLAKE3)</span>
                  </div>
                  <div className="card">
                    <div className="pair-controls">
                      <label className="pair-name-field">
                        <span>Suggested Device Name (optional)</span>
                        <input
                          className="field"
                          type="text"
                          placeholder="e.g. linux-gpu-box"
                          value={pairingSuggestedName}
                          onChange={(e) => setPairingSuggestedName(e.target.value)}
                          disabled={pairingBusy || !canManageSession}
                        />
                      </label>
                      {pairingEmailMissing && (
                        <label className="pair-name-field">
                          <span>Account Email (required for pairing)</span>
                          <input
                            aria-label="Pairing account email"
                            className="field"
                            type="email"
                            placeholder="you@example.com"
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            disabled={pairingBusy || !canManageSession}
                          />
                        </label>
                      )}
                      <button
                        type="button"
                        className="btn"
                        disabled={
                          pairingBusy ||
                          !canManageSession ||
                          (pairingEmailMissing && !email.trim().includes("@"))
                        }
                        onClick={() => void handleCreatePairingCode()}
                      >
                        <Icon name="key" small />
                        {pairingBusy ? "Generating..." : "Generate 60s Pairing Code"}
                      </button>
                    </div>
                    {pairingEmailMissing && !email.trim().includes("@") && (
                      <p className="inline-note" style={{ marginTop: "var(--sp-8)" }}>
                        Compute Hub requires your account email to bind the 60s pairing code.
                      </p>
                    )}

                    {pairing && (
                      <div className="pair-result">
                        <div className="pair-code-head">
                          <code className="mono pair-code-value" aria-label="Pairing code">
                            {pairing.code}
                          </code>
                          <span
                            className={`pillx ${pairingRemainingSecs > 0 ? "on" : "amber"}`}
                            aria-label="Pairing code countdown"
                          >
                            {pairingRemainingSecs > 0
                              ? `Expires in ${pairingRemainingSecs}s`
                              : "Expired"}
                          </span>
                          <button
                            type="button"
                            className="ghost"
                            onClick={() => void handleCopyPairingCommand()}
                          >
                            <Icon name={copiedPairCmd ? "check2" : "copy"} small />
                            {copiedPairCmd ? "Copied" : "Copy CLI Command"}
                          </button>
                        </div>
                        <pre className="term" aria-label="Pairing CLI command">
                          {pairing.cli_command}
                        </pre>
                      </div>
                    )}
                  </div>

                  </>}
                  <div className="bh">
                    <b>{webMode ? "Web Session" : "Device Session"}</b>
                    <span></span>
                  </div>
                  <div className="card settings-card">
                    <div className="kv settings-row">
                      <span>{webMode ? "Memory-only token" : "Local session & keys"}</span>
                      <button
                        type="button"
                        className="danger"
                        disabled={busy || !canManageSession}
                        onClick={() => void handleLogout()}
                      >
                        <Icon name="key" small />
                        {webMode
                          ? busy
                            ? "Disconnecting..."
                            : "Disconnect"
                          : busy
                            ? "Signing out..."
                            : "Sign Out & Forget Keys"}
                      </button>
                    </div>
                  </div>
                </>
              ) : webMode ? (
                <>
                  <div className="bh">
                    <b>Connect Web Dashboard</b>
                  </div>
                  <AccountLogin />
                  <details open={!webEnvironment(window.location.origin)}>
                    <summary>Advanced connection with a session token</summary>
                  <form className="card auth-form" onSubmit={(e) => void handleConnectWeb(e)}>
                    <div className="auth-form-grid">
                      <label>
                        <span>Compute Hub URL</span>
                        <input
                          aria-label="Compute Hub URL"
                          className="field mono"
                          type="url"
                          required
                          value={hubUrl}
                          onChange={(e) => setHubUrl(e.target.value)}
                          disabled={busy}
                        />
                      </label>
                      <label>
                        <span>Session Bearer Token</span>
                        <input
                          aria-label="Session Bearer Token"
                          className="field mono"
                          type="password"
                          autoComplete="off"
                          spellCheck={false}
                          required
                          placeholder="Paste Hub/Engine bearer token"
                          value={webToken}
                          onChange={(e) => setWebToken(e.target.value)}
                          disabled={busy}
                        />
                      </label>
                      <label>
                        <span>Engine URL (for pairing codes)</span>
                        <input
                          aria-label="Engine URL"
                          className="field mono"
                          type="url"
                          value={engineUrl}
                          onChange={(e) => setEngineUrl(e.target.value)}
                          disabled={busy}
                        />
                      </label>
                      <label>
                        <span>Account Email (optional, for pairing)</span>
                        <input
                          aria-label="Account Email"
                          className="field"
                          type="email"
                          placeholder="you@example.com"
                          value={email}
                          onChange={(e) => setEmail(e.target.value)}
                          disabled={busy}
                        />
                      </label>
                    </div>
                    <div className="auth-form-foot">
                      <button
                        type="submit"
                        className="btn"
                        disabled={busy || !hubUrl.trim() || !webToken.trim()}
                      >
                        <Icon name="key" small />
                        {busy ? "Connecting..." : "Connect"}
                      </button>
                      <span className="inline-note">
                        Session stays in memory only and clears when you close this tab.
                      </span>
                    </div>
                  </form>
                  </details>
                </>
              ) : (
                <>
                  <div className="bh">
                    <div>
                      <b>
                        {effectivePendingEmail
                          ? "Verify Email"
                          : authMode === "signup"
                            ? "Create Orbyn Account"
                            : "Sign In to Orbyn"}
                      </b>
                      <div className="t3" style={{ fontSize: "var(--fs-12)", marginTop: "2px" }}>
                        {effectivePendingEmail
                          ? `Enter the 8-character verification code sent to ${effectivePendingEmail}`
                          : "OPAQUE auth · credentials stay in Rust"}
                      </div>
                    </div>
                    {!effectivePendingEmail && (
                      <div
                        className="segx"
                        role="tablist"
                        aria-label="Account authentication mode"
                      >
                        <button
                          type="button"
                          role="tab"
                          aria-selected={authMode === "signin"}
                          disabled={busy}
                          onClick={() => switchAuthMode("signin")}
                        >
                          Sign In
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={authMode === "signup"}
                          disabled={busy}
                          onClick={() => switchAuthMode("signup")}
                        >
                          Create Account
                        </button>
                      </div>
                    )}
                  </div>

                  {effectivePendingEmail ? (
                    <form className="card auth-form" onSubmit={(e) => void handleVerifyEmail(e)}>
                      <div className="auth-form-grid">
                        <label className="auth-form-span">
                          <span>8-character verification code</span>
                          <input
                            aria-label="Verification Code"
                            className="field mono"
                            type="text"
                            autoComplete="one-time-code"
                            spellCheck={false}
                            required
                            placeholder="XXXX-XXXX"
                            value={verifyCode}
                            onChange={(e) => setVerifyCode(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                      </div>
                      <div className="auth-form-foot">
                        <button
                          type="submit"
                          className="btn"
                          disabled={busy || !canWriteLocal || !verifyCode.trim()}
                        >
                          <Icon name="check2" small />
                          {busy ? "Verifying..." : "Verify Email"}
                        </button>
                        <button
                          type="button"
                          className="ghost"
                          disabled={busy || !canWriteLocal}
                          onClick={() => void handleResendVerification()}
                        >
                          Resend Code
                        </button>
                        <button
                          type="button"
                          className="ghost"
                          disabled={busy || !canWriteLocal}
                          onClick={() => void handleCancelVerification()}
                        >
                          Back
                        </button>
                      </div>
                    </form>
                  ) : authMode === "signup" ? (
                    <form className="card auth-form" onSubmit={(e) => void handleSignUp(e)}>
                      <div className="auth-form-grid">
                        <label>
                          <span>Email</span>
                          <input
                            className="field"
                            type="email"
                            required
                            placeholder="you@example.com"
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Password</span>
                          <input
                            className="field"
                            type="password"
                            required
                            placeholder="Choose a strong password"
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Invite Code (optional)</span>
                          <input
                            className="field mono"
                            type="text"
                            autoComplete="off"
                            spellCheck={false}
                            placeholder="Required on invite-only staging"
                            value={inviteCode}
                            onChange={(e) => setInviteCode(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Device Name (optional)</span>
                          <input
                            className="field"
                            type="text"
                            placeholder="e.g. mac-studio"
                            value={deviceName}
                            onChange={(e) => setDeviceName(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Engine URL</span>
                          <input
                            className="field mono"
                            type="url"
                            required
                            value={engineUrl}
                            onChange={(e) => setEngineUrl(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Hub URL</span>
                          <input
                            className="field mono"
                            type="url"
                            required
                            value={hubUrl}
                            onChange={(e) => setHubUrl(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                      </div>
                      <div className="auth-form-foot">
                        <button
                          type="submit"
                          className="btn"
                          disabled={busy || !canWriteLocal || !email.trim() || !password}
                        >
                          <Icon name="key" small />
                          {busy ? "Creating Account..." : "Create Account"}
                        </button>
                        {!canWriteLocal && (
                          <span className="inline-note">
                            Launch the desktop app to create an account.
                          </span>
                        )}
                      </div>
                    </form>
                  ) : (
                    <form className="card auth-form" onSubmit={(e) => void handleSignIn(e)}>
                      <div className="auth-form-grid">
                        <label>
                          <span>Email</span>
                          <input
                            className="field"
                            type="email"
                            required
                            placeholder="you@example.com"
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Password</span>
                          <input
                            className="field"
                            type="password"
                            required
                            placeholder="Account password"
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Engine URL</span>
                          <input
                            className="field mono"
                            type="url"
                            required
                            value={engineUrl}
                            onChange={(e) => setEngineUrl(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label>
                          <span>Hub URL</span>
                          <input
                            className="field mono"
                            type="url"
                            required
                            value={hubUrl}
                            onChange={(e) => setHubUrl(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                        <label className="auth-form-span">
                          <span>Device Name (optional)</span>
                          <input
                            className="field"
                            type="text"
                            placeholder="e.g. mac-studio"
                            value={deviceName}
                            onChange={(e) => setDeviceName(e.target.value)}
                            disabled={busy || !canWriteLocal}
                          />
                        </label>
                      </div>
                      <div className="auth-form-foot">
                        <button
                          type="submit"
                          className="btn"
                          disabled={busy || !canWriteLocal || !email.trim() || !password}
                        >
                          <Icon name="key" small />
                          {busy ? "Signing in..." : "Sign In"}
                        </button>
                        {!canWriteLocal && (
                          <span className="inline-note">
                            Launch the desktop app to sign in.
                          </span>
                        )}
                      </div>
                    </form>
                  )}

                  <div className="card">
                    <p className="t2" style={{ fontSize: "var(--fs-12-5)" }}>
                      CLI fallback
                    </p>
                    <pre className="term">
                      {effectivePendingEmail
                        ? "orbyn-compute verify-email --code XXXX-XXXX"
                        : authMode === "signup"
                          ? "orbyn-compute signup --email you@example.com --engine https://api.orbyn.dev --hub https://compute.orbyn.dev"
                          : "orbyn-compute login --email you@example.com --engine https://api.orbyn.dev --hub https://compute.orbyn.dev"}
                    </pre>
                  </div>
                </>
              )}
            </>
          )}

          {section === "appearance" && (
            <>
              <div className="bh">
                <b>Appearance</b>
              </div>

              <div className="card settings-card">
                <div className="kv settings-row">
                  <span>Theme</span>
                  <div className="segx" role="group" aria-label="Theme">
                    {CHOICES.map((choice) => (
                      <button
                        key={choice}
                        type="button"
                        aria-pressed={themeChoice === choice}
                        onClick={() => onThemeChange(choice)}
                      >
                        {CHOICE_LABELS[choice]}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="kv settings-row">
                  <span>System Dark Palette</span>
                  <div className="segx" role="group" aria-label="System dark palette">
                    {(["dark", "dim"] as const).map((dark) => (
                      <button
                        key={dark}
                        type="button"
                        aria-pressed={darkTheme === dark}
                        onClick={() => onDarkThemeChange(dark)}
                      >
                        {dark === "dark" ? "Dark" : "Dim"}
                      </button>
                    ))}
                  </div>
                </div>

                {onNotificationsChange && (
                  <div className="kv settings-row">
                    <span>Job &amp; Fleet Notifications</span>
                    <div style={{ display: "inline-flex", alignItems: "center", gap: "var(--sp-8)" }}>
                      <span className="mono t3">{notificationsEnabled ? "On" : "Off"}</span>
                      <Toggle
                        label="Job & Fleet Notifications"
                        on={notificationsEnabled}
                        onChange={onNotificationsChange}
                      />
                    </div>
                  </div>
                )}
              </div>
            </>
          )}

          {section === "mcp" && (
            <>
              <div className="bh">
                <b>One-Click Agent Setup</b>
              </div>

              {webMode ? (
                <div className="card settings-card">
                  <div className="kv settings-row">
                    <span>One-click MCP setup</span>
                    <span className="pillx">Desktop only</span>
                  </div>
                </div>
              ) : (
                <>
                  <div className="card settings-card">
                    {mcpError ? (
                      <div className="kv settings-row">
                        <span>Could not inspect installed AI agents: {mcpError}</span>
                        <button
                          type="button"
                          className="ghost"
                          disabled={mcpLoading}
                          onClick={() => void loadMcpClients()}
                        >
                          {mcpLoading ? "Retrying..." : "Retry"}
                        </button>
                      </div>
                    ) : mcpClients === null ? (
                      <div className="kv settings-row">
                        <span>Inspecting installed AI agents...</span>
                      </div>
                    ) : (
                      mcpClients.map((client) => {
                        const rowBusy = mcpBusyId === client.id;
                        const badgeClass = client.configured
                          ? "pillx on"
                          : client.detected
                            ? "pillx amber"
                            : "pillx";
                        const badgeLabel = client.configured
                          ? "Configured"
                          : client.detected
                            ? "Ready"
                            : "Not detected";
                        return (
                          <div className="srow" key={client.id}>
                            <div className="lab2">
                              <div className="mcp-client-head">
                                <b>{client.name}</b>
                                <span className={badgeClass}>{badgeLabel}</span>
                              </div>
                              <small className="mono mcp-client-path">{client.config_path}</small>
                            </div>
                            <div className="ctrl">
                              {client.configured ? (
                                <button
                                  type="button"
                                  className="ghost"
                                  disabled={mcpBusy || !canWriteLocal}
                                  aria-label={`Remove ${client.name}`}
                                  onClick={() => void handleRemoveMcpClient(client.id)}
                                >
                                  {rowBusy ? "Removing..." : "Remove"}
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn"
                                  disabled={mcpBusy || !canWriteLocal}
                                  aria-label={`Configure ${client.name}`}
                                  onClick={() => void handleConfigureMcpClient(client.id)}
                                >
                                  {rowBusy ? "Configuring..." : "Configure"}
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>

                  {!canWriteLocal && (
                    <span className="inline-note">
                      Launch the desktop app to configure local agent MCP files.
                    </span>
                  )}
                </>
              )}

              <div className="bh">
                <b>MCP Server Configuration</b>
              </div>

              <div className="card settings-card">
                <div className="kv settings-row">
                  <span>Stdio Command</span>
                  <b className="mono">orbyn-compute mcp</b>
                </div>
                <div className="kv settings-row">
                  <span>Loopback HTTP</span>
                  <b className="mono">orbyn-compute mcp --http 127.0.0.1:8787</b>
                </div>
              </div>

              <div className="card">
                <div className="card-h">
                  <h3>Client Config Snippet</h3>
                  <button
                    type="button"
                    className="ghost"
                    disabled={!mcpConfig}
                    onClick={() => void handleCopyMcp()}
                  >
                    <Icon name={copied ? "check2" : "copy"} small />
                    {copied ? "Copied" : "Copy JSON"}
                  </button>
                </div>
                <pre className="term" aria-label="MCP configuration JSON">
                  {mcpConfig ? mcpConfig.json : "Loading MCP configuration..."}
                </pre>
              </div>
            </>
          )}

          {section === "about" && (
            <>
              <div className="bh">
                <b>About Orbyn Compute</b>
              </div>

              <div className="card settings-card">
                <div className="kv settings-row">
                  <span>Application</span>
                  <b style={{ display: "inline-flex", alignItems: "center", gap: "var(--sp-8)" }}>
                    Orbyn Compute
                    {webMode && <span className="pillx">Web</span>}
                  </b>
                </div>
                <div className="kv settings-row">
                  <span>Version</span>
                  <b className="mono">0.1.0</b>
                </div>
                <div className="kv settings-row">
                  <span>License</span>
                  <b className="mono">MIT OR Apache-2.0</b>
                </div>
              </div>

              {!webMode && daemon && <div className="card settings-card">
                <h3>Diagnostics</h3>
                <p className="inline-note">This summary excludes names, addresses, paths, credentials and job content.</p>
                <div className="kv settings-row"><span>Daemon</span><b>{daemon.running ? "Running" : "Offline"}</b></div>
                <div className="kv settings-row"><span>Sharing</span><b>{daemon.sharing_enabled ? "Enabled" : "Off"}</b></div>
                <div className="kv settings-row"><span>Container runtime</span><b>{daemon.capabilities.has_container_runtime ? "Available" : "Unavailable"}</b></div>
                <div className="kv settings-row"><span>Machine role</span><b>{daemon.role}</b></div>
                <div className="kv settings-row"><span>Sandbox</span><b>{daemon.active_budget.sandbox}</b></div>
                <div className="kv settings-row"><span>Disk guard</span><b>{daemon.cache.disk_pressure ? "Low space" : "Clear"}</b></div>
                <button className="ghost" type="button" onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(JSON.stringify({
                      running: daemon.running, sharing: daemon.sharing_enabled,
                      containers: daemon.capabilities.has_container_runtime, diskPressure: daemon.cache.disk_pressure,
                    }));
                    setNotice("Diagnostics copied.");
                  } catch { setError("Could not copy diagnostics. Check clipboard permissions."); }
                }}>Copy diagnostics</button>
              </div>}

              <div className="card">
                <div className="card-h">
                  <h3>Local-Only DeviceRole &amp; Privacy</h3>
                  <span className="pillx">Local authority</span>
                </div>
                <p className="t2" style={{ fontSize: "var(--fs-12-5)" }}>
                  Device roles, resource ceilings, and <span className="mono">XChaCha20-Poly1305</span>{" "}
                  encryption stay local; remote callers can only pause, drain, or tighten budgets.
                </p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
