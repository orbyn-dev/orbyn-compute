import { useEffect, useState } from "react";
import { Icon } from "../components/Icon";
import { bridge, type ComputeBridge } from "../lib/bridge";
import { CHOICES, type DarkTheme, type ThemeChoice } from "../lib/theme";
import type { DaemonStatusView, McpConfigSnippet } from "../lib/types";

const CHOICE_LABELS: Record<ThemeChoice, string> = {
  system: "System",
  light: "Light",
  dark: "Dark",
  dim: "Dim",
};

export function AccountView({
  daemon,
  themeChoice,
  darkTheme,
  onThemeChange,
  onDarkThemeChange,
  onRefreshDaemon,
  bridgeApi = bridge,
}: {
  daemon: DaemonStatusView | null;
  themeChoice: ThemeChoice;
  darkTheme: DarkTheme;
  onThemeChange: (choice: ThemeChoice) => void;
  onDarkThemeChange: (dark: DarkTheme) => void;
  onRefreshDaemon: () => Promise<void>;
  bridgeApi?: ComputeBridge;
}) {
  const [mcpConfig, setMcpConfig] = useState<McpConfigSnippet | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    void bridgeApi
      .getMcpConfig()
      .then((snippet) => {
        if (active) setMcpConfig(snippet);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, [bridgeApi]);

  const handleCopyMcp = async () => {
    if (!mcpConfig) return;
    try {
      await navigator.clipboard.writeText(mcpConfig.json);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setError("Clipboard permission unavailable in this environment.");
    }
  };

  const handleLogout = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const msg = await bridgeApi.logout(true);
      await onRefreshDaemon();
      setNotice(msg ?? "Signed out and cleared local device keys.");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const auth = daemon?.auth;

  return (
    <>
      <div className="ph">
        <h1>Account &amp; MCP</h1>
        <span className="sub">Appearance, Orbyn Engine identity, and AI agent MCP setup</span>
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

        <div className="blk">
          <div className="bh">
            <b>Appearance</b>
            <span>Synced with the Orbyn product lineup</span>
          </div>

          <div className="srow">
            <div className="lab2">
              <b>Theme</b>
              <small>Choose Light, Dark, Dim, or follow your OS preference.</small>
            </div>
            <div className="ctrl">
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
          </div>

          <div className="srow">
            <div className="lab2">
              <b>System Dark Palette</b>
              <small>Dark theme used when Theme is set to System and the OS is in dark mode.</small>
            </div>
            <div className="ctrl">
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
          </div>
        </div>

        <div className="blk">
          <div className="bh">
            <b>Orbyn Account</b>
            <span>OPAQUE + Ed25519/X25519 keys stay inside Rust &amp; OS storage</span>
          </div>

          {auth?.logged_in ? (
            <div className="card">
              <div className="card-h">
                <h3>Signed in</h3>
                <button
                  type="button"
                  className="danger"
                  disabled={busy}
                  onClick={() => void handleLogout()}
                >
                  <Icon name="key" small />
                  {busy ? "Signing out..." : "Sign Out & Forget Keys"}
                </button>
              </div>
              <div className="kv">
                <span>Device Name</span>
                <b>{auth.device_name ?? "—"}</b>
              </div>
              <div className="kv">
                <span>Device ID</span>
                <b className="mono">{auth.device_id ?? "—"}</b>
              </div>
              <div className="kv">
                <span>Account ID</span>
                <b className="mono">{auth.account_id ?? "—"}</b>
              </div>
              <div className="kv">
                <span>Engine URL</span>
                <b className="mono">{auth.engine_url ?? "—"}</b>
              </div>
              <div className="kv">
                <span>Compute Hub URL</span>
                <b className="mono">{auth.hub_url ?? "—"}</b>
              </div>
            </div>
          ) : (
            <div className="card">
              <div className="card-h">
                <h3>Not signed in</h3>
                <span className="pillx amber">Local-only</span>
              </div>
              <p className="t2" style={{ fontSize: "12.5px" }}>
                Sign in via the CLI so OPAQUE authentication and Ed25519/X25519 device keys never
                pass through the WebView:
              </p>
              <pre className="term">
                orbyn-compute login --email you@example.com --engine https://api.orbyn.dev --hub
                https://compute.orbyn.dev
              </pre>
            </div>
          )}
        </div>

        <div className="blk">
          <div className="bh">
            <b>MCP Server Configuration</b>
            <span>Connect AI coding agents via stdio or loopback HTTP</span>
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
            <div className="inline-note">
              CLI commands: <span className="mono">orbyn-compute mcp</span> (stdio) or{" "}
              <span className="mono">orbyn-compute mcp --http 127.0.0.1:8787</span>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
