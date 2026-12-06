import { useEffect, useState } from "react";
import { Icon } from "../components/Icon";
import { bridge, type ComputeBridge } from "../lib/bridge";
import { CHOICES, type DarkTheme, type ThemeChoice } from "../lib/theme";
import type { DaemonStatusView, McpConfigSnippet } from "../lib/types";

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
  initialSection = "account",
  bridgeApi = bridge,
}: {
  daemon: DaemonStatusView | null;
  themeChoice: ThemeChoice;
  darkTheme: DarkTheme;
  onThemeChange: (choice: ThemeChoice) => void;
  onDarkThemeChange: (dark: DarkTheme) => void;
  onRefreshDaemon: () => Promise<void>;
  initialSection?: SettingsSection;
  bridgeApi?: ComputeBridge;
}) {
  const [section, setSection] = useState<SettingsSection>(initialSection);
  const [find, setFind] = useState("");
  const [mcpConfig, setMcpConfig] = useState<McpConfigSnippet | null>(null);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (section !== "mcp" || mcpConfig) return;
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
  }, [bridgeApi, mcpConfig, section]);

  const selectSection = (next: SettingsSection) => {
    setSection(next);
    setError(null);
    setNotice(null);
  };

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
  const query = find.trim().toLowerCase();
  const shown = SETTINGS_SECTIONS.filter((item) => item.label.toLowerCase().includes(query));
  const activeCategory =
    SETTINGS_SECTIONS.find((item) => item.id === section) ?? {
      id: "account" as const,
      label: "Account",
    };

  return (
    <div className="split">
      <div className="l" aria-label="Settings categories">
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
          shown.map((item) => {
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
          })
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
                <b>Orbyn Engine</b>
                <span>OPAQUE + Ed25519/X25519 keys stay inside Rust &amp; OS storage</span>
              </div>

              <div className="card settings-card">
                <div className="kv settings-row">
                  <span>Status</span>
                  <b style={{ display: "inline-flex", alignItems: "center", gap: "var(--sp-8)" }}>
                    {auth?.logged_in ? "Connected" : "Not signed in"}
                    <span className={`pillx ${auth?.logged_in ? "on" : "amber"}`}>
                      {auth?.logged_in ? "Signed in" : "Local-only"}
                    </span>
                  </b>
                </div>

                {auth?.logged_in ? (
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
                    <span>Engine Connection</span>
                    <b>Disconnected (sign in locally via CLI)</b>
                  </div>
                )}
              </div>

              {auth?.logged_in ? (
                <>
                  <div className="bh">
                    <b>Device Session</b>
                    <span></span>
                  </div>
                  <div className="card settings-card">
                    <div className="kv settings-row">
                      <span>Clear local session and device keys on this machine.</span>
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
                  </div>
                </>
              ) : (
                <div className="card">
                  <p className="t2" style={{ fontSize: "var(--fs-12-5)" }}>
                    Sign in via the CLI so OPAQUE authentication and Ed25519/X25519 device keys
                    never pass through the WebView:
                  </p>
                  <pre className="term">
                    orbyn-compute login --email you@example.com --engine https://api.orbyn.dev --hub
                    https://compute.orbyn.dev
                  </pre>
                </div>
              )}
            </>
          )}

          {section === "appearance" && (
            <>
              <div className="bh">
                <b>Appearance</b>
                <span>Synced with the Orbyn product lineup</span>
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
              </div>

              <span className="inline-note">
                Choose Light, Dark, Dim, or follow your OS preference. Dark and Dim also set the
                palette used when Theme is set to System.
              </span>
            </>
          )}

          {section === "mcp" && (
            <>
              <div className="bh">
                <b>MCP Server Configuration</b>
                <span>Connect AI coding agents via stdio or loopback HTTP</span>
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
                <span>Desktop &amp; local daemon controller</span>
              </div>

              <div className="card settings-card">
                <div className="kv settings-row">
                  <span>Application</span>
                  <b>Orbyn Compute</b>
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

              <div className="card">
                <div className="card-h">
                  <h3>Local-Only DeviceRole &amp; Privacy</h3>
                  <span className="pillx">Local authority</span>
                </div>
                <p className="t2" style={{ fontSize: "var(--fs-12-5)" }}>
                  Each machine chooses its <span className="mono">DeviceRole</span> (
                  <span className="mono">client</span>, <span className="mono">node</span>, or{" "}
                  <span className="mono">both</span>) and hard resource ceilings locally. Remote
                  callers can pause, drain, or lower active budgets within your local ceiling, but
                  can never enable sharing on a <span className="mono">client</span> machine or
                  raise local limits. Job inputs, commands, logs, and artifacts are end-to-end
                  encrypted with <span className="mono">XChaCha20-Poly1305</span> before leaving
                  your device.
                </p>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
