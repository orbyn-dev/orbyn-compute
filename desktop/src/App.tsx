import { useCallback, useEffect, useRef, useState } from "react";
import { Icon, type IconName } from "./components/Icon";
import { endBoot } from "./lib/bootSplash";
import { bridge, isTauriRuntime, type ComputeBridge } from "./lib/bridge";
import { roleLabel, statusLabel } from "./lib/format";
import {
  chooseTheme,
  readDarkTheme,
  readStoredChoice,
  setDarkTheme,
  watchSystemTheme,
  type DarkTheme,
  type ThemeChoice,
} from "./lib/theme";
import type { DaemonStatusView } from "./lib/types";
import { FleetView } from "./views/FleetView";
import { JobsView } from "./views/JobsView";
import { MachineView } from "./views/MachineView";
import { SettingsView } from "./views/SettingsView";

export type NavTab = "fleet" | "machine" | "jobs" | "settings";

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: IconName }> = [
  { id: "fleet", label: "Fleet", icon: "cpu" },
  { id: "machine", label: "This Machine", icon: "laptop" },
  { id: "jobs", label: "Jobs & Logs", icon: "term" },
];

const SETTINGS_ITEM: { id: NavTab; label: string; icon: IconName } = {
  id: "settings",
  label: "Settings",
  icon: "gear",
};

export function App({ bridgeApi = bridge }: { bridgeApi?: ComputeBridge }) {
  const [tab, setTab] = useState<NavTab>("machine");
  const [daemon, setDaemon] = useState<DaemonStatusView | null>(null);
  const [daemonError, setDaemonError] = useState<string | null>(null);
  const [themeChoice, setThemeChoice] = useState<ThemeChoice>(() => readStoredChoice());
  const [darkTheme, setDarkThemeState] = useState<DarkTheme>(() => readDarkTheme());
  const sheetRef = useRef<HTMLElement>(null);
  const refreshInFlightRef = useRef(false);
  const daemonSeqRef = useRef(0);

  useEffect(() => {
    const sheet = sheetRef.current;
    if (!sheet) return;
    if (typeof sheet.scrollTo === "function") {
      sheet.scrollTo({ top: 0 });
    } else {
      sheet.scrollTop = 0;
    }
  }, [tab]);

  const refreshDaemon = useCallback(
    async (force = false) => {
      if (!force && refreshInFlightRef.current) return;
      const seq = ++daemonSeqRef.current;
      refreshInFlightRef.current = true;
      try {
        const next = await bridgeApi.getDaemonStatus();
        if (seq !== daemonSeqRef.current) return;
        setDaemon(next);
        setDaemonError(null);
      } catch (err) {
        if (seq !== daemonSeqRef.current) return;
        setDaemonError(err instanceof Error ? err.message : String(err));
      } finally {
        if (seq === daemonSeqRef.current) {
          refreshInFlightRef.current = false;
        }
      }
    },
    [bridgeApi],
  );

  const applyDaemonChange = useCallback((next: DaemonStatusView) => {
    daemonSeqRef.current += 1;
    refreshInFlightRef.current = false;
    setDaemon(next);
    setDaemonError(null);
  }, []);

  useEffect(() => {
    void refreshDaemon().finally(() => {
      requestAnimationFrame(() => requestAnimationFrame(endBoot));
    });
  }, [refreshDaemon]);

  useEffect(() => {
    const stopWatch = watchSystemTheme();
    let stopEvent: (() => void) | undefined;
    let active = true;

    void bridgeApi.onPolicyUpdated(() => {
      if (active) {
        void refreshDaemon(true);
      }
    }).then((unlisten) => {
      if (active) {
        stopEvent = unlisten;
      } else {
        unlisten();
      }
    });

    return () => {
      active = false;
      stopWatch();
      stopEvent?.();
    };
  }, [bridgeApi, refreshDaemon]);

  useEffect(() => {
    if (!isTauriRuntime()) return;
    const poll = () => {
      if (document.visibilityState === "visible") {
        void refreshDaemon();
      }
    };
    const timer = window.setInterval(poll, 2000);
    document.addEventListener("visibilitychange", poll);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", poll);
    };
  }, [refreshDaemon]);

  const handleThemeChange = (choice: ThemeChoice) => {
    chooseTheme(choice);
    setThemeChoice(choice);
  };

  const handleDarkThemeChange = (dark: DarkTheme) => {
    setDarkTheme(dark);
    setDarkThemeState(dark);
  };

  const dotClass = !daemon?.running
    ? ""
    : daemon.status === "revoked"
      ? "red"
      : daemon.sharing_enabled
        ? "on"
        : "amber";

  const browserPreview = !isTauriRuntime();

  const statusText = !daemon
    ? "Checking daemon..."
    : !daemon.running
      ? browserPreview
        ? "Daemon offline (browser preview)"
        : "Daemon offline"
      : daemon.sharing_enabled
        ? "Sharing on"
        : daemon.role === "client"
          ? "Client-only"
          : statusLabel(daemon.status);

  return (
    <div className="app">
      <aside className="side" aria-label="Primary navigation">
        <div className="side-brand" data-tauri-drag-region="">
          <svg className="brand-mark" viewBox="0 0 512 512" aria-hidden="true">
            <circle
              cx="256"
              cy="256"
              r="140"
              fill="none"
              stroke="currentColor"
              strokeWidth="36"
            />
            <circle cx="256" cy="116" r="34" fill="currentColor" />
            <circle cx="377" cy="326" r="34" fill="currentColor" />
            <circle cx="135" cy="326" r="34" fill="currentColor" />
          </svg>
          <span>Orbyn Compute</span>
        </div>

        <nav className="side-nav">
          {NAV_ITEMS.map((item) => {
            const active = tab === item.id;
            const hasWarning = item.id === "machine" && Boolean(daemon?.cache.disk_pressure);
            const badge =
              item.id === "machine" && daemon
                ? hasWarning
                  ? "!"
                  : roleLabel(daemon.role)
                : null;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav ${active ? "on" : ""}`}
                aria-current={active ? "page" : undefined}
                onClick={() => setTab(item.id)}
              >
                <Icon name={item.icon} />
                <span className="lbl">{item.label}</span>
                {badge && (
                  <span className={`n ${hasWarning ? "amber" : ""}`}>
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
          <button
            type="button"
            className={`nav bottom ${tab === SETTINGS_ITEM.id ? "on" : ""}`}
            aria-current={tab === SETTINGS_ITEM.id ? "page" : undefined}
            onClick={() => setTab(SETTINGS_ITEM.id)}
          >
            <Icon name={SETTINGS_ITEM.icon} />
            <span className="lbl">{SETTINGS_ITEM.label}</span>
          </button>
        </nav>

        <div className="side-foot">
          <div className="side-status">
            <span className={`dot ${dotClass}`} />
            <div className="meta">
              <b>{statusText}</b>
              <small>
                {daemon?.node_name ??
                  (daemon?.auth.logged_in
                    ? (daemon.auth.device_name ?? "Signed in")
                    : "Not signed in")}
              </small>
            </div>
          </div>
        </div>
      </aside>

      <main ref={sheetRef} className="sheet">
        {daemon && !daemon.running && (
          <div className="banner-wrap">
            <div className="ask" role="status">
              <span className="lab">
                <Icon name="cloudoff" small />
                {browserPreview ? "Daemon offline (browser preview)" : "Daemon offline"}
              </span>
              <span className="msg">
                {browserPreview
                  ? "Local daemon IPC is unreachable in browser preview. Showing offline client snapshot; launch the Tauri desktop app or run "
                  : "Local daemon IPC is unreachable. Showing local policy & cache snapshot; start with "}
                <span className="mono">orbyn-compute node start</span>.
              </span>
              <div className="acts">
                <button type="button" className="ghost" onClick={() => void refreshDaemon(true)}>
                  Reconnect
                </button>
              </div>
            </div>
          </div>
        )}

        {daemonError && (
          <div className="banner-wrap">
            <div className="ask error" role="alert">
              <span className="lab">
                <Icon name="alert" small />
                IPC error
              </span>
              <span className="msg">{daemonError}</span>
              <div className="acts">
                <button type="button" className="ghost" onClick={() => void refreshDaemon(true)}>
                  Retry
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === "fleet" && <FleetView daemon={daemon} bridgeApi={bridgeApi} />}
        {tab === "machine" && (
          <MachineView daemon={daemon} onDaemonChange={applyDaemonChange} bridgeApi={bridgeApi} />
        )}
        {tab === "jobs" && <JobsView daemon={daemon} bridgeApi={bridgeApi} />}
        {tab === "settings" && (
          <SettingsView
            daemon={daemon}
            themeChoice={themeChoice}
            darkTheme={darkTheme}
            onThemeChange={handleThemeChange}
            onDarkThemeChange={handleDarkThemeChange}
            onRefreshDaemon={() => refreshDaemon(true)}
            bridgeApi={bridgeApi}
          />
        )}
      </main>
    </div>
  );
}

export default App;
