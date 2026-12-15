import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { CommandPalette } from "./components/CommandPalette";
import { Icon, type IconName } from "./components/Icon";
import { endBoot } from "./lib/bootSplash";
import { bridge, getRuntimeMode, isTauriRuntime, type ComputeBridge } from "./lib/bridge";
import {
  emitOsNotification,
  readNotificationsEnabled,
  requestBrowserNotificationPermission,
  writeNotificationsEnabled,
} from "./lib/notifications";
import {
  chooseTheme,
  readDarkTheme,
  readStoredChoice,
  setDarkTheme,
  watchSystemTheme,
  type DarkTheme,
  type ThemeChoice,
} from "./lib/theme";
import type { DaemonStatusView, RuntimeMode } from "./lib/types";
import { onWebSignOut } from "./lib/webBridge";
import { OverviewView } from "./views/OverviewView";
import { DashboardView } from "./views/DashboardView";
import { FleetView } from "./views/FleetView";
import { JobsView } from "./views/JobsView";
import { MachineView } from "./views/MachineView";
import { SettingsView, type SettingsSection } from "./views/SettingsView";

export type NavTab = "overview" | "fleet" | "machine" | "jobs" | "settings";

export const SIDEBAR_WIDTH_KEY = "orbyn-compute-sidebar-width";
export const SIDEBAR_DEFAULT_WIDTH = 224;
export const SIDEBAR_MIN_WIDTH = 180;
export const SIDEBAR_MAX_WIDTH = 420;
const NARROW_MEDIA_QUERY = "(max-width: 767px)";

function readIsNarrowViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(NARROW_MEDIA_QUERY).matches;
}

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: IconName }> = [
  { id: "overview", label: "Overview", icon: "activity" },
  { id: "fleet", label: "Fleet", icon: "cpu" },
  { id: "machine", label: "This Machine", icon: "laptop" },
  { id: "jobs", label: "Jobs & Logs", icon: "term" },
];

const SETTINGS_ITEM: { id: NavTab; label: string; icon: IconName } = {
  id: "settings",
  label: "Settings",
  icon: "gear",
};

export function clampSidebarWidth(width: number): number {
  if (!Number.isFinite(width)) return SIDEBAR_DEFAULT_WIDTH;
  return Math.min(SIDEBAR_MAX_WIDTH, Math.max(SIDEBAR_MIN_WIDTH, Math.round(width)));
}

function readStoredSidebarWidth(): number {
  try {
    const raw = localStorage.getItem(SIDEBAR_WIDTH_KEY);
    if (!raw) return SIDEBAR_DEFAULT_WIDTH;
    return clampSidebarWidth(Number(raw));
  } catch {
    return SIDEBAR_DEFAULT_WIDTH;
  }
}

function writeStoredSidebarWidth(width: number): void {
  try {
    localStorage.setItem(SIDEBAR_WIDTH_KEY, String(clampSidebarWidth(width)));
  } catch {
    // Ignore storage errors in restricted environments.
  }
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as { tagName?: string; isContentEditable?: boolean };
  const tag = el.tagName?.toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(el.isContentEditable);
}

function resetScrollTop(el: Element | null): void {
  if (!el) return;
  const target = el as HTMLElement;
  if (typeof target.scrollTo === "function") {
    target.scrollTo({ top: 0 });
  } else {
    target.scrollTop = 0;
  }
}

export function App({
  bridgeApi = bridge,
  runtimeMode,
  loginFailed = false,
}: {
  loginFailed?: boolean;
  bridgeApi?: ComputeBridge;
  runtimeMode?: RuntimeMode;
}) {
  const effectiveMode: RuntimeMode =
    runtimeMode ?? (bridgeApi === bridge ? getRuntimeMode() : "desktop");
  const webMode = effectiveMode === "web";
  const [tab, setTab] = useState<NavTab>("overview");
  const [requestedJob, setRequestedJob] = useState<string | null>(null);
  const [dashboardEnded, setDashboardEnded] = useState(false);
  const [settingsNavRequest, setSettingsNavRequest] = useState<{
    section: SettingsSection;
    nonce: number;
  }>({ section: "account", nonce: 0 });
  const [daemon, setDaemon] = useState<DaemonStatusView | null>(null);
  const delegated = webMode && daemon?.webScope === "compute:read";
  const [daemonError, setDaemonError] = useState<string | null>(null);
  const [themeChoice, setThemeChoice] = useState<ThemeChoice>(() => readStoredChoice());
  const [darkTheme, setDarkThemeState] = useState<DarkTheme>(() => readDarkTheme());
  const [narrowViewport, setNarrowViewport] = useState<boolean>(() => readIsNarrowViewport());
  const [sidebarHidden, setSidebarHidden] = useState<boolean>(() => readIsNarrowViewport());
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => readStoredSidebarWidth());
  const [draggingRail, setDraggingRail] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [runJobSignal, setRunJobSignal] = useState(0);
  const [notificationsEnabled, setNotificationsEnabled] = useState<boolean>(() =>
    readNotificationsEnabled(),
  );
  const [toasts, setToasts] = useState<
    Array<{ id: number; title: string; body: string; tone: "ok" | "warn" }>
  >([]);

  const sheetRef = useRef<HTMLElement>(null);
  const sidebarToggleRef = useRef<HTMLButtonElement>(null);
  const refreshInFlightRef = useRef(false);
  const daemonSeqRef = useRef(0);
  const dragCleanupRef = useRef<(() => void) | null>(null);
  const toastSeqRef = useRef(0);
  const toastTimersRef = useRef<Map<number, number>>(new Map());
  const prevJobStatesRef = useRef<Map<string, string> | null>(null);
  const prevNodeStatesRef = useRef<Map<string, string> | null>(null);

  useEffect(() => {
    if (tab !== "jobs" && runJobSignal !== 0) {
      setRunJobSignal(0);
    }
  }, [tab, runJobSignal]);

  useEffect(() => {
    if (webMode && tab === "machine") {
      setTab("fleet");
    }
  }, [tab, webMode]);

  useLayoutEffect(() => {
    const sheet = sheetRef.current;
    if (!sheet) return;
    const heading = sheet.querySelector("h1");
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
    resetScrollTop(sheet);
    for (const scroller of sheet.querySelectorAll(
      ":scope > .pad, :scope > .split > .l, :scope > .split > .r",
    )) {
      resetScrollTop(scroller);
    }
  }, [tab, daemon?.auth.account_id, daemon?.auth.device_id, daemon?.auth.hub_url]);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      dragCleanupRef.current?.();
      for (const id of timers.values()) {
        window.clearTimeout(id);
      }
      timers.clear();
    };
  }, []);

  const dismissToast = useCallback((id: number) => {
    const timer = toastTimersRef.current.get(id);
    if (timer !== undefined) {
      window.clearTimeout(timer);
      toastTimersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const pushToast = useCallback(
    (title: string, body: string, tone: "ok" | "warn") => {
      const id = ++toastSeqRef.current;
      setToasts((prev) => {
        const next = [{ id, title, body, tone }, ...prev];
        for (const evicted of next.slice(4)) {
          const oldTimer = toastTimersRef.current.get(evicted.id);
          if (oldTimer !== undefined) {
            window.clearTimeout(oldTimer);
            toastTimersRef.current.delete(evicted.id);
          }
        }
        return next.slice(0, 4);
      });
      const timer = window.setTimeout(() => {
        toastTimersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 6000);
      toastTimersRef.current.set(id, timer);
      emitOsNotification(title, body);
    },
    [],
  );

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

    void bridgeApi
      .onPolicyUpdated(() => {
        if (active) {
          void refreshDaemon(true);
        }
      })
      .then((unlisten) => {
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

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
      return;
    }
    const mql = window.matchMedia(NARROW_MEDIA_QUERY);
    const onChange = (ev: MediaQueryListEvent) => {
      setNarrowViewport(ev.matches);
      setSidebarHidden(ev.matches);
    };
    setNarrowViewport(mql.matches);
    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", onChange);
      return () => mql.removeEventListener("change", onChange);
    }
    if (typeof mql.addListener === "function") {
      mql.addListener(onChange);
      return () => mql.removeListener(onChange);
    }
    return undefined;
  }, []);

  const toggleSidebar = useCallback(() => {
    dragCleanupRef.current?.();
    setSidebarHidden((prev) => !prev);
  }, []);

  const closeMobileDrawer = useCallback(
    (returnFocus = false) => {
      if (!narrowViewport) return;
      setSidebarHidden(true);
      if (returnFocus) {
        sidebarToggleRef.current?.focus();
      }
    },
    [narrowViewport],
  );

  const openPalette = useCallback(() => {
    if (narrowViewport) {
      setSidebarHidden(true);
    }
    setPaletteOpen(true);
  }, [narrowViewport]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (paletteOpen && e.key === "Escape") {
        e.preventDefault();
        setPaletteOpen(false);
        return;
      }

      if (!paletteOpen && narrowViewport && !sidebarHidden && e.key === "Escape") {
        e.preventDefault();
        closeMobileDrawer(true);
        return;
      }

      if (
        (e.metaKey || e.ctrlKey) &&
        !e.shiftKey &&
        !e.altKey &&
        !delegated && e.key.toLowerCase() === "k"
      ) {
        e.preventDefault();
        if (narrowViewport) {
          setSidebarHidden(true);
        }
        setPaletteOpen((prev) => !prev);
        return;
      }

      if (
        (e.metaKey || e.ctrlKey) &&
        !e.shiftKey &&
        !e.altKey &&
        (e.key === "\\" || e.code === "Backslash") &&
        !isEditableTarget(e.target)
      ) {
        e.preventDefault();
        toggleSidebar();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [closeMobileDrawer, delegated, narrowViewport, paletteOpen, sidebarHidden, toggleSidebar]);

  const handleThemeChange = (choice: ThemeChoice) => {
    chooseTheme(choice);
    setThemeChoice(choice);
  };

  const handleDarkThemeChange = (dark: DarkTheme) => {
    setDarkTheme(dark);
    setDarkThemeState(dark);
  };

  const handleRailPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();
    dragCleanupRef.current?.();

    const startX = e.clientX;
    const startWidth = sidebarWidth;
    let latestWidth = startWidth;
    setDraggingRail(true);

    const onMove = (ev: PointerEvent) => {
      latestWidth = clampSidebarWidth(startWidth + (ev.clientX - startX));
      setSidebarWidth(latestWidth);
    };

    const stop = () => {
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", stop);
      window.removeEventListener("pointercancel", stop);
      window.removeEventListener("blur", stop);
      dragCleanupRef.current = null;
      setDraggingRail(false);
      writeStoredSidebarWidth(latestWidth);
    };

    dragCleanupRef.current = stop;
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", stop);
    window.addEventListener("pointercancel", stop);
    window.addEventListener("blur", stop);
  };

  const handleRailDoubleClick = () => {
    setSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
    writeStoredSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
  };

  const handleRailKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      const next = clampSidebarWidth(sidebarWidth - 12);
      setSidebarWidth(next);
      writeStoredSidebarWidth(next);
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      const next = clampSidebarWidth(sidebarWidth + 12);
      setSidebarWidth(next);
      writeStoredSidebarWidth(next);
    } else if (e.key === "Home") {
      e.preventDefault();
      setSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
      writeStoredSidebarWidth(SIDEBAR_DEFAULT_WIDTH);
    }
  };

  const canControlNode = Boolean(
    daemon && daemon.running && daemon.role !== "client" && daemon.status !== "revoked",
  );
  const loggedIn = Boolean(daemon?.auth.logged_in) && !delegated;

  useEffect(() => {
    if (webMode) return onWebSignOut(() => {
      if (delegated) {
        setDaemon(null);
        setTab("overview");
        setRequestedJob(null);
        setDashboardEnded(true);
      }
      void refreshDaemon(true);
    });
  }, [webMode, delegated, refreshDaemon]);
  useEffect(() => {
    if (tab !== "jobs") setRequestedJob(null);
    if (daemon?.auth.logged_in) setDashboardEnded(false);
    if (delegated) setPaletteOpen(false);
  }, [tab, daemon?.auth.logged_in, delegated]);

  const handleNotificationsChange = useCallback((enabled: boolean) => {
    writeNotificationsEnabled(enabled);
    setNotificationsEnabled(enabled);
    if (enabled) {
      requestBrowserNotificationPermission();
    }
  }, []);

  useEffect(() => {
    if (!loggedIn || !notificationsEnabled) {
      prevJobStatesRef.current = null;
      prevNodeStatesRef.current = null;
      return;
    }

    let cancelled = false;
    let inFlight = false;
    const checkTransitions = async () => {
      if (cancelled || inFlight || document.visibilityState !== "visible") return;
      inFlight = true;
      try {
        const [jobs, fleet] = await Promise.all([
          bridgeApi.listTrackedJobs().catch(() => null),
          bridgeApi.listFleetNodes().catch(() => null),
        ]);
        if (cancelled) return;

        if (jobs) {
          const prev = prevJobStatesRef.current;
          const nextMap = new Map<string, string>();
          for (const job of jobs) {
            nextMap.set(job.job_id, job.state);
            if (prev) {
              const oldState = prev.get(job.job_id);
              if (
                oldState &&
                oldState !== job.state &&
                (oldState === "queued" || oldState === "waiting_for_node" || oldState === "running")
              ) {
                if (job.state === "completed") {
                  pushToast("Job completed", `Job ${job.job_id} finished cleanly.`, "ok");
                } else if (
                  job.state === "failed" ||
                  job.state === "cancelled" ||
                  job.state === "timed_out"
                ) {
                  const stateLabel = job.state === "timed_out" ? "timed out" : job.state;
                  pushToast(
                    `Job ${stateLabel}`,
                    `Job ${job.job_id} ended (${job.state}).`,
                    "warn",
                  );
                }
              }
            }
          }
          prevJobStatesRef.current = nextMap;
        }

        if (fleet) {
          const prev = prevNodeStatesRef.current;
          const nextMap = new Map<string, string>();
          for (const node of fleet.nodes) {
            nextMap.set(node.device_id, node.status);
            if (prev) {
              const oldStatus = prev.get(node.device_id);
              if (oldStatus && oldStatus !== "offline" && node.status === "offline") {
                const name = node.name.trim() || node.device_id;
                pushToast("Node went offline", `${name} is no longer connected to Hub.`, "warn");
              }
            }
          }
          prevNodeStatesRef.current = nextMap;
        }
      } finally {
        inFlight = false;
      }
    };

    void checkTransitions();
    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        void checkTransitions();
      }
    };
    const timer = window.setInterval(() => {
      void checkTransitions();
    }, 5000);
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [bridgeApi, loggedIn, notificationsEnabled, pushToast]);

  const handleClosePalette = useCallback(() => {
    setPaletteOpen(false);
  }, []);

  const handleRefreshDaemon = useCallback(() => {
    void refreshDaemon(true);
  }, [refreshDaemon]);

  const handleNavigateSettingsSection = useCallback(
    (section: SettingsSection) => {
      setSettingsNavRequest((prev) => ({ section, nonce: prev.nonce + 1 }));
      setTab("settings");
      closeMobileDrawer();
    },
    [closeMobileDrawer],
  );

  const handleRunEncryptedJob = useCallback(() => {
    setTab("jobs");
    setRunJobSignal((n) => n + 1);
  }, []);

  const handleControlLocalNode = useCallback(
    (action: "pause" | "resume") => {
      void bridgeApi
        .controlLocalNode(action)
        .then(() => refreshDaemon(true))
        .catch((err) => setDaemonError(err instanceof Error ? err.message : String(err)));
    },
    [bridgeApi, refreshDaemon],
  );

  const visibleNavItems = webMode
    ? NAV_ITEMS.filter((item) => item.id !== "machine")
    : NAV_ITEMS;
  const openAccountSettings = useCallback(() => {
    handleNavigateSettingsSection("account");
  }, [handleNavigateSettingsSection]);
  const browserPreview = effectiveMode === "demo";
  const activeLeaseCount = daemon
    ? (daemon.capabilities.active_lease_count ?? daemon.active_leases.length)
    : 0;
  const machineReady = Boolean(
    daemon &&
      daemon.running &&
      daemon.sharing_enabled &&
      daemon.status === "ready" &&
      !daemon.cache.disk_pressure &&
      !daemon.capabilities.in_quiet_hours,
  );
  const machineDotClass = !daemon
    ? "amber"
    : daemon.status === "revoked"
      ? "red"
      : machineReady
        ? "green"
        : "amber";
  const machineDotLabel =
    daemon?.status === "revoked"
      ? "Node revoked"
      : daemon?.capabilities.in_quiet_hours
        ? "Node in quiet hours"
        : machineReady
          ? "Node ready"
          : "Node paused or offline";

  return (
    <div
      className={`app${sidebarHidden ? " side-hidden" : ""}${narrowViewport ? " side-narrow" : ""}`}
      style={{ "--side-w": `${sidebarWidth}px` } as React.CSSProperties}
    >
      <div className="tb" data-tauri-drag-region="">
        <button
          ref={sidebarToggleRef}
          type="button"
          className="tbi"
          aria-label="Toggle sidebar"
          aria-expanded={!sidebarHidden}
          title="Toggle sidebar (⌘\)"
          onClick={toggleSidebar}
        >
          <Icon name="sidebar" size={16} />
        </button>
      </div>

      {narrowViewport && !sidebarHidden && (
        <button
          type="button"
          className="side-backdrop"
          aria-label="Close navigation drawer"
          tabIndex={-1}
          onClick={() => closeMobileDrawer(true)}
        />
      )}

      <aside className="side" aria-label="Primary navigation">
        {!delegated && <button
          type="button"
          className="search"
          aria-label="Quick jump"
          onClick={openPalette}
        >
          <Icon name="search" size={13} />
          <span>Quick jump</span>
          <kbd>⌘K</kbd>
        </button>}

        <nav className="side-nav">
          <div className="grp">Compute</div>
          {visibleNavItems.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav ${active ? "on" : ""}`}
                aria-current={active ? "page" : undefined}
                onClick={() => {
                  setTab(item.id);
                  closeMobileDrawer();
                }}
              >
                <Icon name={item.icon} />
                <span className="lbl">{delegated && item.id === "jobs" ? "Jobs" : item.label}</span>
                {item.id === "machine" && daemon && (
                  <span className="nav-right">
                    {activeLeaseCount > 0 && <span className="n">{activeLeaseCount}</span>}
                    <span
                      className={`dot ${machineDotClass}`}
                      aria-label={machineDotLabel}
                    />
                  </span>
                )}
              </button>
            );
          })}
          {delegated ? <button className="nav bottom" onClick={() => void bridgeApi.signOutAccount(false)}>
            <Icon name="user" />Leave dashboard
          </button> : <button
            type="button"
            className={`nav bottom ${tab === SETTINGS_ITEM.id ? "on" : ""}`}
            aria-current={tab === SETTINGS_ITEM.id ? "page" : undefined}
            onClick={() => {
              setTab(SETTINGS_ITEM.id);
              closeMobileDrawer();
            }}
          >
            <Icon name={SETTINGS_ITEM.icon} />
            <span className="lbl">{SETTINGS_ITEM.label}</span>
          </button>}
        </nav>
      </aside>

      <div
        className={`sbrail${draggingRail ? " dragging" : ""}`}
        role="separator"
        aria-orientation="vertical"
        aria-label="Resize sidebar"
        aria-valuemin={SIDEBAR_MIN_WIDTH}
        aria-valuemax={SIDEBAR_MAX_WIDTH}
        aria-valuenow={sidebarWidth}
        tabIndex={0}
        onPointerDown={handleRailPointerDown}
        onDoubleClick={handleRailDoubleClick}
        onKeyDown={handleRailKeyDown}
      />

      <main ref={sheetRef} className="sheet">
        {!webMode && daemon && !daemon.running && (
          <div className="banner-wrap">
            <div className="ask" role="status">
              <span className="lab">
                <Icon name="cloudoff" small />
                {browserPreview ? "Daemon offline (browser preview)" : "Daemon offline"}
              </span>
              <span className="msg">
                {browserPreview
                  ? "Browser preview · launch Desktop or run "
                  : "Daemon IPC unreachable · run "}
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

        {webMode && loginFailed && !daemon?.auth.logged_in && (
          <p className="ask error" role="alert">Sign-in was cancelled or expired. Start again from Compute.</p>
        )}
        {dashboardEnded && !daemon?.auth.logged_in && <p className="ask" role="status">Dashboard access ended. Sign in again to continue.</p>}
        {(tab === "overview" || (delegated && tab === "settings")) && <OverviewView
          key={JSON.stringify([daemon?.auth.account_id, daemon?.auth.device_id, daemon?.auth.hub_url, Boolean(delegated)])}
          daemon={daemon} api={bridgeApi} web={webMode} delegated={delegated}
          connect={openAccountSettings} navigate={setTab}
          openJob={(id) => { setRequestedJob(id); setTab("jobs"); }}
        />}
        {delegated && (tab === "fleet" || tab === "jobs") && <DashboardView tab={tab} key={tab} initialJob={requestedJob} />}
        {!delegated && tab === "fleet" && (
          <FleetView
            daemon={daemon}
            bridgeApi={bridgeApi}
            runtimeMode={effectiveMode}
            onConnectHub={openAccountSettings}
          />
        )}
        {!webMode && tab === "machine" && (
          <MachineView daemon={daemon} onDaemonChange={applyDaemonChange} bridgeApi={bridgeApi} />
        )}
        {!delegated && tab === "jobs" && (
          <JobsView
            daemon={daemon}
            bridgeApi={bridgeApi}
            key={requestedJob}
            initialJob={requestedJob}
            openRunModalSignal={runJobSignal}
            runtimeMode={effectiveMode}
            onConnectHub={openAccountSettings}
          />
        )}
        {!delegated && tab === "settings" && (
          <SettingsView
            daemon={daemon}
            themeChoice={themeChoice}
            darkTheme={darkTheme}
            onThemeChange={handleThemeChange}
            onDarkThemeChange={handleDarkThemeChange}
            onRefreshDaemon={() => refreshDaemon(true)}
            notificationsEnabled={notificationsEnabled}
            onNotificationsChange={handleNotificationsChange}
            initialSection={settingsNavRequest.section}
            sectionNonce={settingsNavRequest.nonce}
            runtimeMode={effectiveMode}
            bridgeApi={bridgeApi}
          />
        )}
      </main>

      {toasts.length > 0 && (
        <div className="toast-stack" aria-label="Notifications">
          {toasts.map((toast) => (
            <div key={toast.id} className={`toast-card ${toast.tone}`} role="status">
              <div className="toast-body">
                <b>{toast.title}</b>
                <span>{toast.body}</span>
              </div>
              <button
                type="button"
                className="ghost"
                aria-label={`Dismiss ${toast.title}`}
                onClick={() => dismissToast(toast.id)}
              >
                ×
              </button>
            </div>
          ))}
        </div>
      )}

      {!delegated && <CommandPalette
        open={paletteOpen}
        onClose={handleClosePalette}
        bridgeApi={bridgeApi}
        daemon={daemon}
        webMode={webMode}
        loggedIn={loggedIn}
        canControlNode={canControlNode}
        sidebarHidden={sidebarHidden}
        themeChoice={themeChoice}
        onThemeChange={handleThemeChange}
        onNavigateTab={(target, jobId) => {
          setRequestedJob(jobId ?? null);
          setTab(target);
        }}
        onNavigateSettingsSection={handleNavigateSettingsSection}
        onToggleSidebar={toggleSidebar}
        onRefreshDaemon={handleRefreshDaemon}
        onRunEncryptedJob={handleRunEncryptedJob}
        onControlLocalNode={handleControlLocalNode}
      />}
    </div>
  );
}

export default App;
