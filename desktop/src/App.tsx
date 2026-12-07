import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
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
import { FleetView } from "./views/FleetView";
import { JobsView } from "./views/JobsView";
import { MachineView } from "./views/MachineView";
import { SettingsView, type SettingsSection } from "./views/SettingsView";

export type NavTab = "fleet" | "machine" | "jobs" | "settings";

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
  { id: "fleet", label: "Fleet", icon: "cpu" },
  { id: "machine", label: "This Machine", icon: "laptop" },
  { id: "jobs", label: "Jobs & Logs", icon: "term" },
];

const SETTINGS_ITEM: { id: NavTab; label: string; icon: IconName } = {
  id: "settings",
  label: "Settings",
  icon: "gear",
};

interface PaletteCommand {
  id: string;
  label: string;
  keywords: string;
  hint: string;
  icon: IconName;
  run: () => void;
}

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
}: {
  bridgeApi?: ComputeBridge;
  runtimeMode?: RuntimeMode;
}) {
  const effectiveMode: RuntimeMode =
    runtimeMode ?? (bridgeApi === bridge ? getRuntimeMode() : "desktop");
  const webMode = effectiveMode === "web";
  const [tab, setTab] = useState<NavTab>(() => (webMode ? "fleet" : "machine"));
  const [settingsNavRequest, setSettingsNavRequest] = useState<{
    section: SettingsSection;
    nonce: number;
  }>({ section: "account", nonce: 0 });
  const [daemon, setDaemon] = useState<DaemonStatusView | null>(null);
  const [daemonError, setDaemonError] = useState<string | null>(null);
  const [themeChoice, setThemeChoice] = useState<ThemeChoice>(() => readStoredChoice());
  const [darkTheme, setDarkThemeState] = useState<DarkTheme>(() => readDarkTheme());
  const [narrowViewport, setNarrowViewport] = useState<boolean>(() => readIsNarrowViewport());
  const [sidebarHidden, setSidebarHidden] = useState<boolean>(() => readIsNarrowViewport());
  const [sidebarWidth, setSidebarWidth] = useState<number>(() => readStoredSidebarWidth());
  const [draggingRail, setDraggingRail] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState("");
  const [paletteIndex, setPaletteIndex] = useState(0);
  const [runJobSignal, setRunJobSignal] = useState(0);
  const [notificationsEnabled, setNotificationsEnabled] = useState<boolean>(() =>
    readNotificationsEnabled(),
  );
  const [toasts, setToasts] = useState<
    Array<{ id: number; title: string; body: string; tone: "ok" | "warn" }>
  >([]);

  const sheetRef = useRef<HTMLElement>(null);
  const sidebarToggleRef = useRef<HTMLButtonElement>(null);
  const paletteInputRef = useRef<HTMLInputElement>(null);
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
    resetScrollTop(sheet);
    for (const scroller of sheet.querySelectorAll(
      ":scope > .pad, :scope > .split > .l, :scope > .split > .r",
    )) {
      resetScrollTop(scroller);
    }
  }, [tab]);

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
    if (paletteOpen) {
      setPaletteQuery("");
      setPaletteIndex(0);
      paletteInputRef.current?.focus();
    }
  }, [paletteOpen]);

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
        e.key.toLowerCase() === "k"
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
  }, [closeMobileDrawer, narrowViewport, paletteOpen, sidebarHidden, toggleSidebar]);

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
  const loggedIn = Boolean(daemon?.auth.logged_in);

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

  const paletteCommands = useMemo<PaletteCommand[]>(() => {
    const cmds: PaletteCommand[] = [
      {
        id: "nav-fleet",
        label: "Fleet",
        keywords: "nodes machines remote cluster",
        hint: "Jump",
        icon: "cpu",
        run: () => setTab("fleet"),
      },
      ...(webMode
        ? []
        : [
            {
              id: "nav-machine",
              label: "This Machine",
              keywords: "local node telemetry cpu ram gpu leases",
              hint: "Jump",
              icon: "laptop" as IconName,
              run: () => setTab("machine"),
            },
          ]),
      {
        id: "nav-jobs",
        label: "Jobs & Logs",
        keywords: "shards encrypted logs tasks",
        hint: "Jump",
        icon: "term",
        run: () => setTab("jobs"),
      },
      {
        id: "nav-settings",
        label: "Settings",
        keywords: "account theme appearance mcp about",
        hint: "Jump",
        icon: "gear",
        run: () => setTab("settings"),
      },
      {
        id: "act-toggle-sidebar",
        label: sidebarHidden ? "Show sidebar" : "Hide sidebar",
        keywords: "toggle sidebar collapse expand",
        hint: "⌘\\",
        icon: "sidebar",
        run: toggleSidebar,
      },
      {
        id: "act-refresh",
        label: webMode ? "Refresh session status" : "Refresh daemon status",
        keywords: "reload sync telemetry ipc hub",
        hint: "Action",
        icon: "refresh",
        run: () => {
          void refreshDaemon(true);
        },
      },
    ];

    if (loggedIn && !webMode) {
      cmds.push({
        id: "act-run-job",
        label: "Run new job…",
        keywords: "submit execute command container launch encrypted job",
        hint: "Action",
        icon: "plus",
        run: () => {
          setTab("jobs");
          setRunJobSignal((n) => n + 1);
        },
      });
    }

    if (canControlNode && !webMode) {
      cmds.push(
        {
          id: "act-pause",
          label: "Pause sharing",
          keywords: "pause node stop leases",
          hint: "Node",
          icon: "pause",
          run: () => {
            void bridgeApi
              .controlLocalNode("pause")
              .then(() => refreshDaemon(true))
              .catch((err) =>
                setDaemonError(err instanceof Error ? err.message : String(err)),
              );
          },
        },
        {
          id: "act-resume",
          label: "Resume sharing",
          keywords: "resume start node sharing",
          hint: "Node",
          icon: "play",
          run: () => {
            void bridgeApi
              .controlLocalNode("resume")
              .then(() => refreshDaemon(true))
              .catch((err) =>
                setDaemonError(err instanceof Error ? err.message : String(err)),
              );
          },
        },
      );
    }

    return cmds;
  }, [bridgeApi, canControlNode, loggedIn, refreshDaemon, sidebarHidden, toggleSidebar, webMode]);

  const filteredPalette = useMemo(() => {
    const q = paletteQuery.trim().toLowerCase();
    if (!q) return paletteCommands;
    return paletteCommands.filter(
      (cmd) =>
        cmd.label.toLowerCase().includes(q) || cmd.keywords.toLowerCase().includes(q),
    );
  }, [paletteCommands, paletteQuery]);

  const clampedPaletteIndex =
    filteredPalette.length === 0 ? 0 : Math.min(paletteIndex, filteredPalette.length - 1);

  const runPaletteItem = (cmd: PaletteCommand) => {
    setPaletteOpen(false);
    cmd.run();
  };

  const handlePaletteKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      setPaletteOpen(false);
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (filteredPalette.length > 0) {
        setPaletteIndex((clampedPaletteIndex + 1) % filteredPalette.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (filteredPalette.length > 0) {
        setPaletteIndex(
          (clampedPaletteIndex - 1 + filteredPalette.length) % filteredPalette.length,
        );
      }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      const target = filteredPalette[clampedPaletteIndex];
      if (target) {
        runPaletteItem(target);
      }
    }
  };

  const visibleNavItems = webMode
    ? NAV_ITEMS.filter((item) => item.id !== "machine")
    : NAV_ITEMS;
  const openAccountSettings = useCallback(() => {
    setSettingsNavRequest((prev) => ({ section: "account", nonce: prev.nonce + 1 }));
    setTab("settings");
    closeMobileDrawer();
  }, [closeMobileDrawer]);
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
        <button
          type="button"
          className="search"
          aria-label="Quick jump"
          onClick={openPalette}
        >
          <Icon name="search" size={13} />
          <span>Quick jump</span>
          <kbd>⌘K</kbd>
        </button>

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
                <span className="lbl">{item.label}</span>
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
          <button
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
          </button>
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

        {tab === "fleet" && (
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
        {tab === "jobs" && (
          <JobsView
            daemon={daemon}
            bridgeApi={bridgeApi}
            openRunModalSignal={runJobSignal}
            runtimeMode={effectiveMode}
            onConnectHub={openAccountSettings}
          />
        )}
        {tab === "settings" && (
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

      {paletteOpen && (
        <div
          className="cmdk-backdrop"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) {
              setPaletteOpen(false);
            }
          }}
        >
          <div
            className="cmdk"
            role="dialog"
            aria-modal="true"
            aria-label="Quick jump palette"
            onKeyDown={handlePaletteKeyDown}
          >
            <div className="cmdk-head">
              <Icon name="search" size={14} />
              <input
                ref={paletteInputRef}
                type="text"
                aria-label="Quick jump search"
                placeholder="Jump to view or run action..."
                value={paletteQuery}
                onChange={(e) => {
                  setPaletteQuery(e.target.value);
                  setPaletteIndex(0);
                }}
              />
            </div>
            <div className="cmdk-list" role="listbox" aria-label="Quick jump results">
              {filteredPalette.length === 0 ? (
                <div className="cmdk-empty">No matching views or actions</div>
              ) : (
                filteredPalette.map((cmd, idx) => (
                  <button
                    key={cmd.id}
                    type="button"
                    role="option"
                    aria-selected={idx === clampedPaletteIndex}
                    className={`cmdk-item${idx === clampedPaletteIndex ? " on" : ""}`}
                    onMouseEnter={() => setPaletteIndex(idx)}
                    onClick={() => runPaletteItem(cmd)}
                  >
                    <Icon name={cmd.icon} small />
                    <span>{cmd.label}</span>
                    <span className="cmdk-hint">{cmd.hint}</span>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
