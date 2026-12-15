import { useEffect, useMemo, useRef, useState } from "react";
import type { NavTab } from "../App";
import type { ComputeBridge } from "../lib/bridge";
import { resolveTheme, type ThemeChoice } from "../lib/theme";
import type { DaemonStatusView, JobStatusResponse, RegisteredNode } from "../lib/types";
import type { SettingsSection } from "../views/SettingsView";
import { Icon, type IconName } from "./Icon";

const MAX_LIVE_ITEMS = 5;
const LISTBOX_ID = "cmdk-listbox";

interface PaletteItem {
  id: string;
  label: string;
  keywords: string;
  hint?: string;
  icon: IconName;
  run: () => void;
}

interface PaletteGroup {
  id: string;
  label: string;
  items: PaletteItem[];
}

export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  bridgeApi: ComputeBridge;
  daemon: DaemonStatusView | null;
  webMode: boolean;
  loggedIn: boolean;
  canControlNode: boolean;
  sidebarHidden: boolean;
  themeChoice: ThemeChoice;
  onThemeChange: (choice: ThemeChoice) => void;
  onNavigateTab: (tab: NavTab, jobId?: string) => void;
  onNavigateSettingsSection: (section: SettingsSection) => void;
  onToggleSidebar: () => void;
  onRefreshDaemon: () => void;
  onRunEncryptedJob: () => void;
  onControlLocalNode: (action: "pause" | "resume") => void;
}

function matchesQuery(item: PaletteItem, query: string): boolean {
  if (!query) return true;
  return (
    item.label.toLowerCase().includes(query) ||
    item.keywords.toLowerCase().includes(query) ||
    (item.hint ? item.hint.toLowerCase().includes(query) : false)
  );
}

export function CommandPalette({
  open,
  onClose,
  bridgeApi,
  daemon,
  webMode,
  loggedIn,
  canControlNode,
  sidebarHidden,
  themeChoice,
  onThemeChange,
  onNavigateTab,
  onNavigateSettingsSection,
  onToggleSidebar,
  onRefreshDaemon,
  onRunEncryptedJob,
  onControlLocalNode,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [fleetNodes, setFleetNodes] = useState<RegisteredNode[]>([]);
  const [trackedJobs, setTrackedJobs] = useState<JobStatusResponse[]>([]);

  const inputRef = useRef<HTMLInputElement>(null);
  const optionRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const wasOpenRef = useRef(false);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const executedRef = useRef(false);

  useEffect(() => {
    if (open && !wasOpenRef.current) {
      executedRef.current = false;
      previousFocusRef.current =
        document.activeElement instanceof HTMLElement ? document.activeElement : null;
      setQuery("");
      setActiveIndex(0);
      inputRef.current?.focus();
    } else if (!open && wasOpenRef.current) {
      if (!executedRef.current && previousFocusRef.current?.isConnected) {
        previousFocusRef.current.focus();
      }
      previousFocusRef.current = null;
      executedRef.current = false;
    }
    wasOpenRef.current = open;
  }, [open]);

  useEffect(() => {
    if (!loggedIn) {
      setFleetNodes([]);
      setTrackedJobs([]);
      return;
    }
    if (!open) return;

    let cancelled = false;
    void Promise.all([
      bridgeApi.listFleetNodes().catch(() => null),
      bridgeApi.listTrackedJobs().catch(() => null),
    ]).then(([fleet, jobs]) => {
      if (cancelled) return;
      if (fleet) {
        setFleetNodes(fleet.nodes);
      }
      if (jobs) {
        setTrackedJobs(jobs);
      }
    });

    return () => {
      cancelled = true;
    };
  }, [bridgeApi, loggedIn, open]);

  const effectiveTheme = resolveTheme(themeChoice);
  const localDeviceId = daemon?.auth.device_id ?? "";
  const sharingEnabled = daemon?.sharing_enabled ?? true;

  const visibleGroups = useMemo<PaletteGroup[]>(() => {
    const q = query.trim().toLowerCase();

    const actionItems: PaletteItem[] = [
      {
        id: "act-toggle-theme",
        label: "Toggle theme",
        keywords: "theme light dark dim appearance color mode",
        icon: effectiveTheme === "light" ? "moon" : "sun",
        run: () => onThemeChange(effectiveTheme === "light" ? "dark" : "light"),
      },
    ];

    if (loggedIn && !webMode) {
      actionItems.push({
        id: "act-run-job",
        label: "Run encrypted job",
        keywords: "run new job submit execute command container launch encrypted job",
        icon: "plus",
        run: onRunEncryptedJob,
      });
    }

    if (canControlNode && !webMode) {
      if (sharingEnabled) {
        actionItems.push({
          id: "act-pause",
          label: "Pause sharing",
          keywords: "pause node stop leases sharing",
          icon: "pause",
          run: () => onControlLocalNode("pause"),
        });
      } else {
        actionItems.push({
          id: "act-resume",
          label: "Resume sharing",
          keywords: "resume start node sharing",
          icon: "play",
          run: () => onControlLocalNode("resume"),
        });
      }
    }

    actionItems.push(
      {
        id: "act-refresh",
        label: webMode ? "Refresh session status" : "Refresh daemon status",
        keywords: "reload sync telemetry ipc hub",
        icon: "refresh",
        run: onRefreshDaemon,
      },
      {
        id: "act-toggle-sidebar",
        label: sidebarHidden ? "Show sidebar" : "Hide sidebar",
        keywords: "toggle sidebar collapse expand",
        hint: "⌘\\",
        icon: "sidebar",
        run: onToggleSidebar,
      },
    );

    const navigateItems: PaletteItem[] = [
      {
        id: "nav-overview",
        label: "Overview",
        keywords: "capacity activity queue failure",
        icon: "activity",
        run: () => onNavigateTab("overview"),
      },
      {
        id: "nav-fleet",
        label: "Fleet",
        keywords: "nodes machines remote cluster",
        icon: "cpu",
        run: () => onNavigateTab("fleet"),
      },
      ...(webMode
        ? []
        : [
            {
              id: "nav-machine",
              label: "This Machine",
              keywords: "local node telemetry cpu ram gpu leases",
              icon: "laptop" as IconName,
              run: () => onNavigateTab("machine"),
            },
          ]),
      {
        id: "nav-jobs",
        label: "Jobs & Logs",
        keywords: "shards encrypted logs tasks",
        icon: "term",
        run: () => onNavigateTab("jobs"),
      },
    ];

    const settingsItems: PaletteItem[] = [
      {
        id: "settings-account",
        label: "Account",
        keywords: "settings account sign in device approval pairing",
        icon: "user",
        run: () => onNavigateSettingsSection("account"),
      },
      {
        id: "settings-appearance",
        label: "Appearance",
        keywords: "settings theme light dark dim palette notifications",
        icon: "sliders",
        run: () => onNavigateSettingsSection("appearance"),
      },
      {
        id: "settings-mcp",
        label: "MCP & Agents",
        keywords: "settings mcp claude cursor windsurf agents",
        icon: "plug",
        run: () => onNavigateSettingsSection("mcp"),
      },
      {
        id: "settings-about",
        label: "About",
        keywords: "settings about version info",
        icon: "info",
        run: () => onNavigateSettingsSection("about"),
      },
    ];

    const groups: PaletteGroup[] = [
      { id: "actions", label: "Actions", items: actionItems.filter((item) => matchesQuery(item, q)) },
      {
        id: "navigate",
        label: "Navigate",
        items: navigateItems.filter((item) => matchesQuery(item, q)),
      },
      {
        id: "settings",
        label: "Settings",
        items: settingsItems.filter((item) => matchesQuery(item, q)),
      },
    ];

    if (loggedIn && fleetNodes.length > 0) {
      const machineItems = fleetNodes
        .map<PaletteItem>((node) => {
          const isLocal = !webMode && Boolean(localDeviceId) && node.device_id === localDeviceId;
          return {
            id: `machine-${node.device_id}`,
            label: node.name.trim() || node.device_id,
            hint: node.status,
            icon: isLocal ? "laptop" : "cpu",
            keywords: `${node.device_id} ${node.capabilities.os} ${node.capabilities.arch} ${node.status} ${node.role} machine node`,
            run: () => onNavigateTab(isLocal ? "machine" : "fleet"),
          };
        })
        .filter((item) => matchesQuery(item, q))
        .slice(0, MAX_LIVE_ITEMS);

      groups.push({ id: "machines", label: "Machines", items: machineItems });
    }

    if (loggedIn && trackedJobs.length > 0) {
      const jobItems = trackedJobs
        .map<PaletteItem>((job) => ({
          id: `job-${job.job_id}`,
          label: job.job_id,
          hint: job.state,
          icon: "term",
          keywords: `${job.job_id} ${job.state} ${job.kind} ${job.priority} job task`,
          run: () => onNavigateTab("jobs", job.job_id),
        }))
        .filter((item) => matchesQuery(item, q))
        .slice(0, MAX_LIVE_ITEMS);

      groups.push({ id: "jobs", label: "Jobs", items: jobItems });
    }

    return groups.filter((group) => group.items.length > 0);
  }, [
    canControlNode,
    effectiveTheme,
    fleetNodes,
    localDeviceId,
    loggedIn,
    onControlLocalNode,
    onNavigateSettingsSection,
    onNavigateTab,
    onRefreshDaemon,
    onRunEncryptedJob,
    onThemeChange,
    onToggleSidebar,
    query,
    sharingEnabled,
    sidebarHidden,
    trackedJobs,
    webMode,
  ]);

  const flatItems = useMemo(
    () => visibleGroups.flatMap((group) => group.items),
    [visibleGroups],
  );

  const clampedIndex = flatItems.length === 0 ? 0 : Math.min(activeIndex, flatItems.length - 1);
  const activeItem = flatItems[clampedIndex];
  const activeOptionId = activeItem ? `cmdk-opt-${activeItem.id}` : undefined;

  useEffect(() => {
    if (!open || !activeItem) return;
    const el = optionRefs.current.get(activeItem.id);
    el?.scrollIntoView?.({ block: "nearest" });
  }, [activeItem, open]);

  if (!open) return null;

  const runItem = (item: PaletteItem) => {
    executedRef.current = true;
    onClose();
    item.run();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Tab") {
      e.preventDefault();
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (flatItems.length > 0) {
        setActiveIndex((clampedIndex + 1) % flatItems.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (flatItems.length > 0) {
        setActiveIndex((clampedIndex - 1 + flatItems.length) % flatItems.length);
      }
      return;
    }
    if (e.key === "Enter") {
      e.preventDefault();
      if (activeItem) {
        runItem(activeItem);
      }
    }
  };

  let runningIndex = 0;

  return (
    <div
      className="cmdk-backdrop"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        className="cmdk"
        role="dialog"
        aria-modal="true"
        aria-label="Quick jump palette"
        onKeyDown={handleKeyDown}
      >
        <div className="cmdk-head">
          <Icon name="search" size={16} />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-autocomplete="list"
            aria-label="Quick jump search"
            aria-controls={LISTBOX_ID}
            aria-activedescendant={activeOptionId}
            placeholder="Search or jump…"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
          />
        </div>

        <div id={LISTBOX_ID} className="cmdk-list" role="listbox" aria-label="Quick jump results">
          {visibleGroups.length === 0 ? (
            <div className="cmdk-empty">No matching views or actions</div>
          ) : (
            visibleGroups.map((group) => {
              const groupLabelId = `cmdk-group-${group.id}`;
              return (
                <div
                  key={group.id}
                  className="cmdk-group"
                  role="group"
                  aria-labelledby={groupLabelId}
                >
                  <div id={groupLabelId} className="cmdk-group-label">
                    {group.label}
                  </div>
                  {group.items.map((item) => {
                    const idx = runningIndex++;
                    const selected = idx === clampedIndex;
                    return (
                      <button
                        key={item.id}
                        id={`cmdk-opt-${item.id}`}
                        ref={(node) => {
                          if (node) {
                            optionRefs.current.set(item.id, node);
                          } else {
                            optionRefs.current.delete(item.id);
                          }
                        }}
                        type="button"
                        role="option"
                        tabIndex={-1}
                        aria-selected={selected}
                        className={`cmdk-item${selected ? " on" : ""}`}
                        onMouseEnter={() => setActiveIndex(idx)}
                        onClick={() => runItem(item)}
                      >
                        <Icon name={item.icon} size={16} />
                        <span className="cmdk-item-label">{item.label}</span>
                        {item.hint && <span className="cmdk-hint">{item.hint}</span>}
                      </button>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>

        <div className="cmdk-foot" aria-label="Keyboard shortcuts">
          <span className="cmdk-foot-hint">
            <span className="cmdk-foot-keys">
              <kbd>↑</kbd>
              <kbd>↓</kbd>
            </span>
            <span>Navigate</span>
          </span>
          <span className="cmdk-foot-hint">
            <kbd>Enter</kbd>
            <span>Select</span>
          </span>
          <span className="cmdk-foot-hint">
            <kbd>Esc</kbd>
            <span>Close</span>
          </span>
        </div>
      </div>
    </div>
  );
}
