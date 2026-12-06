import type {
  DeviceRole,
  JobPriority,
  JobState,
  NodeStatus,
  PolitenessMode,
  SandboxKind,
  ShardState,
} from "./types";

const GIB = 1024 ** 3;
const MIB = 1024 ** 2;
const KIB = 1024;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes >= GIB) {
    const val = bytes / GIB;
    return `${val >= 10 || Number.isInteger(val) ? Math.round(val) : val.toFixed(1)} GiB`;
  }
  if (bytes >= MIB) return `${Math.round(bytes / MIB)} MiB`;
  if (bytes >= KIB) return `${Math.round(bytes / KIB)} KiB`;
  return `${bytes} B`;
}

export function formatDurationSecs(secs: number): string {
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const rem = mins % 60;
  return rem === 0 ? `${hrs}h` : `${hrs}h ${rem}m`;
}

export function shortId(id: string, keep = 12): string {
  if (id.length <= keep) return id;
  return `${id.slice(0, keep)}…`;
}

export type Tone = "neutral" | "on" | "amber" | "red";

export function nodeStatusTone(status: NodeStatus): Tone {
  switch (status) {
    case "ready":
      return "on";
    case "paused":
    case "draining":
    case "connecting":
      return "amber";
    case "revoked":
      return "red";
    case "offline":
      return "neutral";
  }
}

export function jobStateTone(state: JobState): Tone {
  switch (state) {
    case "completed":
      return "on";
    case "running":
    case "queued":
    case "waiting_for_node":
      return "amber";
    case "failed":
    case "timed_out":
    case "cancelled":
      return "red";
  }
}

export function shardStateTone(state: ShardState): Tone {
  switch (state) {
    case "completed":
      return "on";
    case "leased":
    case "staging":
    case "running":
    case "uploading":
    case "queued":
    case "waiting_for_node":
      return "amber";
    case "failed":
    case "timed_out":
    case "unknown_outcome":
    case "cancelled":
      return "red";
    case "skipped":
      return "neutral";
  }
}

export function roleLabel(role: DeviceRole): string {
  switch (role) {
    case "client":
      return "Client";
    case "node":
      return "Node";
    case "both":
      return "Both";
  }
}

export function politenessLabel(mode: PolitenessMode): string {
  switch (mode) {
    case "dedicated":
      return "Dedicated";
    case "shared":
      return "Shared";
    case "idle_only":
      return "Idle-only";
  }
}

export function sandboxLabel(kind: SandboxKind): string {
  switch (kind) {
    case "container":
      return "Container";
    case "process":
      return "Process";
  }
}

export function priorityLabel(priority: JobPriority): string {
  switch (priority) {
    case "interactive":
      return "Urgent";
    case "batch":
      return "Normal";
    case "background":
      return "Background";
  }
}

export function statusLabel(value: string): string {
  return value
    .split("_")
    .map((part) => (part ? part[0]!.toUpperCase() + part.slice(1) : part))
    .join(" ");
}
