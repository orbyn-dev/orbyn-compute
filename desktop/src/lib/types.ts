export type { ActiveLeaseRef } from "../../../crates/compute-contracts/bindings/ActiveLeaseRef";
export type { AffectedTarget } from "../../../crates/compute-contracts/bindings/AffectedTarget";
export type { AuthStatusView } from "../../../crates/compute-contracts/bindings/AuthStatusView";
export type { BisectCommitOutcome } from "../../../crates/compute-contracts/bindings/BisectCommitOutcome";
export type { BisectFirstBad } from "../../../crates/compute-contracts/bindings/BisectFirstBad";
export type { BisectResult } from "../../../crates/compute-contracts/bindings/BisectResult";
export type { BisectTestedCommit } from "../../../crates/compute-contracts/bindings/BisectTestedCommit";
export type { CacheEcosystem } from "../../../crates/compute-contracts/bindings/CacheEcosystem";
export type { CacheMode } from "../../../crates/compute-contracts/bindings/CacheMode";
export type { CacheMountPolicy } from "../../../crates/compute-contracts/bindings/CacheMountPolicy";
export type { CacheMountSpec } from "../../../crates/compute-contracts/bindings/CacheMountSpec";
export type { CacheStatusView } from "../../../crates/compute-contracts/bindings/CacheStatusView";
export type { CacheTierStats } from "../../../crates/compute-contracts/bindings/CacheTierStats";
export type { CreatePairingCodeResponse } from "../../../crates/compute-contracts/bindings/CreatePairingCodeResponse";
import type { DaemonStatusView as NativeStatus } from "../../../crates/compute-contracts/bindings/DaemonStatusView";
export type DaemonStatusView = NativeStatus & { webScope?: "compute:read" };
export type { DeviceRole } from "../../../crates/compute-contracts/bindings/DeviceRole";
export type { JobKind } from "../../../crates/compute-contracts/bindings/JobKind";
export type { JobPriority } from "../../../crates/compute-contracts/bindings/JobPriority";
export type { JobSpec } from "../../../crates/compute-contracts/bindings/JobSpec";
export type { JobState } from "../../../crates/compute-contracts/bindings/JobState";
export type { JobStatusResponse } from "../../../crates/compute-contracts/bindings/JobStatusResponse";
export type { NodeBudget } from "../../../crates/compute-contracts/bindings/NodeBudget";
export type { NodeCapabilities } from "../../../crates/compute-contracts/bindings/NodeCapabilities";
export type { NodeCeiling } from "../../../crates/compute-contracts/bindings/NodeCeiling";
export type { NodeControlAction } from "../../../crates/compute-contracts/bindings/NodeControlAction";
export type { NodeListResponse } from "../../../crates/compute-contracts/bindings/NodeListResponse";
export type { NodePolicyFile } from "../../../crates/compute-contracts/bindings/NodePolicyFile";
export type { NodeStatus } from "../../../crates/compute-contracts/bindings/NodeStatus";
export type { PolitenessMode } from "../../../crates/compute-contracts/bindings/PolitenessMode";
export type { PresetCategory } from "../../../crates/compute-contracts/bindings/PresetCategory";
export type { QueueStatusResponse } from "../../../crates/compute-contracts/bindings/QueueStatusResponse";
export type { QuietHoursPolicy } from "../../../crates/compute-contracts/bindings/QuietHoursPolicy";
export type { RegisteredNode } from "../../../crates/compute-contracts/bindings/RegisteredNode";
export type { SandboxKind } from "../../../crates/compute-contracts/bindings/SandboxKind";
export type { ShardConstraints } from "../../../crates/compute-contracts/bindings/ShardConstraints";
export type { ShardState } from "../../../crates/compute-contracts/bindings/ShardState";
export type { ShardStatusView } from "../../../crates/compute-contracts/bindings/ShardStatusView";
export type { SnapshotLineage } from "../../../crates/compute-contracts/bindings/SnapshotLineage";
export type { TelemetryCacheTiers } from "../../../crates/compute-contracts/bindings/TelemetryCacheTiers";
export type { TelemetryFailureItem } from "../../../crates/compute-contracts/bindings/TelemetryFailureItem";
export type { TelemetryNodeSummary } from "../../../crates/compute-contracts/bindings/TelemetryNodeSummary";
export type { TelemetrySample } from "../../../crates/compute-contracts/bindings/TelemetrySample";
export type { TelemetrySummary } from "../../../crates/compute-contracts/bindings/TelemetrySummary";
export type { UpdateJobPriorityRequest } from "../../../crates/compute-contracts/bindings/UpdateJobPriorityRequest";
export type { WakeNodeResponse } from "../../../crates/compute-contracts/bindings/WakeNodeResponse";
export type { WorkloadPresetView } from "../../../crates/compute-contracts/bindings/WorkloadPresetView";

import type { CacheStatusView } from "../../../crates/compute-contracts/bindings/CacheStatusView";
import type { JobPriority } from "../../../crates/compute-contracts/bindings/JobPriority";
import type { SandboxKind } from "../../../crates/compute-contracts/bindings/SandboxKind";

export interface PruneCacheResult {
  reclaimed_bytes: number;
  cache: CacheStatusView;
}

export interface DecryptedLogEntry {
  shard_id: string;
  lease_id: number;
  seq: number;
  text: string;
}

export interface DecryptedLogsPage {
  job_id: string;
  entries: DecryptedLogEntry[];
  next_cursor?: number | null;
  has_more: boolean;
}

export interface McpConfigSnippet {
  command: string;
  args: string[];
  json: string;
}

export interface RunJobRequest {
  command: string[];
  image?: string;
  sync_dir?: string;
  priority: JobPriority;
  target_device_id?: string;
  timeout_secs?: number;
  requires_gpu?: boolean;
  min_vram_gib?: number;
}

export interface JobArtifactEntry {
  path: string;
  size_bytes: number;
  shard_name: string;
  preview_text?: string | null;
}

export interface DownloadArtifactsResult {
  output_dir: string;
  file_count: number;
  total_bytes: number;
}

export interface ServiceStatusView {
  installed: boolean;
  platform: string;
  detail: string;
}

export interface SignInAccountRequest {
  email: string;
  password: string;
  engine_url: string;
  hub_url: string;
  device_name?: string;
}

export interface SignUpAccountRequest {
  email: string;
  password: string;
  engine_url: string;
  hub_url: string;
  device_name?: string;
  invite_code?: string;
}

export interface AuthSummary {
  account_id: string;
  device_id: string;
  device_name: string;
  email: string;
  engine_url: string;
  hub_url: string;
  email_verified?: boolean;
}

export interface ShellSessionInfo {
  session_id: string;
  device_id: string;
  sandbox: SandboxKind;
}

export interface ShellOutputEvent {
  session_id: string;
  data: string;
}

export interface ShellClosedEvent {
  session_id: string;
  exit_code?: number | null;
  reason?: string | null;
}

export interface McpClientStatus {
  id: string;
  name: string;
  config_path: string;
  detected: boolean;
  configured: boolean;
  detail: string;
}

export type RuntimeMode = "desktop" | "demo" | "web";

export interface ConnectWebHubRequest {
  hubUrl: string;
  token: string;
  engineUrl?: string;
  label?: string;
}

/** One account device as Settings → Account shows it (`compute_node::approval::AccountDeviceView`). */
export interface AccountDeviceView {
  id: string;
  name: string;
  platform: string;
  app: string | null;
  state: "trusted" | "pending" | string;
  verified: boolean;
  can_approve: boolean;
  current: boolean;
  created_at: string;
}

export interface AccountDevicesView {
  this_device_trusted: boolean;
  devices: AccountDeviceView[];
}

export type DevicePhase = "trusted" | "no_request" | "waiting" | "compare" | "confirm";

/** The new device's approval state (`compute_node::approval::DeviceStatusView`). */
export interface DeviceStatusView {
  actions?: { email_code: boolean; email_link: boolean; signed_pairing: boolean };
  device_id: string;
  device_name: string;
  state: string;
  phase: DevicePhase;
  sas: string | null;
  approver_id: string | null;
  expires_at: string | null;
}

/** An approval this trusted device started (`compute_node::approval::ApproverView`). */
export interface ApproverView {
  device_id: string;
  device_name: string;
  approval_id: string;
  phase: "waiting" | "compare";
  sas: string | null;
  fingerprint: string | null;
  expires_at: string | null;
}

export interface CacheLayerTelemetrySample {
  local_pct: number;
  lan_pct: number;
  hub_pct: number;
}

export interface JobSourceSnapshotView {
  from_snapshot_id?: string | null;
  to_snapshot_id: string;
  changed_files: number;
  bytes_transferred: number;
  bytes_saved: number;
  local_bytes?: number;
  lan_bytes?: number;
  hub_bytes?: number;
}

export interface BisectTimelineCommit {
  sha: string;
  subject?: string | null;
  outcome: "good" | "bad" | "skip" | "error";
  machine_name?: string | null;
  job_id?: string | null;
}

export interface JobBisectTimelineView {
  bisect_id: string;
  good_rev: string;
  bad_rev: string;
  rounds: number;
  commits_total: number;
  first_bad_sha?: string | null;
  first_bad_subject?: string | null;
  suggested_revert_cmd?: string | null;
  commits: BisectTimelineCommit[];
}

export interface JobTelemetryPreview {
  snapshot?: JobSourceSnapshotView | null;
  bisect?: JobBisectTimelineView | null;
}
