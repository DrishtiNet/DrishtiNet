/**
 * [INPUT]: Reads native monitor state, snapshot receipts and committed SQLite intervals through fixed Tauri commands.
 * [OUTPUT]: Exposes validated counter capabilities, status, ordered committed intervals, and passive neighbor snapshots.
 * [POS]: Preserves native consent outcomes and exact decimal interval counts at the desktop IPC boundary.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export type MonitorCapabilities = {
  supported: boolean;
  mode: "interface_counters" | null;
  interfaces: { id: string; label: string; loopback: boolean }[];
};

export type MonitorStatus = {
  running_epoch?: string | null;
  phase: "idle" | "running" | "paused" | "denied" | "unavailable" | "unsupported";
  source_issue: "permission_changed" | "interface_unavailable" | "unsupported" | null;
  interface_id: string | null;
  telemetry_ready: boolean;
  coverage_gap: "spool_full" | "storage_unavailable" | "storage_pressure" | "counter_discontinuity" | null;
  recovered_interruption: boolean;
  last_sample_at_ms: number | null;
  totals: {
    rx_bytes: number;
    tx_bytes: number;
    rx_packets: number;
    tx_packets: number;
  } | null;
};

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function oneOf<T extends string>(value: unknown, ...values: T[]): value is T {
  return values.some((option) => option === value);
}

function timestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && Number.isFinite(new Date(value).getTime());
}

const counterFields = ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets"] as const;
const maxEpoch = "18446744073709551615";

function nonempty(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isInterface(value: unknown): value is MonitorCapabilities["interfaces"][number] {
  return record(value) && nonempty(value.id) && nonempty(value.label) && typeof value.loopback === "boolean";
}

export async function readMonitorCapabilities(): Promise<MonitorCapabilities> {
  const value = await invoke<unknown>("monitor_capabilities");
  if (!record(value) || typeof value.supported !== "boolean" || !Array.isArray(value.interfaces)
    || !value.interfaces.every(isInterface) || value.mode !== (value.supported ? "interface_counters" : null)
    || (!value.supported && value.interfaces.length > 0)
    || new Set(value.interfaces.map(({ id }) => id)).size !== value.interfaces.length) {
    throw new Error("Invalid monitoring capabilities");
  }
  return { supported: value.supported, mode: value.supported ? "interface_counters" : null, interfaces: value.interfaces };
}

function isTotals(value: unknown): value is NonNullable<MonitorStatus["totals"]> {
  return record(value) && counterFields.every((field) => {
    const count = value[field];
    return typeof count === "number" && Number.isInteger(count) && count >= 0 && count <= Number((1n << 64n) - 1n);
  });
}

function isMonitorStatus(value: unknown): value is MonitorStatus {
  if (!record(value) || !oneOf(value.phase, "idle", "running", "paused", "denied", "unavailable", "unsupported")
    || !(value.source_issue === null || oneOf(value.source_issue, "permission_changed", "interface_unavailable", "unsupported"))
    || !(value.coverage_gap === null || oneOf(value.coverage_gap, "spool_full", "storage_unavailable", "storage_pressure", "counter_discontinuity"))
    || typeof value.telemetry_ready !== "boolean" || typeof value.recovered_interruption !== "boolean"
    || !(value.last_sample_at_ms === null || timestamp(value.last_sample_at_ms))
    || !(value.totals === null || isTotals(value.totals))
    || !(value.running_epoch == null || (value.phase === "running" && typeof value.running_epoch === "string"
      && /^[1-9]\d{0,19}$/.test(value.running_epoch)
      && (value.running_epoch.length < maxEpoch.length || value.running_epoch <= maxEpoch)))) return false;
  const hasSession = value.phase === "running" || value.phase === "paused";
  return hasSession ? nonempty(value.interface_id) && value.source_issue === null
    : value.interface_id === null && value.totals === null && value.last_sample_at_ms === null
      && (value.source_issue === null || value.phase === "unavailable" || value.phase === "unsupported");
}

export async function readMonitorStatus(): Promise<MonitorStatus> {
  const value = await invoke<unknown>("monitor_status");
  if (!isMonitorStatus(value)) throw new Error("Invalid monitoring status");
  return value;
}

export type CommittedInterval = {
  session_id: string;
  seq: string;
  observed_at_ms: number;
  rx_bytes: string;
  tx_bytes: string;
  rx_packets: string;
  tx_packets: string;
  session_status: "active" | "paused" | "revoked" | "unavailable" | "quit" | "interrupted";
};

export type CommittedHistoryPage = {
  source: "interface_counters";
  windows: CommittedInterval[];
  next_cursor: string | null;
};

export const MAX_HISTORY_INTERVALS = 50;
const maxSqliteInteger = "9223372036854775807";

function decimalCount(value: unknown): value is string {
  return typeof value === "string" && /^(0|[1-9]\d{0,18})$/.test(value)
    && (value.length < maxSqliteInteger.length || value <= maxSqliteInteger);
}

function isInterval(value: unknown): value is CommittedInterval {
  return record(value) && typeof value.session_id === "string"
    && /^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value.session_id)
    && decimalCount(value.seq) && value.seq !== "0" && timestamp(value.observed_at_ms)
    && oneOf(value.session_status, "active", "paused", "revoked", "unavailable", "quit", "interrupted")
    && counterFields.every((field) => decimalCount(value[field]));
}

function isCursor(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
}

export async function readCommittedHistory(limit: number, after?: string): Promise<CommittedHistoryPage> {
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_HISTORY_INTERVALS || (after !== undefined && !isCursor(after))) {
    throw new Error("Invalid monitoring history request");
  }
  const page = await invoke<unknown>("desktop_telemetry_history", { limit, after: after ?? null });
  if (!record(page) || page.source !== "interface_counters" || !Array.isArray(page.windows)
    || page.windows.length > limit || !page.windows.every(isInterval)
    || !(page.next_cursor === null || (isCursor(page.next_cursor) && page.next_cursor !== after && page.windows.length === limit))) {
    throw new Error("Invalid monitoring history page");
  }
  const newerBySession = new Map<string, CommittedInterval>();
  for (const [index, interval] of page.windows.entries()) {
    const previous = page.windows[index - 1];
    const newer = newerBySession.get(interval.session_id);
    if ((previous && (interval.observed_at_ms > previous.observed_at_ms
      || (interval.observed_at_ms === previous.observed_at_ms && interval.session_id > previous.session_id)))
      || (newer && (BigInt(interval.seq) >= BigInt(newer.seq) || interval.session_status !== newer.session_status))) {
      throw new Error("Invalid monitoring interval order");
    }
    newerBySession.set(interval.session_id, interval);
  }
  return { source: page.source, windows: page.windows, next_cursor: page.next_cursor };
}

export function startMonitor(interfaceId: string): Promise<void> {
  return invoke("monitor_start", { interfaceId });
}

export function pauseMonitor(): Promise<void> {
  return invoke("monitor_pause");
}

export function revokeMonitor(): Promise<void> {
  return invoke("monitor_revoke");
}

export type MonitorNeighbors = {
  version: 1;
  source: "ipv4_neighbor_cache";
  snapshot_id: string;
  interface_index: number;
  acquired_at_ms: number;
  observed_at_ms: null;
  observations: { ipv4: string; link_address: number[] }[];
  truncated: boolean;
};

function isNeighbor(value: unknown): value is MonitorNeighbors["observations"][number] {
  if (!record(value) || typeof value.ipv4 !== "string" || !Array.isArray(value.link_address)) return false;
  const octets = value.ipv4.split(".");
  return octets.length === 4 && octets.every((octet) => /^(0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255)
    && value.link_address.length === 6 && value.link_address.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255);
}

function isSnapshot(value: unknown): value is MonitorNeighbors {
  return record(value) && value.version === 1 && value.source === "ipv4_neighbor_cache"
    && typeof value.snapshot_id === "string" && /^[a-f0-9]{32}$/.test(value.snapshot_id)
    && typeof value.interface_index === "number" && Number.isInteger(value.interface_index) && value.interface_index > 0 && value.interface_index <= 65535
    && timestamp(value.acquired_at_ms) && value.observed_at_ms === null && typeof value.truncated === "boolean"
    && Array.isArray(value.observations) && value.observations.length <= 256 && value.observations.every(isNeighbor);
}

export async function readMonitorNeighbors(generation: number): Promise<MonitorNeighbors | null> {
  const snapshot = await invoke<unknown>("monitor_neighbors", { generation });
  if (snapshot !== null && !isSnapshot(snapshot)) throw new Error("Invalid neighbor snapshot");
  return snapshot;
}

type NeighborSaveReceipt = { snapshot_id: string; saved_at_ms: number };

export type SavedMonitorNeighbors = MonitorNeighbors & {
  saved_at_ms: number;
  identity_confidence: "cache_only";
  current_presence: "unknown";
  coverage: "partial" | "truncated";
};

export async function saveMonitorNeighbors(generation: number, snapshotId: string): Promise<NeighborSaveReceipt | null> {
  const receipt = await invoke<unknown>("monitor_save_neighbors", { generation, snapshotId });
  if (receipt === null) return null;
  if (!record(receipt) || receipt.snapshot_id !== snapshotId || !timestamp(receipt.saved_at_ms)) {
    throw new Error("Invalid neighbor save receipt");
  }
  return { snapshot_id: snapshotId, saved_at_ms: receipt.saved_at_ms };
}

function isSavedSnapshot(value: unknown): value is SavedMonitorNeighbors {
  return record(value) && value.identity_confidence === "cache_only" && value.current_presence === "unknown"
    && timestamp(value.saved_at_ms) && value.coverage === (value.truncated ? "truncated" : "partial") && isSnapshot(value);
}

export async function readMonitorNeighborHistory(generation: number): Promise<{ records: SavedMonitorNeighbors[] }> {
  const history = await invoke<unknown>("monitor_neighbor_history", { generation });
  if (!record(history) || !Array.isArray(history.records) || history.records.length > 32 || !history.records.every(isSavedSnapshot)) {
    throw new Error("Invalid saved neighbor history");
  }
  return { records: history.records };
}
