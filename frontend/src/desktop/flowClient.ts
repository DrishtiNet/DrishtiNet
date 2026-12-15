/**
 * [INPUT]: Reads the fixed native live-flow commands and the v1 windows in workspace history.
 * [OUTPUT]: Exports bounded flow types, the shared saved-window parser, and native local capture and history operations.
 * [POS]: Checks native limits and source-specific fields before the Monitoring panels receive records.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export type FlowRecord = {
  source_address: string;
  source_port: number;
  destination_address: string;
  destination_port: number;
  direction: "inbound" | "outbound";
  protocol: "TCP" | "UDP";
  packets: string;
  captured_bytes: string;
  observed?: { first: number; last: number };
};

export type FlowWindow = {
  start_ms: number;
  end_ms: number;
  coverage: "complete" | "partial" | "unavailable";
  flows: FlowRecord[];
};

export const gapLabels = {
  source_unconfirmed: "Capture source unconfirmed",
  source_drops: "Capture source dropped packets",
  truncated: "Capture was truncated",
  capacity_loss: "Flow capacity reached",
  counter_overflow: "Flow counter overflow",
};

export type SavedWindow = FlowWindow & {
  source: "macos_pcap_bpf";
  session_id: string;
  generation: number;
  interface_index: number;
  seq: number;
  gaps: (keyof typeof gapLabels)[];
};

export type FlowPage = { windows: SavedWindow[]; next_cursor: string | null };
type SourceIssue = "permission_denied" | "interface_changed" | "unsupported_interface" | "unavailable";
export type FlowStatus = { phase: "idle" | "opening" }
  | { phase: "active"; window: FlowWindow | null; saving_history: boolean; delivery_gap: boolean }
  | { phase: "unavailable"; issue: SourceIssue };

const PAGE_SIZE = 8;
const MAX_FLOWS = 256;
const MAX_COUNT = "18446744073709551615";
const MAX_CURSOR = "9223372036854775807";
const flowFields = ["source_address", "source_port", "destination_address", "destination_port", "protocol", "direction", "packets", "captured_bytes"];
const savedFlowFields = [...flowFields, "first_timestamp_ms", "last_timestamp_ms"];
const windowFields = ["start_ms", "end_ms", "coverage", "flows"];
const savedWindowFields = [...windowFields, "version", "source", "generation", "session_id", "interface_index", "seq", "gaps"];

function invalid(): never {
  throw new Error("Invalid native flow reply");
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid();
  return value as Record<string, unknown>;
}

function requireFields(row: Record<string, unknown>, fields: string[]) {
  if (Object.keys(row).length !== fields.length || !fields.every((key) => Object.prototype.hasOwnProperty.call(row, key))) invalid();
}

function integer(value: unknown, min: number, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < min || value > max) return invalid();
  return value;
}

export function compareDecimals(a: string, b: string) {
  return a.length - b.length || (a < b ? -1 : a > b ? 1 : 0);
}

function decimal(value: unknown, max: string, positive: boolean): string {
  if (typeof value !== "string" || value.length > max.length || !/^(0|[1-9][0-9]*)$/.test(value)
    || compareDecimals(value, max) > 0 || (positive && value === "0")) return invalid();
  return value;
}

function address(value: unknown): string {
  if (typeof value !== "string" || value.length > 39) return invalid();
  if (value.includes(":")) {
    if (!/^[a-f0-9:]+$/.test(value) || value === "::" || value === "::1"
      || /^ff[0-9a-f]{2}:/.test(value) || /^::ffff:[a-f0-9]{1,4}:[a-f0-9]{1,4}$/.test(value)) return invalid();
    // URL parses and canonicalizes a bracketed IPv6 literal without any network access.
    if (new URL(`http://[${value}]/`).hostname !== `[${value}]`) return invalid();
  } else {
    const parts = value.split(".");
    if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255)
      || Number(parts[0]) < 1 || Number(parts[0]) >= 224 || parts[0] === "127") return invalid();
  }
  return value;
}

export function flowKey(flow: FlowRecord) {
  return [flow.source_address, flow.source_port, flow.destination_address, flow.destination_port, flow.protocol].join("/");
}

function parseFlow(value: unknown, start: number, end: number, saved: boolean): FlowRecord {
  const row = object(value);
  requireFields(row, saved ? savedFlowFields : flowFields);
  const source = address(row.source_address);
  const destination = address(row.destination_address);
  if (source === destination || source.includes(":") !== destination.includes(":")
    || (row.protocol !== "TCP" && row.protocol !== "UDP")
    || (row.direction !== "inbound" && row.direction !== "outbound")) return invalid();
  const flow: FlowRecord = {
    source_address: source, source_port: integer(row.source_port, 0, 65_535),
    destination_address: destination, destination_port: integer(row.destination_port, 0, 65_535),
    protocol: row.protocol, direction: row.direction,
    packets: decimal(row.packets, MAX_COUNT, true), captured_bytes: decimal(row.captured_bytes, MAX_COUNT, false),
  };
  if (saved) {
    const first = integer(row.first_timestamp_ms, start, end - 1);
    flow.observed = { first, last: integer(row.last_timestamp_ms, first, end - 1) };
  }
  return flow;
}

function parseWindow(row: Record<string, unknown>, saved: boolean): FlowWindow {
  requireFields(row, saved ? savedWindowFields : windowFields);
  const start = integer(row.start_ms, 0);
  const end = integer(row.end_ms, 0);
  const { coverage } = row;
  if (end - start !== 5_000 || (coverage !== "complete" && coverage !== "partial" && coverage !== "unavailable")
    || !Array.isArray(row.flows) || row.flows.length > MAX_FLOWS
    || (coverage === "unavailable" && row.flows.length > 0)) return invalid();
  const flows = row.flows.map((flow) => parseFlow(flow, start, end, saved));
  if (new Set(flows.map(flowKey)).size !== flows.length) return invalid();
  return { start_ms: start, end_ms: end, coverage, flows };
}

export function parseSavedWindow(value: unknown): SavedWindow {
  const row = object(value);
  const window = parseWindow(row, true);
  if (row.version !== 1 || row.source !== "macos_pcap_bpf" || typeof row.session_id !== "string"
    || row.session_id.length !== 36 || !/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(row.session_id)) return invalid();
  const gaps: SavedWindow["gaps"] = [];
  if (window.coverage === "partial") {
    const flags = object(row.gaps);
    requireFields(flags, Object.keys(gapLabels));
    for (const key of Object.keys(gapLabels) as SavedWindow["gaps"]) {
      if (typeof flags[key] !== "boolean") return invalid();
      if (flags[key]) gaps.push(key);
    }
    if (gaps.length === 0) return invalid();
  } else if (row.gaps !== null) return invalid();
  return {
    ...window, source: row.source, session_id: row.session_id, gaps,
    generation: integer(row.generation, 1), seq: integer(row.seq, 1),
    interface_index: integer(row.interface_index, 1, 0xffff_ffff),
  };
}

export async function readFlowPage(generation: number, before: string | null): Promise<FlowPage> {
  if (before !== null) decimal(before, MAX_CURSOR, true);
  const page = object(await invoke<unknown>("monitor_live_flow_history", { generation, before }));
  requireFields(page, ["windows", "next_cursor"]);
  if (!Array.isArray(page.windows) || page.windows.length > PAGE_SIZE) return invalid();
  const next = page.next_cursor === null ? null : decimal(page.next_cursor, MAX_CURSOR, true);
  if (next !== null && (page.windows.length !== PAGE_SIZE || (before !== null && compareDecimals(next, before) >= 0))) return invalid();
  const windows = page.windows.map(parseSavedWindow);
  if (new Set(windows.map((window) => `${window.session_id}/${window.seq}`)).size !== windows.length) return invalid();
  return { windows, next_cursor: next };
}

export async function readFlowStatus(generation: number): Promise<FlowStatus> {
  const row = object(await invoke<unknown>("monitor_live_flow_status", { generation }));
  switch (row.phase) {
    case "idle":
    case "opening":
      requireFields(row, ["phase"]);
      return { phase: row.phase };
    case "unavailable":
      requireFields(row, ["phase", "issue"]);
      if (row.issue !== "permission_denied" && row.issue !== "interface_changed"
        && row.issue !== "unsupported_interface" && row.issue !== "unavailable") return invalid();
      return { phase: row.phase, issue: row.issue };
    case "active":
      requireFields(row, ["phase", "window", "saving_history", "delivery_gap"]);
      if (typeof row.saving_history !== "boolean" || typeof row.delivery_gap !== "boolean"
        || (row.delivery_gap && !row.saving_history)) return invalid();
      return {
        phase: row.phase, window: row.window === null ? null : parseWindow(object(row.window), false),
        saving_history: row.saving_history, delivery_gap: row.delivery_gap,
      };
    default:
      return invalid();
  }
}

export async function startFlowCapture(generation: number, save: boolean) {
  const approved = await invoke<unknown>("monitor_start_live_flow", save ? { generation, saveHistory: true } : { generation });
  if (typeof approved !== "boolean") return invalid();
  return approved;
}

export async function stopFlowCapture(generation: number): Promise<void> {
  const receipt = await invoke<unknown>("monitor_stop_live_flow", { generation });
  if (receipt !== null && receipt !== undefined) invalid();
}
