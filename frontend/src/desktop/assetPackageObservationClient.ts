/**
 * [INPUT]: Uses fixed native attestation IPC and the current generation, asset, snapshot and operator-supplied values.
 * [OUTPUT]: Validates local record receipts, uncertain outcomes and bounded history pages.
 * [POS]: Keeps attested observations separate from publisher range comparisons and installed inventory.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export type ObservationScope = { generation: number; assetId: string; snapshotId: string };
export type ObservationRequest = ObservationScope & { packageName: string; version: string | null; observedAtMs: number | null };
export type ObservationTicket = { approval_id: string; proposal_digest: string };
export type ObservationRecord = ObservationTicket & {
  asset_id: string;
  snapshot_id: string;
  source: "operator_attested";
  ecosystem: "npm";
  package_name: string;
  version: string | null;
  observed_at_ms: number | null;
  reviewed_at_ms: number;
  saved_at_ms: number;
  committed_runtime_generation: number;
};
type RecordOutcome = { status: "recorded"; record: ObservationRecord } | { status: "cancelled" }
  | ({ status: "uncertain" } & ObservationTicket);
type History = { items: ObservationRecord[]; next: string | null };

export const PACKAGE_NAME_LIMIT = 214;
export const PACKAGE_VERSION_LIMIT = 29;
const DIGEST = /^[a-f0-9]{64}$/;
const APPROVAL = /^[a-f0-9]{32}$/;
const NAME = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const VERSION = /^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$/;
const UTC_INPUT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?$/;
const MAX_TIME_MS = 8_640_000_000_000_000;
const MAX_CURSOR = 9_223_372_036_854_775_807n;
const PAGE_LIMIT = 50;
const INVALID = "invalid_asset_package_observation_response";

function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === "string" && pattern.exec(value)?.[0] === value;
}

export function validPackageName(value: unknown): value is string {
  return matches(value, NAME) && value.length <= PACKAGE_NAME_LIMIT;
}

export function validPackageVersion(value: unknown): value is string {
  return matches(value, VERSION) && value.length <= PACKAGE_VERSION_LIMIT;
}

function time(value: unknown, min = 0, max = MAX_TIME_MS): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
}

export function parseObservationTime(value: string): number | null | undefined {
  if (value === "") return null;
  if (!matches(value, UTC_INPUT)) return undefined;
  const [minutesAndSeconds, fraction] = value.split(".");
  const seconds = minutesAndSeconds.length === 16 ? `${minutesAndSeconds}:00` : minutesAndSeconds;
  const canonical = `${seconds}.${(fraction ?? "").padEnd(3, "0")}Z`;
  const ms = Date.parse(canonical);
  return time(ms) && new Date(ms).toISOString() === canonical ? ms : undefined;
}

function fields(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== keys.length
    || !keys.every((key) => Object.prototype.hasOwnProperty.call(value, key))) throw new Error(INVALID);
  return value as Record<string, unknown>;
}

function parseTicket(approvalId: unknown, proposalDigest: unknown): ObservationTicket {
  if (!matches(approvalId, APPROVAL) || !matches(proposalDigest, DIGEST)) throw new Error(INVALID);
  return { approval_id: approvalId, proposal_digest: proposalDigest };
}

function receipt(value: unknown, assetId: string): ObservationRecord {
  const row = fields(value, ["approval_id", "proposal_digest", "asset_id", "snapshot_id", "source", "ecosystem", "package_name",
    "version", "observed_at_ms", "reviewed_at_ms", "saved_at_ms", "committed_runtime_generation"]);
  if (row.asset_id !== assetId || !matches(row.snapshot_id, DIGEST) || row.source !== "operator_attested" || row.ecosystem !== "npm"
    || !validPackageName(row.package_name) || (row.version !== null && !validPackageVersion(row.version))
    || !time(row.reviewed_at_ms) || !time(row.saved_at_ms, row.reviewed_at_ms)
    || (row.observed_at_ms !== null && !time(row.observed_at_ms, 0, row.reviewed_at_ms))
    || !time(row.committed_runtime_generation, 1, Number.MAX_SAFE_INTEGER)) throw new Error(INVALID);
  return { ...parseTicket(row.approval_id, row.proposal_digest), asset_id: assetId, snapshot_id: row.snapshot_id,
    source: row.source, ecosystem: row.ecosystem, package_name: row.package_name, version: row.version,
    observed_at_ms: row.observed_at_ms, reviewed_at_ms: row.reviewed_at_ms, saved_at_ms: row.saved_at_ms,
    committed_runtime_generation: row.committed_runtime_generation };
}

function matchesRequest(value: ObservationRecord, request: ObservationRequest): boolean {
  return value.snapshot_id === request.snapshotId && value.committed_runtime_generation === request.generation
    && value.package_name === request.packageName && value.version === request.version && value.observed_at_ms === request.observedAtMs;
}

export async function recordPackageObservation(request: ObservationRequest): Promise<RecordOutcome> {
  const result = await invoke<unknown>("desktop_record_asset_package_observation", { ...request });
  const status = (result as { status?: unknown } | null)?.status;
  if (status === "cancelled") {
    fields(result, ["status"]);
    return { status };
  }
  if (status === "uncertain") {
    const row = fields(result, ["status", "approval_id", "proposal_digest"]);
    return { status, ...parseTicket(row.approval_id, row.proposal_digest) };
  }
  const row = fields(result, ["status", "record"]);
  if (status !== "recorded") throw new Error(INVALID);
  const record = receipt(row.record, request.assetId);
  if (!matchesRequest(record, request)) throw new Error(INVALID);
  return { status, record };
}

export async function checkPackageObservation(request: ObservationRequest, ticket: ObservationTicket): Promise<ObservationRecord | null> {
  const reply = fields(await invoke<unknown>("desktop_check_asset_package_observation", {
    generation: request.generation, approvalId: ticket.approval_id, proposalDigest: ticket.proposal_digest,
  }), ["runtime_generation", "record"]);
  if (reply.runtime_generation !== request.generation) throw new Error(INVALID);
  if (reply.record === null) return null;
  const record = receipt(reply.record, request.assetId);
  if (!matchesRequest(record, request) || record.approval_id !== ticket.approval_id || record.proposal_digest !== ticket.proposal_digest) {
    throw new Error(INVALID);
  }
  return record;
}

function cursor(value: unknown): value is string {
  return matches(value, /^[1-9][0-9]{0,18}$/) && BigInt(value) <= MAX_CURSOR;
}

export async function listPackageObservations(generation: number, assetId: string, before: string | null): Promise<History> {
  if (before !== null && !cursor(before)) throw new Error(INVALID);
  const page = fields(await invoke<unknown>("desktop_list_asset_package_observations", { generation, assetId, before }),
    ["runtime_generation", "asset_id", "cutoff_ms", "items", "next"]);
  const { items, next } = page;
  if (page.runtime_generation !== generation || page.asset_id !== assetId || page.cutoff_ms !== null
    || !Array.isArray(items) || items.length > PAGE_LIMIT
    || (next !== null && (!cursor(next) || !items.length || (before !== null && BigInt(next) >= BigInt(before))))) {
    throw new Error(INVALID);
  }
  const records = items.map((item) => receipt(item, assetId));
  if (new Set(records.map(({ approval_id }) => approval_id)).size !== records.length) throw new Error(INVALID);
  return { items: records, next };
}
