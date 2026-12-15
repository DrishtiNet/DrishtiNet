/**
 * [INPUT]: Calls two read-only native operations for the selected peer and ready generation.
 * [OUTPUT]: Validates retained history, lossless pagination and cutoff-visible directional relations shared with Twin reads.
 * [POS]: Keeps recorded credential and authorization provenance on each saved window.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { compareDecimals, parseSavedWindow, type SavedWindow } from "../flowClient";

const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const digest = /^[a-f0-9]{64}$/;
const token = /^[a-zA-Z0-9_.-]{1,128}$/;
const utcMillis = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}000Z$/;
const maxCursor = "9223372036854775807";
const maxCutoff = 253_402_300_799_999;
const pageSize = 4;
const states = ["available", "empty", "unavailable", "partial", "stale", "unknown"] as const;

export type RetainedPeerFlow = {
  evidence_id: string;
  authorization_id: string;
  runtime_generation: number;
  writer_generation: number;
  credential_revision: string;
  policy_revision: string;
  available_at_ms: number;
  window: SavedWindow;
};

export type PeerFlowPage = { records: RetainedPeerFlow[]; next_before: string | null };
type Node = { kind: "enrolled_endpoint" | "unknown_remote"; stable_id: string };
type Edge = { source: Node; target: Node; observation_id: string; evidence_id: string; observation_end: number; available_at: number };
export type PeerFlowGraph = {
  cutoff_ms: number;
  state: typeof states[number];
  reason: string | null;
  complete: boolean;
  partial_count: number;
  edges: Edge[];
};

function requireFlow(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid native peer flow result");
}

function fields(reply: unknown, names: string[]): Record<string, unknown> {
  requireFlow(reply !== null && typeof reply === "object" && !Array.isArray(reply)
    && Object.keys(reply).length === names.length
    && names.every((name) => Object.prototype.hasOwnProperty.call(reply, name)));
  return reply as Record<string, unknown>;
}

function integer(value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
}

function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === "string" && pattern.test(value);
}

function selector(generation: number, endpointId: string) {
  requireFlow(integer(generation, 1) && matches(endpointId, uuid));
  return { generation, endpointId };
}

function isCursor(value: unknown): value is string {
  return matches(value, /^[1-9][0-9]{0,18}$/) && compareDecimals(value, maxCursor) <= 0;
}

function record(reply: unknown): RetainedPeerFlow {
  const { evidence_id, authorization_id, runtime_generation, writer_generation, credential_revision,
    policy_revision, available_at_ms, window: rawWindow } = fields(reply, [
    "evidence_id", "authorization_id", "runtime_generation", "writer_generation", "credential_revision",
    "policy_revision", "available_at_ms", "window",
  ]);
  const window = parseSavedWindow(rawWindow);
  requireFlow(matches(evidence_id, digest) && matches(authorization_id, uuid) && integer(runtime_generation, 1)
    && integer(writer_generation, 1) && matches(credential_revision, digest) && matches(policy_revision, token)
    && integer(available_at_ms, window.end_ms) && runtime_generation === window.generation);
  return { evidence_id, authorization_id, runtime_generation, writer_generation, credential_revision, policy_revision, available_at_ms, window };
}

export async function readPeerFlowHistory(generation: number, endpointId: string, before: string | null): Promise<PeerFlowPage> {
  const args = selector(generation, endpointId);
  requireFlow(before === null || isCursor(before));
  const row = fields(await invoke<unknown>("danie_peer_flow_history", { ...args, before }),
    ["runtime_generation", "endpoint_id", "records", "next_before"]);
  const { next_before } = row;
  requireFlow(row.runtime_generation === generation && row.endpoint_id === endpointId && Array.isArray(row.records)
    && row.records.length <= pageSize && (next_before === null || (isCursor(next_before)
      && row.records.length === pageSize && (before === null || compareDecimals(next_before, before) < 0))));
  const records = row.records.map(record);
  requireFlow(new Set(records.map(({ evidence_id }) => evidence_id)).size === records.length);
  return { records, next_before };
}

function node(reply: unknown, endpointId: string): Node {
  const { kind, stable_id, ip_only } = fields(reply, ["kind", "stable_id", "ip_only"]);
  if (kind === "enrolled_endpoint" && stable_id === endpointId && ip_only === false) return { kind, stable_id };
  requireFlow(kind === "unknown_remote" && matches(stable_id, digest) && ip_only === true);
  return { kind, stable_id };
}

function utc(value: unknown) {
  requireFlow(matches(value, utcMillis));
  const millis = `${value.slice(0, -4)}Z`;
  const parsed = Date.parse(millis);
  requireFlow(integer(parsed, 0, maxCutoff) && new Date(parsed).toISOString() === millis);
  return parsed;
}

function edge(reply: unknown, endpointId: string, cutoffMs: number): Edge {
  const row = fields(reply, ["source", "target", "relation", "observation_id", "observation_end", "available_at", "evidence_kind", "evidence_id"]);
  const source = node(row.source, endpointId);
  const target = node(row.target, endpointId);
  const observation_end = utc(row.observation_end);
  const available_at = utc(row.available_at);
  requireFlow(source.kind !== target.kind && row.relation === "observed" && row.evidence_kind === "flow"
    && observation_end <= available_at && available_at <= cutoffMs && matches(row.evidence_id, digest) && matches(row.observation_id, digest));
  return { source, target, observation_end, available_at, evidence_id: row.evidence_id, observation_id: row.observation_id };
}

export async function readPeerFlowGraph(generation: number, endpointId: string, cutoffMs: number): Promise<PeerFlowGraph> {
  const args = selector(generation, endpointId);
  requireFlow(integer(cutoffMs, 0, maxCutoff));
  const row = fields(await invoke<unknown>("danie_peer_flow_graph", { ...args, cutoffMs }),
    ["runtime_generation", "endpoint_id", "cutoff_ms", "state", "reason", "complete", "partial_count", "edges"]);
  const state = states.find((item) => item === row.state);
  const { reason, complete, partial_count } = row;
  requireFlow(row.runtime_generation === generation && row.endpoint_id === endpointId && row.cutoff_ms === cutoffMs
    && state !== undefined && (reason === null || matches(reason, token)) && typeof complete === "boolean"
    && (!complete || state === "available") && integer(partial_count) && Array.isArray(row.edges) && row.edges.length <= 512
    && (row.edges.length === 0 || state === "available" || state === "partial"));
  const edges = row.edges.map((item) => edge(item, endpointId, cutoffMs));
  requireFlow(new Set(edges.map(({ observation_id }) => observation_id)).size === edges.length);
  return { cutoff_ms: cutoffMs, state, reason, complete, partial_count, edges };
}

export { digest, edge, fields, integer, matches, maxCutoff, node, requireFlow, selector, token };
