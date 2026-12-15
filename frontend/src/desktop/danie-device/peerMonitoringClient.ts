/**
 * [INPUT]: Reads a public endpoint UUID and the ready desktop generation.
 * [OUTPUT]: Validates versioned peer status, host approvals and authorization-scoped reference receipts.
 * [POS]: Keeps Devices status and consent tied to the native runtime and selected endpoint.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

const states = [
  "unenrolled", "enrollment_pending", "enrolled_not_authorized", "authorization_pending",
  "authorized", "starting", "monitoring", "warming", "paused", "disconnected",
  "source_unavailable", "permission_revoked", "device_revoked", "runtime_retired", "error",
] as const;
const permissions = ["unknown", "granted", "denied", "unavailable"] as const;
const sources = ["unknown", "available", "unavailable", "counter_only"] as const;
const endpointUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^[0-9a-f]{64}$/;

type FirstInterval = { sequence: number; start_ms: number; end_ms: number; available_at_ms: number; evidence_id: string };

export type PeerMonitoring = {
  endpoint_id: string;
  runtime_generation: number;
  grant_recorded: boolean;
  state: typeof states[number];
  host_authorized: boolean;
  endpoint_authorized: boolean;
  os_permission: typeof permissions[number];
  source_state: typeof sources[number];
  interval_state: "empty" | "unlinked" | "linked";
  first_interval: FirstInterval | null;
  version?: 2;
  authorization_id?: string;
};

function requireReply(condition: unknown): asserts condition {
  if (!condition) throw new Error("Invalid native peer monitoring result");
}

function member<T extends string>(values: readonly T[], value: unknown): value is T {
  return values.some((item) => item === value);
}

export function peerMonitoringScopeRetired(error: unknown): boolean {
  const reason = error instanceof Error ? error.message : error;
  return reason === "peer_monitoring_stale" || reason === "stale_generation";
}

function selector(generation: number, endpointId: string) {
  if (!integer(generation, 1) || !uuid(endpointId)) {
    throw new Error("Invalid peer monitoring selector");
  }
  return { generation, endpointId };
}

function uuid(value: unknown): value is string {
  return typeof value === "string" && value.length === 36 && endpointUuid.test(value);
}

function integer(value: unknown, minimum = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= minimum;
}

function fields(reply: unknown, required: string[], optional: string[] = []): Record<string, unknown> {
  requireReply(reply !== null && typeof reply === "object" && !Array.isArray(reply)
    && required.every((field) => Object.prototype.hasOwnProperty.call(reply, field))
    && Object.keys(reply).every((field) => required.includes(field) || optional.includes(field)));
  return reply as Record<string, unknown>;
}

function interval(reply: unknown): FirstInterval {
  const { sequence, start_ms, end_ms, available_at_ms, evidence_id } = fields(reply,
    ["sequence", "start_ms", "end_ms", "available_at_ms", "evidence_id"]);
  requireReply(integer(sequence, 1) && integer(start_ms) && integer(end_ms) && integer(available_at_ms)
    && start_ms < end_ms && end_ms <= available_at_ms && typeof evidence_id === "string"
    && evidence_id.length === 64 && digest.test(evidence_id));
  return { sequence, start_ms, end_ms, available_at_ms, evidence_id };
}

function monitoring(reply: unknown, generation: number, endpointId: string, version?: 2): PeerMonitoring {
  const view = fields(reply, [
    "endpoint_id", "runtime_generation", "grant_recorded", "state", "host_authorized",
    "endpoint_authorized", "os_permission", "source_state", "interval_state", "first_interval",
    ...(version ? ["version"] : []),
  ], version ? ["authorization_id"] : []);
  const {
    endpoint_id, runtime_generation, grant_recorded, state, host_authorized,
    endpoint_authorized, os_permission, source_state, interval_state, first_interval, authorization_id,
  } = view;
  requireReply(endpoint_id === endpointId && runtime_generation === generation && view.version === version
    && typeof grant_recorded === "boolean" && typeof host_authorized === "boolean"
    && typeof endpoint_authorized === "boolean" && member(states, state)
    && member(permissions, os_permission) && member(sources, source_state)
    && (interval_state === "empty" || interval_state === "unlinked" || (version === 2 && interval_state === "linked"))
    && (interval_state === "linked" ? first_interval !== null && uuid(authorization_id) : first_interval === null));
  if (!grant_recorded || state === "device_revoked") {
    requireReply((state === "enrolled_not_authorized" || state === "device_revoked")
      && !host_authorized && !endpoint_authorized && os_permission === "unknown" && source_state === "unknown");
  }
  if (state === "warming" || state === "monitoring") {
    requireReply(host_authorized && endpoint_authorized && os_permission === "granted"
      && (source_state === "available" || source_state === "counter_only"));
  }
  if (state === "authorized") requireReply(host_authorized && endpoint_authorized);
  if (state === "authorization_pending") requireReply(host_authorized !== endpoint_authorized);
  if (state === "enrolled_not_authorized") requireReply(!host_authorized && !endpoint_authorized);
  if ("authorization_id" in view) {
    requireReply(uuid(authorization_id) && (state === "warming" || state === "monitoring"));
  }
  return {
    endpoint_id, runtime_generation, grant_recorded, state, host_authorized,
    endpoint_authorized, os_permission, source_state, interval_state,
    first_interval: first_interval === null ? null : interval(first_interval),
    ...(version && { version }), ...(typeof authorization_id === "string" && { authorization_id }),
  };
}

export async function readPeerMonitoring(generation: number, endpointId: string, version?: 2): Promise<PeerMonitoring> {
  const args = selector(generation, endpointId);
  const reply = await invoke<unknown>("danie_peer_monitoring", version === 2 ? { ...args, version } : args);
  return monitoring(reply, generation, endpointId, version);
}

export async function approvePeerHost(generation: number, endpointId: string): Promise<boolean> {
  const reply = await invoke<unknown>("danie_peer_approve_host", selector(generation, endpointId));
  if (reply === null) return false;
  requireReply(monitoring(reply, generation, endpointId).host_authorized);
  return true;
}

export async function approvePeerReference(generation: number, endpointId: string, authorizationId: string, throughSequence: number) {
  const args = selector(generation, endpointId);
  requireReply(uuid(authorizationId) && integer(throughSequence, 1));
  const reply = await invoke<unknown>("danie_reference_approve", { ...args, authorizationId, throughSequence });
  if (reply === null) return null;
  const { runtime_generation, endpoint_id, authorization_id, through_sequence, admitted } = fields(reply,
    ["runtime_generation", "endpoint_id", "authorization_id", "through_sequence", "admitted"]);
  requireReply(runtime_generation === generation && endpoint_id === endpointId && authorization_id === authorizationId
    && through_sequence === throughSequence && integer(admitted) && admitted <= throughSequence);
  return admitted;
}
