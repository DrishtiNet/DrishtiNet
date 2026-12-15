/**
 * [INPUT]: Takes the ready generation and the selected incident, cursor or review action.
 * [OUTPUT]: Validates inbox, evidence, notification navigation and native review receipts.
 * [POS]: Binds persisted records and native actions to the current renderer request.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import type { IncidentReviewAction, IncidentReviewActions, IncidentReviewResult } from "./IncidentReview";

const statuses = ["open", "acknowledged", "dismissed", "legitimate", "resolved"] as const;
const claims = ["lab_only", "not_claimed"] as const;
const profiles = ["d_only_lab_fixture", "d_only_shadow", "d_only_calibrated"] as const;
const outbox = ["pending", "attempted", "delivered", "denied", "unavailable", "suppressed", "unknown"] as const;
const commonFields = ["incident_id", "device_id", "status", "calibration_claim"];
const summaryFields = [...commonFields, "kind", "reason", "confirmed_attack", "opened_at_ms"];
const detailFields = [...commonFields, "runtime_generation", "evidence_ref", "policy_revision",
  "model_profile", "notification_state", "delivered"];
const incidentUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const deviceUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

type IncidentRecord = {
  incident_id: string;
  device_id: string;
  status: typeof statuses[number];
  calibration_claim: typeof claims[number];
};

export type IncidentSummary = IncidentRecord & {
  confirmed_attack: false;
  opened_at_ms: number;
} & (
  | { kind: "security_anomaly"; reason: "lab_k_of_n" | "repeated_candidate" }
  | { kind: "coverage_warning"; reason: "gap" | "insufficient_evidence" }
);

export type IncidentPage = {
  runtime_generation: number;
  incidents: IncidentSummary[];
  has_more: boolean;
};

type IncidentCursor = { after: string; snapshot_rowid: number; runtime_generation: number };

export type IncidentSnapshot = IncidentPage & {
  next: IncidentCursor | null;
  count: number;
};

export type IncidentObservation = {
  start_ms: number;
  end_ms: number;
  available_at_ms: number;
};

const reviewStatus = { acknowledge: "acknowledged", dismiss: "dismissed", legitimate: "legitimate", resolve: "resolved" } as const;
const permissions = ["granted", "denied", "not_determined", "unavailable"] as const;
export type NotificationPermission = typeof permissions[number];
const validReference = (value: string) => /^[a-zA-Z0-9._:|=+-]{1,200}$/.test(value);
const integer = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

export type IncidentDetail = IncidentRecord & {
  runtime_generation: number;
  evidence_ref: string;
  policy_revision: string;
  model_profile: typeof profiles[number];
  notification_state: typeof outbox[number] | null;
  delivered: boolean;
};

function requireReply(condition: unknown): asserts condition {
  if (!condition) throw new Error("invalid_incident_reply");
}

function fields<Key extends string>(value: unknown, keys: readonly Key[]): asserts value is Record<Key, unknown> {
  requireReply(typeof value === "object" && value !== null && !Array.isArray(value)
    && Object.keys(value).length === keys.length
    && keys.every(key => Object.prototype.hasOwnProperty.call(value, key)));
}

function uuid(value: unknown, format: RegExp): value is string {
  return typeof value === "string" && value.length === 36 && format.test(value);
}

function member<T extends string>(values: readonly T[], value: unknown): value is T {
  return values.some(item => item === value);
}

function common(row: Record<string, unknown>): IncidentRecord {
  const { incident_id, device_id, status, calibration_claim } = row;
  requireReply(uuid(incident_id, incidentUuid) && uuid(device_id, deviceUuid)
    && member(statuses, status) && member(claims, calibration_claim));
  return { incident_id, device_id, status, calibration_claim };
}

function summary(value: unknown): IncidentSummary {
  fields(value, summaryFields);
  const { kind, reason, confirmed_attack, opened_at_ms } = value;
  requireReply(confirmed_attack === false && typeof opened_at_ms === "number"
    && Number.isSafeInteger(opened_at_ms) && opened_at_ms >= 0 && Number.isFinite(new Date(opened_at_ms).getTime()));
  const record = common(value);
  if (kind === "security_anomaly") {
    requireReply(reason === "lab_k_of_n" || reason === "repeated_candidate");
    return { ...record, kind, reason, confirmed_attack, opened_at_ms };
  }
  requireReply(kind === "coverage_warning" && (reason === "gap" || reason === "insufficient_evidence"));
  return { ...record, kind, reason, confirmed_attack, opened_at_ms };
}

function requireGeneration(generation: number) {
  if (!Number.isSafeInteger(generation) || generation < 1) throw new Error("invalid_incident_selector");
}

export async function listIncidents(generation: number, limit = 50): Promise<IncidentPage> {
  requireGeneration(generation);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error("invalid_incident_selector");
  const reply = await invoke<unknown>("danie_list_incidents", { generation, limit });
  fields(reply, ["runtime_generation", "incidents", "has_more"]);
  const { runtime_generation, incidents: rows, has_more } = reply;
  requireReply(runtime_generation === generation && Array.isArray(rows) && rows.length <= limit
    && typeof has_more === "boolean" && (!has_more || rows.length === limit));
  const incidents = Array.from(rows, summary);
  requireReply(incidents.every((row, i) => i === 0 || incidents[i - 1].incident_id < row.incident_id));
  return { runtime_generation, incidents, has_more };
}

function readCursor(value: unknown, generation: number): IncidentCursor {
  fields(value, ["after", "snapshot_rowid", "runtime_generation"]);
  const { after, snapshot_rowid, runtime_generation } = value;
  requireReply(uuid(after, incidentUuid) && integer(snapshot_rowid) && snapshot_rowid > 0 && runtime_generation === generation);
  return { after, snapshot_rowid, runtime_generation };
}

export async function listIncidentSnapshot(generation: number, limit: number, cursor?: IncidentCursor): Promise<IncidentSnapshot> {
  requireGeneration(generation);
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error("invalid_incident_selector");
  if (cursor) readCursor(cursor, generation);
  const reply = await invoke<unknown>("danie_list_incidents", { generation, limit, version: 2, cursor: cursor ?? null });
  fields(reply, ["version", "runtime_generation", "incidents", "next", "count"]);
  fields(reply.count, ["value", "complete"]);
  const { version, runtime_generation, incidents: rows, count } = reply;
  requireReply(version === 2 && runtime_generation === generation && Array.isArray(rows) && rows.length <= limit
    && count.complete === true && integer(count.value) && count.value >= rows.length);
  const incidents = Array.from(rows, summary);
  requireReply(incidents.every((row, index) => (incidents[index - 1]?.incident_id ?? cursor?.after ?? "") < row.incident_id));
  const next = reply.next === null ? null : readCursor(reply.next, generation);
  requireReply(cursor || next || count.value === rows.length);
  requireReply(next === null || (rows.length === limit && count.value > limit
    && incidents[incidents.length - 1]?.incident_id === next.after
    && (!cursor || cursor.snapshot_rowid === next.snapshot_rowid)));
  return { runtime_generation, incidents, next, count: count.value, has_more: next !== null };
}

export async function readIncidentDetail(generation: number, incidentId: string): Promise<IncidentDetail> {
  requireGeneration(generation);
  if (!uuid(incidentId, incidentUuid)) throw new Error("invalid_incident_selector");
  const reply = await invoke<unknown>("danie_incident_detail", { generation, incidentId });
  fields(reply, detailFields);
  const { runtime_generation, evidence_ref, policy_revision, model_profile, notification_state, delivered } = reply;
  const record = common(reply);
  requireReply(runtime_generation === generation && record.incident_id === incidentId
    && typeof evidence_ref === "string" && validReference(evidence_ref)
    && typeof policy_revision === "string" && /^[a-zA-Z0-9._:-]{1,64}$/.test(policy_revision)
    && member(profiles, model_profile) && (notification_state === null || member(outbox, notification_state))
    && delivered === (notification_state === "delivered"));
  return { ...record, runtime_generation, evidence_ref, policy_revision, model_profile, notification_state, delivered };
}

export async function readIncidentEvidence(generation: number, incidentId: string, evidenceRef: string): Promise<IncidentObservation | null> {
  requireGeneration(generation);
  if (!uuid(incidentId, incidentUuid) || !validReference(evidenceRef)) throw new Error("invalid_incident_selector");
  const reply = await invoke<unknown>("danie_incident_evidence", { generation, incidentId, evidenceRef });
  fields(reply, ["runtime_generation", "incident_id", "evidence_ref", "observation"]);
  requireReply(reply.runtime_generation === generation && reply.incident_id === incidentId && reply.evidence_ref === evidenceRef);
  if (reply.observation === null) return null;
  fields(reply.observation, ["source_kind", "coverage", "start_ms", "end_ms", "available_at_ms"]);
  const { source_kind, coverage, start_ms, end_ms, available_at_ms } = reply.observation;
  requireReply(source_kind === "endpoint_counter_v1" && coverage === "observed_complete" && integer(start_ms)
    && integer(end_ms) && integer(available_at_ms) && start_ms < end_ms && end_ms <= available_at_ms
    && Number.isFinite(new Date(available_at_ms).getTime()));
  return { start_ms, end_ms, available_at_ms };
}

export async function readNotificationOpen(generation: number): Promise<string | null> {
  requireGeneration(generation);
  const reply = await invoke<unknown>("danie_notification_open", { generation });
  if (reply === null) return null;
  fields(reply, ["runtime_generation", "notification_id", "incident_id"]);
  requireReply(reply.runtime_generation === generation && uuid(reply.notification_id, incidentUuid) && uuid(reply.incident_id, incidentUuid));
  return reply.incident_id;
}

export async function readNotificationPermission(request: boolean): Promise<NotificationPermission> {
  const reply = await invoke<unknown>("danie_notification_permission", { request });
  requireReply(member(permissions, reply));
  return reply;
}

async function submitReview(generation: number, incidentId: string, action: IncidentReviewAction,
  feedbackId?: string): Promise<IncidentReviewResult> {
  requireGeneration(generation);
  if (!uuid(incidentId, incidentUuid) || !Object.prototype.hasOwnProperty.call(reviewStatus, action)) {
    throw new Error("invalid_incident_selector");
  }
  const reply = await invoke<unknown>("danie_incident_review", { generation, incidentId, action, feedbackId: feedbackId ?? null });
  requireReply(typeof reply === "object" && reply !== null && "result" in reply);
  if (reply.result === "cancelled" && !feedbackId) {
    fields(reply, ["result", "runtime_generation"]);
    requireReply(reply.runtime_generation === generation);
    return { kind: "cancelled" };
  }
  if (reply.result === "uncertain" && !feedbackId) {
    fields(reply, ["result", "runtime_generation", "feedback_id"]);
    requireReply(reply.runtime_generation === generation && uuid(reply.feedback_id, deviceUuid));
    return submitReview(generation, incidentId, action, reply.feedback_id);
  }
  fields(reply, ["result", "runtime_generation", "receipt"]);
  requireReply(reply.result === "committed" && reply.runtime_generation === generation);
  fields(reply.receipt, ["incident_id", "action", "status", "feedback_id", "applied_to_model"]);
  const receipt = reply.receipt;
  const status = reviewStatus[action];
  requireReply(receipt.incident_id === incidentId && receipt.action === action && receipt.status === status
    && receipt.applied_to_model === false && uuid(receipt.feedback_id, deviceUuid) && (!feedbackId || receipt.feedback_id === feedbackId));
  return { kind: "committed", receipt: { incident_id: incidentId, status, feedback_id: receipt.feedback_id, applied_to_model: false } };
}

export const nativeIncidentReview: IncidentReviewActions = { submit: submitReview, read: readIncidentDetail };
