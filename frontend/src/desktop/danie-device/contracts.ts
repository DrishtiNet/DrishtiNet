/**
 * [INPUT]: Accepts unknown client payloads for device, privacy, and host actions.
 * [OUTPUT]: Exports committed view states, client interfaces, and field-stripping parsers.
 * [POS]: Types the renderer boundary for DN-U01, DN-U02, and DN-U03. Native IPC is not called here.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */

export type DeviceAction = "startPairing" | "approveMonitoring" | "revoke";
export type FlowCoverage = "none" | "counters" | "partial";

type DeviceIdentity = {
  deviceId: string;
  peerFingerprint: string;
};

export type DeviceCommittedState =
  | { phase: "empty" }
  | { phase: "pending" }
  | { phase: "error" }
  | { phase: "denied"; action: DeviceAction }
  | ({ phase: "committed" | "monitoring" } & DeviceIdentity & {
      scopeLabel: string;
      enrolledAt: string;
      lastSeenAt: string | null;
      flowCoverage: FlowCoverage;
    })
  | ({ phase: "revoked" } & { deviceId: string; revokedAt: string })
  | ({ phase: "stale" } & DeviceIdentity & {
      lastSeenAt: string | null;
      flowCoverage: FlowCoverage;
    });

export interface DeviceUxClient {
  readDevice(): Promise<unknown>;
  startPairing(): Promise<unknown>;
  approveMonitoring(): Promise<unknown>;
  revoke(): Promise<unknown>;
}

export type RetentionCode = "session" | "spool";
export type AlertDeliveryCode = "notified" | "inbox-only";
export type SourceCode = "none" | "session-counters";
export type MissingDataCode = "training-off" | "payloads-excluded";

export type PrivacyViewState = {
  trainingEnabled: boolean;
  activeBundleId: string | null;
  retention: RetentionCode;
  alertDelivery: AlertDeliveryCode;
  source: SourceCode;
  missingData: MissingDataCode;
};

export const DEFAULT_PRIVACY: PrivacyViewState = {
  trainingEnabled: false,
  activeBundleId: null,
  retention: "session",
  alertDelivery: "inbox-only",
  source: "none",
  missingData: "training-off",
};

export interface PrivacyUxClient {
  readPrivacy(): Promise<unknown>;
  confirmTraining(): Promise<unknown>;
  rollback(): Promise<unknown>;
}

export type HostCondition = "reachable" | "sleep" | "quit" | "network_loss" | "reconnect";

export type HostViewState = {
  condition: HostCondition;
  observedScore: string | null;
  scoreMarked: "current" | "stale" | "none";
  background: "blocked";
  continuousOffLanAlerts: false;
};

export type RevokeIntentReceipt = {
  queued: true;
  intentId: string;
};

export interface HostUxClient {
  readHost(): Promise<unknown>;
  reconnect(): Promise<unknown>;
  queueRevoke(): Promise<unknown>;
}

const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const PUBLIC_ID = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/;
const FINGERPRINT = /^[a-f0-9]{16,64}$/;
const SCOPE_LABEL = /^[A-Za-z0-9][A-Za-z0-9 .:_/-]{0,79}$/;
const BUNDLE_ID = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const SCORE = /^(?:0|[1-9]\d{0,2})$/;
const INTENT_ID = /^[a-z0-9-]{1,64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isoTime(value: unknown): string | null {
  return typeof value === "string" && ISO_TIME.test(value) ? value : null;
}

function optionalIsoTime(value: unknown): string | null | undefined {
  if (value === null) return null;
  const parsed = isoTime(value);
  return parsed === null ? undefined : parsed;
}

function publicId(value: unknown): string | null {
  return typeof value === "string" && PUBLIC_ID.test(value) ? value : null;
}

function fingerprint(value: unknown): string | null {
  return typeof value === "string" && FINGERPRINT.test(value) ? value : null;
}

function scopeLabel(value: unknown): string | null {
  return typeof value === "string" && SCOPE_LABEL.test(value) ? value : null;
}

function flowCoverage(value: unknown): FlowCoverage | null {
  return value === "none" || value === "counters" || value === "partial" ? value : null;
}

function deviceAction(value: unknown): DeviceAction | null {
  return value === "startPairing" || value === "approveMonitoring" || value === "revoke" ? value : null;
}

export function parseDeviceState(value: unknown): DeviceCommittedState {
  if (!isRecord(value)) return { phase: "error" };
  if (value.phase === "empty" || value.phase === "pending" || value.phase === "error") {
    return { phase: value.phase };
  }
  if (value.phase === "denied") {
    const action = deviceAction(value.action);
    return action ? { phase: "denied", action } : { phase: "error" };
  }
  if (value.phase === "revoked") {
    const deviceId = publicId(value.deviceId);
    const revokedAt = isoTime(value.revokedAt);
    return deviceId && revokedAt ? { phase: "revoked", deviceId, revokedAt } : { phase: "error" };
  }
  if (value.phase === "committed" || value.phase === "monitoring") {
    const deviceId = publicId(value.deviceId);
    const peerFingerprint = fingerprint(value.peerFingerprint);
    const label = scopeLabel(value.scopeLabel);
    const enrolledAt = isoTime(value.enrolledAt);
    const lastSeenAt = optionalIsoTime(value.lastSeenAt);
    const coverage = flowCoverage(value.flowCoverage);
    if (!deviceId || !peerFingerprint || !label || !enrolledAt || lastSeenAt === undefined || !coverage) {
      return { phase: "error" };
    }
    return {
      phase: value.phase,
      deviceId,
      peerFingerprint,
      scopeLabel: label,
      enrolledAt,
      lastSeenAt,
      flowCoverage: coverage,
    };
  }
  if (value.phase === "stale") {
    const deviceId = publicId(value.deviceId);
    const peerFingerprint = fingerprint(value.peerFingerprint);
    const lastSeenAt = optionalIsoTime(value.lastSeenAt);
    const coverage = flowCoverage(value.flowCoverage);
    if (!deviceId || !peerFingerprint || lastSeenAt === undefined || !coverage) return { phase: "error" };
    return { phase: "stale", deviceId, peerFingerprint, lastSeenAt, flowCoverage: coverage };
  }
  return { phase: "error" };
}

export function parsePrivacyState(value: unknown): PrivacyViewState {
  const record = isRecord(value) ? value : {};
  const activeBundleId = typeof record.activeBundleId === "string" && BUNDLE_ID.test(record.activeBundleId)
    ? record.activeBundleId
    : null;
  return {
    trainingEnabled: record.trainingEnabled === true,
    activeBundleId,
    retention: record.retention === "spool" ? "spool" : "session",
    alertDelivery: record.alertDelivery === "notified" ? "notified" : "inbox-only",
    source: record.source === "session-counters" ? "session-counters" : "none",
    missingData: record.missingData === "payloads-excluded" ? "payloads-excluded" : "training-off",
  };
}

export function applyRollback(current: PrivacyViewState, payload: unknown): PrivacyViewState {
  const next = parsePrivacyState(payload);
  return {
    ...next,
    trainingEnabled: current.trainingEnabled ? next.trainingEnabled : false,
  };
}

const HOST_CONDITIONS = new Set<HostCondition>(["reachable", "sleep", "quit", "network_loss", "reconnect"]);

export function applyHostPolicy(input: { condition: HostCondition; observedScore: string | null }): HostViewState {
  const scoreMarked = input.observedScore === null
    ? "none"
    : input.condition === "reachable" ? "current" : "stale";
  return {
    condition: input.condition,
    observedScore: input.observedScore,
    scoreMarked,
    background: "blocked",
    continuousOffLanAlerts: false,
  };
}

export function parseHostState(value: unknown): HostViewState {
  const record = isRecord(value) ? value : {};
  const condition = HOST_CONDITIONS.has(record.condition as HostCondition)
    ? record.condition as HostCondition
    : "network_loss";
  const observedScore = typeof record.observedScore === "string" && SCORE.test(record.observedScore)
    ? record.observedScore
    : null;
  return applyHostPolicy({ condition, observedScore });
}

export function parseReconnectResult(value: unknown): HostViewState {
  const parsed = parseHostState(value);
  const condition = parsed.condition === "reachable" ? "reconnect" : parsed.condition;
  return applyHostPolicy({ condition, observedScore: parsed.observedScore });
}

export function parseRevokeReceipt(value: unknown): RevokeIntentReceipt | null {
  if (!isRecord(value) || value.queued !== true) return null;
  if (typeof value.intentId !== "string" || !INTENT_ID.test(value.intentId)) return null;
  return { queued: true, intentId: value.intentId };
}
