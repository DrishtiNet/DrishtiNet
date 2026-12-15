/**
 * [INPUT]: One current peer, exact evidence ID, shadow profile and broker UTC cutoff.
 * [OUTPUT]: A renderer-safe projection of the validated native fusion snapshot.
 * [POS]: Fences visible shadow results to the exact request and supports no write operations.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export const profileComponents = {
  D: ["D"], P: ["P"], G: ["G"], "D+P": ["D", "P"], "D+G": ["D", "G"], "D+P+G": ["D", "P", "G"],
} as const;
export type FusionProfile = keyof typeof profileComponents;
export type ComponentName = "D" | "P" | "G";
export type FusionTarget = { evidenceId: string; source: "counter" | "flow" };
export type FusionScope = { generation: number; endpointId: string; credentialRevision: string };
type Selector = FusionScope & { evidenceId: string; profile: FusionProfile; cutoffMs: number };
export type Observation = {
  evidence_id: string;
  credential_revision: string;
  authorization_id: string;
  source_session_id: string;
  collection_session_id: string;
  policy: string;
  runtime_generation: number;
  writer_generation: number;
  start_ms: number;
  end_ms: number;
  outer_start_ms: number;
  outer_end_ms: number;
  guaranteed_start_ms?: number;
  guaranteed_end_ms?: number;
  available_at_ms: number;
  coverage: "observed_complete" | "observed_partial";
  lower_offset_ms: number;
  upper_offset_ms: number;
  clock_proof_ids: [string, string];
};
type Approval = { evidence_id: string; approval_id: string; approval_observed_at_ms: number };
export type Component = {
  id: string;
  evidence_id: string;
  score: number;
  model_digest: string;
  policy: string;
  available_at_ms: number;
  reference_digest?: string;
  reference_count?: number;
  reference_cutoff_ms?: number;
  issuance_commit_ms?: number;
  reference?: Approval[];
  reference_evidence_ids?: string[];
};
export type FusionSnapshot = {
  runtime_generation: number;
  schema: "danie-fusion-shadow-v2";
  endpoint_id: string;
  profile: FusionProfile;
  cutoff_ms: number;
  selected_evidence_id: string;
  snapshot_id: string;
  interval_contract: string;
  calibration_claim: "uncalibrated_shadow";
  confirmed_attack: false;
  clock_alignment: string;
  target: Observation | null;
  flow: {
    target: Observation | null;
    reference_evidence_ids: string[];
    reference_capped: boolean;
    reference_gap_count: number | null;
    graph_truncated: boolean;
    reason: string | null;
  } | null;
  components: Partial<Record<ComponentName, Component>>;
  eligibility: Partial<Record<ComponentName, { eligible: boolean; reason: string | null }>>;
  fusion: { state: "scored" | "abstain"; reason: string | null; fused: number | null; threshold: null; decision: null };
};

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^[0-9a-f]{64}$/;
const token = /^[a-z][a-z0-9_-]{0,79}$/;
const maxUtc = 253_402_300_799_999;

export function isEvidenceId(value: unknown): value is string {
  return typeof value === "string" && digest.test(value);
}
export function isFusionTime(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= maxUtc;
}

function id(value: unknown) { return typeof value === "string" && uuid.test(value); }
function score(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
}
function code(value: unknown) { return typeof value === "string" && token.test(value); }
function reason(value: unknown) { return value === null || code(value); }
function object(value: unknown) { return value !== null && typeof value === "object" && !Array.isArray(value); }
function ids(value: unknown, max: number) {
  return Array.isArray(value) && value.length <= max && value.every(isEvidenceId) && new Set(value).size === value.length;
}
function optionalTime(value: unknown, cutoff: number) {
  return value === undefined || (isFusionTime(value) && value <= cutoff);
}

function observation(value: Observation | null, selector: Selector): boolean {
  return value === null || (object(value) && value.credential_revision === selector.credentialRevision
    && value.runtime_generation === selector.generation && Number.isSafeInteger(value.writer_generation) && value.writer_generation > 0
    && isEvidenceId(value.evidence_id) && id(value.authorization_id) && id(value.source_session_id)
    && typeof value.collection_session_id === "string" && /^[0-9a-f]{32}$/.test(value.collection_session_id)
    && code(value.policy) && isFusionTime(value.start_ms) && isFusionTime(value.end_ms) && value.start_ms < value.end_ms
    && isFusionTime(value.outer_start_ms) && isFusionTime(value.outer_end_ms) && isFusionTime(value.available_at_ms)
    && value.outer_start_ms < value.outer_end_ms && value.outer_end_ms <= value.available_at_ms
    && value.available_at_ms <= selector.cutoffMs
    && optionalTime(value.guaranteed_start_ms, value.outer_end_ms) && optionalTime(value.guaranteed_end_ms, value.outer_end_ms)
    && (value.guaranteed_start_ms === undefined ? value.guaranteed_end_ms === undefined
      : value.guaranteed_end_ms !== undefined && value.guaranteed_start_ms < value.guaranteed_end_ms)
    && Number.isSafeInteger(value.lower_offset_ms) && Number.isSafeInteger(value.upper_offset_ms)
    && value.upper_offset_ms - value.lower_offset_ms >= 0 && value.upper_offset_ms - value.lower_offset_ms <= 100
    && value.outer_start_ms === value.start_ms + value.lower_offset_ms && value.outer_end_ms === value.end_ms + value.upper_offset_ms
    && (value.coverage === "observed_complete" || value.coverage === "observed_partial")
    && ids(value.clock_proof_ids, 2) && value.clock_proof_ids.length === 2);
}

function component(value: Component | undefined, expected: Observation | null, cutoff: number) {
  if (!value || !object(value) || value.evidence_id !== expected?.evidence_id
    || !score(value.score) || !isEvidenceId(value.id) || !isEvidenceId(value.model_digest) || !code(value.policy)
    || !isFusionTime(value.available_at_ms) || value.available_at_ms > cutoff
    || !optionalTime(value.reference_cutoff_ms, value.available_at_ms)
    || !optionalTime(value.issuance_commit_ms, value.available_at_ms)
    || (value.reference_digest !== undefined && !isEvidenceId(value.reference_digest))
    || (value.reference_count !== undefined
      && !(Number.isSafeInteger(value.reference_count) && value.reference_count > 0 && value.reference_count <= 2048))) return false;
  return (value.reference_evidence_ids === undefined || ids(value.reference_evidence_ids, 8))
    && (value.reference === undefined || (Array.isArray(value.reference) && value.reference.length <= 12
      && value.reference.every((approval) => object(approval) && isEvidenceId(approval.evidence_id) && id(approval.approval_id)
        && isFusionTime(approval.approval_observed_at_ms) && approval.approval_observed_at_ms <= (value.issuance_commit_ms ?? cutoff))));
}

export async function readFusionShadow(selector: Selector): Promise<FusionSnapshot> {
  const { generation, endpointId, credentialRevision, evidenceId, profile, cutoffMs } = selector;
  if (!Number.isSafeInteger(generation) || generation < 1 || !id(endpointId) || !isEvidenceId(credentialRevision)
    || !isEvidenceId(evidenceId) || !Object.prototype.hasOwnProperty.call(profileComponents, profile) || !isFusionTime(cutoffMs)) {
    throw new Error("invalid_fusion_selector");
  }
  const result = await invoke<FusionSnapshot>("danie_fusion_shadow", selector);
  if (!object(result) || result.schema !== "danie-fusion-shadow-v2" || result.endpoint_id !== endpointId
    || result.runtime_generation !== generation || result.selected_evidence_id !== evidenceId || result.profile !== profile
    || result.cutoff_ms !== cutoffMs || result.calibration_claim !== "uncalibrated_shadow" || result.confirmed_attack !== false
    || !isEvidenceId(result.snapshot_id) || !code(result.clock_alignment) || !code(result.interval_contract)
    || !observation(result.target, selector) || (result.target !== null && result.target.evidence_id !== evidenceId)
    || !object(result.fusion) || result.fusion.threshold !== null || result.fusion.decision !== null || !reason(result.fusion.reason)
    || !object(result.components) || !object(result.eligibility)) throw new Error("invalid_fusion_snapshot");

  const flow = result.flow;
  if (flow !== null && (!object(flow) || !observation(flow.target, selector) || !reason(flow.reason)
    || !ids(flow.reference_evidence_ids, 8) || typeof flow.reference_capped !== "boolean"
    || typeof flow.graph_truncated !== "boolean" || (flow.reference_gap_count !== null
      && !(Number.isSafeInteger(flow.reference_gap_count) && flow.reference_gap_count >= 0 && flow.reference_gap_count <= 7)))) {
    throw new Error("invalid_fusion_snapshot");
  }
  const names: readonly ComponentName[] = profileComponents[profile];
  const eligible = names.every((name) => result.eligibility[name]?.eligible === true);
  if (Object.keys(result.eligibility).length !== names.length || Object.keys(result.components).some((name) =>
    !names.some((required) => required === name))
    || !names.every((name) => {
      const item = result.eligibility[name];
      return item && reason(item.reason) && (item.eligible === true
        ? item.reason === null && component(result.components[name], name === "G" ? flow?.target ?? null : result.target, cutoffMs)
        : item.eligible === false && item.reason !== null && result.components[name] === undefined);
    })
    || (eligible ? result.fusion.state !== "scored" || !score(result.fusion.fused)
      : result.fusion.state !== "abstain" || result.fusion.fused !== null)) throw new Error("invalid_fusion_snapshot");
  return result;
}
