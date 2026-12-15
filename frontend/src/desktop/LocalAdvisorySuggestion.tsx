/**
 * [INPUT]: Uses a complete Twin advisory offer, its stored graph, and fixed native Ollama commands.
 * [OUTPUT]: Displays a scoped generated suggestion and offers to fill the manual preview selectors.
 * [POS]: Keeps transient local generation separate from saved advisory review and native preview actions.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import type { AdvisoryReviewOffer } from "./AdvisoryReview";
import { cancelOllamaGeneration } from "./ai-settings/aiSettingsClient";
import type { CounterfactualGraph, CounterfactualOperation } from "./CounterfactualPanel";

type AdvisoryOperation = Exclude<CounterfactualOperation, "isolate_recorded_asset">;
type Scope = { generation: number; findingId: string; assetId: string; snapshotId: string };
type EvidenceRef = { kind: "finding" | "asset" | "connection"; id: string };
type Props = {
  generation: number;
  graph: CounterfactualGraph;
  offer: AdvisoryReviewOffer;
  previewOperation: AdvisoryOperation;
  previewTargetId: string;
  onChoose: (operation: AdvisoryOperation, targetId: string) => void;
};

const limitations = {
  product_version_unverified: "The product version is unverified.",
  advisory_pack_unavailable: "The advisory pack is unavailable for this suggestion.",
  exposure_unknown: "Stored exposure status is unknown.",
  nodes_truncated: "The stored asset list is partial.",
  edges_truncated: "The stored connection list is partial.",
  paths_truncated: "Modeled paths reached the evidence limit.",
  counter_coverage_unavailable: "Counter coverage is unavailable.",
  candidate_cap: "The suggestion uses a limited set of candidate changes.",
};
const noProposal = {
  insufficient_evidence: "The local model found insufficient evidence for a suggestion.",
  declined: "The local model returned no suggestion.",
};
const operationLabels: Record<AdvisoryOperation, string> = {
  remove_recorded_exposure: "Remove recorded exposure",
  block_recorded_connection: "Block recorded connection",
};
const referenceLabels = { finding: "Finding", asset: "Stored asset", connection: "Stored connection" };
const digest = /^[0-9a-f]{64}$/;

type Proposal = {
  status: "proposal";
  operation: AdvisoryOperation;
  targetId: string;
  refs: EvidenceRef[];
  codes: (keyof typeof limitations)[];
};
type AdvisoryResult = Proposal | { status: "no_proposal"; reason: keyof typeof noProposal };
const requestMessages = {
  busy: "A local Ollama request is already in progress.",
  rate_limited: "Local suggestions are temporarily rate limited.",
  timed_out: "The local suggestion timed out.",
  audit_unavailable: "The local audit record could not be saved.",
  output_too_large: "The local suggestion exceeded the response limit.",
} as const;
type State = AdvisoryResult | {
  status: "idle" | "pending" | "cancelling" | "cancelled" | "model_unavailable" | "evidence_unavailable" | "stale" | "failed"
    | keyof typeof requestMessages;
};

function exact(value: unknown, keys: string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.prototype.hasOwnProperty.call(value, key));
}

function localId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 256 && Array.from(value).length <= 128
    && !/[\uD800-\uDFFF]/u.test(value);
}

function requestFailure(error: unknown): State {
  switch (error) {
    case "cancelled": return { status: "cancelled" };
    case "provider_busy": return { status: "busy" };
    case "rate_limited": return { status: "rate_limited" };
    case "deadline_exceeded": return { status: "timed_out" };
    case "advisory_audit_unavailable":
    case "advisory_audit_outcome_unavailable": return { status: "audit_unavailable" };
    case "response_too_large": return { status: "output_too_large" };
    case "stale_snapshot": return { status: "stale" };
    case "advisory_unavailable":
    case "advisory_workspace_unavailable": return { status: "evidence_unavailable" };
    case "provider_disabled":
    case "model_missing":
    case "model_changed":
    case "transport_unavailable":
    case "runtime_unavailable":
    case "containment_unavailable":
    case "incompatible_model":
    case "resource_limited": return { status: "model_unavailable" };
    default: return { status: "failed" };
  }
}

function scopedAsset(graph: CounterfactualGraph, assetId: string) {
  const matches = graph.nodes.filter(asset => asset.asset_id === assetId);
  return matches.length === 1 ? matches[0] : undefined;
}

function storedIncidentConnection(graph: CounterfactualGraph, assetId: string, connectionId: string) {
  const matches = graph.edges.filter(edge => edge.connection_id === connectionId);
  const edge = matches[0];
  return matches.length === 1 && edge.evidence === "stored_connection" && (edge.source_id === assetId || edge.target_id === assetId)
    && !!scopedAsset(graph, edge.source_id) && !!scopedAsset(graph, edge.target_id);
}

function eligibleTarget(graph: CounterfactualGraph, assetId: string, operation: AdvisoryOperation, targetId: string) {
  return operation === "remove_recorded_exposure" ? targetId === assetId && scopedAsset(graph, assetId)?.recorded_exposed === true
    : storedIncidentConnection(graph, assetId, targetId);
}

function parseReply(raw: unknown, scope: Scope, graph: CounterfactualGraph): AdvisoryResult | null {
  if (!exact(raw, ["model", "digest", "result"]) || typeof raw.model !== "string" || !/^[A-Za-z0-9_.:/-]{1,256}$/.test(raw.model)
    || typeof raw.digest !== "string" || !digest.test(raw.digest)) return null;
  const result = raw.result;
  if (exact(result, ["status", "runtime_generation", "evidence_digest", "reason"]) && result.status === "no_proposal"
    && result.runtime_generation === scope.generation && typeof result.evidence_digest === "string" && digest.test(result.evidence_digest)
    && (result.reason === "insufficient_evidence" || result.reason === "declined")) {
    return { status: "no_proposal", reason: result.reason };
  }
  if (!exact(result, ["status", "runtime_generation", "evidence_digest", "finding_id", "asset_id", "snapshot_id",
    "operation_id", "target_id", "evidence_refs", "limitation_codes"]) || result.status !== "proposal"
    || result.runtime_generation !== scope.generation || typeof result.evidence_digest !== "string" || !digest.test(result.evidence_digest)
    || result.finding_id !== scope.findingId || result.asset_id !== scope.assetId || result.snapshot_id !== scope.snapshotId
    || (result.operation_id !== "remove_recorded_exposure" && result.operation_id !== "block_recorded_connection")
    || !localId(result.target_id)
    || !eligibleTarget(graph, scope.assetId, result.operation_id, result.target_id)
    || !Array.isArray(result.evidence_refs) || result.evidence_refs.length > 8
    || !Array.isArray(result.limitation_codes) || result.limitation_codes.length > Object.keys(limitations).length) return null;

  const refs: EvidenceRef[] = [];
  const seen = new Set<string>();
  for (const value of result.evidence_refs) {
    if (!exact(value, ["kind", "id"]) || !localId(value.id)) return null;
    const { kind, id } = value;
    if (kind !== "finding" && kind !== "asset" && kind !== "connection") return null;
    const inScope = kind === "finding" ? id === scope.findingId : kind === "asset" ? id === scope.assetId
      : storedIncidentConnection(graph, scope.assetId, id);
    const key = `${kind}:${id}`;
    if (!inScope || seen.has(key)) return null;
    seen.add(key);
    refs.push({ kind, id });
  }
  if (!seen.has(`finding:${scope.findingId}`) || !seen.has(`asset:${scope.assetId}`)
    || (result.operation_id === "block_recorded_connection" && !seen.has(`connection:${result.target_id}`))) return null;
  const codes = result.limitation_codes;
  if (!codes.every((code): code is keyof typeof limitations => typeof code === "string"
    && Object.prototype.hasOwnProperty.call(limitations, code)) || new Set(codes).size !== codes.length) return null;
  return { status: "proposal", operation: result.operation_id, targetId: result.target_id, refs, codes };
}

export function LocalAdvisorySuggestion({ generation, graph, offer, previewOperation, previewTargetId, onChoose }: Props) {
  if (!exact(offer, ["proposal_id", "finding_id", "asset_id"]) || typeof offer.proposal_id !== "string"
    || !/^[0-9a-f]{32}$/.test(offer.proposal_id) || !localId(offer.finding_id) || !localId(offer.asset_id) || !digest.test(graph.snapshot_id)
    || !Number.isSafeInteger(generation) || generation < 1 || !scopedAsset(graph, offer.asset_id)
    || !eligibleTarget(graph, offer.asset_id, previewOperation, previewTargetId)) return null;

  const scope = { generation, findingId: offer.finding_id, assetId: offer.asset_id, snapshotId: graph.snapshot_id };
  const key = JSON.stringify([generation, graph.snapshot_id, offer.proposal_id, offer.finding_id, offer.asset_id,
    previewOperation, previewTargetId]);
  return <SuggestionSession key={key} scope={scope} graph={graph} onChoose={onChoose} />;
}

function SuggestionSession({ scope, graph, onChoose }: Pick<Props, "graph" | "onChoose"> & { scope: Scope }) {
  const [state, setState] = useState<State>({ status: "idle" });
  const active = useRef<{ requestId: string; cancelling: boolean } | null>(null);
  useLayoutEffect(() => () => { active.current = null; }, []);

  async function generate() {
    if (active.current) return;
    let requestId: string;
    try {
      requestId = Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    } catch {
      setState({ status: "failed" });
      return;
    }
    const run = { requestId, cancelling: false };
    active.current = run;
    setState({ status: "pending" });
    let next: State;
    try {
      const raw = await invoke<unknown>("ai_ollama_propose", { requestId, ...scope });
      if (active.current !== run || run.cancelling) return;
      next = parseReply(raw, scope, graph) ?? { status: "failed" };
    } catch (error) {
      next = requestFailure(error);
    }
    if (active.current === run && !run.cancelling) {
      active.current = null;
      setState(next);
    }
  }

  async function cancel() {
    const run = active.current;
    if (!run || run.cancelling) return;
    run.cancelling = true;
    setState({ status: "cancelling" });
    let next: State;
    try {
      await cancelOllamaGeneration(run.requestId);
      next = { status: "cancelled" };
    } catch {
      next = { status: "failed" };
    }
    if (active.current === run) {
      active.current = null;
      setState(next);
    }
  }

  const busy = state.status === "pending" || state.status === "cancelling";
  const message = requestMessages[state.status as keyof typeof requestMessages];
  return <section aria-label="Local advisory suggestion" className="space-y-2 border-t border-hairline pt-3">
    <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => void generate()}>
      Request local suggestion
    </Button>
    {busy && <Button type="button" size="sm" variant="ghost" disabled={state.status === "cancelling"}
      onClick={() => void cancel()}>Cancel local suggestion</Button>}
    {busy && <p role="status">{state.status === "pending" ? "Waiting for the local suggestion…" : "Cancelling the local suggestion…"}</p>}
    {state.status === "cancelled" && <p role="status">Local suggestion cancelled.</p>}
    {state.status === "model_unavailable" && <p role="status">Local Ollama or the selected model is unavailable.</p>}
    {state.status === "evidence_unavailable" && <p role="status">Local advisory evidence is unavailable.</p>}
    {state.status === "stale" && <p role="status">The advisory evidence changed. Reload the graph and run a new preview.</p>}
    {message && <p role="status">{message}</p>}
    {state.status === "failed" && <p role="alert">The local suggestion could not be verified.</p>}
    {state.status === "no_proposal" && <p role="status">{noProposal[state.reason]}</p>}
    {state.status === "proposal" && <div className="space-y-2 [overflow-wrap:anywhere]">
      <h5 className="font-medium text-ink-primary">Generated suggestion from local Ollama</h5>
      <p>{operationLabels[state.operation]} · <code><bdi>{state.targetId}</bdi></code></p>
      <ul aria-label="Suggestion evidence" className="space-y-1">
        {state.refs.map(({ kind, id }) => <li key={`${kind}:${id}`}>{referenceLabels[kind]} <code><bdi>{id}</bdi></code></li>)}
      </ul>
      {state.codes.length > 0 && <ul aria-label="Suggestion limitations" className="list-disc space-y-1 pl-5">
        {state.codes.map(code => <li key={code}>{limitations[code]}</li>)}
      </ul>}
      <p>Fill the selectors, then choose Preview change to evaluate the suggestion.</p>
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" onClick={() => {
          if (eligibleTarget(graph, scope.assetId, state.operation, state.targetId)) onChoose(state.operation, state.targetId);
        }}>Fill preview selectors</Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setState({ status: "idle" })}>Hide local suggestion</Button>
      </div>
    </div>}
  </section>;
}
