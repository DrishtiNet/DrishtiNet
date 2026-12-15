/**
 * [INPUT]: Uses explicit evidence IDs and an immutable local snapshot with scoped findings, forecast steps, and Twin previews.
 * [OUTPUT]: Resolves allowlisted graph facts, scoped evidence, local Twin comparisons, and imported forecast steps.
 * [POS]: Resolves citations and projects typed facts for local evidence assistance.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import type { Finding } from "../api/types";
import type { CounterfactualGraph, CounterfactualRequest, CounterfactualResult } from "./CounterfactualPanel";
import type { DesktopForecast, DesktopForecastImport } from "./desktopClient";
import type { EvidenceGraphSnapshot } from "./EvidenceGraphPanel";

export type CopilotEvidenceScope = Readonly<{
  workspace_id: string;
  generation: number;
  snapshot_revision: string;
}>;

type ScopedRecord<T> = Readonly<{
  scope: CopilotEvidenceScope;
  value: Readonly<T>;
  observed_at_ms?: number | null;
}>;

type Immutable<T> = { readonly [Key in keyof T]: Immutable<T[Key]> };
type StoredFinding = Pick<Finding, "id" | "asset_id" | "cve_id" | "severity">;
type ImportedForecast = Immutable<Extract<DesktopForecastImport, { status: "imported" }>>;
type Forecast = { id: string } & (Immutable<DesktopForecast> | ImportedForecast);
type TwinPreview = { id: string } & Pick<CounterfactualRequest, "snapshot_id" | "operation" | "target_id">
  & { comparison: Readonly<CounterfactualResult["comparison"]> };

export type CopilotEvidenceSnapshot = Readonly<{
  scope: CopilotEvidenceScope;
  evidence: Immutable<EvidenceGraphSnapshot>;
  findings?: readonly ScopedRecord<StoredFinding>[];
  forecasts?: readonly ScopedRecord<Forecast>[];
  twin_previews?: readonly ScopedRecord<TwinPreview>[];
}>;

export type CopilotEvidenceReference = Readonly<
  | { kind: "asset"; asset_id: string }
  | { kind: "connection"; connection_id: string }
  | { kind: "advisory"; asset_id: string; cve_id: string }
  | { kind: "finding"; finding_id: string }
  | { kind: "path"; source_id: string; target_id: string }
  | { kind: "forecast"; forecast_id: string; step: number }
  | { kind: "twin_preview"; preview_id: string }
>;

export type CopilotGraphReference = Extract<CopilotEvidenceReference, { kind: "asset" | "connection" | "advisory" | "path" }>;

export type CopilotEvidenceSelection = Readonly<{
  scope: CopilotEvidenceScope;
  references: readonly CopilotEvidenceReference[];
}>;

export const COPILOT_EVIDENCE_MAX_ITEMS = 8;
const MAX_ID_LENGTH = 128;
const MAX_PATH_ASSETS = 7;
export const IMPORTED_FORECAST_MAX_STEPS = 5;
const topologyCoverage = ["empty", "assets_only", "stored_connections", "partial"] as const;
const pathCoverage = ["bounded", "truncated"] as const;
const counterCoverage = ["observed", "unavailable"] as const;
const intelPackStates = ["fresh", "stale", "missing", "unavailable"] as const;
const applicabilityStates = ["exact_match", "version_unknown"] as const;
const severities = ["critical", "high", "medium", "low", "info", "none"] as const;
const forecastClasses = ["NORMAL", "RECONNAISSANCE", "INITIAL_ACCESS", "EXECUTION", "PERSISTENCE",
  "PRIVILEGE_ESCALATION", "LATERAL_MOVEMENT", "EXFILTRATION"] as const;
const graphReasons = ["no_topology", "unverified_topology_contract"] as const;
const comparisonStates = ["complete", "partial", "unavailable"] as const;

type EvidenceItem = Readonly<
  | { kind: "asset"; provenance: "stored_asset"; asset_id: string; recorded_exposed: boolean | null }
  | { kind: "connection"; provenance: "stored_connection"; connection_id: string; source_id: string; target_id: string }
  | { kind: "advisory"; provenance: "offline_advisory_pack"; asset_id: string; cve_id: string;
      applicability: typeof applicabilityStates[number]; historical: boolean }
  | { kind: "finding"; provenance: "stored_finding"; finding_id: string; asset_id: string; cve_id: string | null;
      severity: typeof severities[number] | null; observed_at_ms: number | null }
  | { kind: "path"; provenance: "computed_recorded_reachability"; source_id: string; target_id: string; asset_ids: readonly string[] }
  | { kind: "forecast"; provenance: "bundled_sample" | "imported_capture"; forecast_id: string; step: number;
      predicted_class: typeof forecastClasses[number]; class_confidence_score: number; uncalibrated_threat_score: number;
      model_artifact_sha256: string; graph_mode: "temporal_only"; graph_reason: typeof graphReasons[number];
      input_coverage: { observed_flows: number; flow_windows: number } | null;
      evidence_status: "insufficient_evidence" | null; observed_at_ms: number | null }
  | { kind: "twin_preview"; provenance: "hypothetical_comparison"; preview_id: string; target_id: string;
      operation: TwinPreview["operation"]; comparison_status: typeof comparisonStates[number];
      baseline_pairs: number; scenario_pairs: number; removed_pairs: number | null; observed_at_ms: number | null }
>;

type GraphEvidence = Extract<EvidenceItem, { kind: CopilotGraphReference["kind"] }>;
type ForecastEvidence = Extract<EvidenceItem, { kind: "forecast" }>;
type TwinComparison = Omit<Extract<EvidenceItem, { kind: "twin_preview" }>, "preview_id" | "observed_at_ms">;
export type LocalTwinComparison = TwinComparison & Readonly<{ snapshot_id: string }>;

type EvidenceCoverage = Readonly<{
  topology: typeof topologyCoverage[number];
  paths: typeof pathCoverage[number];
  counter_coverage: typeof counterCoverage[number];
  last_counter_interval_at_ms: number | null;
  intel_pack: typeof intelPackStates[number];
  nodes_truncated: boolean;
  edges_truncated: boolean;
  paths_truncated: boolean;
  advisories_truncated: boolean;
}>;

export type CopilotEvidenceContext = Readonly<{
  schema_version: 1;
  scope: CopilotEvidenceScope;
  graph_snapshot_id: string;
  coverage: EvidenceCoverage;
  items: readonly EvidenceItem[];
}>;

type EvidenceIssue = "stale_scope" | "missing_evidence" | "unsupported_evidence";

export type CopilotEvidenceContextResult =
  | { status: "ready"; context: CopilotEvidenceContext }
  | { status: "unavailable"; reason: EvidenceIssue | "missing_snapshot" | "empty_selection" | "selection_limit" };

function isId(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_ID_LENGTH
    && !/[^A-Za-z0-9_-]/.test(value);
}

function isGraphId(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && [...value].length <= MAX_ID_LENGTH;
}

function isCve(value: unknown): value is string {
  return typeof value === "string" && value.length <= 28 && /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(value)
    && !/[^A-Z0-9-]/.test(value);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isScore(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1;
}

function isOneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T {
  return allowed.some((entry) => entry === value);
}

function sameScope(left: CopilotEvidenceScope, right: CopilotEvidenceScope): boolean {
  return left.workspace_id === right.workspace_id && left.generation === right.generation
    && left.snapshot_revision === right.snapshot_revision;
}

function projectCoverage({ graph, reachability, advisories, coverage }: CopilotEvidenceSnapshot["evidence"]): EvidenceCoverage | null {
  const { topology, paths, counter_coverage, last_counter_interval_at_ms, intel_pack } = coverage;
  const { nodes_truncated, edges_truncated } = graph;
  if (!isOneOf(topology, topologyCoverage) || !isOneOf(paths, pathCoverage)
    || !isOneOf(counter_coverage, counterCoverage) || !isOneOf(intel_pack, intelPackStates)
    || (counter_coverage === "observed" ? !isCount(last_counter_interval_at_ms) : last_counter_interval_at_ms !== null)
    || [nodes_truncated, edges_truncated, reachability.truncated, advisories.truncated]
      .some((flag) => typeof flag !== "boolean")) return null;

  return { topology, paths, counter_coverage, last_counter_interval_at_ms, intel_pack, nodes_truncated, edges_truncated,
    paths_truncated: reachability.truncated, advisories_truncated: advisories.truncated };
}

function resolveScoped<T extends { id: string }>(records: readonly ScopedRecord<T>[] | undefined, id: string,
  scope: CopilotEvidenceScope): ScopedRecord<T> | EvidenceIssue {
  if (!isId(id)) return "unsupported_evidence";
  const [record, duplicate] = records?.filter(({ value }) => value.id === id) ?? [];
  if (!record) return "missing_evidence";
  if (duplicate) return "unsupported_evidence";
  return sameScope(record.scope, scope) ? record : "stale_scope";
}

function projectForecastStep(source: Forecast["source"], forecast: Forecast["forecast"], forecastId: string,
  stepNumber: number, observedAt?: number | null): ForecastEvidence | EvidenceIssue {
  if (!isCount(stepNumber) || stepNumber === 0 || !Array.isArray(forecast?.rollout_steps)) return "unsupported_evidence";
  const [step, duplicate] = forecast.rollout_steps.filter((row) => row?.step === stepNumber);
  if (!step) return "missing_evidence";
  const { model_contract: model, input_coverage, evidence_status } = forecast;
  if (duplicate || (source !== "bundled_sample" && source !== "imported_capture")
    || !isOneOf(step.predicted_class, forecastClasses) || !isScore(step.prediction_confidence) || !isScore(step.threat_score)
    || !model || model.schema_version !== 1 || model.model_id !== "drishtinet-baseline-cpu"
    || model.feature_schema !== "drishtinet-temporal-v1" || model.graph_schema !== null
    || model.graph_mode !== "temporal_only" || model.score_semantics !== "uncalibrated_score"
    || typeof model.artifact_sha256 !== "string" || model.artifact_sha256.length !== 64
    || /[^a-f0-9]/.test(model.artifact_sha256) || !isOneOf(model.graph_reason, graphReasons)
    || (input_coverage != null && (!isCount(input_coverage.observed_flows) || !isCount(input_coverage.flow_windows)))
    || (evidence_status != null && evidence_status !== "insufficient_evidence")) return "unsupported_evidence";

  return { kind: "forecast", provenance: source, forecast_id: forecastId, step: stepNumber,
    predicted_class: step.predicted_class, class_confidence_score: step.prediction_confidence,
    uncalibrated_threat_score: step.threat_score, model_artifact_sha256: model.artifact_sha256,
    graph_mode: model.graph_mode, graph_reason: model.graph_reason, evidence_status: evidence_status ?? null,
    input_coverage: input_coverage ? { observed_flows: input_coverage.observed_flows, flow_windows: input_coverage.flow_windows } : null,
    observed_at_ms: isCount(observedAt) ? observedAt : null };
}

function projectForecast(snapshot: CopilotEvidenceSnapshot, ref: Extract<CopilotEvidenceReference, { kind: "forecast" }>): ForecastEvidence | EvidenceIssue {
  if (!isCount(ref.step) || ref.step === 0) return "unsupported_evidence";
  const record = resolveScoped(snapshot.forecasts, ref.forecast_id, snapshot.scope);
  return typeof record === "string" ? record : projectForecastStep(record.value.source, record.value.forecast,
    ref.forecast_id, ref.step, record.observed_at_ms);
}

export function resolveLocalImportedForecastStep(
  generation: number, record: Readonly<{ generation: number; imported: ImportedForecast }>,
  selection: Readonly<{ forecastId: string; step: number }>,
): ForecastEvidence | EvidenceIssue {
  if (!isCount(generation) || generation === 0 || record.generation !== generation) return "stale_scope";
  const { imported } = record;
  const { forecast } = imported;
  if (imported.status !== "imported" || imported.source !== "imported_capture" || typeof forecast?.job_id !== "string"
    || forecast.job_id.length !== 32 || /[^0-9a-f]/.test(forecast.job_id) || !Array.isArray(forecast.rollout_steps)
    || forecast.rollout_steps.length > IMPORTED_FORECAST_MAX_STEPS || selection.step > IMPORTED_FORECAST_MAX_STEPS) {
    return "unsupported_evidence";
  }
  if (forecast.job_id !== selection.forecastId) return "stale_scope";
  return projectForecastStep(imported.source, forecast, selection.forecastId, selection.step);
}

function projectGraphReference(
  evidence: CopilotEvidenceSnapshot["evidence"], ref: CopilotGraphReference, acceptsId = isId,
): GraphEvidence | EvidenceIssue {
  const { graph, reachability, advisories } = evidence;
  const hasAsset = (id: string) => graph.nodes.filter(({ asset_id }) => asset_id === id).length === 1;

  switch (ref.kind) {
    case "asset": {
      if (!acceptsId(ref.asset_id)) return "unsupported_evidence";
      const [asset, duplicate] = graph.nodes.filter(({ asset_id }) => asset_id === ref.asset_id);
      if (!asset) return "missing_evidence";
      if (duplicate) return "unsupported_evidence";
      const { asset_id, recorded_exposed } = asset;
      if (recorded_exposed !== null && typeof recorded_exposed !== "boolean") return "unsupported_evidence";
      return { kind: "asset", provenance: "stored_asset", asset_id, recorded_exposed };
    }
    case "connection": {
      if (!acceptsId(ref.connection_id)) return "unsupported_evidence";
      const [edge, duplicate] = graph.edges.filter(({ connection_id }) => connection_id === ref.connection_id);
      if (!edge) return "missing_evidence";
      if (duplicate) return "unsupported_evidence";
      const { connection_id, source_id, target_id, evidence } = edge;
      if (evidence !== "stored_connection" || !acceptsId(source_id) || !acceptsId(target_id)) return "unsupported_evidence";
      if (!hasAsset(source_id) || !hasAsset(target_id)) return "missing_evidence";
      return { kind: "connection", provenance: "stored_connection", connection_id, source_id, target_id };
    }
    case "advisory": {
      if (!acceptsId(ref.asset_id) || !isCve(ref.cve_id)) return "unsupported_evidence";
      const [advisory, duplicate] = advisories.items.filter(({ asset_id, cve_id }) => asset_id === ref.asset_id && cve_id === ref.cve_id);
      if (!advisory || !hasAsset(ref.asset_id)) return "missing_evidence";
      if (duplicate) return "unsupported_evidence";
      const { asset_id, cve_id, applicability, historical } = advisory;
      if (!isOneOf(applicability, applicabilityStates) || typeof historical !== "boolean") return "unsupported_evidence";
      return { kind: "advisory", provenance: "offline_advisory_pack", asset_id, cve_id, applicability, historical };
    }
    case "path": {
      if (!acceptsId(ref.source_id) || !acceptsId(ref.target_id)) return "unsupported_evidence";
      const [path, duplicate] = reachability.paths.filter(({ source_id, target_id }) => source_id === ref.source_id && target_id === ref.target_id);
      if (!path) return "missing_evidence";
      if (duplicate) return "unsupported_evidence";
      const { source_id, target_id, asset_ids } = path;
      if (asset_ids.length < 2 || asset_ids.length > MAX_PATH_ASSETS || !asset_ids.every(acceptsId)
        || new Set(asset_ids).size !== asset_ids.length
        || asset_ids[0] !== source_id || asset_ids[asset_ids.length - 1] !== target_id) return "unsupported_evidence";
      if (!graph.nodes.some((asset) => asset.asset_id === source_id && asset.recorded_exposed === true)) {
        return "unsupported_evidence";
      }
      if (!asset_ids.every(hasAsset) || asset_ids.slice(1).some((target, index) => !graph.edges.some((edge) =>
        edge.evidence === "stored_connection" && edge.source_id === asset_ids[index] && edge.target_id === target))) {
        return "missing_evidence";
      }
      return { kind: "path", provenance: "computed_recorded_reachability", source_id, target_id, asset_ids: [...asset_ids] };
    }
    default:
      return "unsupported_evidence";
  }
}

export function resolveLocalGraphEvidence(evidence: CopilotEvidenceSnapshot["evidence"], snapshotId: string,
  reference: CopilotGraphReference): GraphEvidence | EvidenceIssue {
  if (evidence.graph.snapshot_id !== snapshotId) return "stale_scope";
  if (!isId(snapshotId) || evidence.graph.schema_version !== 1 || !projectCoverage(evidence)) return "unsupported_evidence";
  return projectGraphReference(evidence, reference, isGraphId);
}

export function connectedStoredAssetIds(graph: CounterfactualGraph): ReadonlySet<string> {
  const ids = new Set(graph.nodes.map(({ asset_id }) => asset_id));
  const connected = new Set<string>();
  for (const edge of graph.edges) {
    if (edge.evidence === "stored_connection" && ids.has(edge.source_id) && ids.has(edge.target_id)) {
      connected.add(edge.source_id);
      connected.add(edge.target_id);
    }
  }
  return connected;
}

function projectTwinComparison(graph: CounterfactualGraph, value: Pick<TwinPreview, "snapshot_id" | "operation" | "target_id" | "comparison">,
  acceptsId = isId): TwinComparison | EvidenceIssue {
  const { snapshot_id, operation, target_id, comparison } = value;
  if (snapshot_id !== graph.snapshot_id) return "stale_scope";
  if (!acceptsId(target_id) || (operation !== "remove_recorded_exposure" && operation !== "block_recorded_connection"
      && operation !== "isolate_recorded_asset")
    || !comparison || !isOneOf(comparison.status, comparisonStates) || !isCount(comparison.baseline_pairs)
    || !isCount(comparison.scenario_pairs)
    || (comparison.status === "complete"
      ? !isCount(comparison.removed_pairs) || comparison.removed_pairs !== comparison.baseline_pairs - comparison.scenario_pairs
      : comparison.removed_pairs !== null)) {
    return "unsupported_evidence";
  }
  if (operation !== "block_recorded_connection") {
    const [asset, duplicate] = graph.nodes.filter(({ asset_id }) => asset_id === target_id);
    if (duplicate) return "unsupported_evidence";
    if (!asset || (operation === "isolate_recorded_asset" ? !connectedStoredAssetIds(graph).has(target_id)
      : asset.recorded_exposed !== true)) return "missing_evidence";
  } else {
    const [edge, duplicate] = graph.edges.filter(({ connection_id }) => connection_id === target_id);
    if (duplicate) return "unsupported_evidence";
    if (edge?.evidence !== "stored_connection") return "missing_evidence";
  }
  return { kind: "twin_preview", provenance: "hypothetical_comparison", target_id, operation,
    comparison_status: comparison.status, baseline_pairs: comparison.baseline_pairs, scenario_pairs: comparison.scenario_pairs,
    removed_pairs: comparison.removed_pairs };
}

export function resolveLocalTwinComparison(
  graph: CounterfactualGraph, generation: number, request: CounterfactualRequest & { generation: number },
  result: CounterfactualResult,
): LocalTwinComparison | EvidenceIssue {
  if (!isCount(generation) || generation === 0 || request.generation !== generation
    || request.snapshot_id !== graph.snapshot_id || result.snapshot_id !== request.snapshot_id) return "stale_scope";
  if (request.schema_version !== 1 || result.schema_version !== 1 || typeof graph.snapshot_id !== "string"
    || graph.snapshot_id.length !== 64 || /[^a-f0-9]/.test(graph.snapshot_id)
    || request.operation !== result.operation || request.target_id !== result.target_id) return "unsupported_evidence";
  const comparison = projectTwinComparison(graph, result, isGraphId);
  return typeof comparison === "string" ? comparison : { ...comparison, snapshot_id: result.snapshot_id };
}

function projectReference(snapshot: CopilotEvidenceSnapshot, ref: CopilotEvidenceReference): EvidenceItem | EvidenceIssue {
  const { graph } = snapshot.evidence;
  const hasAsset = (id: string) => graph.nodes.some(({ asset_id }) => asset_id === id);

  switch (ref.kind) {
    case "asset":
    case "connection":
    case "advisory":
    case "path":
      return projectGraphReference(snapshot.evidence, ref);
    case "finding": {
      const record = resolveScoped(snapshot.findings, ref.finding_id, snapshot.scope);
      if (typeof record === "string") return record;
      const { id, asset_id, cve_id, severity } = record.value;
      if (!isId(asset_id) || (cve_id !== null && !isCve(cve_id))) return "unsupported_evidence";
      if (!hasAsset(asset_id)) return "missing_evidence";
      return { kind: "finding", provenance: "stored_finding", finding_id: id, asset_id, cve_id,
        severity: isOneOf(severity, severities) ? severity : null,
        observed_at_ms: isCount(record.observed_at_ms) ? record.observed_at_ms : null };
    }
    case "forecast":
      return projectForecast(snapshot, ref);
    case "twin_preview": {
      const record = resolveScoped(snapshot.twin_previews, ref.preview_id, snapshot.scope);
      if (typeof record === "string") return record;
      const comparison = projectTwinComparison(graph, record.value);
      return typeof comparison === "string" ? comparison : { ...comparison, preview_id: record.value.id,
        observed_at_ms: isCount(record.observed_at_ms) ? record.observed_at_ms : null };
    }
    default:
      return "unsupported_evidence";
  }
}

export function buildCopilotEvidenceContext(snapshot: CopilotEvidenceSnapshot | null,
  selection: CopilotEvidenceSelection): CopilotEvidenceContextResult {
  if (!snapshot) return { status: "unavailable", reason: "missing_snapshot" };
  const { scope, evidence } = snapshot;
  if (!sameScope(selection.scope, scope)) return { status: "unavailable", reason: "stale_scope" };
  if (selection.references.length === 0) return { status: "unavailable", reason: "empty_selection" };
  if (selection.references.length > COPILOT_EVIDENCE_MAX_ITEMS) return { status: "unavailable", reason: "selection_limit" };
  const { workspace_id, generation, snapshot_revision } = scope;
  const { snapshot_id, schema_version } = evidence.graph;
  const coverage = projectCoverage(evidence);
  if (!isId(workspace_id) || !isCount(generation) || generation === 0 || !isId(snapshot_revision)
    || !isId(snapshot_id) || schema_version !== 1 || !coverage) return { status: "unavailable", reason: "unsupported_evidence" };

  const items: EvidenceItem[] = [];
  for (const reference of selection.references) {
    const item = projectReference(snapshot, reference);
    if (typeof item === "string") return { status: "unavailable", reason: item };
    items.push(item);
  }

  return { status: "ready", context: { schema_version: 1, scope: { workspace_id, generation, snapshot_revision },
    graph_snapshot_id: snapshot_id, coverage, items } };
}
