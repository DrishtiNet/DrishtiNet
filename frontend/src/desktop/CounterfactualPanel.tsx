/**
 * [INPUT]: Uses the engine generation, a stored graph snapshot, and injected preview and cancel actions.
 * [OUTPUT]: Presents scoped Twin comparisons, operation-specific manual review guidance, and eligible local advisory review.
 * [POS]: Compares one hypothetical change against stored evidence and records explicit decisions on complete advisory previews.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Button } from "../components/Button";
import { ErrorState, LoadingBlock, Select } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { AdvisoryDecisionControls, AdvisoryReviewHistory, type AdvisoryReviewOffer } from "./AdvisoryReview";
import { connectedStoredAssetIds, resolveLocalTwinComparison, type LocalTwinComparison } from "./copilotEvidenceContext";
import type { EvidenceGraphSnapshot } from "./EvidenceGraphPanel";
import { LocalAdvisorySuggestion } from "./LocalAdvisorySuggestion";

type StoredGraph = EvidenceGraphSnapshot["graph"];

export type CounterfactualGraph = {
  snapshot_id: StoredGraph["snapshot_id"];
  nodes: readonly Pick<StoredGraph["nodes"][number], "asset_id" | "label" | "recorded_exposed">[];
  edges: readonly Pick<StoredGraph["edges"][number], "connection_id" | "source_id" | "target_id" | "evidence">[];
};

const operations = {
  remove_recorded_exposure: "Remove recorded exposure",
  block_recorded_connection: "Block recorded connection",
  isolate_recorded_asset: "Model asset isolation",
};

export type CounterfactualOperation = keyof typeof operations;

export type CounterfactualRequest = {
  schema_version: 1;
  snapshot_id: string;
  operation: CounterfactualOperation;
  target_id: string;
};

export type CounterfactualComparison = {
  status: "complete" | "partial" | "unavailable";
  baseline_pairs: number;
  scenario_pairs: number;
  removed_pairs: number | null;
  baseline_exposure_cents: string | null;
  scenario_exposure_cents: string | null;
  exposure_reduction_cents: string | null;
  loss_fraction_bps: number | null;
  path_changes?: CounterfactualPathChange[] | null;
};

type CounterfactualPath = { asset_ids: string[]; connection_ids: string[] };
type CounterfactualPathChange = { before: CounterfactualPath; after: CounterfactualPath | null };

function pathTarget({ asset_ids }: CounterfactualPath) {
  return asset_ids[asset_ids.length - 1];
}

function pathsMatchSnapshot(graph: CounterfactualGraph, result: CounterfactualResult) {
  const { operation, target_id, comparison } = result;
  const changes = comparison.path_changes;
  const isolation = operation === "isolate_recorded_asset";
  if (isolation && (result.advisory_review || changes === undefined)) return false;
  if (changes == null) return true;
  if (!Array.isArray(changes) || changes.length > 50 || comparison.status !== "complete") return false;
  const assets = new Map(graph.nodes.map((node) => [node.asset_id, node]));
  const edges = new Map(graph.edges.filter((edge) => edge.evidence === "stored_connection")
    .map((edge) => [edge.connection_id, edge]));
  function storedPath(path: CounterfactualPath) {
    if (!path || !Array.isArray(path.asset_ids) || !Array.isArray(path.connection_ids)) return false;
    const { asset_ids, connection_ids } = path;
    return asset_ids.length >= 2 && asset_ids.length <= 7 && connection_ids.length === asset_ids.length - 1
      && new Set(asset_ids).size === asset_ids.length && asset_ids.every((id) => assets.has(id))
      && assets.get(asset_ids[0])?.recorded_exposed === true && connection_ids.every((id, index) => {
        const edge = edges.get(id);
        return edge !== undefined && edge.source_id === asset_ids[index] && edge.target_id === asset_ids[index + 1];
      });
  }
  const pairs = new Set<string>();
  let removed = 0;
  for (const row of changes) {
    if (!row || !storedPath(row.before)) return false;
    const source = row.before.asset_ids[0];
    const target = pathTarget(row.before);
    const pair = JSON.stringify([source, target]);
    if (pairs.has(pair)) return false;
    pairs.add(pair);
    const removesSelectedRecord = operation === "remove_recorded_exposure"
      ? source === target_id && row.after === null
      : isolation ? row.before.asset_ids.includes(target_id) : row.before.connection_ids.includes(target_id);
    if (!removesSelectedRecord) return false;
    if (row.after === null) {
      removed += 1;
    } else if (!storedPath(row.after) || row.after.asset_ids[0] !== source || pathTarget(row.after) !== target
      || (isolation ? row.after.asset_ids : row.after.connection_ids).includes(target_id)) {
      return false;
    }
  }
  return removed === comparison.removed_pairs && changes.length <= comparison.baseline_pairs;
}

const recommendationLabels = {
  review_recorded_exposure: "Review recorded exposure",
  review_connection_policy: "Review connection policy",
  review_recorded_asset_isolation: "Review modeled asset isolation",
};

const recommendationKinds: Record<CounterfactualOperation, keyof typeof recommendationLabels> = {
  remove_recorded_exposure: "review_recorded_exposure",
  block_recorded_connection: "review_connection_policy",
  isolate_recorded_asset: "review_recorded_asset_isolation",
};

const manualReview: Record<CounterfactualOperation, {
  rationale: string;
  risk: string;
  prerequisite: string;
  verify: string;
  reversal: string;
}> = {
  remove_recorded_exposure: {
    rationale: "Review whether the asset still needs the exposure through which the stored paths start.",
    risk: "Removing exposure could cut off required access to the asset.",
    prerequisite: "Confirm the recorded exposure still exists and identify the access the asset needs.",
    verify: "Check that required access still works and that the intended exposure is gone after an approved change.",
    reversal: "Record the currently approved exposure settings and how the owner can restore them.",
  },
  block_recorded_connection: {
    rationale: "Review the specific directed connection that contributes to the stored paths.",
    risk: "Blocking the connection could interrupt services that depend on it.",
    prerequisite: "Confirm the connection is current, its direction is correct, and its dependent services are known.",
    verify: "Check that required flows work and that the selected direction is blocked after an approved change.",
    reversal: "Record the existing allow policy and the owner’s restoration procedure.",
  },
  isolate_recorded_asset: {
    rationale: "Review the asset as a group because the scenario removes all its stored connections together.",
    risk: "Isolating the asset could cut off dependent services or recovery access.",
    prerequisite: "Confirm the asset’s current connections and required services with its owner.",
    verify: "Check that approved alternate routes can carry required traffic.",
    reversal: "Record the existing segment and allowed connections before considering any separately approved change.",
  },
};

export type CounterfactualResult = CounterfactualRequest & {
  comparison: CounterfactualComparison;
  advisory_review?: AdvisoryReviewOffer;
  recommendation: {
    kind: keyof typeof recommendationLabels;
    snapshot_id: string;
    target_id: string;
    removed_pairs: number;
  } | null;
};

export type CounterfactualPanelProps = {
  generation: number | null;
  graph: CounterfactualGraph | null;
  preview: (request: CounterfactualRequest) => Promise<CounterfactualResult | { error: string }>;
  cancel: () => void | Promise<unknown>;
};

type PreviewState =
  | { status: "idle" | "pending" | "cancelling" | "cancelled" | "stale" }
  | { status: "failed"; message: string }
  | { status: "ready"; result: CounterfactualResult; context: LocalTwinComparison; runId: number };

function previewError(error: unknown): PreviewState {
  const code = error instanceof Error ? error.message : error;
  if (code === "stale_snapshot") return { status: "stale" };
  if (code === "simulation_cancelled") return { status: "cancelled" };
  return { status: "failed", message: "The counterfactual preview could not be completed." };
}

export function CounterfactualPanel({ generation, graph, preview, cancel }: CounterfactualPanelProps) {
  return (
    <Panel title="Counterfactual preview" bodyClassName="space-y-4 p-5">
      {generation !== null && graph ? (
        <PreviewSession key={JSON.stringify([generation, graph.snapshot_id])} graph={graph} generation={generation} preview={preview} cancel={cancel} />
      ) : (
        <p role="status" className="text-body-sm text-ink-secondary">Load a stored evidence graph to preview a change.</p>
      )}
    </Panel>
  );
}

function PreviewSession({ graph, generation, preview, cancel }: Pick<CounterfactualPanelProps, "preview" | "cancel"> & {
  graph: CounterfactualGraph;
  generation: number;
}) {
  const operationId = useId();
  const targetSelectId = useId();
  const [operation, setOperation] = useState<CounterfactualOperation>("remove_recorded_exposure");
  const [targetId, setTargetId] = useState("");
  const [state, setState] = useState<PreviewState>({ status: "idle" });
  const [reviewRevision, setReviewRevision] = useState(0);
  const activeRun = useRef<{ cancelling: boolean } | null>(null);
  const nextRun = useRef(0);

  useEffect(() => () => { activeRun.current = null; }, []);

  const assetLabels = new Map(graph.nodes.map(({ asset_id, label }) => [asset_id, label] as const));
  const connected = operation === "isolate_recorded_asset" ? connectedStoredAssetIds(graph) : null;
  const targets = operation !== "block_recorded_connection"
    ? graph.nodes.filter((node) => connected ? connected.has(node.asset_id) : node.recorded_exposed === true).map((node) => ({
      id: node.asset_id,
      label: assetName(node.asset_id),
    }))
    : graph.edges.filter((edge) => edge.evidence === "stored_connection").map((edge) => ({
      id: edge.connection_id,
      label: `${assetName(edge.source_id)} → ${assetName(edge.target_id)} (${edge.connection_id})`,
    }));
  const selectedTarget = targets.find(({ id }) => id === targetId);
  const busy = state.status === "pending" || state.status === "cancelling";

  function assetName(id: string) {
    const label = assetLabels.get(id);
    return label && label !== id ? `${label} (${id})` : id;
  }

  async function startPreview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (activeRun.current || !selectedTarget) return;

    const run = { cancelling: false };
    const runId = ++nextRun.current;
    activeRun.current = run;
    setState({ status: "pending" });

    let next: PreviewState;
    const request = { schema_version: 1, snapshot_id: graph.snapshot_id, operation, target_id: selectedTarget.id } as const;
    try {
      const result = await preview(request);
      if ("error" in result) {
        next = previewError(result.error);
      } else {
        const context = resolveLocalTwinComparison(graph, generation, { ...request, generation }, result);
        if (typeof context === "string") {
          next = previewError(context === "stale_scope" ? "stale_snapshot" : context);
        } else {
          next = pathsMatchSnapshot(graph, result) ? { status: "ready", result, context, runId } : previewError("invalid_paths");
        }
      }
    } catch (error) {
      next = previewError(error);
    }

    if (activeRun.current === run && !run.cancelling) {
      activeRun.current = null;
      setState(next);
    }
  }

  async function cancelPreview() {
    const run = activeRun.current;
    if (!run || run.cancelling) return;

    run.cancelling = true;
    setState({ status: "cancelling" });

    let next: PreviewState;
    try {
      const outcome = await cancel();
      if (outcome && typeof outcome === "object" && "error" in outcome) throw outcome.error;
      next = { status: "cancelled" };
    } catch {
      next = { status: "failed", message: "The preview could not be cancelled." };
    }

    if (activeRun.current === run) {
      activeRun.current = null;
      setState(next);
    }
  }

  return (
    <>
      <form className="space-y-3" onSubmit={(event) => void startPreview(event)}>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="grid gap-1">
            <label htmlFor={operationId} className="text-body-sm text-ink-secondary">Hypothetical change</label>
            <Select id={operationId} className="w-full min-w-0" value={operation} disabled={busy} onChange={(event) => {
              setOperation(event.currentTarget.value as CounterfactualOperation);
              setTargetId("");
              setState({ status: "idle" });
            }}>
              <option value="remove_recorded_exposure">{operations.remove_recorded_exposure}</option>
              <option value="block_recorded_connection">{operations.block_recorded_connection}</option>
              <option value="isolate_recorded_asset">{operations.isolate_recorded_asset}</option>
            </Select>
          </div>
          <div className="grid gap-1">
            <label htmlFor={targetSelectId} className="text-body-sm text-ink-secondary">Target</label>
            <Select id={targetSelectId} className="w-full min-w-0 truncate" value={selectedTarget?.id ?? ""}
              disabled={busy || targets.length === 0} onChange={(event) => {
                setTargetId(event.currentTarget.value);
                setState({ status: "idle" });
              }}>
              <option value="" disabled>
                {targets.length ? "Select a target" : "No eligible targets in this snapshot"}
              </option>
              {targets.map(({ id, label }) => <option key={id} value={id}>{label}</option>)}
            </Select>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="submit" size="sm" disabled={busy || !selectedTarget}>Preview change</Button>
          {busy && (
            <Button type="button" size="sm" variant="ghost" disabled={state.status === "cancelling"}
              onClick={() => void cancelPreview()}>
              Cancel preview
            </Button>
          )}
        </div>
      </form>

      {busy && <div role="status"><LoadingBlock label={state.status === "cancelling" ? "Cancelling preview…" : "Running preview…"} /></div>}
      {state.status === "cancelled" && <p role="status" className="text-body-sm text-ink-secondary">Preview cancelled.</p>}
      {state.status === "stale" && (
        <div role="alert"><ErrorState message="The baseline snapshot is stale. Reload the evidence graph and try again." /></div>
      )}
      {state.status === "failed" && <div role="alert"><ErrorState message={state.message} /></div>}
      {state.status === "ready" && selectedTarget && (
        <PreviewDetails key={state.runId} result={state.result} context={state.context} graph={graph}
          generation={generation} assetName={assetName} onReviewed={() => setReviewRevision((current) => current + 1)}
          onChooseSuggestion={(suggestedOperation, suggestedTarget) => {
            setOperation(suggestedOperation);
            setTargetId(suggestedTarget);
            setState({ status: "idle" });
          }} />
      )}
      <AdvisoryReviewHistory generation={generation} revision={reviewRevision} />
    </>
  );
}

function formatExposure(cents: string | null) {
  if (typeof cents !== "string" || cents.length === 0 || cents.length > 32 || /[^0-9]/.test(cents)) return "Unavailable";
  const digits = cents.padStart(3, "0");
  return `USD ${digits.slice(0, -2)}.${digits.slice(-2)}`;
}

function PreviewDetails({ result, context, graph, generation, assetName, onReviewed, onChooseSuggestion }: {
  result: CounterfactualResult;
  context: LocalTwinComparison;
  graph: CounterfactualGraph;
  generation: number;
  assetName: (id: string) => string;
  onReviewed: () => void;
  onChooseSuggestion: (operation: CounterfactualOperation, targetId: string) => void;
}) {
  const { comparison, recommendation } = result;
  const complete = context.comparison_status === "complete";
  const lossFraction = comparison.loss_fraction_bps;
  const recommendationKind = recommendationKinds[context.operation];
  const review = manualReview[context.operation];
  const rows = [
    ["Baseline reachable pairs", context.baseline_pairs.toLocaleString()],
    ["Scenario reachable pairs", context.scenario_pairs.toLocaleString()],
    ["Removed pairs", context.removed_pairs?.toLocaleString() ?? "Unavailable"],
    ["Baseline conditional exposure", formatExposure(comparison.baseline_exposure_cents)],
    ["Scenario conditional exposure", formatExposure(comparison.scenario_exposure_cents)],
    ["Conditional exposure reduction", formatExposure(complete ? comparison.exposure_reduction_cents : null)],
    ["Assumed loss fraction", typeof lossFraction === "number" && Number.isInteger(lossFraction)
      && lossFraction >= 0 && lossFraction <= 10_000 ? `${lossFraction / 100}%` : "Unavailable"],
  ];

  return (
    <section className="space-y-3 text-body-sm text-ink-secondary">
      <h3 className="font-medium text-ink-primary">Preview results</h3>
      {context.comparison_status === "partial" && (
        <p role="status">Coverage is partial. Reachability counts and conditional values reflect the available evidence. Reductions are unavailable because the graph or path results were truncated.</p>
      )}
      {context.comparison_status === "unavailable" && <p role="status">Comparison coverage is unavailable.</p>}
      {complete && comparison.exposure_reduction_cents === null && (
        <p>Conditional exposure reduction requires recorded values for all reachable targets in both scenarios.</p>
      )}
      <dl className="grid gap-3 sm:grid-cols-2">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd className="font-medium tabular-nums text-ink-primary">{value}</dd>
          </div>
        ))}
      </dl>
      {complete && comparison.path_changes != null && (
        <details className="min-w-0 rounded border border-hairline px-3 py-2 [overflow-wrap:anywhere]">
          <summary className="cursor-pointer font-medium text-ink-primary">
            Modeled path changes ({comparison.path_changes.length})
          </summary>
          {comparison.path_changes.length === 0 ? <p className="mt-2">No stored path changes in this preview.</p> : (
            <ul className="mt-2 space-y-2">
              {comparison.path_changes.map(({ before, after }) => (
                <li key={JSON.stringify([before.asset_ids[0], pathTarget(before)])} className="rounded border border-hairline p-2">
                  <h4 className="font-medium text-ink-primary">{after ? "Rerouted path" : "Removed path"}</h4>
                  <dl className="mt-1 grid gap-2 sm:grid-cols-2">
                    <div><dt>Before</dt><dd>{before.asset_ids.map(assetName).join(" → ")}</dd>
                      <dd>Stored connections {before.connection_ids.join(", ")}</dd></div>
                    <div><dt>After</dt>{after ? <><dd>{after.asset_ids.map(assetName).join(" → ")}</dd>
                      <dd>Stored connections {after.connection_ids.join(", ")}</dd></> : <dd>No path remains in this scenario.</dd>}</div>
                  </dl>
                </li>
              ))}
            </ul>
          )}
        </details>
      )}
      <details className="min-w-0 rounded border border-hairline px-3 py-2 [overflow-wrap:anywhere]">
        <summary className="cursor-pointer font-medium text-ink-primary">Explain preview evidence</summary>
        <dl className="mt-2 grid gap-2 sm:grid-cols-2">
          <div><dt>Stored baseline snapshot</dt><dd><code>{context.snapshot_id}</code></dd></div>
          <div><dt>Simulated change</dt><dd>{operations[context.operation]}</dd></div>
          <div><dt>{context.operation === "block_recorded_connection" ? "Stored connection" : "Stored asset"}</dt>
            <dd><code>{context.target_id}</code></dd></div>
          <div><dt>Live observation time</dt><dd>Unavailable</dd></div>
        </dl>
        {context.operation === "isolate_recorded_asset" && <p className="mt-2">
          This preview removes the selected asset’s incoming and outgoing stored connections from the scenario.
        </p>}
        <p className="mt-2">The comparison uses stored reachable paths to model a hypothetical change. A review saves the operator's decision about the preview.</p>
      </details>
      {complete && recommendation && recommendation.snapshot_id === context.snapshot_id && recommendation.target_id === context.target_id
        && recommendation.kind === recommendationKind && recommendation.removed_pairs === context.removed_pairs
        && recommendation.removed_pairs > 0 && (
        <div className="space-y-1">
          <h4 className="font-medium text-ink-primary">Recommendation for manual review</h4>
          <p className="[overflow-wrap:anywhere]">{recommendationLabels[recommendation.kind]} for {recommendation.target_id}.</p>
          <p>Reachable pairs removed in the preview · {recommendation.removed_pairs.toLocaleString()}</p>
          <details className="min-w-0 rounded border border-hairline px-3 py-2">
            <summary className="cursor-pointer font-medium text-ink-primary">Verification and reversal</summary>
            <dl className="mt-2 space-y-2">
              <div><dt>Why review this change</dt><dd>{review.rationale}</dd></div>
              <div><dt>Potential impact</dt><dd>{review.risk}</dd></div>
              <div><dt>Check before changing</dt><dd>{review.prerequisite}</dd></div>
              <div><dt>Required approval</dt><dd>Get separate approval from the responsible owner before changing the live system.</dd></div>
              <div><dt>Verify the outcome</dt><dd>{review.verify}</dd></div>
              <div><dt>Plan a reversal</dt><dd>{review.reversal}</dd></div>
            </dl>
          </details>
          {result.advisory_review && context.operation !== "isolate_recorded_asset" && <>
            <AdvisoryDecisionControls key={result.advisory_review.proposal_id}
              offer={result.advisory_review} generation={generation} onSaved={onReviewed} />
            <LocalAdvisorySuggestion generation={generation} graph={graph} offer={result.advisory_review}
              previewOperation={context.operation} previewTargetId={context.target_id} onChoose={onChooseSuggestion} />
          </>}
        </div>
      )}
    </section>
  );
}
