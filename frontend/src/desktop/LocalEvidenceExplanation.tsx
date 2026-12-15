/**
 * [INPUT]: Uses the allowlisted graph resolver, an explicit snapshot-bound selection, and scoped finding evidence from the caller.
 * [OUTPUT]: Exports LocalEvidenceExplanation and its props and selection contracts.
 * [POS]: Explains stored topology records, computed reachability and advisory coverage in the desktop Evidence view.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import type { Finding } from "../api/types";
import { Button } from "../components/Button";
import { Panel } from "../components/ui/console";
import { COPILOT_EVIDENCE_MAX_ITEMS, resolveLocalGraphEvidence, type CopilotGraphReference } from "./copilotEvidenceContext";
import type { EvidenceGraphSnapshot } from "./EvidenceGraphPanel";

type Graph = EvidenceGraphSnapshot["graph"];

export type LocalEvidenceSelection = { snapshot_id: Graph["snapshot_id"] } & (
  | { kind: "asset"; asset_id: Graph["nodes"][number]["asset_id"] }
  | { kind: "advisory"; asset_id: string; cve_id: string }
  | { kind: "finding"; finding: Pick<Finding, "id" | "asset_id" | "title" | "cve_id"> }
  | { kind: "connection"; connection_id: Graph["edges"][number]["connection_id"] }
  | { kind: "path"; source_id: string; target_id: string }
);

export type LocalEvidenceExplanationProps = {
  snapshot: EvidenceGraphSnapshot | null;
  selection: LocalEvidenceSelection | null;
  onClearSelection?: () => void;
};

type Explanation = {
  topology?: readonly string[];
  reachability?: readonly string[];
  savedFindings?: readonly string[];
  advisories?: readonly string[];
  gaps: readonly string[];
};

const topologyTimeUnknown = "Topology observation time is unavailable for this snapshot.";

function explainSelection(snapshot: EvidenceGraphSnapshot, selection: LocalEvidenceSelection): Explanation {
  const { graph, advisories, coverage } = snapshot;
  const resolve = (reference: CopilotGraphReference) => resolveLocalGraphEvidence(snapshot, selection.snapshot_id, reference);
  if (selection.kind === "connection") {
    const edge = resolve(selection);
    if (typeof edge === "string" || edge.kind !== "connection") {
      return { gaps: ["The selected connection is unavailable in this snapshot."] };
    }
    return {
      topology: [`Stored connection ${edge.connection_id} records ${edge.source_id} → ${edge.target_id}.`],
      gaps: [topologyTimeUnknown, "This connection record supplies direction only. Live traffic and policy evidence are unavailable here."],
    };
  }

  if (selection.kind === "path") {
    const path = resolve(selection);
    if (typeof path === "string" || path.kind !== "path") {
      return { gaps: ["The selected path is unavailable in this snapshot."] };
    }
    const gaps = ["Reachability is conditional on the stored connections and recorded exposure.", topologyTimeUnknown];
    if (snapshot.reachability.truncated) gaps.push("The snapshot limit omitted path evidence.");
    return { reachability: [`Computed path in this snapshot · ${path.asset_ids.join(" → ")}`], gaps };
  }

  const finding = selection.kind === "finding" ? selection.finding : null;
  const assetId = selection.kind === "finding" ? selection.finding.asset_id : selection.asset_id;
  const asset = resolve({ kind: "asset", asset_id: assetId });
  if (typeof asset === "string" || asset.kind !== "asset") {
    return { gaps: ["The selected asset is unavailable in this snapshot."] };
  }

  const label = graph.nodes.find(({ asset_id }) => asset_id === assetId)?.label ?? assetId;
  const topology = [`Stored asset ${asset.asset_id} · ${label}`];
  const advisoryEvidence: string[] = [];
  const gaps = [topologyTimeUnknown];
  if (asset.recorded_exposed === null) {
    gaps.push(`Exposure status is unrecorded for asset ${asset.asset_id}.`);
  } else {
    topology.push(`Recorded exposure for asset ${asset.asset_id} is ${asset.recorded_exposed ? "yes" : "no"}.`);
  }

  const matches = advisories.items.filter((item) => item.asset_id === asset.asset_id
    && (selection.kind === "advisory" ? item.cve_id === selection.cve_id : !finding || item.cve_id === finding.cve_id),
  );
  for (const match of matches.slice(0, COPILOT_EVIDENCE_MAX_ITEMS)) {
    const item = resolve({ kind: "advisory", asset_id: match.asset_id, cve_id: match.cve_id });
    if (typeof item === "string" || item.kind !== "advisory") continue;
    advisoryEvidence.push(`Advisory ${item.cve_id} for asset ${item.asset_id} · ${item.applicability.replace(/_/g, " ")}${item.historical ? " · Historical" : ""}`);
  }
  if (advisoryEvidence.length === 0) {
    gaps.push("No advisory evidence was returned for this selection.");
  }
  if (matches.length > COPILOT_EVIDENCE_MAX_ITEMS) {
    gaps.push("The explanation limit omitted advisory evidence.");
  }
  if (advisories.truncated) {
    gaps.push("The snapshot limit omitted advisory evidence.");
  }
  if (coverage.intel_pack !== "fresh") {
    gaps.push(`Offline advisory pack status is ${coverage.intel_pack}.`);
  }

  return { topology, advisories: advisoryEvidence, gaps,
    savedFindings: finding ? [`Stored finding ${finding.id} for asset ${asset.asset_id} · ${finding.title}`] : undefined };
}

function EvidenceSection({ title, items }: { title: string; items?: readonly string[] }) {
  if (!items?.length) return null;
  return (
    <section className="space-y-2">
      <h3 className="font-medium text-ink-primary">{title}</h3>
      <ul className="list-disc space-y-1 pl-5 [overflow-wrap:anywhere]">
        {items.map((item) => <li key={item}>{item}</li>)}
      </ul>
    </section>
  );
}

export function LocalEvidenceExplanation({ snapshot, selection, onClearSelection }: LocalEvidenceExplanationProps) {
  let message: string | undefined;
  let explanation: Explanation | undefined;
  if (!snapshot) {
    message = "Load a stored evidence snapshot to explain a selection.";
  } else if (!selection) {
    message = "Select an asset, connection, path, or advisory to see its evidence.";
  } else if (selection.snapshot_id !== snapshot.graph.snapshot_id) {
    message = "The evidence snapshot changed. Select evidence from the current snapshot.";
  } else {
    explanation = explainSelection(snapshot, selection);
  }

  return (
    <Panel title="Local evidence explanation" bodyClassName="space-y-4 p-5 text-body-sm text-ink-secondary">
      {message && <p role="status">{message}</p>}
      {explanation && snapshot && (
        <>
          <p className="break-all">Snapshot {snapshot.graph.snapshot_id}</p>
          <EvidenceSection title="Stored topology records" items={explanation.topology} />
          <EvidenceSection title="Computed reachability" items={explanation.reachability} />
          <EvidenceSection title="Saved findings" items={explanation.savedFindings} />
          <EvidenceSection title="Offline advisory evidence" items={explanation.advisories} />
          <EvidenceSection title="Missing evidence" items={explanation.gaps} />
        </>
      )}
      {selection && onClearSelection && (
        <Button type="button" variant="ghost" size="sm" onClick={onClearSelection}>Clear selection</Button>
      )}
    </Panel>
  );
}
