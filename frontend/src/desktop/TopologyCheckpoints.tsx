/**
 * [INPUT]: Uses the current stored graph, workspace generation, and fixed checkpoint IPC.
 * [OUTPUT]: Lists stored topology differences and replays bounded reachability against an exact saved checkpoint.
 * [POS]: Scopes checkpoint saves, history, comparison and replay to one engine generation and loaded snapshot.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import { ErrorState, LoadingBlock, Select } from "../components/primitives";
import type { EvidenceGraphSnapshot } from "./EvidenceGraphPanel";

type Graph = EvidenceGraphSnapshot["graph"];
type Node = Graph["nodes"][number];
type Edge = Graph["edges"][number];
const comparisonListLimit = 12;
type Metadata = {
  snapshot_id: string;
  saved_at_ms: number;
  observed_at_ms: null;
  node_count: number;
  edge_count: number;
  nodes_truncated: boolean;
  edges_truncated: boolean;
};
type Checkpoint = { metadata: Metadata; graph: Graph };
type History = { records: Metadata[] };
type Replay = Pick<EvidenceGraphSnapshot, "reachability" | "financial">;

function checkpointError(error: unknown) {
  switch (error) {
    case "stale_snapshot": return "Stored topology changed. Reload evidence before saving a checkpoint.";
    case "checkpoint_limit": return "This workspace already has 32 distinct topology checkpoints.";
    case "checkpoint_not_found": return "This checkpoint is unavailable. Reopen checkpoint history to refresh the list.";
    case "checkpoint_replay_invalid": return "Reachability replay could not be verified for the saved checkpoint.";
    case "checkpoint_unsupported": return "Topology checkpoints require a schema v7 workspace.";
    default: return "The topology checkpoint request could not be completed.";
  }
}

function savedTime(value: number) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toLocaleString() : "Save time unavailable";
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function replayResult(value: unknown, checkpoint: Checkpoint): Replay {
  const invalid = "checkpoint_replay_invalid";
  if (!record(value) || !record(value.metadata) || !record(value.reachability) || !record(value.financial)) throw invalid;
  const { metadata, reachability, financial } = value;
  const { graph } = checkpoint;
  if (metadata.snapshot_id !== graph.snapshot_id || metadata.saved_at_ms !== checkpoint.metadata.saved_at_ms
    || metadata.observed_at_ms !== null || metadata.node_count !== graph.nodes.length || metadata.edge_count !== graph.edges.length
    || metadata.nodes_truncated !== graph.nodes_truncated || metadata.edges_truncated !== graph.edges_truncated
    || !Array.isArray(reachability.paths) || reachability.paths.length > 50 || typeof reachability.truncated !== "boolean") {
    throw invalid;
  }

  const nodes = new Map(graph.nodes.map((node) => [node.asset_id, node]));
  const directedPairs = new Set(graph.edges.filter(({ evidence }) => evidence === "stored_connection")
    .map(({ source_id, target_id }) => JSON.stringify([source_id, target_id])));
  const paths: Replay["reachability"]["paths"][number][] = [];
  const sourcesAndTargets = new Set<string>();
  for (const path of reachability.paths) {
    if (!record(path) || typeof path.source_id !== "string" || typeof path.target_id !== "string"
      || !Array.isArray(path.asset_ids) || path.asset_ids.length < 2 || path.asset_ids.length > 7
      || path.asset_ids[0] !== path.source_id || path.asset_ids[path.asset_ids.length - 1] !== path.target_id
      || nodes.get(path.source_id)?.recorded_exposed !== true || new Set(path.asset_ids).size !== path.asset_ids.length
      || !path.asset_ids.every((id, index, ids): id is string => typeof id === "string" && nodes.has(id)
        && (index === 0 || directedPairs.has(JSON.stringify([ids[index - 1], id]))))) throw invalid;
    const pair = JSON.stringify([path.source_id, path.target_id]);
    if (sourcesAndTargets.has(pair)) throw invalid;
    sourcesAndTargets.add(pair);
    paths.push({ source_id: path.source_id, target_id: path.target_id, asset_ids: path.asset_ids });
  }

  const targets = new Set(paths.map(({ target_id }) => target_id));
  const pricedTargets = [...targets].map((id) => nodes.get(id)?.asset_value_cents)
    .filter((cents): cents is string => typeof cents === "string" && /^(0|[1-9][0-9]{0,19})$/.test(cents));
  const expectedCents = pricedTargets.length
    ? pricedTargets.reduce((total, cents) => total + BigInt(cents), 0n).toString() : null;
  const { exposure_cents: cents, quantified_targets: quantified, unvalued_targets: unvalued } = financial;
  if (financial.currency !== "USD" || financial.loss_fraction_bps !== 10000
    || quantified !== pricedTargets.length || unvalued !== targets.size - pricedTargets.length || cents !== expectedCents) throw invalid;

  return { reachability: { paths, truncated: reachability.truncated }, financial: { currency: "USD", loss_fraction_bps: 10000,
    quantified_targets: quantified, unvalued_targets: unvalued, exposure_cents: expectedCents } };
}

type CheckpointProps = { generation: number; current: Graph };

export function TopologyCheckpoints(props: CheckpointProps) {
  return <CheckpointSession key={JSON.stringify([props.generation, props.current.snapshot_id])} {...props} />;
}

function CheckpointSession({ generation, current }: CheckpointProps) {
  const [open, setOpen] = useState(false);
  const [history, setHistory] = useState<History | null>(null);
  const [baseline, setBaseline] = useState<Checkpoint | null>(null);
  const [replay, setReplay] = useState<Replay | null>(null);
  const [saved, setSaved] = useState(false);
  const [pending, setPending] = useState<"save" | "list" | "read" | "replay" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const request = useRef<symbol | null>(null);

  useLayoutEffect(() => () => { request.current = null; }, []);

  async function run<T>(kind: NonNullable<typeof pending>, operation: () => Promise<T>, onSuccess: (data: T) => void) {
    if (request.current) return;
    const token = Symbol();
    request.current = token;
    setPending(kind);
    setError(null);
    try {
      const result = await operation();
      if (request.current === token) onSuccess(result);
    } catch (error) {
      if (request.current === token) setError(checkpointError(error));
    } finally {
      if (request.current === token) {
        request.current = null;
        setPending(null);
      }
    }
  }

  function save() {
    void run("save", () => invoke<Metadata>("desktop_save_topology_checkpoint", { generation, snapshotId: current.snapshot_id }), (record) => {
      setSaved(true);
      setHistory((previous) => previous && ({
        records: [record, ...previous.records.filter((item) => item.snapshot_id !== record.snapshot_id)]
          .sort((a, b) => b.saved_at_ms - a.saved_at_ms || a.snapshot_id.localeCompare(b.snapshot_id)),
      }));
    });
  }

  function toggleHistory() {
    setOpen(!open);
    setError(null);
    if (open) {
      setBaseline(null);
      setReplay(null);
      return;
    }
    setHistory(null);
    void run("list", () => invoke<History>("desktop_list_topology_checkpoints", { generation }), setHistory);
  }

  function compare(snapshotId: string) {
    setBaseline(null);
    setReplay(null);
    if (!snapshotId) return;
    void run("read", () => invoke<Checkpoint>("desktop_read_topology_checkpoint", { generation, snapshotId }), (checkpoint) => {
      if (checkpoint.metadata.snapshot_id !== snapshotId || checkpoint.graph.snapshot_id !== snapshotId) throw "checkpoint_not_found";
      setBaseline(checkpoint);
    });
  }

  function replayCheckpoint(checkpoint: Checkpoint) {
    setReplay(null);
    void run("replay", () => invoke<unknown>("desktop_read_topology_checkpoint", {
      generation, snapshotId: checkpoint.metadata.snapshot_id, replay: true,
    }), (result) => setReplay(replayResult(result, checkpoint)));
  }

  return (
    <section className="space-y-3 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="space-y-1">
          <h3 className="font-semibold text-ink-primary">Topology checkpoints</h3>
          <p className="max-w-prose text-small">Save a local snapshot to compare later. Save time and observation time are separate.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" disabled={pending !== null || saved} onClick={save}>Save checkpoint</Button>
          <Button type="button" size="sm" variant="ghost" disabled={pending !== null} aria-expanded={open}
            onClick={toggleHistory}>{open ? "Hide checkpoint history" : "View checkpoint history"}</Button>
        </div>
      </div>
      {saved && <p role="status">Topology checkpoint saved locally.</p>}
      {pending && <div role="status"><LoadingBlock label={pending === "save" ? "Saving checkpoint…"
        : pending === "replay" ? "Replaying saved reachability…" : "Reading checkpoint history…"} /></div>}
      {error && <div role="alert"><ErrorState message={error} /></div>}
      {open && history && (history.records.length ? (
        <label className="grid min-w-0 max-w-lg gap-1 text-small">
          <span>Compare a saved checkpoint</span>
          <Select className="w-full min-w-0 text-ink-primary"
            value={baseline?.metadata.snapshot_id ?? ""} disabled={pending !== null}
            onChange={(event) => compare(event.currentTarget.value)}>
            <option value="">Choose a checkpoint</option>
            {history.records.map((record) => (
              <option key={record.snapshot_id} value={record.snapshot_id}>
                {savedTime(record.saved_at_ms)} · {record.node_count} assets · {record.edge_count} connections · {record.snapshot_id.slice(0, 8)}
              </option>
            ))}
          </Select>
        </label>
      ) : <p>No saved topology checkpoints.</p>)}
      {baseline && <>
        <TopologyComparison saved={baseline} current={current} />
        <Button type="button" size="sm" disabled={pending !== null} onClick={() => replayCheckpoint(baseline)}>
          Replay checkpoint reachability
        </Button>
        {replay && <ReplayDetails result={replay} checkpoint={baseline} />}
      </>}
    </section>
  );
}

function ReplayDetails({ result, checkpoint }: { result: Replay; checkpoint: Checkpoint }) {
  const { reachability, financial } = result;
  const labels = new Map(checkpoint.graph.nodes.map((node) => [node.asset_id, node]));
  const cents = financial.exposure_cents?.padStart(3, "0");
  const partial = reachability.truncated || checkpoint.graph.nodes_truncated || checkpoint.graph.edges_truncated;

  return (
    <section className="space-y-2 rounded-lg border border-hairline bg-surface-2 p-3" aria-label="Saved checkpoint replay">
      <div className="flex flex-wrap items-baseline justify-between gap-x-2">
        <h4 className="font-semibold text-ink-primary">Saved checkpoint replay</h4>
        <span className="text-small">Inferred reachability</span>
      </div>
      <p>Saved {savedTime(checkpoint.metadata.saved_at_ms)}. Observation time is unavailable.</p>
      <p>Directed paths start at assets recorded as exposed in this checkpoint. Live connectivity is unknown.</p>
      {partial && <p>Coverage is partial due to checkpoint or traversal limits.</p>}
      {reachability.paths.length ? <details>
        <summary className="cursor-pointer">Stored reachable paths ({reachability.paths.length})</summary>
        <ul aria-label="Replayed paths" className="list-disc space-y-1 pl-5 [overflow-wrap:anywhere]">
          {reachability.paths.map((path) => <li key={JSON.stringify([path.source_id, path.target_id])}>
            {path.asset_ids.map((id) => describeNode(id, labels)).join(" → ")}
          </li>)}
        </ul>
      </details> : <p>No paths from recorded exposed assets were returned.</p>}
      <dl className="grid gap-3 border-t border-hairline pt-2 sm:grid-cols-2 [&_dd]:font-mono [&_dd]:text-ink-primary">
        <div><dt>Conditional exposure</dt><dd>{cents ? `USD ${cents.slice(0, -2)}.${cents.slice(-2)}` : "Unavailable"}</dd></div>
        <div><dt>Distinct priced targets</dt><dd>{financial.quantified_targets}</dd></div>
        <div><dt>Distinct targets without a recorded value</dt><dd>{financial.unvalued_targets}</dd></div>
      </dl>
      <p>The estimate assumes 100% loss of each distinct priced target’s saved value. Actual loss is unknown.</p>
    </section>
  );
}

function describeNode(id: string, nodes: Map<string, Node>) {
  const label = nodes.get(id)?.label;
  return label && label !== id ? `${label} (${id})` : id;
}

function describeEdge(edge: Edge, nodes: Map<string, Node>) {
  return `${describeNode(edge.source_id, nodes)} to ${describeNode(edge.target_id, nodes)} · ${edge.connection_id}`;
}

function ComparisonRows<T extends Node | Edge>({ label, records, describe }: {
  label: string;
  records: readonly T[];
  describe: (record: T) => string;
}) {
  return (
    <div className="space-y-1 border-t border-hairline py-2">
      <dt className="inline font-medium text-ink-primary">{label}</dt>
      <dd className="ml-2 inline tabular-nums">{records.length}</dd>
      {records.length > 0 && <dd>
        <ul aria-label={label} className="list-disc pl-5 [overflow-wrap:anywhere]">
          {records.slice(0, comparisonListLimit).map((record) => (
            <li key={"asset_id" in record ? record.asset_id : record.connection_id}>{describe(record)}</li>
          ))}
        </ul>
        {records.length > comparisonListLimit && <p>Showing the first {comparisonListLimit} of {records.length}.</p>}
      </dd>}
    </div>
  );
}

function TopologyComparison({ saved, current }: { saved: Checkpoint; current: Graph }) {
  const previous = saved.graph;
  const previousNodes = new Map(previous.nodes.map((node) => [node.asset_id, node]));
  const currentNodes = new Map(current.nodes.map((node) => [node.asset_id, node]));
  const edgeKey = (edge: Edge) => JSON.stringify([edge.source_id, edge.target_id]);
  const previousEdges = new Set(previous.edges.map(edgeKey));
  const currentEdges = new Set(current.edges.map(edgeKey));
  const updated = current.nodes.filter((node) => {
    const old = previousNodes.get(node.asset_id);
    return old && (node.label !== old.label || node.kind !== old.kind || node.recorded_exposed !== old.recorded_exposed
      || node.asset_value_cents !== old.asset_value_cents);
  });
  const partial = previous.nodes_truncated || previous.edges_truncated || current.nodes_truncated || current.edges_truncated;

  return (
    <section className="space-y-2 rounded-lg border border-hairline p-3" aria-label="Stored topology comparison">
      <h4 className="font-semibold text-ink-primary">Checkpoint compared with loaded topology</h4>
      <p>Saved {savedTime(saved.metadata.saved_at_ms)}. Observation time is unavailable.</p>
      <dl className="grid gap-2 border-y border-hairline py-2 sm:grid-cols-2 [&_dd]:[overflow-wrap:anywhere]">
        <div><dt className="text-small">Saved snapshot</dt><dd><code>{previous.snapshot_id}</code></dd></div>
        <div><dt className="text-small">Loaded snapshot</dt><dd><code>{current.snapshot_id}</code></dd></div>
      </dl>
      <p>Added records appear only in the loaded snapshot. Removed records appear only in the checkpoint.</p>
      {partial && <p>At least one view reached a snapshot limit. Counts cover the listed records. A truncated view can omit an asset or connection that still exists in storage.</p>}
      <dl>
        <ComparisonRows label="Added assets" records={current.nodes.filter((node) => !previousNodes.has(node.asset_id))}
          describe={(node) => describeNode(node.asset_id, currentNodes)} />
        <ComparisonRows label="Removed assets" records={previous.nodes.filter((node) => !currentNodes.has(node.asset_id))}
          describe={(node) => describeNode(node.asset_id, previousNodes)} />
        <ComparisonRows label="Assets with changed details" records={updated} describe={(node) => describeNode(node.asset_id, currentNodes)} />
        <ComparisonRows label="Added directed connections" records={current.edges.filter((edge) => !previousEdges.has(edgeKey(edge)))}
          describe={(edge) => describeEdge(edge, currentNodes)} />
        <ComparisonRows label="Removed directed connections" records={previous.edges.filter((edge) => !currentEdges.has(edgeKey(edge)))}
          describe={(edge) => describeEdge(edge, previousNodes)} />
      </dl>
    </section>
  );
}
