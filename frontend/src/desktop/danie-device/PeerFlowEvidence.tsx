/**
 * [INPUT]: Uses guarded native history and graph reads for the currently expanded peer.
 * [OUTPUT]: Shows saved directional observations, capture gaps, authorizing provenance and cutoff-visible edges. Hands off exact current-credential flow evidence.
 * [POS]: Paginates within one peer selection and discards pending reads when the selection retires.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useId, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";
import { FlowRecords, flowTime } from "../FlowRecords";
import { readPeerFlowGraph, readPeerFlowHistory, type PeerFlowGraph, type PeerFlowPage } from "./peerFlowClient";

type Scope = {
  generation: number; endpointId: string; fingerprint: string; revoked: boolean; onSelectEvidence?: (id: string) => void;
};
type Read<T> = { status: "idle" | "loading" | "ready" | "error"; data: T | null };
const edgePageSize = 25;

export function PeerFlowEvidence(props: Scope) {
  const { generation, endpointId, fingerprint, revoked } = props;
  return <Evidence key={`${generation}:${endpointId}:${fingerprint}:${revoked}`} {...props} />;
}

function Evidence({ generation, endpointId, fingerprint, revoked, onSelectEvidence }: Scope) {
  const heading = useId();
  const [history, setHistory] = useState<Read<PeerFlowPage>>({ status: "idle", data: null });
  const [graph, setGraph] = useState<Read<PeerFlowGraph>>({ status: "idle", data: null });
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [cutoffText, setCutoffText] = useState(() => new Date().toISOString().slice(0, -1));
  const [edgePage, setEdgePage] = useState(0);
  const historyRequest = useRef<symbol | null>(null);
  const graphRequest = useRef<symbol | null>(null);
  useLayoutEffect(() => () => {
    historyRequest.current = null;
    graphRequest.current = null;
  }, []);

  async function loadHistory(before: string | null) {
    if (historyRequest.current) return;
    const ticket = Symbol();
    historyRequest.current = ticket;
    setHistory((previous) => ({ status: "loading", data: previous.data }));
    try {
      const data = await readPeerFlowHistory(generation, endpointId, before);
      if (historyRequest.current === ticket) {
        setSelectedIndex(0);
        setHistory({ status: "ready", data });
      }
    } catch {
      if (historyRequest.current === ticket) setHistory((previous) => ({ status: "error", data: previous.data }));
    } finally {
      if (historyRequest.current === ticket) historyRequest.current = null;
    }
  }

  async function loadGraph(cutoffMs: number) {
    if (graphRequest.current) return;
    const ticket = Symbol();
    graphRequest.current = ticket;
    setGraph((previous) => ({ status: "loading", data: previous.data }));
    try {
      const data = await readPeerFlowGraph(generation, endpointId, cutoffMs);
      if (graphRequest.current === ticket) {
        setEdgePage(0);
        setGraph({ status: "ready", data });
      }
    } catch {
      if (graphRequest.current === ticket) setGraph((previous) => ({ status: "error", data: previous.data }));
    } finally {
      if (graphRequest.current === ticket) graphRequest.current = null;
    }
  }

  const selected = history.data?.records[selectedIndex];
  const older = history.data?.next_before ?? null;
  const cutoff = Date.parse(`${cutoffText}Z`);
  const cutoffValid = Number.isSafeInteger(cutoff) && cutoff >= 0 && cutoff <= 253_402_300_799_999;

  return <section aria-labelledby={heading} className="min-w-0 space-y-3 border-t border-hairline pt-3">
    <h4 id={heading} className="font-semibold text-ink-primary">Authenticated endpoint flows</h4>
    <div className="flex flex-wrap gap-2">
      <Button type="button" variant="ghost" size="sm" disabled={history.status === "loading"} onClick={() => void loadHistory(null)}>
        {history.status === "idle" ? "Load endpoint flow history" : "Load newest endpoint windows"}
      </Button>
      {older !== null && <Button type="button" variant="ghost" size="sm" disabled={history.status === "loading"}
        onClick={() => void loadHistory(older)}>Older endpoint windows</Button>}
    </div>
    {history.status === "loading" && <p role="status">Reading saved endpoint flows…</p>}
    {history.status === "error" && <p role="alert">{history.data
      ? "Flow history refresh failed. The last page is stale." : "Saved endpoint flow history is unavailable."}</p>}
    {history.status === "ready" && history.data?.records.length === 0 && <p role="status">No retained flow windows on this page.</p>}
    {selected && history.data && <>
      <label className="grid min-w-0 gap-1">
        Saved endpoint window
        <Select value={selectedIndex} className="w-full min-w-0 max-w-full text-ellipsis"
          onChange={(event) => setSelectedIndex(Number(event.target.value))}>
          {history.data.records.map((record, index) => <option key={record.evidence_id} value={index}>
            {flowTime(record.window.end_ms)} · Window {record.window.seq}
          </option>)}
        </Select>
      </label>
      <dl className="grid min-w-0 gap-2 sm:grid-cols-2 [&_dd]:[overflow-wrap:anywhere]">
        <div><dt>Evidence ID</dt><dd className="font-mono">{selected.evidence_id}</dd></div>
        <div><dt>Authorization period</dt><dd className="font-mono">{selected.authorization_id}</dd></div>
        <div><dt>Recorded credential</dt><dd className="font-mono">{selected.credential_revision}</dd></div>
        <div><dt>Policy and writer generation</dt><dd>{selected.policy_revision} · {selected.writer_generation}</dd></div>
        <div><dt>Available in workspace</dt><dd>{flowTime(selected.available_at_ms)}</dd></div>
      </dl>
      {selected.credential_revision !== fingerprint && <p>This window was authorized by a previous device credential.</p>}
      {!revoked && onSelectEvidence && history.status === "ready" && selected.credential_revision === fingerprint
        && selected.runtime_generation === generation
        && <Button type="button" variant="ghost" size="sm" onClick={() => onSelectEvidence(selected.evidence_id)}>
          Use this flow in shadow fusion
        </Button>}
      <FlowRecords key={selected.evidence_id} window={selected.window} />
    </>}
    <div className="space-y-2 border-t border-hairline pt-3">
      <h5 className="font-medium text-ink-primary">Observed communication graph</h5>
      <p>Each edge shows an observed direction. A remote address remains an unknown identity.</p>
      <div className="flex min-w-0 flex-wrap items-end gap-2">
        <label className="grid min-w-0 gap-1">
          Graph cutoff in UTC
          <input type="datetime-local" step="0.001" value={cutoffText} disabled={graph.status === "loading"}
            onChange={(event) => setCutoffText(event.target.value)}
            className="min-w-0 max-w-full rounded-md border border-hairline bg-surface-1 px-2 py-1.5" />
        </label>
        <Button type="button" variant="ghost" size="sm" disabled={!cutoffValid || graph.status === "loading"}
          onClick={() => void loadGraph(cutoff)}>Read graph at cutoff</Button>
        {selected && <Button type="button" variant="ghost" size="sm" disabled={graph.status === "loading" || selected.available_at_ms > 253_402_300_799_999}
          onClick={() => {
            setCutoffText(new Date(selected.available_at_ms).toISOString().slice(0, -1));
            void loadGraph(selected.available_at_ms);
          }}>Read graph at saved window availability</Button>}
      </div>
      {graph.status === "loading" && <p role="status">Reading the cutoff graph…</p>}
      {graph.status === "error" && <p role="alert">{graph.data
        ? "Graph refresh failed. The previous cutoff result is stale." : "The cutoff graph is unavailable."}</p>}
      {graph.data && <GraphResult graph={graph.data} page={edgePage} changePage={setEdgePage} />}
    </div>
  </section>;
}

const graphLabels: Record<PeerFlowGraph["state"], string> = {
  available: "Observed directional evidence available.",
  empty: "No directional evidence is visible at this cutoff.",
  unavailable: "Directional evidence is unavailable at this cutoff.",
  partial: "Directional coverage is partial or bounded.",
  stale: "Directional evidence is stale at this cutoff.",
  unknown: "Observation availability is unknown at this cutoff.",
};

function GraphResult({ graph, page, changePage }: { graph: PeerFlowGraph; page: number; changePage: (page: number) => void }) {
  const pages = Math.ceil(graph.edges.length / edgePageSize);
  return <div className="space-y-2 rounded-lg border border-hairline p-3 [overflow-wrap:anywhere]">
    <p>Snapshot at {flowTime(graph.cutoff_ms)}</p>
    <p role="status">{graphLabels[graph.state]} {graph.complete ? "Complete observed snapshot." : "Completeness is unconfirmed."}</p>
    <p>{graph.edges.length} directional edges · {graph.partial_count} partial or unavailable windows</p>
    {graph.reason && <p>Evidence status: {graph.reason.replaceAll("_", " ")}</p>}
    {graph.edges.length > 0 && <ol aria-label="Observed directional edges" className="max-h-96 space-y-2 overflow-auto">
      {graph.edges.slice(page * edgePageSize, (page + 1) * edgePageSize).map((edge) => {
        const outbound = edge.source.kind === "enrolled_endpoint";
        const remote = outbound ? edge.target : edge.source;
        return <li className="grid gap-1 border-t border-hairline pt-2" key={edge.observation_id}>
          <strong>{outbound ? "Outbound to unknown remote" : "Inbound from unknown remote"}</strong>
          <span>Address alias <code>{remote.stable_id}</code></span>
          <span>Observed through {flowTime(edge.observation_end)} · Available {flowTime(edge.available_at)}</span>
          <span>Evidence <code>{edge.evidence_id}</code></span>
        </li>;
      })}
    </ol>}
    {pages > 1 && <nav aria-label="Directional edge pages" className="flex flex-wrap items-center gap-2">
      <Button type="button" variant="ghost" size="sm" disabled={page === 0} onClick={() => changePage(page - 1)}>Previous edges</Button>
      <span>Page {page + 1} of {pages}</span>
      <Button type="button" variant="ghost" size="sm" disabled={page + 1 === pages} onClick={() => changePage(page + 1)}>Next edges</Button>
    </nav>}
  </div>;
}
