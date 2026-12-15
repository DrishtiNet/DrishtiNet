/**
 * [INPUT]: Receives the active generation and expanded peer credential.
 * [OUTPUT]: Displays observed flow, stored topology, and inferred reachability for a selected saved source asset.
 * [POS]: Retires pending replies on a peer, credential, generation or selector change.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";
import { flowTime } from "../FlowRecords";
import { listTwinCheckpoints, readPeerTwin, type PeerTwinSnapshot, type TwinCheckpoints } from "./peerTwinClient";

type Scope = { generation: number; endpointId: string; fingerprint: string; revoked: boolean };

const pageSize = 20;
const labels: Record<PeerTwinSnapshot["state"], string> = {
  available: "Observed communication",
  empty: "Observed windows contain no communication",
  partial: "Partial observation coverage",
  unavailable: "No eligible endpoint flow at this cutoff",
};

export function PeerTwinEvidence(props: Scope) {
  const { generation, endpointId, fingerprint, revoked } = props;
  return <Twin key={`${generation}:${endpointId}:${fingerprint}:${revoked}`} {...props} />;
}

function Twin({ generation, endpointId, fingerprint }: Scope) {
  const heading = useId();
  const [cutoff, setCutoff] = useState(() => new Date().toISOString().slice(0, -1));
  const [checkpoints, setCheckpoints] = useState<TwinCheckpoints | null>(null);
  const [checkpointId, setCheckpointId] = useState("");
  const [snapshot, setSnapshot] = useState<PeerTwinSnapshot | null>(null);
  const [pending, setPending] = useState<"checkpoints" | "snapshot" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const request = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { request.current = null; }, []);

  const cutoffMs = Date.parse(`${cutoff}Z`);
  const cutoffValid = Number.isSafeInteger(cutoffMs) && cutoffMs >= 0 && cutoffMs <= Date.now();

  function resetSnapshot() {
    request.current = null;
    setPending(null);
    setSnapshot(null);
    setError(null);
  }

  async function load<T>(kind: NonNullable<typeof pending>, read: () => Promise<T>, accept: (data: T) => void) {
    if (request.current) return;
    const ticket = Symbol();
    request.current = ticket;
    setPending(kind);
    setError(null);
    try {
      const result = await read();
      if (request.current === ticket) accept(result);
    } catch {
      if (request.current === ticket) {
        setError(kind === "snapshot" ? "The Twin snapshot is unavailable." : "Saved topology checkpoints are unavailable.");
      }
    } finally {
      if (request.current === ticket) {
        request.current = null;
        setPending(null);
      }
    }
  }

  return <section aria-labelledby={heading} className="min-w-0 space-y-3 border-t border-hairline pt-3">
    <h4 id={heading} className="font-semibold text-ink-primary">Digital Twin</h4>
    <div className="flex flex-wrap items-end gap-2">
      <label className="grid min-w-0 gap-1">
        Twin cutoff (UTC)
        <input type="datetime-local" step="0.001" value={cutoff}
          className="min-w-0 rounded-control border border-hairline bg-surface px-2 py-1 text-ink-primary"
          onChange={(event) => { resetSnapshot(); setCutoff(event.currentTarget.value); }} />
      </label>
      <Button type="button" size="sm" variant="ghost" disabled={pending !== null}
        onClick={() => {
          if (snapshot?.checkpoint) setSnapshot(null);
          void load("checkpoints", () => listTwinCheckpoints(generation), setCheckpoints);
        }}>Find saved topology</Button>
      {checkpoints !== null && <label className="grid min-w-0 max-w-full grid-cols-1 gap-1 [&>div]:min-w-0">
        Stored topology checkpoint
        <Select className="w-full min-w-0 max-w-full text-ellipsis" value={checkpointId}
          onChange={(event) => { resetSnapshot(); setCheckpointId(event.currentTarget.value); }}>
          <option value="">No checkpoint</option>
          {checkpoints.map(({ snapshot_id, saved_at_ms }) => <option key={snapshot_id} value={snapshot_id}
            disabled={!cutoffValid || saved_at_ms > cutoffMs}>
            {flowTime(saved_at_ms)} · {snapshot_id.slice(0, 8)}
          </option>)}
        </Select>
      </label>}
      <Button type="button" size="sm" disabled={!cutoffValid || pending !== null}
        onClick={() => {
          setSnapshot(null);
          void load("snapshot", () => readPeerTwin(generation, endpointId, cutoffMs, checkpointId || null), setSnapshot);
        }}>Read Twin snapshot</Button>
    </div>
    {pending !== null && <p role="status">{pending === "snapshot" ? "Reading Twin snapshot…" : "Reading saved topology…"}</p>}
    {error && <p role="alert">{error}</p>}
    {snapshot && <TwinObservation key={snapshot.snapshot_digest} data={snapshot} fingerprint={fingerprint} />}
    {snapshot?.checkpoint && snapshot.checkpoint.assets.length > 0 && <StoredReachability key={`reachability:${snapshot.snapshot_digest}`}
      checkpoint={snapshot.checkpoint} generation={generation} endpointId={endpointId} cutoffMs={snapshot.cutoff_ms} />}
  </section>;
}

type Reachability = NonNullable<PeerTwinSnapshot["inferred_reachability"]>;

const unavailableReachability = {
  checkpoint_unavailable: "The saved checkpoint is unavailable at this cutoff.",
  asset_not_in_checkpoint: "The selected source asset is unavailable in this checkpoint.",
  stored_graph_unusable: "The saved graph cannot support reachability inference.",
};

function StoredReachability({ checkpoint, generation, endpointId, cutoffMs }: Pick<Scope, "generation" | "endpointId"> & {
  checkpoint: NonNullable<PeerTwinSnapshot["checkpoint"]>;
  cutoffMs: number;
}) {
  const heading = useId();
  const [sourceId, setSourceId] = useState("");
  const [result, setResult] = useState<"idle" | "pending" | "failed" | Reachability>("idle");
  const request = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { request.current = null; }, []);
  const labels = new Map(checkpoint.assets.map(asset => [asset.asset_id, asset.label]));

  function selectSource(assetId: string) {
    request.current = null;
    setSourceId(assetId);
    setResult("idle");
  }

  async function load() {
    if (request.current || !labels.has(sourceId)) return;
    const ticket = Symbol();
    request.current = ticket;
    setResult("pending");
    try {
      const response = await readPeerTwin(generation, endpointId, cutoffMs, checkpoint.snapshot_id, sourceId);
      if (request.current !== ticket) return;
      const reachability = response.inferred_reachability;
      const checkpointMatches = JSON.stringify(response.checkpoint) === JSON.stringify(checkpoint);
      setResult(reachability && (reachability.state === "unavailable" || checkpointMatches) ? reachability : "failed");
    } catch {
      if (request.current === ticket) setResult("failed");
    } finally {
      if (request.current === ticket) request.current = null;
    }
  }

  return <section aria-labelledby={heading} className="min-w-0 space-y-2 rounded-lg border border-hairline p-3 text-body-sm">
    <h5 id={heading} className="font-medium text-ink-primary">Inferred reachability from saved topology</h5>
    <p className="text-ink-secondary">Paths follow stored directed connections. Observation time is unknown.</p>
    <div className="flex flex-wrap items-end gap-2">
      <label className="grid min-w-0 max-w-full grid-cols-1 gap-1 [&>div]:min-w-0">
        Source asset
        <Select className="w-full min-w-0 max-w-full text-ellipsis" value={sourceId}
          onChange={event => selectSource(event.currentTarget.value)}>
          <option value="">Choose a stored source asset</option>
          {checkpoint.assets.map(asset => <option value={asset.asset_id} key={asset.asset_id}>
            {asset.label} · {asset.asset_id}
          </option>)}
        </Select>
      </label>
      <Button type="button" size="sm" variant="ghost" disabled={!labels.has(sourceId) || result === "pending"}
        onClick={() => void load()}>Read saved reachability</Button>
    </div>
    {result === "pending" && <p role="status">Reading saved reachability…</p>}
    {result === "failed" && <p role="alert">Saved reachability could not be verified.</p>}
    {typeof result === "object" && (result.state === "unavailable"
      ? <p role="status">{unavailableReachability[result.reason]}</p>
      : <div className="space-y-2 text-ink-secondary">
        <p className="[overflow-wrap:anywhere]">Saved checkpoint <code>{result.checkpoint_id}</code></p>
        {result.state === "partial" && <p role="status">This result has partial coverage. Additional paths remain unknown.</p>}
        {result.paths.length === 0 ? <p>No target paths returned for this source.</p>
          : <CheckpointRows label="Inferred saved paths" rows={result.paths} identify={path => path.target_id}
            describe={path => <>
              <div>{path.asset_ids.map(id => labels.get(id) ?? id).join(" → ")}</div>
              <div>Stored connection IDs · <code>{path.connection_ids.join(" → ")}</code></div>
            </>} />}
      </div>)}
  </section>;
}

export function TwinObservation({ data, fingerprint, showCheckpoint = true }: {
  data: PeerTwinSnapshot;
  fingerprint?: string;
  showCheckpoint?: boolean;
}) {
  const [page, setPage] = useState(0);
  const { checkpoint, evidence, edges } = data;
  const visible = edges.slice(page * pageSize, (page + 1) * pageSize);
  const label = (node: (typeof edges)[number]["source"]) => node.kind === "enrolled_endpoint"
    ? "Enrolled endpoint"
    : `Unknown remote · ${node.stable_id.slice(0, 10)}`;

  return <div className="min-w-0 space-y-3 text-body-sm text-ink-secondary">
    <div role="status">
      <p className="font-medium text-ink-primary">{labels[data.state]}</p>
      <p>{evidence.length} flow {evidence.length === 1 ? "window" : "windows"} · {edges.length} directional {edges.length === 1 ? "edge" : "edges"}</p>
      {data.reason === "recent_capture_gap" && <p>Capture stopped before the selected cutoff.</p>}
      {data.causal_state === "truncated" && <p>The snapshot reached its evidence limit.</p>}
    </div>
    {visible.length > 0 && <>
      <ul className="space-y-1" aria-label="Observed directional communication">
        {visible.map((link) => <li key={link.observation_id} className="break-words">
          <span>{label(link.source)} → {label(link.target)}</span>
          <span className="ml-2">Available {flowTime(link.available_at)} · {link.evidence_id.slice(0, 10)}</span>
        </li>)}
      </ul>
      {edges.length > pageSize && <div className="flex gap-2">
        <Button type="button" size="sm" variant="ghost" disabled={page === 0}
          onClick={() => setPage(page - 1)}>Previous observed edges</Button>
        <Button type="button" size="sm" variant="ghost" disabled={(page + 1) * pageSize >= edges.length}
          onClick={() => setPage(page + 1)}>Next observed edges</Button>
      </div>}
    </>}
    {evidence.length > 0 && <details>
      <summary className="cursor-pointer font-medium text-ink-primary">Flow provenance</summary>
      <ul className="space-y-2">
        {evidence.map((record) => <li key={record.evidence_id} className="break-all">
          <div><code>{record.evidence_id}</code></div>
          <div>{fingerprint === undefined ? "Recorded credential"
            : record.credential_revision === fingerprint ? "Current credential" : "Historical credential"} · <code>{record.credential_revision}</code></div>
          <div>Authorization <code>{record.authorization_id}</code> · {record.policy_revision}</div>
          <div>Collection <code>{record.source_session_id}</code> · Engine {record.runtime_generation} · Writer {record.writer_generation}</div>
          <div>Endpoint interval {flowTime(record.interval_start_ms)} to {flowTime(record.interval_end_ms)} · Available {flowTime(record.available_at_ms)}</div>
          <div>{record.clock.basis === "certified"
            ? `Certified clock offset [${record.clock.lower_ms}, ${record.clock.upper_ms}] ms`
            : "Broker admission time · clock uncertainty unavailable"}</div>
        </li>)}
      </ul>
    </details>}
    {showCheckpoint && <div>
      <p className="font-medium text-ink-primary">Stored topology</p>
      {checkpoint ? <TwinCheckpoint checkpoint={checkpoint} /> : <p>No checkpoint visible at this cutoff.</p>}
    </div>}
  </div>;
}

function TwinCheckpoint({ checkpoint }: { checkpoint: NonNullable<PeerTwinSnapshot["checkpoint"]> }) {
  const { assets, connections } = checkpoint;
  const labels = new Map(assets.map(({ asset_id, label }) => [asset_id, label]));

  return <>
    <p>{assets.length} assets · {connections.length} stored connections · Saved {flowTime(checkpoint.saved_at_ms)}
      {" · "}Observation time unknown{(checkpoint.nodes_truncated || checkpoint.edges_truncated) && " · Partial checkpoint"}</p>
    <details className="mt-2">
      <summary className="cursor-pointer font-medium text-ink-primary">Inspect saved topology</summary>
      <p className="[overflow-wrap:anywhere]">Saved snapshot <code>{checkpoint.snapshot_id}</code></p>
      <CheckpointRows label="Stored assets" rows={assets} identify={(asset) => asset.asset_id}
        describe={(asset) => <>{asset.label} · {asset.kind} · <code>{asset.asset_id}</code></>} />
      <CheckpointRows label="Stored directed connections" rows={connections} identify={(link) => link.connection_id}
        describe={(link) => <>{labels.get(link.source_id)} → {labels.get(link.target_id)}
          {" · "}Stored connection · <code>{link.connection_id}</code>
          <span className="block"><code>{link.source_id}</code> → <code>{link.target_id}</code></span></>} />
    </details>
  </>;
}

function CheckpointRows<T>({ label, rows, identify, describe }: {
  label: string;
  rows: readonly T[];
  identify: (row: T) => string;
  describe: (row: T) => ReactNode;
}) {
  const [page, setPage] = useState(0);
  return <div className="mt-2 space-y-1">
    <p className="font-medium text-ink-primary">{label}</p>
    {rows.length === 0 ? <p>No records in this checkpoint.</p>
      : <ul aria-label={label} className="space-y-1 [overflow-wrap:anywhere]">
        {rows.slice(page * pageSize, (page + 1) * pageSize).map((row) => <li key={identify(row)}>{describe(row)}</li>)}
      </ul>}
    {rows.length > pageSize && <div className="flex flex-wrap gap-2">
      <Button type="button" size="sm" variant="ghost" disabled={page === 0}
        onClick={() => setPage(page - 1)}>Previous {label.toLowerCase()}</Button>
      <Button type="button" size="sm" variant="ghost" disabled={(page + 1) * pageSize >= rows.length}
        onClick={() => setPage(page + 1)}>Next {label.toLowerCase()}</Button>
    </div>}
  </div>;
}
