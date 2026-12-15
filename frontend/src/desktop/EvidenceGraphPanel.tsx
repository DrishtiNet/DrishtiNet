/**
 * [INPUT]: Uses the ready workspace, its generation and primary-workspace eligibility, a typed initial reference, and scoped readers.
 * [OUTPUT]: Presents a search and inspector for the loaded snapshot, scoped asset evidence, checkpoint and defensive previews.
 * [POS]: Resolves stored topology references in their original snapshot and keeps opaque evidence IDs out of asset reads.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Search } from "lucide-react";
import { Button } from "../components/Button";
import { AssetPackageReview } from "./AssetPackageReview";
import { AssetPackageObservations } from "./AssetPackageObservations";
import { LocalEvidenceExplanation, type LocalEvidenceSelection } from "./LocalEvidenceExplanation";
import { EmptyState, ErrorState, LoadingBlock } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { resolveLocalGraphEvidence } from "./copilotEvidenceContext";
import { TopologyCheckpoints } from "./TopologyCheckpoints";

export type EvidenceGraphSnapshot = {
  local_summary?: {
    label: string;
    summary: readonly string[];
    checklist: readonly string[];
  };
  graph: {
    schema_version: number;
    snapshot_id: string;
    nodes: readonly {
      asset_id: string;
      label: string;
      kind: string | null;
      recorded_exposed: boolean | null;
      asset_value_cents: string | null;
    }[];
    edges: readonly {
      connection_id: string;
      source_id: string;
      target_id: string;
      evidence: string;
    }[];
    nodes_truncated: boolean;
    edges_truncated: boolean;
  };
  reachability: {
    paths: readonly { source_id: string; target_id: string; asset_ids: readonly string[] }[];
    truncated: boolean;
  };
  advisories: {
    items: readonly { asset_id: string; cve_id: string; applicability: string; historical: boolean }[];
    truncated: boolean;
  };
  coverage: {
    topology: string;
    paths: string;
    counter_coverage: string;
    last_counter_interval_at_ms: number | null;
    intel_pack: string;
  };
  financial: {
    currency: string;
    loss_fraction_bps: number;
    quantified_targets: number;
    unvalued_targets: number;
    exposure_cents: string | null;
  };
};

type GraphSelection = Exclude<LocalEvidenceSelection, { kind: "finding" }>;

export type EvidenceGraphInitialSelection = { workspaceId: string; generation: number } & (
  | GraphSelection
  | { kind: string; evidence_ref: string }
);

export type EvidenceGraphPanelProps = {
  generation: number;
  workspaceId?: string;
  initialSelection?: EvidenceGraphInitialSelection | null;
  readSnapshot: () => Promise<EvidenceGraphSnapshot>;
  renderPreview?: (graph: EvidenceGraphSnapshot["graph"]) => ReactNode;
  readAssetDetail?: AssetDetailReader;
  allowAssetPackageReview?: boolean;
  explanationOnly?: boolean;
};

export type AssetDetail = {
  asset_id: string;
  provenance: { snapshot_id: string; observed_at_ms: number | null };
  nodes_truncated: boolean;
  edges_truncated: boolean;
} & (
  | { status: "missing" }
  | { status: "found"; asset: EvidenceGraphSnapshot["graph"]["nodes"][number];
      connections: EvidenceGraphSnapshot["graph"]["edges"]; connections_truncated: boolean;
      advisories: EvidenceGraphSnapshot["advisories"]; reachability?: SelectedReachability }
);

type SelectedReachability = {
  targets: readonly { asset_id: string; hops: number }[];
  truncated: boolean;
};

type AssetDetailReader = (generation: number, assetId: string, snapshotId: string) => Promise<AssetDetail>;
const storedPageSize = 24;

export function EvidenceGraphPanel({ workspaceId, initialSelection, ...props }: EvidenceGraphPanelProps) {
  const scoped = workspaceId && initialSelection?.workspaceId === workspaceId
    && initialSelection.generation === props.generation ? initialSelection : null;
  const opaque = scoped && "evidence_ref" in scoped ? scoped : null;
  return (
    <Panel title="Evidence graph" bodyClassName="space-y-5 p-5">
      {initialSelection && !scoped && <p role="status">This evidence reference is unavailable in the current workspace or runtime.</p>}
      {opaque && <p role="status" className="text-body-sm text-ink-secondary [overflow-wrap:anywhere]">
        Evidence details unavailable for {opaque.kind} · <code>{opaque.evidence_ref}</code>. The desktop reader cannot open this reference type.
      </p>}
      <EvidenceGraphRead key={JSON.stringify([workspaceId, props.generation])} {...props}
        initialSelection={scoped && !("evidence_ref" in scoped) ? scoped : null} />
    </Panel>
  );
}

type SnapshotReader = EvidenceGraphPanelProps["readSnapshot"];

function EvidenceGraphRead({ generation, readSnapshot, renderPreview, readAssetDetail, initialSelection, allowAssetPackageReview, explanationOnly }:
  Omit<EvidenceGraphPanelProps, "initialSelection"> & { initialSelection: GraphSelection | null }
) {
  const [attempt, setAttempt] = useState(0);
  const [response, setResponse] = useState<{
    attempt: number;
    reader: SnapshotReader;
    snapshot: EvidenceGraphSnapshot | null;
  }>();
  const snapshot = response?.attempt === attempt && response.reader === readSnapshot
    ? response.snapshot
    : undefined;

  useEffect(() => {
    let active = true;
    async function read() {
      try {
        const snapshot = await readSnapshot();
        if (active) setResponse({ attempt, reader: readSnapshot, snapshot });
      } catch {
        if (active) setResponse({ attempt, reader: readSnapshot, snapshot: null });
      }
    }

    void read();
    return () => { active = false; };
  }, [attempt, readSnapshot]);

  if (snapshot === undefined) {
    return <div role="status"><LoadingBlock label="Reading stored evidence…" /></div>;
  }

  if (snapshot === null) {
    return (
      <div role="alert">
        <ErrorState message="The evidence graph could not be loaded." onRetry={() => setAttempt((current) => current + 1)} />
      </div>
    );
  }

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
        <p className="min-w-0 font-mono text-small text-ink-secondary [overflow-wrap:anywhere]">
          {`Snapshot ${snapshot.graph.snapshot_id} · Schema ${snapshot.graph.schema_version}`}
        </p>
        <Button type="button" size="sm" variant="ghost" onClick={() => setAttempt((current) => current + 1)}>Reload evidence</Button>
      </div>
      <EvidenceGraphDetails key={JSON.stringify([snapshot.graph.snapshot_id, initialSelection])}
        snapshot={snapshot} generation={generation} readAssetDetail={readAssetDetail} initialSelection={initialSelection}
        allowAssetPackageReview={allowAssetPackageReview === true && import.meta.env.DRISHTI_WINDOWS_TESTER !== "true"} />
      {!explanationOnly && <TopologyCheckpoints generation={generation} current={snapshot.graph} />}
      {renderPreview?.(snapshot.graph)}
    </>
  );
}

function formatCents(cents: string, currency: string) {
  const digits = cents.padStart(3, "0");
  return `${currency} ${digits.slice(0, -2)}.${digits.slice(-2)}`;
}

function EvidenceGraphDetails({ snapshot, generation, readAssetDetail, initialSelection, allowAssetPackageReview }: {
  snapshot: EvidenceGraphSnapshot; generation: number; readAssetDetail?: AssetDetailReader; initialSelection: GraphSelection | null;
  allowAssetPackageReview: boolean;
}) {
  const sameSnapshot = initialSelection?.snapshot_id === snapshot.graph.snapshot_id;
  const initial = initialSelection
    && typeof resolveLocalGraphEvidence(snapshot, initialSelection.snapshot_id, initialSelection) !== "string"
    ? initialSelection : null;
  const initialAsset = initial?.kind === "asset" && readAssetDetail ? initial.asset_id : null;
  const [selection, setSelection] = useState<LocalEvidenceSelection | null>(initialAsset ? null : initial);
  const [detailId, setDetailId] = useState<string | null>(initialAsset);
  const [query, setQuery] = useState("");
  const searchId = useId();
  const search = useRef<HTMLInputElement>(null);
  const detailOrigin = useRef<HTMLButtonElement | null>(null);
  const { graph, reachability, advisories, coverage, financial, local_summary: localSummary } = snapshot;
  const storedEdges = graph.edges.filter((edge) => edge.evidence === "stored_connection");
  const assetLabels = new Map(graph.nodes.map(({ asset_id, label }) => [asset_id, label] as const));
  const term = query.trim().toLowerCase();
  const matchingAssets = term ? graph.nodes.filter(({ asset_id, kind, label }) =>
    [asset_id, kind, label].some((value) => value?.toLowerCase().includes(term))) : graph.nodes;
  const includedAssets = new Set(matchingAssets.map(({ asset_id }) => asset_id));
  const matchingConnections = term ? storedEdges.filter(({ connection_id, source_id, target_id }) =>
    connection_id.toLowerCase().includes(term) || includedAssets.has(source_id) || includedAssets.has(target_id)) : storedEdges;

  function assetName(assetId: string) {
    const label = assetLabels.get(assetId);
    return label && label !== assetId ? `${label} (${assetId})` : assetId;
  }

  return (
    <>
      {initialSelection && !initial && <p role="status" className="text-body-sm text-ink-secondary">
        {sameSnapshot ? "The referenced record is unavailable in this snapshot." : "The evidence snapshot changed. Select evidence from the current snapshot."}
      </p>}
      <CoverageDetails coverage={coverage} />
      {localSummary && (
        <details className="space-y-2 text-body-sm text-ink-secondary">
          <summary className="cursor-pointer font-medium text-ink-primary">{localSummary.label}</summary>
          {localSummary.summary.map((line) => <p key={line}>{line}</p>)}
          <ul aria-label="Manual review checklist" className="list-disc space-y-1 pl-5">
            {localSummary.checklist.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </details>
      )}
      <section className="space-y-2 text-body-sm text-ink-secondary">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h3 className="font-semibold text-ink-primary">Scoped stored topology</h3>
          <span className="text-small text-ink-muted">Stored records · Observation time may be unknown</span>
        </div>
        {graph.nodes_truncated && <p>Asset list truncated by the snapshot limit.</p>}
        {graph.edges_truncated && <p>Connection list truncated by the snapshot limits.</p>}
        {(graph.nodes.length > 0 || storedEdges.length > 0) && <div className="min-w-0 max-w-md space-y-1">
          <label htmlFor={searchId} className="block text-small font-medium text-ink-primary">Search stored evidence</label>
          <div className="relative min-w-0">
            <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-ink-muted" />
            <input id={searchId} ref={search} type="search" value={query} maxLength={200} placeholder="Asset, kind or connection ID"
              onChange={(event) => setQuery(event.currentTarget.value)}
              className="w-full min-w-0 rounded-md border border-hairline bg-bg-inset py-1.5 pl-8 pr-2.5 text-ink-primary" />
          </div>
        </div>}
        {term && <p role="status" className="text-small tabular-nums">
          {matchingAssets.length} of {graph.nodes.length} loaded assets · {matchingConnections.length} of {storedEdges.length} loaded connections
        </p>}
        <div className="grid min-w-0 gap-2 sm:grid-cols-2">
          {graph.nodes.length === 0 ? (
            <div role="status"><EmptyState title="No stored assets in this scope" /></div>
          ) : (
            <StoredRecords title="Stored assets" total={graph.nodes.length} records={matchingAssets} filter={term}
              renderRow={(node) => <li key={node.asset_id} className="space-y-1 px-3 py-2">
                <p className="font-medium text-ink-primary">{assetName(node.asset_id)}</p>
                <p className="text-small">{node.kind ?? "Unknown kind"} · Recorded exposure {" "}
                  {node.recorded_exposed === null ? "unknown" : node.recorded_exposed ? "yes" : "no"} · Asset value {" "}
                  {node.asset_value_cents === null ? "unrecorded" : formatCents(node.asset_value_cents, financial.currency)}
                </p>
                <div className="flex flex-wrap gap-1">
                  {readAssetDetail && <Button type="button" variant="ghost" size="sm" aria-label={`Details for asset ${node.asset_id}`}
                    onClick={(event) => {
                      detailOrigin.current = event.currentTarget;
                      setSelection(null);
                      setDetailId(node.asset_id);
                    }}>Details</Button>}
                  <Button type="button" variant="ghost" size="sm" aria-label={`Explain asset ${node.asset_id}`}
                    onClick={() => { setDetailId(null); setSelection({ kind: "asset", asset_id: node.asset_id, snapshot_id: graph.snapshot_id }); }}>Explain asset</Button>
                </div>
              </li>} />
          )}
          {storedEdges.length === 0 ? <p>No stored connections in this snapshot.</p> : (
            <StoredRecords title="Stored directed connections" total={storedEdges.length} records={matchingConnections} filter={term}
              renderRow={(edge) => <li key={edge.connection_id} className="space-y-1 px-3 py-2">
                <p className="font-medium text-ink-primary">{assetName(edge.source_id)} to {assetName(edge.target_id)}</p>
                <code className="block text-small">{edge.connection_id}</code>
                <Button type="button" variant="ghost" size="sm" aria-label={`Explain connection ${edge.connection_id}`}
                  onClick={() => { setDetailId(null); setSelection({ kind: "connection", connection_id: edge.connection_id, snapshot_id: graph.snapshot_id }); }}>
                  Explain connection
                </Button>
              </li>} />
          )}
        </div>
        {detailId && readAssetDetail && <SelectedAssetDetail key={detailId} assetId={detailId}
          generation={generation} snapshotId={graph.snapshot_id} currency={financial.currency}
          allowAssetPackageReview={allowAssetPackageReview && graph.nodes.filter(({ asset_id }) => asset_id === detailId).length === 1}
          assetName={assetName} snapshotAssets={assetLabels} read={readAssetDetail} close={() => {
            setDetailId(null);
            const origin = detailOrigin.current;
            (origin?.isConnected && !origin.closest("details:not([open])") ? origin : search.current)?.focus();
            detailOrigin.current = null;
          }} />}
        {selection && (selection.kind === "asset" || selection.kind === "connection") && <LocalEvidenceExplanation
          snapshot={snapshot} selection={selection} onClearSelection={() => setSelection(null)} />}
      </section>

      <FinancialDetails financial={financial} />

      <section className="space-y-2 text-body-sm text-ink-secondary">
        <h3 className="font-medium text-ink-primary">Bounded reachability</h3>
        <p>Paths start at assets marked as exposed and follow directed connections in this stored snapshot.</p>
        {reachability.truncated && <p>Path results are truncated by the reachability limits.</p>}
        {reachability.paths.length === 0 ? <p>No paths returned within these limits.</p> : (
          <details>
            <summary className="cursor-pointer font-medium text-ink-primary">Returned paths ({reachability.paths.length})</summary>
            <ul className="mt-2 list-disc space-y-1 pl-5 [overflow-wrap:anywhere]">
              {reachability.paths.map((path) => (
                <li key={JSON.stringify([path.source_id, path.target_id])}>
                  {path.asset_ids.map(assetName).join(" → ")}
                  <Button type="button" variant="ghost" size="sm" aria-label={`Explain path from ${path.source_id} to ${path.target_id}`}
                    onClick={() => {
                      setDetailId(null);
                      setSelection({ kind: "path", source_id: path.source_id, target_id: path.target_id, snapshot_id: graph.snapshot_id });
                    }}>Explain path</Button>
                </li>
              ))}
            </ul>
          </details>
        )}
      </section>

      <section className="space-y-2 text-body-sm text-ink-secondary">
        <h3 className="font-medium text-ink-primary">Advisory evidence</h3>
        <p>Applicability depends on the version evidence available for each asset.</p>
        {advisories.truncated && <p>Advisory results are truncated by the snapshot limit.</p>}
        {advisories.items.length === 0 ? <p>No advisory evidence returned for this snapshot.</p> : (
          <ul className="list-disc space-y-1 pl-5 [overflow-wrap:anywhere]">
            {advisories.items.map((item) => (
              <li key={JSON.stringify([item.asset_id, item.cve_id])}>
                {item.cve_id} · {assetName(item.asset_id)} · {item.applicability.replace(/_/g, " ")}
                {item.historical && " · Historical"}
                <Button type="button" variant="ghost" size="sm" aria-label={`Explain advisory ${item.cve_id} for ${item.asset_id}`}
                  onClick={() => {
                    setDetailId(null);
                    setSelection({ kind: "advisory", asset_id: item.asset_id, cve_id: item.cve_id, snapshot_id: graph.snapshot_id });
                  }}>Explain advisory</Button>
              </li>
            ))}
          </ul>
        )}
      </section>
      {selection?.kind !== "asset" && selection?.kind !== "connection" && <LocalEvidenceExplanation
        snapshot={snapshot} selection={selection} onClearSelection={() => setSelection(null)} />}
    </>
  );
}

function StoredRecords<T>({ title, total, records, filter, renderRow }: {
  title: string; total: number; records: readonly T[]; filter: string; renderRow: (record: T) => ReactNode;
}) {
  const [viewport, setViewport] = useState({ filter, page: 0 });
  const lastPage = Math.max(0, Math.ceil(records.length / storedPageSize) - 1);
  const page = viewport.filter === filter ? Math.min(viewport.page, lastPage) : 0;
  const begin = page * storedPageSize;
  return <details className="min-w-0 rounded-lg border border-hairline">
    <summary className="cursor-pointer p-3 font-medium text-ink-primary">{title} ({total})</summary>
    {records.length === 0 ? <p className="border-t border-hairline px-3 py-2 text-small">No loaded records match this search.</p>
      : <ul aria-label={title} className="max-h-80 divide-y divide-hairline overflow-y-auto border-t border-hairline [overflow-wrap:anywhere]">
        {records.slice(begin, begin + storedPageSize).map(renderRow)}
      </ul>}
    {lastPage > 0 && <div role="group" aria-label={`${title} pages`} className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline px-3 py-2">
      <span className="text-small tabular-nums">{begin + 1}–{Math.min(begin + storedPageSize, records.length)} of {records.length}</span>
      <div className="flex flex-wrap gap-1">
        <Button type="button" variant="ghost" size="sm" disabled={page === 0}
          onClick={() => setViewport({ filter, page: page - 1 })}>Previous page</Button>
        <Button type="button" variant="ghost" size="sm" disabled={page === lastPage}
          onClick={() => setViewport({ filter, page: page + 1 })}>Next page</Button>
      </div>
    </div>}
  </details>;
}

function SelectedAssetDetail({ assetId, generation, snapshotId, currency, assetName, snapshotAssets, read, close, allowAssetPackageReview }: {
  assetId: string; generation: number; snapshotId: string; currency: string;
  assetName: (id: string) => string; snapshotAssets: ReadonlyMap<string, string>;
  read: AssetDetailReader; close: () => void;
  allowAssetPackageReview: boolean;
}) {
  const inspector = useRef<HTMLElement>(null);
  const [result, setResult] = useState<AssetDetail | "stale" | "unavailable">();
  useLayoutEffect(() => { inspector.current?.focus(); }, []);
  useEffect(() => {
    let current = true;
    void read(generation, assetId, snapshotId).then((detail) => {
      if (current) setResult(detail.asset_id === assetId && detail.provenance.snapshot_id === snapshotId ? detail : "stale");
    }, (error) => {
      if (current) setResult(error === "stale_snapshot" ? "stale" : "unavailable");
    });
    return () => { current = false; };
  }, [assetId, generation, read, snapshotId]);

  return (
    <section ref={inspector} tabIndex={-1} aria-label="Selected asset details"
      className="space-y-2 rounded-lg border border-hairline bg-surface-2 p-3 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-medium text-ink-primary">{assetName(assetId)}</h4>
        <Button type="button" variant="ghost" size="sm" onClick={close}>Close details</Button>
      </div>
      {!result && <p role="status">Reading stored asset details…</p>}
      {result === "stale" && <p role="alert">The stored topology changed. Reload evidence before opening asset details.</p>}
      {result === "unavailable" && <p role="alert">Asset details could not be loaded.</p>}
      {typeof result === "object" && result.status === "missing" && <p role="status">The selected asset is unavailable in this snapshot.</p>}
      {typeof result === "object" && result.status === "found" && <>
        <p>Kind {result.asset.kind ?? "unknown"} · Recorded exposure {result.asset.recorded_exposed === null ? "unknown" : result.asset.recorded_exposed ? "yes" : "no"}</p>
        <p>Asset value {result.asset.asset_value_cents === null ? "unrecorded" : formatCents(result.asset.asset_value_cents, currency)}</p>
        <p>{result.provenance.observed_at_ms === null ? "Topology observation time unknown." : `Topology observed ${new Date(result.provenance.observed_at_ms).toLocaleString()}.`}</p>
        {result.connections.length ? <ul aria-label="Incident stored connections" className="list-disc space-y-1 pl-5">
          {result.connections.map((edge) => <li key={edge.connection_id}>{assetName(edge.source_id)} to {assetName(edge.target_id)}</li>)}
        </ul> : <p>No stored connections returned for this asset.</p>}
        {(result.connections_truncated || result.nodes_truncated || result.edges_truncated) && <p>Stored topology or connection results are truncated.</p>}
        <AssetReachability detail={result} assetName={assetName} snapshotAssets={snapshotAssets} />
        {result.advisories.items.length ? <ul aria-label="Associated advisories" className="list-disc space-y-1 pl-5">
          {result.advisories.items.map((item) => <li key={item.cve_id}>{item.cve_id} · {item.applicability.replace(/_/g, " ")}{item.historical && " · Historical"}</li>)}
        </ul> : <p>No verified advisory associations returned.</p>}
        {allowAssetPackageReview && result.asset.asset_id === assetId && (
          <>
            <AssetPackageObservations generation={generation} assetId={assetId} snapshotId={snapshotId} />
            <AssetPackageReview generation={generation} assetId={assetId} snapshotId={snapshotId} />
          </>
        )}
      </>}
    </section>
  );
}

function AssetReachability({ detail, assetName, snapshotAssets }: {
  detail: Extract<AssetDetail, { status: "found" }>;
  assetName: (id: string) => string;
  snapshotAssets: ReadonlyMap<string, string>;
}) {
  const summary = detail.reachability;
  const available = summary && Array.isArray(summary.targets) && summary.targets.length <= 50
    && typeof summary.truncated === "boolean"
    && summary.targets.every((target) => target && target.asset_id !== detail.asset_id && snapshotAssets.has(target.asset_id)
      && Number.isInteger(target.hops) && target.hops >= 1 && target.hops <= 6)
    && new Set(summary.targets.map((target) => target.asset_id)).size === summary.targets.length;
  return (
    <div className="space-y-1">
      <h5 className="font-medium text-ink-primary">Selected asset reachability</h5>
      {!available ? <p>Reachability for this asset is unavailable.</p> : <>
        <p>Derived from stored outgoing connections, up to six hops and 50 destinations. Live connectivity is unknown.</p>
        {summary.targets.length ? <details>
          <summary className="cursor-pointer">Destinations in this snapshot ({summary.targets.length})</summary>
          <ul className="list-disc space-y-1 pl-5" aria-label="Known destinations in the stored topology">
            {summary.targets.map(({ asset_id, hops }) => <li key={asset_id}>
              {assetName(asset_id)} · {hops} {hops === 1 ? "hop" : "hops"}
            </li>)}
          </ul>
        </details> : <p>No destinations returned within the stored graph and reachability limits.</p>}
        {(summary.truncated || detail.nodes_truncated || detail.edges_truncated) &&
          <p>Reachability is partial due to snapshot or traversal limits.</p>}
      </>}
    </div>
  );
}

function CoverageDetails({ coverage }: { coverage: EvidenceGraphSnapshot["coverage"] }) {
  const lastInterval = coverage.last_counter_interval_at_ms === null
    ? null
    : new Date(coverage.last_counter_interval_at_ms);

  return (
    <section className="space-y-3 rounded-lg border border-hairline bg-bg-inset p-3 text-body-sm text-ink-secondary">
      <h3 className="font-semibold text-ink-primary">Evidence coverage</h3>
      <dl className="grid gap-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr))] [&_dd]:font-medium [&_dd]:[overflow-wrap:anywhere]">
        <div><dt>Topology coverage</dt><dd className="text-ink-primary">{coverage.topology.replace(/_/g, " ")}</dd></div>
        <div><dt>Path coverage</dt><dd className="text-ink-primary">{coverage.paths}</dd></div>
        <div><dt>Offline advisory pack</dt><dd className="text-ink-primary">{coverage.intel_pack}</dd></div>
        <div><dt>Interface counter coverage</dt><dd className="text-ink-primary">{coverage.counter_coverage}</dd></div>
        <div>
          <dt>Last recorded monitoring interval</dt>
          <dd className="text-ink-primary">
            {lastInterval && Number.isFinite(lastInterval.getTime())
              ? <time dateTime={lastInterval.toISOString()}>{lastInterval.toLocaleString()}</time>
              : lastInterval ? "Recorded interval time unavailable" : "No recorded interval available"}
          </dd>
        </div>
      </dl>
      <p>Intervals without recorded counters have missing coverage. Observed counters indicate interface sampling only.</p>
    </section>
  );
}

function FinancialDetails({ financial }: { financial: EvidenceGraphSnapshot["financial"] }) {
  return (
    <section className="space-y-2 text-body-sm text-ink-secondary">
      <h3 className="font-medium text-ink-primary">Conditional exposure</h3>
      <p className="font-medium tabular-nums text-ink-primary">
        {financial.exposure_cents === null ? "Unavailable" : formatCents(financial.exposure_cents, financial.currency)}
      </p>
      <p>Applies a {financial.loss_fraction_bps / 100}% loss fraction to recorded asset values for distinct targets in the returned paths.</p>
      <dl className="grid gap-3 sm:grid-cols-2">
        <div><dt>Quantified targets</dt><dd className="tabular-nums text-ink-primary">{financial.quantified_targets}</dd></div>
        <div><dt>Targets excluded for missing value</dt><dd className="tabular-nums text-ink-primary">{financial.unvalued_targets}</dd></div>
      </dl>
      <p>Excluded costs include downtime, incident response, and recovery.</p>
    </section>
  );
}
