/**
 * [INPUT]: Uses the bounded DesktopGraph response for the current engine generation.
 * [OUTPUT]: Presents a pannable, zoomable diagram, a provenance legend, selection inspector and keyboard lists.
 * [POS]: Presents stored workspace records inside the desktop Graph view.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { ArrowRight, Circle, LocateFixed, Minus, Plus, Search } from "lucide-react";
import { Button } from "../components/Button";
import { EmptyState } from "../components/primitives";
import type { DesktopGraph } from "./desktopClient";

type Asset = DesktopGraph["nodes"][number];
type Connection = DesktopGraph["edges"][number];
type Selection = { type: "asset" | "connection"; id: string };
type Point = { x: number; y: number };

const connectionKey = ({ source, target }: Connection) => JSON.stringify([source, target]);
const listButton = "w-full px-3 py-2 text-left [overflow-wrap:anywhere] hover:bg-surface-2 aria-pressed:bg-accent-wash aria-pressed:font-semibold";

export function DesktopTopologyPanel({ graph, canRecover }: { graph: DesktopGraph; canRecover: boolean }) {
  const [query, setQuery] = useState("");
  const search = useRef<HTMLInputElement>(null);
  const [picked, setSelection] = useState<(Selection & { graph: DesktopGraph }) | null>(null);
  const selection = picked?.graph === graph ? picked : null;
  useLayoutEffect(() => {
    setSelection((previous) => previous?.graph === graph ? previous : null);
  }, [graph]);
  const searchId = useId();
  const limitNotice = graph.truncated && (
    <p role="status" className="rounded-lg border border-hairline bg-bg-inset px-4 py-3 text-body-sm">
      The engine limited this response. Search covers the returned assets and connections.
    </p>
  );

  if (graph.nodes.length === 0 && graph.edges.length === 0) {
    return (
      <div className="space-y-4">
        {limitNotice}
        <EmptyState
          title={graph.truncated ? "No topology records returned" : "No stored topology in this workspace"}
          hint={graph.truncated ? undefined : canRecover
            ? "In Recovery, import a workspace export or recover a backup containing topology. Select the copy for the next launch, then quit and reopen DrishtiNet."
            : "This view displays assets and connections already stored in the primary workspace."}
        />
      </div>
    );
  }

  const assetsById = new Map(graph.nodes.map((asset) => [asset.id, asset] as const));
  const term = query.trim().toLowerCase();
  const matches = new Set(graph.nodes.filter(({ id, label, kind }) =>
    [id, label, kind].some((value) => value.toLowerCase().includes(term)),
  ).map(({ id }) => id));
  const connections = graph.edges.filter(({ source, target }) => matches.has(source) || matches.has(target));
  const visibleIds = new Set(matches);
  const highlightedIds = new Set<string>();
  const highlightedConnections = new Set<string>();
  if (selection?.type === "asset") highlightedIds.add(selection.id);
  for (const connection of connections) {
    const { source, target } = connection;
    visibleIds.add(source).add(target);
    const key = connectionKey(connection);
    const selected = selection?.type === "asset" && (source === selection.id || target === selection.id);
    if (selected || (selection?.type === "connection" && selection.id === key)) {
      highlightedIds.add(source).add(target);
      highlightedConnections.add(key);
    }
  }
  const assets = graph.nodes.filter(({ id }) => visibleIds.has(id));

  function toggleSelection(type: Selection["type"], id: string) {
    setSelection(selection?.type === type && selection.id === id ? null : { type, id, graph });
  }

  function assetName(id: string) {
    return assetsById.get(id)?.label ?? id;
  }

  function describeAsset(id: string) {
    const label = assetName(id);
    return label === id ? id : `${label} (${id})`;
  }

  return (
    <div className="space-y-4 text-body-sm text-ink-secondary">
      {limitNotice}
      <div className="flex flex-wrap items-end justify-between gap-x-4 gap-y-2 border-b border-hairline pb-3">
        <div className="min-w-0 max-w-md flex-auto space-y-1">
          <label htmlFor={searchId} className="block text-small font-medium text-ink-primary">Search topology</label>
          <div className="relative min-w-0">
            <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-ink-muted" />
            <input
              id={searchId}
              ref={search}
              type="search"
              value={query}
              maxLength={200}
              placeholder="Asset name, ID, or kind"
              className="w-full min-w-0 rounded-md border border-hairline bg-bg-inset py-1.5 pl-8 pr-2.5 text-ink-primary"
              onChange={(event) => {
                setQuery(event.target.value);
                setSelection(null);
              }}
            />
          </div>
        </div>
        {assets.length > 0 && <p role="status" className="max-w-prose text-body-sm tabular-nums">
          Showing {assets.length} of {graph.nodes.length} assets and {connections.length} of {graph.edges.length} directed connections.
        </p>}
      </div>
      {assets.length === 0 ? (
        <div role="status"><EmptyState title="No matching topology records" hint="Change the asset name, ID, or kind in the search field." /></div>
      ) : (
        <>
          <figure className="min-w-0 space-y-0 overflow-hidden rounded-lg border border-hairline bg-surface-1">
            <TopologyDiagram assets={assets} connections={connections} highlightedIds={highlightedIds}
              highlightedConnections={highlightedConnections} select={toggleSelection} describeAsset={describeAsset} />
            <figcaption className="flex flex-wrap gap-x-4 gap-y-1 border-t border-hairline bg-surface-2 px-3 py-2 text-small">
              <span className="inline-flex items-center gap-1.5"><Circle aria-hidden="true" size={12} /> Stored asset</span>
              <span className="inline-flex items-center gap-1.5"><ArrowRight aria-hidden="true" size={14} /> Stored connection from source to target</span>
              <span className="text-ink-muted">Live traffic is outside this view.</span>
            </figcaption>
          </figure>
          <SelectionDetails selection={selection} connections={graph.edges} describeAsset={describeAsset} clear={() => {
            setSelection(null);
            search.current?.focus();
          }} />
          <div className="grid gap-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,16rem),1fr))]">
            <div className="min-w-0 space-y-2">
              <h3 className="font-display text-h3 font-semibold text-ink-primary">Assets</h3>
              <ul role="list" aria-label="Topology assets" className="max-h-72 divide-y divide-hairline overflow-y-auto rounded-lg border border-hairline">
                {assets.map(({ id, label, kind }) => (
                  <li key={id}>
                    <button type="button" className={listButton} aria-pressed={selection?.type === "asset" && selection.id === id}
                      onClick={() => toggleSelection("asset", id)}>
                      <span className="block text-ink-primary">{label}</span>
                      <span className="text-small">{label === id ? kind : `${kind} · ${id}`}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
            <div className="min-w-0 space-y-2">
              <h3 className="font-display text-h3 font-semibold text-ink-primary">Directed connections</h3>
              {connections.length === 0 ? (
                <p>{graph.edges.length === 0 ? "No stored connections were returned." : "No connections match this search."}</p>
              ) : (
                <ul role="list" aria-label="Topology connections" className="max-h-72 divide-y divide-hairline overflow-y-auto rounded-lg border border-hairline">
                  {connections.map((connection) => {
                    const { source, target } = connection;
                    const key = connectionKey(connection);
                    return (
                      <li key={key}>
                        <button type="button" className={listButton}
                          aria-pressed={selection?.type === "connection" && selection.id === key}
                          onClick={() => toggleSelection("connection", key)}>
                          <span className="block text-ink-primary">
                            {assetName(source)} <span aria-hidden="true">→</span><span className="sr-only">to</span> {assetName(target)}
                          </span>
                          <span className="text-small">{source} <span aria-hidden="true">→</span><span className="sr-only">to</span> {target}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}

function SelectionDetails({ selection, connections, describeAsset, clear }: {
  selection: Selection | null;
  connections: Connection[];
  describeAsset: (id: string) => string;
  clear: () => void;
}) {
  if (!selection) return null;
  const link = selection.type === "connection" && connections.find((edge) => connectionKey(edge) === selection.id);
  const neighbors = selection.type === "asset" ? [
    { label: "Incoming from", ids: connections.filter(({ target }) => target === selection.id).map(({ source }) => source) },
    { label: "Outgoing to", ids: connections.filter(({ source }) => source === selection.id).map(({ target }) => target) },
  ] : [];

  return (
    <section aria-label="Topology selection" className="space-y-2 rounded-lg border border-hairline bg-surface-2 px-3 py-2 [overflow-wrap:anywhere]">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold text-ink-primary">{link ? "Selected directed connection" : `Selected asset · ${describeAsset(selection.id)}`}</h3>
        <Button type="button" variant="ghost" size="sm" onClick={clear}>Clear selection</Button>
      </div>
      {link && <dl className="grid gap-2 border-t border-hairline pt-2 sm:grid-cols-2">
        <div><dt className="text-small">Source</dt><dd>{describeAsset(link.source)}</dd></div>
        <div><dt className="text-small">Target</dt><dd>{describeAsset(link.target)}</dd></div>
      </dl>}
      {!link && <div className="grid gap-2 border-t border-hairline pt-2 sm:grid-cols-2">{neighbors.map(({ label, ids }) => (
        <div key={label}>
          <h4 className="font-medium text-ink-primary">{label} ({ids.length})</h4>
          {ids.length ? <ul aria-label={label} className="list-disc pl-5">
            {ids.map((id) => <li key={id}>{describeAsset(id)}</li>)}
          </ul> : <p>None in the returned topology.</p>}
        </div>
      ))}</div>}
    </section>
  );
}

function TopologyDiagram({ assets, connections, highlightedIds, highlightedConnections, select, describeAsset }: {
  assets: Asset[];
  connections: Connection[];
  highlightedIds: Set<string>;
  highlightedConnections: Set<string>;
  select: (type: Selection["type"], id: string) => void;
  describeAsset: (id: string) => string;
}) {
  const arrowId = useId();
  const helpId = useId();
  const frame = useRef<HTMLDivElement>(null);
  const drag = useRef<{ id: number; start: Point; scroll: Point } | null>(null);
  const zoomCenter = useRef<Point | null>(null);
  const [zoom, setZoom] = useState<number | null>(null);
  const [frameWidth, setFrameWidth] = useState(0);
  const columns = Math.ceil(Math.sqrt(assets.length));
  const cellWidth = 208;
  const cellHeight = 100;
  const width = columns * cellWidth;
  const height = Math.ceil(assets.length / columns) * cellHeight;
  const frameHeight = Math.min(360, height);
  const fitScale = Math.min(1, (frameWidth || width) / width, frameHeight / height);
  const scale = Math.max(fitScale, zoom ?? fitScale);
  const maxScale = 3;

  useLayoutEffect(() => {
    const element = frame.current!;
    const measure = () => setFrameWidth(element.clientWidth);
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useLayoutEffect(() => {
    const center = zoomCenter.current;
    if (center && frame.current) {
      frame.current.scrollLeft = center.x * scale - frame.current.clientWidth / 2;
      frame.current.scrollTop = center.y * scale - frame.current.clientHeight / 2;
      zoomCenter.current = null;
    }
  }, [scale]);

  function changeZoom(factor: number) {
    const element = frame.current!;
    const next = Math.max(fitScale, Math.min(maxScale, scale * factor));
    if (next === scale) return;
    zoomCenter.current = {
      x: (element.scrollLeft + Math.min(element.clientWidth, width * scale) / 2) / scale,
      y: (element.scrollTop + Math.min(element.clientHeight, height * scale) / 2) / scale,
    };
    setZoom(next === fitScale ? null : next);
  }

  function fit() {
    zoomCenter.current = null;
    setZoom(null);
    frame.current!.scrollLeft = 0;
    frame.current!.scrollTop = 0;
  }

  function keyboard(event: KeyboardEvent<HTMLDivElement>) {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const element = event.currentTarget;
    switch (event.key) {
      case "+": case "=": changeZoom(1.5); break;
      case "-": changeZoom(1 / 1.5); break;
      case "Home": fit(); break;
      case "ArrowLeft": element.scrollLeft -= 48; break;
      case "ArrowRight": element.scrollLeft += 48; break;
      case "ArrowUp": element.scrollTop -= 48; break;
      case "ArrowDown": element.scrollTop += 48; break;
      default: return;
    }
    event.preventDefault();
  }

  function startPan(event: PointerEvent<HTMLDivElement>) {
    if (event.pointerType === "touch" || event.button !== 0 || (event.target as Element).closest("[data-topology-item]")) return;
    const element = event.currentTarget;
    if (drag.current || (element.scrollWidth <= element.clientWidth && element.scrollHeight <= element.clientHeight)) return;
    drag.current = {
      id: event.pointerId, start: { x: event.clientX, y: event.clientY },
      scroll: { x: element.scrollLeft, y: element.scrollTop },
    };
    element.setPointerCapture(event.pointerId);
  }

  function pan(event: PointerEvent<HTMLDivElement>) {
    const active = drag.current;
    if (!active || event.pointerId !== active.id) return;
    event.currentTarget.scrollLeft = active.scroll.x + active.start.x - event.clientX;
    event.currentTarget.scrollTop = active.scroll.y + active.start.y - event.clientY;
  }

  const points = new Map(assets.map(({ id }, index) => [id, {
    x: ((index % columns) + 0.5) * cellWidth,
    y: Math.floor(index / columns) * cellHeight + 46,
  }] as const));
  const paths = connections.flatMap((connection) => {
    const source = points.get(connection.source);
    const target = points.get(connection.target);
    const key = connectionKey(connection);
    return source && target ? [{ key, connection, path: connectionPath(source, target), highlighted: highlightedConnections.has(key) }] : [];
  });
  paths.sort((a, b) => Number(a.highlighted) - Number(b.highlighted));

  return (
    <div>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-hairline px-3 py-2">
        <div role="group" aria-label="Diagram zoom" className="flex flex-wrap items-center gap-1.5">
          <Button type="button" size="sm" variant="ghost" aria-label="Zoom out" title="Zoom out" disabled={scale <= fitScale} onClick={() => changeZoom(1 / 1.5)}>
            <Minus aria-hidden="true" size={15} />
          </Button>
          <output aria-label="Diagram zoom level" className="min-w-10 text-center font-mono text-small tabular-nums">{Math.round(scale * 100)}%</output>
          <Button type="button" size="sm" variant="ghost" aria-label="Zoom in" title="Zoom in" disabled={scale >= maxScale} onClick={() => changeZoom(1.5)}>
            <Plus aria-hidden="true" size={15} />
          </Button>
          <Button type="button" size="sm" variant="ghost" aria-label="Fit to view" onClick={fit}>
            <LocateFixed aria-hidden="true" size={15} /> Fit
          </Button>
        </div>
        <details className="text-small">
          <summary className="cursor-pointer text-ink-primary">Diagram controls</summary>
          <p className="max-w-prose">Select an asset or arrow. Drag the background or use arrow keys to pan. Use + and − to zoom, or Home to fit.</p>
        </details>
      </div>
      <p id={helpId} className="sr-only">Select an asset or arrow in the diagram or lists below. Drag or use arrow keys to pan. Use + and − to zoom, or Home to fit.</p>
      <div ref={frame} role="region" aria-label="Scrollable topology diagram" aria-describedby={helpId} tabIndex={0}
        onKeyDown={keyboard} onPointerDown={startPan} onPointerMove={pan}
        onLostPointerCapture={(event) => { if (drag.current?.id === event.pointerId) drag.current = null; }}
        className="overflow-auto overscroll-contain bg-bg-inset [background-image:radial-gradient(rgb(var(--dn-ink-muted)/0.15)_1px,transparent_1px)] [background-size:16px_16px] focus-visible:outline-accent-400"
        style={{ height: frameHeight }}>
        <div className="flex min-h-full w-max min-w-full items-center justify-center">
      <svg role="img" aria-label="Stored topology diagram" className="block max-w-none shrink-0 select-none"
        viewBox={`0 0 ${width} ${height}`} width={width * scale} height={height * scale}>
        <defs>
          <marker id={arrowId} viewBox="0 0 8 8" refX="8" refY="4" markerWidth="8" markerHeight="8"
            markerUnits="userSpaceOnUse" orient="auto">
            <path d="M 0 0 L 8 4 L 0 8 Z" className="fill-ink-muted" />
          </marker>
        </defs>
        {paths.map(({ key, connection, path, highlighted }) => (
          <g key={key} data-topology-item="connection" className="cursor-pointer" onClick={() => select("connection", key)}>
            <title>{describeAsset(connection.source)} to {describeAsset(connection.target)}</title>
            <path d={path} fill="none" stroke="transparent" strokeWidth={14} pointerEvents="stroke" />
            <path d={path} fill="none" markerEnd={`url(#${arrowId})`} strokeWidth={highlighted ? 3 : 1.5}
              className={highlighted ? "stroke-accent-400" : "stroke-ink-muted/60"} />
          </g>
        ))}
        {assets.map(({ id, label }) => {
          const { x, y } = points.get(id)!;
          const highlighted = highlightedIds.has(id);
          return (
            <g key={id} data-topology-item="asset" className="cursor-pointer" onClick={() => select("asset", id)}>
              <title>{label === id ? label : `${label} (${id})`}</title>
              <circle cx={x} cy={y} r={12} strokeWidth={highlighted ? 3 : 1.5}
                className={highlighted ? "fill-accent-wash stroke-accent-400" : "fill-surface-1 stroke-ink-muted"} />
              <text x={x} y={y + 32} textAnchor="middle" paintOrder="stroke" strokeWidth={4}
                className="fill-ink-primary stroke-bg-inset text-small">
                {label.length > 23 ? `${Array.from(label).slice(0, 22).join("")}…` : label}
              </text>
            </g>
          );
        })}
      </svg>
        </div>
      </div>
    </div>
  );
}

function connectionPath(source: Point, target: Point) {
  const dx = target.x - source.x;
  const dy = target.y - source.y;
  const distance = Math.hypot(dx, dy);
  if (distance === 0) {
    const { x, y } = source;
    return `M ${x - 9} ${y - 9} C ${x - 35} ${y - 57}, ${x + 35} ${y - 57}, ${x + 9} ${y - 9}`;
  }

  const ux = dx / distance;
  const uy = dy / distance;
  // The bend flips when source and target are swapped, keeping reciprocal arrows visible.
  const midX = (source.x + target.x) / 2 - uy * 18;
  const midY = (source.y + target.y) / 2 + ux * 18;
  return `M ${source.x + ux * 12} ${source.y + uy * 12} Q ${midX} ${midY}, ${target.x - ux * 13} ${target.y - uy * 13}`;
}
