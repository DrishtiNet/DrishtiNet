/**
 * [INPUT]: depends on ReactFlow, api from ../../api/client, useGraphStore from ../../store/graphStore
 * [OUTPUT]: exports AttackMap component rendering interactive threat graph
 * [POS]: primary network attack graph visualization for /app/graph route
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// DrishtiNet - sovereign connected devices attack topology map
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Crosshair, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef } from "react";
import { useSearchParams } from "react-router-dom";
import ReactFlow, {
  Background,
  BackgroundVariant,
  Controls,
  type Edge,
  type Node,
  ReactFlowProvider,
  useReactFlow,
} from "reactflow";
import "reactflow/dist/style.css";
import { api } from "../../api/client";
import type { GraphResponse } from "../../api/types";
import { Drawer } from "../../components/Drawer";
import { ErrorState, EmptyState, LoadingBlock } from "../../components/primitives";
import { RISK_HEX } from "../../lib/format";
import { useGraphStore, useToast } from "../../store/graphStore";
import { AssetDetailPanel } from "../assets/AssetDetailPanel";
import { PathDetailPanel } from "../paths/PathDetailPanel";
import { BlastLegend } from "./BlastLegend";
import { GraphNode, type RfNodeData } from "./GraphNode";

// nodeTypes MUST be defined outside the component
const nodeTypes = { asset: GraphNode, internet: GraphNode, device: GraphNode };

export function AttackMap() {
  return (
    <ReactFlowProvider>
      <AttackMapInner />
    </ReactFlowProvider>
  );
}

function AttackMapInner() {
  const [params] = useSearchParams();
  const focusParam = params.get("focus");
  const pathParam = params.get("path") || params.get("highlight");

  const graphQ = useQuery({ queryKey: ["graph"], queryFn: () => api.graph(), refetchInterval: 5000 });
  const qc = useQueryClient();

  const intrusionActive = useMemo(
    () =>
      (graphQ.data?.nodes ?? []).some(
        (n) =>
          (n.data.mac ?? "").startsWith("de:ad:be:ef") ||
          n.data.label === "unknown-intruder" ||
          n.data.label === "attacker-mitm" ||
          n.data.threat,
      ),
    [graphQ.data],
  );
  const simulateIntrusion = useMutation({
    mutationFn: () => api.simulateIntrusion(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["graph"] }),
  });
  const clearIntrusion = useMutation({
    mutationFn: () => api.liveClear(),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["graph"] }),
  });
  const {
    selectedNodeId,
    blastRadiusIds,
    topPathsOnly,
    drawerOpen,
    drawerView,
    activePathId,
    selectNode,
    selectPath,
    clearSelection,
    toggleTopPaths,
  } = useGraphStore();
  const toast = useToast();

  const rf = useReactFlow();

  // When a node is clicked, fetch its blast radius
  const blastQ = useQuery({
    queryKey: ["blast", selectedNodeId],
    queryFn: () => api.blastRadius(selectedNodeId!),
    enabled: !!selectedNodeId && selectedNodeId !== "INTERNET",
  });
  useEffect(() => {
    if (blastQ.data && selectedNodeId) {
      selectNode(selectedNodeId, blastQ.data.reachable_ids);
    }
  }, [blastQ.data]);

  useEffect(() => {
    if (blastQ.isError) {
      toast.show("Unable to compute blast radius for that host.", "error");
      clearSelection();
    }
  }, [blastQ.isError]);

  const onEdgeClick = (_: React.MouseEvent, edge: Edge) => {
    const pathId = (edge.data as { path_id?: string | null } | undefined)?.path_id;
    if (pathId) selectPath(pathId);
  };

  useEffect(() => {
    if (pathParam) {
      useGraphStore.getState().selectPath(pathParam);
    } else if (focusParam) {
      useGraphStore.getState().selectNode(focusParam, []);
    }
  }, [focusParam, pathParam]);

  const onNodeSelect = (id: string) => {
    if (id === "INTERNET" || id.startsWith("dev:")) return;
    useGraphStore.setState({ selectedNodeId: id });
  };

  const { nodes, edges } = useMemo(
    () => buildFlow(graphQ.data, { selectedNodeId, blastRadiusIds, topPathsOnly, onNodeSelect }),
    [graphQ.data, selectedNodeId, blastRadiusIds, topPathsOnly],
  );

  const didFit = useRef(false);
  useEffect(() => {
    if (didFit.current || nodes.length === 0) return;
    const t = setTimeout(() => {
      rf.fitView({ padding: 0.15, duration: 300 });
      didFit.current = true;
    }, 60);
    return () => clearTimeout(t);
  }, [nodes.length, rf]);

  return (
    <div className="relative h-[calc(100vh-64px)] w-full bg-canvas">
      {graphQ.isLoading && <LoadingBlock label="Mapping connected devices and network links..." />}
      {graphQ.isError && (
        <div className="p-8">
          <ErrorState message="Couldn't load the network topology map." onRetry={() => graphQ.refetch()} />
        </div>
      )}
      {graphQ.data && graphQ.data.nodes.length === 0 && (
        <div className="p-8">
          <EmptyState
            title="No network nodes discovered yet"
            hint="Run an inventory scan or simulate an intrusion vector to populate the topology."
          />
        </div>
      )}
      {graphQ.data && graphQ.data.nodes.length > 0 && (
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onPaneClick={clearSelection}
          onEdgeClick={onEdgeClick}
          fitView
          minZoom={0.3}
          maxZoom={1.6}
          proOptions={{ hideAttribution: true }}
        >
          <Background variant={BackgroundVariant.Dots} gap={28} size={1} color="#bfd1ca" />
          <Controls className="!border-hairline !bg-surface-1" showInteractive={false} />
        </ReactFlow>
      )}

      {/* Control cluster */}
      <div className="pointer-events-none absolute right-4 top-4 z-10 flex max-w-[calc(100vw-2rem)] flex-col items-end gap-3">
        {intrusionActive ? (
          <button
            type="button"
            onClick={() => clearIntrusion.mutate()}
            disabled={clearIntrusion.isPending}
            className="pointer-events-auto inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-risk-critical/45 bg-risk-critical/10 px-3.5 py-2 text-small font-semibold text-risk-critical shadow-card transition-[background-color,border-color,transform] duration-150 hover:bg-risk-critical/15 motion-safe:active:scale-[0.97]"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Reset Intrusion Vector
          </button>
        ) : (
          <button
            type="button"
            onClick={() => simulateIntrusion.mutate()}
            disabled={simulateIntrusion.isPending}
            title="Simulate adversary intrusion vector against connected hosts"
            className="pointer-events-auto inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-hairline bg-surface-1 px-3.5 py-2 text-small font-semibold text-ink-primary shadow-card transition-[color,border-color,transform] duration-150 hover:border-risk-critical/50 hover:text-risk-critical motion-safe:active:scale-[0.97]"
          >
            <Crosshair className="h-3.5 w-3.5 text-risk-critical" aria-hidden="true" /> Simulate Intrusion
          </button>
        )}
        <button
          type="button"
          aria-pressed={topPathsOnly}
          onClick={toggleTopPaths}
          className={`pointer-events-auto min-h-[40px] rounded-lg border px-3.5 py-2 text-small font-medium shadow-card transition-[color,background-color,border-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
            topPathsOnly
              ? "border-accent-border bg-accent-wash font-semibold text-accent-400"
              : "border-hairline bg-surface-1 text-ink-secondary hover:border-edge-strong hover:text-ink-primary"
          }`}
        >
          {topPathsOnly ? "Showing Top Attack Paths" : "Filter: Top Attack Paths Only"}
        </button>
        <div className="pointer-events-auto">
          <BlastLegend />
        </div>
        {selectedNodeId && (
          <div className="pointer-events-auto rounded-lg border border-hairline bg-surface-1 px-3.5 py-2 text-small text-ink-muted shadow-card">
            Press <kbd className="rounded border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-micro text-ink-primary">Esc</kbd> or click canvas to clear
          </div>
        )}
      </div>

      <EscHandler onEsc={clearSelection} />

      <Drawer
        open={drawerOpen}
        onClose={clearSelection}
        title={drawerView === "path" ? "Ranked Attack Trajectory" : "Connected Asset Telemetry"}
      >
        {drawerView === "asset" && selectedNodeId && (
          <AssetDetailPanel assetId={selectedNodeId} showViewOnMap={false} />
        )}
        {drawerView === "path" && activePathId && <PathDetailPanel pathId={activePathId} />}
      </Drawer>
    </div>
  );
}

function EscHandler({ onEsc }: { onEsc: () => void }) {
  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (e.key === "Escape") onEsc();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onEsc]);
  return null;
}

function buildFlow(
  graph: GraphResponse | undefined,
  opts: {
    selectedNodeId: string | null;
    blastRadiusIds: Set<string>;
    topPathsOnly: boolean;
    onNodeSelect: (id: string) => void;
  },
): { nodes: Node<RfNodeData>[]; edges: Edge[] } {
  if (!graph) return { nodes: [], edges: [] };
  const { selectedNodeId, blastRadiusIds, topPathsOnly, onNodeSelect } = opts;
  const hasSelection = !!selectedNodeId;

  const topPathNodeIds = new Set<string>();
  if (topPathsOnly) {
    graph.edges.forEach((e) => {
      if (e.data.on_top_path) {
        topPathNodeIds.add(e.source);
        topPathNodeIds.add(e.target);
      }
    });
  }

  const nodes: Node<RfNodeData>[] = graph.nodes
    .filter((n) => !topPathsOnly || topPathNodeIds.has(n.id))
    .map((n) => {
      const inBlast = blastRadiusIds.has(n.id);
      const isSelected = n.id === selectedNodeId;
      const dimmed = hasSelection && !inBlast && !isSelected;
      return {
        id: n.id,
        type: n.type === "internet" ? "internet" : n.type === "device" ? "device" : "asset",
        position: n.position,
        draggable: false,
        data: {
          ...n.data,
          nodeId: n.id,
          selected: isSelected,
          inBlast,
          dimmed,
          onSelect: onNodeSelect,
        },
      };
    });

  const visibleIds = new Set(nodes.map((n) => n.id));
  const edges: Edge[] = graph.edges
    .filter((e) => visibleIds.has(e.source) && visibleIds.has(e.target))
    .map((e) => {
      const onPath = e.data.on_top_path;
      const dim = hasSelection && !(blastRadiusIds.has(e.source) && blastRadiusIds.has(e.target));
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: "default",
        animated: onPath,
        className: onPath ? "rf-edge-toppath" : undefined,
        data: { path_id: e.data.path_id },
        style: {
          stroke: onPath ? RISK_HEX.critical : "#4b665f",
          strokeWidth: onPath ? 2.5 : 1.5,
          opacity: dim ? 0.2 : onPath ? 1.0 : 0.72,
          cursor: e.data.path_id ? "pointer" : undefined,
        },
        label: e.data.via_cve ?? (e.data.relation ? `${e.data.relation.toUpperCase()}` : undefined),
        labelStyle: { fill: onPath ? RISK_HEX.critical : "#2d4640", fontSize: 11, fontFamily: "JetBrains Mono", fontWeight: 600 },
        labelBgStyle: { fill: "#ffffff", fillOpacity: 0.96 },
      };
    });

  return { nodes, edges };
}
