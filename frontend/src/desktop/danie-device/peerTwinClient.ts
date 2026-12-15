/**
 * [INPUT]: A ready generation, enrolled endpoint, UTC cutoff and optional stored checkpoint and source asset.
 * [OUTPUT]: Validated observed links and provenance, stored topology, and source-scoped inferred reachability.
 * [POS]: Renderer client for one read-only Twin snapshot.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { digest, edge, fields, integer, matches, maxCutoff, node, requireFlow, selector, token } from "./peerFlowClient";

const states = ["available", "empty", "partial", "unavailable"] as const;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

function checkpointMetadata(raw: unknown) {
  const item = fields(raw, [
    "snapshot_id", "saved_at_ms", "observed_at_ms", "node_count", "edge_count", "nodes_truncated", "edges_truncated",
  ]);
  const { snapshot_id, saved_at_ms, observed_at_ms, node_count, edge_count, nodes_truncated, edges_truncated } = item;
  requireFlow(matches(snapshot_id, digest) && integer(saved_at_ms, 0, maxCutoff) && observed_at_ms === null
    && integer(node_count, 0, 200) && integer(edge_count, 0, 1_000)
    && typeof nodes_truncated === "boolean" && typeof edges_truncated === "boolean");
  return { snapshot_id, saved_at_ms, node_count, edge_count, nodes_truncated, edges_truncated };
}

function boundedText(value: unknown, limit: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 2 * limit && Array.from(value).length <= limit;
}

function checkpointAsset(raw: unknown) {
  const { asset_id, label, kind, recorded_exposed, asset_value_cents } = fields(raw, [
    "asset_id", "label", "kind", "recorded_exposed", "asset_value_cents",
  ]);
  requireFlow(boundedText(asset_id, 128) && boundedText(label, 255) && boundedText(kind, 50)
    && (recorded_exposed === null || typeof recorded_exposed === "boolean")
    && (asset_value_cents === null || matches(asset_value_cents, /^(0|[1-9][0-9]{0,19})$/)));
  return { asset_id, label, kind };
}

function checkpointConnection(raw: unknown, assetIds: Set<string>) {
  const { connection_id, source_id, target_id, evidence } = fields(raw, ["connection_id", "source_id", "target_id", "evidence"]);
  requireFlow(boundedText(connection_id, 128) && typeof source_id === "string" && assetIds.has(source_id)
    && typeof target_id === "string" && assetIds.has(target_id) && evidence === "stored_connection");
  return { connection_id, source_id, target_id, evidence };
}

function storedTopology(raw: unknown, checkpointId: string | null, cutoffMs: number) {
  const topology = fields(raw, ["state", "reason", "metadata", "graph"]);
  if (topology.state !== "stored") {
    requireFlow(topology.state === "unavailable" && topology.metadata === null && topology.graph === null
      && topology.reason === (checkpointId === null ? "no_checkpoint_selected" : "checkpoint_unavailable"));
    return null;
  }
  const checkpoint = checkpointMetadata(topology.metadata);
  const graph = fields(topology.graph, ["schema_version", "snapshot_id", "nodes", "edges", "nodes_truncated", "edges_truncated"]);
  requireFlow(checkpoint.snapshot_id === checkpointId && checkpoint.saved_at_ms <= cutoffMs && topology.reason === null
    && graph.schema_version === 1 && graph.snapshot_id === checkpointId
    && Array.isArray(graph.nodes) && graph.nodes.length === checkpoint.node_count
    && Array.isArray(graph.edges) && graph.edges.length === checkpoint.edge_count
    && graph.nodes_truncated === checkpoint.nodes_truncated && graph.edges_truncated === checkpoint.edges_truncated);
  const assets = graph.nodes.map(checkpointAsset);
  const assetIds = new Set(assets.map(({ asset_id }) => asset_id));
  requireFlow(assetIds.size === assets.length);
  const connections = graph.edges.map((item) => checkpointConnection(item, assetIds));
  requireFlow(new Set(connections.map(({ connection_id }) => connection_id)).size === connections.length
    && new Set(connections.map(({ source_id, target_id }) => JSON.stringify([source_id, target_id]))).size === connections.length);
  return { ...checkpoint, assets, connections };
}

type StoredTopology = NonNullable<ReturnType<typeof storedTopology>>;
type StoredPath = { target_id: string; asset_ids: string[]; connection_ids: string[] };
type Reachability = { checkpoint_id: string; source_asset_id: string } & (
  | { state: "complete"; reason: null; paths: StoredPath[] }
  | { state: "partial"; reason: "stored_coverage_partial"; paths: StoredPath[] }
  | { state: "unavailable"; reason: "checkpoint_unavailable" | "asset_not_in_checkpoint" | "stored_graph_unusable"; paths: [] }
);

function compareAssetIds(left: string, right: string) {
  const leftScalars = Array.from(left);
  const rightScalars = Array.from(right);
  for (let index = 0; index < Math.min(leftScalars.length, rightScalars.length); index += 1) {
    const difference = leftScalars[index].codePointAt(0)! - rightScalars[index].codePointAt(0)!;
    if (difference !== 0) return difference;
  }
  return leftScalars.length - rightScalars.length;
}

function checkpointReachability(raw: unknown, checkpointId: string | null, sourceId: string, checkpoint: StoredTopology | null): Reachability {
  const { checkpoint_id, source_asset_id, state, reason, paths } = fields(raw, [
    "checkpoint_id", "source_asset_id", "state", "reason", "paths",
  ]);
  requireFlow(checkpointId !== null && checkpoint_id === checkpointId && source_asset_id === sourceId
    && Array.isArray(paths) && paths.length <= 50);
  const scope = { checkpoint_id, source_asset_id };
  const sourcePresent = checkpoint?.assets.some(asset => asset.asset_id === sourceId);
  if (state === "unavailable") {
    const unavailableReason = !checkpoint ? "checkpoint_unavailable"
      : sourcePresent ? "stored_graph_unusable" : "asset_not_in_checkpoint";
    requireFlow(reason === unavailableReason && paths.length === 0);
    return { ...scope, state, reason: unavailableReason, paths: [] };
  }
  requireFlow(checkpoint && sourcePresent && ((state === "complete" && reason === null
    && !checkpoint.nodes_truncated && !checkpoint.edges_truncated) || (state === "partial" && reason === "stored_coverage_partial")));

  const assetIds = new Set(checkpoint.assets.map(({ asset_id }) => asset_id));
  const connections = new Map(checkpoint.connections.map(link => [link.connection_id, link]));
  const verifiedPaths = paths.map(path => {
    const { target_id, asset_ids, connection_ids } = fields(path, ["target_id", "asset_ids", "connection_ids"]);
    requireFlow(typeof target_id === "string" && Array.isArray(asset_ids) && asset_ids.length >= 2 && asset_ids.length <= 7
      && asset_ids[0] === sourceId && asset_ids[asset_ids.length - 1] === target_id
      && new Set(asset_ids).size === asset_ids.length
      && asset_ids.every((id: unknown): id is string => typeof id === "string" && assetIds.has(id))
      && Array.isArray(connection_ids) && connection_ids.length === asset_ids.length - 1);
    requireFlow(connection_ids.every((id: unknown, index): id is string => {
      const link = typeof id === "string" ? connections.get(id) : undefined;
      return link?.source_id === asset_ids[index] && link?.target_id === asset_ids[index + 1];
    }));
    return { target_id, asset_ids, connection_ids };
  });
  requireFlow(verifiedPaths.every((path, index) => index === 0
    || compareAssetIds(verifiedPaths[index - 1].target_id, path.target_id) < 0));
  return state === "complete" ? { ...scope, state, reason: null, paths: verifiedPaths }
    : { ...scope, state: "partial", reason: "stored_coverage_partial", paths: verifiedPaths };
}

function observation(raw: unknown, cutoffMs: number) {
  const item = fields(raw, [
    "evidence_id", "source_kind", "coverage", "authorization_id", "source_session_id", "credential_revision",
    "policy_revision", "runtime_generation", "writer_generation", "interval_start_ms", "interval_end_ms",
    "available_at_ms", "observed_latest_end_ms", "clock",
  ]);
  const { evidence_id, source_kind, coverage, authorization_id, source_session_id, credential_revision, policy_revision,
    runtime_generation, writer_generation, interval_start_ms, interval_end_ms, available_at_ms, observed_latest_end_ms } = item;
  const { basis, lower_ms, upper_ms, committed_at_ms } = fields(item.clock, ["basis", "lower_ms", "upper_ms", "committed_at_ms"]);
  requireFlow(matches(evidence_id, digest) && matches(authorization_id, uuid) && matches(source_session_id, uuid)
    && matches(credential_revision, digest) && matches(policy_revision, token) && source_kind === "endpoint_flow_v1"
    && (coverage === "observed_complete" || coverage === "observed_partial" || coverage === "unavailable")
    && integer(runtime_generation, 1) && integer(writer_generation, 1)
    && integer(interval_start_ms) && integer(interval_end_ms) && interval_end_ms === interval_start_ms + 5_000
    && integer(observed_latest_end_ms, 0, cutoffMs) && integer(available_at_ms, observed_latest_end_ms, cutoffMs));
  requireFlow(
    (basis === "broker_admission" && lower_ms === null && upper_ms === null && committed_at_ms === null
      && observed_latest_end_ms === interval_end_ms)
    || (basis === "certified" && integer(lower_ms, -Number.MAX_SAFE_INTEGER) && integer(upper_ms, lower_ms, lower_ms + 100)
      && observed_latest_end_ms === interval_end_ms + upper_ms && integer(committed_at_ms, observed_latest_end_ms, available_at_ms)),
  );
  return {
    evidence_id, coverage, authorization_id, source_session_id, credential_revision, policy_revision,
    runtime_generation, writer_generation, interval_start_ms, interval_end_ms, available_at_ms,
    observed_latest_end_ms, clock: { basis, lower_ms, upper_ms, committed_at_ms },
  };
}

export async function listTwinCheckpoints(generation: number) {
  const { records } = fields(await invoke<unknown>("desktop_list_topology_checkpoints", { generation }), ["records"]);
  requireFlow(Array.isArray(records) && records.length <= 32);
  const checkpoints = records.map(checkpointMetadata);
  requireFlow(new Set(checkpoints.map(({ snapshot_id }) => snapshot_id)).size === checkpoints.length);
  return checkpoints;
}

export async function readPeerTwin(generation: number, endpointId: string, cutoffMs: number, checkpointId: string | null,
  checkpointAssetId?: string) {
  const args = selector(generation, endpointId);
  requireFlow(integer(cutoffMs, 0, maxCutoff) && (checkpointId === null || matches(checkpointId, digest))
    && (checkpointAssetId === undefined || (checkpointId !== null && boundedText(checkpointAssetId, 128)
      && !/[\uD800-\uDFFF]/u.test(checkpointAssetId))));
  const source = checkpointAssetId === undefined ? {} : { checkpointAssetId };
  const twin = fields(await invoke<unknown>("danie_peer_flow_twin", { ...args, cutoffMs, checkpointId, ...source }), [
    "version", "runtime_generation", "endpoint_id", "cutoff_ms", "snapshot_digest", "observed", "topology_checkpoint",
    ...(checkpointAssetId === undefined ? [] : ["inferred_reachability"]),
  ]);
  requireFlow(twin.version === 1 && twin.runtime_generation === generation && twin.endpoint_id === endpointId
    && twin.cutoff_ms === cutoffMs && matches(twin.snapshot_digest, digest));
  const observed = fields(twin.observed, [
    "state", "reason", "complete", "visible_ids", "evidence", "nodes", "edges", "partial_count", "causal_state", "causal_reason",
  ]);
  const state = states.find((item) => item === observed.state);
  const causalState = (["available", "truncated", "unavailable"] as const)
    .find((item) => item === observed.causal_state);
  requireFlow(state !== undefined && (observed.reason === null || matches(observed.reason, token))
    && causalState !== undefined && (observed.causal_reason === null || matches(observed.causal_reason, token))
    && typeof observed.complete === "boolean" && (!observed.complete || state === "available")
    && Array.isArray(observed.visible_ids) && Array.isArray(observed.evidence) && observed.evidence.length <= 32
    && observed.visible_ids.length === observed.evidence.length && integer(observed.partial_count, 0, observed.evidence.length)
    && Array.isArray(observed.nodes) && observed.nodes.length <= 256
    && Array.isArray(observed.edges) && observed.edges.length <= 512
    && (observed.edges.length === 0 || state === "available" || state === "partial"));
  const evidence = observed.evidence.map((item) => observation(item, cutoffMs));
  const byId = new Map(evidence.map((item) => [item.evidence_id, item]));
  const visibleIds: unknown[] = observed.visible_ids;
  requireFlow(byId.size === evidence.length && evidence.every((item, index) => item.evidence_id === visibleIds[index]));
  const nodes = new Set(observed.nodes.map((item) => node(item, endpointId).stable_id));
  requireFlow(nodes.size === observed.nodes.length);
  const edges = observed.edges.map((item) => edge(item, endpointId, cutoffMs));
  requireFlow(new Set(edges.map(({ observation_id }) => observation_id)).size === edges.length && edges.every((link) => {
    const record = byId.get(link.evidence_id);
    return record?.observed_latest_end_ms === link.observation_end && record.available_at_ms === link.available_at
      && nodes.has(link.source.stable_id) && nodes.has(link.target.stable_id);
  }));
  const checkpoint = storedTopology(twin.topology_checkpoint, checkpointId, cutoffMs);
  return {
    cutoff_ms: cutoffMs, state, evidence, edges, snapshot_digest: twin.snapshot_digest,
    checkpoint,
    reason: observed.reason, complete: observed.complete, partial_count: observed.partial_count,
    causal_state: causalState,
    ...(checkpointAssetId === undefined ? {} : {
      inferred_reachability: checkpointReachability(twin.inferred_reachability, checkpointId, checkpointAssetId, checkpoint),
    }),
  };
}

export type PeerTwinSnapshot = Awaited<ReturnType<typeof readPeerTwin>>;
export type TwinCheckpoints = Awaited<ReturnType<typeof listTwinCheckpoints>>;
