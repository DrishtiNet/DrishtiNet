/**
 * [INPUT]: Uses cutoff-scoped native snapshots and stored checkpoint metadata.
 * [OUTPUT]: Verifies checkpoint provenance, exact directional reachability and stale request retirement.
 * [POS]: Exercises the Devices Twin view through its fixed native client.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerTwinEvidence } from "./PeerTwinEvidence";
import { readPeerTwin } from "./peerTwinClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const scope = {
  generation: 4, endpointId: "00000000-0000-4000-8000-000000000001",
  fingerprint: "a".repeat(64), revoked: false,
};
const cutoffMs = 8_000;
const checkpointId = "b".repeat(64);
const metadata = {
  snapshot_id: checkpointId, saved_at_ms: 6_000, observed_at_ms: null, node_count: 2, edge_count: 1,
  nodes_truncated: false, edges_truncated: false,
};
const assets = [
  { asset_id: "reporting", label: "Reporting workstation", kind: "workstation", recorded_exposed: false, asset_value_cents: null },
  { asset_id: "storage", label: "Shared storage", kind: "server", recorded_exposed: null, asset_value_cents: "45000" },
];
const connection = {
  connection_id: "office-storage", source_id: "reporting", target_id: "storage", evidence: "stored_connection",
};
const stored = {
  state: "stored", reason: null, metadata, graph: {
    schema_version: 1, snapshot_id: checkpointId, nodes: assets, edges: [connection],
    nodes_truncated: false, edges_truncated: false,
  },
};
const directPath = { target_id: "storage", asset_ids: ["reporting", "storage"], connection_ids: ["office-storage"] };
const inferred = { checkpoint_id: checkpointId, source_asset_id: "reporting", state: "complete", reason: null, paths: [directPath] };

function reply(checkpoint: unknown = {
  state: "unavailable", reason: "no_checkpoint_selected", metadata: null, graph: null,
}) {
  return {
    version: 1, runtime_generation: 4, endpoint_id: scope.endpointId, cutoff_ms: cutoffMs,
    snapshot_digest: "c".repeat(64),
    observed: { state: "unavailable", reason: "missing_source", complete: false, visible_ids: [],
      evidence: [], nodes: [], edges: [], partial_count: 0, causal_state: "unavailable", causal_reason: "missing_source" },
    topology_checkpoint: checkpoint,
  };
}

function setCutoff() {
  fireEvent.change(screen.getByLabelText("Twin cutoff (UTC)"), { target: { value: "1970-01-01T00:00:08" } });
}

function inferredReply(reachability: unknown, checkpoint: unknown = stored) {
  return { ...reply(checkpoint), inferred_reachability: reachability };
}

async function openSavedCheckpoint() {
  const view = render(<PeerTwinEvidence {...scope} />);
  setCutoff();
  fireEvent.click(screen.getByRole("button", { name: "Find saved topology" }));
  fireEvent.change(await screen.findByRole("combobox", { name: "Stored topology checkpoint" }), {
    target: { value: checkpointId },
  });
  fireEvent.click(screen.getByRole("button", { name: "Read Twin snapshot" }));
  const source = await screen.findByRole("combobox", { name: "Source asset" });
  const button = screen.getByRole("button", { name: "Read saved reachability" });
  return { view, source, button };
}

it("shows the saved topology separately from observed communication at the selected cutoff", async () => {
  ipc.mockResolvedValueOnce({ records: [metadata] }).mockResolvedValueOnce(reply(stored));
  render(<PeerTwinEvidence {...scope} />);
  setCutoff();
  fireEvent.click(screen.getByRole("button", { name: "Find saved topology" }));
  fireEvent.change(await screen.findByRole("combobox", { name: "Stored topology checkpoint" }), {
    target: { value: checkpointId },
  });
  fireEvent.click(screen.getByRole("button", { name: "Read Twin snapshot" }));
  expect(await screen.findByText("No eligible endpoint flow at this cutoff")).toBeVisible();
  expect(screen.getByText(/Observation time unknown/)).toBeVisible();
  fireEvent.click(screen.getByText("Inspect saved topology"));
  expect(screen.getByRole("list", { name: "Stored assets" })).toHaveTextContent("Reporting workstation");
  const links = screen.getByRole("list", { name: "Stored directed connections" });
  expect(links).toHaveTextContent("Reporting workstation → Shared storage");
  expect(links).toHaveTextContent("office-storage");
  expect(links).toHaveTextContent("Stored connection");
  expect(screen.queryByRole("list", { name: "Observed directional communication" })).toBeNull();
  expect(ipc).toHaveBeenLastCalledWith("danie_peer_flow_twin", {
    generation: 4, endpointId: scope.endpointId, cutoffMs, checkpointId,
  });
});

it("reads inferred reachability only for an explicitly selected stored source and keeps observed flow separate", async () => {
  ipc.mockResolvedValueOnce({ records: [metadata] }).mockResolvedValueOnce(reply(stored))
    .mockResolvedValueOnce(inferredReply(inferred));
  const { source, button } = await openSavedCheckpoint();
  expect(button).toBeDisabled();
  expect(ipc).toHaveBeenNthCalledWith(2, "danie_peer_flow_twin", {
    generation: 4, endpointId: scope.endpointId, cutoffMs, checkpointId,
  });
  fireEvent.change(source, { target: { value: "reporting" } });
  expect(ipc).toHaveBeenCalledTimes(2);
  fireEvent.click(button);
  const paths = await screen.findByRole("list", { name: "Inferred saved paths" });
  expect(paths).toHaveTextContent("Reporting workstation → Shared storage");
  expect(paths).toHaveTextContent("Stored connection IDs · office-storage");
  expect(screen.getByText("No eligible endpoint flow at this cutoff")).toBeVisible();
  expect(screen.queryByRole("list", { name: "Observed directional communication" })).not.toBeInTheDocument();
  expect(ipc).toHaveBeenNthCalledWith(3, "danie_peer_flow_twin", {
    generation: 4, endpointId: scope.endpointId, cutoffMs, checkpointId, checkpointAssetId: "reporting",
  });
});

it("retires a pending inference on source replacement and explains partial results without asserting absence", async () => {
  let finish!: (result: unknown) => void;
  const pending = new Promise(resolve => { finish = resolve; });
  ipc.mockResolvedValueOnce({ records: [metadata] }).mockResolvedValueOnce(reply(stored))
    .mockReturnValueOnce(pending).mockResolvedValueOnce(inferredReply({
      ...inferred, source_asset_id: "storage", state: "partial", reason: "stored_coverage_partial", paths: [],
    }));
  const { source, button } = await openSavedCheckpoint();
  fireEvent.change(source, { target: { value: "reporting" } });
  fireEvent.click(button);
  expect(screen.getByText("Reading saved reachability…")).toBeVisible();
  fireEvent.change(source, { target: { value: "storage" } });
  fireEvent.click(button);
  expect(await screen.findByText("This result has partial coverage. Additional paths remain unknown.")).toBeVisible();
  expect(screen.getByText("No target paths returned for this source.")).toBeVisible();
  await act(async () => { finish(inferredReply(inferred)); });
  expect(screen.queryByRole("list", { name: "Inferred saved paths" })).not.toBeInTheDocument();
  expect(ipc).toHaveBeenNthCalledWith(4, "danie_peer_flow_twin", {
    generation: 4, endpointId: scope.endpointId, cutoffMs, checkpointId, checkpointAssetId: "storage",
  });
});

it.each(["cutoff", "checkpoint", "refresh", "generation"])("retires pending inference when the %s changes", async (changed) => {
  let finish!: (result: unknown) => void;
  const pending = new Promise(resolve => { finish = resolve; });
  ipc.mockResolvedValueOnce({ records: [metadata] }).mockResolvedValueOnce(reply(stored))
    .mockReturnValueOnce(pending).mockResolvedValueOnce({ records: [metadata] });
  const { view, source, button } = await openSavedCheckpoint();
  fireEvent.change(source, { target: { value: "reporting" } });
  fireEvent.click(button);
  if (changed === "cutoff") {
    fireEvent.change(screen.getByLabelText("Twin cutoff (UTC)"), { target: { value: "1970-01-01T00:00:09" } });
  } else if (changed === "checkpoint") {
    fireEvent.change(screen.getByRole("combobox", { name: "Stored topology checkpoint" }), { target: { value: "" } });
  } else if (changed === "refresh") {
    fireEvent.click(screen.getByRole("button", { name: "Find saved topology" }));
  } else {
    view.rerender(<PeerTwinEvidence {...scope} generation={5} />);
  }
  await act(async () => { finish(inferredReply(inferred)); });
  expect(screen.queryByRole("combobox", { name: "Source asset" })).not.toBeInTheDocument();
  expect(screen.queryByRole("list", { name: "Inferred saved paths" })).not.toBeInTheDocument();
});

it("rejects a changed graph under the previously selected checkpoint identity", async () => {
  const changedCheckpoint = { ...stored, graph: { ...stored.graph, edges: [{ ...connection, connection_id: "new-edge" }] } };
  const changedInference = { ...inferred, paths: [{ ...directPath, connection_ids: ["new-edge"] }] };
  ipc.mockResolvedValueOnce({ records: [metadata] }).mockResolvedValueOnce(reply(stored))
    .mockResolvedValueOnce(inferredReply(changedInference, changedCheckpoint));
  const { source, button } = await openSavedCheckpoint();
  fireEvent.change(source, { target: { value: "reporting" } });
  fireEvent.click(button);
  expect(await screen.findByRole("alert")).toHaveTextContent("Saved reachability could not be verified.");
  expect(screen.queryByRole("list", { name: "Inferred saved paths" })).not.toBeInTheDocument();
});

it("retires an in-flight request when the ready generation changes", async () => {
  let finish: (result: unknown) => void = () => {};
  ipc.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
  const { rerender } = render(<PeerTwinEvidence {...scope} />);
  setCutoff();
  fireEvent.click(screen.getByRole("button", { name: "Read Twin snapshot" }));
  rerender(<PeerTwinEvidence {...scope} generation={5} />);
  await act(async () => finish(reply()));
  expect(screen.queryByText("No eligible endpoint flow at this cutoff")).not.toBeInTheDocument();
});

it("rejects a checkpoint saved after the requested observation cutoff", async () => {
  ipc.mockResolvedValueOnce(reply({ ...stored, metadata: { ...metadata, saved_at_ms: cutoffMs + 1 } }));
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId)).rejects.toThrow();
});

it("pages stored assets and directed connections independently and reports an incomplete checkpoint", async () => {
  const nodes = Array.from({ length: 21 }, (_, index) => ({
    ...assets[0], asset_id: `asset-${index}`, label: `Asset ${index}`,
  }));
  const edges = nodes.map(({ asset_id }, index) => ({
    ...connection, connection_id: `connection-${index}`, source_id: asset_id, target_id: nodes[(index + 1) % nodes.length].asset_id,
  }));
  const snapshot = { ...metadata, node_count: nodes.length, edge_count: edges.length, edges_truncated: true };
  ipc.mockResolvedValueOnce({ records: [snapshot] }).mockResolvedValueOnce(reply({
    ...stored, metadata: snapshot, graph: { ...stored.graph, nodes, edges, edges_truncated: true },
  }));
  render(<PeerTwinEvidence {...scope} />);
  setCutoff();
  fireEvent.click(screen.getByRole("button", { name: "Find saved topology" }));
  fireEvent.change(await screen.findByRole("combobox", { name: "Stored topology checkpoint" }), {
    target: { value: checkpointId },
  });
  fireEvent.click(screen.getByRole("button", { name: "Read Twin snapshot" }));
  expect(await screen.findByText(/Partial checkpoint/)).toBeVisible();
  fireEvent.click(screen.getByText("Inspect saved topology"));
  const assetList = within(screen.getByRole("list", { name: "Stored assets" }));
  const connectionList = within(screen.getByRole("list", { name: "Stored directed connections" }));
  expect(assetList.getAllByRole("listitem")).toHaveLength(20);
  expect(connectionList.getAllByRole("listitem")).toHaveLength(20);
  fireEvent.click(screen.getByRole("button", { name: "Next stored directed connections" }));
  expect(connectionList.getAllByRole("listitem")).toHaveLength(1);
  expect(connectionList.getByText("connection-20")).toBeVisible();
  expect(assetList.getAllByRole("listitem")).toHaveLength(20);
  expect(screen.getByRole("button", { name: "Next stored directed connections" })).toBeDisabled();
});

it.each([
  { ...connection, target_id: "unknown" },
  { ...connection, evidence: "observed_connection" },
])("rejects unsupported saved connection provenance or endpoints", async (invalidConnection) => {
  ipc.mockResolvedValueOnce(reply({ ...stored, graph: { ...stored.graph, edges: [invalidConnection] } }));
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId)).rejects.toThrow();
});

it.each([
  ["checkpoint", { ...inferred, checkpoint_id: "f".repeat(64) }],
  ["source", { ...inferred, source_asset_id: "storage" }],
  ["path starts at another source", { ...inferred, paths: [{ ...directPath, target_id: "reporting", asset_ids: ["storage", "reporting"] }] }],
  ["stale connection", { ...inferred, paths: [{ ...directPath, connection_ids: ["live-edge"] }] }],
  ["missing asset", { ...inferred, paths: [{ ...directPath, asset_ids: ["reporting", "unverified", "storage"] }] }],
  ["cycle", { ...inferred, paths: [{ ...directPath, asset_ids: ["reporting", "storage", "reporting", "storage"],
    connection_ids: ["office-storage", "office-storage", "office-storage"] }] }],
  ["duplicate targets", { ...inferred, paths: [directPath, directPath] }],
  ["too many paths", { ...inferred, paths: Array(51).fill(directPath) }],
  ["contradictory unavailable state", { ...inferred, state: "unavailable", reason: "checkpoint_unavailable", paths: [] }],
])("rejects a malformed selected-source result for %s", async (_caseName, invalid) => {
  ipc.mockResolvedValueOnce(inferredReply(invalid));
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).rejects.toThrow();
});

it("keeps unavailable reasons scoped to the selected checkpoint and source", async () => {
  const unavailable = { ...inferred, state: "unavailable", paths: [] };
  const missingCheckpoint = { state: "unavailable", reason: "checkpoint_unavailable", metadata: null, graph: null };
  ipc.mockResolvedValueOnce(inferredReply({ ...unavailable, reason: "stored_graph_unusable" }))
    .mockResolvedValueOnce(inferredReply({ ...unavailable, reason: "checkpoint_unavailable" }, missingCheckpoint))
    .mockResolvedValueOnce(inferredReply({ ...unavailable, source_asset_id: "missing", reason: "asset_not_in_checkpoint" }));
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).resolves.toMatchObject({
    inferred_reachability: { state: "unavailable", reason: "stored_graph_unusable", paths: [] },
  });
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).resolves.toMatchObject({
    inferred_reachability: { state: "unavailable", reason: "checkpoint_unavailable", paths: [] },
  });
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "missing")).resolves.toMatchObject({
    inferred_reachability: { state: "unavailable", reason: "asset_not_in_checkpoint", paths: [] },
  });
});

it("checks target order by Unicode scalar and verifies each hop of a returned path", async () => {
  const bmp = "\uE000";
  const astral = "\u{10000}";
  const nodes = [assets[0], { ...assets[1], asset_id: bmp }, { ...assets[1], asset_id: astral }];
  const edges = [{ ...connection, target_id: bmp }, { ...connection, connection_id: "next", source_id: bmp, target_id: astral }];
  const unicodeTopology = { ...stored, metadata: { ...metadata, node_count: 3, edge_count: 2 },
    graph: { ...stored.graph, nodes, edges } };
  const pathToFirst = { target_id: bmp, asset_ids: ["reporting", bmp], connection_ids: [connection.connection_id] };
  const pathToSecond = { target_id: astral, asset_ids: ["reporting", bmp, astral], connection_ids: [connection.connection_id, "next"] };
  ipc.mockResolvedValueOnce(inferredReply({ ...inferred, paths: [pathToFirst, pathToSecond] }, unicodeTopology))
    .mockResolvedValueOnce(inferredReply({ ...inferred, paths: [pathToSecond, pathToFirst] }, unicodeTopology))
    .mockResolvedValueOnce(inferredReply({ ...inferred, paths: [pathToFirst, { ...pathToSecond, connection_ids: ["next", "office-storage"] }] }, unicodeTopology));
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).resolves.toMatchObject({
    inferred_reachability: { paths: [pathToFirst, pathToSecond] },
  });
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).rejects.toThrow();
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).rejects.toThrow();
});

it("requires the new response field only when the source was requested", async () => {
  ipc.mockResolvedValueOnce(reply(stored)).mockResolvedValueOnce(inferredReply(inferred));
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, "reporting")).rejects.toThrow();
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId)).rejects.toThrow();
});

it("rejects invalid source selectors before native IPC", async () => {
  await expect(readPeerTwin(4, scope.endpointId, cutoffMs, null, "reporting")).rejects.toThrow();
  for (const source of ["", "\uD800", "\u{1F9ED}".repeat(129)]) {
    await expect(readPeerTwin(4, scope.endpointId, cutoffMs, checkpointId, source)).rejects.toThrow();
  }
  expect(ipc).not.toHaveBeenCalled();
});
