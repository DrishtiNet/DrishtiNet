/**
 * [INPUT]: Uses mocked native IPC and sample stored topology.
 * [OUTPUT]: Checks explicit saves, directed differences, historical replay scope, conditional assumptions and retired views.
 * [POS]: Exercises the Evidence checkpoint controls without starting an engine.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { TopologyCheckpoints } from "./TopologyCheckpoints";
import type { EvidenceGraphSnapshot } from "./EvidenceGraphPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.mocked(invoke).mockReset();
});

const asset = { asset_id: "a", label: "First label", kind: "host", recorded_exposed: null, asset_value_cents: null };
const graph: EvidenceGraphSnapshot["graph"] = {
  schema_version: 1, snapshot_id: "a".repeat(64), nodes: [asset], edges: [],
  nodes_truncated: false, edges_truncated: false,
};
const saved = {
  snapshot_id: graph.snapshot_id, saved_at_ms: 1700000000000, observed_at_ms: null,
  node_count: 1, edge_count: 0, nodes_truncated: false, edges_truncated: false,
};

it("saves on request and compares the selected checkpoint with the loaded topology", async () => {
  const current = { ...graph, snapshot_id: "b".repeat(64), nodes: [{ ...asset, label: "Later label" }], edges_truncated: true };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_save_topology_checkpoint") return { ...saved, snapshot_id: current.snapshot_id };
    if (command === "desktop_list_topology_checkpoints") return { records: [saved] };
    if (command === "desktop_read_topology_checkpoint") return { metadata: saved, graph };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<TopologyCheckpoints generation={5} current={current} />);
  expect(invoke).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Save checkpoint" }));
  expect(await screen.findByText("Topology checkpoint saved locally.")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_save_topology_checkpoint", { generation: 5, snapshotId: current.snapshot_id });
  fireEvent.click(screen.getByRole("button", { name: "View checkpoint history" }));
  const selector = await screen.findByRole("combobox", { name: "Compare a saved checkpoint" });
  fireEvent.change(selector, { target: { value: saved.snapshot_id } });
  expect(await screen.findByRole("heading", { name: "Checkpoint compared with loaded topology" })).toBeVisible();
  expect(screen.getByText("Assets with changed details").nextElementSibling).toHaveTextContent("1");
  expect(screen.getByText(/Counts cover the listed records/)).toBeVisible();
  expect(screen.getByText(/Observation time is unavailable/)).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_read_topology_checkpoint", { generation: 5, snapshotId: saved.snapshot_id });
});

it("asks the operator to reload evidence after a stale save", async () => {
  vi.mocked(invoke).mockRejectedValue("stale_snapshot");
  render(<TopologyCheckpoints generation={6} current={graph} />);
  fireEvent.click(screen.getByRole("button", { name: "Save checkpoint" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Reload evidence before saving a checkpoint.");
});

type Graph = EvidenceGraphSnapshot["graph"];

function edge(id: string, source: string, target: string) {
  return { connection_id: id, source_id: source, target_id: target, evidence: "stored_connection" };
}

async function chooseCheckpoint(previous: Graph, times?: { saved_at_ms: number; observed_at_ms: number }) {
  const metadata = { ...saved, ...times, snapshot_id: previous.snapshot_id, node_count: previous.nodes.length, edge_count: previous.edges.length,
    nodes_truncated: previous.nodes_truncated, edges_truncated: previous.edges_truncated };
  vi.mocked(invoke).mockResolvedValueOnce({ records: [metadata] }).mockResolvedValueOnce({ metadata, graph: previous });
  fireEvent.click(screen.getByRole("button", { name: "View checkpoint history" }));
  fireEvent.change(await screen.findByRole("combobox"), { target: { value: metadata.snapshot_id } });
  return within(await screen.findByRole("region", { name: "Stored topology comparison" }));
}

it("identifies added and removed assets and distinguishes reversed links from a retained endpoint pair", async () => {
  const peer = { ...asset, asset_id: "b", label: "Peer" };
  const previous = { ...graph, nodes: [asset, peer, { ...asset, asset_id: "c", label: "Retired" }],
    edges: [edge("forward", "a", "b"), edge("original", "b", "b")] };
  const current = { ...graph, snapshot_id: "b".repeat(64),
    nodes: [asset, peer, { ...asset, asset_id: "d", label: "New host" }],
    edges: [edge("reverse", "b", "a"), edge("replacement", "b", "b")] };
  const { rerender } = render(<TopologyCheckpoints generation={5} current={current} />);
  const comparison = await chooseCheckpoint(previous);
  expect(comparison.getByRole("list", { name: "Added assets" })).toHaveTextContent("New host (d)");
  expect(comparison.getByRole("list", { name: "Removed assets" })).toHaveTextContent("Retired (c)");
  const added = comparison.getByRole("list", { name: "Added directed connections" });
  const removed = comparison.getByRole("list", { name: "Removed directed connections" });
  expect(within(added).getAllByRole("listitem")).toHaveLength(1);
  expect(added).toHaveTextContent("Peer (b) to First label (a) · reverse");
  expect(within(removed).getAllByRole("listitem")).toHaveLength(1);
  expect(removed).toHaveTextContent("First label (a) to Peer (b) · forward");
  rerender(<TopologyCheckpoints generation={5} current={{ ...current, snapshot_id: "c".repeat(64) }} />);
  expect(screen.queryByRole("region", { name: "Stored topology comparison" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "View checkpoint history" })).toBeEnabled();
});

it("caps each difference list while counting every returned record and identifying incomplete coverage", async () => {
  function manyRecords(prefix: string): Graph {
    const nodes = Array.from({ length: 17 }, (_, i) => ({ ...asset, asset_id: `${prefix}-${i}` }));
    return { ...graph, snapshot_id: prefix.repeat(64), nodes,
      edges: nodes.map((node) => edge(`link-${node.asset_id}`, nodes[0].asset_id, node.asset_id)),
      edges_truncated: true };
  }
  render(<TopologyCheckpoints generation={5} current={manyRecords("b")} />);
  const comparison = await chooseCheckpoint(manyRecords("a"));
  for (const name of ["Added assets", "Removed assets", "Added directed connections", "Removed directed connections"]) {
    expect(comparison.getByText(name).nextElementSibling).toHaveTextContent("17");
    expect(within(comparison.getByRole("list", { name })).getAllByRole("listitem")).toHaveLength(12);
  }
  expect(comparison.getAllByText("Showing the first 12 of 17.")).toHaveLength(4);
  expect(comparison.getByText(/A truncated view can omit/)).toBeVisible();
});

it("bounds changed-asset details on a truncated checkpoint and identifies the checkpoint by its save time", async () => {
  const nodes = Array.from({ length: 13 }, (_, index) => ({
    ...asset, asset_id: `sensor-${index + 1}`, label: `Sensor ${index + 1}`,
  }));
  const unchanged = { ...asset, asset_id: "gateway-04", label: "Gateway" };
  const previous = { ...graph, nodes: [...nodes, unchanged], nodes_truncated: true };
  const current = { ...graph, snapshot_id: "d".repeat(64), nodes: [
    unchanged, ...nodes.map(node => ({ ...node, recorded_exposed: true })),
  ] };
  const times = { observed_at_ms: Date.UTC(2025, 3, 2, 9), saved_at_ms: Date.UTC(2025, 3, 5, 16) };
  render(<TopologyCheckpoints generation={5} current={current} />);
  const comparison = await chooseCheckpoint(previous, times);
  expect(comparison.getByText(previous.snapshot_id)).toBeVisible();
  expect(comparison.getByText(current.snapshot_id)).toBeVisible();
  expect(comparison.getByText(`Saved ${new Date(times.saved_at_ms).toLocaleString()}.`, { exact: false })).toBeVisible();
  expect(comparison.getByText(/A truncated view can omit/)).toBeVisible();
  expect(comparison.getByText("Assets with changed details").nextElementSibling).toHaveTextContent("13");
  const changes = within(comparison.getByRole("list", { name: "Assets with changed details" }));
  expect(changes.getAllByRole("listitem").map(item => item.textContent)).toEqual(
    nodes.slice(0, 12).map(node => `${node.label} (${node.asset_id})`),
  );
  expect(comparison.getByText("Showing the first 12 of 13.")).toBeVisible();
});

it.each(["snapshot", "generation"])("discards a pending comparison on %s replacement", async (replacement) => {
  let resolve!: (value: { metadata: typeof saved; graph: Graph }) => void;
  const pending = new Promise<{ metadata: typeof saved; graph: Graph }>((done) => { resolve = done; });
  vi.mocked(invoke).mockResolvedValueOnce({ records: [saved] }).mockReturnValueOnce(pending);
  const { rerender } = render(<TopologyCheckpoints generation={5} current={graph} />);
  fireEvent.click(screen.getByRole("button", { name: "View checkpoint history" }));
  fireEvent.change(await screen.findByRole("combobox"), { target: { value: saved.snapshot_id } });
  expect(invoke).toHaveBeenCalledWith("desktop_read_topology_checkpoint", { generation: 5, snapshotId: saved.snapshot_id });
  rerender(<TopologyCheckpoints generation={replacement === "generation" ? 6 : 5}
    current={replacement === "snapshot" ? { ...graph, snapshot_id: "b".repeat(64) } : graph} />);
  await act(async () => { resolve({ metadata: saved, graph }); });
  expect(screen.queryByRole("region", { name: "Stored topology comparison" })).not.toBeInTheDocument();
  expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save checkpoint" })).toBeEnabled();
});

const historical: Graph = {
  ...graph, nodes: [{ ...asset, recorded_exposed: true }, { ...asset, asset_id: "b", label: "Historical peer", asset_value_cents: "12050" },
    { ...asset, asset_id: "c", label: "Unlinked host" }], edges: [edge("stored-edge", "a", "b")],
};
const loaded: Graph = {
  ...historical, snapshot_id: "d".repeat(64), nodes: [{ ...asset, recorded_exposed: true }], edges: [],
};
const replayed = {
  metadata: { ...saved, node_count: historical.nodes.length, edge_count: historical.edges.length },
  reachability: { paths: [{ source_id: "a", target_id: "b", asset_ids: ["a", "b"] }], truncated: true },
  financial: { currency: "USD", loss_fraction_bps: 10000, quantified_targets: 1, unvalued_targets: 0, exposure_cents: "12050" },
};

it("replays only the selected saved graph and explains the conditional assumption and partial coverage", async () => {
  render(<TopologyCheckpoints generation={5} current={loaded} />);
  await chooseCheckpoint(historical);
  expect(invoke).toHaveBeenCalledTimes(2);
  vi.mocked(invoke).mockResolvedValueOnce(replayed);
  fireEvent.click(screen.getByRole("button", { name: "Replay checkpoint reachability" }));
  expect(invoke).toHaveBeenCalledTimes(3);
  expect(invoke).toHaveBeenLastCalledWith("desktop_read_topology_checkpoint", { generation: 5, snapshotId: saved.snapshot_id, replay: true });
  const replay = within(await screen.findByRole("region", { name: "Saved checkpoint replay" }));
  expect(replay.getByText(/Observation time is unavailable/)).toBeVisible();
  expect(replay.getByText("Coverage is partial due to checkpoint or traversal limits.")).toBeVisible();
  expect(replay.getByText("USD 120.50")).toBeVisible();
  expect(replay.getByText(/assumes 100% loss of each distinct priced target/)).toBeVisible();
  fireEvent.click(replay.getByText("Stored reachable paths (1)"));
  expect(replay.getByRole("list", { name: "Replayed paths" })).toHaveTextContent("First label (a) → Historical peer (b)");
});

it.each([
  ["a foreign receipt", { ...replayed, metadata: { ...replayed.metadata, snapshot_id: loaded.snapshot_id } }],
  ["an unrecorded edge", { ...replayed, reachability: { ...replayed.reachability,
    paths: [{ source_id: "a", target_id: "c", asset_ids: ["a", "c"] }] } }],
  ["a different loss assumption", { ...replayed, financial: { ...replayed.financial, loss_fraction_bps: 2000 } }],
  ["a value outside the saved checkpoint", { ...replayed, financial: { ...replayed.financial, exposure_cents: "999999" } }],
])("rejects replay output containing %s", async (_case, response) => {
  render(<TopologyCheckpoints generation={5} current={loaded} />);
  await chooseCheckpoint(historical);
  vi.mocked(invoke).mockResolvedValueOnce(response);
  fireEvent.click(screen.getByRole("button", { name: "Replay checkpoint reachability" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Reachability replay could not be verified for the saved checkpoint.");
  expect(screen.queryByRole("region", { name: "Saved checkpoint replay" })).toBeNull();
});

it("retires a pending historical replay when the generation changes", async () => {
  let resolve!: (value: typeof replayed) => void;
  const pending = new Promise<typeof replayed>((done) => { resolve = done; });
  const { rerender } = render(<TopologyCheckpoints generation={5} current={loaded} />);
  await chooseCheckpoint(historical);
  vi.mocked(invoke).mockReturnValueOnce(pending);
  fireEvent.click(screen.getByRole("button", { name: "Replay checkpoint reachability" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Replaying saved reachability");
  rerender(<TopologyCheckpoints generation={6} current={loaded} />);
  await act(async () => { resolve(replayed); });
  expect(screen.queryByRole("region", { name: "Saved checkpoint replay" })).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
});
