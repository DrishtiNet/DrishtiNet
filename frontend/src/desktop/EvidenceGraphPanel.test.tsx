/**
 * [INPUT]: Supplies scoped references and a stored graph with overlapping asset and counter identifiers.
 * [OUTPUT]: Covers reference resolution, bound reachability and retirement after a workspace or snapshot change.
 * [POS]: Exercises the Evidence workspace entry point with injected readers.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { EvidenceGraphPanel, type AssetDetail, type EvidenceGraphSnapshot } from "./EvidenceGraphPanel";

afterEach(cleanup);

const scope = { workspaceId: "primary", generation: 4 };
const assetId = "a".repeat(64);
const snapshot: EvidenceGraphSnapshot = {
  graph: {
    schema_version: 1, snapshot_id: "1".repeat(64),
    nodes: [
      { asset_id: assetId, label: "Router", kind: "router", recorded_exposed: null, asset_value_cents: null },
      { asset_id: "peer", label: "Peer", kind: null, recorded_exposed: null, asset_value_cents: null },
    ],
    edges: [{ connection_id: "link", source_id: assetId, target_id: "peer", evidence: "stored_connection" }],
    nodes_truncated: false, edges_truncated: false,
  },
  advisories: {
    items: [{ asset_id: assetId, cve_id: "CVE-2026-1000", applicability: "version_unknown", historical: false }],
    truncated: false,
  },
  reachability: { paths: [], truncated: false },
  coverage: { topology: "stored_connections", paths: "bounded", counter_coverage: "unavailable", last_counter_interval_at_ms: null, intel_pack: "fresh" },
  financial: { currency: "USD", loss_fraction_bps: 10000, quantified_targets: 0, unvalued_targets: 0, exposure_cents: null },
};
const readSnapshot = async () => snapshot;
const storedRef = { ...scope, snapshot_id: snapshot.graph.snapshot_id };
const assetRef = { ...storedRef, kind: "asset" as const, asset_id: assetId };
const detail: AssetDetail = {
  status: "found", asset_id: assetId, asset: snapshot.graph.nodes[0],
  provenance: { snapshot_id: snapshot.graph.snapshot_id, observed_at_ms: null },
  connections: [], connections_truncated: false, nodes_truncated: false, edges_truncated: false,
  advisories: { items: [], truncated: false },
};

it("searches and pages only loaded records without changing the selected snapshot", async () => {
  const otherAssets = Array.from({ length: 30 }, (_, index) => ({ ...snapshot.graph.nodes[1],
    asset_id: `asset-${index}`, label: `Loaded asset ${index}` }));
  const graph = { ...snapshot.graph, nodes: [...snapshot.graph.nodes, ...otherAssets] };
  const read = vi.fn().mockResolvedValue({ ...snapshot, graph });
  const readAssetDetail = vi.fn().mockResolvedValue(detail);
  render(<EvidenceGraphPanel generation={scope.generation} readSnapshot={read} readAssetDetail={readAssetDetail} />);

  const search = await screen.findByRole("searchbox", { name: "Search stored evidence" });
  fireEvent.click(screen.getByText("Stored assets (32)"));
  let list = within(screen.getByRole("list", { name: "Stored assets" }));
  expect(list.getAllByRole("listitem")).toHaveLength(24);
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(list.getAllByRole("listitem")).toHaveLength(8);

  fireEvent.change(search, { target: { value: "ROUTER" } });
  expect(screen.getByText("1 of 32 loaded assets · 1 of 1 loaded connections")).toBeVisible();
  list = within(screen.getByRole("list", { name: "Stored assets" }));
  expect(list.getAllByRole("listitem")).toHaveLength(1);
  expect(read.mock.calls).toHaveLength(1);
  expect(readAssetDetail).not.toHaveBeenCalled();
  const details = list.getByRole("button", { name: `Details for asset ${assetId}` });
  fireEvent.click(details);
  expect(readAssetDetail.mock.calls).toEqual([[scope.generation, assetId, graph.snapshot_id]]);
  expect(await screen.findByRole("region", { name: "Selected asset details" })).toHaveFocus();
  fireEvent.click(screen.getByRole("button", { name: "Close details" }));
  expect(details).toHaveFocus();
  fireEvent.click(details);

  fireEvent.change(search, { target: { value: "link" } });
  fireEvent.click(screen.getByText("Stored directed connections (1)"));
  const edge = within(screen.getByRole("list", { name: "Stored directed connections" }));
  fireEvent.click(edge.getByRole("button", { name: "Explain connection link" }));
  expect(screen.queryByRole("region", { name: "Selected asset details" })).toBeNull();
  expect(screen.getByText(/Stored connection link records/i)).toBeVisible();
  expect(read.mock.calls).toHaveLength(1);
  expect(readAssetDetail.mock.calls).toHaveLength(2);
});

it.each(["endpoint_counter", "incident"])("preserves an unsupported %s reference even when its ID matches an asset", async kind => {
  const read = vi.fn().mockResolvedValue(detail);
  render(<EvidenceGraphPanel {...scope} readSnapshot={readSnapshot} readAssetDetail={read}
    initialSelection={{ ...scope, kind, evidence_ref: assetId }} />);

  expect(screen.getByText(/The desktop reader cannot open this reference type/)).toHaveTextContent(`${kind} · ${assetId}`);
  fireEvent.click(await screen.findByText("Stored assets (2)"));
  expect(read).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: `Details for asset ${assetId}` }));
  expect(await screen.findByText("Topology observation time unknown.")).toBeVisible();
  expect(read).toHaveBeenCalledWith(scope.generation, assetId, snapshot.graph.snapshot_id);
  expect(screen.getByText("Reachability for this asset is unavailable.")).toBeVisible();
});

it.each(["snapshot", "traversal"])("shows selected asset reachability with %s truncation", async (reason) => {
  const read = vi.fn().mockResolvedValue({ ...detail, edges_truncated: reason === "snapshot",
    reachability: { targets: [{ asset_id: "peer", hops: 1 }], truncated: reason === "traversal" } });
  render(<EvidenceGraphPanel {...scope} readSnapshot={readSnapshot} readAssetDetail={read} initialSelection={assetRef} />);
  expect(await screen.findByText(/Derived from stored outgoing connections, up to six hops and 50 destinations/)).toHaveTextContent("Live connectivity is unknown.");
  expect(screen.getByText("Reachability is partial due to snapshot or traversal limits.")).toBeVisible();
  fireEvent.click(screen.getByText("Destinations in this snapshot (1)"));
  expect(screen.getByRole("list", { name: "Known destinations in the stored topology" })).toHaveTextContent("Peer (peer) · 1 hop");
});

it("rejects a reachability summary that names an asset outside the exact snapshot", async () => {
  const read = vi.fn().mockResolvedValue({ ...detail,
    reachability: { targets: [{ asset_id: "foreign", hops: 1 }], truncated: false } });
  render(<EvidenceGraphPanel {...scope} readSnapshot={readSnapshot} readAssetDetail={read} initialSelection={assetRef} />);
  expect(await screen.findByText("Reachability for this asset is unavailable.")).toBeVisible();
  expect(screen.queryByText(/^Destinations in this snapshot/)).toBeNull();
});

it("opens a scoped asset once and respects manual dismissal", async () => {
  const read = vi.fn().mockResolvedValue(detail);
  const props = { ...scope, readSnapshot, readAssetDetail: read };
  const { rerender } = render(<EvidenceGraphPanel {...props} initialSelection={assetRef} />);
  expect(await screen.findByText("Topology observation time unknown.")).toBeVisible();
  expect(read).toHaveBeenCalledWith(scope.generation, assetId, snapshot.graph.snapshot_id);
  fireEvent.click(screen.getByRole("button", { name: "Close details" }));
  rerender(<EvidenceGraphPanel {...props} initialSelection={{ ...assetRef }} />);
  expect(screen.queryByRole("region", { name: "Selected asset details" })).toBeNull();
  expect(read).toHaveBeenCalledTimes(1);
});

it("resolves connections and asset-specific advisories from the snapshot", async () => {
  const read = vi.fn();
  const props = { ...scope, readSnapshot, readAssetDetail: read };
  const { rerender } = render(<EvidenceGraphPanel {...props}
    initialSelection={{ ...storedRef, kind: "connection", connection_id: "link" }} />);
  expect(await screen.findByText(`Stored connection link records ${assetId} → peer.`)).toBeVisible();
  rerender(<EvidenceGraphPanel {...props}
    initialSelection={{ ...storedRef, kind: "advisory", asset_id: assetId, cve_id: "CVE-2026-1000" }} />);
  expect(screen.getByText(`Advisory CVE-2026-1000 for asset ${assetId} · version unknown`)).toBeVisible();
  rerender(<EvidenceGraphPanel {...props}
    initialSelection={{ ...storedRef, kind: "advisory", asset_id: "peer", cve_id: "CVE-2026-1000" }} />);
  expect(screen.getByText("The referenced record is unavailable in this snapshot.")).toBeVisible();
  expect(read).not.toHaveBeenCalled();
});

it.each([{ ...scope, workspaceId: "recovery" }, { ...scope, generation: 5 }])(
  "rejects a reference from a different workspace or runtime", async current => {
    const read = vi.fn();
    render(<EvidenceGraphPanel {...current} readSnapshot={readSnapshot} readAssetDetail={read} initialSelection={assetRef} />);
    await screen.findByText("Stored assets (2)");
    expect(screen.getByText(/unavailable in the current workspace or runtime/)).toBeVisible();
    expect(read).not.toHaveBeenCalled();
  },
);

it("retires a pending asset selection when the replacement snapshot reuses its asset ID", async () => {
  let complete!: (value: AssetDetail) => void;
  const read = vi.fn(() => new Promise<AssetDetail>(resolve => { complete = resolve; }));
  const replacement = { ...snapshot, graph: { ...snapshot.graph, snapshot_id: "2".repeat(64) } };
  const load = vi.fn().mockResolvedValueOnce(snapshot).mockResolvedValueOnce(replacement);
  render(<EvidenceGraphPanel {...scope} readSnapshot={load} readAssetDetail={read} initialSelection={assetRef} />);
  expect(await screen.findByText("Reading stored asset details…")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Reload evidence" }));
  expect(await screen.findByText(/The evidence snapshot changed/)).toBeVisible();
  await act(async () => { complete(detail); });
  expect(screen.queryByRole("region", { name: "Selected asset details" })).toBeNull();
  expect(read).toHaveBeenCalledTimes(1);
});
