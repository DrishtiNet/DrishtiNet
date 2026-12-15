/**
 * [INPUT]: Uses LocalEvidenceExplanation, synthetic evidence snapshots, and Testing Library.
 * [OUTPUT]: Checks stored topology, distinct evidence types, unknown topology time and stale selected details.
 * [POS]: Supplies offline fixtures for the desktop evidence explanation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { EvidenceGraphPanel, type AssetDetail, type EvidenceGraphSnapshot } from "./EvidenceGraphPanel";
import { LocalEvidenceExplanation, type LocalEvidenceSelection } from "./LocalEvidenceExplanation";

afterEach(cleanup);

const importedLabel = '<img src="https://fixture.invalid/asset" alt="imported">';
const snapshot: EvidenceGraphSnapshot = {
  graph: {
    schema_version: 1,
    snapshot_id: "snapshot-1",
    nodes: [
      { asset_id: "asset-1", label: importedLabel, kind: "server", recorded_exposed: false, asset_value_cents: null },
      { asset_id: "asset-2", label: "Edge router", kind: null, recorded_exposed: null, asset_value_cents: null },
    ],
    edges: [
      { connection_id: "connection-1", source_id: "asset-1", target_id: "asset-2", evidence: "stored_connection" },
    ],
    nodes_truncated: false,
    edges_truncated: false,
  },
  reachability: { paths: [], truncated: false },
  advisories: {
    items: [{ asset_id: "asset-1", cve_id: "CVE-2026-1000", applicability: "version_unknown", historical: true }],
    truncated: false,
  },
  coverage: {
    topology: "stored_connections", paths: "bounded", counter_coverage: "unavailable",
    last_counter_interval_at_ms: null, intel_pack: "stale",
  },
  financial: {
    currency: "USD", loss_fraction_bps: 10000, quantified_targets: 0, unvalued_targets: 0, exposure_cents: null,
  },
};

const assetSelection: LocalEvidenceSelection = { kind: "asset", snapshot_id: "snapshot-1", asset_id: "asset-1" };

it("waits for explicit selection and shows only the selected asset and its advisory evidence", () => {
  const onClearSelection = vi.fn();
  const { rerender } = render(<LocalEvidenceExplanation snapshot={snapshot} selection={null} />);

  expect(screen.getByRole("status")).toHaveTextContent("Select an asset");
  expect(screen.queryByText(/Stored asset asset-1/)).not.toBeInTheDocument();

  rerender(<LocalEvidenceExplanation snapshot={snapshot} selection={assetSelection} onClearSelection={onClearSelection} />);
  expect(screen.getByRole("heading", { name: "Stored topology records" })).toBeVisible();
  expect(screen.getByText(`Stored asset asset-1 · ${importedLabel}`)).toBeVisible();
  expect(screen.queryByRole("img", { name: "imported" })).not.toBeInTheDocument();
  expect(screen.getByText("Recorded exposure for asset asset-1 is no.")).toBeVisible();
  expect(screen.getByRole("heading", { name: "Offline advisory evidence" })).toBeVisible();
  expect(screen.getByText("Topology observation time is unavailable for this snapshot.")).toBeVisible();
  expect(screen.getByText("Advisory CVE-2026-1000 for asset asset-1 · version unknown · Historical")).toBeVisible();
  expect(screen.queryByText(/Edge router/)).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Clear selection" }));
  expect(onClearSelection).toHaveBeenCalledOnce();
});

it("separates saved findings from stored topology and cites directed connection endpoints", () => {
  const { rerender } = render(<LocalEvidenceExplanation snapshot={snapshot} selection={{
    kind: "finding",
    snapshot_id: "snapshot-1",
    finding: { id: "finding-1", asset_id: "asset-1", title: "<b>Stored assessment</b>", cve_id: null },
  }} />);

  expect(screen.getByText("Stored finding finding-1 for asset asset-1 · <b>Stored assessment</b>")).toBeVisible();
  expect(screen.getByRole("heading", { name: "Saved findings" })).toBeVisible();
  expect(screen.getByRole("heading", { name: "Stored topology records" })).toBeVisible();
  expect(screen.queryByText(/Advisory CVE-2026-1000/)).not.toBeInTheDocument();

  rerender(<LocalEvidenceExplanation snapshot={snapshot} selection={{
    kind: "connection", snapshot_id: "snapshot-1", connection_id: "connection-1",
  }} />);
  expect(screen.getByText("Stored connection connection-1 records asset-1 → asset-2.")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Saved findings" })).not.toBeInTheDocument();
  expect(screen.getByText("Topology observation time is unavailable for this snapshot.")).toBeVisible();
  expect(screen.getByText(/Live traffic and policy evidence are unavailable/)).toBeVisible();
});

it("keeps topology time unavailable even when this snapshot includes a recorded counter interval", () => {
  const observedCounter = { ...snapshot, coverage: { ...snapshot.coverage, counter_coverage: "observed",
    last_counter_interval_at_ms: Date.UTC(2025, 0, 1, 12, 30) } };
  const { container } = render(<LocalEvidenceExplanation snapshot={observedCounter} selection={assetSelection} />);
  expect(screen.getByRole("heading", { name: "Stored topology records" })).toBeVisible();
  expect(screen.getByText("Topology observation time is unavailable for this snapshot.")).toBeVisible();
  expect(container.querySelector("time")).toBeNull();
});

it("reports missing fields and missing records without inventing explanations", () => {
  const { rerender } = render(<LocalEvidenceExplanation snapshot={snapshot} selection={{
    kind: "asset", snapshot_id: "snapshot-1", asset_id: "asset-2",
  }} />);

  expect(screen.getByRole("heading", { name: "Missing evidence" })).toBeVisible();
  expect(screen.getByText("Exposure status is unrecorded for asset asset-2.")).toBeVisible();
  expect(screen.getByText("No advisory evidence was returned for this selection.")).toBeVisible();
  expect(screen.getByText("Offline advisory pack status is stale.")).toBeVisible();

  rerender(<LocalEvidenceExplanation snapshot={snapshot} selection={{
    kind: "connection", snapshot_id: "snapshot-1", connection_id: "unknown-connection",
  }} />);
  expect(screen.getByText("The selected connection is unavailable in this snapshot.")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Stored topology records" })).not.toBeInTheDocument();

  const graph = { ...snapshot.graph, edges: [{ ...snapshot.graph.edges[0], evidence: "inferred_from_counter" }] };
  rerender(<LocalEvidenceExplanation snapshot={{ ...snapshot, graph }} selection={{
    kind: "connection", snapshot_id: "snapshot-1", connection_id: "connection-1",
  }} />);
  expect(screen.getByText("The selected connection is unavailable in this snapshot.")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Stored topology records" })).not.toBeInTheDocument();
});

it("drops the explanation when the snapshot changes even if the selected asset ID is reused", () => {
  const { rerender } = render(<LocalEvidenceExplanation snapshot={snapshot} selection={assetSelection} />);
  expect(screen.getByText(`Stored asset asset-1 · ${importedLabel}`)).toBeVisible();

  const nextSnapshot = { ...snapshot, graph: { ...snapshot.graph, snapshot_id: "snapshot-2" } };
  rerender(<LocalEvidenceExplanation snapshot={nextSnapshot} selection={assetSelection} />);
  expect(screen.getByRole("status")).toHaveTextContent("The evidence snapshot changed");
  expect(screen.queryByText(/Stored asset asset-1/)).not.toBeInTheDocument();
  expect(screen.queryByText(/CVE-2026-1000/)).not.toBeInTheDocument();

  rerender(<LocalEvidenceExplanation snapshot={nextSnapshot} selection={{ ...assetSelection, snapshot_id: "snapshot-2" }} />);
  expect(screen.getByText("Snapshot snapshot-2")).toBeVisible();
  expect(screen.getByText(`Stored asset asset-1 · ${importedLabel}`)).toBeVisible();
});

it("opens the selected advisory explanation from the Evidence workspace", async () => {
  render(<EvidenceGraphPanel generation={1} readSnapshot={async () => snapshot} />);
  fireEvent.click(await screen.findByRole("button", { name: "Explain advisory CVE-2026-1000 for asset-1" }));
  expect(screen.getByRole("heading", { name: "Offline advisory evidence" })).toBeVisible();
  expect(screen.getByText("Advisory CVE-2026-1000 for asset asset-1 · version unknown · Historical")).toBeVisible();
});

it("explains a selected recorded path and clears the citation when the snapshot reloads", async () => {
  const withPath: EvidenceGraphSnapshot = {
    ...snapshot,
    graph: { ...snapshot.graph, nodes: snapshot.graph.nodes.map((node) => ({ ...node, recorded_exposed: node.asset_id === "asset-1" })) },
    reachability: { paths: [{ source_id: "asset-1", target_id: "asset-2", asset_ids: ["asset-1", "asset-2"] }], truncated: true },
    coverage: { ...snapshot.coverage, paths: "truncated" },
  };
  const inferredLink: EvidenceGraphSnapshot = {
    ...withPath,
    graph: { ...withPath.graph, snapshot_id: "snapshot-2",
      edges: withPath.graph.edges.map((edge) => ({ ...edge, evidence: "inferred_from_counter" })) },
  };
  const read = vi.fn().mockResolvedValueOnce(withPath).mockResolvedValueOnce(inferredLink);
  render(<EvidenceGraphPanel generation={1} readSnapshot={read} />);

  fireEvent.click(await screen.findByText("Returned paths (1)"));
  fireEvent.click(screen.getByRole("button", { name: "Explain path from asset-1 to asset-2" }));
  expect(screen.getByRole("heading", { name: "Computed reachability" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Stored topology records" })).not.toBeInTheDocument();
  expect(screen.getByText("Computed path in this snapshot · asset-1 → asset-2")).toBeVisible();
  expect(screen.getByText("The snapshot limit omitted path evidence.")).toBeVisible();

  fireEvent.click(screen.getByRole("button", { name: "Reload evidence" }));
  await screen.findByText("Snapshot snapshot-2 · Schema 1");
  expect(screen.queryByRole("heading", { name: "Computed reachability" })).not.toBeInTheDocument();
  expect(screen.getByText("No stored connections in this snapshot.")).toBeVisible();
  fireEvent.click(screen.getByText("Returned paths (1)"));
  fireEvent.click(screen.getByRole("button", { name: "Explain path from asset-1 to asset-2" }));
  expect(screen.getByText("The selected path is unavailable in this snapshot.")).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Stored topology records" })).not.toBeInTheDocument();
});

const storedAssetDetail: AssetDetail = {
  status: "found",
  asset_id: "asset-1",
  provenance: { snapshot_id: "snapshot-1", observed_at_ms: null },
  asset: snapshot.graph.nodes[0],
  connections: snapshot.graph.edges,
  connections_truncated: false,
  nodes_truncated: false,
  edges_truncated: false,
  advisories: { items: [], truncated: false },
};

it("reads details for the explicit selection and reports a stale snapshot", async () => {
  const read = vi.fn()
    .mockResolvedValueOnce(storedAssetDetail)
    .mockRejectedValueOnce("stale_snapshot");
  render(<EvidenceGraphPanel generation={4} readSnapshot={async () => snapshot} readAssetDetail={read} />);
  fireEvent.click(await screen.findByText("Stored assets (2)"));
  expect(read).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Details for asset asset-1" }));
  const details = within(screen.getByRole("region", { name: "Selected asset details" }));
  expect(read).toHaveBeenCalledWith(4, "asset-1", "snapshot-1");
  expect(await details.findByText("Topology observation time unknown.")).toBeVisible();
  expect(details.getByRole("list", { name: "Incident stored connections" })).toHaveTextContent("Edge router");
  fireEvent.click(details.getByRole("button", { name: "Close details" }));
  fireEvent.click(screen.getByRole("button", { name: "Details for asset asset-2" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Reload evidence");
});

it("ignores an asset detail reply from a retired engine generation", async () => {
  let resolve!: (detail: AssetDetail) => void;
  const read = vi.fn(() => new Promise<AssetDetail>((done) => { resolve = done; }));
  const readSnapshot = async () => snapshot;
  const { rerender } = render(<EvidenceGraphPanel generation={4} readSnapshot={readSnapshot} readAssetDetail={read} />);
  fireEvent.click(await screen.findByText("Stored assets (2)"));
  fireEvent.click(screen.getByRole("button", { name: "Details for asset asset-1" }));
  expect(screen.getByText("Reading stored asset details…")).toBeVisible();
  rerender(<EvidenceGraphPanel generation={5} readSnapshot={readSnapshot} readAssetDetail={read} />);
  await act(async () => { resolve(storedAssetDetail); });
  expect(screen.queryByRole("region", { name: "Selected asset details" })).not.toBeInTheDocument();
  expect(read).toHaveBeenCalledTimes(1);
});
