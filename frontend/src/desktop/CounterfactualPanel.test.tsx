/**
 * [INPUT]: Uses synthetic scoped Twin previews and a stored graph fixture.
 * [OUTPUT]: Verifies selector binding, manual review guidance, advisory scope and retirement, and exact path changes.
 * [POS]: Exercises the preview path with injected readers and without starting the native engine.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { CounterfactualPanel, type CounterfactualGraph, type CounterfactualResult } from "./CounterfactualPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const graph: CounterfactualGraph = {
  snapshot_id: "a".repeat(64),
  nodes: [{ asset_id: "asset-1", label: "Gateway", recorded_exposed: true }],
  edges: [],
};
const reply: CounterfactualResult = {
  schema_version: 1, snapshot_id: graph.snapshot_id, operation: "remove_recorded_exposure", target_id: "asset-1",
  comparison: {
    status: "complete", baseline_pairs: 2, scenario_pairs: 1, removed_pairs: 1,
    baseline_exposure_cents: null, scenario_exposure_cents: null, exposure_reduction_cents: null, loss_fraction_bps: null,
  },
  recommendation: null,
};

function requestPreview() {
  fireEvent.change(screen.getByLabelText("Target"), { target: { value: "asset-1" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview change" }));
}

const pathGraph: CounterfactualGraph = {
  snapshot_id: graph.snapshot_id,
  nodes: [...graph.nodes,
    { asset_id: "asset-2", label: "Relay", recorded_exposed: false },
    { asset_id: "asset-3", label: "Storage", recorded_exposed: false },
    { asset_id: "asset-4", label: "Alternate", recorded_exposed: null },
  ],
  edges: [
    { connection_id: "link-12", source_id: "asset-1", target_id: "asset-2", evidence: "stored_connection" },
    { connection_id: "link-23", source_id: "asset-2", target_id: "asset-3", evidence: "stored_connection" },
    { connection_id: "link-14", source_id: "asset-1", target_id: "asset-4", evidence: "stored_connection" },
    { connection_id: "link-43", source_id: "asset-4", target_id: "asset-3", evidence: "stored_connection" },
  ],
};
const pathReply: CounterfactualResult = {
  ...reply, operation: "block_recorded_connection", target_id: "link-12",
  comparison: { ...reply.comparison, baseline_pairs: 3, scenario_pairs: 2, path_changes: [
    { before: { asset_ids: ["asset-1", "asset-2"], connection_ids: ["link-12"] }, after: null },
    { before: { asset_ids: ["asset-1", "asset-2", "asset-3"], connection_ids: ["link-12", "link-23"] },
      after: { asset_ids: ["asset-1", "asset-4", "asset-3"], connection_ids: ["link-14", "link-43"] } },
  ] },
};

const isolationReply: CounterfactualResult = {
  ...pathReply, operation: "isolate_recorded_asset", target_id: "asset-2",
  recommendation: { kind: "review_recorded_asset_isolation", snapshot_id: graph.snapshot_id,
    target_id: "asset-2", removed_pairs: 1 },
};

const offer = { proposal_id: "7".repeat(32), finding_id: "finding-4", asset_id: "asset-1" };
const offeredReply: CounterfactualResult = {
  ...reply, advisory_review: offer,
  recommendation: { kind: "review_recorded_exposure", snapshot_id: graph.snapshot_id, target_id: "asset-1", removed_pairs: 1 },
};
const evidenceRefs = [
  { kind: "finding", id: offer.finding_id }, { kind: "asset", id: offer.asset_id }, { kind: "connection", id: "link-12" },
];
const advisory = {
  status: "proposal", runtime_generation: 4, evidence_digest: "b".repeat(64), finding_id: offer.finding_id,
  asset_id: offer.asset_id, snapshot_id: graph.snapshot_id, operation_id: "block_recorded_connection", target_id: "link-12",
  evidence_refs: evidenceRefs, limitation_codes: ["product_version_unverified"],
};
const model = { model: "local-fixture:latest", digest: "c".repeat(64) };

async function openOffer(preview = vi.fn().mockResolvedValue(offeredReply), scopedGraph = pathGraph) {
  const props = { generation: 4, graph: scopedGraph, preview, cancel: vi.fn() };
  const view = render(<CounterfactualPanel {...props} />);
  requestPreview();
  const trigger = await screen.findByRole("button", { name: "Request local suggestion" });
  return { view, trigger, props };
}

function requestConnectionPreview() {
  fireEvent.change(screen.getByLabelText("Hypothetical change"), { target: { value: "block_recorded_connection" } });
  fireEvent.change(screen.getByLabelText("Target"), { target: { value: "link-12" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview change" }));
}

function requestIsolationPreview() {
  fireEvent.change(screen.getByLabelText("Hypothetical change"), { target: { value: "isolate_recorded_asset" } });
  fireEvent.change(screen.getByLabelText("Target"), { target: { value: "asset-2" } });
  fireEvent.click(screen.getByRole("button", { name: "Preview change" }));
}

it("explains the exact simulated selection using the existing local comparison", async () => {
  const preview = vi.fn().mockResolvedValue(reply);
  const cancel = vi.fn();
  render(<CounterfactualPanel generation={4} graph={graph} preview={preview} cancel={cancel} />);
  requestPreview();
  fireEvent.click(await screen.findByText("Explain preview evidence"));
  expect(screen.getByText(graph.snapshot_id)).toBeVisible();
  expect(screen.getByText("Simulated change")).toBeVisible();
  expect(screen.getByText("Live observation time")).toBeVisible();
  expect(screen.getByText(/The comparison uses stored reachable paths/)).toBeVisible();
  const { schema_version, snapshot_id, operation, target_id } = reply;
  expect(preview).toHaveBeenCalledTimes(1);
  expect(preview).toHaveBeenCalledWith({ schema_version, snapshot_id, operation, target_id });
  expect(cancel).not.toHaveBeenCalled();
});

it("keeps removed pairs unavailable for a partial comparison", async () => {
  const preview = vi.fn().mockResolvedValue({
    ...reply, comparison: { ...reply.comparison, status: "partial", removed_pairs: null },
  });
  render(<CounterfactualPanel generation={4} graph={graph} preview={preview} cancel={vi.fn()} />);
  requestPreview();
  expect(await screen.findByText(/Coverage is partial/)).toBeVisible();
  expect(screen.getByText("Removed pairs").nextElementSibling).toHaveTextContent("Unavailable");
  expect(screen.queryByText(/Modeled path changes/)).not.toBeInTheDocument();
  expect(screen.queryByText("Verification and reversal")).not.toBeInTheDocument();
});

it("shows exact stored links for removed and rerouted paths in the hypothetical scenario", async () => {
  const preview = vi.fn().mockResolvedValue({ ...pathReply,
    recommendation: { kind: "review_connection_policy", snapshot_id: graph.snapshot_id, target_id: "link-12", removed_pairs: 1 } });
  render(<CounterfactualPanel generation={4} graph={pathGraph} preview={preview} cancel={vi.fn()} />);
  requestConnectionPreview();
  fireEvent.click(await screen.findByText("Modeled path changes (2)"));
  expect(screen.getByText("Removed path")).toBeVisible();
  expect(screen.getByText("No path remains in this scenario.")).toBeVisible();
  expect(screen.getByText("Rerouted path")).toBeVisible();
  expect(screen.getByText("Gateway (asset-1) → Relay (asset-2) → Storage (asset-3)")).toBeVisible();
  expect(screen.getByText("Gateway (asset-1) → Alternate (asset-4) → Storage (asset-3)")).toBeVisible();
  expect(screen.getByText("Stored connections link-14, link-43")).toBeVisible();
  fireEvent.click(screen.getByText("Verification and reversal"));
  expect(screen.getByText(/specific directed connection that contributes/)).toBeVisible();
  expect(screen.getByText(/could interrupt services that depend on it/)).toBeVisible();
  expect(screen.getByText(/Confirm the connection is current/)).toBeVisible();
  expect(preview).toHaveBeenCalledOnce();
});

it("models a connected asset's isolation and presents manual review without an advisory offer", async () => {
  const preview = vi.fn().mockResolvedValue(isolationReply);
  render(<CounterfactualPanel generation={4} graph={{ ...pathGraph, nodes: [...pathGraph.nodes,
    { asset_id: "asset-unlinked", label: "Unlinked asset", recorded_exposed: false }] }} preview={preview} cancel={vi.fn()} />);
  requestIsolationPreview();
  expect(screen.queryByRole("option", { name: /Unlinked asset/ })).toBeNull();
  expect(await screen.findByText(/Review modeled asset isolation for asset-2/)).toBeVisible();
  fireEvent.click(screen.getByText("Verification and reversal"));
  expect(screen.getByText(/could cut off dependent services or recovery access/)).toBeVisible();
  expect(screen.getByText(/Confirm the asset’s current connections/)).toBeVisible();
  expect(screen.getByText(/Get separate approval from the responsible owner/)).toBeVisible();
  expect(screen.getByText(/Check that approved alternate routes/)).toBeVisible();
  expect(screen.getByText(/Record the existing segment/)).toBeVisible();
  expect(preview).toHaveBeenCalledTimes(1);
  expect(preview).toHaveBeenCalledWith({ schema_version: 1, snapshot_id: graph.snapshot_id,
    operation: "isolate_recorded_asset", target_id: "asset-2" });
  expect(screen.queryByRole("button", { name: "Request local suggestion" })).toBeNull();
});

it("rejects forged advisory offers and routes that retain the isolated asset", async () => {
  const scenario = structuredClone(isolationReply);
  scenario.comparison.path_changes![1].after = { asset_ids: ["asset-1", "asset-4", "asset-2", "asset-3"],
    connection_ids: ["link-14", "link-42", "link-23"] };
  const extended: CounterfactualGraph = { ...pathGraph, edges: [...pathGraph.edges,
    { connection_id: "link-42", source_id: "asset-4", target_id: "asset-2", evidence: "stored_connection" }] };
  const preview = vi.fn().mockResolvedValueOnce(scenario).mockResolvedValueOnce({ ...isolationReply, advisory_review: offer });
  render(<CounterfactualPanel generation={4} graph={extended} preview={preview} cancel={vi.fn()} />);
  requestIsolationPreview();
  expect(await screen.findByRole("alert")).toHaveTextContent("The counterfactual preview could not be completed");
  fireEvent.click(screen.getByRole("button", { name: "Preview change" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The counterfactual preview could not be completed");
  expect(screen.queryByRole("button", { name: "Request local suggestion" })).toBeNull();
});

it("rejects path changes that contain a connection outside the echoed snapshot", async () => {
  const supplied = structuredClone(pathReply);
  supplied.comparison.path_changes![1].after!.connection_ids[1] = "unowned-link";
  const preview = vi.fn().mockResolvedValue(supplied);
  render(<CounterfactualPanel generation={4} graph={pathGraph} preview={preview} cancel={vi.fn()} />);
  requestConnectionPreview();
  expect(await screen.findByRole("alert")).toHaveTextContent("The counterfactual preview could not be completed");
  expect(screen.queryByText(/Modeled path changes|unowned-link/)).not.toBeInTheDocument();
});

it("rejects a reply for another snapshot", async () => {
  const preview = vi.fn().mockResolvedValue({ ...reply, snapshot_id: "b".repeat(64) });
  render(<CounterfactualPanel generation={4} graph={graph} preview={preview} cancel={vi.fn()} />);
  requestPreview();
  expect(await screen.findByRole("alert")).toHaveTextContent("The baseline snapshot is stale");
  expect(screen.queryByText("Explain preview evidence")).not.toBeInTheDocument();
});

it("ignores a reply that arrives after the ready engine generation changes", async () => {
  let finish!: (value: CounterfactualResult) => void;
  const preview = vi.fn().mockImplementation(() => new Promise((resolve) => { finish = resolve; }));
  const cancel = vi.fn();
  const { rerender } = render(<CounterfactualPanel generation={4} graph={graph} preview={preview} cancel={cancel} />);
  requestPreview();
  rerender(<CounterfactualPanel generation={5} graph={graph} preview={preview} cancel={cancel} />);
  await act(async () => finish(reply));
  expect(screen.queryByText("Explain preview evidence")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Preview change" })).toBeDisabled();
});

it("requests an exact local suggestion by click and fills only the separate manual preview selectors", async () => {
  const preview = vi.fn().mockResolvedValueOnce(offeredReply).mockResolvedValueOnce(pathReply);
  ipc.mockResolvedValueOnce({ ...model, result: advisory });
  const { trigger } = await openOffer(preview);
  expect(ipc).not.toHaveBeenCalled();
  expect(screen.getByRole("button", { name: "Mark reviewed" })).toBeEnabled();
  fireEvent.click(screen.getByText("Verification and reversal"));
  expect(screen.getByText(/needs the exposure through which the stored paths start/)).toBeVisible();
  expect(screen.getByText(/could cut off required access/)).toBeVisible();
  fireEvent.click(trigger);
  expect(await screen.findByText("Generated suggestion from local Ollama")).toBeVisible();
  expect(screen.getByRole("list", { name: "Suggestion evidence" })).toHaveTextContent("Stored connection link-12");
  expect(screen.getByRole("list", { name: "Suggestion limitations" })).toHaveTextContent("The product version is unverified.");
  expect(screen.queryByText(model.model)).not.toBeInTheDocument();
  expect(ipc.mock.calls).toEqual([["ai_ollama_propose", {
    requestId: expect.stringMatching(/^[0-9a-f]{32}$/), generation: 4,
    findingId: offer.finding_id, assetId: offer.asset_id, snapshotId: graph.snapshot_id,
  }]]);
  expect(preview).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Fill preview selectors" }));
  expect(screen.getByLabelText("Hypothetical change")).toHaveValue("block_recorded_connection");
  expect(screen.getByLabelText("Target")).toHaveValue("link-12");
  expect(screen.queryByText("Generated suggestion from local Ollama")).not.toBeInTheDocument();
  expect(preview).toHaveBeenCalledTimes(1);
  expect(ipc).toHaveBeenCalledTimes(1);

  fireEvent.click(screen.getByRole("button", { name: "Preview change" }));
  expect(await screen.findByText("Modeled path changes (2)")).toBeVisible();
  expect(preview).toHaveBeenNthCalledWith(2, {
    schema_version: 1, operation: "block_recorded_connection", target_id: "link-12", snapshot_id: graph.snapshot_id,
  });
});

it("cancels only its exact owned request and uses a new ID on retry", async () => {
  let finish!: (value: unknown) => void;
  const pending = new Promise(resolve => { finish = resolve; });
  ipc.mockReturnValueOnce(pending).mockResolvedValueOnce(undefined).mockResolvedValueOnce({
    ...model, result: { status: "no_proposal", reason: "insufficient_evidence", runtime_generation: 4, evidence_digest: "b".repeat(64) },
  });
  const { trigger } = await openOffer();
  fireEvent.click(trigger);
  const { requestId } = ipc.mock.calls[0][1] as { requestId: string };
  fireEvent.click(screen.getByRole("button", { name: "Cancel local suggestion" }));
  expect(await screen.findByText("Local suggestion cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenNthCalledWith(2, "ai_ollama_cancel", { requestId });
  await act(async () => { finish({ ...model, result: advisory }); });
  expect(screen.queryByRole("button", { name: "Fill preview selectors" })).not.toBeInTheDocument();
  fireEvent.click(trigger);
  expect(await screen.findByText("The local model found insufficient evidence for a suggestion.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Fill preview selectors" })).not.toBeInTheDocument();
  const retry = ipc.mock.calls[2][1] as { requestId: string };
  expect(retry.requestId).toMatch(/^[0-9a-f]{32}$/);
  expect(retry.requestId).not.toEqual(requestId);
});

it.each([
  ["retired generation", { ...advisory, runtime_generation: 5 }],
  ["foreign snapshot", { ...advisory, snapshot_id: "f".repeat(64) }],
  ["foreign finding", { ...advisory, finding_id: "unbound-finding" }],
  ["unrelated stored edge", { ...advisory, target_id: "link-23", evidence_refs: [...evidenceRefs.slice(0, 2), { kind: "connection", id: "link-23" }] }],
  ["wrong operation target", { ...advisory, operation_id: "remove_recorded_exposure", target_id: "asset-2" }],
  ["missing target citation", { ...advisory, evidence_refs: evidenceRefs.slice(0, 2) }],
  ["unknown citation", { ...advisory, evidence_refs: [...evidenceRefs, { kind: "asset", id: "asset-4" }] }],
  ["unknown limitation", { ...advisory, limitation_codes: ["untrusted-model-text"] }],
  ["extra model field", { ...advisory, summary: "untrusted-model-text" }],
])("withholds an advisory result with %s", async (_caseName, result) => {
  ipc.mockResolvedValueOnce({ ...model, result });
  const { trigger } = await openOffer();
  fireEvent.click(trigger);
  expect(await screen.findByRole("alert")).toHaveTextContent("The local suggestion could not be verified.");
  expect(screen.queryByRole("button", { name: "Fill preview selectors" })).not.toBeInTheDocument();
  expect(screen.queryByText("untrusted-model-text")).not.toBeInTheDocument();
});

it.each([
  ["provider_disabled", "Local Ollama or the selected model is unavailable."],
  ["model_missing", "Local Ollama or the selected model is unavailable."],
  ["advisory_workspace_unavailable", "Local advisory evidence is unavailable."],
  ["stale_snapshot", "The advisory evidence changed. Reload the graph and run a new preview."],
  ["provider_busy", "A local Ollama request is already in progress."],
  ["rate_limited", "Local suggestions are temporarily rate limited."],
  ["deadline_exceeded", "The local suggestion timed out."],
  ["advisory_audit_unavailable", "The local audit record could not be saved."],
  ["advisory_audit_outcome_unavailable", "The local audit record could not be saved."],
  ["response_too_large", "The local suggestion exceeded the response limit."],
])("gives a fixed status for %s", async (failure, message) => {
  ipc.mockRejectedValueOnce(failure);
  const { trigger } = await openOffer();
  fireEvent.click(trigger);
  expect(await screen.findByText(message)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Fill preview selectors" })).not.toBeInTheDocument();
});

it("preserves a valid Unicode stored connection ID through manual selector handoff", async () => {
  const storedId = "link-সংরক্ষিত";
  const unicodeGraph = { ...pathGraph, edges: pathGraph.edges.map(edge => edge.connection_id === "link-12"
    ? { ...edge, connection_id: storedId } : edge) };
  ipc.mockResolvedValueOnce({ ...model, result: { ...advisory, target_id: storedId,
    evidence_refs: [...evidenceRefs.slice(0, 2), { kind: "connection", id: storedId }] } });
  const { trigger } = await openOffer(vi.fn().mockResolvedValue(offeredReply), unicodeGraph);
  fireEvent.click(trigger);
  fireEvent.click(await screen.findByRole("button", { name: "Fill preview selectors" }));
  expect(screen.getByLabelText("Target")).toHaveValue(storedId);
});

it("offers no provider action for an ineligible preview offer", async () => {
  const preview = vi.fn().mockResolvedValue({ ...offeredReply, advisory_review: { ...offer, asset_id: "asset-2" } });
  render(<CounterfactualPanel generation={4} graph={pathGraph} preview={preview} cancel={vi.fn()} />);
  requestPreview();
  expect(await screen.findByRole("button", { name: "Mark reviewed" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "Request local suggestion" })).not.toBeInTheDocument();
  expect(ipc).not.toHaveBeenCalled();
});

it.each(["generation", "new preview run", "selector change"])("drops a pending local suggestion after %s", async (retirement) => {
  let finish!: (value: unknown) => void;
  ipc.mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  const { trigger, props, view } = await openOffer();
  fireEvent.click(trigger);
  expect(screen.getByText("Waiting for the local suggestion…")).toBeVisible();
  if (retirement === "generation") view.rerender(<CounterfactualPanel {...props} generation={5} />);
  else if (retirement === "new preview run") {
    fireEvent.click(screen.getByRole("button", { name: "Preview change" }));
    expect(await screen.findByRole("button", { name: "Request local suggestion" })).toBeEnabled();
  } else {
    fireEvent.change(screen.getByLabelText("Hypothetical change"), { target: { value: "block_recorded_connection" } });
  }
  await act(async () => { finish({ ...model, result: advisory }); });
  expect(screen.queryByRole("button", { name: "Fill preview selectors" })).not.toBeInTheDocument();
  expect(ipc).toHaveBeenCalledTimes(1);
});
