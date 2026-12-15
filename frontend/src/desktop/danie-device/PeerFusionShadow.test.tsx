/**
 * [INPUT]: Synthetic native fusion snapshots and controlled reply ordering.
 * [OUTPUT]: Checks exact evidence selection, bounded provenance display, abstention and generation fencing.
 * [POS]: Exercises the Devices renderer without treating fixtures as live evidence.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerFusionShadow } from "./PeerFusionShadow";
import type { FusionSnapshot, Observation } from "./peerFusionClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const endpointId = "00000000-0000-4000-8000-000000000001";
const otherEndpoint = "00000000-0000-4000-8000-000000000002";
const credentialRevision = "1".repeat(64);
const otherCredential = "2".repeat(64);
const counterId = "3".repeat(64);
const flowId = "4".repeat(64);
const dModel = "5".repeat(64);
const cutoffMs = 12_000;
const base = {
  generation: 4, endpointId, credentialRevision,
  selectedEvidence: { evidenceId: counterId, source: "counter" as const },
};
const observation: Observation = {
  evidence_id: counterId, credential_revision: credentialRevision,
  authorization_id: endpointId, source_session_id: otherEndpoint, collection_session_id: "a".repeat(32),
  runtime_generation: 4, writer_generation: 3, policy: "lab-counter-retention-v2",
  start_ms: 4000, end_ms: 6000, outer_start_ms: 3980, outer_end_ms: 6030, available_at_ms: 7000,
  coverage: "observed_complete", lower_offset_ms: -20, upper_offset_ms: 30,
  clock_proof_ids: ["a".repeat(64), "b".repeat(64)],
};
const dScore = {
  id: "6".repeat(64), evidence_id: counterId, score: 0.5, model_digest: dModel, policy: "fixture-policy-v1",
  available_at_ms: 7000, reference_digest: "7".repeat(64), reference_count: 120, reference_cutoff_ms: 6900,
};
const pScore = {
  id: "8".repeat(64), evidence_id: counterId, score: 0.25, model_digest: "9".repeat(64), policy: observation.policy,
  available_at_ms: 7100, issuance_commit_ms: 3950,
  reference: [{ evidence_id: "c".repeat(64), approval_id: endpointId, approval_observed_at_ms: 3800 }],
};
const flowObservation = {
  ...observation, evidence_id: flowId, start_ms: 3000, end_ms: 8000, outer_start_ms: 2980, outer_end_ms: 8030,
  guaranteed_start_ms: 3030, guaranteed_end_ms: 7980, available_at_ms: 8300, policy: "endpoint-flow-retention-v1",
};
const gScore = {
  id: flowId, evidence_id: flowId, score: 0.125, model_digest: "d".repeat(64), policy: flowObservation.policy,
  available_at_ms: 8300, reference_cutoff_ms: 2980, reference_evidence_ids: ["e".repeat(64), "f".repeat(64), "0".repeat(64)],
};
const scored: FusionSnapshot = {
  runtime_generation: 4, schema: "danie-fusion-shadow-v2", profile: "D+P+G",
  endpoint_id: endpointId, selected_evidence_id: counterId, snapshot_id: "a0".repeat(32), cutoff_ms: cutoffMs,
  interval_contract: "danie-certified-flow-envelope-v1", calibration_claim: "uncalibrated_shadow", confirmed_attack: false,
  clock_alignment: "certified_flow_contains_counter", target: observation,
  flow: { target: flowObservation, reference_evidence_ids: gScore.reference_evidence_ids,
    reference_capped: true, reference_gap_count: 2, graph_truncated: false, reason: null },
  components: { D: dScore, P: pScore, G: gScore },
  eligibility: { D: { eligible: true, reason: null }, P: { eligible: true, reason: null }, G: { eligible: true, reason: null } },
  fusion: { state: "scored", fused: (0.5 + 0.25 + 0.125) / 3, reason: null, threshold: null, decision: null },
};

function setCutoff() {
  fireEvent.change(screen.getByLabelText("Cutoff in UTC (optional)"), { target: { value: "1970-01-01T00:00:12" } });
}
function read() {
  fireEvent.click(screen.getByRole("button", { name: "Read shadow score" }));
}

it("loads a selected counter and renders a certified combined score with bounds and provenance", async () => {
  ipc.mockResolvedValue(scored);
  render(<PeerFusionShadow {...base} />);
  expect(screen.getByLabelText("Target evidence ID")).toHaveValue(counterId);
  const select = screen.getByRole("combobox", { name: "Shadow profile" });
  expect(within(select).getAllByRole("option").map((option) => option.textContent)).toEqual(["D", "P", "G", "D+P", "D+G", "D+P+G"]);
  fireEvent.change(select, { target: { value: "D+P+G" } });
  setCutoff();
  expect(ipc).not.toHaveBeenCalled();
  read();
  expect(ipc).toHaveBeenCalledWith("danie_fusion_shadow", {
    generation: 4, endpointId, credentialRevision, evidenceId: counterId, profile: "D+P+G", cutoffMs,
  });
  expect(await screen.findByText("D+P+G uncalibrated shadow score 0.292")).toBeVisible();
  for (const label of ["Counter observation", "Flow observation", "Evidence and reference provenance"]) {
    for (const expand of screen.getAllByText(new RegExp(label)).filter((node) => node.tagName === "SUMMARY")) {
      fireEvent.click(expand);
    }
  }
  expect(screen.getByText(/contains the full counter interval/)).toBeVisible();
  expect(screen.getAllByText("-20 to 30 ms")).toHaveLength(2);
  expect(screen.getByText("Guaranteed broker interval")).toBeInTheDocument();
  expect(screen.getByText(dModel)).toBeInTheDocument();
  expect(screen.getByText("Approved reference windows")).toBeInTheDocument();
  expect(screen.getByText("Flow reference windows")).toBeInTheDocument();
  expect(screen.getByText(/2 flow reference gaps/)).toBeVisible();
});

it("presents G abstention against the exact selected flow", async () => {
  ipc.mockResolvedValue({
    ...scored, profile: "G", selected_evidence_id: flowId, target: null, clock_alignment: "no_certified_flow",
    interval_contract: "danie-certified-flow-v1", components: {},
    eligibility: { G: { eligible: false, reason: "no_cutoff_visible_certified_flow" } },
    flow: { target: null, reason: "no_cutoff_visible_certified_flow", reference_evidence_ids: [],
      reference_capped: false, reference_gap_count: null, graph_truncated: false },
    fusion: { state: "abstain", fused: null, reason: "no_cutoff_visible_certified_flow", threshold: null, decision: null },
  });
  render(<PeerFusionShadow {...base} selectedEvidence={{ evidenceId: flowId, source: "flow" }} />);
  setCutoff();
  read();
  expect(ipc).toHaveBeenCalledWith("danie_fusion_shadow", {
    generation: 4, endpointId, credentialRevision, evidenceId: flowId, profile: "G", cutoffMs,
  });
  expect(await screen.findByText("G uncalibrated shadow abstained")).toBeVisible();
  expect(screen.getByText(/Flow novelty · Abstained/)).toBeVisible();
  expect(screen.getAllByText(/No certified flow window was visible/)).toHaveLength(2);
});

it("rejects a response for a different credential and cutoff", async () => {
  ipc.mockResolvedValueOnce({ ...scored, target: { ...observation, credential_revision: otherCredential } })
    .mockResolvedValueOnce({ ...scored, cutoff_ms: cutoffMs + 1 });
  render(<PeerFusionShadow {...base} />);
  fireEvent.change(screen.getByRole("combobox", { name: "Shadow profile" }), { target: { value: "D+P+G" } });
  setCutoff();
  read();
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not be read/);
  read();
  expect(await screen.findByRole("alert")).toHaveTextContent(/could not be read/);
});

function pending() {
  let resolve!: (result: unknown) => void;
  const reply = new Promise((complete) => { resolve = complete; });
  return { reply, resolve };
}

it.each(["pending", "ready"])("clears a %s shadow result when the retained handoff is withdrawn", async (phase) => {
  const prior = pending();
  ipc.mockReturnValueOnce(prior.reply);
  const view = render(<PeerFusionShadow {...base} />);
  fireEvent.change(screen.getByRole("combobox", { name: "Shadow profile" }), { target: { value: "D+P+G" } });
  setCutoff();
  read();
  if (phase === "ready") {
    await act(async () => prior.resolve(scored));
    expect(screen.getByText("D+P+G uncalibrated shadow score 0.292")).toBeVisible();
  }
  view.rerender(<PeerFusionShadow {...base} selectedEvidence={null} />);
  if (phase === "pending") await act(async () => prior.resolve(scored));

  expect(screen.getByLabelText("Target evidence ID")).toHaveValue("");
  expect(screen.getByRole("button", { name: "Read shadow score" })).toBeDisabled();
  expect(screen.queryByText("D+P+G uncalibrated shadow score 0.292")).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("drops an older reply after changing profile and requesting the same evidence", async () => {
  const prior = pending();
  ipc.mockReturnValueOnce(prior.reply).mockResolvedValueOnce(scored);
  render(<PeerFusionShadow {...base} />);
  setCutoff();
  read();
  fireEvent.change(screen.getByRole("combobox", { name: "Shadow profile" }), { target: { value: "D+P+G" } });
  read();
  expect(await screen.findByText("D+P+G uncalibrated shadow score 0.292")).toBeVisible();
  await act(async () => prior.resolve(null));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.getByText("D+P+G uncalibrated shadow score 0.292")).toBeVisible();
});

it.each([
  { generation: 5, endpointId, credentialRevision },
  { generation: 4, endpointId: otherEndpoint, credentialRevision },
  { generation: 4, endpointId, credentialRevision: otherCredential },
])("retires pending reads after a scope change to $generation $endpointId $credentialRevision", async (scope) => {
  const prior = pending();
  ipc.mockReturnValueOnce(prior.reply);
  const view = render(<PeerFusionShadow {...base} />);
  setCutoff();
  read();
  expect(screen.getByText(/Reading certified shadow evidence/)).toBeVisible();
  view.rerender(<PeerFusionShadow {...base} {...scope} selectedEvidence={null} />);
  await act(async () => prior.resolve(null));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByText(/Reading certified shadow evidence/)).toBeNull();
  expect(screen.getByLabelText("Target evidence ID")).toHaveValue("");
});
