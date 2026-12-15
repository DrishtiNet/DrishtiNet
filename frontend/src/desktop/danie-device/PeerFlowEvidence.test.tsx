/**
 * [INPUT]: Supplies synthetic native history and graph replies for two enrolled peers.
 * [OUTPUT]: Exercises historical credentials, graph at committed availability and stale selection fencing.
 * [POS]: Tests renderer wire validation without opening native sessions.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerFlowEvidence } from "./PeerFlowEvidence";
import { readPeerFlowGraph, readPeerFlowHistory } from "./peerFlowClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const endpointId = "00000000-0000-4000-8000-000000000001";
const otherPeer = "00000000-0000-4000-8000-000000000002";
const scope = { generation: 9, endpointId, fingerprint: "a".repeat(64), revoked: false };
const evidence = "b".repeat(64);
const record = {
  evidence_id: evidence, authorization_id: otherPeer, runtime_generation: 7, writer_generation: 4,
  credential_revision: "c".repeat(64), policy_revision: "test-v1", available_at_ms: 5_002,
  window: { version: 1, source: "macos_pcap_bpf", generation: 7, session_id: otherPeer, interface_index: 1,
    seq: 3, start_ms: 0, end_ms: 5_000, coverage: "partial", flows: [], gaps: {
      source_unconfirmed: false, source_drops: true, truncated: false, capacity_loss: false, counter_overflow: false,
    } },
};
const page = { runtime_generation: scope.generation, endpoint_id: endpointId, records: [record], next_before: null };
const edge = {
  source: { kind: "enrolled_endpoint", stable_id: endpointId, ip_only: false },
  target: { kind: "unknown_remote", stable_id: "d".repeat(64), ip_only: true }, relation: "observed",
  evidence_kind: "flow", evidence_id: evidence, observation_id: "e".repeat(64),
  observation_end: "1970-01-01T00:00:05.000000Z", available_at: "1970-01-01T00:00:05.002000Z",
};
const graph = { runtime_generation: 9, endpoint_id: endpointId, cutoff_ms: 5_002,
  state: "partial", reason: "bounded_or_incomplete_capture", complete: false, partial_count: 1, edges: [edge] };

it("shows recorded provenance and reads the graph at the selected window availability", async () => {
  ipc.mockImplementation(async (command) => command === "danie_peer_flow_history" ? page : graph);
  render(<PeerFlowEvidence {...scope} />);
  expect(ipc).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Load endpoint flow history" }));
  expect(await screen.findByText("This window was authorized by a previous device credential.")).toBeVisible();
  expect(screen.getByText("Capture source dropped packets")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Read graph at saved window availability" }));
  expect(await screen.findByText("Outbound to unknown remote")).toBeVisible();
  expect(screen.getByText(/Directional coverage is partial or bounded/)).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("danie_peer_flow_graph", { generation: 9, endpointId, cutoffMs: 5_002 });
});

it("discards a delayed history read when a different peer is selected", async () => {
  let finish: (value: unknown) => void = () => undefined;
  ipc.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
  const view = render(<PeerFlowEvidence {...scope} />);
  fireEvent.click(screen.getByRole("button", { name: "Load endpoint flow history" }));
  view.rerender(<PeerFlowEvidence {...scope} endpointId={otherPeer} />);
  await act(async () => { finish(page); });
  expect(screen.queryByText(evidence)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Load endpoint flow history" })).toBeEnabled();
});

it("rejects mismatched scopes, future edges and nondecreasing lossless cursors", async () => {
  ipc.mockResolvedValueOnce(page);
  await expect(readPeerFlowHistory(10, endpointId, null)).rejects.toThrow();
  const cursor = "9223372036854775806";
  ipc.mockResolvedValueOnce({ ...page, next_before: cursor, records: Array.from({ length: 4 }, (_, index) => ({
    ...record, evidence_id: String(index).repeat(64),
  })) });
  await expect(readPeerFlowHistory(9, endpointId, cursor)).rejects.toThrow();
  ipc.mockResolvedValueOnce({ ...graph, edges: [{ ...edge, available_at: "1970-01-01T00:00:05.003000Z" }] });
  await expect(readPeerFlowGraph(9, endpointId, 5_002)).rejects.toThrow();
  ipc.mockResolvedValueOnce({ ...graph, edges: [{ ...edge, target: { ...edge.target, ip_only: false } }] });
  await expect(readPeerFlowGraph(9, endpointId, 5_002)).rejects.toThrow();
});
