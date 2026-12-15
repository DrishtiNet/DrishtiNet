/**
 * [INPUT]: Synthetic native fleet snapshots and two successive desktop generations.
 * [OUTPUT]: Checks independent source states, exact registry and flow handoffs, and retired replies.
 * [POS]: Exercises the Devices fleet read without opening privileged monitoring.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { FleetCoverage } from "./FleetCoverage";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const fleet = {
  schema: "danie-fleet-coverage-v1", runtime_generation: 6, writer_generation: 5, cutoff_ms: 12_000,
  coverage: { total_devices: 1, counters: { awaiting_observation: 1 }, flows: { expired: 1 } },
  devices: [{ endpoint_id: "080e8d5b-4a5f-4509-82af-8209220059df",
    credential_revision: "a".repeat(64), enrolled_at_ms: 7_000, revoked_at_ms: null,
    counters: { state: "awaiting_observation", authorization_id: null, lease_expires_at_ms: null,
      latest: null, transport_phase: "reconnecting" },
    flows: { state: "expired", authorization_id: null, lease_expires_at_ms: 11_000, latest: null } }],
};
const authorization = "00000000-0000-4000-8000-000000000001";
const interval = {
  evidence_id: "b".repeat(64), source_session_id: "00000000-0000-4000-8000-000000000002", policy_revision: "lab-v1",
  sequence: "9223372036854775807", start_ms: 8_000, end_ms: 10_000, available_at_ms: 11_000, coverage: "observed_complete",
};

function withCounterObservation(availableAt = interval.available_at_ms) {
  const peer = fleet.devices[0];
  return {
    ...fleet, coverage: { ...fleet.coverage, counters: { monitoring: 1 } },
    devices: [{ ...peer, counters: {
      state: "monitoring", authorization_id: authorization, lease_expires_at_ms: 13_000,
      latest: { ...interval, available_at_ms: availableAt }, transport_phase: "monitoring",
    } }],
  };
}

it("shows per-source evidence status on an explicit fleet request", async () => {
  ipc.mockResolvedValueOnce(fleet);
  render(<FleetCoverage generation={6} />);
  expect(ipc).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  const counters = within(await screen.findByRole("group", { name: "Counters coverage" }));
  const flows = within(screen.getByRole("group", { name: "Flows coverage" }));
  expect(counters.getByText("Awaiting observations")).toBeVisible();
  expect(counters.getByText("Local transport · Reconnecting")).toBeVisible();
  expect(flows.getByText("Expired")).toBeVisible();
  expect(flows.getByText("1970-01-01T00:00:11.000Z")).toHaveAttribute("datetime", "1970-01-01T00:00:11.000Z");
  expect(flows.getByText("Local transport · No status returned")).toBeVisible();
  expect(screen.getByText("Complete recent counter observations").nextElementSibling).toHaveTextContent("0");
  expect(screen.getByText("Complete recent flow observations").nextElementSibling).toHaveTextContent("0");
  expect(ipc).toHaveBeenCalledWith("danie_fleet_coverage", { generation: 6 });
});

it("hands only the exact validated generation and historical identity to the device opener", async () => {
  const peer = fleet.devices[0];
  ipc.mockResolvedValueOnce(fleet);
  const open = vi.fn().mockReturnValueOnce(false).mockReturnValueOnce(true);
  render(<FleetCoverage generation={6} onOpenDevice={open} />);
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  const button = await screen.findByRole("button", { name: `Open device record for ${peer.endpoint_id}` });
  expect(open).not.toHaveBeenCalled();
  fireEvent.click(button);
  expect(open).toHaveBeenCalledWith({
    generation: 6, endpointId: peer.endpoint_id, fingerprint: peer.credential_revision, revokedAtMs: null,
  });
  expect(screen.getByText(/exact Fleet device record is unavailable/)).toBeVisible();
  fireEvent.click(button);
  expect(screen.queryByText(/exact Fleet device record is unavailable/)).not.toBeInTheDocument();
  expect(ipc.mock.calls).toEqual([["danie_fleet_coverage", { generation: 6 }]]);
});

it("drops a result when its desktop generation is retired", async () => {
  let finish!: (value: unknown) => void;
  ipc.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
  const view = render(<FleetCoverage generation={6} />);
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  view.rerender(<FleetCoverage generation={7} />);
  await act(async () => finish(fleet));
  expect(screen.queryByText("Registry records at cutoff")).toBeNull();
});

it("shows retained per-source evidence, identity and distinct observation and availability times", async () => {
  ipc.mockResolvedValueOnce(withCounterObservation());
  render(<FleetCoverage generation={6} />);
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  fireEvent.click(await screen.findByText("Inspect source provenance"));
  const counters = within(screen.getByRole("group", { name: "Counters provenance" }));
  const flows = within(screen.getByRole("group", { name: "Flows provenance" }));
  expect(screen.getByText(fleet.devices[0].credential_revision)).toBeVisible();
  expect(counters.getByText(authorization)).toBeVisible();
  expect(counters.getByText(interval.evidence_id)).toBeVisible();
  expect(counters.getByText(interval.sequence)).toBeVisible();
  expect(counters.getByText("1970-01-01T00:00:10.000Z")).toBeVisible();
  expect(counters.getByText("1970-01-01T00:00:11.000Z")).toBeVisible();
  expect(flows.getByText("No eligible flow observation at this cutoff.")).toBeVisible();
  expect(flows.queryByText(interval.evidence_id)).toBeNull();
});

it("rejects an otherwise current observation whose receipt is after the fleet cutoff", async () => {
  ipc.mockResolvedValueOnce(withCounterObservation(fleet.cutoff_ms + 1));
  render(<FleetCoverage generation={6} />);
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Fleet coverage is unavailable");
  expect(screen.queryByText(interval.evidence_id)).toBeNull();
});

it("rejects source aggregates that contradict the validated device records", async () => {
  ipc.mockResolvedValueOnce({ ...fleet, coverage: { ...fleet.coverage, flows: { monitoring: 1 } } });
  render(<FleetCoverage generation={6} />);
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Fleet coverage is unavailable");
  expect(screen.queryByText("Registry records at cutoff")).not.toBeInTheDocument();
});

const flow = { ...interval, evidence_id: "c".repeat(64), start_ms: 7_000, end_ms: 12_000, available_at_ms: 12_050 };
const flowFleet = {
  ...fleet, cutoff_ms: 18_000, coverage: { ...fleet.coverage, flows: { monitoring: 1 } },
  devices: [{ ...fleet.devices[0], flows: { state: "monitoring", authorization_id: authorization,
    lease_expires_at_ms: 25_000, latest: flow } }],
};
const endpoint = flowFleet.devices[0];
const exactObservation = {
  evidence_id: flow.evidence_id, source_kind: "endpoint_flow_v1", coverage: flow.coverage,
  authorization_id: authorization, source_session_id: flow.source_session_id, credential_revision: endpoint.credential_revision,
  policy_revision: flow.policy_revision, runtime_generation: flowFleet.runtime_generation, writer_generation: flowFleet.writer_generation,
  interval_start_ms: flow.start_ms, interval_end_ms: flow.end_ms, available_at_ms: 12_082, observed_latest_end_ms: 12_020,
  clock: { basis: "certified", lower_ms: 10, upper_ms: 20, committed_at_ms: 12_082 },
};
const otherObservation = { ...exactObservation, evidence_id: "d".repeat(64), interval_start_ms: 12_000, interval_end_ms: 17_000,
  available_at_ms: 17_100, observed_latest_end_ms: 17_020, clock: { ...exactObservation.clock, committed_at_ms: 17_100 } };
const focalAlias = { kind: "unknown_remote", stable_id: "1".repeat(64), ip_only: true };
const otherAlias = { ...focalAlias, stable_id: "2".repeat(64) };
const local = { kind: "enrolled_endpoint", stable_id: endpoint.endpoint_id, ip_only: false };

function twinReply(matches: typeof exactObservation | null = exactObservation) {
  const stamp = (ms: number) => `${new Date(ms).toISOString().slice(0, -1)}000Z`;
  const evidence = matches ? [otherObservation, matches] : [otherObservation];
  const edges = evidence.map((entry, index) => ({
    source: index === 0 ? local : focalAlias, target: index === 0 ? otherAlias : local,
    relation: "observed", observation_id: String(index + 3).repeat(64),
    observation_end: stamp(entry.observed_latest_end_ms), available_at: stamp(entry.available_at_ms),
    evidence_kind: "flow", evidence_id: entry.evidence_id,
  }));
  return {
    version: 1, runtime_generation: flowFleet.runtime_generation, endpoint_id: endpoint.endpoint_id,
    cutoff_ms: flowFleet.cutoff_ms, snapshot_digest: "e".repeat(64),
    observed: { state: "available", reason: null, complete: true, visible_ids: evidence.map(({ evidence_id }) => evidence_id),
      evidence, nodes: [local, focalAlias, otherAlias], edges, partial_count: 0, causal_state: "available", causal_reason: null },
    topology_checkpoint: { state: "unavailable", reason: "no_checkpoint_selected", metadata: null, graph: null },
  };
}

async function openFlowProvenance() {
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  fireEvent.click(await screen.findByText("Inspect source provenance"));
  return within(screen.getByRole("group", { name: "Flows provenance" }));
}

it("reads the exact fleet cutoff on request and shows only the matching flow direction and clock witness", async () => {
  ipc.mockResolvedValueOnce(flowFleet).mockResolvedValueOnce(twinReply());
  render(<FleetCoverage generation={6} />);
  const flows = await openFlowProvenance();
  expect(ipc).toHaveBeenCalledTimes(1);
  fireEvent.click(flows.getByRole("button", { name: "Inspect flow evidence" }));
  expect(ipc).toHaveBeenCalledTimes(2);
  expect(ipc).toHaveBeenLastCalledWith("danie_peer_flow_twin", {
    generation: 6, endpointId: endpoint.endpoint_id, cutoffMs: flowFleet.cutoff_ms, checkpointId: null,
  });
  const details = within(await flows.findByRole("region", { name: "Matched flow evidence" }));
  expect(details.getByText(/Certified clock offset 10 to 20 ms/)).toBeVisible();
  expect(details.getByRole("list", { name: "Directional edges for this evidence" })).toHaveTextContent("Inbound from unknown remote");
  expect(details.getByText(focalAlias.stable_id)).toBeVisible();
  expect(details.queryByText(otherAlias.stable_id)).toBeNull();
});

it.each([
  ["absent evidence", null],
  ["a replaced credential", { ...exactObservation, credential_revision: "9".repeat(64) }],
  ["another grant", { ...exactObservation, authorization_id: flow.source_session_id }],
  ["another collection", { ...exactObservation, source_session_id: authorization }],
  ["a different observed interval", { ...exactObservation, interval_start_ms: 7001, interval_end_ms: 12001, observed_latest_end_ms: 12021 }],
])("shows unavailable without substituting newer evidence for %s", async (_label, observation) => {
  ipc.mockResolvedValueOnce(flowFleet).mockResolvedValueOnce(twinReply(observation));
  render(<FleetCoverage generation={6} />);
  const flows = await openFlowProvenance();
  fireEvent.click(flows.getByRole("button", { name: "Inspect flow evidence" }));
  expect(await flows.findByText("The exact flow evidence is unavailable at this cutoff.")).toHaveAttribute("role", "status");
  expect(flows.queryByText(otherAlias.stable_id)).toBeNull();
});

it("identifies broker admission when the matched observation has no certified clock", async () => {
  const twin = twinReply();
  const brokerAdmission = { ...exactObservation, available_at_ms: flow.available_at_ms, observed_latest_end_ms: flow.end_ms,
    clock: { basis: "broker_admission", lower_ms: null, upper_ms: null, committed_at_ms: null } };
  ipc.mockResolvedValueOnce(flowFleet).mockResolvedValueOnce({ ...twin, observed: { ...twin.observed,
    evidence: [otherObservation, brokerAdmission], edges: twin.observed.edges.slice(0, 1) } });
  render(<FleetCoverage generation={6} />);
  const flows = await openFlowProvenance();
  fireEvent.click(flows.getByRole("button", { name: "Inspect flow evidence" }));
  const details = within(await flows.findByRole("region", { name: "Matched flow evidence" }));
  expect(details.getByText("Broker admission time · Clock uncertainty unavailable")).toBeVisible();
  expect(details.getByText("No directional edges for this evidence were returned at the fleet cutoff.")).toBeVisible();
  expect(details.queryByText(otherAlias.stable_id)).toBeNull();
});

it.each(["refresh", "generation"])("retires a pending flow inspection on %s", async (replacement) => {
  let finish!: (value: unknown) => void;
  ipc.mockResolvedValueOnce(flowFleet).mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
  const { rerender } = render(<FleetCoverage generation={6} />);
  const flows = await openFlowProvenance();
  fireEvent.click(flows.getByRole("button", { name: "Inspect flow evidence" }));
  expect(flows.getByRole("status")).toHaveTextContent("Reading flow evidence at the fleet cutoff");
  if (replacement === "refresh") {
    ipc.mockResolvedValueOnce({ ...flowFleet, cutoff_ms: flowFleet.cutoff_ms + 1 });
    fireEvent.click(screen.getByRole("button", { name: "Refresh fleet coverage" }));
    await screen.findByText("Inspect source provenance");
  } else {
    rerender(<FleetCoverage generation={7} />);
  }
  await act(async () => finish(twinReply()));
  expect(screen.queryByRole("region", { name: "Matched flow evidence" })).toBeNull();
});

it("keeps a newer peer selection when the previous flow reply arrives later", async () => {
  const secondEndpoint = { ...endpoint, endpoint_id: "080e8d5b-4a5f-4509-82af-8209220059de",
    flows: { ...endpoint.flows, latest: { ...flow, evidence_id: "7".repeat(64) } } };
  const secondTwin = twinReply(null);
  let finish!: (value: unknown) => void;
  ipc.mockResolvedValueOnce({ ...flowFleet, devices: [endpoint, secondEndpoint],
    coverage: { total_devices: 2, counters: { awaiting_observation: 2 }, flows: { monitoring: 2 } } })
    .mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }))
    .mockResolvedValueOnce({ ...secondTwin, endpoint_id: secondEndpoint.endpoint_id, observed: { ...secondTwin.observed,
      state: "unavailable", reason: "missing_recent_flow", complete: false, visible_ids: [], evidence: [], nodes: [], edges: [],
      causal_state: "unavailable", causal_reason: "missing_source" } });
  render(<FleetCoverage generation={6} />);
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  const disclosures = await screen.findAllByText("Inspect source provenance");
  disclosures.forEach((disclosure) => fireEvent.click(disclosure));
  const [first, second] = screen.getAllByRole("group", { name: "Flows provenance" }).map((group) => within(group));
  fireEvent.click(first.getByRole("button", { name: "Inspect flow evidence" }));
  fireEvent.click(second.getByRole("button", { name: "Inspect flow evidence" }));
  expect(await second.findByText("The exact flow evidence is unavailable at this cutoff.")).toBeVisible();
  await act(async () => finish(twinReply()));
  expect(first.queryByRole("region", { name: "Matched flow evidence" })).toBeNull();
  expect(second.getByRole("status")).toHaveTextContent("The exact flow evidence is unavailable at this cutoff.");
});
