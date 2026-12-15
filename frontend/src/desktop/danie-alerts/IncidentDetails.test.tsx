/**
 * [INPUT]: IncidentDetails, injected stored records and deferred incident reads.
 * [OUTPUT]: Checks saved fields, notification receipts, exact flow-window explanations and generation retirement.
 * [POS]: Exercises the incident detail view independently of transport, review actions and the fixture preview.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { IncidentDetails, type IncidentDetailsProps } from "./IncidentDetails";
import type { PeerTwinSnapshot } from "../danie-device/peerTwinClient";

afterEach(cleanup);

const stored = {
  incident_id: "123e4567-e89b-42d3-a456-426614174000",
  runtime_generation: 3,
  device_id: "endpoint-8",
  status: "open",
  calibration_claim: "lab_only",
  model_profile: "d_only_lab_fixture",
  policy_revision: "policy-3",
  evidence_ref: "record-17",
  notification_state: "pending",
  delivered: false,
};

function open(detail: unknown, navigation: Pick<IncidentDetailsProps,
  "opening" | "resolveEvidence" | "onOpenEvidence" | "readEvidence" | "readTwin"> = {}) {
  const readDetail = vi.fn().mockResolvedValue(detail);
  render(<IncidentDetails generation={3} incidentId={stored.incident_id} readDetail={readDetail} {...navigation} />);
  return readDetail;
}

it("orders only scoped inbox opening and explicit retained observation times", async () => {
  const readEvidence = vi.fn().mockResolvedValue({ start_ms: 2_000, end_ms: 5_000, available_at_ms: 8_000 });
  open(stored, { readEvidence, opening: { incident_id: stored.incident_id, device_id: stored.device_id,
    status: "open", calibration_claim: "lab_only", kind: "coverage_warning", reason: "gap",
    confirmed_attack: false, opened_at_ms: 6_000 } });

  const timeline = await screen.findByRole("list", { name: "Recorded evidence timeline" });
  expect(timeline).toHaveTextContent("Incident opened");
  expect(timeline.querySelectorAll("time")).toHaveLength(1);
  expect(readEvidence).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Read saved evidence" }));
  await screen.findByText("Committed evidence available");
  expect(Array.from(timeline.querySelectorAll("time"), (time) => time.dateTime))
    .toEqual([2_000, 5_000, 6_000, 8_000].map((time) => new Date(time).toISOString()));
  expect(readEvidence.mock.calls).toEqual([[3, stored.incident_id, stored.evidence_ref]]);
});

it("omits an inbox opening from a different endpoint even if the incident ID matches", async () => {
  open(stored, { opening: { incident_id: stored.incident_id, device_id: "another-endpoint", status: "open",
    calibration_claim: "lab_only", kind: "coverage_warning", reason: "gap", confirmed_attack: false, opened_at_ms: 6_000 } });
  expect(await screen.findByText(stored.device_id)).toBeVisible();
  expect(screen.queryByText("Incident opened")).toBeNull();
});

it("shows the saved incident and opens its resolved, snapshot-bound evidence selection", async () => {
  const selection = { kind: "asset", snapshot_id: "snapshot-1", asset_id: "asset-5" } as const;
  const resolveEvidence = vi.fn(() => selection);
  const onOpenEvidence = vi.fn();
  const readDetail = open(stored, { resolveEvidence, onOpenEvidence });
  expect(await screen.findByText("endpoint-8")).toBeVisible();
  expect(readDetail).toHaveBeenCalledWith(3, stored.incident_id);
  expect(screen.getByText("Saved incident").nextElementSibling).toHaveTextContent(stored.incident_id);
  expect(screen.getByText("Review status").nextElementSibling).toHaveTextContent("open");
  expect(screen.getByText("Laboratory only")).toBeVisible();
  expect(screen.getByText(stored.model_profile)).toBeVisible();
  expect(screen.getByText("policy-3")).toBeVisible();
  expect(resolveEvidence).toHaveBeenCalledWith(stored.evidence_ref);
  fireEvent.click(screen.getByRole("button", { name: "Open evidence record-17" }));
  expect(onOpenEvidence).toHaveBeenCalledWith(selection);
});

const twin: PeerTwinSnapshot = {
  cutoff_ms: 8_000, state: "unavailable", evidence: [], edges: [], checkpoint: null,
  snapshot_digest: "c".repeat(64), reason: "missing_source", complete: false,
  partial_count: 0, causal_state: "unavailable",
};

const firstFlow: PeerTwinSnapshot["evidence"][number] = {
  evidence_id: "d".repeat(64), coverage: "observed_partial", authorization_id: "223e4567-e89b-42d3-b456-426614174000",
  source_session_id: "323e4567-e89b-42d3-b456-426614174000", credential_revision: "e".repeat(64),
  policy_revision: "policy-3", runtime_generation: 2, writer_generation: 1, interval_start_ms: 0, interval_end_ms: 5_000,
  available_at_ms: 7_000, observed_latest_end_ms: 5_000,
  clock: { basis: "broker_admission", lower_ms: null, upper_ms: null, committed_at_ms: null },
};

const secondFlow: PeerTwinSnapshot["evidence"][number] = {
  ...firstFlow, evidence_id: "f".repeat(64), coverage: "observed_complete", interval_start_ms: 5_000, interval_end_ms: 10_000,
  available_at_ms: 12_000, observed_latest_end_ms: 10_020,
  clock: { basis: "certified", lower_ms: -20, upper_ms: 20, committed_at_ms: 11_500 },
};

const twinWithFlow: PeerTwinSnapshot = {
  ...twin, cutoff_ms: 13_000, state: "partial", evidence: [secondFlow, firstFlow],
  edges: [{
    source: { kind: "enrolled_endpoint", stable_id: stored.device_id },
    target: { kind: "unknown_remote", stable_id: "b".repeat(64) },
    observation_id: "a".repeat(64), evidence_id: firstFlow.evidence_id,
    observation_end: firstFlow.observed_latest_end_ms, available_at: firstFlow.available_at_ms,
  }],
  reason: "bounded_or_incomplete_capture", partial_count: 1, causal_state: "truncated",
};

const retainedCounter = { start_ms: 1_000, end_ms: 3_000, available_at_ms: twinWithFlow.cutoff_ms };

it("reads flow only after retained incident evidence resolves, at that evidence's availability cutoff", async () => {
  const readEvidence = vi.fn().mockResolvedValue({ start_ms: 1_000, end_ms: 3_000, available_at_ms: twin.cutoff_ms });
  const readTwin = vi.fn().mockResolvedValue(twin);
  open(stored, { readEvidence, readTwin });
  expect(screen.queryByRole("button", { name: "Read flow context" })).not.toBeInTheDocument();
  fireEvent.click(await screen.findByRole("button", { name: "Read saved evidence" }));
  fireEvent.click(await screen.findByText("Explain incident evidence"));
  expect(await screen.findByLabelText("Local evidence report")).toHaveTextContent("Complete interface counter interval");
  expect(screen.getByLabelText("Local evidence report")).toHaveTextContent("1970-01-01T00:00:08.000Z");
  expect(readTwin).not.toHaveBeenCalled();
  fireEvent.click(await screen.findByRole("button", { name: "Read flow context" }));
  expect(readEvidence).toHaveBeenCalledWith(3, stored.incident_id, stored.evidence_ref);
  expect(readTwin).toHaveBeenCalledWith(3, stored.device_id, twin.cutoff_ms, null);
  expect(await screen.findByText("No eligible endpoint flow at this cutoff")).toBeVisible();
  expect(screen.getByText("Flow activity is unknown at this cutoff.")).toBeVisible();
  expect(screen.queryByRole("combobox", { name: "Flow window to explain" })).not.toBeInTheDocument();
  expect(screen.queryByText("Stored topology")).not.toBeInTheDocument();
});

it("explains only the selected exact retained flow window alongside the incident counter at its availability cutoff", async () => {
  const readEvidence = vi.fn().mockResolvedValue(retainedCounter);
  const readTwin = vi.fn().mockResolvedValue(twinWithFlow);
  open(stored, { readEvidence, readTwin });
  fireEvent.click(await screen.findByRole("button", { name: "Read saved evidence" }));
  fireEvent.click(await screen.findByRole("button", { name: "Read flow context" }));
  const windows = await screen.findByRole("combobox", { name: "Flow window to explain" });
  expect(screen.queryByText("Explain selected flow with incident evidence")).not.toBeInTheDocument();
  fireEvent.change(windows, { target: { value: firstFlow.evidence_id } });
  fireEvent.click(screen.getByText("Explain selected flow with incident evidence"));
  const report = await screen.findByLabelText("Local evidence report");
  expect(report).toHaveTextContent(`Incident record${stored.incident_id}`);
  expect(report).toHaveTextContent(`Saved counter reference${stored.evidence_ref}`);
  expect(report).toHaveTextContent("Evidence available (UTC)1970-01-01T00:00:13.000Z");
  expect(report).toHaveTextContent(`Twin snapshot digest${twinWithFlow.snapshot_digest}`);
  expect(report).toHaveTextContent(`Flow evidence ID${firstFlow.evidence_id}`);
  expect(report).not.toHaveTextContent(secondFlow.evidence_id);
  expect(report).toHaveTextContent("Flow available (UTC)1970-01-01T00:00:07.000Z");
  expect(report).toHaveTextContent("Broker admission time · endpoint clock uncertainty unavailable");
  expect(report).toHaveTextContent("Selected flow coveragePartial window");
  expect(report).toHaveTextContent("Cutoff flow coveragePartial cutoff coverage");
  expect(report).toHaveTextContent("Directional links returned for this window1");
  expect(screen.getByText(/incident trigger, correlation and cause remain unverified/)).toBeVisible();
  expect(screen.getByText(/cutoff snapshot reached its evidence limit/)).toBeVisible();

  fireEvent.change(windows, { target: { value: secondFlow.evidence_id } });
  expect(report).toHaveTextContent(`Flow evidence ID${secondFlow.evidence_id}`);
  expect(report).not.toHaveTextContent(firstFlow.evidence_id);
  expect(report).toHaveTextContent("Certified offset [-20, 20] ms");
  expect(report).toHaveTextContent("Selected flow coverageComplete window");
  expect(report).toHaveTextContent("Directional links returned for this windowNone returned");
  expect(screen.getByText(/communication activity unknown/)).toBeVisible();
  expect(readTwin.mock.calls).toEqual([[3, stored.device_id, retainedCounter.available_at_ms, null]]);
  expect(readEvidence.mock.calls).toEqual([[3, stored.incident_id, stored.evidence_ref]]);
});

it("clears the selected window on refresh and retires a pending flow reply on generation replacement", async () => {
  let finish!: (reply: PeerTwinSnapshot) => void;
  const oldReply = new Promise<PeerTwinSnapshot>(resolve => { finish = resolve; });
  const readTwin = vi.fn().mockResolvedValueOnce(twinWithFlow).mockReturnValueOnce(oldReply);
  const props: IncidentDetailsProps = {
    generation: 3, incidentId: stored.incident_id,
    readDetail: vi.fn().mockResolvedValueOnce(stored).mockResolvedValueOnce({ ...stored, runtime_generation: 4 }),
    readEvidence: vi.fn().mockResolvedValue(retainedCounter), readTwin,
  };
  const { rerender } = render(<IncidentDetails {...props} />);
  fireEvent.click(await screen.findByRole("button", { name: "Read saved evidence" }));
  fireEvent.click(await screen.findByRole("button", { name: "Read flow context" }));
  const windows = await screen.findByRole("combobox", { name: "Flow window to explain" });
  expect(windows).toHaveValue("");
  fireEvent.change(windows, { target: { value: firstFlow.evidence_id } });
  expect(screen.getByText("Explain selected flow with incident evidence")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Read flow context" }));
  expect(screen.queryByText("Explain selected flow with incident evidence")).not.toBeInTheDocument();

  rerender(<IncidentDetails {...props} generation={4} />);
  fireEvent.click(await screen.findByRole("button", { name: "Read saved evidence" }));
  expect(await screen.findByRole("button", { name: "Read flow context" })).toBeEnabled();
  await act(async () => { finish(twinWithFlow); });
  expect(screen.queryByRole("combobox", { name: "Flow window to explain" })).not.toBeInTheDocument();
  expect(screen.queryByText("Explain selected flow with incident evidence")).not.toBeInTheDocument();
});

it("explains when the saved reference resolves to no retained observation", async () => {
  open(stored, { readEvidence: vi.fn().mockResolvedValue(null) });
  fireEvent.click(await screen.findByRole("button", { name: "Read saved evidence" }));
  fireEvent.click(await screen.findByText("Explain incident evidence"));
  expect(await screen.findByText(/No retained counter observation was resolved/)).toBeVisible();
  expect(screen.getByLabelText("Local evidence report")).not.toHaveTextContent("Measured interval");
});

it("rejects a flow reply with a cutoff different from the saved evidence", async () => {
  const readEvidence = vi.fn().mockResolvedValue({ start_ms: 1_000, end_ms: 3_000, available_at_ms: twin.cutoff_ms });
  open(stored, { readEvidence, readTwin: vi.fn().mockResolvedValue({ ...twin, cutoff_ms: twin.cutoff_ms + 1 }) });
  fireEvent.click(await screen.findByRole("button", { name: "Read saved evidence" }));
  fireEvent.click(await screen.findByRole("button", { name: "Read flow context" }));
  expect(await screen.findByText("Flow context for this incident is unavailable.")).toBeVisible();
});

it.each([
  ["delivered", true, "Delivery confirmed"],
  ["pending", false, "Queued"],
  ["attempted", false, "Attempted · delivery unconfirmed"],
  ["denied", false, "Inbox only · permission denied"],
  ["unavailable", false, "Inbox only · native notifications unavailable"],
  ["suppressed", false, "Inbox only · notification suppressed"],
  ["unknown", false, "Delivery unknown"],
  [null, false, "No outbox record"],
  ["delivered", false, "Delivery unknown"],
  ["pending", true, "Delivery unknown"],
  ["delivered", "true", "Delivery unknown"],
] as const)("renders the recorded notification state %s with receipt flag %s", async (state, delivered, outcome) => {
  open({ ...stored, notification_state: state, delivered });
  expect(await screen.findByText(outcome)).toBeVisible();
});

it("omits missing record fields and ignores fields outside the persisted detail contract", async () => {
  open({
    ...stored, device_id: null, model_profile: false, policy_revision: 9, evidence_ref: "",
    observed_at_ms: 0, decided_at_ms: 1200, severity: "critical", evidence_refs: ["other-record"],
    explanation: { classification: "confirmed_incident", coverage: "complete", top_contributions: [["tx_bytes", 1]] },
  });
  expect(await screen.findByText("Laboratory only")).toBeVisible();
  for (const field of ["Affected endpoint", "Decision time", "Observation time", "Classification", "Coverage",
    "Severity", "Feature contributions", "Model profile", "Policy revision", "First evidence reference", "other-record"]) {
    expect(screen.queryByText(field)).toBeNull();
  }
  expect(screen.queryByText(/confirmed[_ ]incident|verified threat|critical|tx_bytes/i)).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
});

it("keeps an unresolved public evidence reference readable without an action", async () => {
  open({ ...stored, calibration_claim: "not_claimed" }, { resolveEvidence: () => null, onOpenEvidence: vi.fn() });
  expect(await screen.findByText(stored.evidence_ref)).toBeVisible();
  expect(screen.getByText("No calibration claimed")).toBeVisible();
  expect(screen.queryByRole("button")).toBeNull();
});

it.each([null, [], { ...stored, incident_id: "different" }, { ...stored, runtime_generation: 2 }])(
  "rejects unreadable detail or a response for a different scope", async reply => {
    open(reply);
    expect(await screen.findByRole("alert")).toHaveTextContent("Details for this incident are unavailable.");
    expect(screen.queryByText(stored.device_id)).toBeNull();
  },
);

it("clears the previous record and its evidence action while the next selection loads", async () => {
  let fail!: (error: Error) => void;
  const next = new Promise<unknown>((_, reject) => { fail = reject; });
  const readDetail = vi.fn().mockResolvedValueOnce(stored).mockReturnValueOnce(next);
  const props: IncidentDetailsProps = {
    generation: 3, incidentId: stored.incident_id, readDetail,
    resolveEvidence: () => ({ kind: "asset", snapshot_id: "snapshot-1", asset_id: "asset-5" }),
    onOpenEvidence: vi.fn(),
  };
  const { rerender } = render(<IncidentDetails {...props} />);
  expect(await screen.findByRole("button", { name: "Open evidence record-17" })).toBeVisible();
  rerender(<IncidentDetails {...props} incidentId="incident-2" />);
  expect(screen.getByRole("status")).toHaveTextContent("Loading");
  expect(screen.queryByText(stored.device_id)).toBeNull();
  expect(screen.queryByRole("button")).toBeNull();
  await act(async () => { fail(new Error("missing_incident")); });
  expect(screen.getByRole("alert")).toHaveTextContent("Details for this incident are unavailable.");
});

it.each([[3, "incident-2"], [4, stored.incident_id]] as const)(
  "drops a late reply after selection changes to generation %s, incident %s", async (generation, incidentId) => {
    let finish!: (value: unknown) => void;
    const first = new Promise<unknown>(resolve => { finish = resolve; });
    const readDetail = vi.fn().mockReturnValueOnce(first).mockResolvedValueOnce({
      ...stored, runtime_generation: generation, incident_id: incidentId, device_id: "new endpoint",
    });
    const { rerender } = render(<IncidentDetails generation={3} incidentId={stored.incident_id} readDetail={readDetail} />);
    expect(screen.getByRole("status")).toHaveTextContent("Loading");
    rerender(<IncidentDetails generation={generation} incidentId={incidentId} readDetail={readDetail} />);
    expect(readDetail).toHaveBeenLastCalledWith(generation, incidentId);
    expect(await screen.findByText("new endpoint")).toBeVisible();
    await act(async () => { finish(stored); });
    expect(screen.queryByText(stored.device_id)).toBeNull();
    expect(screen.getByText("new endpoint")).toBeVisible();
  },
);
