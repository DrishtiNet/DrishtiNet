/**
 * [INPUT]: Exercises SecurityOverview with deferred public peer, monitor and diagnostics reads.
 * [OUTPUT]: Checks scoped counts, explicit coverage reads, source-specific retries, navigation and generation replacement.
 * [POS]: Covers overview behavior independently of native pairing, monitoring and the workspace router.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { readPredictionStatus, readWorkspaceDiagnostics } from "./desktopClient";
import { listIncidents } from "./danie-alerts/incidentClient";
import { readFleetCoverage, type FleetSnapshot } from "./danie-device/FleetCoverage";
import { readFlowStatus } from "./flowClient";
import { readCommittedHistory, readMonitorStatus, type MonitorStatus } from "./monitorClient";
import { SecurityOverview, type SecurityOverviewProps } from "./SecurityOverview";
import type { WorkspaceDiagnostics } from "./WorkspaceDiagnosticsPanel";

vi.mock("./desktopClient", () => ({ readPredictionStatus: vi.fn(), readWorkspaceDiagnostics: vi.fn() }));
vi.mock("./danie-alerts/incidentClient", () => ({ listIncidents: vi.fn() }));
vi.mock("./danie-device/FleetCoverage", () => ({ readFleetCoverage: vi.fn() }));
vi.mock("./flowClient", () => ({ readFlowStatus: vi.fn() }));
vi.mock("./monitorClient", () => ({ readMonitorStatus: vi.fn(), readCommittedHistory: vi.fn() }));

const time = Date.UTC(2026, 5, 1);
const idle: MonitorStatus = {
  phase: "idle", source_issue: null, interface_id: null, telemetry_ready: true,
  coverage_gap: null, recovered_interruption: false, last_sample_at_ms: null, totals: null,
};
const workspace: WorkspaceDiagnostics = {
  profile: "desktop-release", egress: "offline", schema_version: 1, database_bytes: 100,
  workspace_limit_bytes: 200, retention_days: 7, last_committed_interval_at_ms: null, latest_session_status: null,
};

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(readPredictionStatus).mockResolvedValue({ activeProfile: "D", runtimeProfile: "d_only_lab_fixture",
    graphMode: "temporal_only", graphActive: false, laboratory: true, checkpointLoaded: false });
  vi.mocked(listIncidents).mockResolvedValue({ runtime_generation: 1, incidents: [], has_more: false });
  vi.mocked(readCommittedHistory).mockResolvedValue({ source: "interface_counters", windows: [], next_cursor: null });
  vi.mocked(readMonitorStatus).mockResolvedValue(idle);
  vi.mocked(readWorkspaceDiagnostics).mockResolvedValue(workspace);
});

function props() {
  return {
    generation: 1,
    readPeers: vi.fn<SecurityOverviewProps["readPeers"]>().mockResolvedValue([]),
    onOpenDevices: vi.fn(), onOpenMonitoring: vi.fn(), onOpenEvidence: vi.fn(), onOpenIncidents: vi.fn(),
  };
}

function deferred<T>() {
  let resolve!: (data: T) => void;
  const promise = new Promise<T>((settle) => { resolve = settle; });
  return { promise, resolve };
}

function valueFor(label: string) {
  return screen.getByText(label, { selector: "dt" }).nextElementSibling;
}

it("offers Add device after a successful empty read and opens the persisted incident inbox", async () => {
  const inputs = props();
  render(<SecurityOverview {...inputs} />);
  fireEvent.click(await screen.findByRole("button", { name: "Add device" }));
  fireEvent.click(screen.getByRole("button", { name: "Open monitoring" }));
  fireEvent.click(screen.getByRole("button", { name: "Open evidence" }));
  expect(inputs.onOpenDevices).toHaveBeenCalledOnce();
  expect(inputs.onOpenMonitoring).toHaveBeenCalledOnce();
  expect(inputs.onOpenEvidence).toHaveBeenCalledOnce();
  expect(inputs.readPeers).toHaveBeenCalledWith(inputs.generation);
  expect(valueFor("Enrolled records")).toHaveTextContent(/^0$/);
  expect(valueFor("Revoked records")).toHaveTextContent(/^0$/);
  expect(screen.getByText("No committed interval recorded.")).toBeVisible();
  expect(valueFor("Open behavioural anomalies")).toHaveTextContent(/^0$/);
  expect(valueFor("Open coverage warnings")).toHaveTextContent(/^0$/);
  fireEvent.click(screen.getByRole("button", { name: "Open incident inbox" }));
  expect(inputs.onOpenIncidents).toHaveBeenCalledOnce();
  expect(screen.queryByText(/unread/i)).toBeNull();
  expect(screen.getByRole("region", { name: "Recent activity" }).querySelector("time")).toBeNull();
});

it("keeps incident counts unknown on read failure and counts only open records on retry", async () => {
  const summary = { incident_id: "10000000-0000-5000-a000-000000000001", device_id: "10000000-0000-4000-a000-000000000002",
    kind: "security_anomaly", reason: "lab_k_of_n", status: "open", calibration_claim: "lab_only",
    confirmed_attack: false, opened_at_ms: time } as const;
  vi.mocked(listIncidents).mockRejectedValueOnce(new Error("unavailable")).mockResolvedValueOnce({
    runtime_generation: 1, has_more: true, incidents: [summary, ...Array.from({ length: 49 }, (_, i) => ({
      ...summary, incident_id: `10000000-0000-5000-a000-${String(i + 2).padStart(12, "0")}`, status: "resolved" as const,
    }))],
  });
  render(<SecurityOverview {...props()} />);
  fireEvent.click(await screen.findByRole("button", { name: "Retry incidents" }));
  await screen.findByText("Counts cover the 50 returned incident records.");
  expect(valueFor("Open behavioural anomalies")).toHaveTextContent(/^1\+$/);
  expect(valueFor("Open coverage warnings")).toHaveTextContent(/^0\+$/);
  expect(valueFor("Latest incident opened in returned records")?.querySelector("time")).toHaveAttribute("datetime", new Date(time).toISOString());
  expect(valueFor("Served DANIE profile")).toHaveTextContent("D · d_only_lab_fixture · Laboratory");
  expect(readPredictionStatus).toHaveBeenCalledWith(1);
});

it("separates exact registry counts, local session state and timestamped facts", async () => {
  const inputs = props();
  inputs.readPeers.mockResolvedValue([
    { enrolled_at_ms: time, revoked_at_ms: null }, { enrolled_at_ms: time - 4000, revoked_at_ms: time - 2000 },
    { enrolled_at_ms: time - 3000, revoked_at_ms: null },
  ]);
  vi.mocked(readMonitorStatus).mockResolvedValue({
    ...idle, phase: "running", interface_id: "en0", last_sample_at_ms: time + 2000, recovered_interruption: true,
  });
  vi.mocked(readWorkspaceDiagnostics).mockResolvedValue({
    ...workspace, last_committed_interval_at_ms: time + 1000, latest_session_status: "interrupted",
  });
  render(<SecurityOverview {...inputs} />);
  fireEvent.click(await screen.findByRole("button", { name: "View devices" }));
  expect(inputs.onOpenDevices).toHaveBeenCalledOnce();
  expect(valueFor("Enrolled records")).toHaveTextContent(/^2$/);
  expect(valueFor("Revoked records")).toHaveTextContent(/^1$/);
  expect(screen.queryByText(/counts cover/i)).toBeNull();
  expect(valueFor("Local session")).toHaveTextContent(/^Running$/);
  expect(valueFor("Interface")).toHaveTextContent(/^en0$/);
  expect(valueFor("Last recorded session")).toHaveTextContent(/^Interrupted$/);
  expect(screen.getByText(/peer reachability is unknown.+separate consent/i)).toBeVisible();
  expect(screen.getByText("Previous session interrupted")).toBeVisible();
  const facts = screen.getByRole("region", { name: "Recent activity" }).querySelectorAll("time");
  expect(Array.from(facts, (fact) => fact.dateTime)).toEqual(
    [time + 2000, time + 1000, time, time - 2000].map((ms) => new Date(ms).toISOString()),
  );
});

it("scopes enrollment and revocation counts to the returned page at the 256-record cap", async () => {
  const inputs = props();
  inputs.readPeers.mockResolvedValue(Array.from({ length: 256 }, (_, i) => ({ revoked_at_ms: i < 11 ? time : null })));
  render(<SecurityOverview {...inputs} />);
  expect(await screen.findByText("Counts cover the 256 returned registry records.")).toBeVisible();
  expect(valueFor("Enrolled records")).toHaveTextContent(/^245$/);
  expect(valueFor("Revoked records")).toHaveTextContent(/^11$/);
});

it("retries an unavailable registry without offering onboarding or rereading local sources", async () => {
  const inputs = props();
  inputs.readPeers.mockRejectedValueOnce(new Error("registry unavailable"));
  render(<SecurityOverview {...inputs} />);
  const retry = await screen.findByRole("button", { name: "Retry device registry" });
  expect(screen.queryByRole("button", { name: "Add device" })).toBeNull();
  expect(screen.queryByText("Enrolled records")).toBeNull();
  expect(valueFor("Local session")).toHaveTextContent(/^Off$/);
  expect(valueFor("Engine egress")).toHaveTextContent(/^Offline$/);
  fireEvent.click(retry);
  expect(await screen.findByRole("button", { name: "Add device" })).toBeVisible();
  expect(readMonitorStatus).toHaveBeenCalledOnce();
  expect(readWorkspaceDiagnostics).toHaveBeenCalledOnce();
});

it("keeps device records and committed evidence when monitoring status fails", async () => {
  const inputs = props();
  inputs.readPeers.mockResolvedValue([{ revoked_at_ms: time }]);
  vi.mocked(readMonitorStatus).mockRejectedValueOnce(new Error("monitor unavailable"));
  vi.mocked(readWorkspaceDiagnostics).mockResolvedValue({ ...workspace, last_committed_interval_at_ms: time });
  render(<SecurityOverview {...inputs} />);
  const retry = await screen.findByRole("button", { name: "Retry monitoring status" });
  expect(screen.queryByRole("button", { name: "Add device" })).toBeNull();
  expect(valueFor("Revoked records")).toHaveTextContent(/^1$/);
  expect(valueFor("Last committed interval")?.querySelector("time")).toHaveAttribute("datetime", new Date(time).toISOString());
  fireEvent.click(retry);
  expect(await screen.findByText("Off")).toBeVisible();
  expect(inputs.readPeers).toHaveBeenCalledOnce();
  expect(readWorkspaceDiagnostics).toHaveBeenCalledOnce();
});

it("keeps monitor and device reads when workspace diagnostics fail", async () => {
  const inputs = props();
  vi.mocked(readWorkspaceDiagnostics).mockRejectedValueOnce(new Error("diagnostics unavailable"));
  render(<SecurityOverview {...inputs} />);
  const retry = await screen.findByRole("button", { name: "Retry workspace diagnostics" });
  expect(screen.getByRole("button", { name: "Add device" })).toBeVisible();
  expect(valueFor("Local session")).toHaveTextContent(/^Off$/);
  expect(screen.queryByText("No committed interval recorded.")).toBeNull();
  fireEvent.click(retry);
  expect(await screen.findByText("No committed interval recorded.")).toBeVisible();
  expect(inputs.readPeers).toHaveBeenCalledOnce();
  expect(readMonitorStatus).toHaveBeenCalledOnce();
});

it("retires displayed facts and ignores pending reads when the engine generation changes", async () => {
  const inputs = props();
  const oldMonitor = deferred<MonitorStatus>();
  const oldDiagnostics = deferred<WorkspaceDiagnostics>();
  const oldPeers = deferred<Awaited<ReturnType<SecurityOverviewProps["readPeers"]>>>();
  inputs.readPeers.mockResolvedValueOnce([{ revoked_at_ms: time }]).mockReturnValueOnce(oldPeers.promise);
  vi.mocked(readMonitorStatus).mockReturnValueOnce(oldMonitor.promise);
  vi.mocked(readWorkspaceDiagnostics).mockReturnValueOnce(oldDiagnostics.promise);
  const view = render(<SecurityOverview {...inputs} />);
  expect(await screen.findByText("Latest revocation in returned records")).toBeVisible();

  view.rerender(<SecurityOverview {...inputs} generation={2} />);
  expect(screen.queryByText("Latest revocation in returned records")).toBeNull();
  expect(await screen.findByText("No committed interval recorded.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Add device" })).toBeNull();
  view.rerender(<SecurityOverview {...inputs} generation={3} />);
  expect(await screen.findByRole("button", { name: "Add device" })).toBeVisible();
  await act(async () => {
    oldMonitor.resolve({ ...idle, phase: "running", interface_id: "old-interface" });
    oldDiagnostics.resolve({ ...workspace, last_committed_interval_at_ms: time });
    oldPeers.resolve([{ revoked_at_ms: time }]);
  });
  expect(inputs.readPeers.mock.calls.map(([generation]) => generation)).toEqual([1, 2, 3]);
  expect(valueFor("Local engine")).toHaveTextContent(/generation 3/);
  expect(valueFor("Local session")).toHaveTextContent(/^Off$/);
  expect(valueFor("Revoked records")).toHaveTextContent(/^0$/);
  expect(within(screen.getByRole("region", { name: "Recent activity" })).queryByRole("time")).toBeNull();
});

it("charts only the bounded committed windows read for this overview", async () => {
  vi.mocked(readCommittedHistory).mockResolvedValue({ source: "interface_counters", next_cursor: null, windows: [{
    session_id: "00000000-0000-4000-8000-000000000001", seq: "3", observed_at_ms: time,
    rx_bytes: "100", tx_bytes: "0", rx_packets: "2", tx_packets: "0", session_status: "paused",
  }] });
  render(<SecurityOverview {...props()} />);
  const chart = await screen.findByRole("region", { name: "Recent network activity" });
  expect(within(chart).getByRole("img", { name: "Received (RX) bytes by observation end, 1 recorded intervals" })).toBeVisible();
  expect(readCommittedHistory).toHaveBeenCalledWith(12);
});

it("reads local flow and Fleet coverage on request and distinguishes observations from active transport", async () => {
  const enrolled = {
    endpoint_id: "10000000-0000-4000-a000-000000000001", credential_revision: "a".repeat(64),
    enrolled_at_ms: time - 3000, revoked_at_ms: null,
  };
  const absentSource = { state: "enrolled", authorization_id: null, lease_expires_at_ms: null, latest: null } as const;
  const observedCounter = {
    state: "monitoring", authorization_id: "10000000-0000-4000-a000-000000000002", lease_expires_at_ms: time + 1000,
    latest: {
      evidence_id: "b".repeat(64), source_session_id: "10000000-0000-4000-a000-000000000003", policy_revision: "v1",
      sequence: "1", start_ms: time - 1000, end_ms: time - 1, available_at_ms: time, coverage: "observed_complete",
    },
  } as const;
  vi.mocked(readFleetCoverage).mockResolvedValue({
    schema: "danie-fleet-coverage-v1", runtime_generation: 1, writer_generation: 1, cutoff_ms: time,
    coverage: { total_devices: 1, counters: { monitoring: 1 }, flows: { enrolled: 1 } },
    devices: [{ ...enrolled, counters: observedCounter, flows: absentSource }],
  });
  vi.mocked(readFlowStatus).mockResolvedValue({
    phase: "active", window: { start_ms: time - 1000, end_ms: time, coverage: "partial", flows: [] },
    saving_history: true, delivery_gap: true,
  });
  render(<SecurityOverview {...props()} />);

  expect(readFleetCoverage).not.toHaveBeenCalled();
  expect(readFlowStatus).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Read source coverage" }));
  await screen.findByRole("button", { name: "Refresh source coverage" });
  expect(await screen.findByText("Storage interrupted")).toBeVisible();
  expect(valueFor("Peers reporting active transport")).toHaveTextContent(/^Unavailable$/);
  expect(valueFor("Fleet counter observations")).toHaveTextContent(/^1 complete · 0 partial$/);
  expect(valueFor("Fleet flow observations")).toHaveTextContent(/^0 complete · 0 partial$/);
  expect(valueFor("Latest flow window")).toHaveTextContent(/^Partial$/);
  expect(vi.mocked(readFleetCoverage).mock.calls).toEqual([[1]]);
  expect(vi.mocked(readFlowStatus).mock.calls).toEqual([[1]]);
});

it("retires a pending coverage snapshot without automatically reading a replacement workspace", async () => {
  const oldFleet = deferred<FleetSnapshot>();
  vi.mocked(readFleetCoverage).mockReturnValueOnce(oldFleet.promise);
  vi.mocked(readFlowStatus).mockResolvedValue({ phase: "idle" });
  const inputs = props();
  const view = render(<SecurityOverview {...inputs} />);
  fireEvent.click(screen.getByRole("button", { name: "Read source coverage" }));
  expect(await screen.findByText("Reading fleet coverage…")).toBeVisible();
  view.rerender(<SecurityOverview {...inputs} generation={2} />);
  await act(async () => oldFleet.resolve({
    schema: "danie-fleet-coverage-v1", runtime_generation: 1, writer_generation: 1, cutoff_ms: time,
    coverage: { total_devices: 0, counters: {}, flows: {} }, devices: [],
  }));
  expect(screen.getByRole("button", { name: "Read source coverage" })).toBeEnabled();
  expect(screen.queryByText("Fleet counter observations")).toBeNull();
  expect(vi.mocked(readFleetCoverage).mock.calls).toEqual([[1]]);
  expect(vi.mocked(readFlowStatus).mock.calls).toEqual([[1]]);
});

it("labels cached registry data stale on refresh and retires the stale onboarding shortcut", async () => {
  const inputs = props();
  inputs.readPeers.mockResolvedValueOnce([]).mockRejectedValueOnce(new Error("unavailable"));
  render(<SecurityOverview {...inputs} />);
  await screen.findByRole("button", { name: "Add device" });
  fireEvent.click(screen.getByRole("button", { name: "Refresh overview" }));
  expect(await screen.findByText("Showing last-known data for devices.")).toBeVisible();
  expect(screen.getByRole("button", { name: "View devices" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "Add device" })).toBeNull();
});
