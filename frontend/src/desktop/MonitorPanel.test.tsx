/**
 * [INPUT]: Uses MonitorPanel, MonitorHistory, native response fixtures, and Testing Library.
 * [OUTPUT]: Checks cancelled or denied approval, command failure, first samples, epoch retirement, malformed readings, gaps and saved observations.
 * [POS]: Exercises the desktop monitor and history with local fixtures.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MonitorHistory, type MonitorHistoryProps } from "./MonitorHistory";
import { MonitorPanel } from "./MonitorPanel";
import { readMonitorCapabilities, readMonitorStatus, type MonitorCapabilities, type MonitorNeighbors, type MonitorStatus } from "./monitorClient";

vi.mock("@tauri-apps/api/core", () => ({ isTauri: () => true, invoke: vi.fn() }));

afterEach(() => {
  vi.mocked(invoke).mockReset();
  vi.restoreAllMocks();
});

const selectedInterface = { id: "fixture-loopback", label: "Fixture internal adapter", loopback: true };
const supported: MonitorCapabilities = {
  supported: true,
  mode: "interface_counters",
  interfaces: [
    { id: "fixture-adapter", label: "Fixture adapter", loopback: false },
    selectedInterface,
  ],
};
const idle: MonitorStatus = {
  phase: "idle", source_issue: null, interface_id: null, last_sample_at_ms: null, totals: null,
  telemetry_ready: true, coverage_gap: null, recovered_interruption: false,
};
const running: MonitorStatus = {
  ...idle,
  phase: "running",
  interface_id: selectedInterface.id,
  last_sample_at_ms: Date.UTC(2026, 0, 1),
  totals: { rx_bytes: 128, tx_bytes: 64, rx_packets: 4, tx_packets: 2 },
};

type HistoryPage = Awaited<ReturnType<MonitorHistoryProps["fetchPage"]>>;
const savedZero: HistoryPage["windows"][number] = {
  session_id: "d0d895d4-103d-4ab2-98ac-919741115c0f",
  seq: "2",
  observed_at_ms: Date.UTC(2026, 0, 1),
  rx_bytes: "0", tx_bytes: "0", rx_packets: "0", tx_packets: "0",
  session_status: "interrupted",
};

function mockMonitor(startStatus = running, capabilities = supported) {
  let status: MonitorStatus = capabilities.supported ? idle : { ...idle, phase: "unsupported" };
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "monitor_capabilities":
        return capabilities;
      case "monitor_status":
        return status;
      case "monitor_start":
        status = startStatus;
        return;
      case "monitor_pause":
        status = { ...status, phase: "paused" };
        return;
      case "monitor_revoke":
        status = idle;
        return;
      default:
        throw new Error(`Unexpected native command ${command}`);
    }
  });
}

it("waits for explicit start, then pauses and revokes the selected session", async () => {
  mockMonitor();
  render(<MonitorPanel generation={1} />);

  const selector = await screen.findByRole("combobox", { name: "Network interface" });
  const start = screen.getByRole("button", { name: "Start monitoring" });
  expect(screen.getByRole("status")).toHaveTextContent("Monitoring is off.");
  expect(start).toBeDisabled();
  expect(invoke).toHaveBeenCalledWith("monitor_capabilities");
  expect(invoke).toHaveBeenCalledWith("monitor_status");
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();

  const option = within(selector).getByRole("option", { name: "Fixture internal adapter (loopback)" });
  fireEvent.change(selector, { target: { value: (option as HTMLOptionElement).value } });
  expect(start).toBeEnabled();
  expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).not.toContain("monitor_start");

  fireEvent.click(start);
  const totals = await screen.findByRole("table", { name: "Session totals" });
  expect(invoke).toHaveBeenCalledWith("monitor_start", { interfaceId: selectedInterface.id });
  expect(screen.getByRole("status")).toHaveTextContent("Monitoring is running.");
  expect(screen.getByText(selectedInterface.label)).toBeVisible();
  expect(screen.getByText(/^Approved interface/)).toHaveTextContent(selectedInterface.id);
  expect(screen.getByText(/This approval covers byte and packet counters only/)).toBeVisible();
  expect(screen.getByText(/^Latest counter observation/).querySelector("time"))
    .toHaveAttribute("datetime", "2026-01-01T00:00:00.000Z");
  const received = within(totals).getByRole("row", { name: /^Received\b/ });
  const sent = within(totals).getByRole("row", { name: /^Sent\b/ });
  expect(within(received).getAllByRole("cell").map((cell) => cell.textContent)).toEqual(["128", "4"]);
  expect(within(sent).getAllByRole("cell").map((cell) => cell.textContent)).toEqual(["64", "2"]);

  fireEvent.click(screen.getByRole("button", { name: "Pause monitoring" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Monitoring is paused."));
  expect(invoke).toHaveBeenCalledWith("monitor_pause");
  expect(screen.getByRole("table", { name: "Session totals" })).toBeVisible();
  expect(screen.getByText(/^Latest observation before pausing/).querySelector("time"))
    .toHaveAttribute("datetime", "2026-01-01T00:00:00.000Z");

  fireEvent.click(screen.getByRole("button", { name: "Revoke consent" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Monitoring consent was revoked."));
  expect(invoke).toHaveBeenCalledWith("monitor_revoke");
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
  expect(screen.queryByText(/^Approved interface/)).not.toBeInTheDocument();
});

it("reports the native phase shared by cancelled and denied counter approvals", async () => {
  mockMonitor({ ...idle, phase: "denied" });
  render(<MonitorPanel generation={1} />);

  const selector = await screen.findByRole("combobox", { name: "Network interface" });
  fireEvent.change(selector, { target: { value: selectedInterface.id } });
  fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));

  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Counter approval was cancelled or denied. Monitoring is off."));
  expect(invoke).toHaveBeenCalledWith("monitor_start", { interfaceId: selectedInterface.id });
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Pause monitoring" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Read cached neighbors" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Start live flows" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Load saved flow history" })).toBeEnabled();
});

it("keeps the reported phase after a failed native request", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return idle;
    if (command === "monitor_start") throw new Error("Another native dialog is active");
    throw new Error("Unexpected command");
  });
  render(<MonitorPanel generation={2} />);
  fireEvent.change(await screen.findByRole("combobox", { name: "Network interface" }), { target: { value: selectedInterface.id } });
  fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The monitoring action could not be confirmed.");
  expect(screen.getByText("Monitoring is off.")).toBeVisible();
  expect(screen.queryByText(/cancelled or denied/)).not.toBeInTheDocument();
});

it("keeps interface selection and pending native approval separate from a confirmed session", async () => {
  let finish!: () => void;
  const dialog = new Promise<void>((resolve) => { finish = resolve; });
  let status = idle;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return status;
    if (command === "monitor_start") {
      await dialog;
      status = { ...running, last_sample_at_ms: null };
      return;
    }
    throw new Error("Unexpected command");
  });
  render(<MonitorPanel generation={1} />);
  const selector = await screen.findByRole("combobox", { name: "Network interface" });
  fireEvent.change(selector, { target: { value: selectedInterface.id } });
  expect(screen.getByText(/^Selected for approval/)).toHaveTextContent(selectedInterface.label);
  fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
  expect(screen.getByRole("status")).toHaveTextContent(`Waiting for native counter approval for ${selectedInterface.label}`);
  expect(selector).toBeDisabled();
  expect(screen.queryByRole("button", { name: "Pause monitoring" })).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
  await act(async () => { finish(); });
  expect(await screen.findByText("Monitoring is running.")).toBeVisible();
  expect(screen.getByText("Waiting for the first counter observation.")).toBeVisible();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
});

it("ignores a consent dialog that resolves after the engine generation retires", async () => {
  let finish!: () => void;
  const dialog = new Promise<void>((resolve) => { finish = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return idle;
    if (command === "monitor_start") return dialog;
    throw new Error("Unexpected command");
  });
  const { rerender } = render(<MonitorPanel generation={4} />);
  const selector = await screen.findByRole("combobox", { name: "Network interface" });
  fireEvent.change(selector, { target: { value: selectedInterface.id } });
  fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
  rerender(<MonitorPanel generation={5} />);
  await screen.findByText("Monitoring is off.");
  await act(async () => { finish(); });
  expect(screen.getByRole("combobox", { name: "Network interface" })).toHaveValue("");
  expect(screen.getByRole("button", { name: "Start monitoring" })).toBeDisabled();
  expect(screen.queryByText(/Waiting for native/)).not.toBeInTheDocument();
});

it("shows a counter source failure after the native dialog returns", async () => {
  mockMonitor({ ...idle, phase: "unavailable", source_issue: "permission_changed", recovered_interruption: true });
  render(<MonitorPanel generation={1} />);
  const selector = await screen.findByRole("combobox", { name: "Network interface" });
  fireEvent.change(selector, { target: { value: selectedInterface.id } });
  fireEvent.click(screen.getByRole("button", { name: "Start monitoring" }));
  expect(await screen.findByText(/Counter source unavailable. Access to interface counters changed/)).toBeVisible();
  expect(screen.getByText(/A previous session was interrupted/)).toBeVisible();
  expect(screen.queryByText(/cancelled or denied/)).not.toBeInTheDocument();
});

it("retains a paused session without inventing a first sample or a revocation", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return { ...running, phase: "paused", last_sample_at_ms: null };
    if (command === "monitor_revoke") return;
    throw new Error("Unexpected command");
  });
  render(<MonitorPanel generation={1} />);
  expect(await screen.findByText("Monitoring paused before the first counter observation.")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Revoke consent" }));
  await waitFor(() => expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === "monitor_status")).toHaveLength(2));
  expect(await screen.findByText("Monitoring is paused.")).toBeVisible();
  expect(screen.queryByText("Monitoring consent was revoked.")).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
});

it("keeps malformed native inputs out of session controls", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return { ...supported, interfaces: [{ id: "fixture", loopback: false }] };
    if (command === "monitor_status") return { ...running, last_sample_at_ms: "0" };
    throw new Error("Unexpected command");
  });
  render(<MonitorPanel generation={1} />);
  expect(await screen.findByText("The current monitoring status could not be read.")).toBeVisible();
  expect(screen.queryByRole("combobox", { name: "Network interface" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Pause monitoring" })).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
});

it.each([
  { ...running, running_epoch: "18446744073709551616" },
  { ...running, phase: "paused", running_epoch: "3" },
  { ...running, recovered_interruption: "false" },
  { ...running, totals: { ...running.totals, rx_packets: -1 } },
  { ...idle, phase: "denied", interface_id: selectedInterface.id },
  { ...idle, coverage_gap: "unknown" },
])("rejects invalid counter status at the native boundary", async (reply) => {
  vi.mocked(invoke).mockResolvedValue(reply);
  await expect(readMonitorStatus()).rejects.toThrow();
});

it("rejects ambiguous interface scope before asking for approval", async () => {
  vi.mocked(invoke).mockResolvedValue({ ...supported, interfaces: [selectedInterface, { ...selectedInterface, loopback: false }] });
  await expect(readMonitorCapabilities()).rejects.toThrow();
  expect(vi.mocked(invoke).mock.calls).toEqual([["monitor_capabilities"]]);
});

it("does not round an unsafe live total into an exact byte count", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return { ...running, totals: { ...running.totals, rx_bytes: 2 ** 54 } };
    throw new Error("Unexpected command");
  });
  render(<MonitorPanel generation={1} />);
  const table = await screen.findByRole("table", { name: "Session totals" });
  expect(within(table).getByRole("cell", { name: "Exact count unavailable" })).toBeVisible();
});

it("disables monitoring when the native capability is unsupported", async () => {
  mockMonitor(running, { supported: false, mode: null, interfaces: [] });
  render(<MonitorPanel generation={1} />);

  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Monitoring is unsupported on this system."));
  expect(screen.queryByRole("combobox", { name: "Network interface" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Start monitoring" })).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).not.toContain("monitor_start");
});

it("refreshes a completed native action while the dialog leaves the page hidden", async () => {
  let paused = false;
  const visibility = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return paused ? { ...running, phase: "paused" } : running;
    if (command === "monitor_pause") {
      paused = true;
      visibility.mockReturnValue(true);
      return;
    }
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<MonitorPanel generation={1} />);
  fireEvent.click(await screen.findByRole("button", { name: "Pause monitoring" }));
  expect(await screen.findByText("Monitoring is paused.")).toBeInTheDocument();
});

it.each([
  { gap: "spool_full", ready: false, message: /The local telemetry queue filled up/ },
  { gap: "storage_unavailable", ready: false, message: /History delivery gap. Local telemetry storage was unavailable/ },
  { gap: "storage_pressure", ready: false, message: /History delivery gap. The workspace reached its storage limit/ },
  { gap: "counter_discontinuity", ready: true, message: /Interface counters reset or sampling was interrupted/ },
] as const)("shows the native $gap coverage gap and uses the reported readiness", async ({ gap, ready, message }) => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return {
      ...idle, phase: "unavailable", telemetry_ready: ready, coverage_gap: gap,
    };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<MonitorPanel generation={2} />);
  const selector = await screen.findByRole("combobox", { name: "Network interface" });
  fireEvent.change(selector, { target: { value: selectedInterface.id } });
  const start = screen.getByRole("button", { name: "Start monitoring" });
  if (ready) expect(start).toBeEnabled();
  else expect(start).toBeDisabled();
  expect(screen.getByRole("alert")).toHaveTextContent(message);
  expect(screen.getByRole("alert")).toHaveTextContent("Missed time has no coverage.");
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
});

it("distinguishes baseline zero, observed zero, and an unavailable status read", async () => {
  vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  const totals = { rx_bytes: 0, tx_bytes: 0, rx_packets: 0, tx_packets: 0 };
  let status: MonitorStatus | null = { ...running, last_sample_at_ms: null, totals };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status" && status) return status;
    throw new Error(`Fixture read failed: ${command}`);
  });
  render(<MonitorPanel generation={1} />);

  expect(await screen.findByText("Waiting for the first counter observation.")).toBeVisible();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();

  status = { ...running, totals };
  fireEvent(document, new Event("visibilitychange"));
  const table = await screen.findByRole("table", { name: "Session totals" });
  expect(within(table).getAllByRole("cell").map((cell) => cell.textContent)).toEqual(["0", "0", "0", "0"]);

  status = null;
  fireEvent(document, new Event("visibilitychange"));
  expect(await screen.findByText("The current monitoring status could not be read.")).toBeVisible();
  expect(screen.queryByText(/^Latest counter observation/)).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
});

it("discards a live status response from the previous engine generation", async () => {
  let resolveOldStatus!: (status: MonitorStatus) => void;
  const oldStatus = new Promise<MonitorStatus>((resolve) => { resolveOldStatus = resolve; });
  let reads = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return ++reads === 1 ? oldStatus : idle;
    throw new Error(`Unexpected native command ${command}`);
  });
  const { rerender } = render(<MonitorPanel generation={1} />);
  rerender(<MonitorPanel generation={2} />);
  expect(await screen.findByText("Monitoring is off.")).toBeVisible();

  await act(async () => { resolveOldStatus(running); });
  expect(screen.getByText("Monitoring is off.")).toBeVisible();
  expect(screen.queryByText(/^Approved interface/)).not.toBeInTheDocument();
  expect(screen.queryByRole("table", { name: "Session totals" })).not.toBeInTheDocument();
});

it("shows the committed page range, observed zero, and the saved interruption state", async () => {
  const fetchPage = vi.fn(async (): Promise<HistoryPage> => ({
    source: "interface_counters",
    windows: [
      {
        ...savedZero, session_id: "d2c921ef-fe9c-42d7-b35a-277be40824c5",
        observed_at_ms: Date.UTC(2026, 0, 1, 0, 15), rx_bytes: "28", session_status: "paused",
      },
      savedZero,
    ],
    next_cursor: null,
  }));
  render(<MonitorHistory generation={1} fetchPage={fetchPage} />);

  const table = await screen.findByRole("table", { name: "Saved monitoring intervals" });
  const range = screen.getByText(/^Committed observations on this page/);
  expect(Array.from(range.querySelectorAll("time"), (time) => time.dateTime))
    .toEqual(["2026-01-01T00:00:00.000Z", "2026-01-01T00:15:00.000Z"]);
  const [, newest, oldest] = within(table).getAllByRole("row");
  expect(within(newest).getByRole("cell", { name: "28" })).toBeVisible();
  expect(within(oldest).getAllByRole("cell", { name: "0" })).toHaveLength(4);
  expect(within(oldest).getByRole("cell", { name: "Interrupted" })).toBeVisible();
  expect(screen.getByText(/Missing intervals have no coverage/)).toBeVisible();
});

it("hides prior history while paging and discards a late page after generation replacement", async () => {
  let resolveOldPage!: (page: HistoryPage) => void;
  const oldPage = new Promise<HistoryPage>((resolve) => { resolveOldPage = resolve; });
  const firstPage: HistoryPage = { source: "interface_counters", windows: [savedZero], next_cursor: "older" };
  const fetchPage = vi.fn(async (_limit: number, after?: string): Promise<HistoryPage> => after ? oldPage : firstPage);
  const fetchNewPage = vi.fn(async (): Promise<HistoryPage> => ({ ...firstPage, windows: [], next_cursor: null }));
  const { rerender } = render(<MonitorHistory generation={1} fetchPage={fetchPage} />);
  await screen.findByRole("table", { name: "Saved monitoring intervals" });

  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(fetchPage).toHaveBeenCalledWith(50, "older");
  expect(screen.getByText("Loading saved intervals…")).toBeVisible();
  expect(screen.queryByText(/^Committed observations on this page/)).not.toBeInTheDocument();

  rerender(<MonitorHistory generation={2} fetchPage={fetchNewPage} />);
  expect(await screen.findByText("No committed monitoring intervals")).toBeVisible();
  expect(fetchNewPage).toHaveBeenCalledWith(50, undefined);

  await act(async () => { resolveOldPage(firstPage); });
  expect(screen.getByText("This workspace has no saved counter observations.")).toBeVisible();
  expect(screen.queryByRole("table", { name: "Saved monitoring intervals" })).not.toBeInTheDocument();
});

const neighborSnapshot: MonitorNeighbors = {
  version: 1, source: "ipv4_neighbor_cache", snapshot_id: "f".repeat(32),
  interface_index: 7, acquired_at_ms: Date.UTC(2026, 0, 1), observed_at_ms: null,
  observations: [{ ipv4: "192.0.2.4", link_address: [2, 0, 0, 0, 0, 1] }],
  truncated: true,
};

it("drops a pending neighbor snapshot when the same interface gets a new running epoch", async () => {
  vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  let epoch = "1";
  let finish!: (value: MonitorNeighbors) => void;
  const pending = new Promise<MonitorNeighbors>((resolve) => { finish = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "monitor_capabilities") return supported;
    if (command === "monitor_status") return { ...running, interface_id: "fixture-adapter", running_epoch: epoch };
    if (command === "monitor_neighbors") return pending;
    if (command === "monitor_live_flow_status") return { phase: "idle" };
    throw new Error("Unexpected command");
  });
  render(<MonitorPanel generation={4} />);
  fireEvent.click(await screen.findByRole("button", { name: "Read cached neighbors" }));
  expect(screen.getByText("Reading the approved interface’s neighbor cache…")).toBeVisible();
  epoch = "2";
  fireEvent(document, new Event("visibilitychange"));
  await waitFor(() => expect(screen.queryByText("Reading the approved interface’s neighbor cache…")).not.toBeInTheDocument());
  await act(async () => { finish(neighborSnapshot); });
  expect(screen.queryByRole("table", { name: "Cached IPv4 neighbors" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Read cached neighbors" })).toBeEnabled();
});

it("reads cached neighbors only on request and clears them with the monitoring epoch", async () => {
  const active: MonitorStatus = { ...running, interface_id: "fixture-adapter", running_epoch: "14" };
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "monitor_capabilities": return supported;
      case "monitor_status": return active;
      case "monitor_live_flow_status": return { phase: "idle" };
      case "monitor_neighbors": return neighborSnapshot;
      case "monitor_pause": active.phase = "paused"; active.running_epoch = null; return;
      default: throw new Error(`Unexpected native command ${command}`);
    }
  });
  render(<MonitorPanel generation={11} />);
  const read = await screen.findByRole("button", { name: "Read cached neighbors" });
  expect(invoke).not.toHaveBeenCalledWith("monitor_neighbors", expect.anything());
  fireEvent.click(read);
  expect(invoke).toHaveBeenCalledWith("monitor_neighbors", { generation: 11 });
  expect(await screen.findByRole("table", { name: "Cached IPv4 neighbors" })).toHaveTextContent("192.0.2.4");
  expect(screen.getByText("02:00:00:00:00:01")).toBeVisible();
  expect(screen.getByText("Showing the first 256 cached address pairs.")).toBeVisible();

  fireEvent.click(screen.getByRole("button", { name: "Pause monitoring" }));
  await waitFor(() => expect(screen.queryByRole("table", { name: "Cached IPv4 neighbors" })).not.toBeInTheDocument());
  expect(screen.queryByText("192.0.2.4")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Save snapshot" })).not.toBeInTheDocument();
});

it("saves only by snapshot ID and filters saved evidence independently of the monitor", async () => {
  const active: MonitorStatus = { ...running, interface_id: "fixture-adapter", running_epoch: "14" };
  const savedAt = Date.UTC(2026, 0, 2);
  let saved = false;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "monitor_capabilities": return supported;
      case "monitor_status": return active;
      case "monitor_live_flow_status": return { phase: "idle" };
      case "monitor_neighbors": return neighborSnapshot;
      case "monitor_save_neighbors":
        if (!saved) { saved = true; return null; }
        return { snapshot_id: neighborSnapshot.snapshot_id, saved_at_ms: savedAt };
      case "monitor_pause": active.phase = "paused"; active.running_epoch = null; return;
      case "monitor_neighbor_history": return { records: [{
        ...neighborSnapshot, saved_at_ms: savedAt, identity_confidence: "cache_only",
        current_presence: "unknown", coverage: "truncated",
      }] };
      default: throw new Error(`Unexpected native command ${command}`);
    }
  });
  render(<MonitorPanel generation={9} />);
  fireEvent.click(await screen.findByRole("button", { name: "Read cached neighbors" }));
  const save = await screen.findByRole("button", { name: "Save snapshot" });
  expect(invoke).not.toHaveBeenCalledWith("monitor_save_neighbors", expect.anything());
  fireEvent.click(save);
  expect(await screen.findByText("Save cancelled.")).toBeVisible();
  fireEvent.click(save);
  expect(await screen.findByText("Snapshot saved to this workspace.")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("monitor_save_neighbors", { generation: 9, snapshotId: neighborSnapshot.snapshot_id });

  fireEvent.click(screen.getByRole("button", { name: "Pause monitoring" }));
  await screen.findByText("Monitoring is paused.");
  const history = screen.getByRole("region", { name: "Saved device observations" });
  fireEvent.click(within(history).getByRole("button", { name: "Load saved observations" }));
  expect(invoke).toHaveBeenCalledWith("monitor_neighbor_history", { generation: 9 });
  expect(await within(history).findByText(/Truncated coverage/)).toBeVisible();
  expect(within(history).getByText(/Original observation time and current device presence are unknown/)).toBeVisible();
  const filter = within(history).getByRole("searchbox", { name: "Filter by IPv4 or link address" });
  fireEvent.change(filter, { target: { value: "::" } });
  expect(within(history).getByText("No addresses match the filter.")).toBeVisible();
  fireEvent.change(filter, { target: { value: "00:01" } });
  expect(within(history).getByText("192.0.2.4")).toBeVisible();
});

it("starts live flow capture only on request and removes the window when stopped", async () => {
  const active: MonitorStatus = { ...running, interface_id: "fixture-adapter", running_epoch: "14" };
  let started = false;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "monitor_capabilities": return supported;
      case "monitor_status": return active;
      case "monitor_start_live_flow": started = true; return true;
      case "monitor_stop_live_flow": started = false; return;
      case "monitor_live_flow_status": return started ? { phase: "active", window: {
        start_ms: 0, end_ms: 5_000, coverage: "partial", flows: [{
          source_address: "2001:db8::1", source_port: 50000, destination_address: "2001:db8::2",
          destination_port: 443, direction: "outbound", protocol: "TCP", packets: "1", captured_bytes: "64",
        }],
      }, saving_history: false, delivery_gap: false } : { phase: "idle" };
      default: throw new Error(`Unexpected native command ${command}`);
    }
  });
  render(<MonitorPanel generation={9} />);
  const start = await screen.findByRole("button", { name: "Start live flows" });
  expect(invoke).not.toHaveBeenCalledWith("monitor_start_live_flow", expect.anything());
  fireEvent.click(start);
  expect(invoke).toHaveBeenCalledWith("monitor_start_live_flow", { generation: 9 });
  const table = await screen.findByRole("table", { name: "Latest live flows" }, { timeout: 2_500 });
  expect(table).toHaveTextContent("[2001:db8::1]:50000");
  expect(screen.getByText(/Coverage partial/)).toBeVisible();

  fireEvent.click(screen.getByRole("button", { name: "Stop live flows" }));
  await screen.findByRole("button", { name: "Start live flows" });
  expect(invoke).toHaveBeenCalledWith("monitor_stop_live_flow", { generation: 9 });
  expect(screen.queryByRole("table", { name: "Latest live flows" })).not.toBeInTheDocument();
});

it("requests saving explicitly and shows the native flow history delivery gap", async () => {
  const active: MonitorStatus = { ...running, interface_id: "fixture-adapter", running_epoch: "14" };
  let started = false;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "monitor_capabilities": return supported;
      case "monitor_status": return active;
      case "monitor_start_live_flow": started = true; return true;
      case "monitor_live_flow_status": return started
        ? { phase: "active", window: null, saving_history: true, delivery_gap: true }
        : { phase: "idle" };
      default: throw new Error(`Unexpected native command ${command}`);
    }
  });
  render(<MonitorPanel generation={9} />);
  fireEvent.click(await screen.findByRole("button", { name: "Start and save live flows" }));
  expect(invoke).toHaveBeenCalledWith("monitor_start_live_flow", { generation: 9, saveHistory: true });
  expect(await screen.findByText(/Flow history has a delivery gap/, {}, { timeout: 2_500 })).toBeVisible();
});
