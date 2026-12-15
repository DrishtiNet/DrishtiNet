/**
 * [INPUT]: Uses Monitoring, LiveFlowPanel, LiveFlowHistory and synthetic native windows.
 * [OUTPUT]: Covers exact evidence, keyboard selection, visible polling, coverage, paging and retired reads.
 * [POS]: Tests the shared flow explorer through the transient and committed IPC paths.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { LiveFlowHistory } from "./LiveFlowHistory";
import { LiveFlowPanel } from "./LiveFlowPanel";
import { MonitorPanel } from "./MonitorPanel";

vi.mock("@tauri-apps/api/core", () => ({ isTauri: () => true, invoke: vi.fn() }));

const nativeInvoke = vi.mocked(invoke);
const command = "monitor_live_flow_history";
const cursor = "9007199254740993";
const start = Date.UTC(2026, 0, 1);
const liveRecord = {
  source_address: "2001:db8::1",
  source_port: 51000,
  destination_address: "2001:db8::2",
  destination_port: 443,
  direction: "outbound",
  protocol: "TCP",
  packets: "9007199254740995",
  captured_bytes: "18446744073709551615",
};
const liveWindow = { start_ms: start, end_ms: start + 5_000, coverage: "partial", flows: [liveRecord] };
const liveStatus = { phase: "active", window: liveWindow, saving_history: false, delivery_gap: false };
const savedWindow = {
  ...liveWindow,
  version: 1,
  source: "macos_pcap_bpf",
  generation: 3,
  seq: 8,
  session_id: "d0d895d4-103d-4ab2-98ac-919741115c0f",
  interface_index: 4,
  gaps: {
    source_unconfirmed: false,
    source_drops: true,
    truncated: false,
    capacity_loss: false,
    counter_overflow: false,
  },
  flows: [{
    ...liveRecord,
    first_timestamp_ms: start + 125,
    last_timestamp_ms: start + 4_875,
  }],
};
const newestPage = {
  windows: [
    savedWindow,
    ...Array.from({ length: 7 }, (_, index) => ({
      ...savedWindow,
      seq: 7 - index,
      start_ms: start - (index + 1) * 5_000,
      end_ms: start - index * 5_000,
      coverage: "complete",
      gaps: null,
      flows: [],
    })),
  ],
  next_cursor: cursor,
};
const olderPage = {
  windows: [{
    ...savedWindow,
    session_id: "8b0a3282-3c64-42bb-830e-c73ecaa1ff02",
    interface_index: 7,
    start_ms: start - 40_000,
    end_ms: start - 35_000,
    coverage: "unavailable",
    gaps: null,
    flows: [],
  }],
  next_cursor: null,
};

afterEach(() => {
  nativeInvoke.mockReset();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

it("loads history with capture off, selects a window, and retries an older page with its exact cursor", async () => {
  const read = vi.fn().mockResolvedValueOnce(newestPage)
    .mockRejectedValueOnce("live_flow_history_busy").mockResolvedValueOnce(olderPage);
  nativeInvoke.mockImplementation(async (name, args) => {
    if (name === "monitor_capabilities") return { supported: true, mode: "interface_counters", interfaces: [] };
    if (name === "monitor_status") return {
      phase: "idle", source_issue: null, interface_id: null, last_sample_at_ms: null, totals: null,
      telemetry_ready: true, coverage_gap: null, recovered_interruption: false,
    };
    if (name === command) return read(args);
    throw new Error(`Unexpected native command ${name}`);
  });
  render(<MonitorPanel generation={17} />);

  const section = await screen.findByRole("region", { name: "Saved flow history" });
  const history = within(section);
  expect(screen.getByRole("region", { name: "Saved device observations" })).toBeVisible();
  expect(screen.getByText("Monitoring is off.")).toBeVisible();
  expect(read).not.toHaveBeenCalled();
  fireEvent.click(history.getByRole("button", { name: "Load saved flow history" }));
  const table = within(await history.findByRole("table", { name: "Saved directional flows" }));
  expect(read).toHaveBeenNthCalledWith(1, { generation: 17, before: null });
  expect(table.getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
    "[2001:db8::1]:51000", "[2001:db8::2]:443", "TCP", "outbound", "9007199254740995", "18446744073709551615",
  ]);
  expect(history.getByText(`Interface 4 · Session ${savedWindow.session_id}`)).toBeVisible();
  expect(section.querySelector("time")).toHaveAttribute("datetime", new Date(start).toISOString());
  expect(history.getByText("Coverage within the approved capture scope: partial.")).toBeVisible();
  expect(history.getByRole("list", { name: "Coverage gaps" })).toHaveTextContent("Capture source dropped packets");

  const selector = history.getByRole("combobox", { name: "Saved flow window" });
  expect(history.getAllByRole("option")).toHaveLength(8);
  fireEvent.change(selector, { target: { value: "1" } });
  expect(history.getByText("No in-scope flows observed.")).toBeVisible();
  expect(history.queryByRole("list", { name: "Coverage gaps" })).not.toBeInTheDocument();
  expect(read).toHaveBeenCalledTimes(1);

  fireEvent.click(history.getByRole("button", { name: "Older windows" }));
  expect(await history.findByRole("alert")).toHaveTextContent("Saved flow history could not be loaded.");
  expect(read).toHaveBeenNthCalledWith(2, { generation: 17, before: cursor });
  fireEvent.click(history.getByRole("button", { name: "Retry" }));
  expect(await history.findByText(`Interface 7 · Session ${olderPage.windows[0].session_id}`)).toBeVisible();
  expect(read).toHaveBeenNthCalledWith(3, { generation: 17, before: cursor });
  expect(history.getAllByRole("option")).toHaveLength(1);
  expect(history.getByText("Coverage within the approved capture scope: unavailable.")).toBeVisible();
  expect(history.queryByRole("button", { name: "Older windows" })).not.toBeInTheDocument();
});

it("discards a pending page after a generation change", async () => {
  let resolvePrevious!: (page: typeof newestPage) => void;
  nativeInvoke.mockReturnValueOnce(new Promise((resolve) => { resolvePrevious = resolve; }))
    .mockResolvedValueOnce(olderPage);
  const { rerender } = render(<LiveFlowHistory generation={17} />);
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  expect(screen.getByRole("status")).toHaveTextContent("Loading saved flow history…");

  rerender(<LiveFlowHistory generation={18} />);
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  const scope = `Interface 7 · Session ${olderPage.windows[0].session_id}`;
  expect(await screen.findByText(scope)).toBeVisible();
  await act(async () => { resolvePrevious(newestPage); });

  expect(invoke).toHaveBeenNthCalledWith(1, command, { generation: 17, before: null });
  expect(invoke).toHaveBeenNthCalledWith(2, command, { generation: 18, before: null });
  expect(screen.getByText(scope)).toBeVisible();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Older windows" })).not.toBeInTheDocument();
});

it("discards a pending failure after unmount", async () => {
  let rejectPrevious!: (error: string) => void;
  nativeInvoke.mockReturnValueOnce(new Promise((_, reject) => { rejectPrevious = reject; }));
  const { unmount } = render(<LiveFlowHistory generation={17} />);
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  unmount();
  render(<LiveFlowHistory generation={17} />);
  await act(async () => { rejectPrevious("live_flow_history_unavailable"); });

  expect(screen.getByRole("button", { name: "Load saved flow history" })).toBeEnabled();
  expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  expect(invoke).toHaveBeenCalledTimes(1);
});

it("distinguishes an older workspace schema from an empty history", async () => {
  nativeInvoke.mockRejectedValueOnce("live_flow_history_unsupported")
    .mockResolvedValueOnce({ windows: [], next_cursor: null });
  render(<LiveFlowHistory generation={17} />);
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  expect(await screen.findByText("Saved flow history requires workspace schema v10 or later.")).toHaveAttribute("role", "status");
  expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Load newest windows" }));
  expect(await screen.findByText("No flow windows saved in this workspace.")).toBeVisible();
});

it("sorts exact counts and keeps keyboard-selected detail inside its committed window", async () => {
  const base = savedWindow.flows[0];
  const lower = { ...base, packets: "9007199254740992", captured_bytes: "9" };
  const higher = { ...base, source_port: 51001, protocol: "UDP", packets: "9007199254740993", captured_bytes: "10" };
  const newest = { ...savedWindow, flows: [lower, higher] };
  const older = {
    ...savedWindow, seq: 7, start_ms: start - 5_000, end_ms: start,
    flows: [{ ...higher, first_timestamp_ms: start - 1_001, last_timestamp_ms: start - 1 }],
  };
  nativeInvoke.mockResolvedValue({ windows: [newest, older], next_cursor: null });
  render(<LiveFlowHistory generation={17} />);
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  const table = within(await screen.findByRole("table", { name: "Saved directional flows" }));
  const records = () => table.getAllByRole("button", { name: /^Inspect / });
  const protocols = within(screen.getByRole("group", { name: "Protocol records in this window" }));
  fireEvent.click(protocols.getByRole("button", { name: "UDP 1" }));
  expect(protocols.getByRole("button", { name: "UDP 1" })).toHaveAttribute("aria-pressed", "true");
  expect(records()).toHaveLength(1);
  expect(records()[0]).toHaveAccessibleName(/^Inspect UDP/);
  fireEvent.click(protocols.getByRole("button", { name: "All protocols" }));
  expect(records()).toHaveLength(2);
  fireEvent.click(table.getByRole("button", { name: "Sort by Packets" }));
  expect(records()[0]).toHaveTextContent("[2001:db8::1]:51001");
  fireEvent.click(table.getByRole("button", { name: "Sort by Captured-prefix bytes" }));
  expect(records()[0]).toHaveTextContent("[2001:db8::1]:51001");
  fireEvent.click(table.getByRole("button", { name: "Sort by Captured-prefix bytes" }));
  expect(records()[0]).toHaveTextContent("[2001:db8::1]:51000");

  records()[0].focus();
  fireEvent.keyDown(records()[0], { key: "ArrowDown" });
  expect(records()[1]).toHaveFocus();
  expect(records()[1]).toHaveAttribute("aria-expanded", "true");
  const detail = within(screen.getByRole("region", { name: "Selected flow record" }));
  expect(detail.getByText("9007199254740993")).toBeVisible();
  expect(detail.getByText(new Date(start + 125).toISOString())).toBeVisible();
  expect(detail.getByText(new Date(start + 4_875).toISOString())).toBeVisible();

  const filter = screen.getByRole("searchbox", { name: "Filter this window" });
  fireEvent.change(filter, { target: { value: "udp" } });
  expect(records()).toHaveLength(1);
  expect(screen.getByText("1 of 2 records")).toBeVisible();
  const picker = screen.getByRole("combobox", { name: "Saved flow window" });
  fireEvent.change(picker, { target: { value: "1" } });
  expect(screen.queryByRole("region", { name: "Selected flow record" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /^Inspect UDP/ }));
  expect(within(screen.getByRole("region", { name: "Selected flow record" }))
    .getByText(new Date(start - 1).toISOString())).toBeVisible();
  fireEvent.change(picker, { target: { value: "0" } });
  expect(screen.queryByRole("region", { name: "Selected flow record" })).not.toBeInTheDocument();
  expect(nativeInvoke).toHaveBeenCalledTimes(1);
});

it("distinguishes an empty partial window from an empty window with complete coverage", async () => {
  nativeInvoke.mockResolvedValue({ windows: [{ ...savedWindow, flows: [] }, newestPage.windows[1]], next_cursor: null });
  render(<LiveFlowHistory generation={17} />);
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  expect(await screen.findByText("No flow records returned. Coverage was partial.")).toBeVisible();
  expect(screen.queryByText("No in-scope flows observed.")).not.toBeInTheDocument();
  fireEvent.change(screen.getByRole("combobox", { name: "Saved flow window" }), { target: { value: "1" } });
  expect(screen.getByText("No in-scope flows observed.")).toBeVisible();
});

it("rejects a malformed committed flow before displaying any part of the page", async () => {
  nativeInvoke.mockResolvedValue({
    windows: [savedWindow, { ...savedWindow, seq: 7, flows: [{ ...savedWindow.flows[0], last_timestamp_ms: savedWindow.end_ms }] }],
    next_cursor: null,
  });
  render(<LiveFlowHistory generation={17} />);
  fireEvent.click(screen.getByRole("button", { name: "Load saved flow history" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Saved flow history could not be loaded.");
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

it("retains live detail across reads of one window and retires it when the same tuple recurs", async () => {
  vi.useFakeTimers();
  const following = { ...liveWindow, start_ms: liveWindow.end_ms, end_ms: liveWindow.end_ms + 5_000 };
  nativeInvoke.mockResolvedValueOnce(liveStatus).mockResolvedValueOnce(liveStatus)
    .mockResolvedValueOnce({ ...liveStatus, window: following })
    .mockResolvedValueOnce({ ...liveStatus, window: { ...following, flows: [{ ...liveRecord, packets: 3 }] } });
  render(<LiveFlowPanel generation={17} />);
  await act(() => vi.advanceTimersByTimeAsync(0));

  const inspect = () => screen.getByRole("button", { name: /^Inspect TCP/ });
  inspect().focus();
  fireEvent.keyDown(inspect(), { key: "Home" });
  expect(inspect()).toHaveFocus();
  const detail = within(screen.getByRole("region", { name: "Selected flow record" }));
  expect(detail.getByText("[2001:db8::1]:51000")).toBeVisible();
  expect(detail.getByText("[2001:db8::2]:443")).toBeVisible();
  expect(detail.getByText(liveRecord.packets)).toBeVisible();
  expect(detail.getByText(liveRecord.captured_bytes)).toBeVisible();
  expect(detail.queryByText("First packet")).not.toBeInTheDocument();
  expect(detail.queryByText("Last packet")).not.toBeInTheDocument();
  expect(screen.queryByText(/^Interface \d+ · Session /)).not.toBeInTheDocument();
  expect(screen.queryByRole("list", { name: "Coverage gaps" })).not.toBeInTheDocument();

  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(inspect()).toHaveAttribute("aria-expanded", "true");
  fireEvent.keyDown(inspect(), { key: "Escape" });
  expect(inspect()).toHaveAttribute("aria-expanded", "false");
  fireEvent.keyDown(inspect(), { key: "End" });
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(screen.getByText(new Date(following.end_ms).toISOString())).toBeVisible();
  expect(inspect()).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByRole("region", { name: "Selected flow record" })).not.toBeInTheDocument();
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(screen.getByRole("alert")).toHaveTextContent("Could not read live flow status.");
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

it.each([
  [null, "Collecting the first five-second window…"],
  ["complete", "No in-scope flows observed."],
  ["partial", "No flow records returned. Coverage was partial."],
  ["unavailable", "No flow records returned. Capture coverage was unavailable."],
] as const)("presents the native empty live window state %s", async (coverage, message) => {
  nativeInvoke.mockResolvedValue({ ...liveStatus, window: coverage && { ...liveWindow, coverage, flows: [] } });
  render(<LiveFlowPanel generation={17} />);
  expect(await screen.findByText(message)).toBeVisible();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
});

it("polls only when visible and discards status replies from hidden and retired views", async () => {
  vi.useFakeTimers();
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  let intersect!: (visible: boolean) => void;
  vi.stubGlobal("IntersectionObserver", class {
    constructor(callback: (entries: { isIntersecting: boolean }[]) => void) {
      intersect = (visible) => callback([{ isIntersecting: visible }]);
    }
    observe() {}
    disconnect() {}
  });
  let resolveHidden!: (status: typeof liveStatus) => void;
  let resolveRetired!: (status: typeof liveStatus) => void;
  nativeInvoke.mockReturnValueOnce(new Promise((resolve) => { resolveHidden = resolve; }))
    .mockReturnValueOnce(new Promise((resolve) => { resolveRetired = resolve; }))
    .mockResolvedValue({ phase: "idle" });
  const { rerender } = render(<LiveFlowPanel generation={17} />);
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(nativeInvoke).not.toHaveBeenCalled();
  act(() => intersect(true));
  expect(nativeInvoke).toHaveBeenCalledTimes(1);
  hidden.mockReturnValue(true);
  fireEvent(document, new Event("visibilitychange"));
  await act(async () => { resolveHidden(liveStatus); });
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  expect(nativeInvoke).toHaveBeenCalledTimes(1);

  hidden.mockReturnValue(false);
  fireEvent(document, new Event("visibilitychange"));
  expect(nativeInvoke).toHaveBeenCalledTimes(2);
  rerender(<LiveFlowPanel generation={18} />);
  await act(async () => { intersect(true); });
  expect(nativeInvoke).toHaveBeenLastCalledWith("monitor_live_flow_status", { generation: 18 });
  await act(async () => { resolveRetired(liveStatus); });
  expect(screen.getByRole("button", { name: "Start live flows" })).toBeVisible();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  act(() => intersect(false));
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(nativeInvoke).toHaveBeenCalledTimes(3);
});
