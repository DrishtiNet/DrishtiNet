/**
 * [INPUT]: Uses the fixed history reader, synthetic native pages and Testing Library.
 * [OUTPUT]: Checks observation-end positioning, exact counters, session and sequence gaps, malformed pages, paging, retry and generation replacement.
 * [POS]: Exercises the committed history chart and table through the same IPC boundary as the workspace.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MonitorHistory } from "./MonitorHistory";
import { readCommittedHistory, type CommittedInterval } from "./monitorClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => { vi.mocked(invoke).mockReset(); });

const start = Date.UTC(2026, 0, 1, 0, 0, 0, 123);
const first: CommittedInterval = {
  session_id: "1d3353f8-a6b9-469f-a248-0acfb2da2e7b",
  seq: "2", observed_at_ms: start,
  rx_bytes: "0", tx_bytes: "200", rx_packets: "0", tx_packets: "2", session_status: "interrupted",
};
const page = { source: "interface_counters", windows: [first], next_cursor: null };

it("plots separate observed points at their actual end times and retains exact decimal labels", async () => {
  const large = "9223372036854775807";
  const other = { ...first, session_id: "e10bdd7b-d02b-47c1-b976-6b058d925bf4", observed_at_ms: start + 100,
    rx_bytes: "83", session_status: "revoked" };
  vi.mocked(invoke).mockResolvedValue({ ...page, windows: [
    { ...first, seq: "5", observed_at_ms: start + 4000, rx_bytes: large },
    { ...first, seq: "3", observed_at_ms: start + 1000, rx_bytes: "77" }, other, first,
  ] });
  render(<MonitorHistory generation={3} fetchPage={readCommittedHistory} />);
  const chart = await screen.findByRole("figure", { name: "Bytes per recorded interval" });
  const rx = within(chart).getByRole("img", { name: /Received \(RX\)/ });
  const tx = within(chart).getByRole("img", { name: /Sent \(TX\)/ });
  const dots = Array.from(rx.querySelectorAll("circle"));
  expect(dots.map((dot) => dot.getAttribute("cx"))).toEqual(["0%", "25%", "100%"]);
  expect(dots[0]).toHaveTextContent("2026-01-01T00:00:00.123Z · Sequence 2 · Received (RX) 0 bytes");
  expect(dots[2]).toHaveTextContent(`2026-01-01T00:00:04.123Z · Sequence 5 · Received (RX) ${large} bytes`);
  expect(tx.querySelectorAll("circle")).toHaveLength(3);
  expect(rx.querySelector("polyline, path")).toBeNull();
  expect(chart).toHaveTextContent("Missing observations between sequences 3 and 5");
  expect(chart).toHaveTextContent(`Both scales run from 0 to ${large} bytes`);
  const table = screen.getByRole("table", { name: "Saved monitoring intervals" });
  expect(within(table).getByRole("cell", { name: large })).toBeVisible();
  expect(within(table).getByRole("columnheader", { name: "Observation end (UTC)" })).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_telemetry_history", { limit: 50, after: null });

  fireEvent.change(within(chart).getByRole("combobox", { name: "Chart session" }), { target: { value: other.session_id } });
  const otherRx = within(chart).getByRole("img", { name: /Received \(RX\)/ });
  expect(otherRx.querySelectorAll("circle")).toHaveLength(1);
  expect(otherRx.querySelector("circle")).toHaveTextContent("2026-01-01T00:00:00.223Z");
  expect(chart).not.toHaveTextContent("Missing observations between sequences");
  expect(within(table).getByRole("cell", { name: "Revoked" })).toBeVisible();
});

it("filters only the loaded table and preserves the observed chart and native page scope", async () => {
  const other = { ...first, seq: "1", observed_at_ms: start - 200, rx_bytes: "100", session_status: "revoked" as const };
  const read = vi.fn().mockResolvedValue({ ...page, windows: [first, other] });
  render(<MonitorHistory generation={7} fetchPage={read} />);
  const table = await screen.findByRole("table", { name: "Saved monitoring intervals" });
  const filter = screen.getByRole("searchbox", { name: "Filter saved intervals" });
  fireEvent.change(filter, { target: { value: "revoked" } });
  expect(within(table).getByRole("cell", { name: "Revoked" })).toBeVisible();
  expect(within(table).queryByRole("cell", { name: "Interrupted" })).not.toBeInTheDocument();
  expect(screen.getByText("1 of 2 intervals")).toBeVisible();
  expect(screen.getByRole("img", { name: /Received \(RX\) bytes by observation end, 2 recorded intervals/ })).toBeVisible();
  fireEvent.change(filter, { target: { value: "missing-target" } });
  expect(screen.getByText("No saved intervals on this page match the filter.")).toBeVisible();
  expect(read).toHaveBeenCalledTimes(1);
});

it("reports a missing counter as unreadable and retries the same page without drawing zero", async () => {
  vi.mocked(invoke).mockResolvedValueOnce({ ...page, windows: [{ ...first, rx_bytes: null }] })
    .mockResolvedValueOnce({ ...page, windows: [] });
  render(<MonitorHistory generation={7} fetchPage={readCommittedHistory} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Committed intervals could not be loaded");
  expect(screen.queryByRole("figure")).not.toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("No committed monitoring intervals")).toBeVisible();
  expect(screen.queryByRole("figure")).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls).toEqual(Array(2).fill(["desktop_telemetry_history", { limit: 50, after: null }]));
});

it("retains equal end times and detects discontinuity beyond the safe integer range", async () => {
  const earlier = { ...first, seq: "9007199254740992", rx_bytes: "9007199254740992" };
  const later = { ...first, seq: "9007199254740994", rx_bytes: "9007199254740993" };
  vi.mocked(invoke).mockResolvedValue({ ...page, windows: [later, earlier] });
  render(<MonitorHistory generation={1} fetchPage={readCommittedHistory} />);
  const chart = await screen.findByRole("figure");
  const dots = within(chart).getByRole("img", { name: /Received \(RX\)/ }).querySelectorAll("circle");
  expect(Array.from(dots, (dot) => dot.getAttribute("cx"))).toEqual(["50%", "50%"]);
  expect(chart).toHaveTextContent(`Missing observations between sequences ${earlier.seq} and ${later.seq}`);
  const table = screen.getByRole("table", { name: "Saved monitoring intervals" });
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows.map((row) => within(row).getAllByRole("cell")[2].textContent))
    .toEqual([later.rx_bytes, earlier.rx_bytes]);
});

it.each([
  { ...page, source: "live_flows" },
  { ...page, windows: "unavailable" },
  { ...page, next_cursor: {} },
  { ...page, windows: [{ ...first, seq: "2e3" }] },
  { ...page, windows: [{ ...first, observed_at_ms: 9e15 }] },
  { ...page, windows: [{ ...first, rx_bytes: 123 }] },
  { ...page, windows: [{ ...first, tx_bytes: "9223372036854775808" }] },
  { ...page, windows: [{ ...first, session_status: "approved" }] },
  { ...page, windows: [first, first] },
  { ...page, windows: [first, { ...first, observed_at_ms: start - 1, seq: "3" }] },
  { ...page, windows: [{ ...first, seq: "3" }, { ...first, session_status: "active" }] },
  { ...page, windows: [first, { ...first, session_id: "ffffffff-ffff-ffff-ffff-ffffffffffff" }] },
  { ...page, windows: Array(51).fill(first) },
])("rejects a malformed native history page", async (reply) => {
  vi.mocked(invoke).mockResolvedValue(reply);
  await expect(readCommittedHistory(50)).rejects.toThrow();
});

it("retries an older cursor and drops its late result when the workspace is replaced", async () => {
  const windows = Array.from({ length: 50 }, (_, index) => ({
    ...first, seq: String(52 - index), observed_at_ms: start + 50 - index,
  }));
  let finish!: (value: typeof page) => void;
  const olderPage = new Promise<typeof page>((resolve) => { finish = resolve; });
  vi.mocked(invoke)
    .mockResolvedValueOnce({ ...page, windows, next_cursor: "older" })
    .mockRejectedValueOnce(new Error("Read unavailable"))
    .mockReturnValueOnce(olderPage)
    .mockResolvedValueOnce({ ...page, windows: [] });

  const { rerender } = render(<MonitorHistory generation={2} fetchPage={readCommittedHistory} />);
  await screen.findByRole("figure");
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(screen.queryByRole("figure")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(screen.getByRole("button", { name: "Previous page" })).toBeEnabled();
  rerender(<MonitorHistory generation={3} fetchPage={readCommittedHistory} />);
  expect(await screen.findByText("No committed monitoring intervals")).toBeVisible();
  await act(async () => { finish(page); });
  expect(screen.queryByRole("figure")).not.toBeInTheDocument();
  expect(screen.queryByRole("table")).not.toBeInTheDocument();
  expect(screen.getByText("Page 1")).toBeVisible();
  expect(vi.mocked(invoke).mock.calls).toEqual([null, "older", "older", null].map((after) =>
    ["desktop_telemetry_history", { limit: 50, after }]));
});

it("passes the opaque cursor through the fixed reader", async () => {
  vi.mocked(invoke).mockResolvedValue(page);
  await expect(readCommittedHistory(1, "older-page")).resolves.toEqual(page);
  expect(invoke).toHaveBeenCalledWith("desktop_telemetry_history", { limit: 1, after: "older-page" });
});
