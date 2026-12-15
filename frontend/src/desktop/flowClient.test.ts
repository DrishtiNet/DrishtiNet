/**
 * [INPUT]: Exercises fixed flowClient commands with synthetic native replies.
 * [OUTPUT]: Verifies source wire shapes, bounded windows and tuples, decimal counts, consent and exact cursors.
 * [POS]: Tests the passive-flow renderer boundary without starting capture.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { afterEach, expect, it, vi } from "vitest";
import { readFlowPage, readFlowStatus, startFlowCapture, stopFlowCapture } from "./flowClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const native = vi.mocked(invoke);
const tuple = {
  source_address: "2001:db8::1", source_port: 0, destination_address: "2001:db8::2", destination_port: 65_535,
  protocol: "UDP", direction: "inbound", packets: "9007199254740993", captured_bytes: "18446744073709551615",
};
const window = { start_ms: 0, end_ms: 5_000, coverage: "partial", flows: [tuple] };
const active = { phase: "active", window, saving_history: false, delivery_gap: false };
const saved = {
  ...window, coverage: "complete", gaps: null, source: "macos_pcap_bpf", version: 1,
  generation: 4, session_id: "8b0a3282-3c64-42bb-830e-c73ecaa1ff02", interface_index: 7, seq: 1,
  flows: [{ ...tuple, first_timestamp_ms: 10, last_timestamp_ms: 4_999 }],
};
const fullPage = Array.from({ length: 8 }, (_, i) => ({
  ...saved, seq: 8 - i, start_ms: (7 - i) * 5_000, end_ms: (8 - i) * 5_000, flows: [],
}));

afterEach(() => { native.mockReset(); });

it("projects only the evidence supplied by each source and preserves exact decimal values", async () => {
  native.mockResolvedValueOnce(active).mockResolvedValueOnce({ windows: [saved], next_cursor: null });
  expect(await readFlowStatus(17)).toEqual(active);
  const page = await readFlowPage(17, null);
  expect(page.windows[0]).toMatchObject({ generation: 4, flows: [{ ...tuple, observed: { first: 10, last: 4_999 } }] });
  expect(native).toHaveBeenNthCalledWith(2, "monitor_live_flow_history", { generation: 17, before: null });
});

it.each([
  null, { phase: "recording" }, { phase: "unavailable", issue: "other" }, { phase: "active", window: null },
  { phase: "idle", window }, { ...active, window: saved },
  { ...active, saving_history: 0 }, { ...active, delivery_gap: true },
  { ...active, window: { ...window, end_ms: 0 } },
  { ...active, window: { ...window, flows: Array(257).fill(tuple) } },
  { ...active, window: { ...window, flows: [tuple, tuple] } },
  { ...active, window: { ...window, coverage: "unavailable" } },
])("rejects a malformed live status %#", async (reply) => {
  native.mockResolvedValueOnce(reply);
  await expect(readFlowStatus(17)).rejects.toThrow();
});

it.each([
  { source_address: "host.example" }, { source_address: "[2001:db8::1]" }, { source_address: "2001:::1" },
  { destination_address: "192.0.2.1" }, { source_address: "::1" }, { destination_address: tuple.source_address },
  { source_address: "ff02::1" }, { first_timestamp_ms: 5 },
  { source_port: -1 }, { destination_port: 65_536 }, { source_port: "17" }, { protocol: "tcp" }, { direction: "local" },
  { packets: 4 }, { packets: "0" }, { packets: "001" }, { packets: "1e3" },
  { captured_bytes: "-1" }, { captured_bytes: "18446744073709551616" }, { captured_bytes: "9".repeat(1_000) },
])("rejects a malformed native tuple %#", async (field) => {
  native.mockResolvedValueOnce({ ...active, window: { ...window, flows: [{ ...tuple, ...field }] } });
  await expect(readFlowStatus(17)).rejects.toThrow();
});

it.each(["ff::1", "fff::1", "fe80::1"])("accepts the native unicast address %s", async (source_address) => {
  const record = { ...tuple, source_address };
  native.mockResolvedValue({ ...active, window: { ...window, flows: [record] } });
  await expect(readFlowStatus(17)).resolves.toMatchObject({ window: { flows: [record] } });
});

it.each([
  { version: 2 }, { session_id: "unknown" }, { interface_index: 0 }, { generation: 0 }, { seq: 1.5 },
  { source: "imported_pcap" }, { coverage: "partial", gaps: null }, { coverage: "complete", gaps: {} },
  { coverage: "partial", gaps: {
    source_drops: true, source_unconfirmed: false, truncated: false, capacity_loss: false, counter_overflow: false, unknown: true,
  } },
  { flows: [tuple] }, { flows: [{ ...saved.flows[0], last_timestamp_ms: 4 }] },
])("rejects invalid committed window evidence %#", async (field) => {
  native.mockResolvedValueOnce({ windows: [{ ...saved, ...field }], next_cursor: null });
  await expect(readFlowPage(17, null)).rejects.toThrow();
});

it.each([
  { windows: null, next_cursor: null }, { windows: [...fullPage, saved], next_cursor: null },
  { windows: [], next_cursor: "1" }, { windows: fullPage, next_cursor: 2 },
  { windows: [saved, saved], next_cursor: null },
  { windows: fullPage, next_cursor: "01" }, { windows: fullPage, next_cursor: "9223372036854775808" },
  { windows: fullPage, next_cursor: "9007199254740993" },
])("rejects malformed or nonadvancing history pagination %#", async (page) => {
  native.mockResolvedValueOnce(page);
  await expect(readFlowPage(17, "9007199254740993")).rejects.toThrow();
});

it("passes lossless cursors and rejects invalid selectors before IPC", async () => {
  native.mockResolvedValue({ windows: fullPage, next_cursor: "9007199254740992" });
  await expect(readFlowPage(17, "9007199254740993")).resolves.toHaveProperty("next_cursor", "9007199254740992");
  await expect(readFlowPage(17, "01")).rejects.toThrow();
  expect(native).toHaveBeenCalledTimes(1);
  expect(native).toHaveBeenCalledWith("monitor_live_flow_history", { generation: 17, before: "9007199254740993" });
});

it("accepts a native cancellation and rejects a truthy non-boolean approval", async () => {
  native.mockResolvedValueOnce(false).mockResolvedValueOnce("approved");
  await expect(startFlowCapture(17, true)).resolves.toBe(false);
  expect(native).toHaveBeenCalledWith("monitor_start_live_flow", { generation: 17, saveHistory: true });
  await expect(startFlowCapture(17, false)).rejects.toThrow();
});

it("accepts a native unit stop receipt and rejects a malformed result", async () => {
  native.mockResolvedValueOnce(null).mockResolvedValueOnce({ stopped: true });
  await expect(stopFlowCapture(17)).resolves.toBeUndefined();
  await expect(stopFlowCapture(17)).rejects.toThrow();
  expect(native).toHaveBeenCalledWith("monitor_stop_live_flow", { generation: 17 });
});
