/**
 * [INPUT]: Synthetic native retained-counter pages and replacement peer selections.
 * [OUTPUT]: Verifies lossless values, exact cursor replies, provenance and retired selections.
 * [POS]: Exercises the selected Devices view without privileged collection.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerCounterHistory } from "./PeerCounterHistory";
import { readPeerCounterHistory } from "./peerCounterHistoryClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());
const endpointId = "080e8d5b-4a5f-4509-82af-8209220059df";
const source = { generation: 6, endpointId, fingerprint: "a".repeat(64), revoked: false };
const nextBefore = "9223372036854775801";
const record = {
  evidence_id: "c".repeat(64), authorization_id: endpointId, credential_revision: source.fingerprint,
  source_session_id: endpointId, policy_revision: "lab-v1", runtime_generation: 6, writer_generation: 3,
  sequence: "9", start_ms: 9000, end_ms: 11_000, available_at_ms: 11_100, coverage: "observed_complete",
  counts: { rx_bytes: "18446744073709551615", tx_bytes: "9", rx_packets: "1", tx_packets: "0" },
  continuity: "no_older_retained",
};
const page = {
  version: 1, endpoint_id: endpointId, runtime_generation: 6, writer_generation: 3,
  cutoff_ms: 12_000, records: [record], next_before: null,
};

it("pages by the exact cursor and exposes selected current evidence to shadow fusion", async () => {
  const select = vi.fn();
  const records = [9000, 6000, 4000, 2000].map((start_ms, index) => ({
    ...record, evidence_id: String(index).repeat(64), sequence: String(9 - index),
    start_ms, end_ms: start_ms + 2000, available_at_ms: start_ms + 2100, continuity: index === 0 ? "gap" : "contiguous",
  }));
  ipc.mockResolvedValueOnce({ ...page, records, next_before: nextBefore }).mockResolvedValueOnce({
    ...page, records: [{ ...record, sequence: "5", start_ms: 0, end_ms: 2000, available_at_ms: 2100 }],
  });
  render(<PeerCounterHistory {...source} onSelectEvidence={select} />);
  expect(ipc).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Load counter history" }));
  expect(await screen.findByText("Gap before this interval")).toBeVisible();
  const intervals = within(screen.getByRole("list", { name: "Retained counter intervals" }));
  const first = within(intervals.getAllByRole("listitem")[0]);
  const summary = first.getByText("9", { selector: "summary code" }).closest("summary");
  expect(summary).not.toBeNull();
  fireEvent.click(summary!);
  expect(first.getByText(record.counts.rx_bytes)).toBeVisible();
  fireEvent.click(first.getByRole("button", { name: "Use this counter in shadow fusion" }));
  expect(select).toHaveBeenCalledWith(records[0].evidence_id);
  fireEvent.click(screen.getByRole("button", { name: "Older counter intervals" }));
  expect(ipc).toHaveBeenLastCalledWith("danie_peer_counter_history", {
    generation: source.generation, endpointId, before: nextBefore,
  });
  expect(await screen.findByText("No older interval retained")).toBeVisible();
});

it("retains historical evidence for a revoked peer without offering it to fusion", async () => {
  ipc.mockResolvedValueOnce({ ...page, records: [{ ...record, credential_revision: "d".repeat(64) }] });
  render(<PeerCounterHistory {...source} revoked onSelectEvidence={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Load counter history" }));
  const summary = await screen.findByText(/Historical credential/);
  fireEvent.click(summary);
  expect(screen.getByText("d".repeat(64))).toBeVisible();
  expect(screen.queryByRole("button", { name: "Use this counter in shadow fusion" })).toBeNull();
});

it("retires a pending historical read when the selected credential changes", async () => {
  let finish!: (value: unknown) => void;
  ipc.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
  const rendered = render(<PeerCounterHistory {...source} />);
  fireEvent.click(screen.getByRole("button", { name: "Load counter history" }));
  rendered.rerender(<PeerCounterHistory {...source} fingerprint={"d".repeat(64)} />);
  await act(async () => finish(page));
  expect(screen.queryByRole("list", { name: "Retained counter intervals" })).toBeNull();
});

it.each([
  { ...record, available_at_ms: page.cutoff_ms + 1 },
  { ...record, counts: { ...record.counts, rx_bytes: "18446744073709551616" } },
  { ...record, writer_generation: 4 },
])("rejects future evidence and counts outside the native contract", async (badRecord) => {
  ipc.mockResolvedValueOnce({ ...page, records: [badRecord] });
  await expect(readPeerCounterHistory(6, endpointId, null)).rejects.toThrow();
});
