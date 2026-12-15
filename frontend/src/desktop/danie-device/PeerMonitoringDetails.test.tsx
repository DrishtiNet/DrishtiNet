/**
 * [INPUT]: Drives the selected registry row and native monitoring reads with controlled IPC replies.
 * [OUTPUT]: Covers scoped refreshes, native approvals, committed revocation and linked counter evidence.
 * [POS]: Exercises the expanded device’s monitoring view across reads and registry changes.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerMonitoringDetails } from "./PeerMonitoringDetails";
import type { PeerMonitoring } from "./peerMonitoringClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => { ipc.mockReset(); vi.useRealTimers(); });

const selected = {
  generation: 6, endpointId: "09264fc2-79ff-4622-bb63-2c3d0d6bbcd5",
  fingerprint: "a".repeat(64), revoked: false,
};
const unlinked: PeerMonitoring = {
  endpoint_id: selected.endpointId, runtime_generation: selected.generation, grant_recorded: true,
  state: "warming", host_authorized: true, endpoint_authorized: true, os_permission: "granted",
  source_state: "counter_only", interval_state: "unlinked", first_interval: null, version: 2,
};

it("keeps the last successful read and its timestamp through refresh failure until retry succeeds", async () => {
  const readAt = new Date("2026-04-05T12:00:00Z");
  vi.setSystemTime(readAt);
  ipc.mockResolvedValueOnce(unlinked).mockRejectedValueOnce("peer_monitoring_read_failed")
    .mockResolvedValueOnce({ ...unlinked, state: "authorized", interval_state: "empty" });
  const { container } = render(<PeerMonitoringDetails {...selected} />);
  expect(await screen.findByText("Warming up")).toBeVisible();
  expect(container.querySelector("time")).toHaveAttribute("datetime", readAt.toISOString());

  const retryAt = new Date("2026-04-06T08:20:00Z");
  vi.setSystemTime(retryAt);
  fireEvent.click(screen.getByRole("button", { name: "Refresh peer status" }));
  expect(screen.getByRole("status")).toHaveTextContent("Refreshing monitoring status");
  expect(screen.getByText("Warming up")).toBeVisible();
  expect(await screen.findByText(/evidence below is stale/)).toBeVisible();
  expect(screen.getByText(/authorization period is unknown/)).toBeVisible();
  expect(container.querySelector("time")).toHaveAttribute("datetime", readAt.toISOString());

  fireEvent.click(screen.getByRole("button", { name: "Retry peer status" }));
  expect(await screen.findByText("Authorized")).toBeVisible();
  expect(screen.getByText(/No counter interval has been committed/)).toBeVisible();
  expect(screen.queryByText(/stale|authorization period is unknown/)).toBeNull();
  expect(container.querySelector("time")).toHaveAttribute("datetime", retryAt.toISOString());
});

it.each([
  ["endpoint", { endpointId: "09264fc2-79ff-4622-bb63-2c3d0d6bbcd6" }],
  ["generation", { generation: 7 }],
  ["fingerprint", { fingerprint: "b".repeat(64) }],
  ["revocation", { revoked: true }],
] as const)("retires visible evidence and in-flight reads when the %s changes", async (_, change) => {
  let finishRefresh!: (reply: PeerMonitoring) => void;
  const refresh = new Promise<PeerMonitoring>((resolve) => { finishRefresh = resolve; });
  ipc.mockResolvedValueOnce(unlinked).mockReturnValueOnce(refresh).mockRejectedValueOnce("read_failed");
  const { container, rerender } = render(<PeerMonitoringDetails {...selected} />);
  await screen.findByText("Warming up");
  fireEvent.click(screen.getByRole("button", { name: "Refresh peer status" }));
  rerender(<PeerMonitoringDetails {...selected} {...change} />);
  expect(screen.queryByText("Warming up")).toBeNull();
  expect(container.querySelector("time")).toBeNull();
  await act(async () => { finishRefresh(unlinked); });
  expect(screen.getByText("This device’s monitoring status is unavailable.")).toBeVisible();
  expect(screen.queryByText(/authorization period is unknown|No counter interval|stale/)).toBeNull();
});

it("keeps the rotated credential’s empty history when the old credential replies last", async () => {
  let finishOldRead!: (reply: PeerMonitoring) => void;
  const oldRead = new Promise<PeerMonitoring>((resolve) => { finishOldRead = resolve; });
  ipc.mockReturnValueOnce(oldRead)
    .mockResolvedValueOnce({ ...unlinked, state: "authorized", interval_state: "empty" });
  const { rerender } = render(<PeerMonitoringDetails {...selected} />);
  rerender(<PeerMonitoringDetails {...selected} fingerprint={"b".repeat(64)} />);
  expect(await screen.findByText("Authorized")).toBeVisible();

  await act(async () => { finishOldRead(unlinked); });
  expect(screen.getByText("Authorized")).toBeVisible();
  expect(screen.getByText(/No counter interval has been committed/)).toBeVisible();
  expect(screen.queryByText(/Warming up|authorization period is unknown/)).toBeNull();
});

it("keeps registry revocation visible when a status read claims monitoring is active", async () => {
  const revoked: PeerMonitoring = {
    ...unlinked, state: "device_revoked", host_authorized: false, endpoint_authorized: false,
    os_permission: "unknown", source_state: "unknown",
  };
  ipc.mockResolvedValueOnce(unlinked).mockResolvedValueOnce(revoked).mockResolvedValueOnce(unlinked);
  const { container } = render(<PeerMonitoringDetails {...selected} revoked />);
  expect(screen.getByText("Device revoked")).toBeVisible();
  expect(await screen.findByText("This device’s monitoring status is unavailable.")).toBeVisible();
  expect(container.querySelector("time")).toBeNull();
  expect(screen.queryByText("Warming up")).toBeNull();

  fireEvent.click(screen.getByRole("button", { name: "Retry peer status" }));
  await screen.findByText(/authorization period is unknown/);
  const readAt = container.querySelector("time")!.dateTime;
  fireEvent.click(screen.getByRole("button", { name: "Refresh peer status" }));
  expect(await screen.findByText(/evidence below is stale/)).toBeVisible();
  expect(screen.getByText("Device revoked")).toBeVisible();
  expect(screen.queryByText("Warming up")).toBeNull();
  expect(container.querySelector("time")).toHaveAttribute("datetime", readAt);
});

it("clears the last read when native code reports retirement before the generation prop changes", async () => {
  ipc.mockResolvedValueOnce(unlinked).mockRejectedValueOnce("peer_monitoring_stale");
  const { container } = render(<PeerMonitoringDetails {...selected} />);
  await screen.findByText("Warming up");
  fireEvent.click(screen.getByRole("button", { name: "Refresh peer status" }));
  expect(await screen.findByText("This device’s monitoring status is unavailable.")).toBeVisible();
  expect(container.querySelector("time")).toBeNull();
  expect(screen.queryByText("Warming up")).toBeNull();
});

it("shows failed history as unavailable without presenting an empty interval or a grant-period claim", async () => {
  const { interval_state: _missingHistory, ...incomplete } = unlinked;
  ipc.mockResolvedValueOnce(incomplete);
  const { container } = render(<PeerMonitoringDetails {...selected} />);
  expect(await screen.findByText("This device’s monitoring status is unavailable.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Retry peer status" })).toBeEnabled();
  expect(screen.queryByText(/counter interval|authorization period/)).toBeNull();
  expect(container.querySelector("time")).toBeNull();
});

it("validates native host approval and refreshes the selected peer with protocol V2", async () => {
  const pending = { ...unlinked, state: "authorization_pending", endpoint_authorized: false,
    os_permission: "unknown", source_state: "unknown", interval_state: "empty" };
  const unapproved = { ...pending, state: "enrolled_not_authorized", host_authorized: false, grant_recorded: false };
  const { version: _v2, ...approval } = pending;
  ipc.mockResolvedValueOnce(unapproved).mockResolvedValueOnce(approval).mockResolvedValueOnce(pending);
  render(<PeerMonitoringDetails {...selected} />);
  fireEvent.click(await screen.findByRole("button", { name: "Approve endpoint counters" }));
  expect(await screen.findByText("Host counter approval recorded.")).toBeVisible();
  expect(await screen.findByText("Awaiting approval")).toBeVisible();
  const selector = { generation: selected.generation, endpointId: selected.endpointId };
  expect(ipc.mock.calls).toEqual([["danie_peer_monitoring", { ...selector, version: 2 }],
    ["danie_peer_approve_host", selector], ["danie_peer_monitoring", { ...selector, version: 2 }]]);
});

it("binds reference approval to the displayed current period and exact committed cutoff", async () => {
  const authorizationId = "09264fc2-79ff-4622-bb63-2c3d0d6bbcd6";
  const linked = { ...unlinked, interval_state: "linked", authorization_id: authorizationId,
    first_interval: { sequence: 2, start_ms: 10, end_ms: 20, available_at_ms: 21, evidence_id: "b".repeat(64) } };
  ipc.mockResolvedValueOnce(linked).mockResolvedValueOnce({
    runtime_generation: selected.generation, endpoint_id: selected.endpointId, authorization_id: authorizationId,
    through_sequence: 8, admitted: 4,
  }).mockResolvedValueOnce(linked);
  render(<PeerMonitoringDetails {...selected} />);
  const cutoff = await screen.findByRole("textbox", { name: "Reference cutoff sequence" });
  expect(cutoff).toHaveValue("2");
  fireEvent.change(cutoff, { target: { value: "1" } });
  const approve = screen.getByRole("button", { name: "Approve reference samples" });
  expect(approve).toBeDisabled();
  expect(screen.getByText(linked.first_interval.evidence_id)).toBeVisible();
  fireEvent.change(cutoff, { target: { value: "8" } });
  fireEvent.click(approve);
  expect(ipc).toHaveBeenCalledWith("danie_reference_approve", { generation: selected.generation,
    endpointId: selected.endpointId, authorizationId, throughSequence: 8 });
  expect(await screen.findByText("4 eligible reference samples admitted through sequence 8.")).toBeVisible();
});
