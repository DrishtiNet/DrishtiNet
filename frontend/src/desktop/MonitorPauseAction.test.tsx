/**
 * [INPUT]: Receives synthetic monitor state and bounded native pause replies.
 * [OUTPUT]: Verifies explicit consent, receipt lookup, historical outcomes across monitor epochs and generation isolation.
 * [POS]: Exercises the Monitoring renderer's audited pause controls without opening native dialogs.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { MonitorPauseAction } from "./MonitorPauseAction";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.mocked(invoke).mockReset();
});

const offer = { proposal_id: "113e4567-e89b-42d3-a456-326614174000", message: "Pause monitoring on en0. A new session requires fresh native approval." };
const receipt = { status: "verified", receipt_id: "223e4567-e89b-42d3-b456-326614174000" };
const verifiedMessage = `The audit verified the approved pause. Receipt ${receipt.receipt_id}.`;

function deferred() {
  let resolve = (_value: unknown) => {};
  const promise = new Promise((finish) => { resolve = finish; });
  return { promise, resolve };
}

function request(generation: number) {
  return { request: { generation, action: "pause_own_monitor", revision: 1, parameters: {} } };
}

function scope(generation: number) {
  return { generation, proposalId: offer.proposal_id };
}

async function prepare() {
  fireEvent.click(screen.getByRole("button", { name: "Preview audited pause" }));
  return screen.findByRole("button", { name: "Continue to native confirmation" });
}

it("requires separate preview and confirmation actions and keeps the verified receipt when monitoring pauses", async () => {
  const result = deferred();
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockReturnValueOnce(result.promise);
  const { rerender } = render(<MonitorPauseAction generation={7} runningEpoch="4" />);
  expect(invoke).not.toHaveBeenCalled();

  const confirm = await prepare();
  expect(confirm).toHaveAccessibleDescription(offer.message);
  expect(vi.mocked(invoke).mock.calls).toEqual([["monitor_pause_preview", request(7)]]);
  fireEvent.click(confirm);
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for native pause confirmation and verification");

  rerender(<MonitorPauseAction generation={7} runningEpoch={null} />);
  await act(async () => result.resolve(receipt));
  expect(screen.getByRole("status")).toHaveTextContent(verifiedMessage);
  expect(screen.queryByRole("button", { name: "Preview audited pause" })).toBeNull();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(7)],
    ["monitor_pause_confirm", scope(7)],
  ]);
});

it("preserves a verified pause as history when a replacement monitoring epoch starts", async () => {
  const result = deferred();
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockReturnValueOnce(result.promise);
  const { rerender } = render(<MonitorPauseAction generation={7} runningEpoch="4" />);
  fireEvent.click(await prepare());

  rerender(<MonitorPauseAction generation={7} runningEpoch={null} />);
  await act(async () => result.resolve(receipt));
  expect(screen.getByRole("status")).toHaveTextContent(verifiedMessage);

  rerender(<MonitorPauseAction generation={7} runningEpoch="6" />);
  expect(screen.getByRole("status")).toHaveTextContent(verifiedMessage);
  expect(screen.queryByText(/^Monitoring paused\./)).toBeNull();
  expect(screen.getByRole("button", { name: "Preview audited pause" })).toBeEnabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(7)],
    ["monitor_pause_confirm", scope(7)],
  ]);
});

it("reports native denial with no audit receipt and allows a fresh preview", async () => {
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockResolvedValueOnce({ status: "rejected", reason: "cancelled" });
  render(<MonitorPauseAction generation={8} runningEpoch="4" />);
  fireEvent.click(await prepare());
  expect(await screen.findByText("Pause cancelled.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Preview audited pause" })).toBeEnabled();
  expect(screen.queryByRole("button", { name: "Check pause audit receipt" })).toBeNull();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(8)],
    ["monitor_pause_confirm", scope(8)],
  ]);
});

it("discards a preview explicitly and retires one scoped to a replaced monitor session", async () => {
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockResolvedValueOnce(undefined)
    .mockResolvedValueOnce(offer).mockResolvedValueOnce(undefined);
  const { rerender } = render(<MonitorPauseAction generation={9} runningEpoch="4" />);
  await prepare();
  fireEvent.click(screen.getByRole("button", { name: "Discard preview" }));
  expect(await screen.findByRole("button", { name: "Preview audited pause" })).toBeEnabled();
  await prepare();
  rerender(<MonitorPauseAction generation={9} runningEpoch="5" />);
  expect(screen.queryByRole("button", { name: "Continue to native confirmation" })).toBeNull();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(9)], ["monitor_pause_cancel", scope(9)],
    ["monitor_pause_preview", request(9)], ["monitor_pause_cancel", scope(9)],
  ]);
});

it("discards a delayed preview after generation replacement and keeps the replacement idle", async () => {
  const preview = deferred();
  vi.mocked(invoke).mockReturnValueOnce(preview.promise).mockResolvedValueOnce(undefined);
  const { rerender } = render(<MonitorPauseAction generation={10} runningEpoch="4" />);
  fireEvent.click(screen.getByRole("button", { name: "Preview audited pause" }));
  rerender(<MonitorPauseAction generation={11} runningEpoch="4" />);
  await act(async () => preview.resolve(offer));
  expect(screen.queryByText(offer.message)).toBeNull();
  expect(screen.getByRole("button", { name: "Preview audited pause" })).toBeEnabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(10)], ["monitor_pause_cancel", scope(10)],
  ]);
});

it("reconciles the exact unresolved audit after returning to Monitoring without confirming again", async () => {
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockResolvedValueOnce({ status: "audit_unavailable" })
    .mockResolvedValueOnce(receipt);
  const first = render(<MonitorPauseAction generation={12} runningEpoch="4" />);
  fireEvent.click(await prepare());
  expect(await screen.findByRole("alert")).toHaveTextContent("The pause audit could not be verified");
  first.unmount();

  render(<MonitorPauseAction generation={12} runningEpoch={null} />);
  fireEvent.click(screen.getByRole("button", { name: "Check pause audit receipt" }));
  expect(await screen.findByText(verifiedMessage)).toBeVisible();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(12)], ["monitor_pause_confirm", scope(12)],
    ["monitor_pause_check_audit", scope(12)],
  ]);
});

it("reattaches an in-flight confirmation on same-generation remount and clears a terminal outcome", async () => {
  const result = deferred();
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockReturnValueOnce(result.promise).mockResolvedValueOnce(undefined);
  const first = render(<MonitorPauseAction generation={13} runningEpoch="4" />);
  fireEvent.click(await prepare());
  first.unmount();
  const second = render(<MonitorPauseAction generation={13} runningEpoch={null} />);
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for native pause confirmation and verification");
  await act(async () => result.resolve({ status: "failed", reason: "cancelled" }));
  expect(screen.getByRole("alert")).toHaveTextContent("The pause was cancelled before the transition");
  second.unmount();

  render(<MonitorPauseAction generation={13} runningEpoch="5" />);
  expect(screen.getByRole("button", { name: "Preview audited pause" })).toBeEnabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(13)], ["monitor_pause_confirm", scope(13)],
    ["monitor_pause_cancel", scope(13)],
  ]);
});

it("ignores an old-generation receipt and retains fresh controls only for the replacement engine", async () => {
  const result = deferred();
  vi.mocked(invoke).mockResolvedValueOnce(offer).mockReturnValueOnce(result.promise).mockResolvedValueOnce(undefined);
  const { rerender } = render(<MonitorPauseAction generation={14} runningEpoch="4" />);
  fireEvent.click(await prepare());
  rerender(<MonitorPauseAction generation={15} runningEpoch="4" />);
  await act(async () => result.resolve(receipt));
  expect(screen.queryByText(/Audit receipt/)).toBeNull();
  expect(screen.getByRole("button", { name: "Preview audited pause" })).toBeEnabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["monitor_pause_preview", request(14)], ["monitor_pause_confirm", scope(14)],
    ["monitor_pause_cancel", scope(14)],
  ]);
});

it("discards overlong preview content and rejects extra receipt fields", async () => {
  vi.mocked(invoke).mockResolvedValueOnce({ ...offer, message: "x".repeat(1025) }).mockResolvedValueOnce(undefined)
    .mockResolvedValueOnce(offer).mockResolvedValueOnce({ ...receipt, unexpected: "foreign field" })
    .mockResolvedValueOnce({ status: "interrupted", reason: "interrupted" });
  render(<MonitorPauseAction generation={16} runningEpoch="4" />);
  fireEvent.click(screen.getByRole("button", { name: "Preview audited pause" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The pause preview is unavailable");
  expect(invoke).toHaveBeenCalledWith("monitor_pause_cancel", scope(16));

  fireEvent.click(await prepare());
  expect(await screen.findByRole("alert")).toHaveTextContent("The pause audit could not be verified");
  expect(screen.queryByText(/foreign field/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Check pause audit receipt" }));
  await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("The pause attempt was interrupted"));
  expect(screen.queryByRole("button", { name: "Check pause audit receipt" })).toBeNull();
});
