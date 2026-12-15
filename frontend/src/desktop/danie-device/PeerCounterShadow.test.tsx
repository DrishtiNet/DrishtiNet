/**
 * [INPUT]: Synthetic pending, scored and foreign-device IPC replies.
 * [OUTPUT]: Checks the local explanation's exact evidence, unknown targets, malformed provenance and generation fencing.
 * [POS]: Verifies the renderer without creating native telemetry sessions.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerCounterShadow } from "./PeerCounterShadow";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());
const endpointId = "00000000-0000-4000-8000-000000000001";
const modelDigest = "a".repeat(64);
const pendingPrior = "b".repeat(64);
const scoredPrior = "c".repeat(64);
const scoredTarget = "3".repeat(64);
const reply = {
  endpoint_id: endpointId, profile: "P", schema: "danie-prediction-shadow-v1",
  calibration_claim: "uncalibrated_shadow", confirmed_attack: false,
  records: [
    { forecast_id: "1".repeat(64), target_id: null, state: "pending_target",
      forecast: { model_digest: modelDigest, prior_id: pendingPrior, target_start_ms: 4000, target_end_ms: 6000 },
      evaluation: null },
    { forecast_id: "2".repeat(64), target_id: scoredTarget, state: "eligible_shadow",
      forecast: { model_digest: modelDigest, prior_id: scoredPrior, target_start_ms: 2000, target_end_ms: 4000 },
      evaluation: { score: 0.125 } },
  ],
};

it("requests only the selected peer and identifies uncalibrated scores and pending targets", async () => {
  ipc.mockResolvedValue(reply);
  const selectTarget = vi.fn();
  render(<PeerCounterShadow generation={2} endpointId={endpointId} onSelectEvidence={selectTarget} />);
  fireEvent.click(screen.getByRole("button", { name: "Read counter shadow forecasts" }));
  expect(ipc).toHaveBeenCalledWith("desktop_counter_shadow", { generation: 2, endpointId });
  expect(await screen.findByText("Uncalibrated shadow results")).toBeVisible();
  expect(screen.getByText(/Waiting for target/)).toBeVisible();
  expect(screen.getByText(/Residual 0.125/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Use forecast target in shadow fusion" }));
  expect(selectTarget).toHaveBeenCalledWith(scoredTarget);
});

it("explains the retained provenance and leaves a pending target unknown without another read", async () => {
  ipc.mockResolvedValue(reply);
  render(<PeerCounterShadow generation={2} endpointId={endpointId} />);
  fireEvent.click(screen.getByRole("button", { name: "Read counter shadow forecasts" }));
  const forecastRows = await screen.findAllByRole("listitem");
  fireEvent.click(within(forecastRows[0]).getByText("Explain forecast evidence"));
  const pending = await within(forecastRows[0]).findByLabelText("Local evidence report");
  expect(pending).toHaveTextContent(pendingPrior);
  expect(pending).toHaveTextContent("1970-01-01T00:00:04.000Z to 1970-01-01T00:00:06.000Z");
  expect(pending).toHaveTextContent("Matched committed counter evidenceUnavailable");
  expect(within(forecastRows[0]).getByText(/matching committed counter is still pending/)).toBeVisible();
  fireEvent.click(within(forecastRows[1]).getByText("Explain forecast evidence"));
  const scored = await within(forecastRows[1]).findByLabelText("Local evidence report");
  expect(scored).toHaveTextContent(modelDigest);
  expect(scored).toHaveTextContent(scoredPrior);
  expect(scored).toHaveTextContent(scoredTarget);
  expect(within(forecastRows[1]).getByText(/uncalibrated residual is for research/)).toBeVisible();
  expect(ipc).toHaveBeenCalledTimes(1);
});

it("rejects malformed provenance and an alleged target identical to its prior observation", async () => {
  const pending = reply.records[0];
  const scored = reply.records[1];
  ipc.mockResolvedValueOnce({ ...reply, records: [
    { ...pending, forecast: { ...pending.forecast, prior_id: "embedded instructions" } },
  ] }).mockResolvedValueOnce({ ...reply, records: [
    { ...scored, target_id: scoredPrior },
  ] });
  render(<PeerCounterShadow generation={2} endpointId={endpointId} />);
  const read = screen.getByRole("button", { name: "Read counter shadow forecasts" });
  for (const _ of [1, 2]) {
    fireEvent.click(read);
    expect(await screen.findByRole("alert")).toHaveTextContent("Counter forecasts are unavailable.");
    expect(screen.queryByText("Explain forecast evidence")).not.toBeInTheDocument();
  }
});

it("clears a loaded explanation and discards a late reply after generation replacement", async () => {
  ipc.mockResolvedValueOnce(reply);
  const { rerender } = render(<PeerCounterShadow generation={2} endpointId={endpointId} />);
  fireEvent.click(screen.getByRole("button", { name: "Read counter shadow forecasts" }));
  expect(await screen.findByText("Uncalibrated shadow results")).toBeVisible();

  let finish: (value: unknown) => void = () => {};
  ipc.mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
  rerender(<PeerCounterShadow generation={3} endpointId={endpointId} />);
  expect(screen.queryByText("Explain forecast evidence")).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Read counter shadow forecasts" }));
  rerender(<PeerCounterShadow generation={4} endpointId={endpointId} />);
  await act(async () => finish(reply));
  expect(screen.queryByText("Uncalibrated shadow results")).not.toBeInTheDocument();
});

it("rejects another peer's reply", async () => {
  ipc.mockResolvedValue({ ...reply, endpoint_id: "00000000-0000-4000-8000-000000000002" });
  render(<PeerCounterShadow generation={2} endpointId={endpointId} />);
  fireEvent.click(screen.getByRole("button", { name: "Read counter shadow forecasts" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Counter forecasts are unavailable.");
});
