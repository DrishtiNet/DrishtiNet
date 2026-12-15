/**
 * [INPUT]: Supplies revision-scoped native replies for one enrolled endpoint.
 * [OUTPUT]: Checks consent, manifest selection, and the independent evaluation gate.
 * [POS]: Tests the renderer commands without opening a native consent dialog or evaluating live evidence.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerTrainingControls } from "./PeerTrainingControls";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const endpointId = "10000000-0000-4000-a000-000000000001";
const consent = "20000000-0000-4000-a000-000000000002";
const generation = 11;
const fingerprint = "ab".repeat(32);
const header = { version: 1, runtime_generation: generation, endpoint_id: endpointId };
const off = { ...header, state: "off", consent_id: null, cutoff_ms: null, expires_at_ms: null, manifest: null };
const allowed = { ...header, state: "allowed", consent_id: consent,
  cutoff_ms: 1_800_000_000_000, expires_at_ms: 1_800_000_900_000, manifest: null };
const manifest = { id: "ef".repeat(32), input_count: 122, valid: true, candidate_digest: null, evaluation: null };

it("uses the current credential and exact consent for separate training actions", async () => {
  ipc.mockResolvedValueOnce(off).mockResolvedValueOnce(allowed).mockResolvedValueOnce({ ...allowed, manifest })
    .mockResolvedValueOnce({ ...allowed, manifest: { ...manifest,
      candidate_digest: fingerprint, evaluation: "independent_cohort_required" } });
  render(<PeerTrainingControls generation={generation} endpointId={endpointId} fingerprint={fingerprint} />);
  expect(ipc).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Read training status" }));
  fireEvent.click(await screen.findByRole("button", { name: "Review training consent" }));
  expect(ipc).toHaveBeenCalledWith("danie_training", { generation, endpointId, action: "approve", fingerprint, consentId: null });
  fireEvent.click(await screen.findByRole("button", { name: "Prepare training manifest" }));
  expect(ipc).toHaveBeenCalledWith("danie_training", { generation, endpointId, action: "manifest", fingerprint: null, consentId: consent });
  fireEvent.click(await screen.findByRole("button", { name: "Build local candidate" }));
  expect(await screen.findByText(/independent labeled cohort is required/)).toBeVisible();
  expect(screen.getByText(manifest.id)).toBeVisible();
  expect(screen.getByText("Training evidence cutoff").nextElementSibling?.querySelector("time"))
    .toHaveAttribute("datetime", new Date(allowed.cutoff_ms).toISOString());
  expect(screen.queryByRole("button", { name: "Evaluate local candidate" })).toBeNull();
});

it("drops a training reply from a different generation", async () => {
  ipc.mockResolvedValueOnce({ ...allowed, runtime_generation: generation + 1 });
  render(<PeerTrainingControls generation={generation} endpointId={endpointId} fingerprint={fingerprint} />);
  fireEvent.click(screen.getByRole("button", { name: "Read training status" }));
  expect(await screen.findByRole("alert")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Prepare training manifest" })).toBeNull();
});

it("preserves the selected candidate when native evaluation approval is denied", async () => {
  const candidate = { ...manifest, candidate_digest: "cd".repeat(32), evaluation: "ready" };
  ipc.mockResolvedValueOnce({ ...allowed, manifest: candidate }).mockResolvedValueOnce(null);
  render(<PeerTrainingControls generation={generation} endpointId={endpointId} fingerprint={fingerprint} />);
  fireEvent.click(screen.getByRole("button", { name: "Read training status" }));
  fireEvent.click(await screen.findByRole("button", { name: "Evaluate local candidate" }));
  expect(ipc).toHaveBeenLastCalledWith("danie_training", {
    generation, endpointId, action: "evaluate", fingerprint: null, consentId: consent,
  });
  expect(await screen.findByText(candidate.candidate_digest)).toBeVisible();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("requests distinct schedule consent then stops exactly the admitted plan", async () => {
  const candidate = { ...manifest, candidate_digest: "cd".repeat(32), evaluation: "ready" };
  const binding = { consent_id: consent, candidate_digest: candidate.candidate_digest, operation_count: 2 };
  const scheduleId = "30000000-0000-4000-a000-000000000003";
  const plan = { schedule_id: scheduleId, offer: binding };
  ipc.mockResolvedValueOnce({ ...allowed, manifest: candidate })
    .mockResolvedValueOnce({ ...header, offer: binding, schedule: { state: "off", plan: null, cycles: [] } })
    .mockResolvedValueOnce({ ...header, offer: null, schedule: { state: "scheduled", plan, cycles: [] } })
    .mockResolvedValueOnce({ ...header, offer: null, schedule: { state: "stopped", plan, cycles: [] } });
  render(<PeerTrainingControls generation={generation} endpointId={endpointId} fingerprint={fingerprint} />);
  fireEvent.click(screen.getByRole("button", { name: "Read training status" }));
  fireEvent.click(await screen.findByRole("button", { name: "Read evaluation schedule" }));
  fireEvent.click(await screen.findByRole("button", { name: "Review evaluation schedule" }));
  expect(ipc).toHaveBeenLastCalledWith("danie_evaluation_schedule", {
    generation, endpointId, action: "arm", scheduleId: null,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Stop scheduled evaluation" }));
  expect(ipc).toHaveBeenLastCalledWith("danie_evaluation_schedule", {
    generation, endpointId, action: "stop", scheduleId,
  });
  expect(await screen.findByText("Scheduled evaluation stopped.")).toBeVisible();
});
