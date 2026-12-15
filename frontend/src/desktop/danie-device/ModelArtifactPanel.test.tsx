/**
 * [INPUT]: Returns scoped model status and native rollback receipts through synthetic IPC.
 * [OUTPUT]: Checks rollback reconciliation, independent receipt visibility and exact served-digest comparisons.
 * [POS]: Exercises the operator workflow without changing a real model or opening native dialogs.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { ModelArtifactPanel } from "./ModelArtifactPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const generation = 11;
const active = "ab".repeat(32);
const defaults = "cd".repeat(32);
const approvalId = "20000000-0000-4000-a000-000000000002";
const scope = { runtime_generation: generation, calibration_claim: "lab_only" };
const served = { ...scope, active_digest: active, artifact_loaded: true, model_revision: 1 };
const rolledBack = { result: "committed", receipt: {
  approval_id: approvalId, action: "rollback", active_digest: defaults, previous_digest: active,
  runtime_generation: generation, committed_runtime_generation: generation, reactivated_training: false,
} };

function deferredStatus() {
  let resolve = (_value: unknown) => {};
  let reject = (_reason: Error) => {};
  const promise = new Promise((done, fail) => { resolve = done; reject = fail; });
  return { promise, resolve, reject };
}

it("reconciles a rollback by approval ID and disables rollback after the built-in detector is restored", async () => {
  ipc.mockResolvedValueOnce(served)
    .mockResolvedValueOnce({ result: "uncertain", approval_id: approvalId, runtime_generation: generation })
    .mockResolvedValueOnce(rolledBack)
    .mockResolvedValueOnce({ ...scope, active_digest: defaults, artifact_loaded: false, model_revision: 2 });

  render(<ModelArtifactPanel generation={generation} />);
  const rollback = await screen.findByRole("button", { name: "Request rollback" });
  expect(rollback).toBeEnabled();
  fireEvent.click(rollback);
  fireEvent.click(await screen.findByRole("button", { name: "Read saved model receipt" }));
  expect(ipc).toHaveBeenNthCalledWith(3, "danie_model_change", {
    generation, action: "rollback", candidateDigest: null, approvalId,
  });
  expect(await screen.findByText("Built-in detector · revision 2")).toBeVisible();
  expect(screen.getByRole("button", { name: "Request rollback" })).toBeDisabled();
  fireEvent.click(screen.getByText("Explain served model and receipt"));
  const report = await screen.findByLabelText("Local evidence report");
  expect(report).toHaveTextContent(approvalId);
  expect(report).toHaveTextContent("Laboratory only");
  expect(report).toHaveTextContent(`Prior model digest${active}`);
  expect(within(report).getByText("Matches the latest served digest")).toBeVisible();
  expect(ipc).toHaveBeenCalledTimes(4);
});

it("keeps the verified receipt while status is pending or unavailable and compares only the fresh retry", async () => {
  const refresh = deferredStatus();
  const newer = "ef".repeat(32);
  ipc.mockResolvedValueOnce(served)
    .mockResolvedValueOnce(rolledBack)
    .mockReturnValueOnce(refresh.promise)
    .mockResolvedValueOnce({ ...scope, active_digest: newer, artifact_loaded: true, model_revision: 3 });

  render(<ModelArtifactPanel generation={generation} />);
  fireEvent.click(await screen.findByText("Explain served model and receipt"));
  fireEvent.click(screen.getByRole("button", { name: "Request rollback" }));
  expect(await screen.findByText("Reading the served artifact…")).toBeVisible();
  const report = await screen.findByLabelText("Local evidence report");
  expect(report).toHaveTextContent(`Approval receipt${approvalId}`);
  expect(report).toHaveTextContent(`Digest selected by receipt${defaults}`);
  expect(report).toHaveTextContent("Served model digestUnavailable");
  expect(within(report).getByText("Served digest unavailable")).toBeVisible();

  await act(async () => { refresh.reject(new Error("status unavailable")); });
  expect(screen.getByText("Artifact status unavailable.")).toBeVisible();
  expect(report).toHaveTextContent(`Approval receipt${approvalId}`);
  expect(within(report).getByText("Served digest unavailable")).toBeVisible();

  fireEvent.click(screen.getByRole("button", { name: "Retry artifact status" }));
  expect(await within(report).findByText("Differs from the latest served digest")).toBeVisible();
  expect(report).toHaveTextContent(`Served model digest${newer}`);
  expect(report).toHaveTextContent(`Digest selected by receipt${defaults}`);
  expect(ipc.mock.calls.map(([command]) => command)).toEqual([
    "danie_model_status", "danie_model_change", "danie_model_status", "danie_model_status",
  ]);
});

it("retires the receipt and pending artifact refresh when the ready generation changes", async () => {
  const oldRefresh = deferredStatus();
  const replacement = "12".repeat(32);
  ipc.mockResolvedValueOnce(served)
    .mockResolvedValueOnce(rolledBack)
    .mockReturnValueOnce(oldRefresh.promise)
    .mockResolvedValueOnce({ ...served, runtime_generation: generation + 1, active_digest: replacement });

  const { rerender } = render(<ModelArtifactPanel generation={generation} />);
  fireEvent.click(await screen.findByRole("button", { name: "Request rollback" }));
  expect(await screen.findByText("Reading the served artifact…")).toBeVisible();
  fireEvent.click(screen.getByText("Explain served model and receipt"));
  expect(await screen.findByText(approvalId)).toBeVisible();

  rerender(<ModelArtifactPanel generation={generation + 1} />);
  expect(await screen.findByText(replacement)).toBeVisible();
  await act(async () => { oldRefresh.resolve({ ...served, active_digest: defaults }); });
  fireEvent.click(screen.getByText("Explain served model and receipt"));
  const report = await screen.findByLabelText("Local evidence report");
  expect(report).toHaveTextContent(`Served model digest${replacement}`);
  expect(report).not.toHaveTextContent(approvalId);
  expect(report).not.toHaveTextContent(defaults);
  expect(screen.queryByText("Receipt digest comparison")).not.toBeInTheDocument();
  expect(ipc).toHaveBeenNthCalledWith(4, "danie_model_status", { generation: generation + 1 });
});
