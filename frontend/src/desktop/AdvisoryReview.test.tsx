/**
 * [INPUT]: Uses the review controls and history with synthetic native replies.
 * [OUTPUT]: Verifies explicit saves, generation retirement, cancellation, and read-only receipt recovery.
 * [POS]: Exercises the advisory workflow without starting the engine.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AdvisoryDecisionControls, AdvisoryReviewHistory } from "./AdvisoryReview";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.mocked(invoke).mockReset();
});

const offer = { proposal_id: "a".repeat(32), finding_id: "finding-1", asset_id: "asset-1" };
const record = {
  ...offer, decision: "reviewed", target_id: "asset-1", snapshot_id: "b".repeat(64),
  operation_id: "remove_recorded_exposure", decided_at_ms: 1700000000000,
};

it("saves and reads decisions only after the corresponding user action", async () => {
  const onSaved = vi.fn();
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "desktop_save_advisory_review") return record;
    if (command === "desktop_advisory_review_history") return { records: [record], next_cursor: null };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<>
    <AdvisoryDecisionControls offer={offer} generation={7} onSaved={onSaved} />
    <AdvisoryReviewHistory generation={7} revision={0} />
  </>);
  expect(invoke).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
  expect(await screen.findByRole("status")).toHaveTextContent("Decision saved locally");
  expect(onSaved).toHaveBeenCalledOnce();
  expect(invoke).toHaveBeenCalledWith("desktop_save_advisory_review", {
    generation: 7, request: { proposal_id: offer.proposal_id, decision: "reviewed" },
  });
  fireEvent.click(screen.getByRole("button", { name: "View advisory review history" }));
  expect(await screen.findByText("Reviewed · Review recorded exposure")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("desktop_advisory_review_history", { generation: 7, after: null });
});

it("requires a fresh preview when the sidecar rejects a stale decision", async () => {
  const onSaved = vi.fn();
  vi.mocked(invoke).mockRejectedValue("stale_review");
  render(<AdvisoryDecisionControls offer={offer} generation={8} onSaved={onSaved} />);
  fireEvent.click(screen.getByRole("button", { name: "Dismiss proposal" }));
  expect(await screen.findByText(/Run the preview again before reviewing/)).toBeVisible();
  expect(onSaved).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: "Mark reviewed" })).toBeNull();
});

it("reconciles an uncertain result using only the exact proposal and decision", async () => {
  const onSaved = vi.fn();
  vi.mocked(invoke).mockRejectedValueOnce("engine_unavailable").mockResolvedValueOnce(record);
  render(<AdvisoryDecisionControls offer={offer} generation={8} onSaved={onSaved} />);
  fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The decision could not be verified");
  expect(screen.queryByRole("button", { name: "Dismiss proposal" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Check decision receipt" }));
  await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent("Decision saved locally"));
  expect(onSaved).toHaveBeenCalledOnce();
  const request = { proposal_id: offer.proposal_id, decision: "reviewed" };
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["desktop_save_advisory_review", { generation: 8, request }],
    ["desktop_save_advisory_review", { generation: 8, request, receiptOnly: true }],
  ]);
});

it("shows a missing receipt without preparing a new decision for the same preview", async () => {
  const onSaved = vi.fn();
  vi.mocked(invoke).mockRejectedValueOnce("engine_unavailable").mockRejectedValueOnce("stale_review");
  render(<AdvisoryDecisionControls offer={offer} generation={8} onSaved={onSaved} />);
  fireEvent.click(screen.getByRole("button", { name: "Dismiss proposal" }));
  fireEvent.click(await screen.findByRole("button", { name: "Check decision receipt" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("No matching decision receipt is saved");
  expect(screen.queryByRole("button", { name: "Mark reviewed" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Dismiss proposal" })).toBeNull();
  expect(onSaved).not.toHaveBeenCalled();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["desktop_save_advisory_review", { generation: 8, request: { proposal_id: offer.proposal_id, decision: "dismissed" } }],
    ["desktop_save_advisory_review", {
      generation: 8, request: { proposal_id: offer.proposal_id, decision: "dismissed" }, receiptOnly: true,
    }],
  ]);
});

it("ignores a receipt check that completes after the ready generation changes", async () => {
  const onSaved = vi.fn();
  let resolveReceipt = (_record: unknown) => {};
  vi.mocked(invoke).mockRejectedValueOnce("engine_unavailable");
  vi.mocked(invoke).mockImplementationOnce(() => new Promise((resolve) => { resolveReceipt = resolve; }));
  const { rerender } = render(<AdvisoryDecisionControls offer={offer} generation={7} onSaved={onSaved} />);
  fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
  fireEvent.click(await screen.findByRole("button", { name: "Check decision receipt" }));
  expect(screen.getByRole("status")).toHaveTextContent("Checking the local decision receipt");
  rerender(<AdvisoryDecisionControls offer={offer} generation={8} onSaved={onSaved} />);
  await act(async () => resolveReceipt(record));
  expect(onSaved).not.toHaveBeenCalled();
  expect(screen.getByRole("button", { name: "Mark reviewed" })).toBeEnabled();
});

it("dismisses a cancelled native confirmation without marking the decision saved", async () => {
  const onSaved = vi.fn();
  vi.mocked(invoke).mockRejectedValueOnce("review_cancelled");
  render(<AdvisoryDecisionControls offer={offer} generation={8} onSaved={onSaved} />);
  fireEvent.click(screen.getByRole("button", { name: "Dismiss proposal" }));
  expect(await screen.findByText("Decision cancelled.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Dismiss proposal" })).toBeEnabled();
  expect(onSaved).not.toHaveBeenCalled();
});

it("rejects mismatched receipts and ignores a reply from a retired generation", async () => {
  const onSaved = vi.fn();
  let resolveOld = (_record: unknown) => {};
  vi.mocked(invoke).mockImplementationOnce(() => new Promise((resolve) => { resolveOld = resolve; }));
  vi.mocked(invoke).mockResolvedValueOnce({ ...record, finding_id: "other-finding" });
  const { rerender } = render(<AdvisoryDecisionControls offer={offer} generation={7} onSaved={onSaved} />);
  fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
  rerender(<AdvisoryDecisionControls offer={offer} generation={8} onSaved={onSaved} />);
  await act(async () => resolveOld(record));
  expect(onSaved).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Mark reviewed" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The decision could not be verified");
  expect(onSaved).not.toHaveBeenCalled();
});
