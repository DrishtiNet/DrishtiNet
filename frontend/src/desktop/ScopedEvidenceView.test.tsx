/**
 * [INPUT]: Synthetic native active workspace selections and engine generations.
 * [OUTPUT]: Tests the primary workspace gate for the package review view.
 * [POS]: Keeps recovery and stale native replies from exposing a primary-only operation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import { readRecoverySelection } from "./recovery/recoveryClient";
import type { RecoveredWorkspaceSelection } from "./recovery/RecoveredWorkspacePanel";
import { ScopedEvidenceView } from "./ScopedEvidenceView";

vi.mock("./recovery/recoveryClient", () => ({ readRecoverySelection: vi.fn() }));
vi.mock("./EvidenceGraphPanel", () => ({
  EvidenceGraphPanel: ({ allowAssetPackageReview }: { allowAssetPackageReview?: boolean }) => (
    <h2>{allowAssetPackageReview ? "Package review available" : "Stored evidence available"}</h2>
  ),
}));

const primary = {
  active_recovery_id: null, active_paired_recovery_id: null, active_selection_invalid: false,
  next_launch_recovery_id: null, next_launch_paired_recovery_id: null, next_selection_invalid: false,
  recovery_ids: [], listing_unavailable: false, truncated: false,
} satisfies RecoveredWorkspaceSelection;

beforeEach(() => vi.mocked(readRecoverySelection).mockReset());

it("enables package review for a confirmed active primary workspace even with a scheduled recovery", async () => {
  vi.mocked(readRecoverySelection).mockResolvedValue({ ...primary, next_launch_paired_recovery_id: "future" });
  render(<ScopedEvidenceView generation={2} />);
  expect(screen.getByRole("heading", { name: "Stored evidence available" })).toBeVisible();
  expect(await screen.findByRole("heading", { name: "Package review available" })).toBeVisible();
});

it.each([
  { ...primary, active_recovery_id: "ordinary" },
  { ...primary, active_paired_recovery_id: "paired" },
  { ...primary, active_selection_invalid: true },
  { ...primary, active_paired_recovery_id: undefined },
])("preserves read-only Evidence for non-primary or unverified active selections", async (selection) => {
  vi.mocked(readRecoverySelection).mockResolvedValue(selection);
  await act(async () => { render(<ScopedEvidenceView generation={2} />); });
  expect(screen.getByRole("heading", { name: "Stored evidence available" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Package review available" })).toBeNull();
});

it("discards a delayed primary result after the engine generation changes", async () => {
  let confirmOld: (selection: RecoveredWorkspaceSelection) => void = () => {};
  vi.mocked(readRecoverySelection)
    .mockImplementationOnce(() => new Promise((resolve) => { confirmOld = resolve; }))
    .mockRejectedValueOnce(new Error("selection unavailable"));
  const { rerender } = render(<ScopedEvidenceView generation={2} />);
  rerender(<ScopedEvidenceView generation={3} />);
  await act(async () => { confirmOld(primary); });
  expect(screen.getByRole("heading", { name: "Stored evidence available" })).toBeVisible();
  expect(screen.queryByRole("heading", { name: "Package review available" })).toBeNull();
});
