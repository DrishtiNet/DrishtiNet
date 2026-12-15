/**
 * [INPUT]: Uses native selection replies and malformed fixture fields to exercise the local projection.
 * [OUTPUT]: Verifies exact recovery identity, uncertain outcomes and exclusion of path text.
 * [POS]: Tests the recovery explanation through the mounted selection panel.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { RecoveredWorkspacePanel } from "./recovery/RecoveredWorkspacePanel";

it("reports the active paired trial and uncertain next launch without exposing paths or invoking a change", async () => {
  const paired = "00000000-0000-4000-8000-000000000002";
  const readSelection = vi.fn().mockResolvedValue({
    active_recovery_id: null, active_paired_recovery_id: paired, active_selection_invalid: false,
    next_launch_recovery_id: "/fixture/hidden/location", next_selection_invalid: true,
    recovery_ids: [], listing_unavailable: false, truncated: true,
    paired_activation: "durability_uncertain",
  });
  const selectWorkspace = vi.fn();
  render(<RecoveredWorkspacePanel readSelection={readSelection} selectWorkspace={selectWorkspace} />);
  fireEvent.click(await screen.findByText("Explain recovery selection"));
  const report = await screen.findByLabelText("Local evidence report");
  expect(report).toHaveTextContent(`Paired recovery ${paired}`);
  expect(report).toHaveTextContent("Selection unavailable");
  expect(report).toHaveTextContent("Active trial and unconfirmed next-launch selection");
  expect(report).not.toHaveTextContent("/fixture/hidden");
  expect(screen.getByText("The recovery list is partial.")).toBeVisible();
  expect(readSelection).toHaveBeenCalledTimes(1);
  expect(selectWorkspace).not.toHaveBeenCalled();
});
