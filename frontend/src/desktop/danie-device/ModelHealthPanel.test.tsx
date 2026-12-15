/**
 * [INPUT]: Supplies supervisor snapshots and a missing snapshot to ModelHealthPanel.
 * [OUTPUT]: Checks engine transitions and the limits on model evidence and learning controls.
 * [POS]: Exercises the read-only DANIE model section independently of native polling.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { invoke } from "@tauri-apps/api/core";
import { beforeEach, expect, it, vi } from "vitest";
import { ModelHealthPanel } from "./ModelHealthPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: vi.fn() }));
const ipc = vi.mocked(invoke);
const status = { schema: "danie-prediction-status-v1", active_profile: "D", runtime_profile: "d_only_lab_fixture",
  graph_mode: "temporal_only", laboratory: true, gnn_active: false, checkpoint_loaded: false };
beforeEach(() => ipc.mockReset().mockResolvedValue(status));

it("reads the served profile and keeps training authorization unknown", async () => {
  render(<ModelHealthPanel runtime={{ phase: "ready", generation: 4 }} />);
  const panel = within(screen.getByRole("region", { name: "DANIE model health" }));
  expect(panel.getByText("Local engine").nextElementSibling).toHaveTextContent("Ready · generation 4");
  expect(panel.getByText("Training authorization").nextElementSibling).toHaveTextContent("Unknown");
  expect(await panel.findByText("D · d_only_lab_fixture")).toBeVisible();
  expect(panel.getByText("Laboratory profile")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("desktop_prediction_status", { generation: 4 });
  expect(panel.queryByRole("button")).toBeNull();
});

it("retries a malformed profile and retires its reply when the generation changes", async () => {
  let finish!: (value: unknown) => void;
  ipc.mockResolvedValueOnce({ ...status, laboratory: "true" })
    .mockReturnValueOnce(new Promise(resolve => { finish = resolve; }));
  const view = render(<ModelHealthPanel runtime={{ phase: "ready", generation: 2 }} />);
  fireEvent.click(await screen.findByRole("button", { name: "Retry model status" }));
  view.rerender(<ModelHealthPanel runtime={{ phase: "ready", generation: 3 }} />);
  await screen.findByText("D · d_only_lab_fixture");
  await act(async () => { finish({ ...status, active_profile: "RETIRED" }); });
  expect(screen.queryByText(/RETIRED/)).toBeNull();
});

it("replaces a previous ready generation when the snapshot changes or becomes unreadable", () => {
  const { rerender } = render(<ModelHealthPanel runtime={{ phase: "ready", generation: 4 }} />);
  rerender(<ModelHealthPanel runtime={{ phase: "restarting", generation: 5 }} />);
  expect(screen.queryByText(/generation 4/)).toBeNull();
  expect(screen.getByText("Restarting · generation 5")).toBeVisible();
  rerender(<ModelHealthPanel runtime={null} />);
  expect(screen.queryByText(/generation 5/)).toBeNull();
  expect(screen.getByText("Status unknown")).toBeVisible();
});

it.each([
  ["starting", "Starting"],
  ["stopping", "Stopping"],
  ["unavailable", "Unavailable"],
] as const)("displays the supervisor's %s phase", (phase, label) => {
  render(<ModelHealthPanel runtime={{ phase, generation: 2 }} />);
  expect(screen.getByText(`${label} · generation 2`)).toBeVisible();
});
