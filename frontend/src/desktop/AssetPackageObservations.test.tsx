/**
 * [INPUT]: Supplies synthetic native attestation outcomes and selected-asset history.
 * [OUTPUT]: Verifies explicit saves, unknown provenance, exact receipt reconciliation and scope retirement.
 * [POS]: Exercises local renderer state without opening a native dialog, provider or workspace database.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AssetPackageObservations } from "./AssetPackageObservations";
import { parseObservationTime } from "./assetPackageObservationClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => { cleanup(); ipc.mockReset(); });

const scope = { generation: 7, assetId: "asset-1", snapshotId: "a".repeat(64) };
const request = { ...scope, packageName: "@example/widget", version: null, observedAtMs: null };
const receipt = {
  approval_id: "b".repeat(32), proposal_digest: "c".repeat(64), asset_id: scope.assetId, snapshot_id: scope.snapshotId,
  source: "operator_attested", ecosystem: "npm", package_name: request.packageName, version: null, observed_at_ms: null,
  reviewed_at_ms: 1_800_000_000_000, saved_at_ms: 1_800_000_000_100, committed_runtime_generation: scope.generation,
};
const saved = { status: "recorded", record: receipt };
const uncertain = { status: "uncertain", approval_id: receipt.approval_id, proposal_digest: receipt.proposal_digest };
const history = { runtime_generation: scope.generation, asset_id: scope.assetId, cutoff_ms: null, items: [receipt], next: null };

function fill(name = request.packageName, version = "") {
  fireEvent.change(screen.getByLabelText("Observed npm package name"), { target: { value: name } });
  fireEvent.change(screen.getByLabelText("Observed exact version (optional)"), { target: { value: version } });
}

function record() {
  fireEvent.click(screen.getByRole("button", { name: "Record package observation" }));
}

it("records the exact asset with explicit unknown fields and keeps history independent", async () => {
  ipc.mockResolvedValueOnce(saved).mockResolvedValueOnce(history);
  render(<AssetPackageObservations {...scope} />);
  expect(ipc).not.toHaveBeenCalled();
  expect(screen.getByText(/source is operator attestation/)).toHaveTextContent("Installed software remains unverified.");
  fill();
  record();
  expect(ipc).toHaveBeenCalledTimes(1);
  expect(ipc).toHaveBeenCalledWith("desktop_record_asset_package_observation", request);
  expect(await screen.findByText(/Observation saved locally/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Record package observation" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "View saved package observations" }));
  expect(ipc).toHaveBeenLastCalledWith("desktop_list_asset_package_observations", { generation: scope.generation, assetId: scope.assetId, before: null });
  const list = await screen.findByRole("list", { name: "Saved package observations" });
  expect(list).toHaveTextContent("@example/widget · Version unknown");
  expect(list).toHaveTextContent("Observation time unknown");
  fireEvent.click(within(list).getByText("Observation provenance"));
  expect(within(list).getByText(scope.snapshotId)).toBeVisible();
});

it("converts explicit UTC input without inventing or normalizing an observation date", async () => {
  ipc.mockResolvedValueOnce({ status: "cancelled" });
  render(<AssetPackageObservations {...scope} />);
  expect(parseObservationTime("")).toBeNull();
  expect(parseObservationTime("2025-02-29T00:00")).toBeUndefined();
  expect(parseObservationTime("2024-02-29T12:34:56.7")).toBe(Date.UTC(2024, 1, 29, 12, 34, 56, 700));
  fill("@example/Widget", "01.2.3");
  expect(screen.getByRole("button", { name: "Record package observation" })).toBeDisabled();
  expect(ipc).not.toHaveBeenCalled();
  fill(request.packageName, "1.2.3");
  fireEvent.change(screen.getByLabelText("Observation time in UTC (optional)"), { target: { value: "2024-02-29T12:34:56.700" } });
  record();
  expect(ipc).toHaveBeenCalledWith("desktop_record_asset_package_observation", {
    ...request, version: "1.2.3", observedAtMs: Date.UTC(2024, 1, 29, 12, 34, 56, 700),
  });
  expect(await screen.findByText("Package observation cancelled.")).toBeVisible();
  expect(screen.queryByText(/Observation saved locally/)).toBeNull();
});

it("reconciles uncertainty by exact receipt without reopening native consent", async () => {
  ipc.mockResolvedValueOnce(uncertain)
    .mockResolvedValueOnce({ runtime_generation: scope.generation, record: { ...receipt, proposal_digest: "d".repeat(64) } })
    .mockResolvedValueOnce({ runtime_generation: scope.generation, record: receipt });
  render(<AssetPackageObservations {...scope} />);
  fill();
  record();
  const check = () => screen.findByRole("button", { name: "Check saved observation" });
  fireEvent.click(await check());
  expect(ipc).toHaveBeenLastCalledWith("desktop_check_asset_package_observation", {
    generation: scope.generation, approvalId: receipt.approval_id, proposalDigest: receipt.proposal_digest,
  });
  expect(await check()).toBeEnabled();
  expect(screen.queryByText(/Observation saved locally/)).toBeNull();
  fireEvent.click(await check());
  expect(await screen.findByText(/Observation saved locally/)).toHaveTextContent(receipt.approval_id);
  expect(ipc.mock.calls.filter(([command]) => command === "desktop_record_asset_package_observation")).toHaveLength(1);
});

it("keeps the exact receipt check available after an absent reply and never reopens consent", async () => {
  ipc.mockResolvedValueOnce(uncertain).mockResolvedValueOnce({ runtime_generation: scope.generation, record: null })
    .mockResolvedValueOnce({ runtime_generation: scope.generation, record: receipt });
  render(<AssetPackageObservations {...scope} />);
  fill();
  record();
  fireEvent.click(await screen.findByRole("button", { name: "Check saved observation" }));
  expect(await screen.findByText("No exact saved observation receipt was returned.")).toBeVisible();
  expect(screen.queryByText(/Observation saved locally/)).toBeNull();
  expect(screen.getByRole("button", { name: "Record package observation" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Check saved observation" }));
  expect(await screen.findByText(/Observation saved locally/)).toHaveTextContent(receipt.approval_id);
  expect(ipc.mock.calls.map(([name]) => name)).toEqual([
    "desktop_record_asset_package_observation", "desktop_check_asset_package_observation", "desktop_check_asset_package_observation",
  ]);
});

it.each([
  { asset_id: "asset-2" }, { snapshot_id: "e".repeat(64) }, { committed_runtime_generation: 6 },
  { package_name: "other" }, { version: "1.2.3" }, { observed_at_ms: receipt.reviewed_at_ms }, { source: "installed" },
])("rejects a recorded reply with a mismatched receipt field %o", async (replacement) => {
  ipc.mockResolvedValueOnce({ status: "recorded", record: { ...receipt, ...replacement } });
  render(<AssetPackageObservations {...scope} />);
  fill();
  record();
  expect(await screen.findByRole("alert")).toHaveTextContent("The save could not be verified");
  expect(screen.queryByText(/Observation saved locally/)).toBeNull();
});

it("shows an older snapshot as historical and preserves the opaque lossless history cursor", async () => {
  const cursor = "9223372036854775806";
  const older = { ...receipt, snapshot_id: "d".repeat(64), committed_runtime_generation: 6 };
  ipc.mockResolvedValueOnce({ ...history, items: [older], next: cursor }).mockResolvedValueOnce({ ...history, items: [] });
  render(<AssetPackageObservations {...scope} />);
  fireEvent.click(screen.getByRole("button", { name: "View saved package observations" }));
  expect(await screen.findByText(/Saved against an earlier topology snapshot/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Older package observations" }));
  expect(ipc).toHaveBeenLastCalledWith("desktop_list_asset_package_observations", { generation: scope.generation, assetId: scope.assetId, before: cursor });
  expect(await screen.findByText("No additional saved package observations.")).toBeVisible();
});

it("distinguishes an empty exact asset history from an invalid page", async () => {
  ipc.mockResolvedValueOnce({ ...history, items: [] }).mockResolvedValueOnce({ ...history, asset_id: "other" });
  render(<AssetPackageObservations {...scope} />);
  fireEvent.click(screen.getByRole("button", { name: "View saved package observations" }));
  expect(await screen.findByText("No saved package observations for this asset.")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Refresh package observation history" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Saved package observations are unavailable for this asset.");
});

it.each([{ generation: 8 }, { assetId: "asset-2" }, { snapshotId: "d".repeat(64) }])(
  "clears input and retires pending save and history replies when scope changes to %o", async (changed) => {
    let finishSave!: (value: unknown) => void;
    let finishHistory!: (value: unknown) => void;
    ipc.mockReturnValueOnce(new Promise((resolve) => { finishSave = resolve; }))
      .mockReturnValueOnce(new Promise((resolve) => { finishHistory = resolve; }));
    const { rerender } = render(<AssetPackageObservations {...scope} />);
    fill();
    record();
    fireEvent.click(screen.getByRole("button", { name: "View saved package observations" }));
    rerender(<AssetPackageObservations {...scope} {...changed} />);
    await act(async () => { finishSave(saved); finishHistory(history); });
    expect(screen.getByLabelText("Observed npm package name")).toHaveValue("");
    expect(screen.queryByText(/Observation saved locally/)).toBeNull();
    expect(screen.queryByRole("list", { name: "Saved package observations" })).toBeNull();
  });
