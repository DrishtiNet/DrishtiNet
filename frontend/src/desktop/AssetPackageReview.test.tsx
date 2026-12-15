/**
 * [INPUT]: Uses a scoped stored asset and synthetic native picker replies.
 * [OUTPUT]: Checks exact request fields, eligibility, advisory provenance, unknown applicability and late-result retirement.
 * [POS]: Exercises the renderer with no file access, provider traffic or durable writes.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AssetPackageReview } from "./AssetPackageReview";
import { EvidenceGraphPanel, type AssetDetail, type EvidenceGraphSnapshot } from "./EvidenceGraphPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => { cleanup(); vi.unstubAllEnvs(); vi.mocked(invoke).mockReset(); });

const scope = { generation: 7, assetId: "asset-1", snapshotId: "a".repeat(64) };
const reviewed = {
  status: "reviewed", runtime_generation: scope.generation, asset_id: scope.assetId, snapshot_id: scope.snapshotId,
  observation: { source: "operator_supplied", ecosystem: "npm", package_name: "@example/fixture", version: "1.2.3", reviewed_at_ms: 1_800_000_000_000 },
  pack: { pack_id: "offline-fixture", revision: "9007199254740993", signing_key_id: "fixture-key", payload_sha256: "b".repeat(64),
    status: "stale", range_source_sha256: "c".repeat(64) },
  advisories: [{ cve_id: "CVE-2026-1234", applicability: "range_match" }], truncated: false,
};

function submit(version = "1.2.3") {
  fireEvent.change(screen.getByLabelText("npm package name"), { target: { value: "@example/fixture" } });
  fireEvent.change(screen.getByLabelText("Exact version (optional)"), { target: { value: version } });
  fireEvent.click(screen.getByRole("button", { name: "Choose publisher JSON" }));
}

it("sends only the exact graph and package selector, then displays source and stale pack provenance", async () => {
  vi.mocked(invoke).mockResolvedValue(reviewed);
  render(<AssetPackageReview {...scope} />);
  expect(invoke).not.toHaveBeenCalled();
  submit();
  expect(invoke).toHaveBeenCalledTimes(1);
  expect(invoke).toHaveBeenCalledWith("desktop_review_asset_package", { request: {
    generation: scope.generation, asset_id: scope.assetId, snapshot_id: scope.snapshotId,
    package_name: "@example/fixture", version: "1.2.3",
  } });
  expect(await screen.findByText(/Operator-supplied comparison/)).toBeVisible();
  expect(screen.getByText(/9007199254740993.*Stale pack/)).toBeVisible();
  expect(screen.getByRole("list", { name: "Advisories from the offline package comparison" }))
    .toHaveTextContent("CVE-2026-1234 · Supplied version matches a published range");
  fireEvent.click(screen.getByText("Review provenance"));
  expect(screen.getByText(reviewed.pack.range_source_sha256)).toBeVisible();
  expect(screen.getByText("Installed software, actual exposure and live advisory data remain unverified.")).toBeVisible();
});

it("keeps a missing version and advisory applicability unknown", async () => {
  vi.mocked(invoke).mockResolvedValue({ ...reviewed, observation: { ...reviewed.observation, version: null },
    advisories: [{ cve_id: "CVE-2026-1234", applicability: "version_unknown" }] });
  render(<AssetPackageReview {...scope} />);
  submit("");
  expect(invoke).toHaveBeenCalledWith("desktop_review_asset_package", { request: expect.objectContaining({ version: null }) });
  expect(await screen.findByText(/Operator-supplied comparison/)).toHaveTextContent("Version unknown");
  expect(screen.getByText(/Version applicability unknown/)).toBeVisible();
  expect(screen.queryByText(/Supplied version matches/)).toBeNull();
});

it("does not open a native picker for a noncanonical package or release", () => {
  render(<AssetPackageReview {...scope} />);
  const button = screen.getByRole("button", { name: "Choose publisher JSON" });
  fireEvent.change(screen.getByLabelText("npm package name"), { target: { value: "@scope/UPPER" } });
  expect(button).toBeDisabled();
  fireEvent.change(screen.getByLabelText("npm package name"), { target: { value: "@scope/lower" } });
  for (const value of ["^1.2.3", "1.2", "1.2.3-rc", "01.2.3", "1.2.1234567890"]) {
    fireEvent.change(screen.getByLabelText("Exact version (optional)"), { target: { value } });
    expect(button).toBeDisabled();
    fireEvent.click(button);
  }
  expect(invoke).not.toHaveBeenCalled();
});

it.each([
  ["generation", { ...reviewed, runtime_generation: 8 }],
  ["asset", { ...reviewed, asset_id: "asset-2" }],
  ["snapshot", { ...reviewed, snapshot_id: "d".repeat(64) }],
  ["package", { ...reviewed, observation: { ...reviewed.observation, package_name: "other" } }],
  ["version", { ...reviewed, observation: { ...reviewed.observation, version: "2.0.0" } }],
  ["advisories", { ...reviewed, advisories: Array(201).fill(reviewed.advisories[0]) }],
])("rejects an invalid result's %s before displaying findings", async (_field, reply) => {
  vi.mocked(invoke).mockResolvedValue(reply);
  render(<AssetPackageReview {...scope} />);
  submit();
  expect(await screen.findByRole("alert")).toHaveTextContent("The review could not be verified");
  expect(screen.queryByText("CVE-2026-1234")).toBeNull();
});

it("describes no matches, cancellation and missing pack trust separately", async () => {
  vi.mocked(invoke).mockResolvedValueOnce({ ...reviewed, advisories: [] })
    .mockResolvedValueOnce(null).mockRejectedValueOnce("intel_pack_trust_unconfigured");
  render(<AssetPackageReview {...scope} />);
  submit();
  expect(await screen.findByText(/returned no matching advisories/)).toHaveAttribute("role", "status");
  submit();
  expect(await screen.findByText("Package review cancelled.")).toHaveAttribute("role", "status");
  submit();
  expect(await screen.findByRole("alert")).toHaveTextContent("Offline advisory pack trust is unavailable");
  expect(screen.queryByText(/Operator-supplied comparison/)).toBeNull();
});

it.each([
  { generation: 8 }, { assetId: "asset-2" }, { snapshotId: "d".repeat(64) },
])("retires an in-flight review when the scope changes to %o", async (change) => {
  let finish!: (value: unknown) => void;
  vi.mocked(invoke).mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  const { rerender } = render(<AssetPackageReview {...scope} />);
  submit();
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for file selection");
  rerender(<AssetPackageReview {...scope} {...change} />);
  await act(async () => finish(reviewed));
  expect(screen.getByLabelText("npm package name")).toHaveValue("");
  expect(screen.queryByText("CVE-2026-1234")).toBeNull();
});

it("retires a response after the form input is edited during the pending operation", async () => {
  let finish!: (value: unknown) => void;
  vi.mocked(invoke).mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  render(<AssetPackageReview {...scope} />);
  submit();
  fireEvent.change(screen.getByLabelText("Exact version (optional)"), { target: { value: "2.0.0" } });
  fireEvent.click(screen.getByRole("button", { name: "Choose publisher JSON" }));
  expect(invoke).toHaveBeenCalledTimes(1);
  await act(async () => finish(reviewed));
  expect(screen.queryByText("CVE-2026-1234")).toBeNull();
  expect(screen.getByRole("button", { name: "Choose publisher JSON" })).toBeEnabled();
});

const node = { asset_id: scope.assetId, label: "Fixture asset", kind: null, recorded_exposed: null, asset_value_cents: null };
const snapshot: EvidenceGraphSnapshot = {
  graph: { schema_version: 1, snapshot_id: scope.snapshotId, nodes: [node], edges: [], nodes_truncated: false, edges_truncated: false },
  reachability: { paths: [], truncated: false }, advisories: { items: [], truncated: false },
  coverage: { topology: "assets_only", paths: "bounded", counter_coverage: "unavailable", last_counter_interval_at_ms: null, intel_pack: "stale" },
  financial: { currency: "USD", loss_fraction_bps: 10000, quantified_targets: 0, unvalued_targets: 0, exposure_cents: null },
};
const detail: AssetDetail = {
  status: "found", asset_id: scope.assetId, asset: node, provenance: { snapshot_id: scope.snapshotId, observed_at_ms: null },
  connections: [], connections_truncated: false, nodes_truncated: false, edges_truncated: false, advisories: { items: [], truncated: false },
};
const graphProps = {
  generation: scope.generation, workspaceId: "fixture",
  initialSelection: { kind: "asset" as const, workspaceId: "fixture", generation: scope.generation,
    asset_id: scope.assetId, snapshot_id: scope.snapshotId },
  readSnapshot: async () => snapshot, readAssetDetail: async () => detail,
};

it("mounts only under a found exact asset when primary eligibility is explicit", async () => {
  const { rerender } = render(<EvidenceGraphPanel {...graphProps} />);
  expect(await screen.findByText("Topology observation time unknown.")).toBeVisible();
  expect(screen.queryByRole("region", { name: "Review npm package advisories" })).toBeNull();
  rerender(<EvidenceGraphPanel {...graphProps} allowAssetPackageReview />);
  expect(screen.getByRole("region", { name: "Review npm package advisories" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Close details" }));
  expect(screen.queryByRole("region", { name: "Review npm package advisories" })).toBeNull();
  expect(invoke).not.toHaveBeenCalled();
});

it("omits the native package review in the Windows tester", async () => {
  vi.stubEnv("DRISHTI_WINDOWS_TESTER", "true");
  render(<EvidenceGraphPanel {...graphProps} allowAssetPackageReview />);
  expect(await screen.findByText("Topology observation time unknown.")).toBeVisible();
  expect(screen.queryByRole("region", { name: "Review npm package advisories" })).toBeNull();
  expect(invoke).not.toHaveBeenCalled();
});
