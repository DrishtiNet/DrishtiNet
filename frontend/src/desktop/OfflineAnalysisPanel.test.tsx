/**
 * [INPUT]: Exercises the offline analysis view with mocked native commands.
 * [OUTPUT]: Checks explicit submission, redacted results and workspace generation changes.
 * [POS]: Covers the renderer contract without contacting a URL or writing a snapshot.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { OfflineAnalysisPanel } from "./OfflineAnalysisPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => vi.mocked(invoke).mockReset());

const urlReport = {
  canonical_host: "fixture.invalid", scheme: "https", port: null, ip_version: null,
  has_unicode_labels: false, has_punycode_labels: false, has_userinfo: true,
  reputation: "unavailable", destination_reachability: "unavailable",
};

it("uses the fixed native command on submission and displays only URL observations", async () => {
  vi.mocked(invoke).mockResolvedValue(urlReport);
  render(<OfflineAnalysisPanel generation={7} />);
  const url = "https://user:fixture-secret@fixture.invalid/path?private=value";
  fireEvent.change(screen.getByLabelText("URL to review"), { target: { value: url } });
  expect(invoke).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));
  expect(invoke).toHaveBeenCalledWith("desktop_analyze_url", { generation: 7, url });
  const observations = await screen.findByLabelText("URL observations");
  expect(within(observations).getByText("fixture.invalid")).toBeVisible();
  expect(within(observations).getByText("Unavailable offline")).toBeVisible();
  expect(observations).not.toHaveTextContent("fixture-secret");
  expect(observations).not.toHaveTextContent("private=value");
});

it("displays declared findings and maps invalid snapshots to a fixed message", async () => {
  vi.mocked(invoke).mockResolvedValueOnce({ findings: [{ code: "host_firewall", status: "unknown", evidence: "The snapshot leaves the host firewall state unknown.", remediation_hint: null }] });
  vi.mocked(invoke).mockRejectedValueOnce("invalid_analysis_input");
  render(<OfflineAnalysisPanel generation={7} />);
  const input = screen.getByLabelText("Configuration JSON");
  fireEvent.change(input, { target: { value: '{"version":1}' } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze snapshot" }));
  expect(invoke).toHaveBeenCalledWith("desktop_analyze_configuration", { generation: 7, snapshot: '{"version":1}' });
  expect(await screen.findByText("Unknown")).toBeVisible();
  fireEvent.change(input, { target: { value: '{"version":' } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze snapshot" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Enter a valid version 1 JSON snapshot");
});

it("drops pending input and results when the workspace generation changes", async () => {
  let finish = (_report: typeof urlReport) => {};
  vi.mocked(invoke).mockReturnValue(new Promise((resolve) => { finish = resolve; }));
  const view = render(<OfflineAnalysisPanel generation={7} />);
  fireEvent.change(screen.getByLabelText("URL to review"), { target: { value: "https://fixture.invalid" } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze URL" }));
  view.rerender(<OfflineAnalysisPanel generation={8} />);
  await act(async () => { finish(urlReport); });
  expect(screen.getByLabelText("URL to review")).toHaveValue("");
  expect(screen.queryByLabelText("URL observations")).not.toBeInTheDocument();
});
