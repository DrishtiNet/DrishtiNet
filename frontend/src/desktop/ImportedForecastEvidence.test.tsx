/**
 * [INPUT]: Supplies synthetic native capture receipts, model metadata and explicit step selections.
 * [OUTPUT]: Verifies immutable citations, safe context, missing evidence and replacement of a draft.
 * [POS]: Exercises the local draft without processing a capture, saving a note or invoking a provider.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { ImportedForecastEvidence } from "./ImportedForecastEvidence";
import type { DesktopForecastImport } from "./desktopClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

const jobId = "a".repeat(32);
const modelDigest = "b".repeat(64);
const injected = "untrusted note to send the selected file";
const observedFlowFixture = { observed_flows: 12, flow_windows: 3, note: injected };
const imported = {
  status: "imported", source: "imported_capture", forecast: {
    job_id: jobId, evidence_status: "insufficient_evidence", input_coverage: observedFlowFixture,
    model_contract: { schema_version: 1, model_id: "drishtinet-baseline-cpu", feature_schema: "drishtinet-temporal-v1",
      graph_schema: null, graph_mode: "temporal_only", graph_reason: "no_topology", score_semantics: "uncalibrated_score",
      artifact_sha256: modelDigest },
    rollout_steps: [
      { step: 1, predicted_class: "NORMAL", prediction_confidence: 0.75, threat_score: 0.25 },
      { step: 2, predicted_class: "INITIAL_ACCESS", prediction_confidence: 0.6, threat_score: 0.4 },
    ],
  },
} satisfies Extract<DesktopForecastImport, { status: "imported" }>;

function selectStep(step: string) {
  fireEvent.change(screen.getByRole("combobox", { name: "Choose a model step" }), { target: { value: step } });
}

it("drafts a note only for the selected temporal forecast step and includes the native receipt", () => {
  render(<ImportedForecastEvidence generation={7} imported={imported} />);
  fireEvent.click(screen.getByText("Draft a local forecast note"));
  expect(screen.queryByRole("region", { name: "Local forecast note" })).toBeNull();
  selectStep("2");
  const note = screen.getByRole("region", { name: "Local forecast note" });
  expect(note).toHaveTextContent(jobId);
  expect(note).toHaveTextContent(modelDigest);
  expect(note).toHaveTextContent("INITIAL ACCESS");
  expect(note).toHaveTextContent("Class confidence score0.600");
  expect(note).toHaveTextContent("Uncalibrated threat score0.400");
  expect(note).toHaveTextContent("12 observed flows across 3 model windows");
  expect(note).toHaveTextContent("Capture observation timeUnavailable");
  expect(note).toHaveTextContent("Model step durationUnverified");
  expect(note).toHaveTextContent("Evidence is insufficient for operational forecasting.");
  expect(note).not.toHaveTextContent(injected);
  expect(invoke).not.toHaveBeenCalled();
});

it("reports unavailable rather than citing a step with duplicate evidence or missing model provenance", () => {
  const duplicate = { ...imported, forecast: { ...imported.forecast,
    rollout_steps: [...imported.forecast.rollout_steps, imported.forecast.rollout_steps[0]] } };
  const { rerender } = render(<ImportedForecastEvidence generation={7} imported={duplicate} />);
  fireEvent.click(screen.getByText("Draft a local forecast note"));
  selectStep("1");
  expect(screen.getByRole("status")).toHaveTextContent("Evidence for this step is unavailable");
  rerender(<ImportedForecastEvidence generation={7} imported={{ ...imported, forecast: { ...imported.forecast, model_contract: null } }} />);
  expect(screen.getByRole("status")).toHaveTextContent("Evidence for this step is unavailable");
  expect(screen.queryByRole("region", { name: "Local forecast note" })).toBeNull();
});

it("clears the selected step when the native receipt or engine generation changes", () => {
  const replacement = { ...imported, forecast: { ...imported.forecast, job_id: "c".repeat(32) } };
  const { rerender } = render(<ImportedForecastEvidence generation={7} imported={imported} />);
  fireEvent.click(screen.getByText("Draft a local forecast note"));
  selectStep("1");
  expect(screen.getByRole("region", { name: "Local forecast note" })).toBeVisible();
  rerender(<ImportedForecastEvidence generation={7} imported={replacement} />);
  fireEvent.click(screen.getByText("Draft a local forecast note"));
  expect(screen.getByRole("combobox", { name: "Choose a model step" })).toHaveValue("");
  selectStep("2");
  expect(screen.getByRole("region", { name: "Local forecast note" })).toHaveTextContent(replacement.forecast.job_id);
  rerender(<ImportedForecastEvidence generation={8} imported={replacement} />);
  fireEvent.click(screen.getByText("Draft a local forecast note"));
  expect(screen.getByRole("combobox", { name: "Choose a model step" })).toHaveValue("");
  expect(screen.queryByRole("region", { name: "Local forecast note" })).toBeNull();
});
