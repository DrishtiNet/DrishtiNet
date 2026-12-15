/**
 * [INPUT]: Uses an imported forecast receipt retained by the ready engine generation and an explicit model step.
 * [OUTPUT]: Displays a draft with the exact saved forecast, model, step, input coverage and unknowns.
 * [POS]: Adds local evidence assistance to the existing imported capture result without opening a provider or file action.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useState } from "react";
import { Select } from "../components/primitives";
import { IMPORTED_FORECAST_MAX_STEPS, resolveLocalImportedForecastStep } from "./copilotEvidenceContext";
import type { DesktopForecastImport } from "./desktopClient";

type Props = { generation: number; imported: Extract<DesktopForecastImport, { status: "imported" }> };

export function ImportedForecastEvidence(props: Props) {
  return <ForecastEvidenceDraft key={JSON.stringify([props.generation, props.imported.forecast?.job_id])} {...props} />;
}

function ForecastEvidenceDraft({ generation, imported }: Props) {
  const [step, setStep] = useState("");
  const { forecast } = imported;
  const steps = Array.isArray(forecast?.rollout_steps) && forecast.rollout_steps.length <= IMPORTED_FORECAST_MAX_STEPS
    ? [...new Set(forecast.rollout_steps.map((row) => row?.step)
      .filter((index) => Number.isInteger(index) && index >= 1 && index <= IMPORTED_FORECAST_MAX_STEPS))]
    : [];
  const result = step && forecast
    ? resolveLocalImportedForecastStep(generation, { generation, imported }, { forecastId: forecast.job_id, step: Number(step) })
    : null;

  return (
    <details className="space-y-2 rounded-lg border border-hairline px-3 py-2 text-body-sm text-ink-secondary">
      <summary className="cursor-pointer font-medium text-ink-primary">Draft a local forecast note</summary>
      {steps.length === 0 ? <p role="status">A selectable forecast step is unavailable.</p> : (
        <label className="grid w-fit gap-1">
          <span>Choose a model step</span>
          <Select value={step} onChange={(event) => setStep(event.currentTarget.value)}>
            <option value="">Select a step</option>
            {steps.map((index) => <option key={index} value={index}>Step {index}</option>)}
          </Select>
        </label>
      )}
      {typeof result === "string" && <p role="status">Evidence for this step is unavailable in the saved forecast.</p>}
      {result && typeof result !== "string" && (
        <section aria-label="Local forecast note" className="space-y-2 pt-1 [overflow-wrap:anywhere]">
          <p>Draft based on the saved local flow CSV forecast. The note stays in this view.</p>
          <dl className="grid gap-2 text-ink-primary sm:grid-cols-2 [&_dt]:text-ink-secondary">
            <div><dt>Saved forecast ID</dt><dd><code>{result.forecast_id}</code></dd></div>
            <div><dt>Model step</dt><dd>{result.step}</dd></div>
            <div><dt>Predicted class</dt><dd>{result.predicted_class.replace(/_/g, " ")}</dd></div>
            <div><dt>Class confidence score</dt><dd>{result.class_confidence_score.toFixed(3)}</dd></div>
            <div><dt>Uncalibrated threat score</dt><dd>{result.uncalibrated_threat_score.toFixed(3)}</dd></div>
            <div><dt>Input coverage</dt><dd>{result.input_coverage
              ? `${result.input_coverage.observed_flows} observed flows across ${result.input_coverage.flow_windows} model windows`
              : "Unavailable"}</dd></div>
            <div className="sm:col-span-2"><dt>Model checkpoint SHA-256</dt><dd><code>{result.model_artifact_sha256}</code></dd></div>
            <div><dt>Capture observation time</dt><dd>Unavailable</dd></div>
            <div><dt>Model step duration</dt><dd>Unverified</dd></div>
          </dl>
          <p>{result.graph_reason === "no_topology"
            ? "The temporal model ran without stored topology."
            : "The temporal model ran with the topology contract unverified."}</p>
          <p>{result.evidence_status === "insufficient_evidence"
            ? "Evidence is insufficient for operational forecasting."
            : "The model scores are experimental and lack operational calibration."}</p>
        </section>
      )}
    </details>
  );
}
