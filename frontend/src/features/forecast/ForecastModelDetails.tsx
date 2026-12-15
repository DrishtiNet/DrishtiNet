/**
 * [INPUT]: Uses the model contract, coverage, and evidence status attached to a forecast result.
 * [OUTPUT]: Exports ForecastModelDetails for graph mode, input coverage, and model provenance.
 * [POS]: Shared forecast readout for browser and desktop results.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import type { ForecastResult } from "./types";

export function ForecastModelDetails({
  model_contract: contract,
  input_coverage: coverage,
  evidence_status: evidence,
}: Pick<ForecastResult, "model_contract" | "input_coverage" | "evidence_status">) {
  if (!contract) {
    return <p className="text-body-sm text-ink-secondary">Model provenance unavailable</p>;
  }

  return (
    <div className="space-y-2 rounded-lg border border-hairline bg-bg-inset px-4 py-3 text-body-sm text-ink-secondary">
      <p className="font-display font-semibold text-ink-primary">Experimental temporal model</p>
      <p>
        {contract.graph_reason === "no_topology"
          ? "Stored topology was unavailable for this result."
          : "Stored topology is available. The topology contract is unverified."}
      </p>
      {evidence === "insufficient_evidence" && <p>Evidence is insufficient for operational forecasting.</p>}
      {coverage && <p>Input coverage · {coverage.observed_flows} observed flows across {coverage.flow_windows} model windows.</p>}
      <details>
        <summary className="cursor-pointer font-semibold text-ink-primary focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400">
          Model provenance
        </summary>
        <dl className="mt-2 space-y-2">
          <div>
            <dt>Model ID</dt>
            <dd className="break-all font-mono text-small text-ink-primary">{contract.model_id}</dd>
          </div>
          <div>
            <dt>Feature revision</dt>
            <dd className="break-all font-mono text-small text-ink-primary">{contract.feature_schema}</dd>
          </div>
          <div>
            <dt>Checkpoint SHA-256</dt>
            <dd className="break-all font-mono text-small text-ink-primary">{contract.artifact_sha256}</dd>
          </div>
        </dl>
      </details>
    </div>
  );
}
