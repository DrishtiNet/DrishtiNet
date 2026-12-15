/**
 * [INPUT]: Selected enrolled peer and the engine's scoped counter shadow command.
 * [OUTPUT]: Explains prospective windows and their committed source lineage and hands off exact scored targets.
 * [POS]: Keeps uncalibrated predictions in device details, outside incident controls.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Button } from "../../components/Button";
import { LocalOperationalEvidence, counterPredictionEvidenceReport, type CounterPredictionEvidence } from "../LocalOperationalEvidence";
import { isEvidenceId, isFusionTime } from "./peerFusionClient";

const labels = {
  pending_target: "Waiting for target",
  eligible_shadow: "Scored",
  expired: "Target expired",
  abstain: "Abstained",
} as const;
type Summary = { endpoint_id: string; profile: string; schema: string; calibration_claim: string; confirmed_attack: boolean;
  records: { forecast_id: string; target_id: string | null; state: keyof typeof labels;
    forecast: { model_digest: string; prior_id: string; target_start_ms: number; target_end_ms: number };
    evaluation: { score: number } | null }[] };

function project(value: Summary, endpointId: string): CounterPredictionEvidence[] {
  if (value.schema !== "danie-prediction-shadow-v1" || value.endpoint_id !== endpointId || value.profile !== "P"
    || value.calibration_claim !== "uncalibrated_shadow" || value.confirmed_attack !== false
    || !Array.isArray(value.records) || value.records.length > 4) throw new Error("invalid_counter_shadow");
  return value.records.map(({ forecast_id, target_id, state, forecast, evaluation }) => {
    const { model_digest: modelDigest, prior_id: priorId, target_start_ms: start, target_end_ms: end } = forecast;
    const score = evaluation?.score ?? null;
    const matched = state === "eligible_shadow";
    if (!isEvidenceId(forecast_id) || !isEvidenceId(modelDigest) || !isEvidenceId(priorId)
      || !Object.prototype.hasOwnProperty.call(labels, state)
      || !isFusionTime(start) || !isFusionTime(end) || end - start !== 2000
      || matched !== (score !== null) || matched !== (target_id !== null)
      || (score !== null && (!Number.isFinite(score) || score < 0 || score > 1))) throw new Error("invalid_counter_shadow");
    if (target_id !== null && (!isEvidenceId(target_id) || target_id === priorId)) {
      throw new Error("invalid_counter_shadow_target");
    }
    return { id: forecast_id, status: state, start, end, score, modelDigest, priorId, targetId: target_id };
  });
}

type Props = {
  generation: number; endpointId: string; onSelectEvidence?: (id: string) => void;
};

export function PeerCounterShadow(props: Props) {
  return <CounterShadowRead key={`${props.generation}:${props.endpointId}`} {...props} />;
}

function CounterShadowRead({ generation, endpointId, onSelectEvidence }: Props) {
  const request = useRef<symbol | null>(null);
  const [view, update] = useState<{ state: "idle" | "loading" | "ready" | "error"; entries: CounterPredictionEvidence[] }>({
    state: "idle", entries: [],
  });
  useLayoutEffect(() => () => { request.current = null; }, []);
  async function load() {
    const ticket = Symbol();
    request.current = ticket;
    update({ state: "loading", entries: [] });
    try {
      const entries = project(await invoke<Summary>("desktop_counter_shadow", { generation, endpointId }), endpointId);
      if (request.current === ticket) update({ state: "ready", entries });
    } catch {
      if (request.current === ticket) update({ state: "error", entries: [] });
    }
  }
  return <section aria-label="Counter prediction shadow" className="min-w-0 space-y-2 border-t border-hairline pt-3">
    <Button type="button" size="sm" variant="ghost" disabled={view.state === "loading"} onClick={() => void load()}>
      Read counter shadow forecasts
    </Button>
    {view.state === "error" && <p role="alert">Counter forecasts are unavailable.</p>}
    {view.state === "ready" && view.entries.length === 0 && <p role="status">No eligible prospective forecast is retained.</p>}
    {view.entries.length > 0 && <>
      <p>Uncalibrated shadow results</p>
      <ul className="space-y-3">{view.entries.map((entry) => {
        const { id, start, end, status, score, targetId } = entry;
        return <li key={id} className="min-w-0">
          <p className="[overflow-wrap:anywhere]">{new Date(start).toISOString()}–{new Date(end).toISOString()} · {labels[status]}
            {score !== null && <> · Residual {score.toFixed(3)}</>}
          </p>
          <LocalOperationalEvidence title="Explain forecast evidence" report={counterPredictionEvidenceReport(entry)} />
          {targetId !== null && onSelectEvidence && <Button type="button" size="sm" variant="ghost"
            onClick={() => onSelectEvidence(targetId)}>Use forecast target in shadow fusion</Button>}
        </li>;
      })}</ul>
    </>}
  </section>;
}
