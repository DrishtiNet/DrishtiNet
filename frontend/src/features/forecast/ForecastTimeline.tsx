/**
 * [INPUT]: depends on ForecastStep from ./types, lucide-react
 * [OUTPUT]: exports ForecastTimeline with model score, class confidence, and optional MITRE mapping per step
 * [POS]: presents experimental rollout steps in ForecastPage
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import type { ForecastStep } from "./types";
import { ArrowDown, ExternalLink } from "lucide-react";

export function ForecastTimeline({ steps }: { steps: ForecastStep[] }) {
  if (!steps.length) {
    return <p className="p-4 font-mono text-small text-ink-muted">No forecast steps available.</p>;
  }

  return (
    <div className="space-y-3">
      <p className="font-mono text-micro text-ink-muted">Step duration is unverified.</p>
      {steps.map((step, i) => {
        const isInitialStep = step.step === 1;
        const confidencePct = Math.round(step.prediction_confidence * 100);
        const threatScore = Math.round(step.threat_score * 100);

        return (
          <div key={step.step} className="relative">
            <div
              className={`relative overflow-hidden rounded-xl border bg-surface-1 p-4 sm:p-5 shadow-card transition-colors duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] hover:border-edge-strong ${
                isInitialStep ? "border-accent-border ring-1 ring-accent-500/20" : "border-hairline"
              }`}
            >
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3.5">
                  <div
                    className="flex h-11 shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-wash px-3 font-mono text-small font-bold text-accent-400"
                  >
                    <span>Model step {step.step}</span>
                  </div>

                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-display text-base font-semibold tracking-tight text-ink-primary">
                        {step.predicted_class === "NORMAL" ? "Normal traffic" : step.predicted_class.replace(/_/g, " ")}
                      </span>
                      {step.mitre?.technique_id && (
                        <a
                          href={`https://attack.mitre.org/techniques/${step.mitre.technique_id.replace(/\./g, "/")}/`}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded border border-accent-border bg-accent-wash px-2 py-0.5 font-mono text-[11px] font-semibold text-accent-400 hover:border-accent-500 whitespace-nowrap shrink-0 transition-colors motion-safe:active:scale-[0.97]"
                          title="View technique on MITRE ATT&CK"
                        >
                          <span className="whitespace-nowrap">{step.mitre.technique_id}</span>
                          <ExternalLink className="h-3 w-3 opacity-80 shrink-0" aria-hidden="true" />
                        </a>
                      )}
                      {step.mitre?.tactic_id && (
                        <span className="rounded bg-bg-inset shadow-inset border border-hairline px-2 py-0.5 font-mono text-[11px] uppercase tracking-wider text-ink-secondary whitespace-nowrap shrink-0">
                          {step.mitre.tactic_id}
                        </span>
                      )}
                    </div>

                    {step.mitre?.technique_name && (
                      <p className="font-mono text-micro text-ink-secondary">{step.mitre.technique_name}</p>
                    )}
                  </div>
                </div>

                {/* Model Scores */}
                <div className="flex shrink-0 flex-col sm:items-end">
                  <div className="flex items-baseline gap-1.5">
                    <span className="font-mono text-micro text-ink-muted">Class confidence</span>
                    <span className="font-mono text-base font-bold tabular-nums text-ink-primary">
                      {confidencePct}%
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-ink-muted">
                    Uncalibrated threat score {threatScore}/100
                  </div>
                </div>
              </div>

              {/* Class Confidence Meter */}
              <div className="mt-4 h-2 overflow-hidden rounded-full border border-hairline bg-bg-inset shadow-inset" aria-hidden="true">
                <div
                  className="h-full rounded-full bg-accent-500 transition-[width] duration-700 ease-[cubic-bezier(0.23,1,0.32,1)] motion-reduce:transition-none"
                  style={{ width: `${confidencePct}%` }}
                />
              </div>
            </div>

            {i < steps.length - 1 && (
              <div className="flex justify-center py-1" aria-hidden="true">
                <div className="flex h-5 w-5 items-center justify-center rounded-full border border-hairline bg-bg-inset shadow-inset text-ink-muted">
                  <ArrowDown className="h-3 w-3" />
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
