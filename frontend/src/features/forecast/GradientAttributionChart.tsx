/**
 * [INPUT]: depends on ForecastAttribution from ./types and BarChart3 from lucide-react
 * [OUTPUT]: exports GradientAttributionChart for relative gradient magnitude
 * [POS]: shows first-step input sensitivity in ForecastPage
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { BarChart3 } from "lucide-react";
import type { ForecastAttribution } from "./types";

const FEATURE_LABELS: Record<string, string> = {
  port_scan_score: "Port Scan Score",
  flow_iat_std: "Flow IAT Std Dev",
  packets_per_sec: "Packets / sec",
  syn_ratio: "TCP SYN Ratio",
  bytes_per_sec: "Bytes / sec",
  unique_dst: "Unique Destinations",
  payload_entropy: "Payload Shannon Entropy",
  ack_ratio: "TCP ACK Ratio",
  psh_ratio: "TCP PSH Ratio",
  fin_ratio: "TCP FIN Ratio",
  rst_ratio: "TCP RST Ratio",
  mean_duration: "Mean Flow Duration",
  mean_bytes: "Mean Bytes / Flow",
  total_bytes: "Total Byte Volume",
};

export function GradientAttributionChart({ attribution }: { attribution: ForecastAttribution }) {
  if (attribution.status === "unavailable" || attribution.features.length === 0) {
    return <p className="p-4 font-mono text-small text-ink-muted">Feature attribution unavailable.</p>;
  }

  return (
    <div className="space-y-3.5">
      {attribution.features.map((f) => {
        const label = FEATURE_LABELS[f.feature] || f.feature.replace(/_/g, " ");

        return (
          <div key={f.feature} className="space-y-1.5 rounded-lg border border-hairline bg-surface-2 p-2.5 transition-colors duration-[180ms] hover:border-edge-strong">
            <div className="flex items-center justify-between text-micro">
              <span className="font-mono font-medium text-ink-secondary">{label}</span>
              <span className="font-mono font-bold tabular-nums text-accent-400">
                {f.contribution.toFixed(3)}
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-bg-inset shadow-inset border border-hairline">
              <div
                className="h-full rounded-full bg-accent-500 transition-[width] duration-700 ease-[cubic-bezier(0.23,1,0.32,1)] motion-reduce:transition-none"
                style={{ width: `${f.contribution * 100}%` }}
              />
            </div>
          </div>
        );
      })}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-hairline pt-3 text-[11px] font-mono text-ink-secondary">
        <div className="flex items-center gap-1.5">
          <BarChart3 className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
          <span>Step {attribution.step} · {attribution.features.length} features</span>
        </div>
        <span className="text-ink-muted">Relative sensitivity (0–1)</span>
      </div>
    </div>
  );
}
