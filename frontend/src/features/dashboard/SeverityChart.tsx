/**
 * [INPUT]: depends on react-router-dom, lucide-react, format from ../../lib/format
 * [OUTPUT]: exports SeverityChart component rendering segmented bar and breakdown by vulnerability severity
 * [POS]: vulnerability telemetry widget on SOC executive Dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { Link } from "react-router-dom";
import { ShieldOff } from "lucide-react";
import { RISK_HEX } from "../../lib/format";

interface SeverityChartProps {
  breakdown: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
}

export function SeverityChart({ breakdown }: SeverityChartProps) {
  const rows = [
    { name: "Critical", value: breakdown.critical, hex: RISK_HEX.critical, key: "critical" },
    { name: "High", value: breakdown.high, hex: RISK_HEX.high, key: "high" },
    { name: "Medium", value: breakdown.medium, hex: RISK_HEX.medium, key: "medium" },
    { name: "Low", value: breakdown.low, hex: RISK_HEX.safe, key: "low" },
  ];
  const total = rows.reduce((s, r) => s + r.value, 0);
  const max = Math.max(...rows.map((r) => r.value), 1);

  if (total === 0) {
    return (
      <div className="flex items-center gap-2 py-6 text-small text-ink-muted">
        <ShieldOff className="h-4 w-4" aria-hidden="true" /> Zero open vulnerabilities detected.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Recessed Neumorphic Segmented Bar */}
      <div className="flex h-3 gap-1 overflow-hidden rounded-full bg-bg-inset shadow-inset p-0.5 border border-hairline">
        {rows
          .filter((r) => r.value > 0)
          .map((r) => (
            <span
              key={r.name}
              className="h-full rounded-full transition-[width] duration-300 ease-[cubic-bezier(0.23,1,0.32,1)] motion-reduce:transition-none"
              style={{ width: `${(r.value / total) * 100}%`, background: r.hex }}
              title={`${r.name}: ${r.value}`}
            />
          ))}
      </div>

      {/* Breakdown Rows */}
      <div className="space-y-2.5 pt-2">
        {rows.map((r) => {
          const pct = Math.round((r.value / total) * 100) || 0;
          return (
            <Link
              key={r.name}
              to={`/app/findings?severity=${r.key}`}
              className="group flex items-center gap-3 p-1.5 rounded-lg hover:bg-surface-2 transition-colors duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.99]"
            >
              <span
                className="h-2.5 w-2.5 shrink-0 rounded-full"
                style={{ background: r.hex }}
                aria-hidden="true"
              />
              <span className="w-20 shrink-0 text-small text-ink-secondary group-hover:text-ink-primary font-medium">
                {r.name}
              </span>
              <div className="h-2 flex-1 overflow-hidden rounded-full bg-bg-inset shadow-inset border border-hairline/70">
                <span
                  className="block h-full rounded-full transition-[width] duration-700 ease-[cubic-bezier(0.23,1,0.32,1)] motion-reduce:transition-none"
                  style={{
                    width: `${(r.value / max) * 100}%`,
                    background: r.hex,
                  }}
                />
              </div>
              <div className="w-20 shrink-0 text-right font-mono text-small tabular-nums text-ink-primary font-semibold flex items-center justify-end gap-1.5">
                <span>{r.value}</span>
                <span className="text-micro text-ink-muted font-normal">({pct}%)</span>
              </div>
            </Link>
          );
        })}
      </div>

      <div className="mt-4 flex items-center justify-between border-t border-hairline pt-3 font-mono text-micro text-ink-secondary">
        <span>Total open findings</span>
        <span className="tabular-nums font-semibold text-ink-primary text-small">{total}</span>
      </div>
    </div>
  );
}
