/**
 * [INPUT]: depends on RISK_HEX from ../../lib/format
 * [OUTPUT]: exports BlastLegend component displaying severity and blast-radius swatch legend
 * [POS]: floating legend card rendered inside AttackMap control cluster
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { RISK_HEX } from "../../lib/format";

const ITEMS = [
  { hex: RISK_HEX.safe, label: "Low" },
  { hex: RISK_HEX.medium, label: "Medium" },
  { hex: RISK_HEX.high, label: "High" },
  { hex: RISK_HEX.critical, label: "Critical / blast radius" },
];

export function BlastLegend() {
  return (
    <div className="rounded-lg border border-hairline bg-surface-1 p-3 shadow-card">
      <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-[0.02em] text-ink-muted">
        Risk temperature
      </div>
      <div className="space-y-1.5">
        {ITEMS.map((i) => (
          <div key={i.label} className="flex items-center gap-2 text-[11px] text-ink-secondary">
            <span aria-hidden="true" className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: i.hex }} />
            <span>{i.label}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
