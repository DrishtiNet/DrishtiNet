/**
 * [INPUT]: depends on clsx
 * [OUTPUT]: exports StatCard and MiniStat metric display primitives
 * [POS]: Mint-Pearl & SeaGreen extruded KPI card and recessed MiniStat inset tray
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import type { ReactNode } from "react";

export function StatCard({
  label,
  value,
  hint,
  accent = false,
  children,
}: {
  label: string;
  value?: ReactNode;
  hint?: string;
  accent?: boolean;
  children?: ReactNode;
}) {
  return (
    <div
      className={clsx(
        "rounded-xl border bg-surface-1 p-5 shadow-card transition-[border-color,box-shadow] duration-200 ease-out",
        accent
          ? "border-[#fecdd3] bg-[#fff1f2]/45"
          : "border-hairline hover:border-edge-strong",
      )}
    >
      <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-ink-muted">
        {label}
      </div>
      <div className="mt-2 font-mono text-h1 font-semibold leading-none text-ink-primary tabular-nums">
        {children ?? value}
      </div>
      {hint && <div className="mt-1.5 text-small text-ink-secondary">{hint}</div>}
    </div>
  );
}

/** Slim recessed stat well for list-page header strips and inspection panels. */
export function MiniStat({
  label,
  value,
  toneClass,
}: {
  label: string;
  value: ReactNode;
  toneClass?: string;
}) {
  return (
    <div className="rounded-lg border border-hairline bg-bg-inset px-3.5 py-2.5 shadow-inset">
      <div className="text-[11px] font-semibold uppercase tracking-[0.06em] text-ink-muted">
        {label}
      </div>
      <div
        className={clsx(
          "mt-1 font-mono text-h3 font-semibold leading-none tabular-nums",
          toneClass ?? "text-ink-primary",
        )}
      >
        {value}
      </div>
    </div>
  );
}
