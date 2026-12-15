/**
 * [INPUT]: depends on clsx, money and moneyFull from ../lib/format
 * [OUTPUT]: exports MoneyValue and ExposureValue components for deterministic threat exposure display
 * [POS]: shared cyber exposure metric component used across attack paths, assets, and dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { money, moneyFull } from "../lib/format";

/** Deterministic cyber exposure rating with tabular monospace alignment. */
export function MoneyValue({
  value,
  className,
  tint = false,
  size = "md",
}: {
  value: number | null | undefined;
  className?: string;
  tint?: boolean;
  size?: "sm" | "md" | "lg" | "xl";
}) {
  const sizes = {
    sm: "text-small",
    md: "text-mono-data",
    lg: "text-h3",
    xl: "font-display text-display",
  };

  const isCritical = value != null && value >= 150_000;
  const isHigh = value != null && value >= 40_000 && value < 150_000;

  return (
    <span
      title={moneyFull(value)}
      className={clsx(
        "inline-flex items-center gap-1.5 whitespace-nowrap font-mono tabular-nums tracking-tight",
        sizes[size],
        tint && isCritical
          ? "text-risk-critical"
          : tint && isHigh
            ? "text-risk-high"
            : "text-ink-primary",
        className,
      )}
    >
      <span className="font-semibold">{money(value)}</span>
    </span>
  );
}

export const ExposureValue = MoneyValue;
