/**
 * [INPUT]: depends on clsx, animate/useReducedMotion from framer-motion, LucideIcon type, React hooks
 * [OUTPUT]: exports RegTicks, Eyebrow, Panel, StatReadout, CountUp, and Delta console primitives
 * [POS]: shared Mint-Pearl & SeaGreen soft neumorphic console panel, readout, and tabular metric primitives
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { animate, useReducedMotion } from "framer-motion";
import type { LucideIcon } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";

/** Retained for API compatibility; decorative corner ticks are omitted in the light theme. */
export function RegTicks() {
  return null;
}

/** Retained for backward compile compatibility; decorative kickers and pulsing dots are omitted above headings. */
export function Eyebrow({
  children: _children,
  tone: _tone = "accent",
  className: _className,
}: {
  children: ReactNode;
  tone?: "accent" | "critical" | "safe" | "muted";
  className?: string;
}) {
  return null;
}

/**
 * Extruded neumorphic instrument panel on porcelain surface with crisp mint-slate borders.
 * Preserves `index` and `eyebrow` props for backward compatibility while keeping
 * headings uncluttered (`eyebrow` acts only as fallback when `title` is omitted).
 */
export function Panel({
  index: _index,
  eyebrow,
  title,
  icon: Icon,
  meta,
  tone = "accent",
  glow = false,
  bodyClassName,
  className,
  children,
}: {
  index?: string;
  eyebrow?: ReactNode;
  title?: ReactNode;
  icon?: LucideIcon;
  meta?: ReactNode;
  tone?: "accent" | "critical" | "safe";
  glow?: boolean;
  bodyClassName?: string;
  className?: string;
  children: ReactNode;
}) {
  const heading = title ?? eyebrow;
  const borderClass =
    tone === "critical"
      ? glow
        ? "border-risk-critical/45 hover:border-risk-critical/65"
        : "border-[#fecdd3] hover:border-risk-critical/50"
      : tone === "safe"
        ? "border-[#a5e3cb] hover:border-risk-safe/55"
        : "border-hairline hover:border-edge-strong";
  const iconTone =
    tone === "critical"
      ? "text-risk-critical"
      : tone === "safe"
        ? "text-risk-safe"
        : "text-accent-400";

  return (
    <section
      className={clsx(
        "relative overflow-hidden rounded-xl border bg-surface-1 shadow-card transition-[border-color,box-shadow] duration-200 ease-out",
        borderClass,
        className,
      )}
    >
      {(heading || meta) && (
        <header className="flex items-start justify-between gap-3 px-5 pt-5">
          <div className="min-w-0">
            {heading && (
              <h2 className="flex items-center gap-2 font-display text-h2 font-semibold tracking-tight text-ink-primary">
                {Icon && <Icon className={clsx("h-[18px] w-[18px] shrink-0", iconTone)} aria-hidden="true" />}
                {heading}
              </h2>
            )}
          </div>
          {meta && <div className="flex shrink-0 items-center gap-3">{meta}</div>}
        </header>
      )}
      <div className={clsx(bodyClassName ?? "p-5")}>{children}</div>
    </section>
  );
}

/** Instrument stat readout with accessible label, tabular display numeral, and optional delta chip. */
export function StatReadout({
  label,
  children,
  delta,
  tone = "neutral",
  className,
}: {
  label: string;
  children: ReactNode;
  delta?: ReactNode;
  tone?: "neutral" | "accent" | "critical";
  className?: string;
}) {
  const ring =
    tone === "critical"
      ? "border-[#fecdd3] bg-[#fff1f2]/45"
      : tone === "accent"
        ? "border-accent-border bg-accent-wash/55"
        : "border-hairline hover:border-edge-strong";

  return (
    <div
      className={clsx(
        "relative overflow-hidden rounded-xl border bg-surface-1 p-5 shadow-card transition-[border-color,box-shadow] duration-200 ease-out",
        ring,
        className,
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-[0.06em] text-ink-muted">
          {label}
        </span>
        {delta}
      </div>
      <div className="mt-3 font-display text-[2rem] font-bold leading-none tracking-tight text-ink-primary tabular-nums">
        {children}
      </div>
    </div>
  );
}

/** Reduced-motion-aware count-up animating from 0 to `value`. */
export function CountUp({
  value,
  format = (n) => String(Math.round(n)),
  durationMs = 1100,
  className,
}: {
  value: number;
  format?: (n: number) => string;
  durationMs?: number;
  className?: string;
}) {
  const reduce = useReducedMotion();
  const [display, setDisplay] = useState(() => (reduce ? format(value) : format(0)));
  const fromRef = useRef(0);

  useEffect(() => {
    if (reduce) {
      setDisplay(format(value));
      return;
    }
    const controls = animate(fromRef.current, value, {
      duration: durationMs / 1000,
      ease: [0.23, 1, 0.32, 1],
      onUpdate: (v) => setDisplay(format(v)),
    });
    fromRef.current = value;
    return () => controls.stop();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, reduce, durationMs]);

  return <span className={className}>{display}</span>;
}

/** Delta indicator chip with soft-tinted semantic contrast. */
export function Delta({
  children,
  tone = "up",
}: {
  children: ReactNode;
  tone?: "up" | "down" | "flat";
}) {
  const cls =
    tone === "down"
      ? "border border-[#a5e3cb] bg-[#e4f8f0] text-risk-safe"
      : tone === "up"
        ? "border border-[#fecdd3] bg-[#fff1f2] text-risk-critical"
        : "border border-hairline bg-bg-inset text-ink-secondary";
  return (
    <span className={clsx("whitespace-nowrap shrink-0 rounded-sm px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums", cls)}>
      {children}
    </span>
  );
}
