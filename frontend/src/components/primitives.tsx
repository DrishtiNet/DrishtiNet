/**
 * [INPUT]: depends on clsx, icons from lucide-react
 * [OUTPUT]: exports Card, Select, Skeleton, LoadingBlock, EmptyState, and ErrorState primitives
 * [POS]: core Mint-Pearl & SeaGreen soft neumorphic container and state primitives used across console views
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { AlertTriangle, ChevronDown, Inbox, Loader2, RotateCw } from "lucide-react";
import type { ReactNode, SelectHTMLAttributes } from "react";

export function Card({
  children,
  className,
  enter = false,
}: {
  children: ReactNode;
  className?: string;
  /** Opt-in fade/slide-up on mount (CSS, reduced-motion aware). */
  enter?: boolean;
}) {
  return (
    <div
      className={clsx(
        "relative rounded-xl border border-hairline bg-surface-1 shadow-card transition-[border-color,background-color,box-shadow] duration-200 ease-out hover:border-edge-strong",
        enter && "animate-card-enter",
        className,
      )}
    >
      {children}
    </div>
  );
}

/** Styled `<select>` preserving native semantics with a custom light-theme chevron. */
export function Select({
  uiSize = "md",
  className,
  ...select
}: { uiSize?: "sm" | "md" } & SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <div className="relative inline-flex">
      <select
        {...select}
        className={clsx(
          "appearance-none rounded-md border border-hairline bg-surface-1 shadow-card outline-none transition-[border-color,background-color,box-shadow] duration-[160ms] ease-out hover:border-edge-strong focus-visible:border-accent-400 focus-visible:ring-4 focus-visible:ring-accent-400/15",
          uiSize === "sm"
            ? "py-1.5 pl-2.5 pr-7 font-mono text-[11px]"
            : "py-1.5 pl-3 pr-8 text-small",
          className ?? "text-ink-primary",
        )}
      />
      <ChevronDown
        aria-hidden="true"
        className={clsx(
          "pointer-events-none absolute top-1/2 -translate-y-1/2 text-ink-muted",
          uiSize === "sm" ? "right-2 h-3 w-3" : "right-2.5 h-3.5 w-3.5",
        )}
      />
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={clsx("animate-shimmer motion-reduce:animate-none rounded-sm bg-bg-inset shadow-inset", className)}
      aria-hidden="true"
    />
  );
}

export function LoadingBlock({ label = "Loading..." }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 p-6 text-ink-secondary">
      <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />
      <span className="text-small">{label}</span>
    </div>
  );
}

export function EmptyState({
  title,
  hint,
  action,
}: {
  title: string;
  hint?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed border-edge-strong bg-surface-1 p-10 text-center shadow-card">
      <Inbox className="h-8 w-8 text-ink-muted" aria-hidden="true" />
      <div className="font-display text-h3 font-semibold text-ink-primary">{title}</div>
      {hint && <p className="max-w-sm text-small text-ink-secondary">{hint}</p>}
      {action}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-[#fecdd3] bg-surface-1 p-8 text-center shadow-card">
      <AlertTriangle className="h-7 w-7 text-risk-critical" aria-hidden="true" />
      <p className="max-w-sm text-small text-ink-secondary">{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 text-small font-medium text-ink-primary shadow-card transition-[color,background-color,border-color,box-shadow,transform] duration-[160ms] ease-out hover:border-edge-strong hover:bg-surface-2 motion-safe:active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-2"
        >
          <RotateCw className="h-3.5 w-3.5" aria-hidden="true" /> Retry
        </button>
      )}
    </div>
  );
}
