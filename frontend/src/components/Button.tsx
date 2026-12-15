/**
 * [INPUT]: Uses clsx, Lucide's Loader2 and the active surface and status colors.
 * [OUTPUT]: exports Button component with Mint-Pearl & SeaGreen soft neumorphic primary, ghost, and danger variants
 * [POS]: shared tactile accessible action button across console views and forms
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { Loader2 } from "lucide-react";
import type { ButtonHTMLAttributes, ReactNode } from "react";

type Variant = "primary" | "ghost" | "danger";
type Size = "sm" | "md";

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
  children: ReactNode;
}

const VARIANTS: Record<Variant, string> = {
  primary:
    "bg-accent-500 text-on-primary border border-accent-600/35 shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.20)] hover:bg-accent-600 active:bg-accent-600 disabled:bg-bg-inset disabled:text-ink-muted disabled:border-hairline disabled:shadow-none",
  ghost:
    "bg-surface-1 text-ink-primary border border-hairline shadow-card hover:border-edge-strong hover:bg-surface-2 active:bg-bg-inset active:shadow-inset disabled:opacity-55",
  danger:
    "bg-[var(--dn-danger-wash,#fff1f2)] text-risk-critical border border-risk-critical/30 shadow-[0_1px_2px_rgba(190,18,60,0.06)] hover:bg-risk-critical/10 hover:border-risk-critical/50 active:shadow-inset disabled:opacity-55",
};
const SIZES: Record<Size, string> = {
  sm: "text-micro px-3 py-1.5 rounded-md gap-1.5",
  md: "text-body-sm px-4 py-2.5 rounded-lg gap-2",
};

export function Button({
  variant = "primary",
  size = "md",
  loading = false,
  disabled,
  children,
  className,
  ...rest
}: Props) {
  return (
    <button
      className={clsx(
        "inline-flex items-center justify-center font-medium transition-[color,background-color,border-color,box-shadow,transform] duration-[160ms] ease-out",
        "motion-safe:active:scale-[0.97] motion-reduce:transition-none",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-2 focus-visible:ring-offset-canvas",
        "disabled:cursor-not-allowed",
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      disabled={disabled || loading}
      {...rest}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />}
      {children}
    </button>
  );
}
