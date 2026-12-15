/**
 * [INPUT]: depends on X from lucide-react, React useEffect
 * [OUTPUT]: exports Drawer slide-over inspection panel component
 * [POS]: right-hand non-modal porcelain slide-over detail panel with Emil drawer easing and Escape dismissal
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { X } from "lucide-react";
import { useEffect, type ReactNode } from "react";

/** Right-hand slide-over used for node/path detail over the graph. */
export function Drawer({
  open,
  onClose,
  title,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  return (
    <div
      className={`pointer-events-none fixed inset-y-0 right-0 z-30 w-full max-w-md transition-[transform,opacity] ease-drawer motion-reduce:transition-none ${
        open ? "duration-[240ms] translate-x-0 opacity-100" : "duration-[160ms] translate-x-full opacity-0"
      }`}
      aria-hidden={!open}
    >
      <aside
        aria-label={typeof title === "string" ? title : "Detail panel"}
        className={`pointer-events-auto flex h-full flex-col border-l border-hairline bg-surface-1 text-ink-primary shadow-pop ${
          open ? "" : "invisible"
        }`}
      >
        <div className="flex items-center justify-between border-b border-hairline bg-surface-2/90 px-4 py-3">
          <div className="min-w-0 font-display text-h3 font-semibold text-ink-primary">{title}</div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close panel"
            className="rounded-md border border-transparent p-1.5 text-ink-secondary transition-[color,background-color,border-color,transform] duration-[160ms] ease-out hover:border-hairline hover:bg-bg-inset hover:text-ink-primary motion-safe:active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>
        <div className="scrollbar-thin flex-1 overflow-y-auto p-4">{children}</div>
      </aside>
    </div>
  );
}
