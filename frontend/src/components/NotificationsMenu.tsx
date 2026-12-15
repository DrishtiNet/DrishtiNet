/**
 * [INPUT]: depends on react, framer-motion, lucide-react
 * [OUTPUT]: exports NotificationsMenu dropdown component and ThreatNotification interface
 * [POS]: header action dropdown displaying real-time SOC threat notifications and jump links
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { useEffect, useRef, useState } from "react";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { Bell, Check, ChevronRight, ShieldAlert } from "lucide-react";

export interface ThreatNotification {
  id: string;
  severity: "critical" | "high" | "info";
  title: string;
  detail: string;
  time: string;
  read: boolean;
  link: string;
}

export interface NotificationsMenuProps {
  notifications: ThreatNotification[];
  onDismiss: (id: string) => void;
  onMarkAllRead: () => void;
  onNavigate: (link: string) => void;
}

const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];

export function NotificationsMenu({
  notifications,
  onDismiss,
  onMarkAllRead,
  onNavigate,
}: NotificationsMenuProps) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const unreadCount = notifications.filter((n) => !n.read).length;

  useEffect(() => {
    if (!open) return;
    const onClick = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("mousedown", onClick);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("mousedown", onClick);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  return (
    <MotionConfig reducedMotion="user">
      <div className="relative shrink-0" ref={ref}>
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-label="Threat notifications"
          aria-expanded={open}
          className="relative flex h-11 w-11 items-center justify-center rounded-lg border border-hairline bg-surface-1 text-ink-secondary shadow-card transition-[transform,background-color,border-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-edge-strong hover:bg-surface-2 hover:text-ink-primary motion-safe:active:scale-[0.97] lg:h-9 lg:w-9"
        >
          <Bell className="h-4 w-4" aria-hidden="true" />
          {unreadCount > 0 && (
            <span className="absolute -right-1.5 -top-1.5 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#be123c] px-1 font-mono text-[10px] font-bold tabular-nums text-[#ffffff] shadow-[0_1px_3px_rgba(190,18,60,0.28)]">
              {unreadCount}
            </span>
          )}
        </button>

        <AnimatePresence>
          {open && (
            <motion.div
              initial={{ opacity: 0, scale: 0.95, y: 4 }}
              animate={{ opacity: 1, scale: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
              exit={{ opacity: 0, scale: 0.95, y: 4, transition: { duration: 0.14, ease: EASE_OUT } }}
              className="origin-top-right absolute right-0 top-full z-50 mt-2 w-[min(24rem,calc(100vw-1.5rem))] overflow-hidden rounded-xl border border-hairline bg-surface-1 p-0 shadow-pop"
            >
              {/* Header */}
              <div className="flex items-center justify-between border-b border-hairline bg-surface-2 px-4 py-3">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-accent-400" aria-hidden="true" />
                  <span className="text-xs font-semibold text-ink-primary">Live Threat Notifications</span>
                </div>
                {unreadCount > 0 && (
                  <button
                    type="button"
                    onClick={onMarkAllRead}
                    className="flex min-h-[44px] items-center gap-1 font-mono text-[11px] font-medium text-accent-400 transition-[transform,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:text-ink-primary hover:underline motion-safe:active:scale-[0.97] sm:min-h-0"
                  >
                    <Check className="h-3 w-3" aria-hidden="true" /> Mark all read
                  </button>
                )}
              </div>

              {/* Notification items */}
              <div className="scrollbar-thin max-h-72 space-y-1.5 overflow-y-auto p-2">
                {notifications.length === 0 ? (
                  <div className="py-8 text-center text-xs text-ink-muted">
                    No active threat notifications. All vectors clear.
                  </div>
                ) : (
                  notifications.map((item) => (
                    <div
                      key={item.id}
                      className={clsx(
                        "group relative rounded-lg border p-2.5 transition-colors duration-[160ms]",
                        item.read
                          ? "border-hairline bg-surface-2 text-ink-secondary"
                          : "border-accent-border bg-surface-1 text-ink-primary shadow-card"
                      )}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {item.severity === "critical" && (
                            <span className="whitespace-nowrap shrink-0 rounded border border-[#fecdd3] bg-[#fff1f2] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#be123c]">
                              CRITICAL
                            </span>
                          )}
                          {item.severity === "high" && (
                            <span className="whitespace-nowrap shrink-0 rounded border border-[#fed7aa] bg-[#fff7ed] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#b3390a]">
                              HIGH
                            </span>
                          )}
                          {item.severity === "info" && (
                            <span className="whitespace-nowrap shrink-0 rounded border border-[#bfdbfe] bg-[#eff6ff] px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#1d4ed8]">
                              INFO
                            </span>
                          )}
                          <span className="text-xs font-semibold text-ink-primary">{item.title}</span>
                        </div>
                        <span className="shrink-0 font-mono text-[10px] text-ink-muted">{item.time}</span>
                      </div>

                      <p className="mt-1 whitespace-normal text-[11px] leading-snug text-ink-secondary">
                        {item.detail}
                      </p>

                      <div className="mt-2 flex items-center justify-between border-t border-hairline pt-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            setOpen(false);
                            onNavigate(item.link);
                          }}
                          className="flex min-h-[44px] items-center gap-1 font-mono text-[11px] font-medium text-accent-400 transition-[transform,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:text-ink-primary hover:underline motion-safe:active:scale-[0.97] sm:min-h-0"
                        >
                          <span>Inspect Vector</span>
                          <ChevronRight className="h-3 w-3" aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDismiss(item.id)}
                          className="min-h-[44px] font-mono text-[11px] text-ink-muted transition-[transform,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:text-ink-primary motion-safe:active:scale-[0.97] sm:min-h-0"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              {/* Footer */}
              <div className="flex items-center justify-between border-t border-hairline bg-surface-2 px-4 py-2 font-mono text-[11px] text-ink-muted">
                <span>Drishti Event Bus</span>
                <button
                  type="button"
                  onClick={() => {
                    setOpen(false);
                    onNavigate("/app/live");
                  }}
                  className="min-h-[44px] font-medium text-accent-400 transition-[transform,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:text-ink-primary hover:underline motion-safe:active:scale-[0.97] sm:min-h-0"
                >
                  Open Live Console
                </button>
              </div>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </MotionConfig>
  );
}
