/**
 * [INPUT]: depends on CheckCircle2/Info/XCircle from lucide-react, useToast from ../store/graphStore
 * [OUTPUT]: exports ToastHost floating notification container
 * [POS]: global Mint-Pearl & SeaGreen soft neumorphic toast host rendered at application root
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { CheckCircle2, Info, XCircle } from "lucide-react";
import { useEffect } from "react";
import { useToast } from "../store/graphStore";

export function ToastHost() {
  const { message, variant, hide } = useToast();
  useEffect(() => {
    if (!message) return;
    const t = setTimeout(hide, 3200);
    return () => clearTimeout(t);
  }, [message, hide]);

  if (!message) return null;
  const Icon = variant === "success" ? CheckCircle2 : variant === "error" ? XCircle : Info;
  const tint =
    variant === "success"
      ? "text-risk-safe"
      : variant === "error"
        ? "text-risk-critical"
        : "text-accent-400";
  return (
    <div
      key={message}
      role={variant === "error" ? "alert" : "status"}
      aria-live="polite"
      className="animate-toast-in pointer-events-none fixed bottom-6 left-1/2 z-50 -translate-x-1/2"
    >
      <div className="pointer-events-auto flex items-center gap-2.5 rounded-lg border border-edge-strong bg-surface-1 px-4 py-2.5 text-body text-ink-primary shadow-pop">
        <Icon className={`h-4 w-4 shrink-0 ${tint}`} aria-hidden="true" />
        <span>{message}</span>
      </div>
    </div>
  );
}
