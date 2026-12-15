/**
 * [INPUT]: depends on Check/Copy from lucide-react, React hooks
 * [OUTPUT]: exports CodeBlock monospace code snippet viewer with copy-to-clipboard button
 * [POS]: recessed mint-slate inset code well used in remediation and reports
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { Check, Copy } from "lucide-react";
import { useEffect, useRef, useState } from "react";

export function CodeBlock({ code, language }: { code: string; language?: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => { if (timer.current) clearTimeout(timer.current); }, []);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      if (timer.current) clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), 1500);
    } catch {
      /* Clipboard access blocked; keep existing state. */
    }
  };

  return (
    <div className="overflow-hidden rounded-md border border-hairline bg-bg-inset shadow-inset">
      <div className="flex items-center justify-between border-b border-hairline bg-surface-2 px-3 py-1.5">
        <span className="font-mono text-small font-medium uppercase tracking-[0.04em] text-ink-secondary">
          {language ?? "script"}
        </span>
        <button
          type="button"
          onClick={copy}
          className="inline-flex items-center gap-1.5 rounded-sm border border-hairline bg-surface-1 px-2.5 py-1 text-small font-medium text-ink-secondary shadow-card transition-[color,background-color,border-color,transform] duration-[160ms] ease-out hover:border-edge-strong hover:text-ink-primary motion-safe:active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400"
        >
          {copied ? (
            <Check className="h-3.5 w-3.5 text-risk-safe" aria-hidden="true" />
          ) : (
            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
          )}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="scrollbar-thin max-h-[420px] overflow-auto p-4 text-small leading-relaxed">
        <code className="font-mono text-ink-primary">{code}</code>
      </pre>
    </div>
  );
}
