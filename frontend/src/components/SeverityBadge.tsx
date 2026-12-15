/**
 * [INPUT]: depends on clsx, RISK_TEXT/cvss/severityBucket/severityLabel from ../lib/format
 * [OUTPUT]: exports SeverityBadge vulnerability severity tag
 * [POS]: compact vulnerability badge for CVE rows and asset detail panels
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { RISK_TEXT, cvss, severityBucket, severityLabel } from "../lib/format";

export function SeverityBadge({
  severity,
  score,
}: {
  severity: string;
  score?: number | null;
}) {
  const bucket = severityBucket(severity);
  return (
    <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-xs border border-hairline bg-bg-inset px-2 py-0.5 text-small shadow-inset">
      <span className={clsx("font-semibold", RISK_TEXT[bucket])}>{severityLabel(severity)}</span>
      {score != null && (
        <span className="font-mono font-medium tabular-nums text-ink-secondary">{cvss(score)}</span>
      )}
    </span>
  );
}
