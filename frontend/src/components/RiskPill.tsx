/**
 * [INPUT]: depends on clsx, RISK_TEXT/riskBucket/riskScore/RiskToken from ../lib/format
 * [OUTPUT]: exports RiskPill accessible threat severity pill
 * [POS]: shared risk level badge pairing text labels and optional tabular scores
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import clsx from "clsx";
import { RISK_TEXT, riskBucket, riskScore, type RiskToken } from "../lib/format";

const LABELS: Record<RiskToken, string> = {
  safe: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};
const RING: Record<RiskToken, string> = {
  safe: "border-[#a5e3cb] bg-[#e4f8f0]",
  medium: "border-[#fde68a] bg-[#fffbeb]",
  high: "border-[#fed7aa] bg-[#fff7ed]",
  critical: "border-[#fecdd3] bg-[#fff1f2]",
};

/** Maps a score/severity to the Mint-Pearl & SeaGreen risk ramp. Always pairs color with a text label. */
export function RiskPill({
  score,
  showNumber = true,
  className,
}: {
  score: number | null | undefined;
  showNumber?: boolean;
  className?: string;
}) {
  const bucket = riskBucket(score);
  return (
    <span
      className={clsx(
        "inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-small font-medium",
        RING[bucket],
        RISK_TEXT[bucket],
        className,
      )}
    >
      <span>{LABELS[bucket]}</span>
      {showNumber && score != null && (
        <span className="font-mono font-semibold tabular-nums">{riskScore(score)}</span>
      )}
    </span>
  );
}
