/**
 * [INPUT]: depends on CountUp from ../../components/ui/console, framer-motion, lucide-react
 * [OUTPUT]: exports RadialExposureGauge component rendering 0-100 cyber exposure arc gauge in Mint-Pearl & SeaGreen theme
 * [POS]: primary visual gauge for KPI 1 in the Executive Metric Grid on Dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { motion, useReducedMotion } from "framer-motion";
import { TrendingUp, ShieldCheck } from "lucide-react";
import { CountUp } from "../../components/ui/console";

interface RadialExposureGaugeProps {
  score: number;
  maxScore?: number;
  isThreatActive: boolean;
  trendPct?: number;
}

export function RadialExposureGauge({
  score,
  maxScore = 100,
  isThreatActive,
  trendPct = 12.4,
}: RadialExposureGaugeProps) {
  const shouldReduceMotion = useReducedMotion();
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const totalArc = circumference * 0.72;
  const clampedScore = Math.min(Math.max(score, 0), maxScore);
  const strokeDashoffset = totalArc - (clampedScore / maxScore) * totalArc;

  const strokeColor = isThreatActive ? "#be123c" : "#187a5b";

  return (
    <div className="flex flex-col items-center justify-center relative select-none">
      <div className="relative w-36 h-36 flex items-center justify-center">
        <svg
          viewBox="0 0 120 120"
          className="w-full h-full transform -rotate-[125deg]"
          role="img"
          aria-label={`Global exposure score ${score.toFixed(1)} out of ${maxScore}`}
        >
          <defs>
            <linearGradient id="gaugeGradient" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#187a5b" />
              <stop offset="45%" stopColor="#92400e" />
              <stop offset="75%" stopColor="#b3390a" />
              <stop offset="100%" stopColor="#be123c" />
            </linearGradient>
          </defs>

          <circle
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke="#d8e4df"
            strokeWidth="9"
            strokeLinecap="round"
            strokeDasharray={`${totalArc} ${circumference}`}
          />

          <motion.circle
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke={isThreatActive ? "url(#gaugeGradient)" : strokeColor}
            strokeWidth="9.5"
            strokeLinecap="round"
            strokeDasharray={`${totalArc} ${circumference}`}
            initial={shouldReduceMotion ? false : { strokeDashoffset: totalArc }}
            animate={{ strokeDashoffset }}
            transition={
              shouldReduceMotion
                ? { duration: 0 }
                : { duration: 1.0, ease: [0.23, 1, 0.32, 1] }
            }
          />
        </svg>

        <div className="absolute inset-0 flex flex-col items-center justify-center text-center pt-2">
          <div className="font-display text-3xl font-bold tracking-tight tabular-nums flex items-baseline justify-center">
            <span className={isThreatActive ? "text-risk-critical" : "text-risk-safe"}>
              <CountUp value={score} format={(v) => v.toFixed(1)} durationMs={1000} />
            </span>
          </div>
          <span className="font-mono text-micro text-ink-muted -mt-0.5">/ {maxScore}</span>
        </div>
      </div>

      <div className="mt-1 flex items-center justify-center gap-1.5 font-mono text-micro">
        {isThreatActive ? (
          <span className="inline-flex items-center gap-1 text-risk-critical font-semibold">
            <TrendingUp className="h-3.5 w-3.5" aria-hidden="true" />
            <span>+{trendPct}% vs benchmark</span>
          </span>
        ) : (
          <span className="inline-flex items-center gap-1 text-risk-safe font-semibold">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Optimal Defense</span>
          </span>
        )}
      </div>
    </div>
  );
}
