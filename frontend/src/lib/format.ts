/**
 * [INPUT]: None (pure utility functions)
 * [OUTPUT]: exports risk tokens, hex/text ramps, score/severity bucket mappers, and cyber exposure formatters
 * [POS]: shared presentation formatting layer used across components and pages
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// DrishtiNet: sovereign format helpers for cyber risk, severity, and deterministic exposure
export type RiskToken = "safe" | "medium" | "high" | "critical";

export const RISK_HEX: Record<RiskToken, string> = {
  safe: "#156d49",
  medium: "#92400e",
  high: "#b3390a",
  critical: "#be123c",
};

export const RISK_TEXT: Record<RiskToken, string> = {
  safe: "text-risk-safe",
  medium: "text-risk-medium",
  high: "text-risk-high",
  critical: "text-risk-critical",
};

export function riskBucket(score: number | null | undefined): RiskToken {
  if (score == null) return "safe";
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "safe";
}

export function riskScore(score: number | null | undefined): string {
  if (score == null) return "0";
  return Number.isInteger(score) ? score.toString() : score.toFixed(1);
}

export function severityBucket(severity: string | null | undefined): RiskToken {
  const s = (severity ?? "").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high") return "high";
  if (s === "medium") return "medium";
  return "safe";
}

export function severityLabel(severity: string | null | undefined): string {
  const s = (severity ?? "").toLowerCase();
  if (s === "critical") return "Critical";
  if (s === "high") return "High";
  if (s === "medium") return "Medium";
  if (s === "low") return "Low";
  return severity || "None";
}

export function cvss(score: number | null | undefined): string {
  if (score == null) return "0.0";
  return score.toFixed(1);
}

/**
 * Deterministic threat exposure index (0.0 to 10.0 scale)
 * Zero pricing or financial claims; pure cybersecurity severity.
 */
export function threatIndex(value: number | null | undefined): string {
  if (value == null || value === 0) return "0.0";
  if (value >= 400_000) return "9.8";
  if (value >= 150_000) return "8.7";
  if (value >= 40_000) return "6.8";
  if (value >= 10_000) return "4.9";
  return "2.5";
}

/**
 * Cyber threat index badge string (No dollar signs)
 */
export function money(value: number | null | undefined): string {
  if (value == null || value === 0) return "0.0 EXP";
  if (value >= 400_000) return "EXP 9.8 (Critical)";
  if (value >= 150_000) return "EXP 8.7 (High)";
  if (value >= 40_000) return "EXP 6.8 (Medium)";
  return "EXP 4.2 (Low)";
}

export function moneyFull(value: number | null | undefined): string {
  if (value == null || value === 0) return "0.0 Threat Index";
  if (value >= 400_000) return "9.8 / 10 · Critical Exposure";
  if (value >= 150_000) return "8.7 / 10 · High Exposure";
  if (value >= 40_000) return "6.8 / 10 · Moderate Exposure";
  return "4.2 / 10 · Standard Exposure";
}

export function percent(val: number | null | undefined): string {
  if (val == null) return "0%";
  const p = val <= 1 ? val * 100 : val;
  return `${Math.round(p)}%`;
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${(bytes / Math.pow(k, i)).toFixed(1)} ${sizes[i]}`;
}
