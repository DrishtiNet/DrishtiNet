/**
 * [INPUT]: A committed alert fixture. No random series and no network sample.
 * [OUTPUT]: Ordered contributions, baseline, coverage, source kind, and classification.
 * [POS]: Pure explanation for the advisory alerts panel.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */

export type AlertFixtureState =
  | "empty"
  | "warming"
  | "normal"
  | "anomaly"
  | "abstain"
  | "gap"
  | "revoked"
  | "error"
  | "stale";

export type Contribution = { name: string; magnitude: number };

export type AlertFixture = {
  state: AlertFixtureState;
  deviceAlias: string;
  sourceKind: string;
  modelProfile: string;
  policyRevision: string;
  coverage: string;
  baselineLabel: string;
  observedCount: number;
  referenceCount: number;
  windowCount: number;
  contributions: readonly Contribution[];
  incidentId: string | null;
  severity: string | null;
  verifiedThreatIndicator: boolean;
  confirmedIncident: boolean;
};

export type AlertClassification =
  | "none"
  | "anomaly"
  | "verified_threat_indicator"
  | "confirmed_incident"
  | "coverage"
  | "abstain"
  | "error"
  | "stale";

export type ExplanationProjection = {
  state: AlertFixtureState;
  topContributions: readonly Contribution[];
  baselineLabel: string;
  coverage: string;
  sourceKind: string;
  observedCount: number;
  referenceCount: number;
  windowCount: number;
  contributionCount: number;
  classification: AlertClassification;
  limitation: string;
};

export function projectExplanation(fixture: AlertFixture): ExplanationProjection {
  const topContributions = [...fixture.contributions].sort(
    (left, right) => right.magnitude - left.magnitude || left.name.localeCompare(right.name),
  );
  return {
    state: fixture.state,
    topContributions,
    baselineLabel: fixture.baselineLabel,
    coverage: fixture.coverage,
    sourceKind: fixture.sourceKind,
    observedCount: fixture.observedCount,
    referenceCount: fixture.referenceCount,
    windowCount: fixture.windowCount,
    contributionCount: fixture.contributions.length,
    classification: classifyFixture(fixture),
    limitation: "This score is not an attack probability.",
  };
}

function classifyFixture(fixture: AlertFixture): AlertClassification {
  if (fixture.state === "error") return "error";
  if (fixture.state === "stale") return "stale";
  if (fixture.state === "gap") return "coverage";
  if (fixture.state === "abstain") return "abstain";
  if (fixture.verifiedThreatIndicator) return "verified_threat_indicator";
  if (fixture.confirmedIncident) return "confirmed_incident";
  if (fixture.state === "anomaly") return "anomaly";
  return "none";
}
