/**
 * [INPUT]: None. These objects are the committed fixture states.
 * [OUTPUT]: One fixture for each advisory panel state, plus indicator and confirmation variants.
 * [POS]: Supplies counts and copy for the alerts panel tests.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import type { AlertFixture, AlertFixtureState } from "./explain";

const shared = {
  deviceAlias: "Fixture endpoint",
  sourceKind: "aggregate_counter",
  modelProfile: "d_only_lab_fixture",
  policyRevision: "fixture-k2of3-v1",
  baselineLabel: "Constant benign reference",
  severity: null,
  incidentId: null,
  verifiedThreatIndicator: false,
  confirmedIncident: false,
  contributions: [] as AlertFixture["contributions"],
};

export const committedFixtures: Record<AlertFixtureState, AlertFixture> = {
  empty: { ...shared, state: "empty", coverage: "none", observedCount: 0, referenceCount: 0, windowCount: 0 },
  warming: { ...shared, state: "warming", coverage: "warming", observedCount: 1, referenceCount: 120, windowCount: 1 },
  normal: { ...shared, state: "normal", coverage: "complete", observedCount: 2, referenceCount: 120, windowCount: 2 },
  anomaly: {
    ...shared,
    state: "anomaly",
    coverage: "complete",
    observedCount: 3,
    referenceCount: 120,
    windowCount: 3,
    incidentId: "11111111-1111-4111-8111-111111111111",
    severity: "elevated",
    contributions: [
      { name: "rx_bytes", magnitude: 0 },
      { name: "tx_packets", magnitude: 0.25 },
      { name: "tx_bytes", magnitude: 0.5 },
    ],
  },
  abstain: { ...shared, state: "abstain", coverage: "insufficient", observedCount: 4, referenceCount: 120, windowCount: 4 },
  gap: { ...shared, state: "gap", coverage: "gap", observedCount: 5, referenceCount: 120, windowCount: 5 },
  revoked: { ...shared, state: "revoked", coverage: "none", observedCount: 6, referenceCount: 120, windowCount: 6 },
  error: { ...shared, state: "error", coverage: "none", observedCount: 7, referenceCount: 120, windowCount: 7 },
  stale: { ...shared, state: "stale", coverage: "complete", observedCount: 8, referenceCount: 120, windowCount: 8 },
};

export const verifiedFixture: AlertFixture = {
  ...committedFixtures.anomaly,
  incidentId: "22222222-2222-4222-8222-222222222222",
  verifiedThreatIndicator: true,
};

export const confirmedFixture: AlertFixture = {
  ...committedFixtures.anomaly,
  incidentId: "33333333-3333-4333-8333-333333333333",
  confirmedIncident: true,
};
