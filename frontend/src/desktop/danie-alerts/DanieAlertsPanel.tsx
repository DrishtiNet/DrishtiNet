/**
 * [INPUT]: A committed fixture, its generation, and an optional review callback.
 * [OUTPUT]: The advisory alerts panel for empty, warming, normal, anomaly, abstain, gap, revoked, error, and stale.
 * [POS]: Renders fixture counts and explanation fields. It does not sample a device.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useRef, type KeyboardEvent } from "react";
import { projectExplanation, type AlertFixture } from "./explain";

const STATUS: Record<AlertFixture["state"], string> = {
  empty: "No advisory incidents are in this committed fixture.",
  warming: "Warm-up is recording windows. No security alert is open.",
  normal: "The eligible window is inside the fixture baseline.",
  anomaly: "A security anomaly is open for review. It is not a verified threat indicator.",
  abstain: "The detector abstained. This is not a security anomaly.",
  gap: "A coverage gap reset persistence. This is a coverage warning, not a security anomaly.",
  revoked: "Monitoring is revoked. Intake is stopped.",
  error: "The committed fixture could not be read.",
  stale: "This result is stale and was not committed.",
};

const REVIEW_ACTIONS = [
  ["acknowledge", "Acknowledge incident"],
  ["dismiss", "Dismiss incident"],
  ["legitimate", "Mark legitimate"],
  ["resolve", "Resolve incident"],
] as const;

export type DanieAlertAction = (typeof REVIEW_ACTIONS)[number][0];

export type DanieAlertsPanelProps = {
  fixture: AlertFixture | null;
  generation: number;
  fixtureGeneration: number;
  onAction?: (action: DanieAlertAction, incidentId: string) => void;
};

export function DanieAlertsPanel({ fixture, generation, fixtureGeneration, onAction }: DanieAlertsPanelProps) {
  const buttonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const staleReply = fixture !== null && fixtureGeneration !== generation;
  const failed = fixture === null || fixture.state === "error";
  const explanation = fixture && !failed ? projectExplanation(fixture) : null;
  const showDetails = explanation !== null && !staleReply;
  const reviewable = Boolean(
    showDetails
    && fixture
    && fixture.incidentId
    && explanation
    && (explanation.classification === "anomaly"
      || explanation.classification === "verified_threat_indicator"
      || explanation.classification === "confirmed_incident"),
  );
  const message = statusMessage(fixture, staleReply, explanation?.classification ?? null);

  function moveFocus(index: number, key: string) {
    const enabled = buttonRefs.current.filter((button): button is HTMLButtonElement => !!button && !button.disabled);
    const current = buttonRefs.current[index];
    const position = current ? enabled.indexOf(current) : -1;
    if (position < 0) return;
    const next = key === "ArrowDown"
      ? enabled[(position + 1) % enabled.length]
      : enabled[(position - 1 + enabled.length) % enabled.length];
    next.focus();
  }

  function onKeyDown(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    moveFocus(index, event.key);
  }

  return (
    <section aria-labelledby="danie-alerts-heading">
      <h2 id="danie-alerts-heading">Advisory alerts</h2>
      <p>Committed fixture</p>
      {failed ? <p role="alert">{message}</p> : <p role="status">{message}</p>}
      {showDetails && explanation && fixture && (
        <>
          <p>Classification {explanation.classification}</p>
          <p>Source kind {explanation.sourceKind}</p>
          <p>Baseline {explanation.baselineLabel}</p>
          <p>Coverage {explanation.coverage}</p>
          <p>Model profile {fixture.modelProfile}</p>
          <p>Policy revision {fixture.policyRevision}</p>
          <p>Observed count {explanation.observedCount}</p>
          <p>Reference count {explanation.referenceCount}</p>
          <p>Window count {explanation.windowCount}</p>
          <p>Contribution count {explanation.contributionCount}</p>
          <p>{explanation.limitation}</p>
          <ol aria-label="Top contributions">
            {explanation.topContributions.map((item) => (
              <li key={item.name}>{item.name} {item.magnitude}</li>
            ))}
          </ol>
        </>
      )}
      <div>
        {REVIEW_ACTIONS.map(([action, name], index) => (
          <button
            key={action}
            type="button"
            ref={(node) => { buttonRefs.current[index] = node; }}
            disabled={!reviewable}
            onKeyDown={(event) => onKeyDown(event, index)}
            onClick={() => {
              if (reviewable && fixture?.incidentId) onAction?.(action, fixture.incidentId);
            }}
          >
            {name}
          </button>
        ))}
      </div>
    </section>
  );
}

function statusMessage(fixture: AlertFixture | null, staleReply: boolean, classification: string | null) {
  if (fixture === null || fixture.state === "error") return STATUS.error;
  if (staleReply) return "This reply is stale.";
  if (classification === "verified_threat_indicator") {
    return "A verified threat indicator is on record. It is separate from the behavioural anomaly.";
  }
  if (classification === "confirmed_incident") {
    return "A person confirmed this incident locally. Confirmation is not remediation.";
  }
  return STATUS[fixture.state];
}
