/**
 * [INPUT]: Uses retained incident counters and cutoff-scoped flow, prediction evidence, verified model reads or native recovery selection.
 * [OUTPUT]: Builds and displays a bounded local evidence report with explicit unavailable facts.
 * [POS]: Prevents operational explanations from passing workspace input or permissions to a provider.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useState } from "react";
import type { IncidentObservation } from "./danie-alerts/incidentClient";
import type { PeerTwinSnapshot } from "./danie-device/peerTwinClient";
import type { RecoveredWorkspaceSelection } from "./recovery/RecoveredWorkspacePanel";

type EvidenceFact = Readonly<{ label: string; value: string }>;
type Report = Readonly<{ facts: readonly EvidenceFact[]; limits: readonly string[] }>;
type ModelStatus = Readonly<{ digest: string; loaded: boolean; revision: number }>;

export type ModelEvidenceReceipt = Readonly<{
  action: "activate" | "rollback";
  approvalId: string;
  activeDigest: string;
  previousDigest: string;
  committedGeneration: number;
}>;

export type CounterPredictionEvidence = Readonly<{
  id: string;
  modelDigest: string;
  priorId: string;
  targetId: string | null;
  start: number;
  end: number;
  status: "pending_target" | "eligible_shadow" | "expired" | "abstain";
  score: number | null;
}>;

const sha256 = /^[a-f0-9]{64}$/;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const referenceId = /^[a-zA-Z0-9._:|=+-]{1,200}$/;

function epoch(value: number) {
  return Number.isSafeInteger(value) && value >= 0 && value <= 253_402_300_799_999;
}

function utc(value: number) {
  return new Date(value).toISOString();
}

export function incidentEvidenceReport(incidentId: string, evidenceRef: string, observation: IncidentObservation | null): Report {
  const facts: EvidenceFact[] = [
    { label: "Incident record", value: uuid.test(incidentId) ? incidentId : "Unavailable" },
    { label: "Saved counter reference", value: referenceId.test(evidenceRef) ? evidenceRef : "Unavailable" },
  ];
  if (!observation || ![observation.start_ms, observation.end_ms, observation.available_at_ms].every(epoch)
    || observation.start_ms >= observation.end_ms || observation.end_ms > observation.available_at_ms) {
    return { facts, limits: ["No retained counter observation was resolved for this incident reference."] };
  }
  return {
    facts: [...facts,
      { label: "Measured interval (UTC)", value: `${utc(observation.start_ms)} to ${utc(observation.end_ms)}` },
      { label: "Evidence available (UTC)", value: utc(observation.available_at_ms) },
      { label: "Source coverage", value: "Complete interface counter interval" },
    ],
    limits: ["Interface counts establish observed volume. Flow relationships and remote identity require separate retained evidence."],
  };
}

const flowCoverage: Record<PeerTwinSnapshot["evidence"][number]["coverage"], string> = {
  observed_complete: "Complete window",
  observed_partial: "Partial window",
  unavailable: "Capture unavailable",
};

const cutoffCoverage: Record<PeerTwinSnapshot["state"], string> = {
  available: "Observations available",
  empty: "No directional links in eligible windows",
  partial: "Partial cutoff coverage",
  unavailable: "Unavailable",
};

export function incidentFlowEvidenceReport(incidentId: string, evidenceRef: string, observation: IncidentObservation,
  snapshot: PeerTwinSnapshot, evidenceId: string): Report | null {
  if (snapshot.cutoff_ms !== observation.available_at_ms) return null;
  const flow = snapshot.evidence.find(item => item.evidence_id === evidenceId);
  if (!flow) return null;

  const counter = incidentEvidenceReport(incidentId, evidenceRef, observation);
  const links = snapshot.edges.filter(link => link.evidence_id === flow.evidence_id).length;
  const clock = flow.clock.basis === "certified"
    ? `Certified offset [${flow.clock.lower_ms}, ${flow.clock.upper_ms}] ms`
    : "Broker admission time · endpoint clock uncertainty unavailable";
  return {
    facts: [...counter.facts,
      { label: "Twin snapshot digest", value: snapshot.snapshot_digest },
      { label: "Flow evidence ID", value: flow.evidence_id },
      { label: "Recorded endpoint interval", value: `${utc(flow.interval_start_ms)} to ${utc(flow.interval_end_ms)}` },
      { label: "Flow available (UTC)", value: utc(flow.available_at_ms) },
      { label: "Flow clock basis", value: clock },
      { label: "Selected flow coverage", value: flowCoverage[flow.coverage] },
      { label: "Cutoff flow coverage", value: cutoffCoverage[snapshot.state] },
      { label: "Directional links returned for this window", value: links ? String(links) : "None returned" },
    ],
    limits: [
      "The counter interval measures interface volume. Flow evidence is a separate source for directional communication available by the same cutoff.",
      "The shared cutoff establishes what could be read by that time. The incident trigger, correlation and cause remain unverified.",
      "Unreturned links leave communication activity unknown. Remote identities and graph roles remain unverified.",
      ...(snapshot.causal_state === "truncated" ? ["The cutoff snapshot reached its evidence limit."] : []),
    ],
  };
}

export function modelEvidenceReport(status: ModelStatus | null, receipt?: ModelEvidenceReceipt): Report {
  const servedDigest = status && sha256.test(status.digest) ? status.digest : null;
  const facts: EvidenceFact[] = [
    { label: "Served model digest", value: servedDigest ?? "Unavailable" },
    { label: "Served artifact", value: status ? (status.loaded ? "Evaluated laboratory artifact" : "Built-in detector") : "Unavailable" },
    { label: "Model revision", value: status && Number.isSafeInteger(status.revision) && status.revision >= 0
      ? String(status.revision) : "Unavailable" },
    { label: "Calibration", value: status ? "Laboratory only" : "Unavailable" },
  ];
  if (receipt && uuid.test(receipt.approvalId) && sha256.test(receipt.activeDigest) && sha256.test(receipt.previousDigest)
    && Number.isSafeInteger(receipt.committedGeneration) && receipt.committedGeneration > 0) {
    let comparison = "Served digest unavailable";
    if (servedDigest !== null) {
      comparison = servedDigest === receipt.activeDigest ? "Matches the latest served digest" : "Differs from the latest served digest";
    }
    facts.push(
      { label: "Committed model decision", value: receipt.action === "rollback" ? "Rollback" : "Activation" },
      { label: "Approval receipt", value: receipt.approvalId },
      { label: "Digest selected by receipt", value: receipt.activeDigest },
      { label: "Prior model digest", value: receipt.previousDigest },
      { label: "Commit generation", value: String(receipt.committedGeneration) },
      { label: "Receipt digest comparison", value: comparison },
    );
  }
  return { facts, limits: ["Independent evidence is required for production calibration."] };
}

const counterPredictionLimits: Record<CounterPredictionEvidence["status"], string> = {
  pending_target: "This target interval is a forecast slot. A matching committed counter is still pending.",
  eligible_shadow: "The residual compares the forecast with the matching committed counter.",
  expired: "The target expired without an eligible matched residual.",
  abstain: "An eligible residual and its detailed abstention reason are unavailable in this forecast read.",
};

export function counterPredictionEvidenceReport(entry: CounterPredictionEvidence): Report {
  return {
    facts: [
      { label: "Prospective forecast ID", value: entry.id },
      { label: "Prior committed counter evidence", value: entry.priorId },
      { label: "Forecast model digest", value: entry.modelDigest },
      { label: "Target slot (UTC)", value: `${utc(entry.start)} to ${utc(entry.end)}` },
      { label: "Matched committed counter evidence", value: entry.targetId ?? "Unavailable" },
    ],
    limits: [
      counterPredictionLimits[entry.status],
      "This uncalibrated residual is for research. Incident decisions follow the separate detector policy.",
    ],
  };
}

export function recoveryEvidenceReport(state: RecoveredWorkspaceSelection): Report {
  function selectionLabel(invalid: boolean, ordinary: string | null, paired: string | null | undefined) {
    if (invalid) return "Selection unavailable";
    if (paired) return uuid.test(paired) ? `Paired recovery ${paired}` : "Paired recovery";
    if (ordinary === null) return "Primary workspace";
    return uuid.test(ordinary) ? `Recovery ${ordinary}` : "Recovered workspace";
  }
  const facts: EvidenceFact[] = [
    { label: "Selection at startup", value: selectionLabel(state.active_selection_invalid,
      state.active_recovery_id, state.active_paired_recovery_id) },
    { label: "Selection for the next launch", value: selectionLabel(state.next_selection_invalid,
      state.next_launch_recovery_id, state.next_launch_paired_recovery_id) },
  ];
  const activationLabels = {
    activated: "Trial activated",
    failed: "Trial failed and prior selection retained",
    unavailable: "Paired recovery unavailable",
    durability_uncertain: "Active trial and unconfirmed next-launch selection",
  };
  if (state.paired_activation && Object.prototype.hasOwnProperty.call(activationLabels, state.paired_activation)) {
    facts.push({ label: "Reported paired trial outcome", value: activationLabels[state.paired_activation] });
  }
  const limits = ["A next-launch selection takes effect after DrishtiNet reopens. Live monitoring requires fresh consent."];
  if (state.listing_unavailable || state.truncated) {
    limits.push(state.listing_unavailable ? "The recovery list is unavailable." : "The recovery list is partial.");
  }
  return { facts, limits };
}

export function LocalOperationalEvidence({ title, report }: { title: string; report: Report }) {
  const [open, setOpen] = useState(false);
  return <details className="min-w-0 space-y-2 rounded-lg border border-hairline px-3 py-2 text-body-sm text-ink-secondary"
    onToggle={event => setOpen(event.currentTarget.open)}>
    <summary className="cursor-pointer font-medium text-ink-primary">{title}</summary>
    {open && <>
      <dl aria-label="Local evidence report" className="grid gap-2 [overflow-wrap:anywhere] sm:grid-cols-2">
        {report.facts.map(({ label, value }) => <div key={label} className="min-w-0">
          <dt>{label}</dt><dd className="text-ink-primary">{value}</dd>
        </div>)}
      </dl>
      <ul className="list-disc space-y-1 pl-5">
        {report.limits.map(limit => <li key={limit}>{limit}</li>)}
      </ul>
    </>}
  </details>;
}
