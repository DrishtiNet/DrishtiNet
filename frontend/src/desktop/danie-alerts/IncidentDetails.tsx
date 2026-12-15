/**
 * [INPUT]: An incident ID, its runtime generation, an optional matching inbox summary and scoped native readers.
 * [OUTPUT]: Displays saved incident provenance, a timestamped evidence timeline, and selected flows at the matching counter cutoff.
 * [POS]: The incident inbox owns selection and evidence destinations. The fixture preview has a separate entry point.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";
import type { LocalEvidenceSelection } from "../LocalEvidenceExplanation";
import { incidentEvidenceReport, incidentFlowEvidenceReport, LocalOperationalEvidence } from "../LocalOperationalEvidence";
import type { IncidentObservation, IncidentSummary } from "./incidentClient";
import { TwinObservation } from "../danie-device/PeerTwinEvidence";
import type { PeerTwinSnapshot } from "../danie-device/peerTwinClient";

export type IncidentDetailsProps = {
  generation: number;
  incidentId: string;
  opening?: IncidentSummary;
  readDetail: (generation: number, incidentId: string) => Promise<unknown>;
  resolveEvidence?: (reference: string) => LocalEvidenceSelection | null;
  onOpenEvidence?: (selection: LocalEvidenceSelection) => void;
  onOpenEndpoint?: (endpointId: string) => void;
  readEvidence?: (generation: number, incidentId: string, reference: string) => Promise<IncidentObservation | null>;
  readTwin?: (generation: number, endpointId: string, cutoffMs: number, checkpointId: null) => Promise<PeerTwinSnapshot>;
  reviewStatus?: string;
};

type Fields = Record<string, unknown>;
type Reading = { phase: "loading" | "failed" } | { phase: "ready"; detail: Fields };

function record(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function label(value: unknown) {
  return typeof value === "string" && value.trim() ? value : undefined;
}

function notification(state: unknown, delivered: unknown) {
  if (delivered !== (state === "delivered")) return "Delivery unknown";
  switch (state) {
    case null: return "No outbox record";
    case "delivered": return "Delivery confirmed";
    case "pending": return "Queued";
    case "attempted": return "Attempted · delivery unconfirmed";
    case "denied": return "Inbox only · permission denied";
    case "unavailable": return "Inbox only · native notifications unavailable";
    case "suppressed": return "Inbox only · notification suppressed";
    default: return "Delivery unknown";
  }
}

function Field({ title, children }: { title: string; children?: ReactNode }) {
  if (children == null) return null;
  return <div className="min-w-0"><dt className="text-small text-ink-secondary">{title}</dt>
    <dd className="[overflow-wrap:anywhere] text-ink-primary">{children}</dd></div>;
}

export function IncidentDetails(props: IncidentDetailsProps) {
  return <SelectedIncident key={JSON.stringify([props.generation, props.incidentId])} {...props} />;
}

function SelectedIncident({ generation, incidentId, opening, readDetail, resolveEvidence, onOpenEvidence, readEvidence, readTwin,
  reviewStatus, onOpenEndpoint }: IncidentDetailsProps) {
  const headingId = useId();
  const [reading, setReading] = useState<Reading>({ phase: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let current = true;
    async function load() {
      setReading({ phase: "loading" });
      try {
        const reply = await readDetail(generation, incidentId);
        if (!current) return;
        if (record(reply) && reply.incident_id === incidentId
          && (!("runtime_generation" in reply) || reply.runtime_generation === generation)) {
          setReading({ phase: "ready", detail: reply });
        } else {
          setReading({ phase: "failed" });
        }
      } catch {
        if (current) setReading({ phase: "failed" });
      }
    }
    void load();
    return () => { current = false; };
  }, [readDetail, generation, incidentId, attempt]);

  const detail = reading.phase === "ready" ? reading.detail : null;
  const reference = label(detail?.evidence_ref);
  const selection = reference && onOpenEvidence ? resolveEvidence?.(reference) : null;
  const calibration = label(detail?.calibration_claim);
  const endpointId = label(detail?.device_id);
  const persistedStatus = reviewStatus ?? label(detail?.status);
  const policyRevision = label(detail?.policy_revision);
  const modelProfile = label(detail?.model_profile);
  const verifiedOpening = detail?.runtime_generation === generation && opening?.incident_id === incidentId
    && opening.device_id === endpointId && Number.isFinite(new Date(opening.opened_at_ms).getTime()) ? opening : undefined;

  return <section aria-labelledby={headingId} className="min-w-0 space-y-4 text-body-sm">
    <h3 id={headingId} className="font-semibold text-h3 text-ink-primary">Incident details</h3>
    {reading.phase === "loading" && <p role="status">Loading incident details…</p>}
    {reading.phase === "failed" && <div className="space-y-2">
      <p role="alert">Details for this incident are unavailable.</p>
      <Button type="button" variant="ghost" size="sm" onClick={() => setAttempt((value) => value + 1)}>
        Retry incident details
      </Button>
    </div>}
    {detail && <>
      <dl className="grid min-w-0 grid-cols-1 gap-x-4 gap-y-2.5 border-y border-hairline py-3 sm:grid-cols-2">
        <Field title="Saved incident"><code>{incidentId}</code></Field>
        <Field title="Review status">{persistedStatus && <span className="capitalize">{persistedStatus}</span>}</Field>
        {endpointId && <Field title="Affected endpoint">
          <code>{endpointId}</code>
          {detail.runtime_generation === generation && onOpenEndpoint && <Button type="button" size="sm" variant="ghost"
            className="mt-1 block" onClick={() => onOpenEndpoint(endpointId)}>Open device record</Button>}
        </Field>}
        <Field title="Calibration">{calibration === "lab_only" ? "Laboratory only"
          : calibration === "not_claimed" ? "No calibration claimed" : undefined}</Field>
        <Field title="Policy revision">{policyRevision && <code>{policyRevision}</code>}</Field>
        <Field title="Model profile">{modelProfile && <code>{modelProfile}</code>}</Field>
        <Field title="First evidence reference">
          {selection && onOpenEvidence
            ? <Button type="button" size="sm" variant="ghost" aria-label={`Open evidence ${reference}`}
              className="max-w-full whitespace-normal break-all" onClick={() => onOpenEvidence(selection)}>{reference}</Button>
            : reference}
        </Field>
        <Field title="Notification outbox">{notification(detail.notification_state, detail.delivered)}</Field>
      </dl>
      {reference && readEvidence ? <SavedEvidence key={JSON.stringify([reference, endpointId])}
        incidentId={incidentId} evidenceRef={reference} opening={verifiedOpening}
        read={() => readEvidence(generation, incidentId, reference)}
        readContext={detail.runtime_generation === generation && endpointId && readTwin
          ? (cutoffMs) => readTwin(generation, endpointId, cutoffMs, null) : undefined} />
        : verifiedOpening && <EvidenceTimeline opening={verifiedOpening} />}
    </>}
  </section>;
}

function SavedEvidence({ incidentId, evidenceRef, opening, read, readContext }: {
  incidentId: string; evidenceRef: string; opening?: IncidentSummary; read: () => Promise<IncidentObservation | null>;
  readContext?: (cutoff: number) => Promise<PeerTwinSnapshot> }) {
  const title = useId();
  const [outcome, setOutcome] = useState<"idle" | "loading" | "failed" | IncidentObservation | null>("idle");

  async function load() {
    setOutcome("loading");
    try { setOutcome(await read()); }
    catch { setOutcome("failed"); }
  }

  const observation = outcome && typeof outcome === "object" ? outcome : undefined;

  return <section aria-labelledby={title} className="space-y-2">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h4 id={title} className="font-semibold text-ink-primary">Evidence timeline</h4>
      <Button type="button" size="sm" variant="ghost" disabled={outcome === "loading"} onClick={() => void load()}>
        {outcome === "loading" ? "Reading saved evidence…" : "Read saved evidence"}
      </Button>
    </div>
    <EvidenceTimeline opening={opening} observation={observation} />
    {observation && <dl className="text-small" aria-label="Retained counter observation">
      <Field title="Coverage">Complete observed interval</Field>
    </dl>}
    {outcome === null && <p role="status">No retained counter observation matches this reference.</p>}
    {outcome === "failed" && <p role="alert">The saved evidence could not be read.</p>}
    {(observation || outcome === null) && <LocalOperationalEvidence title="Explain incident evidence"
      report={incidentEvidenceReport(incidentId, evidenceRef, observation ?? null)} />}
    {observation && readContext && <IncidentFlowContext key={observation.available_at_ms} incidentId={incidentId} evidenceRef={evidenceRef}
      observation={observation} read={readContext} />}
  </section>;
}

function EvidenceTimeline({ opening, observation }: { opening?: IncidentSummary; observation?: IncidentObservation }) {
  const events = [];
  if (observation) {
    events.push({ label: "Observation start", time: observation.start_ms },
      { label: "Observation end", time: observation.end_ms },
      { label: "Committed evidence available", time: observation.available_at_ms });
  }
  if (opening) events.push({ label: "Incident opened", time: opening.opened_at_ms });
  events.sort((left, right) => left.time - right.time);

  if (events.length === 0) return <p className="text-small text-ink-secondary">Read saved evidence to see recorded times.</p>;
  return <ol aria-label="Recorded evidence timeline" className="divide-y divide-hairline border-y border-hairline">
    {events.map(({ label, time }) => {
      const utc = new Date(time).toISOString();
      return <li key={label} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 py-1.5 text-small">
        <span className="text-ink-secondary">{label}</span>
        <time dateTime={utc} className="font-mono tabular-nums text-ink-primary">{utc.replace("T", " ").replace("Z", " UTC")}</time>
      </li>;
    })}
  </ol>;
}

function IncidentFlowContext({ incidentId, evidenceRef, observation, read }: {
  incidentId: string; evidenceRef: string; observation: IncidentObservation;
  read: (cutoff: number) => Promise<PeerTwinSnapshot>;
}) {
  const heading = useId();
  const [state, setState] = useState<"idle" | "pending" | "failed" | PeerTwinSnapshot>("idle");
  const [selectedFlow, setSelectedFlow] = useState("");
  const cutoff = observation.available_at_ms;
  const snapshot = typeof state === "object" ? state : null;
  const report = snapshot && selectedFlow
    ? incidentFlowEvidenceReport(incidentId, evidenceRef, observation, snapshot, selectedFlow) : null;
  const active = useRef(true);
  useLayoutEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  async function load() {
    setSelectedFlow("");
    setState("pending");
    try {
      const context = await read(cutoff);
      if (active.current) setState(context.cutoff_ms === cutoff ? context : "failed");
    } catch {
      if (active.current) setState("failed");
    }
  }

  return <section aria-labelledby={heading} className="space-y-2 rounded-lg border border-hairline p-3">
    <h4 id={heading} className="font-medium text-ink-primary">Observed flow context</h4>
    <p className="text-ink-secondary">Flow visible when the incident’s counter evidence became available.</p>
    <Button type="button" size="sm" variant="ghost" disabled={state === "pending"} onClick={() => void load()}>
      {state === "pending" ? "Reading flow context…" : "Read flow context"}
    </Button>
    {state === "failed" && <p role="alert">Flow context for this incident is unavailable.</p>}
    {snapshot && <>
      <TwinObservation key={snapshot.snapshot_digest} data={snapshot} showCheckpoint={false} />
      {snapshot.evidence.length === 0 ? <p className="text-ink-secondary">Flow activity is unknown at this cutoff.</p>
        : <label className="grid min-w-0 max-w-lg gap-1">
          Flow window to explain
          <Select value={selectedFlow} onChange={event => setSelectedFlow(event.currentTarget.value)} className="min-w-0">
            <option value="">Choose a retained window</option>
            {snapshot.evidence.map(flow => <option key={flow.evidence_id} value={flow.evidence_id}>
              {new Date(flow.available_at_ms).toISOString()} · {flow.evidence_id.slice(0, 12)}
            </option>)}
          </Select>
        </label>}
      {report && <LocalOperationalEvidence title="Explain selected flow with incident evidence" report={report} />}
    </>}
  </section>;
}
