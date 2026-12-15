/**
 * [INPUT]: Current desktop generation, enrolled endpoint, and its exact credential fingerprint.
 * [OUTPUT]: Separate native training and evaluation requests, approval withdrawal, and exact manifest status.
 * [POS]: Presents governed training under the enrolled peer without exposing counter inputs or activation controls.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Button } from "../../components/Button";

type Action = "status" | "approve" | "revoke" | "manifest" | "build" | "evaluate";
const evaluationLabels = {
  ready: "Ready for independent evaluation.",
  independent_cohort_required: "An independent labeled cohort is required for evaluation.",
  accepted: "Accepted for laboratory activation review.",
  rejected: "Rejected by independent evaluation.",
} as const;
type Consent =
  | { state: "off"; consent_id: null; cutoff_ms: null; expires_at_ms: null; manifest: null }
  | { state: "allowed"; consent_id: string; cutoff_ms: number; expires_at_ms: number;
      manifest: { id: string; input_count: number; valid: boolean; candidate_digest: string | null; evaluation: keyof typeof evaluationLabels | null } | null };
type Status = Consent & { version: number; runtime_generation: number; endpoint_id: string };

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^[0-9a-f]{64}$/;
const maxUtc = 253_402_300_799_999;

function isStatus(value: Status, generation: number, endpointId: string): boolean {
  if (!value || value.version !== 1 || value.runtime_generation !== generation || value.endpoint_id !== endpointId) return false;
  if (value.state === "off") return value.consent_id === null && value.cutoff_ms === null
    && value.expires_at_ms === null && value.manifest === null;
  return value.state === "allowed" && typeof value.consent_id === "string" && uuid.test(value.consent_id)
    && Number.isSafeInteger(value.cutoff_ms) && Number.isSafeInteger(value.expires_at_ms)
    && value.cutoff_ms >= 0 && value.cutoff_ms < value.expires_at_ms && value.expires_at_ms <= maxUtc
    && (value.manifest === null || (!!value.manifest && typeof value.manifest.id === "string" && digest.test(value.manifest.id)
      && Number.isInteger(value.manifest.input_count) && value.manifest.input_count >= 120
      && value.manifest.input_count <= 256 && typeof value.manifest.valid === "boolean"
      && (value.manifest.candidate_digest === null ? value.manifest.evaluation === null :
        value.manifest.valid && digest.test(value.manifest.candidate_digest)
        && value.manifest.evaluation !== null
        && Object.prototype.hasOwnProperty.call(evaluationLabels, value.manifest.evaluation))));
}

export function PeerTrainingControls({ generation, endpointId, fingerprint, disabled }: {
  generation: number; endpointId: string; fingerprint: string; disabled?: boolean;
}) {
  const [status, setStatus] = useState<Status>();
  const [pending, setPending] = useState<Action>();
  const [error, setError] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const request = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { request.current = null; }, [generation, endpointId, fingerprint]);

  async function run(action: Action) {
    if (request.current || (disabled && action !== "status")) return;
    const ticket = Symbol();
    request.current = ticket;
    setPending(action);
    setError(false);
    try {
      const next = await invoke<Status | null>("danie_training", {
        generation, endpointId, action,
        fingerprint: action === "approve" ? fingerprint : null,
        consentId: (action === "manifest" || action === "build" || action === "evaluate") && status?.state === "allowed" ? status.consent_id : null,
      });
      if (request.current !== ticket) return;
      if (next === null && (action === "approve" || action === "evaluate")) return;
      if (next === null || !isStatus(next, generation, endpointId)) throw new Error("invalid_training_status");
      setStatus(next);
    } catch {
      if (request.current === ticket) {
        setStatus(undefined);
        setError(true);
      }
    } finally {
      if (request.current === ticket) {
        request.current = null;
        setPending(undefined);
      }
    }
  }

  async function cancel() {
    const ticket = request.current;
    if (!ticket || cancelling || status?.state !== "allowed") return;
    setCancelling(true);
    try {
      await invoke("danie_training", { generation, endpointId, action: "cancel",
        fingerprint: null, consentId: status.consent_id });
    } catch {
      if (request.current === ticket) setError(true);
    } finally {
      setCancelling(false);
    }
  }

  return <section aria-label="Local laboratory training" className="space-y-3 border-t border-hairline pt-3">
    <header className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold text-ink-primary">Local laboratory training</h3>
      <Button type="button" size="sm" variant="ghost" disabled={!!pending}
        onClick={() => void run("status")}>Read training status</Button>
    </header>
    <p className="text-ink-secondary">Use approved counter references to build a candidate. Independent evaluation is required before a separate model activation review.</p>
    <section aria-label="Training authorization" className="space-y-2 border-t border-hairline pt-2">
      <h4 className="font-medium text-ink-primary">Training authorization</h4>
      {!status && !pending && !error && <p>Read training status for the selected credential.</p>}
      {status?.state === "off" && <p>Training is off.</p>}
      {status?.state === "allowed" && <p>Training consent expires <time dateTime={new Date(status.expires_at_ms).toISOString()}>
        {new Date(status.expires_at_ms).toLocaleString()}</time>.</p>}
      {status?.state === "off" && <Button type="button" size="sm" variant="ghost" disabled={disabled || !!pending}
        onClick={() => void run("approve")}>Review training consent</Button>}
      {status?.state === "allowed" && <Button type="button" size="sm" variant="ghost" disabled={disabled || !!pending}
        onClick={() => void run("revoke")}>Withdraw training consent</Button>}
    </section>
    {pending && <p role="status">{pending === "approve" ? "Waiting for native training consent…"
      : pending === "evaluate" ? "Waiting for candidate evaluation…" : pending === "build" ? "Building the local candidate…" : "Reading training records…"}</p>}
    {error && <p role="alert">Training records are unavailable. Check the active counter grant and approved references.</p>}
      {status?.state === "allowed" && <>
      <section aria-label="Candidate and manifest" className="space-y-2 border-t border-hairline pt-2">
        <h4 className="font-medium text-ink-primary">Candidate and manifest</h4>
        {status.manifest && <>
          <p>{status.manifest.valid
            ? `Manifest prepared for ${status.manifest.input_count} eligible counter observations.`
            : "Retention removed evidence required by the training manifest."}</p>
          <dl className="workspace-evidence-metadata">
            <div><dt>Training evidence cutoff</dt><dd>
              <time dateTime={new Date(status.cutoff_ms).toISOString()}>{new Date(status.cutoff_ms).toLocaleString()}</time>
            </dd></div>
            <div><dt>Training manifest ID</dt><dd className="break-all"><code>{status.manifest.id}</code></dd></div>
          </dl>
        </>}
        <div className="flex flex-wrap gap-2">
        {status.manifest === null && <Button type="button" size="sm" variant="ghost" disabled={disabled || !!pending}
          onClick={() => void run("manifest")}>Prepare training manifest</Button>}
        {status.manifest?.valid && status.manifest.candidate_digest === null && <Button type="button" size="sm" variant="ghost"
          disabled={disabled || !!pending} onClick={() => void run("build")}>Build local candidate</Button>}
        {pending === "build" && <Button type="button" size="sm" variant="ghost" disabled={cancelling}
          onClick={() => void cancel()}>Cancel candidate build</Button>}
        </div>
      </section>
      {status.manifest?.candidate_digest && <section aria-label="Candidate evaluation" className="space-y-2 border-t border-hairline pt-2">
        <h4 className="font-medium text-ink-primary">Candidate evaluation</h4>
        <p className="break-all">Local candidate <code>{status.manifest.candidate_digest}</code></p>
        {status.manifest.evaluation && <p>{evaluationLabels[status.manifest.evaluation]}</p>}
        {status.manifest.evaluation === "ready" && <Button type="button" size="sm" variant="ghost"
          disabled={disabled || !!pending} onClick={() => void run("evaluate")}>Evaluate local candidate</Button>}
        <CandidateSchedule key={`${generation}:${endpointId}:${fingerprint}:${status.consent_id}:${status.manifest.candidate_digest}`}
          generation={generation} endpointId={endpointId} consentId={status.consent_id}
          candidateDigest={status.manifest.candidate_digest} disabled={disabled || !!pending} />
      </section>}
    </>}
  </section>;
}

const scheduleState = {
  off: "Scheduled evaluation is off.", scheduled: "Candidate evaluation is scheduled.", running: "A candidate evaluation is running.",
  stopped: "Scheduled evaluation stopped.", expired: "Scheduled evaluation consent expired.", failed: "The evaluation schedule ended early.",
  complete: "Scheduled candidate evaluation finished.",
} as const;
type ScheduleReply = {
  version: number; runtime_generation: number; endpoint_id: string;
  offer: { consent_id: string; candidate_digest: string; operation_count: number } | null;
  schedule: { state: keyof typeof scheduleState; plan: { schedule_id: string;
    offer: { consent_id: string; candidate_digest: string } } | null;
    cycles: { cohort_digest: string; outcome: "accepted" | "rejected" | "blocked" | "cancelled" | "interrupted" }[] } | null;
};

function CandidateSchedule({ generation, endpointId, consentId, candidateDigest, disabled }: {
  generation: number; endpointId: string; consentId: string; candidateDigest: string; disabled?: boolean;
}) {
  const [reply, setReply] = useState<ScheduleReply>();
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);
  const request = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { request.current = null; }, []);
  const currentPlan = reply?.schedule?.plan;
  const running = reply?.schedule?.state === "scheduled" || reply?.schedule?.state === "running";

  async function run(action: "status" | "arm" | "stop") {
    if (request.current || (action !== "status" && disabled)) return;
    const ticket = Symbol();
    request.current = ticket;
    setPending(true);
    setFailed(false);
    try {
      const next = await invoke<ScheduleReply | null>("danie_evaluation_schedule", {
        action, generation, endpointId, scheduleId: action === "stop" ? currentPlan?.schedule_id : null,
      });
      if (request.current !== ticket || (next === null && action === "arm")) return;
      if (!next || next.version !== 1 || next.runtime_generation !== generation || next.endpoint_id !== endpointId
        || (next.offer && (next.offer.consent_id !== consentId || next.offer.candidate_digest !== candidateDigest))
        || (next.schedule && (!Object.prototype.hasOwnProperty.call(scheduleState, next.schedule.state)
          || next.schedule.cycles.length > 4 || (next.schedule.plan && (!uuid.test(next.schedule.plan.schedule_id)
            || next.schedule.plan.offer.consent_id !== consentId || next.schedule.plan.offer.candidate_digest !== candidateDigest))))) {
        throw new Error("invalid_evaluation_schedule");
      }
      setReply(next);
    } catch {
      if (request.current === ticket) setFailed(true);
    } finally {
      if (request.current === ticket) {
        request.current = null;
        setPending(false);
      }
    }
  }

  return <section className="space-y-2" aria-label="Candidate evaluation schedule">
    <h5 className="font-medium text-ink-primary">Evaluation schedule</h5>
    {!reply && <p>Scheduling starts off. Review an eligible independent cohort offer before authorizing a schedule.</p>}
    <div className="flex flex-wrap gap-2">
      <Button type="button" size="sm" variant="ghost" disabled={pending}
        onClick={() => void run("status")}>Read evaluation schedule</Button>
      {reply?.offer && <Button type="button" size="sm" variant="ghost" disabled={pending || disabled}
        onClick={() => void run("arm")}>Review evaluation schedule</Button>}
      {running && currentPlan && <Button type="button" size="sm" variant="ghost" disabled={pending || disabled}
        onClick={() => void run("stop")}>Stop scheduled evaluation</Button>}
    </div>
    {reply && <p role="status">{reply.schedule ? scheduleState[reply.schedule.state]
      : "Scheduled evaluation requires an independently approved cohort pool."}</p>}
    {reply?.schedule?.cycles.length ? <ul aria-label="Local evaluation cycles">
      {reply.schedule.cycles.map((cycle) => <li key={cycle.cohort_digest}>Candidate evaluation {cycle.outcome}</li>)}
    </ul> : null}
    {failed && <p role="alert">Evaluation schedule status is unavailable.</p>}
  </section>;
}
