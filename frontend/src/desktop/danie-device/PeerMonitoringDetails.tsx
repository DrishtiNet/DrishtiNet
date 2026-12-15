/**
 * [INPUT]: Reads native monitoring evidence for the expanded registry row in its desktop generation.
 * [OUTPUT]: Shows revocation, source and linked interval evidence. Offers native host and reference approvals and hands off the linked counter evidence.
 * [POS]: Scopes the last successful read to the selected endpoint, fingerprint, revocation and generation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { approvePeerHost, approvePeerReference, peerMonitoringScopeRetired, readPeerMonitoring, type PeerMonitoring } from "./peerMonitoringClient";

const stateLabels: Record<PeerMonitoring["state"], string> = {
  unenrolled: "Unenrolled", enrollment_pending: "Enrollment pending", enrolled_not_authorized: "Enrolled, awaiting authorization",
  authorization_pending: "Awaiting approval", authorized: "Authorized", starting: "Starting", monitoring: "Monitoring",
  warming: "Warming up", paused: "Paused", disconnected: "Disconnected", source_unavailable: "Source unavailable",
  permission_revoked: "Permission revoked", device_revoked: "Device revoked", runtime_retired: "Runtime retired", error: "Error",
};
const permissionLabels = { unknown: "Unknown", granted: "Granted", denied: "Denied", unavailable: "Unavailable" };
const sourceLabels = { unknown: "Unknown", available: "Available", unavailable: "Unavailable", counter_only: "Interface counters only" };

type Props = { generation: number; endpointId: string; fingerprint: string; revoked: boolean; disabled?: boolean; onSelectEvidence?: (id: string) => void };
type Reading = {
  status: "loading" | "ready" | "failed";
  lastRead: { data: PeerMonitoring; readAt: Date } | null;
};

export function PeerMonitoringDetails(props: Props) {
  const { generation, endpointId, fingerprint, revoked } = props;
  return <MonitoringRead key={`${generation}:${endpointId}:${fingerprint}:${revoked}`} {...props} />;
}

function MonitoringRead({ generation, endpointId, revoked, disabled, onSelectEvidence }: Props) {
  const [attempt, setAttempt] = useState(0);
  const [reading, setReading] = useState<Reading>({ status: "loading", lastRead: null });
  const [approval, setApproval] = useState<"host" | "reference" | null>(null);
  const [feedback, setFeedback] = useState<{ message: string; error?: boolean; period?: string } | null>(null);
  const [cutoff, setCutoff] = useState<{ period: string; value: string } | null>(null);
  const activeApproval = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { activeApproval.current = null; }, []);
  useEffect(() => {
    let active = true;
    void readPeerMonitoring(generation, endpointId, 2).then((data) => {
      if (!active) return;
      // A committed registry revocation takes precedence over a conflicting status read.
      if (revoked && data.state !== "device_revoked") {
        setReading(({ lastRead }) => ({ status: "failed", lastRead }));
        return;
      }
      setReading({ status: "ready", lastRead: { data, readAt: new Date() } });
    }, (error: unknown) => {
      if (active) setReading(({ lastRead }) => ({
        status: "failed", lastRead: peerMonitoringScopeRetired(error) ? null : lastRead,
      }));
    });
    return () => { active = false; };
  }, [generation, endpointId, revoked, attempt]);

  function refresh() {
    setReading(({ lastRead }) => ({ status: "loading", lastRead }));
    setAttempt((previous) => previous + 1);
  }
  const { status, lastRead } = reading;
  const first = lastRead?.data.first_interval;
  const availableAt = first ? new Date(first.available_at_ms) : undefined;
  const period = lastRead?.data.authorization_id;
  const cutoffValue = period && cutoff?.period === period ? cutoff.value : first?.sequence.toString() ?? "";
  const sequence = Number(cutoffValue);
  const canApprove = !disabled && !revoked && status === "ready" && !approval && lastRead?.data.state !== "device_revoked";
  const matchesSequence = !!first && /^\d+$/.test(cutoffValue) && Number.isSafeInteger(sequence) && sequence >= first.sequence;

  async function approve(kind: "host" | "reference") {
    if (!canApprove || activeApproval.current || (kind === "reference" && (!period || !matchesSequence))) return;
    const token = Symbol();
    activeApproval.current = token;
    setApproval(kind);
    setFeedback(null);
    const scope = kind === "reference" ? period : undefined;
    try {
      const result = scope
        ? await approvePeerReference(generation, endpointId, scope, sequence)
        : await approvePeerHost(generation, endpointId);
      if (activeApproval.current !== token) return;
      const message = typeof result === "number"
        ? `${result} eligible reference ${result === 1 ? "sample" : "samples"} admitted through sequence ${sequence}.`
        : result === true ? "Host counter approval recorded."
          : scope ? "Reference approval cancelled." : "Host counter approval cancelled.";
      setFeedback({ message, period: scope });
      if (typeof result === "number" || result === true) refresh();
    } catch (error) {
      if (activeApproval.current !== token) return;
      const message = scope
        ? "Reference approval could not be confirmed. Check the current period and committed sequence."
        : "Host counter approval could not be confirmed. Refresh peer status before trying again.";
      setFeedback({ message, error: true, period: scope });
      if (peerMonitoringScopeRetired(error)) setReading({ status: "failed", lastRead: null });
      else refresh();
    } finally {
      if (activeApproval.current === token) {
        activeApproval.current = null;
        setApproval(null);
      }
    }
  }

  return (
    <section aria-label="Peer monitoring" className="space-y-2 border-t border-hairline pt-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-semibold text-ink-primary">Peer monitoring</h4>
        <Button type="button" variant="ghost" size="sm" onClick={refresh} disabled={status === "loading" || approval !== null}>
          {status === "failed" ? "Retry peer status" : "Refresh peer status"}
        </Button>
      </div>
      {revoked && !lastRead && <p>{stateLabels.device_revoked}</p>}
      {status === "loading" && <p role="status">{lastRead
        ? "Refreshing monitoring status. Showing the last successful read."
        : "Reading this device’s monitoring status…"}</p>}
      {status === "failed" && <p role="status">{lastRead
        ? "Refresh failed. The monitoring evidence below is stale."
        : "This device’s monitoring status is unavailable."}</p>}
      {lastRead && <>
        <p>Last successful read <time dateTime={lastRead.readAt.toISOString()}>{lastRead.readAt.toLocaleString()}</time></p>
        <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <div><dt>Recorded state</dt><dd>{stateLabels[lastRead.data.state]}</dd></div>
          <div><dt>Observation source</dt><dd>{sourceLabels[lastRead.data.source_state]}</dd></div>
          <div><dt>Recorded host approval</dt><dd>{lastRead.data.host_authorized ? "Approved" : "No recorded approval"}</dd></div>
          <div><dt>Recorded endpoint approval</dt><dd>{lastRead.data.endpoint_authorized ? "Approved" : "No recorded approval"}</dd></div>
          <div><dt>Reported OS permission</dt><dd>{permissionLabels[lastRead.data.os_permission]}</dd></div>
        </dl>
        {lastRead.data.interval_state === "empty" && <p>No counter interval has been committed for this device’s current credential.</p>}
        {lastRead.data.interval_state === "unlinked" && <p>A counter interval was committed for this credential. Its monitoring authorization period is unknown.</p>}
        {first && period && availableAt && <div className="space-y-2">
          <p>First authorization-linked counter interval</p>
          <dl className="grid gap-2 sm:grid-cols-2">
            <div><dt>Sequence</dt><dd className="tabular-nums">{first.sequence}</dd></div>
            <div><dt>Available</dt><dd>{Number.isFinite(availableAt.getTime())
              ? <time dateTime={availableAt.toISOString()}>{availableAt.toLocaleString()}</time> : `${first.available_at_ms} ms since Unix epoch`}</dd></div>
            <div><dt>Authorization period</dt><dd className="break-all font-mono">{period}</dd></div>
            <div><dt>Evidence ID</dt><dd className="break-all font-mono">{first.evidence_id}</dd></div>
          </dl>
          {status === "ready" && !revoked && <div className="flex flex-wrap items-end gap-2">
            {onSelectEvidence && <Button type="button" size="sm" variant="ghost"
              onClick={() => onSelectEvidence(first.evidence_id)}>Use linked counter in shadow fusion</Button>}
            <label className="grid gap-1">
              <span>Reference cutoff sequence</span>
              <input type="text" inputMode="numeric" value={cutoffValue} maxLength={16} disabled={!canApprove}
                className="min-w-0 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 text-ink-primary focus-visible:outline-accent-500"
                onChange={(event) => setCutoff({ period, value: event.target.value })} />
            </label>
            <Button type="button" size="sm" variant="ghost" disabled={!canApprove || !matchesSequence}
              onClick={() => void approve("reference")}>Approve reference samples</Button>
          </div>}
        </div>}
        {status === "ready" && !revoked && lastRead.data.state !== "device_revoked" && !lastRead.data.host_authorized
          && <Button type="button" variant="ghost" size="sm" disabled={!canApprove}
            onClick={() => void approve("host")}>Approve endpoint counters</Button>}
      </>}
      {approval && <p role="status">Waiting for native {approval === "host" ? "counter" : "reference"} approval…</p>}
      {feedback && (!feedback.period || feedback.period === period)
        && <p role={feedback.error ? "alert" : "status"}>{feedback.message}</p>}
    </section>
  );
}
