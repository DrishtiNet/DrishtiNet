/**
 * [INPUT]: Reads scoped incident and peer records, profile, local monitoring, committed intervals and diagnostics. Reads existing local-flow and Fleet snapshots on request.
 * [OUTPUT]: Exports SecurityOverview with committed traffic, a chronological activity ledger, and links to the detailed workspaces.
 * [POS]: Summarizes independent local reads for the active generation. The workspace owns navigation and engine readiness.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { Activity, ArrowRight, Bell, Database, Laptop, Plus, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Button } from "../components/Button";
import { readPredictionStatus, readWorkspaceDiagnostics } from "./desktopClient";
import { listIncidents } from "./danie-alerts/incidentClient";
import { readFleetCoverage, type FleetSnapshot } from "./danie-device/FleetCoverage";
import { readFlowStatus, type FlowStatus } from "./flowClient";
import { readCommittedHistory, readMonitorStatus, type CommittedInterval, type MonitorStatus } from "./monitorClient";
import { IntervalChart } from "./MonitorHistory";
import { MAX_ENROLLED_PEERS } from "./pairingClient";
import "./overview.css";

type PublicPeerRow = { enrolled_at_ms?: number; revoked_at_ms: number | null };

export type SecurityOverviewProps = {
  generation: number;
  readPeers: (generation: number) => Promise<readonly PublicPeerRow[]>;
  onLatestInterval?: (interval: CommittedInterval | null) => void;
  onOpenDevices: (add: boolean) => void;
  onOpenMonitoring: () => void;
  onOpenEvidence: () => void;
  onOpenIncidents?: () => void;
};

function useOverviewRead<T>(read: () => Promise<T>, revision: number, enabled = true) {
  const [attempt, setAttempt] = useState(0);
  const [reply, setReply] = useState<{
    read: typeof read;
    attempt: number;
    revision: number;
    result: { state: "ready"; data: T; stale: boolean; readAt: number } | { state: "failed" };
  }>();

  useEffect(() => {
    if (!enabled) return;
    let mounted = true;
    async function load() {
      try {
        const data = await read();
        if (mounted) setReply({ read, attempt, revision, result: { state: "ready", data, stale: false, readAt: Date.now() } });
      } catch {
        if (mounted) setReply((previous) => previous?.read === read && previous.result.state === "ready"
          ? { read, attempt, revision, result: { ...previous.result, stale: true } }
          : { read, attempt, revision, result: { state: "failed" } });
      }
    }
    void load();
    return () => { mounted = false; };
  }, [read, attempt, revision, enabled]);

  const result = reply?.read === read ? reply.result : { state: "loading" as const };
  return {
    ...result,
    pending: enabled && (reply?.attempt !== attempt || reply?.revision !== revision),
    retry: () => setAttempt((value) => value + 1),
  };
}

function ReadNotice({ state, source, retry }: {
  state: "loading" | "failed"; source: string; retry: () => void;
}) {
  return state === "loading"
    ? <p role="status" className="overview-console-note">Reading {source}…</p>
    : <div className="overview-console-notice">
        <p role="alert">Could not read {source}.</p>
        <Button type="button" variant="ghost" size="sm" onClick={retry}>Retry {source}</Button>
      </div>;
}

const sessionLabels: Record<MonitorStatus["phase"], string> = {
  idle: "Off", running: "Running", paused: "Paused", denied: "Permission denied",
  unavailable: "Unavailable", unsupported: "Unsupported",
};

const recordedSessions = new Map([
  ["active", "Active"], ["paused", "Paused"], ["revoked", "Revoked"], ["unavailable", "Unavailable"],
  ["quit", "App closed"], ["interrupted", "Interrupted"],
]);

const coverageGaps: Record<NonNullable<MonitorStatus["coverage_gap"]>, string> = {
  spool_full: "Telemetry queue full", storage_unavailable: "Storage unavailable",
  storage_pressure: "Storage limit reached", counter_discontinuity: "Counter readings interrupted",
};

function Row({ label, children }: { label: string; children: ReactNode }) {
  return <div className="overview-console-row"><dt>{label}</dt><dd>{children}</dd></div>;
}

function PeerSummary({ rows }: { rows: readonly PublicPeerRow[] }) {
  const revoked = rows.filter((peer) => peer.revoked_at_ms !== null).length;
  const enrolled = rows.length - revoked;
  return (
    <>
      <dl className="overview-console-counts">
        <div><dt>Enrolled records</dt><dd>{enrolled}</dd></div>
        <div><dt>Revoked records</dt><dd>{revoked}</dd></div>
      </dl>
      {rows.length >= MAX_ENROLLED_PEERS && <p className="overview-console-note">Counts cover the {MAX_ENROLLED_PEERS} returned registry records.</p>}
      <p className="overview-console-note">{rows.length === 0
        ? "Add your first device to enroll it in this workspace."
        : "Peer reachability is unknown. Remote monitoring requires separate consent."}</p>
    </>
  );
}

type TimedFact = { label: string; time: number };

function FlowCoverage({ status }: { status: FlowStatus }) {
  const phaseLabel = status.phase === "idle" ? "Off"
    : status.phase === "opening" ? "Opening approved interface"
    : status.phase === "unavailable" ? status.issue === "permission_denied" ? "Permission denied" : "Source unavailable"
    : "Active";
  return (
    <dl className="overview-console-status">
      <Row label="Local flow collection">{phaseLabel}</Row>
      {status.phase === "active" && (
        <>
          <Row label="Latest flow window">{status.window === null ? "Awaiting observations"
            : status.window.coverage === "complete" ? "Complete"
            : status.window.coverage === "partial" ? "Partial" : "Unavailable"}</Row>
          <Row label="Flow history">{status.delivery_gap ? "Storage interrupted"
            : status.saving_history ? "Saving enabled" : "In memory only"}</Row>
        </>
      )}
    </dl>
  );
}

function FleetObservationCoverage({ snapshot }: { snapshot: FleetSnapshot }) {
  const transport = snapshot.devices.filter(({ counters, flows }) =>
    counters.transport_phase !== undefined || flows.transport_phase !== undefined);
  const active = transport.filter(({ revoked_at_ms, counters, flows }) => revoked_at_ms === null
    && (counters.transport_phase === "monitoring" || flows.transport_phase === "monitoring")).length;
  const cutoff = new Date(snapshot.cutoff_ms);
  return (
    <>
      <dl className="overview-console-status">
        <Row label="Peers reporting active transport">{transport.length > 0 ? active : "Unavailable"}</Row>
        <Row label="Fleet counter observations">
          {snapshot.coverage.counters.monitoring ?? 0} complete · {snapshot.coverage.counters.partial ?? 0} partial
        </Row>
        <Row label="Fleet flow observations">
          {snapshot.coverage.flows.monitoring ?? 0} complete · {snapshot.coverage.flows.partial ?? 0} partial
        </Row>
      </dl>
      <p className="overview-console-note">
        {snapshot.coverage.total_devices} registry {snapshot.coverage.total_devices === 1 ? "record" : "records"} at{" "}
        <time dateTime={cutoff.toISOString()}>{cutoff.toISOString()}</time>.
        {" "}Observation coverage and reported live transport describe separate states.
      </p>
    </>
  );
}

function latestPeerTime(rows: readonly PublicPeerRow[], field: keyof PublicPeerRow) {
  let latest: number | undefined;
  for (const row of rows) {
    const value = row[field];
    if (value != null && Number.isFinite(new Date(value).getTime()) && (latest === undefined || value > latest)) latest = value;
  }
  return latest;
}

export function SecurityOverview(props: SecurityOverviewProps) {
  return <OverviewReads key={props.generation} {...props} />;
}

function readRecentIntervals() {
  return readCommittedHistory(12);
}

function OverviewReads({ generation, readPeers, onLatestInterval, onOpenDevices, onOpenMonitoring, onOpenEvidence, onOpenIncidents }: SecurityOverviewProps) {
  const readRegistry = useCallback(() => readPeers(generation), [generation, readPeers]);
  const readIncidents = useCallback(() => listIncidents(generation, 50), [generation]);
  const readProfile = useCallback(() => readPredictionStatus(generation), [generation]);
  const readLocalFlow = useCallback(() => readFlowStatus(generation), [generation]);
  const readFleet = useCallback(() => readFleetCoverage(generation), [generation]);
  const [revision, setRevision] = useState(0);
  const [coverageRequested, setCoverageRequested] = useState(false);
  const [coverageRevision, setCoverageRevision] = useState(0);
  const peers = useOverviewRead(readRegistry, revision);
  const monitor = useOverviewRead(readMonitorStatus, revision);
  const diagnostics = useOverviewRead(readWorkspaceDiagnostics, revision);
  const history = useOverviewRead(readRecentIntervals, revision);
  const incidents = useOverviewRead(readIncidents, revision);
  const profile = useOverviewRead(readProfile, revision);
  const localFlow = useOverviewRead(readLocalFlow, coverageRevision, coverageRequested);
  const fleet = useOverviewRead(readFleet, coverageRevision, coverageRequested);
  const currentHistory = history.state === "ready" && !history.stale ? history.data : undefined;
  useEffect(() => {
    if (currentHistory) onLatestInterval?.(currentHistory.windows[0] ?? null);
  }, [currentHistory, onLatestInterval]);
  const isEmpty = peers.state === "ready" && !peers.stale && peers.data.length === 0;
  const sources = [
    { label: "devices", read: peers }, { label: "monitoring", read: monitor },
    { label: "workspace diagnostics", read: diagnostics }, { label: "recent intervals", read: history },
    { label: "incidents", read: incidents }, { label: "model profile", read: profile },
    { label: "local flow status", read: localFlow }, { label: "fleet coverage", read: fleet },
  ];
  const staleSources = sources.filter(({ read }) => read.state === "ready" && read.stale);
  const refreshing = sources.some(({ read }) => read.pending);
  const lastRead = Math.max(0, ...sources.map(({ read }) => read.state === "ready" ? read.readAt : 0));
  const facts: TimedFact[] = [];
  function addFact(label: string, time: number | null | undefined) {
    if (time != null && Number.isFinite(new Date(time).getTime())) facts.push({ label, time });
  }
  if (diagnostics.state === "ready") addFact("Last committed interval", diagnostics.data.last_committed_interval_at_ms);
  if (monitor.state === "ready") addFact("Last local counter sample", monitor.data.last_sample_at_ms);
  if (peers.state === "ready") {
    addFact("Latest enrollment in returned records", latestPeerTime(peers.data, "enrolled_at_ms"));
    addFact("Latest revocation in returned records", latestPeerTime(peers.data, "revoked_at_ms"));
  }
  if (incidents.state === "ready" && incidents.data.incidents.length) {
    addFact("Latest incident opened in returned records", Math.max(...incidents.data.incidents.map(row => row.opened_at_ms)));
  }
  facts.sort((a, b) => b.time - a.time);

  return (
    <div className="security-overview overview-console">
      <div className="overview-console-toolbar">
        <p className="overview-console-note" role="status">
          {staleSources.length ? `Showing last-known data for ${staleSources.map(({ label }) => label).join(", ")}.`
            : refreshing ? "Reading workspace status…" : lastRead ? <>Latest workspace read <time dateTime={new Date(lastRead).toISOString()}>{new Date(lastRead).toLocaleTimeString()}</time></> : "Workspace status unavailable."}
        </p>
        <Button type="button" size="sm" variant="ghost" disabled={refreshing} onClick={() => {
          setRevision((value) => value + 1);
          if (coverageRequested) setCoverageRevision((value) => value + 1);
        }}>
          <RefreshCw size={15} aria-hidden="true" />Refresh overview
        </Button>
      </div>

      <div className="overview-console-primary">
        <section className="overview-console-panel" aria-label="Recent network activity">
          <div className="overview-console-heading">
            <h2><Activity aria-hidden="true" />Network observations</h2>
            <Button type="button" size="sm" variant="ghost" onClick={onOpenMonitoring}>
              Open monitoring<ArrowRight size={15} aria-hidden="true" />
            </Button>
          </div>
          <div className="overview-console-plot">
            {history.state !== "ready" ? <ReadNotice {...history} source="recent intervals" />
              : history.data.windows.length > 0 ? <IntervalChart windows={history.data.windows} />
              : <p className="overview-console-note">No saved counter observations in the recent interval history.</p>}
          </div>
          <section className="overview-console-source" aria-label="Local interface monitoring">
            <h3>Local interface monitoring</h3>
            {monitor.state === "ready" ? (
              <dl className="overview-console-status">
                <Row label="Local session">{sessionLabels[monitor.data.phase]}</Row>
                {monitor.data.interface_id && <Row label="Interface">{monitor.data.interface_id}</Row>}
                {monitor.data.coverage_gap && <Row label="Coverage gap">{coverageGaps[monitor.data.coverage_gap]}</Row>}
                {monitor.data.recovered_interruption && <Row label="Recovery">Previous session interrupted</Row>}
              </dl>
            ) : <ReadNotice {...monitor} source="monitoring status" />}
          </section>
        </section>

        <section className="overview-console-panel" aria-label="Recent activity">
          <div className="overview-console-heading">
            <h2>Recent activity</h2>
            {facts.length > 0 && <span className="overview-console-note">UTC</span>}
          </div>
          {facts.length > 0 && (
            <dl className="overview-console-timeline">
              {facts.map(({ label, time }) => {
                const iso = new Date(time).toISOString();
                return <Row key={label} label={label}><time dateTime={iso}>{iso.slice(0, 19).replace("T", " ")}</time></Row>;
              })}
            </dl>
          )}
          {diagnostics.state === "ready" && diagnostics.data.last_committed_interval_at_ms === null && (
            <p className="overview-console-note">No committed interval recorded.</p>
          )}
          {facts.length === 0 && (diagnostics.state !== "ready" || diagnostics.data.last_committed_interval_at_ms !== null) && (
            <p className="overview-console-note">{[diagnostics, monitor, peers, incidents].some(({ state }) => state === "loading")
              ? "Reading activity…" : "No timestamps available from the current reads."}</p>
          )}
          <div className="overview-console-actions">
            <Button type="button" size="sm" variant="ghost" onClick={onOpenEvidence}>
              Open evidence<ArrowRight size={15} aria-hidden="true" />
            </Button>
          </div>
        </section>
      </div>

      <div className="overview-console-briefing">
        <section className="overview-console-panel" aria-label="Device registry">
          <h2><Laptop aria-hidden="true" />Device registry</h2>
          {peers.state === "ready" ? <PeerSummary rows={peers.data} /> : <ReadNotice {...peers} source="device registry" />}
          <div className="overview-console-actions">
            <Button type="button" size="sm" variant={isEmpty ? "primary" : "ghost"} onClick={() => onOpenDevices(isEmpty)}>
              {isEmpty ? <><Plus size={15} aria-hidden="true" />Add device</> : <>View devices<ArrowRight size={15} aria-hidden="true" /></>}
            </Button>
          </div>
        </section>

        <section className="overview-console-panel" aria-label="Incidents">
          <h2><Bell aria-hidden="true" />Incidents</h2>
          {incidents.state === "ready" ? (
            <>
              <dl className="overview-console-counts">
                <div><dt>Open behavioural anomalies</dt><dd>{incidents.data.incidents.filter(row => row.status === "open" && row.kind === "security_anomaly").length}{incidents.data.has_more && "+"}</dd></div>
                <div><dt>Open coverage warnings</dt><dd>{incidents.data.incidents.filter(row => row.status === "open" && row.kind === "coverage_warning").length}{incidents.data.has_more && "+"}</dd></div>
              </dl>
              {incidents.data.has_more && <p className="overview-console-note">Counts cover the {incidents.data.incidents.length} returned incident records.</p>}
            </>
          ) : <ReadNotice {...incidents} source="incidents" />}
          {onOpenIncidents && (
            <div className="overview-console-actions">
              <Button type="button" size="sm" variant="ghost" onClick={onOpenIncidents}>
                Open incident inbox<ArrowRight size={15} aria-hidden="true" />
              </Button>
            </div>
          )}
        </section>

        <section className="overview-console-panel" aria-label="Workspace context">
          <h2><Database aria-hidden="true" />Workspace context</h2>
          <dl className="overview-console-status">
            <Row label="Local engine">Ready · generation {generation}</Row>
            {profile.state === "ready" && <>
              <Row label="Served DANIE profile">
                {profile.data.activeProfile} · {profile.data.runtimeProfile}{profile.data.laboratory && " · Laboratory"}
              </Row>
              <Row label="Calibration">{profile.data.laboratory ? "Laboratory only" : "Not reported by the served profile"}</Row>
            </>}
            {diagnostics.state === "ready" && <>
              <Row label="Workspace schema">{diagnostics.data.schema_version}</Row>
              <Row label="Runtime profile">{diagnostics.data.profile === "desktop-release" ? "Desktop release" : "Unknown"}</Row>
              <Row label="Engine egress">{diagnostics.data.egress === "offline" ? "Offline" : "Unknown"}</Row>
              <Row label="Last recorded session">{diagnostics.data.latest_session_status === null
                ? "No session recorded" : recordedSessions.get(diagnostics.data.latest_session_status) ?? "Unknown"}</Row>
            </>}
          </dl>
          {profile.state !== "ready" && <ReadNotice {...profile} source="model profile" />}
          {diagnostics.state !== "ready" && <ReadNotice {...diagnostics} source="workspace diagnostics" />}
        </section>
      </div>

      <section className="overview-console-panel overview-console-coverage" aria-label="Source coverage">
        <div className="overview-console-heading">
          <h2>Source coverage</h2>
          <Button type="button" size="sm" variant="ghost" disabled={localFlow.pending || fleet.pending}
            onClick={() => coverageRequested ? setCoverageRevision((value) => value + 1) : setCoverageRequested(true)}>
            {coverageRequested ? "Refresh source coverage" : "Read source coverage"}
          </Button>
        </div>
        {coverageRequested ? (
          <div className="overview-console-coverage-grid">
            <section aria-label="Local flow status" className="overview-console-coverage-group">
              <h3>Local flow status</h3>
              {localFlow.state === "ready" ? <FlowCoverage status={localFlow.data} />
                : <ReadNotice {...localFlow} source="local flow status" />}
            </section>
            <section aria-label="Fleet observation status" className="overview-console-coverage-group">
              <h3>Fleet observation status</h3>
              {fleet.state === "ready" ? <FleetObservationCoverage snapshot={fleet.data} />
                : <ReadNotice {...fleet} source="fleet coverage" />}
            </section>
          </div>
        ) : (
          <p className="overview-console-note">Read local flow status and the fleet’s separate counter and flow coverage.</p>
        )}
      </section>
    </div>
  );
}
