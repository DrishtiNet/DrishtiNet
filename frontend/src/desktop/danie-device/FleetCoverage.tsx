/**
 * [INPUT]: Uses the ready generation, native fleet observations and the scoped Twin read.
 * [OUTPUT]: Provides a validated fleet snapshot and displays each source’s coverage and provenance with an exact registry handoff.
 * [POS]: A read-only Devices view. Native source controls retain stop and grant authority.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Button } from "../../components/Button";
import { flowTime } from "../FlowRecords";
import { compareDecimals } from "../flowClient";
import { peerPhases, type PeerPhase } from "./peerConnectionClient";
import { digest, integer, matches, maxCutoff } from "./peerFlowClient";
import { readPeerTwin, type PeerTwinSnapshot } from "./peerTwinClient";

const labels = {
  enrolled: "Enrolled",
  awaiting_consent: "Awaiting consent",
  awaiting_observation: "Awaiting observations",
  monitoring: "Complete recent observations",
  partial: "Partial recent observations",
  stale: "Stale observations",
  paused: "Paused",
  disconnected: "Disconnected",
  permission_denied: "Permission denied",
  expired: "Expired",
  revoked: "Revoked",
  unavailable: "Unavailable",
} as const;
type SourceState = keyof typeof labels;
const transportLabels: Record<PeerPhase, string> = {
  off: "No local session",
  awaiting_endpoint: "Awaiting endpoint",
  connecting: "Connecting",
  collector_starting: "Starting collector",
  renewing: "Renewing lease",
  monitoring: "Monitoring",
  reconnecting: "Reconnecting",
  disconnected: "Disconnected",
  source_unavailable: "Unavailable",
  permission_denied: "Permission denied",
  consent_expired: "Expired",
  retired: "Ended",
};
const coverageLabels = {
  observed_complete: "Complete",
  observed_partial: "Partial",
  unavailable: "Unavailable",
} as const;
type Latest = {
  evidence_id: string;
  source_session_id: string;
  policy_revision: string;
  sequence: string;
  start_ms: number;
  end_ms: number;
  available_at_ms: number;
  coverage: keyof typeof coverageLabels;
};
type Source = {
  state: SourceState;
  authorization_id: string | null;
  lease_expires_at_ms: number | null;
  latest: Latest | null;
  transport_phase?: PeerPhase;
};
type Peer = {
  endpoint_id: string;
  credential_revision: string;
  enrolled_at_ms: number;
  revoked_at_ms: number | null;
  counters: Source;
  flows: Source;
};
export type FleetSnapshot = {
  schema: "danie-fleet-coverage-v1";
  runtime_generation: number;
  writer_generation: number;
  cutoff_ms: number;
  coverage: { total_devices: number; counters: Partial<Record<SourceState, number>>; flows: Partial<Record<SourceState, number>> };
  devices: Peer[];
};
type FlowEvidence = { observation: PeerTwinSnapshot["evidence"][number]; edges: PeerTwinSnapshot["edges"] };
type Inspection = { endpointId: string } & (
  { phase: "pending" | "missing" | "failed" } | { phase: "ready"; evidence: FlowEvidence }
);
export type FleetDeviceTarget = {
  generation: number;
  endpointId: string;
  fingerprint: string;
  revokedAtMs: number | null;
};
type Props = { generation: number; onOpenDevice?: (target: FleetDeviceTarget) => boolean };
const pageSize = 8;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const maxSequence = "9223372036854775807";

function validSource(source: Source, cutoff: number, revoked: boolean): boolean {
  if (!source || !Object.prototype.hasOwnProperty.call(labels, source.state)
    || (source.state === "revoked") !== revoked
    || (source.authorization_id !== null && !matches(source.authorization_id, uuid))
    || (source.lease_expires_at_ms !== null && !integer(source.lease_expires_at_ms, 0, maxCutoff))
    || (source.transport_phase !== undefined && !peerPhases.includes(source.transport_phase))) return false;
  const { latest, state, authorization_id, lease_expires_at_ms } = source;
  const hasEvidence = state === "monitoring" || state === "partial" || state === "stale";
  if (revoked && (authorization_id !== null || lease_expires_at_ms !== null)) return false;
  if (!hasEvidence) return latest === null;
  return !!latest && authorization_id !== null && matches(latest.evidence_id, digest)
    && matches(latest.source_session_id, uuid) && matches(latest.policy_revision, /^[A-Za-z0-9-]{1,64}$/)
    && matches(latest.sequence, /^[1-9][0-9]{0,18}$/) && compareDecimals(latest.sequence, maxSequence) <= 0
    && integer(latest.start_ms, 0, cutoff) && integer(latest.end_ms, latest.start_ms + 1, cutoff)
    && integer(latest.available_at_ms, latest.end_ms, cutoff)
    && Object.prototype.hasOwnProperty.call(coverageLabels, latest.coverage)
    && (state === "stale" || (state === "monitoring") === (latest.coverage === "observed_complete"));
}

function matchesSourceCounts(devices: Peer[], coverage: FleetSnapshot["coverage"], kind: "counters" | "flows") {
  const counts = coverage[kind];
  if (!counts || typeof counts !== "object" || Array.isArray(counts)) return false;
  const actual = new Map<SourceState, number>();
  for (const device of devices) {
    const state = device[kind].state;
    actual.set(state, (actual.get(state) ?? 0) + 1);
  }
  const entries = Object.entries(counts);
  return entries.length === actual.size && entries.every(([state, count]) => actual.get(state as SourceState) === count);
}

function validSnapshot(value: FleetSnapshot, generation: number): boolean {
  return value?.schema === "danie-fleet-coverage-v1" && value.runtime_generation === generation
    && integer(value.writer_generation, 1) && integer(value.cutoff_ms, 0, maxCutoff)
    && Array.isArray(value.devices) && value.devices.length <= 256 && value.devices.length === value.coverage?.total_devices
    && value.devices.every((peer) => peer && matches(peer.endpoint_id, uuid) && matches(peer.credential_revision, digest)
      && integer(peer.enrolled_at_ms, 0, value.cutoff_ms)
      && (peer.revoked_at_ms === null || integer(peer.revoked_at_ms, peer.enrolled_at_ms, value.cutoff_ms))
      && [peer.counters, peer.flows].every((source) => validSource(source, value.cutoff_ms, peer.revoked_at_ms !== null)))
    && new Set(value.devices.map(({ endpoint_id }) => endpoint_id)).size === value.devices.length
    && matchesSourceCounts(value.devices, value.coverage, "counters")
    && matchesSourceCounts(value.devices, value.coverage, "flows");
}

export async function readFleetCoverage(generation: number): Promise<FleetSnapshot> {
  const reply = await invoke<FleetSnapshot>("danie_fleet_coverage", { generation });
  if (!validSnapshot(reply, generation)) throw new Error("invalid_fleet_reply");
  return reply;
}

function matchFlowEvidence(twin: PeerTwinSnapshot, snapshot: FleetSnapshot, peer: Peer, latest: Latest, grant: string): FlowEvidence | null {
  if (twin.cutoff_ms !== snapshot.cutoff_ms) return null;
  const observation = twin.evidence.find(({ evidence_id }) => evidence_id === latest.evidence_id);
  if (!observation || observation.credential_revision !== peer.credential_revision || observation.authorization_id !== grant
    || observation.source_session_id !== latest.source_session_id || observation.policy_revision !== latest.policy_revision
    || observation.runtime_generation !== snapshot.runtime_generation || observation.writer_generation !== snapshot.writer_generation
    || observation.interval_start_ms !== latest.start_ms || observation.interval_end_ms !== latest.end_ms
    || observation.coverage !== latest.coverage
    || observation.available_at_ms !== Math.max(latest.available_at_ms, observation.clock.committed_at_ms ?? 0)) return null;

  return { observation, edges: twin.edges.filter(({ evidence_id }) => evidence_id === latest.evidence_id) };
}

export function FleetCoverage(props: Props) {
  return <Scope key={props.generation} {...props} />;
}

function Scope({ generation, onOpenDevice }: Props) {
  const ticket = useRef<symbol | null>(null);
  const inspectionTicket = useRef<symbol | null>(null);
  const [snapshot, setSnapshot] = useState<FleetSnapshot>();
  const [inspection, setInspection] = useState<Inspection>();
  const [unavailableDevice, setUnavailableDevice] = useState<string>();
  const [status, setStatus] = useState<"idle" | "loading" | "ready" | "error">("idle");
  const [page, setPage] = useState(0);
  useLayoutEffect(() => () => { ticket.current = null; inspectionTicket.current = null; }, []);

  function retireInspection() {
    inspectionTicket.current = null;
    setInspection(undefined);
  }

  function changePage(next: number) {
    retireInspection();
    setUnavailableDevice(undefined);
    setPage(next);
  }

  async function load() {
    retireInspection();
    setUnavailableDevice(undefined);
    const current = Symbol();
    ticket.current = current;
    setStatus("loading");
    try {
      const reply = await readFleetCoverage(generation);
      if (ticket.current !== current) return;
      setSnapshot(reply);
      setPage(0);
      setStatus("ready");
    } catch {
      if (ticket.current !== current) return;
      setSnapshot(undefined);
      setStatus("error");
    }
  }

  async function inspectFlow(snapshot: FleetSnapshot, peer: Peer) {
    const { endpoint_id: endpointId, flows } = peer;
    if (status !== "ready" || !flows.latest || !flows.authorization_id) return;
    const current = Symbol();
    inspectionTicket.current = current;
    setInspection({ endpointId, phase: "pending" });
    try {
      const twin = await readPeerTwin(generation, endpointId, snapshot.cutoff_ms, null);
      if (inspectionTicket.current !== current) return;
      const evidence = matchFlowEvidence(twin, snapshot, peer, flows.latest, flows.authorization_id);
      setInspection(evidence ? { endpointId, phase: "ready", evidence } : { endpointId, phase: "missing" });
    } catch {
      if (inspectionTicket.current === current) setInspection({ endpointId, phase: "failed" });
    } finally {
      if (inspectionTicket.current === current) inspectionTicket.current = null;
    }
  }

  return <section aria-label="Fleet observation coverage" className="min-w-0 space-y-3 border-t border-hairline pt-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="font-semibold text-ink-primary">Fleet coverage</h3>
      <Button type="button" size="sm" variant="ghost" disabled={status === "loading"} onClick={() => void load()}>
        {snapshot ? "Refresh fleet coverage" : "Read fleet coverage"}
      </Button>
    </div>
    {status === "loading" && <p role="status">Reading fleet observations…</p>}
    {status === "error" && <p role="alert">Fleet coverage is unavailable. Refresh to try again.</p>}
    {status === "ready" && snapshot && <>
      <dl className="fleet-source-columns border-y border-hairline py-2 tabular-nums">
        <div>
          <dt>Registry records at cutoff</dt>
          <dd><span className="font-semibold text-ink-primary">{snapshot.coverage.total_devices}</span> ·{" "}
            <time dateTime={new Date(snapshot.cutoff_ms).toISOString()}>{new Date(snapshot.cutoff_ms).toLocaleString()}</time></dd>
        </div>
        <div><dt>Complete recent counter observations</dt><dd className="font-semibold text-ink-primary">{snapshot.coverage.counters.monitoring ?? 0}</dd></div>
        <div><dt>Complete recent flow observations</dt><dd className="font-semibold text-ink-primary">{snapshot.coverage.flows.monitoring ?? 0}</dd></div>
      </dl>
      {snapshot.devices.length === 0 && <p role="status">No device records at this cutoff.</p>}
      {snapshot.devices.length > 0 && <ul aria-label="Fleet device coverage" className="divide-y divide-hairline">
        {snapshot.devices.slice(page * pageSize, (page + 1) * pageSize).map((peer) =>
          <li key={peer.endpoint_id} className="min-w-0 space-y-2 py-3">
            <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
              <code className="break-all text-ink-primary">{peer.endpoint_id}</code>
              {onOpenDevice && <Button type="button" size="sm" variant="ghost"
                aria-label={`Open device record for ${peer.endpoint_id}`} onClick={() => {
                  const opened = onOpenDevice({ generation: snapshot.runtime_generation, endpointId: peer.endpoint_id,
                    fingerprint: peer.credential_revision, revokedAtMs: peer.revoked_at_ms });
                  setUnavailableDevice(opened ? undefined : peer.endpoint_id);
                }}>Open device record</Button>}
            </div>
            <div className="fleet-source-columns">
              <SourceOverview label="Counters" source={peer.counters} />
              <SourceOverview label="Flows" source={peer.flows} />
            </div>
            {unavailableDevice === peer.endpoint_id && <p role="status">
              The exact Fleet device record is unavailable in the current registry. Refresh the registry and Fleet coverage to retry.
            </p>}
            <details className="mt-1 space-y-2 [overflow-wrap:anywhere]">
              <summary className="cursor-pointer font-medium text-ink-primary">Inspect source provenance</summary>
              <p>Credential <code>{peer.credential_revision}</code></p>
              <div className="fleet-source-columns">
                <SourceProvenance label="Counters" source={peer.counters} />
                <SourceProvenance label="Flows" source={peer.flows}>
                  {peer.flows.latest && peer.flows.authorization_id && <Button type="button" size="sm" variant="ghost"
                    disabled={inspection?.endpointId === peer.endpoint_id && inspection.phase === "pending"}
                    onClick={() => void inspectFlow(snapshot, peer)}>Inspect flow evidence</Button>}
                  {inspection?.endpointId === peer.endpoint_id && <FlowInspection inspection={inspection} />}
                </SourceProvenance>
              </div>
            </details>
          </li>)}
      </ul>}
      {snapshot.devices.length > pageSize && <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" variant="ghost" disabled={page === 0} onClick={() => changePage(page - 1)}>Previous devices</Button>
        <Button type="button" size="sm" variant="ghost" disabled={(page + 1) * pageSize >= snapshot.devices.length}
          onClick={() => changePage(page + 1)}>Next devices</Button>
      </div>}
    </>}
  </section>;
}

function SourceOverview({ label, source }: { label: "Counters" | "Flows"; source: Source }) {
  const { transport_phase: transport, lease_expires_at_ms: expiry } = source;
  return <div role="group" aria-label={`${label} coverage`} className="min-w-0 border-y border-hairline py-2">
    <p className="font-medium text-ink-primary">{label}</p>
    <p>{labels[source.state]}</p>
    <p>Local transport · {transport ? transportLabels[transport] : "No status returned"}</p>
    {expiry !== null && <p className="break-words tabular-nums">
      {source.state === "expired" ? "Lease ended" : "Lease ends"} <time dateTime={flowTime(expiry)}>{flowTime(expiry)}</time>
    </p>}
  </div>;
}

function SourceProvenance({ label, source, children }: { label: "Counters" | "Flows"; source: Source; children?: ReactNode }) {
  const { latest } = source;
  return <div role="group" aria-label={`${label} provenance`} className="min-w-0 space-y-1">
    <p className="font-medium text-ink-primary">{label}</p>
    <dl className="space-y-1">
      {source.authorization_id && <div><dt>Authorization</dt><dd><code>{source.authorization_id}</code></dd></div>}
      {latest && <>
        <div><dt>Evidence</dt><dd><code>{latest.evidence_id}</code></dd></div>
        <div><dt>Collection</dt><dd><code>{latest.source_session_id}</code></dd></div>
        <div><dt>Policy revision</dt><dd><code>{latest.policy_revision}</code></dd></div>
        <div><dt>Sequence</dt><dd><code>{latest.sequence}</code></dd></div>
        <div><dt>Observation interval</dt><dd><time>{flowTime(latest.start_ms)}</time> to <time>{flowTime(latest.end_ms)}</time></dd></div>
        <div><dt>Evidence available</dt><dd><time>{flowTime(latest.available_at_ms)}</time></dd></div>
        <div><dt>Coverage</dt><dd>{coverageLabels[latest.coverage]}</dd></div>
      </>}
    </dl>
    {!latest && <p>No eligible {label === "Counters" ? "counter" : "flow"} observation at this cutoff.</p>}
    {children}
  </div>;
}

function FlowInspection({ inspection }: { inspection: Inspection }) {
  if (inspection.phase === "pending") return <p role="status">Reading flow evidence at the fleet cutoff…</p>;
  if (inspection.phase === "missing") return <p role="status">The exact flow evidence is unavailable at this cutoff.</p>;
  if (inspection.phase !== "ready") return <p role="alert">Flow evidence could not be read at the fleet cutoff.</p>;

  const { observation, edges } = inspection.evidence;
  const { clock } = observation;
  return <section aria-label="Matched flow evidence" className="space-y-2 rounded-lg border border-hairline p-2">
    <p>Twin evidence available <time>{flowTime(observation.available_at_ms)}</time></p>
    {clock.basis === "certified" && clock.committed_at_ms !== null
      ? <p>Certified clock offset {clock.lower_ms} to {clock.upper_ms} ms · Witness committed <time>{flowTime(clock.committed_at_ms)}</time></p>
      : <p>Broker admission time · Clock uncertainty unavailable</p>}
    {edges.length === 0 ? <p>No directional edges for this evidence were returned at the fleet cutoff.</p>
      : <ul aria-label="Directional edges for this evidence" className="max-h-64 list-disc space-y-1 overflow-auto pl-5">
        {edges.map((edge) => {
          const outbound = edge.source.kind === "enrolled_endpoint";
          const remote = outbound ? edge.target : edge.source;
          return <li key={edge.observation_id}>
            {outbound ? "Outbound to unknown remote" : "Inbound from unknown remote"} · Alias <code>{remote.stable_id}</code>
          </li>;
        })}
      </ul>}
  </section>;
}
