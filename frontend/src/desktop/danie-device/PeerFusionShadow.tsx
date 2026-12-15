/**
 * [INPUT]: An expanded peer, a handoff from retained counter or flow evidence, and a user-selected cutoff and profile.
 * [OUTPUT]: Displays the exact uncalibrated shadow snapshot, its observation bounds, reference lineage and abstentions.
 * [POS]: Keeps fusion read-only and retires pending results when the requested peer, evidence, profile or cutoff changes.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";
import {
  isEvidenceId, isFusionTime, profileComponents, readFusionShadow,
  type Component, type ComponentName, type FusionProfile, type FusionScope,
  type FusionSnapshot, type FusionTarget, type Observation,
} from "./peerFusionClient";

type Props = FusionScope & { selectedEvidence: FusionTarget | null };
type State = { kind: "idle" | "loading" | "error" } | { kind: "ready"; snapshot: FusionSnapshot };
const profiles = Object.keys(profileComponents) as FusionProfile[];
const labels: Record<ComponentName, string> = { D: "D · Counter deviation", P: "P · Prediction residual", G: "G · Flow novelty" };
const reasonLabels: Record<string, string> = {
  exact_flow_evidence: "Exact certified flow",
  exact_counter_evidence: "Exact certified counter",
  certified_flow_contains_counter: "The certified flow interval contains the full counter interval.",
  flow_unaligned: "A compatible flow interval could not be certified.",
  no_certified_flow: "The selected flow has no visible clock certificate.",
  no_certified_counter: "The selected counter has no visible clock certificate.",
  stale_counter_scope: "The counter authorization has changed.",
  counter_clock_ineligible: "The counter clock bounds are ineligible.",
  counter_after_cutoff: "The counter was unavailable at this cutoff.",
  no_cutoff_visible_component: "This component was unavailable at the cutoff.",
  no_current_flow_grant: "Flow collection has no current grant at this cutoff.",
  incompatible_flow_credential: "The flow has a different enrolled credential.",
  ambiguous_flow_window: "Multiple flow windows cover the counter interval.",
  no_cutoff_visible_certified_flow: "No certified flow window was visible at this cutoff.",
  incompatible_broker_clock: "The broker clock readings could not be aligned.",
  incomplete_window: "Flow coverage was partial.",
  empty_complete_window: "This complete window contains no eligible flow categories.",
  graph_truncated: "The certified graph exceeded its read limits.",
  incomplete_reference: "One or more reference windows have incomplete coverage.",
  insufficient_reference: "There are too few eligible reference windows.",
  missing_component: "A required component abstained.",
  post_cutoff: "The evidence became available after the cutoff.",
};

function explain(code: string) {
  return reasonLabels[code] ?? code.replace(/_/g, " ");
}

export function PeerFusionShadow(props: Props) {
  return <FusionRead key={`${props.generation}:${props.endpointId}:${props.credentialRevision}`} {...props} />;
}

function FusionRead({ generation, endpointId, credentialRevision, selectedEvidence }: Props) {
  const [profile, setProfile] = useState<FusionProfile>("D+P");
  const [evidenceId, setEvidenceId] = useState("");
  const [cutoff, setCutoff] = useState("");
  const [state, setState] = useState<State>({ kind: "idle" });
  const input = useRef<HTMLInputElement>(null);
  const active = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { active.current = null; }, []);
  useLayoutEffect(() => {
    active.current = null;
    setState({ kind: "idle" });
    setEvidenceId(selectedEvidence?.evidenceId ?? "");
    if (selectedEvidence) {
      setProfile(selectedEvidence.source === "flow" ? "G" : "D+P");
      input.current?.focus();
    }
  }, [selectedEvidence]);

  function retire() {
    active.current = null;
    setState({ kind: "idle" });
  }
  function cutoffAt(now: number) {
    return cutoff ? Date.parse(`${cutoff}Z`) : now;
  }
  const now = Date.now();
  const candidateCutoff = cutoffAt(now);
  const validCutoff = isFusionTime(candidateCutoff) && candidateCutoff <= now;
  const currentEvidenceId = evidenceId.trim().toLowerCase();

  async function read() {
    const now = Date.now();
    const cutoffMs = cutoffAt(now);
    if (!isFusionTime(cutoffMs) || cutoffMs > now || !isEvidenceId(currentEvidenceId)) return;
    const ticket = Symbol();
    active.current = ticket;
    setState({ kind: "loading" });
    try {
      const snapshot = await readFusionShadow({ generation, endpointId, credentialRevision, evidenceId: currentEvidenceId, profile, cutoffMs });
      if (active.current === ticket) setState({ kind: "ready", snapshot });
    } catch {
      if (active.current === ticket) setState({ kind: "error" });
    } finally {
      if (active.current === ticket) active.current = null;
    }
  }

  return <section aria-label="DANIE shadow fusion" className="min-w-0 space-y-3 border-t border-hairline pt-3">
    <h4 className="font-semibold text-ink-primary">DANIE shadow fusion</h4>
    <p className="text-ink-secondary">Use an exact retained counter evidence ID, or a flow evidence ID for G. Shadow scores are uncalibrated and do not trigger alerts.</p>
    <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); void read(); }}>
      <label className="grid min-w-0 gap-1">
        Target evidence ID
        <input ref={input} value={evidenceId} maxLength={64} autoCapitalize="none" spellCheck={false}
          className="min-w-0 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 font-mono text-ink-primary focus-visible:outline-accent-500"
          onChange={(event) => { retire(); setEvidenceId(event.target.value); }} />
      </label>
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid min-w-0 gap-1">
          Shadow profile
          <Select value={profile} onChange={(event) => {
            const value = event.target.value as FusionProfile;
            if (profiles.includes(value)) { retire(); setProfile(value); }
          }}>
            {profiles.map((value) => <option key={value}>{value}</option>)}
          </Select>
        </label>
        <label className="grid min-w-0 gap-1">
          Cutoff in UTC (optional)
          <input type="datetime-local" step="0.001" value={cutoff}
            className="min-w-0 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 text-ink-primary focus-visible:outline-accent-500"
            onChange={(event) => { retire(); setCutoff(event.target.value); }} />
        </label>
        <Button type="submit" size="sm" disabled={!isEvidenceId(currentEvidenceId) || !validCutoff || state.kind === "loading"}>
          Read shadow score
        </Button>
      </div>
      {cutoff && !validCutoff && <p role="alert">Use a cutoff at or before the current UTC time.</p>}
    </form>
    {state.kind === "loading" && <p role="status">Reading certified shadow evidence…</p>}
    {state.kind === "error" && <p role="alert">The shadow result could not be read for this peer and evidence selection.</p>}
    {state.kind === "ready" && <Snapshot snapshot={state.snapshot} />}
  </section>;
}

function Utc({ ms }: { ms: number }) {
  const timestamp = new Date(ms).toISOString();
  return <time dateTime={timestamp}>{timestamp.replace("T", " ").replace("Z", " UTC")}</time>;
}

function Snapshot({ snapshot }: { snapshot: FusionSnapshot }) {
  const { fusion, profile, target, flow } = snapshot;
  return <div className="space-y-3 rounded-lg border border-hairline p-3">
    <p role="status" className="font-semibold text-ink-primary">
      {profile} uncalibrated shadow {fusion.fused !== null ? <>score {fusion.fused.toFixed(3)}</> : <>abstained</>}
    </p>
    {fusion.reason && <p>{explain(fusion.reason)}</p>}
    <dl className="grid gap-2 sm:grid-cols-2 [&_dd]:[overflow-wrap:anywhere]">
      <div><dt>Evidence cutoff</dt><dd><Utc ms={snapshot.cutoff_ms} /></dd></div>
      <div><dt>Selected evidence</dt><dd><code>{snapshot.selected_evidence_id}</code></dd></div>
      <div><dt>Clock alignment</dt><dd>{explain(snapshot.clock_alignment)}</dd></div>
      <div><dt>Interval contract</dt><dd><code>{snapshot.interval_contract}</code></dd></div>
      <div className="sm:col-span-2"><dt>Snapshot ID</dt><dd><code>{snapshot.snapshot_id}</code></dd></div>
    </dl>
    {target && <ObservationDetails label={profile === "G" ? "Flow observation" : "Counter observation"} value={target} />}
    {profile !== "G" && flow?.target && <ObservationDetails label="Flow observation" value={flow.target} />}
    {flow && (flow.reference_capped || flow.graph_truncated || (flow.reference_gap_count ?? 0) > 0) && <p>
      {[
        flow.reference_capped && "Flow reference limit reached",
        flow.graph_truncated && "Graph read truncated",
        (flow.reference_gap_count ?? 0) > 0 && `${flow.reference_gap_count} flow reference gaps`,
      ].filter(Boolean).join(" · ")}
    </p>}
    {flow && !snapshot.components.G && flow.reference_evidence_ids.length > 0
      && <details className="min-w-0">
        <summary className="cursor-pointer">Flow reference evidence at abstention</summary>
        <ul className="mt-2 [overflow-wrap:anywhere]">
          {flow.reference_evidence_ids.map((id) => <li key={id}><code>{id}</code></li>)}
        </ul>
      </details>}
    <ul className="grid min-w-0 gap-2">
      {profileComponents[profile].map((name) => {
        const result = snapshot.components[name];
        const reason = snapshot.eligibility[name]?.reason;
        return <li key={name} className="min-w-0 rounded border border-hairline p-2">
          <p className="font-medium text-ink-primary">{labels[name]} · {result ? `Eligible · ${result.score.toFixed(3)}` : "Abstained"}</p>
          {reason && <p>{explain(reason)}</p>}
          {result && <ComponentDetails name={name} value={result} />}
        </li>;
      })}
    </ul>
  </div>;
}

function ObservationDetails({ label, value }: { label: string; value: Observation }) {
  return <details className="min-w-0 rounded border border-hairline p-2">
    <summary className="cursor-pointer font-medium text-ink-primary">{label} · {value.coverage === "observed_complete" ? "Complete coverage" : "Partial coverage"}</summary>
    <dl className="mt-2 grid gap-2 sm:grid-cols-2 [&_dd]:[overflow-wrap:anywhere]">
      <div><dt>Observed interval</dt><dd><Utc ms={value.start_ms} /> to <Utc ms={value.end_ms} /></dd></div>
      <div><dt>Possible broker interval</dt><dd><Utc ms={value.outer_start_ms} /> to <Utc ms={value.outer_end_ms} /></dd></div>
      {value.guaranteed_start_ms !== undefined && value.guaranteed_end_ms !== undefined && <div>
        <dt>Guaranteed broker interval</dt><dd><Utc ms={value.guaranteed_start_ms} /> to <Utc ms={value.guaranteed_end_ms} /></dd>
      </div>}
      <div><dt>Clock offset bounds</dt><dd>{value.lower_offset_ms} to {value.upper_offset_ms} ms</dd></div>
      <div><dt>Available after commit</dt><dd><Utc ms={value.available_at_ms} /></dd></div>
      <div><dt>Evidence ID</dt><dd><code>{value.evidence_id}</code></dd></div>
      <div><dt>Authorization period</dt><dd><code>{value.authorization_id}</code></dd></div>
      <div><dt>Source and collection sessions</dt><dd><code>{value.source_session_id}</code><br /><code>{value.collection_session_id}</code></dd></div>
      <div><dt>Source policy and writer generation</dt><dd>{value.policy} · {value.writer_generation}</dd></div>
      <div><dt>Clock proof IDs</dt><dd>{value.clock_proof_ids.map((proof) => <code key={proof} className="block">{proof}</code>)}</dd></div>
    </dl>
  </details>;
}

function ComponentDetails({ name, value }: { name: ComponentName; value: Component }) {
  return <details className="mt-1 min-w-0">
    <summary className="cursor-pointer">Evidence and reference provenance</summary>
    <dl className="mt-2 grid gap-2 sm:grid-cols-2 [&_dd]:[overflow-wrap:anywhere]">
      <div><dt>{name === "P" ? "Forecast ID" : name === "D" ? "Decision ID" : "Component ID"}</dt><dd><code>{value.id}</code></dd></div>
      <div><dt>Evidence ID</dt><dd><code>{value.evidence_id}</code></dd></div>
      <div><dt>Model digest</dt><dd><code>{value.model_digest}</code></dd></div>
      <div><dt>Component policy</dt><dd><code>{value.policy}</code></dd></div>
      <div><dt>Component available</dt><dd><Utc ms={value.available_at_ms} /></dd></div>
      {value.reference_cutoff_ms !== undefined && <div><dt>Reference cutoff</dt><dd><Utc ms={value.reference_cutoff_ms} /></dd></div>}
      {value.reference_digest !== undefined && <div><dt>Reference digest ({value.reference_count} windows)</dt>
        <dd><code>{value.reference_digest}</code></dd></div>}
      {value.issuance_commit_ms !== undefined && <div><dt>Forecast issuance committed</dt><dd><Utc ms={value.issuance_commit_ms} /></dd></div>}
      {value.reference && <div className="sm:col-span-2"><dt>Approved reference windows</dt><dd><ul>
        {value.reference.map((reference) => <li className="mt-1" key={reference.evidence_id}>
          <code className="block">{reference.evidence_id}</code>
          Approval <code>{reference.approval_id}</code> · <Utc ms={reference.approval_observed_at_ms} />
        </li>)}
      </ul></dd></div>}
      {value.reference_evidence_ids && <div className="sm:col-span-2"><dt>Flow reference windows</dt><dd><ul>
        {value.reference_evidence_ids.map((evidenceId) => <li key={evidenceId}><code>{evidenceId}</code></li>)}
      </ul></dd></div>}
    </dl>
  </details>;
}
