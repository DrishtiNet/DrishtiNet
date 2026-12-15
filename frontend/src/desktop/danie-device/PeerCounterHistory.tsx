/**
 * [INPUT]: An expanded enrolled peer, current desktop generation, and its fixed native history query.
 * [OUTPUT]: Paged counter evidence, exact byte and packet counts, authorization scope and gaps.
 * [POS]: Historical reads cannot resume monitoring. Selection retires late replies from a different peer or credential.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useId, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { flowTime } from "../FlowRecords";
import { readPeerCounterHistory, type PeerCounterPage } from "./peerCounterHistoryClient";

type Props = { generation: number; endpointId: string; fingerprint: string; revoked: boolean; onSelectEvidence?: (id: string) => void };
type State = { status: "idle" | "loading" | "error" } | { status: "ready"; data: PeerCounterPage };
type Observation = PeerCounterPage["records"][number];
const continuityLabels: Record<Observation["continuity"], string> = {
  contiguous: "Contiguous with the older retained interval",
  gap: "Gap before this interval",
  authorization_changed: "The older interval used a different authorization",
  no_older_retained: "No older interval retained",
};

export function PeerCounterHistory(props: Props) {
  return <History key={JSON.stringify([props.generation, props.endpointId, props.fingerprint, props.revoked])} {...props} />;
}

function History({ generation, endpointId, fingerprint, revoked, onSelectEvidence }: Props) {
  const heading = useId();
  const [state, setState] = useState<State>({ status: "idle" });
  const active = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { active.current = null; }, []);

  async function load(before: string | null) {
    if (active.current) return;
    const ticket = Symbol();
    active.current = ticket;
    setState({ status: "loading" });
    try {
      const data = await readPeerCounterHistory(generation, endpointId, before);
      if (active.current === ticket) setState({ status: "ready", data });
    } catch {
      if (active.current === ticket) setState({ status: "error" });
    } finally {
      if (active.current === ticket) active.current = null;
    }
  }

  return <section aria-labelledby={heading} className="min-w-0 space-y-2 border-t border-hairline pt-3">
    <h4 id={heading} className="font-semibold text-ink-primary">Authenticated endpoint counters</h4>
    <div className="flex flex-wrap gap-2">
      <Button type="button" size="sm" variant="ghost" disabled={state.status === "loading"}
        onClick={() => void load(null)}>{state.status === "idle" ? "Load counter history" : "Load newest counters"}</Button>
      {state.status === "ready" && state.data.next_before && <Button type="button" size="sm" variant="ghost"
        onClick={() => void load(state.data.next_before)}>Older counter intervals</Button>}
    </div>
    {state.status === "loading" && <p role="status">Reading retained counters…</p>}
    {state.status === "error" && <p role="alert">Retained counter history is unavailable.</p>}
    {state.status === "ready" && (state.data.records.length === 0 ? <p role="status">No retained counters on this page.</p> : <>
      <p>Snapshot cutoff {flowTime(state.data.cutoff_ms)}</p>
      <ul aria-label="Retained counter intervals" className="space-y-2 [overflow-wrap:anywhere]">
        {state.data.records.map((record) => <li key={record.evidence_id} className="rounded-md border border-hairline p-2">
          <details>
            <summary className="cursor-pointer">
              {flowTime(record.end_ms)} · Sequence <code>{record.sequence}</code>
              {record.credential_revision !== fingerprint && " · Historical credential"}
            </summary>
            <CounterEvidence record={record} />
            {!revoked && onSelectEvidence && record.credential_revision === fingerprint && record.runtime_generation === generation
              && record.writer_generation === state.data.writer_generation
              && <Button type="button" size="sm" variant="ghost" onClick={() => onSelectEvidence(record.evidence_id)}>
                Use this counter in shadow fusion
              </Button>}
          </details>
          <p className="mt-1">{continuityLabels[record.continuity]}</p>
        </li>)}
      </ul>
    </>)}
  </section>;
}

function CounterEvidence({ record }: { record: Observation }) {
  const { counts } = record;
  return <dl className="my-2 grid min-w-0 gap-2 sm:grid-cols-2">
    <div><dt>Evidence ID</dt><dd><code>{record.evidence_id}</code></dd></div>
    <div><dt>Authorization</dt><dd><code>{record.authorization_id}</code></dd></div>
    <div><dt>Recorded credential</dt><dd><code>{record.credential_revision}</code></dd></div>
    <div><dt>Collection session</dt><dd><code>{record.source_session_id}</code></dd></div>
    <div><dt>Policy, engine and writer</dt><dd>{record.policy_revision} · {record.runtime_generation} · {record.writer_generation}</dd></div>
    <div><dt>Evidence available</dt><dd>{flowTime(record.available_at_ms)}</dd></div>
    <div><dt>Observed interval</dt><dd>{flowTime(record.start_ms)} to {flowTime(record.end_ms)}</dd></div>
    <div><dt>Coverage</dt><dd>Complete recorded interval</dd></div>
    <div><dt>Receive / transmit bytes</dt><dd><code>{counts.rx_bytes}</code> / <code>{counts.tx_bytes}</code></dd></div>
    <div><dt>Receive / transmit packets</dt><dd><code>{counts.rx_packets}</code> / <code>{counts.tx_packets}</code></dd></div>
  </dl>;
}
