/**
 * [INPUT]: Uses a native review offer, the current workspace generation, and fixed advisory IPC.
 * [OUTPUT]: Displays native confirmation outcomes, read-only receipt recovery and paged local decisions.
 * [POS]: Connects advisory decisions to the result of a completed stored-evidence preview.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Button } from "../components/Button";
import { ErrorState, LoadingBlock } from "../components/primitives";

export type AdvisoryReviewOffer = { proposal_id: string; finding_id: string; asset_id: string };
type Decision = "reviewed" | "dismissed";
type ReviewRecord = {
  proposal_id: string;
  decision: Decision;
  finding_id: string;
  target_id: string;
  snapshot_id: string;
  operation_id: "remove_recorded_exposure" | "block_recorded_connection";
  decided_at_ms: number;
};
type ReviewPage = { records: ReviewRecord[]; next_cursor: string | null };
type SaveState =
  | { phase: "idle" | "saving" | "checking" | "cancelled" | "busy" | "stale" | "conflict" | "receipt_missing" }
  | { phase: "saved" | "uncertain"; decision: Decision };

const decisionLabels = { reviewed: "Reviewed", dismissed: "Dismissed" };
const operationLabels = {
  remove_recorded_exposure: "Review recorded exposure",
  block_recorded_connection: "Review connection policy",
};

type AdvisoryDecisionProps = {
  offer: AdvisoryReviewOffer;
  generation: number;
  onSaved: () => void;
};

export function AdvisoryDecisionControls(props: AdvisoryDecisionProps) {
  const key = JSON.stringify([props.generation, props.offer.proposal_id]);
  return <AdvisoryDecisionSession key={key} {...props} />;
}

function AdvisoryDecisionSession({ offer, generation, onSaved }: AdvisoryDecisionProps) {
  const [state, setState] = useState<SaveState>({ phase: "idle" });
  const pending = useRef<symbol | null>(null);

  useLayoutEffect(() => () => { pending.current = null; }, []);

  async function save(decision: Decision) {
    if (pending.current || ["saved", "stale", "conflict", "receipt_missing"].includes(state.phase)) return;
    if (state.phase === "uncertain" && state.decision !== decision) return;
    const receiptOnly = state.phase === "uncertain";
    const token = Symbol();
    pending.current = token;
    setState({ phase: receiptOnly ? "checking" : "saving" });
    try {
      const record = await invoke<ReviewRecord>("desktop_save_advisory_review", {
        generation, request: { proposal_id: offer.proposal_id, decision },
        ...(receiptOnly ? { receiptOnly } : {}),
      });
      if (record.proposal_id !== offer.proposal_id || record.decision !== decision || record.finding_id !== offer.finding_id) {
        throw new Error("invalid_review_receipt");
      }
      if (pending.current === token) {
        setState({ phase: "saved", decision: record.decision });
        onSaved();
      }
    } catch (error) {
      if (pending.current === token) {
        if (error === "stale_review") setState({ phase: receiptOnly ? "receipt_missing" : "stale" });
        else if (error === "stale_generation") setState({ phase: "stale" });
        else if (error === "conflicting_review") setState({ phase: "conflict" });
        else if (error === "review_cancelled" && !receiptOnly) setState({ phase: "cancelled" });
        else if (error === "review_confirmation_busy" && !receiptOnly) setState({ phase: "busy" });
        else setState({ phase: "uncertain", decision });
      }
    } finally {
      if (pending.current === token) pending.current = null;
    }
  }

  const canChoose = ["idle", "saving", "cancelled", "busy"].includes(state.phase);
  const errorMessage = state.phase === "stale"
    ? "The preview or its evidence changed. Run the preview again before reviewing."
    : state.phase === "conflict"
      ? "A different decision is already saved. View the advisory review history."
      : state.phase === "receipt_missing"
        ? "No matching decision receipt is saved. Run the preview again to make a new decision."
        : state.phase === "busy" ? "Another native confirmation is open. Try again after it closes." : null;
  return (
    <section aria-label="Advisory decision" className="space-y-2 border-t border-hairline pt-3">
      <p className="[overflow-wrap:anywhere]">Linked finding {offer.finding_id} on asset {offer.asset_id}.</p>
      {state.phase === "saved" && <p role="status">{decisionLabels[state.decision]}. Decision saved locally.</p>}
      {state.phase === "cancelled" && <p role="status">Decision cancelled.</p>}
      {state.phase === "checking" && <p role="status">Checking the local decision receipt…</p>}
      {canChoose && (
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" disabled={state.phase === "saving"}
            onClick={() => void save("reviewed")}>Mark reviewed</Button>
          <Button type="button" size="sm" variant="ghost" disabled={state.phase === "saving"}
            onClick={() => void save("dismissed")}>Dismiss proposal</Button>
        </div>
      )}
      {state.phase === "uncertain" && (
        <div className="space-y-2">
          <p role="alert">The decision could not be verified. Check its local receipt.</p>
          <Button type="button" size="sm" onClick={() => void save(state.decision)}>
            Check decision receipt
          </Button>
        </div>
      )}
      {errorMessage && <div role="alert"><ErrorState message={errorMessage} /></div>}
    </section>
  );
}

export function AdvisoryReviewHistory({ generation, revision }: { generation: number; revision: number }) {
  const [open, setOpen] = useState(false);
  return (
    <section className="space-y-3 text-body-sm text-ink-secondary">
      <Button type="button" size="sm" variant="ghost" aria-expanded={open}
        onClick={() => setOpen((current) => !current)}>{open ? "Hide advisory review history" : "View advisory review history"}</Button>
      {open && <HistoryPage key={JSON.stringify([generation, revision])} generation={generation} />}
    </section>
  );
}

function HistoryPage({ generation }: { generation: number }) {
  const [request, setRequest] = useState<{ after: string | null }>({ after: null });
  const [state, setState] = useState<ReviewPage | "failed" | null>(null);

  useEffect(() => {
    let current = true;
    invoke<ReviewPage>("desktop_advisory_review_history", { generation, after: request.after }).then(
      (page) => { if (current) setState(page); },
      () => { if (current) setState("failed"); },
    );
    return () => { current = false; };
  }, [generation, request]);

  function load(after: string | null) {
    setState(null);
    setRequest({ after });
  }

  if (state === null) return <div role="status"><LoadingBlock label="Reading advisory review history…" /></div>;
  if (state === "failed") {
    return <div role="alert"><ErrorState message="Advisory review history is unavailable in this workspace." onRetry={() => load(request.after)} /></div>;
  }

  return (
    <div className="space-y-3">
      {state.records.length ? (
        <ul className="divide-y divide-hairline rounded-lg border border-hairline [overflow-wrap:anywhere]">
          {state.records.map((record) => (
            <li key={record.proposal_id} className="space-y-1 p-3">
              <p className="font-medium text-ink-primary">{decisionLabels[record.decision]} · {operationLabels[record.operation_id]}</p>
              <p>Finding {record.finding_id} · Target {record.target_id}</p>
              <p>{new Date(record.decided_at_ms).toLocaleString()} · Snapshot {record.snapshot_id}</p>
            </li>
          ))}
        </ul>
      ) : <p>No advisory review decisions saved.</p>}
      <div className="flex flex-wrap gap-2">
        {request.after && <Button type="button" size="sm" variant="ghost" onClick={() => load(null)}>Newest decisions</Button>}
        {state.next_cursor && <Button type="button" size="sm" variant="ghost" onClick={() => load(state.next_cursor)}>Older decisions</Button>}
      </div>
    </div>
  );
}
