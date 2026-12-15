/**
 * [INPUT]: The selected incident, runtime generation, and authorized review and detail readers.
 * [OUTPUT]: IncidentReview reports a matching committed feedback receipt to its caller.
 * [POS]: Binds operator feedback to the selected inbox incident and reconciles uncertain writes.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";

const decisions = {
  acknowledge: { label: "Acknowledge incident", status: "acknowledged" },
  dismiss: { label: "Dismiss incident", status: "dismissed" },
  legitimate: { label: "Mark activity legitimate", status: "legitimate" },
  resolve: { label: "Mark incident resolved", status: "resolved" },
} as const;

export type IncidentReviewAction = keyof typeof decisions;
type ReviewedStatus = (typeof decisions)[IncidentReviewAction]["status"];
type IncidentStatus = "open" | ReviewedStatus;
const outboxStates = ["pending", "attempted", "delivered", "denied", "unavailable", "suppressed", "unknown"] as const;

export type IncidentReviewReceipt = {
  incident_id: string;
  status: ReviewedStatus;
  feedback_id: string;
  applied_to_model: false;
  notification_state?: (typeof outboxStates)[number] | null;
};

export type IncidentReviewResult =
  | { kind: "committed"; receipt: IncidentReviewReceipt }
  | { kind: "cancelled" | "rejected" | "uncertain" };

export type IncidentReviewActions = {
  submit: (generation: number, incidentId: string, action: IncidentReviewAction) => Promise<IncidentReviewResult>;
  read: (generation: number, incidentId: string) => Promise<{ incident_id: string; status: IncidentStatus }>;
};

export type IncidentReviewProps = {
  generation: number;
  incidentId: string;
  actions?: IncidentReviewActions;
  onCommitted?: (receipt: IncidentReviewReceipt) => void;
};

type ReviewState =
  | { phase: "idle" | "cancelled" | "rejected" | "reading" }
  | { phase: "pending"; action: IncidentReviewAction }
  | { phase: "uncertain"; readFailed?: boolean }
  | { phase: "refreshed"; status: IncidentStatus }
  | { phase: "committed"; receipt: IncidentReviewReceipt };

function matchesReceipt(receipt: IncidentReviewReceipt | null, incidentId: string, action: IncidentReviewAction) {
  return receipt?.incident_id === incidentId
    && receipt.status === decisions[action].status
    && typeof receipt.feedback_id === "string"
    && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(receipt.feedback_id)
    && receipt.applied_to_model === false
    && (receipt.notification_state == null || outboxStates.includes(receipt.notification_state));
}

export function IncidentReview({ generation, incidentId, actions, onCommitted }: IncidentReviewProps) {
  if (!actions?.submit || !actions.read || !incidentId) {
    return <p className="text-body-sm text-ink-secondary">Incident review is unavailable.</p>;
  }
  return <ReviewForm key={`${generation}/${incidentId}`} {...{ generation, incidentId, actions, onCommitted }} />;
}

function ReviewForm({ generation, incidentId, actions, onCommitted }: IncidentReviewProps & { actions: IncidentReviewActions }) {
  const [choice, setChoice] = useState<IncidentReviewAction | "">("");
  const [state, setState] = useState<ReviewState>({ phase: "idle" });
  const pending = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { pending.current = null; }, []);

  const needsRead = state.phase === "uncertain" || state.phase === "reading";
  const locked = needsRead || state.phase === "pending";

  async function submit() {
    if (!choice || locked || pending.current) return;
    const token = Symbol();
    pending.current = token;
    setState({ phase: "pending", action: choice });
    let result: IncidentReviewResult;
    try {
      result = await actions.submit(generation, incidentId, choice);
    } catch {
      result = { kind: "uncertain" };
    }
    if (pending.current !== token) return;
    pending.current = null;
    setChoice("");
    if (result?.kind === "committed" && matchesReceipt(result.receipt, incidentId, choice)) {
      setState({ phase: "committed", receipt: result.receipt });
      onCommitted?.(result.receipt);
    } else if (result?.kind === "cancelled" || result?.kind === "rejected") {
      setState({ phase: result.kind });
    } else {
      setState({ phase: "uncertain" });
    }
  }

  async function readPersisted() {
    if (state.phase !== "uncertain" || pending.current) return;
    const token = Symbol();
    pending.current = token;
    setState({ phase: "reading" });
    try {
      const detail = await actions.read(generation, incidentId);
      if (pending.current !== token) return;
      if (detail?.incident_id === incidentId && (detail.status === "open"
        || Object.values(decisions).some(({ status }) => status === detail.status))) {
        setState({ phase: "refreshed", status: detail.status });
      } else {
        setState({ phase: "uncertain", readFailed: true });
      }
    } catch {
      if (pending.current === token) setState({ phase: "uncertain", readFailed: true });
    } finally {
      if (pending.current === token) pending.current = null;
    }
  }

  return (
    <section aria-label="Incident review" className="space-y-3 text-body-sm text-ink-secondary">
      <label className="flex flex-wrap items-center gap-2">
        Review decision
        <select value={choice} disabled={locked} className="rounded border border-hairline bg-surface px-2 py-1 text-ink-primary"
          onChange={(event) => setChoice(event.target.value as IncidentReviewAction | "")}>
          <option value="">Choose a decision</option>
          {Object.entries(decisions).map(([action, { label }]) => <option value={action} key={action}>{label}</option>)}
        </select>
      </label>
      {choice && !locked && (
        <>
          <p className="[overflow-wrap:anywhere]">Record incident {incidentId} as <strong>{decisions[choice].status}</strong> in the inbox.</p>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" onClick={() => void submit()}>Record review</Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => {
              setChoice("");
              setState({ phase: "cancelled" });
            }}>Cancel</Button>
          </div>
        </>
      )}
      <div role="status" className="[overflow-wrap:anywhere]">
        {state.phase === "pending" && `Recording incident ${incidentId} as ${decisions[state.action].status}…`}
        {state.phase === "cancelled" && "Review cancelled."}
        {state.phase === "rejected" && "The review was rejected."}
        {state.phase === "committed" && `Recorded as ${state.receipt.status}. Feedback ID ${state.receipt.feedback_id}.`}
        {state.phase === "reading" && "Reading the saved incident…"}
        {state.phase === "uncertain" && (state.readFailed
          ? "Could not verify the saved incident. Read it again before recording another review."
          : "The review may have been saved. Read the saved incident before recording another review.")}
        {state.phase === "refreshed" && `Saved inbox status is ${state.status}.`}
      </div>
      {needsRead && <Button type="button" size="sm" variant="ghost" disabled={state.phase === "reading"}
        onClick={() => void readPersisted()}>Read saved incident</Button>}
    </section>
  );
}
