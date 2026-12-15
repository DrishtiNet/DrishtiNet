/**
 * [INPUT]: Receives a ready engine generation and current running monitor epoch. Reads native pause previews and audit outcomes through fixed IPC.
 * [OUTPUT]: Displays the pause preview, requests native confirmation, and shows or checks the scoped audit receipt.
 * [POS]: Extends Monitoring with a separate native-approved pause. Retires unused previews when their scope changes.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { useId, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const rejected = {
  busy: "Finish the open native dialog and try again.",
  cancelled: "Pause cancelled.",
  deadline_expired: "The pause preview expired. Open a new preview to continue.",
  stale_scope: "The monitoring session changed. Open a new preview to continue.",
} as const;
const failed = {
  cancelled: "The pause was cancelled before the transition.",
  deadline_expired: "The pause deadline expired. Check the current monitoring status.",
  stale_scope: "The monitoring session changed before the pause.",
  handler_failed: "The pause failed. Check the current monitoring status.",
  verification_failed: "The pause could not be verified. Check the current monitoring status.",
} as const;
const interrupted = {
  interrupted: "The pause attempt was interrupted. Check the current monitoring status.",
  deadline_expired: "The pause timed out. Check the current monitoring status.",
  worker_exit_unconfirmed: "The monitoring worker’s exit could not be confirmed. Check the current monitoring status.",
  audit_unavailable: "The pause outcome is uncertain. Check the current monitoring status.",
} as const;

type Props = { generation: number; runningEpoch: string | null };
type Preview = { proposalId: string; message: string; epoch: string };
type Outcome = { status: "rejected" | "failed" | "interrupted"; message: string }
  | { status: "verified"; receiptId: string }
  | { status: "audit_unavailable" };
type View = { phase: "idle" } | { phase: "waiting"; message: string }
  | { phase: "preview"; offer: Preview } | { phase: "outcome"; proposalId: string; outcome: Outcome }
  | { phase: "error"; message: string };
type Request = { kind: "preview" | "discard" | "confirm" | "check"; proposalId?: string };
type AuditOperation = "confirm" | "check";
type RetainedAudit = { generation: number; proposalId: string; pending?: { kind: AuditOperation; result: Promise<Outcome> } };

let retainedAudit: RetainedAudit | null = null;

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function identifier(value: unknown): string | null {
  return typeof value === "string" && uuid.test(value) ? value : null;
}

function parseOutcome(response: unknown): Outcome {
  const value = record(response);
  if (value === null) throw new Error("Invalid pause audit outcome");
  const { status, reason } = value;
  const fields = Object.keys(value).length;
  const receiptId = identifier(value.receipt_id);
  if (status === "verified" && fields === 2 && receiptId !== null) return { status, receiptId };
  if (status === "audit_unavailable" && fields === 1) return { status };
  if (fields === 2 && typeof reason === "string" && (status === "rejected" || status === "failed" || status === "interrupted")) {
    const labels: Readonly<Record<string, string>> = { rejected, failed, interrupted }[status];
    if (Object.prototype.hasOwnProperty.call(labels, reason)) return { status, message: labels[reason] };
  }
  throw new Error("Invalid pause audit outcome");
}

function discard(generation: number, proposalId: string): Promise<void> {
  return invoke("monitor_pause_cancel", { generation, proposalId });
}

function waitingForAudit(kind: AuditOperation): View {
  return { phase: "waiting", message: kind === "confirm" ? "Waiting for native pause confirmation and verification…" : "Checking the pause audit receipt…" };
}

async function readAuditOutcome(kind: AuditOperation, generation: number, proposalId: string): Promise<Outcome> {
  const command = kind === "confirm" ? "monitor_pause_confirm" : "monitor_pause_check_audit";
  try {
    return parseOutcome(await invoke<unknown>(command, { generation, proposalId }));
  } catch (error) {
    return kind === "confirm" && error === "monitor_pause_stale"
      ? { status: "rejected", message: rejected.stale_scope } : { status: "audit_unavailable" };
  }
}

function retainAudit(kind: AuditOperation, generation: number, proposalId: string): Promise<Outcome> {
  const result = readAuditOutcome(kind, generation, proposalId);
  const attempt: RetainedAudit = { generation, proposalId, pending: { kind, result } };
  retainedAudit = attempt;
  void result.then((outcome) => {
    if (retainedAudit === attempt) {
      retainedAudit = outcome.status === "audit_unavailable" ? { generation, proposalId } : null;
    }
  });
  return result;
}

function initialView(generation: number): View {
  if (retainedAudit?.generation !== generation) return { phase: "idle" };
  return retainedAudit.pending ? waitingForAudit(retainedAudit.pending.kind)
    : { phase: "outcome", proposalId: retainedAudit.proposalId, outcome: { status: "audit_unavailable" } };
}

export function MonitorPauseAction(props: Props) {
  return <ScopedMonitorPauseAction key={props.generation} {...props} />;
}

function ScopedMonitorPauseAction({ generation, runningEpoch }: Props) {
  const [view, setView] = useState<View>(() => initialView(generation));
  const activeRequest = useRef<Request | null>(null);
  const offer = useRef<Preview | null>(null);
  const epoch = useRef(runningEpoch);
  const description = useId();

  useLayoutEffect(() => {
    epoch.current = runningEpoch;
    const unused = offer.current;
    if (unused !== null && unused.epoch !== runningEpoch) {
      offer.current = null;
      setView({ phase: "idle" });
      void discard(generation, unused.proposalId).catch(() => undefined);
    }
  }, [generation, runningEpoch]);

  useLayoutEffect(() => {
    if (retainedAudit?.generation !== generation) retainedAudit = null;
    const audit = retainedAudit;
    if (audit?.pending) {
      const request: Request = { kind: audit.pending.kind, proposalId: audit.proposalId };
      activeRequest.current = request;
      void audit.pending.result.then((outcome) => finishAudit(request, audit.proposalId, outcome));
    }
    return () => {
      const request = activeRequest.current;
      const proposalId = offer.current?.proposalId ?? (request?.kind === "confirm" ? request.proposalId : undefined);
      activeRequest.current = null;
      offer.current = null;
      if (proposalId !== undefined) void discard(generation, proposalId).catch(() => undefined);
    };
  }, [generation]);

  async function prepare() {
    const approvedEpoch = epoch.current;
    if (activeRequest.current || offer.current || approvedEpoch === null) return;
    const request: Request = { kind: "preview" };
    activeRequest.current = request;
    setView({ phase: "waiting", message: "Preparing the pause preview…" });
    try {
      const value = record(await invoke<unknown>("monitor_pause_preview", {
        request: { generation, action: "pause_own_monitor", revision: 1, parameters: {} },
      }));
      const proposalId = identifier(value?.proposal_id);
      const message = value?.message;
      const validMessage = typeof message === "string" && message.trim().length > 0 && message.length <= 1024;
      if (activeRequest.current !== request || epoch.current !== approvedEpoch || value === null
        || Object.keys(value).length !== 2 || proposalId === null || !validMessage) {
        if (proposalId !== null) void discard(generation, proposalId).catch(() => undefined);
        if (activeRequest.current === request) {
          setView(epoch.current === approvedEpoch ? { phase: "error", message: "The pause preview is unavailable." } : { phase: "idle" });
        }
        return;
      }
      const preview = { proposalId, message, epoch: approvedEpoch };
      offer.current = preview;
      setView({ phase: "preview", offer: preview });
    } catch {
      if (activeRequest.current === request) setView({ phase: "error", message: "The pause preview is unavailable." });
    } finally {
      if (activeRequest.current === request) activeRequest.current = null;
    }
  }

  async function abandon() {
    if (activeRequest.current || offer.current === null) return;
    const { proposalId } = offer.current;
    const request: Request = { kind: "discard" };
    offer.current = null;
    activeRequest.current = request;
    setView({ phase: "waiting", message: "Discarding the pause preview…" });
    try {
      await discard(generation, proposalId);
      if (activeRequest.current === request) setView({ phase: "idle" });
    } catch {
      if (activeRequest.current === request) setView({ phase: "error", message: "The pause preview could not be discarded. It expires after one minute." });
    } finally {
      if (activeRequest.current === request) activeRequest.current = null;
    }
  }

  async function review(kind: AuditOperation, proposalId: string) {
    if (activeRequest.current) return;
    if (kind === "confirm" && (offer.current?.proposalId !== proposalId || offer.current.epoch !== epoch.current)) return;
    const request: Request = { kind, proposalId };
    activeRequest.current = request;
    offer.current = null;
    setView(waitingForAudit(kind));
    finishAudit(request, proposalId, await retainAudit(kind, generation, proposalId));
  }

  function finishAudit(request: Request, proposalId: string, outcome: Outcome) {
    if (activeRequest.current !== request) return;
    activeRequest.current = null;
    setView({ phase: "outcome", proposalId, outcome });
  }

  if (runningEpoch === null && view.phase === "idle") return null;
  const awaitingAudit = view.phase === "outcome" && view.outcome.status === "audit_unavailable";

  return (
    <section aria-label="Audited monitor pause" className="space-y-2 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      {runningEpoch !== null && (view.phase === "idle" || view.phase === "error" || (view.phase === "outcome" && !awaitingAudit)) &&
        <Button type="button" variant="ghost" size="sm" onClick={() => void prepare()}>Preview audited pause</Button>}
      {view.phase === "waiting" && <p role="status">{view.message}</p>}
      {view.phase === "error" && <p role="alert">{view.message}</p>}
      {view.phase === "preview" && <>
        <p id={description} className="[overflow-wrap:anywhere]" role="status">{view.offer.message}</p>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" aria-describedby={description}
            onClick={() => void review("confirm", view.offer.proposalId)}>Continue to native confirmation</Button>
          <Button type="button" variant="ghost" size="sm" onClick={() => void abandon()}>Discard preview</Button>
        </div>
      </>}
      {view.phase === "outcome" && (view.outcome.status === "verified"
        ? <p role="status" className="[overflow-wrap:anywhere]">The audit verified the approved pause. Receipt {view.outcome.receiptId}.</p>
        : view.outcome.status === "audit_unavailable" ? <>
          <p role="alert">The pause audit could not be verified. Check the saved receipt.</p>
          <Button type="button" variant="ghost" size="sm"
            onClick={() => void review("check", view.proposalId)}>Check pause audit receipt</Button>
        </> : <p role={view.outcome.status === "rejected" ? "status" : "alert"}>{view.outcome.message}</p>)}
    </section>
  );
}
