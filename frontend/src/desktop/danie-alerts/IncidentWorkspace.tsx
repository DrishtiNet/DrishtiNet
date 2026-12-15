/**
 * [INPUT]: Uses the current generation, optional native notification target and incident client.
 * [OUTPUT]: Pairs the bounded inbox with a responsive selected-incident inspector and native review.
 * [POS]: Owns investigation selection, notification handoff, focus restoration and committed review receipts.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useLayoutEffect, useRef, useState, type CSSProperties } from "react";
import { ArrowLeft } from "lucide-react";
import { Button } from "../../components/Button";
import { readPeerTwin } from "../danie-device/peerTwinClient";
import { IncidentDetails } from "./IncidentDetails";
import { IncidentInbox } from "./IncidentInbox";
import { IncidentReview, type IncidentReviewReceipt } from "./IncidentReview";
import { listIncidentSnapshot, nativeIncidentReview, readIncidentDetail, readIncidentEvidence, readNotificationPermission,
  type IncidentSummary, type NotificationPermission } from "./incidentClient";

type Props = {
  generation: number; notification?: { incidentId: string }; onOpenEndpoint: (endpointId: string) => void;
};
type Selection = { id: string; summary?: IncidentSummary };

export function IncidentWorkspace(props: Props) {
  return <Investigation key={props.generation} {...props} />;
}

function Investigation({ generation, notification, onOpenEndpoint }: Props) {
  const [selected, setSelected] = useState<Selection | null>(() => notification ? { id: notification.incidentId } : null);
  const [reviewed, setReviewed] = useState<ReadonlyMap<string, IncidentReviewReceipt["status"]>>(new Map());
  const [listWidth, setListWidth] = useState(19);
  const panel = useRef<HTMLDivElement>(null);
  const detail = useRef<HTMLDivElement>(null);
  const returnToIncident = useRef<string | null>(null);
  const selectedId = selected?.id;

  useLayoutEffect(() => {
    if (notification) {
      setSelected((current) => current?.id === notification.incidentId ? current : { id: notification.incidentId });
      detail.current?.focus();
    }
  }, [notification]);

  useLayoutEffect(() => {
    if (selectedId) {
      returnToIncident.current = selectedId;
      detail.current?.focus();
    } else if (returnToIncident.current) {
      const rows = panel.current?.querySelectorAll<HTMLButtonElement>("button[data-incident-id]");
      const row = rows && Array.from(rows).find(({ dataset }) => dataset.incidentId === returnToIncident.current);
      (row || panel.current)?.focus();
      returnToIncident.current = null;
    }
  }, [selectedId]);

  return <div id="incident-status" ref={panel} tabIndex={-1} aria-label="Incident investigation" role="region"
    className="min-w-0 rounded-xl border border-hairline bg-surface-1">
    <div className="grid min-w-0 lg:grid-cols-[minmax(0,var(--incident-inbox-width))_minmax(0,1fr)]"
      style={{ "--incident-inbox-width": `${listWidth}rem` } as CSSProperties}>
      <div className={selected ? "hidden min-w-0 lg:block" : "min-w-0"}>
        <IncidentInbox generation={generation} selectedIncidentId={selectedId ?? null} readPage={listIncidentSnapshot}
          reviewed={reviewed} onSelectIncident={(id, summary) => {
            setSelected({ id, summary });
            if (id === selectedId) detail.current?.focus();
          }} />
      </div>
      {selected ? <div ref={detail} tabIndex={-1} role="group" aria-label="Selected incident"
        className="min-w-0 space-y-4 px-3 py-3 sm:px-5 sm:py-4 lg:border-l lg:border-hairline">
        <Button type="button" variant="ghost" size="sm" onClick={() => setSelected(null)}>
          <ArrowLeft aria-hidden="true" size={14} /> Back to incident list
        </Button>
        <IncidentDetails generation={generation} incidentId={selected.id} opening={selected.summary}
          readDetail={readIncidentDetail} readEvidence={readIncidentEvidence} readTwin={readPeerTwin}
          reviewStatus={reviewed.get(selected.id)} onOpenEndpoint={onOpenEndpoint} />
        <section aria-label="Incident review" className="space-y-2 border-t border-hairline pt-3 text-body-sm">
          <h3 className="font-semibold text-ink-primary">Analyst review</h3>
          <IncidentReview generation={generation} incidentId={selected.id} actions={nativeIncidentReview}
            onCommitted={receipt => setReviewed(rows => new Map(rows).set(receipt.incident_id, receipt.status))} />
        </section>
      </div> : <div className="hidden min-w-0 border-l border-hairline bg-surface-2 p-5 lg:block">
        <p className="text-body-sm text-ink-secondary">Select an incident to inspect its saved evidence.</p>
      </div>}
    </div>
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-hairline px-3 py-2 text-small text-ink-secondary sm:px-4">
      <NotificationSetting />
      <label className="hidden items-center gap-2 lg:flex">
        Inbox width
        <input className="w-24 accent-accent-400" type="range" min={15} max={25} step={1} value={listWidth}
          onChange={(event) => setListWidth(Number(event.currentTarget.value))} />
      </label>
    </div>
  </div>;
}

const permissionLabels: Record<NotificationPermission, string> = {
  granted: "Allowed by macOS",
  denied: "Denied by macOS",
  not_determined: "Permission available",
  unavailable: "Unavailable",
};

function NotificationSetting() {
  const [permission, setPermission] = useState<NotificationPermission>();
  const [pending, setPending] = useState(false);
  useEffect(() => {
    let current = true;
    const refresh = () => { void readNotificationPermission(false).then(value => {
      if (current) setPermission(value);
    }, () => { if (current) setPermission("unavailable"); }); };
    refresh();
    window.addEventListener("focus", refresh);
    return () => { current = false; window.removeEventListener("focus", refresh); };
  }, []);

  async function requestPermission() {
    setPending(true);
    try { setPermission(await readNotificationPermission(true)); }
    catch { setPermission("unavailable"); }
    finally { setPending(false); }
  }

  return <div className="flex flex-wrap items-center gap-2">
    <p role="status">Desktop notifications · {permission ? permissionLabels[permission] : "Checking permission…"}</p>
    {permission === "not_determined" && <Button type="button" size="sm" variant="ghost" disabled={pending}
      onClick={() => void requestPermission()}>Allow desktop notifications</Button>}
  </div>;
}
