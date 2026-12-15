/**
 * [INPUT]: The current generation, optional workspace ID, and a bounded native incident reader.
 * [OUTPUT]: Displays, searches and filters bounded pages of saved incidents in producer order.
 * [POS]: The shell owns navigation. A scope change retires the pending read and its selection.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useId, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";

import type { IncidentPage, IncidentSnapshot, IncidentSummary } from "./incidentClient";
import type { IncidentReviewReceipt } from "./IncidentReview";
export type { IncidentPage, IncidentSummary } from "./incidentClient";

const reasonLabels: Record<IncidentSummary["reason"], string> = {
  lab_k_of_n: "Laboratory persistence threshold",
  repeated_candidate: "Repeated anomaly candidate",
  gap: "Observation gap",
  insufficient_evidence: "Insufficient evidence",
};

const kindLabels: Record<IncidentSummary["kind"], string> = {
  security_anomaly: "Security anomaly",
  coverage_warning: "Coverage warning",
};
const statusLabels: Record<IncidentSummary["status"], string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  dismissed: "Dismissed",
  legitimate: "Legitimate",
  resolved: "Resolved",
};

export type IncidentPageReader = (generation: number, limit: number, cursor?: NonNullable<IncidentSnapshot["next"]>) => Promise<IncidentPage | IncidentSnapshot>;

export type IncidentInboxProps = {
  workspaceId?: string;
  generation: number;
  readPage: IncidentPageReader;
  onSelectIncident: (incidentId: string, summary: IncidentSummary) => void;
  selectedIncidentId?: string | null;
  reviewed?: ReadonlyMap<string, IncidentReviewReceipt["status"]>;
};

const PAGE_SIZE = 50;
type InboxState = { phase: "loading" | "unavailable" | "stale" } | { phase: "ready"; page: IncidentPage | IncidentSnapshot };

function isSnapshot(page: IncidentPage | IncidentSnapshot): page is IncidentSnapshot {
  return "next" in page;
}

export function IncidentInbox(props: IncidentInboxProps) {
  return <WorkspaceInbox key={JSON.stringify([props.workspaceId, props.generation])} {...props} />;
}

function WorkspaceInbox({ generation, readPage, onSelectIncident, selectedIncidentId, reviewed }: IncidentInboxProps) {
  const heading = useId();
  const [state, setState] = useState<InboxState>({ phase: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [continuation, setContinuation] = useState<"idle" | "loading" | "unavailable">("idle");
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<IncidentSummary["kind"] | "all">("all");
  const [status, setStatus] = useState<IncidentSummary["status"] | "all">("all");
  const [shownPage, setShownPage] = useState(0);
  const request = useRef<symbol | null>(null);
  const list = useRef<HTMLOListElement>(null);

  useEffect(() => {
    let current = true;
    setContinuation("idle");
    setShownPage(0);
    async function read() {
      setState({ phase: "loading" });
      try {
        const page = await readPage(generation, PAGE_SIZE);
        if (!current) return;
        if (page.runtime_generation !== generation) {
          setState({ phase: "stale" });
        } else if (page.incidents.length > PAGE_SIZE) {
          setState({ phase: "unavailable" });
        } else {
          setState({ phase: "ready", page });
        }
      } catch {
        if (current) setState({ phase: "unavailable" });
      }
    }
    void read();
    return () => { current = false; request.current = null; };
  }, [generation, readPage, attempt]);

  const page = state.phase === "ready" ? state.page : null;
  const snapshot = page && isSnapshot(page) ? page : null;
  const activeIncident = selectedIncidentId === undefined ? selected : selectedIncidentId;
  const term = query.trim().toLocaleLowerCase();
  const filtering = Boolean(term || kind !== "all" || status !== "all");
  const currentStatus = (row: IncidentSummary) => reviewed?.get(row.incident_id) ?? row.status;
  const matching = page?.incidents.filter((row) => {
    const rowStatus = currentStatus(row);
    return (kind === "all" || row.kind === kind) && (status === "all" || rowStatus === status)
      && (!term || [row.incident_id, row.device_id, kindLabels[row.kind], reasonLabels[row.reason], statusLabels[rowStatus]]
        .some((value) => value.toLocaleLowerCase().includes(term)));
  }) ?? [];
  const lastPage = Math.max(0, Math.ceil(matching.length / PAGE_SIZE) - 1);
  const visiblePage = Math.min(shownPage, lastPage);
  const visible = matching.slice(visiblePage * PAGE_SIZE, (visiblePage + 1) * PAGE_SIZE);

  async function readMore() {
    if (!snapshot?.next || request.current) return;
    const token = Symbol();
    request.current = token;
    setContinuation("loading");
    try {
      const next = await readPage(generation, PAGE_SIZE, snapshot.next);
      if (request.current !== token) return;
      if (!isSnapshot(next) || next.count !== snapshot.count || next.runtime_generation !== generation) throw new Error("invalid_snapshot");
      const incidents = [...snapshot.incidents, ...next.incidents];
      if (incidents.length > next.count || (next.next === null && incidents.length !== next.count)) throw new Error("incomplete_snapshot");
      setState({ phase: "ready", page: { ...next, incidents } });
      setContinuation("idle");
    } catch {
      if (request.current === token) setContinuation("unavailable");
    } finally {
      if (request.current === token) request.current = null;
    }
  }
  return (
    <section aria-labelledby={heading} className="min-w-0 max-w-full text-body-sm text-ink-secondary">
      <div className="space-y-2 border-b border-hairline px-3 py-3 sm:px-4">
        <h2 id={heading} className="font-semibold text-ink-primary">Incident inbox</h2>
        {page && page.incidents.length > 0 && <div className="grid grid-cols-2 gap-2">
          <label className="col-span-2 grid min-w-0 gap-1 text-small">
            Search loaded incidents
            <input type="search" value={query} maxLength={160} placeholder="Incident, device or reason"
              className="min-w-0 rounded-md border border-hairline bg-bg-inset px-2.5 py-1.5 text-body-sm text-ink-primary"
              onChange={(event) => { setQuery(event.target.value); setShownPage(0); }} />
          </label>
          <label className="grid min-w-0 gap-1 text-small">
            Incident type
            <Select value={kind} className="w-full min-w-0 text-small text-ink-primary"
              onChange={(event) => { setKind(event.target.value as typeof kind); setShownPage(0); }}>
              <option value="all">All types</option>
              {Object.entries(kindLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </label>
          <label className="grid min-w-0 gap-1 text-small">
            Review status
            <Select value={status} className="w-full min-w-0 text-small text-ink-primary"
              onChange={(event) => { setStatus(event.target.value as typeof status); setShownPage(0); }}>
              <option value="all">All states</option>
              {Object.entries(statusLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </label>
        </div>}
        {page && page.incidents.length > 0 && (filtering || snapshot || page.has_more) && <p role="status" className="text-small tabular-nums">
          {filtering ? `${matching.length} ${matching.length === 1 ? "match" : "matches"} in ${page.incidents.length} loaded incidents.` : snapshot
            ? `Loaded ${snapshot.incidents.length} of ${snapshot.count} saved incidents.`
            : `Showing the first ${page.incidents.length} saved incidents.`}
        </p>}
      </div>
      <div className="space-y-2 pt-1">
        {state.phase === "loading" && <p role="status" className="px-4 py-3">Loading incidents…</p>}
        {(state.phase === "unavailable" || state.phase === "stale") && (
          <div className="space-y-2 px-4 py-3">
            <p role="alert">{state.phase === "stale"
              ? "This incident read belongs to a different workspace generation."
              : "The incident inbox is unavailable."}</p>
            <Button type="button" size="sm" variant="ghost"
              onClick={() => setAttempt(value => value + 1)}>Retry incident read</Button>
          </div>
        )}
        {page && page.incidents.length === 0 && <p role="status" className="px-4 py-3">No saved incidents in this workspace.</p>}
        {page && page.incidents.length > 0 && matching.length === 0 && <p role="status" className="px-4 py-3">
          No loaded incidents match these filters.
        </p>}
        {visible.length > 0 && (
          <ol ref={list} aria-label="Saved incidents" className="divide-y divide-hairline">
            {visible.map((row, index) => (
              <li key={row.incident_id}>
                <button type="button" aria-current={activeIncident === row.incident_id ? "true" : undefined}
                  data-incident-id={row.incident_id}
                  className="grid w-full min-w-0 gap-1 px-3 py-2.5 text-left [overflow-wrap:anywhere] hover:bg-surface-2 focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-accent-400 aria-current:bg-accent-wash sm:px-4"
                  onKeyDown={event => {
                    const targets: Readonly<Record<string, number | undefined>> = {
                      ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: visible.length - 1,
                    };
                    const to = targets[event.key];
                    if (typeof to !== "number") return;
                    event.preventDefault();
                    list.current?.children[to]?.querySelector("button")?.focus();
                  }}
                  onClick={() => { setSelected(row.incident_id); onSelectIncident(row.incident_id, row); }}>
                  <span className="flex min-w-0 flex-wrap items-baseline justify-between gap-x-2">
                    <span className="font-semibold text-ink-primary">{kindLabels[row.kind]}</span>
                    <span className="capitalize text-small text-ink-secondary">{currentStatus(row)}</span>
                  </span>
                  <span className="text-small">{reasonLabels[row.reason]}</span>
                  <span className="text-small tabular-nums">Opened <time dateTime={new Date(row.opened_at_ms).toISOString()}>
                    {new Date(row.opened_at_ms).toLocaleString()}
                  </time></span>
                  <span className="truncate font-mono text-small" title={row.incident_id}>Incident {row.incident_id}</span>
                  <span className="truncate font-mono text-small" title={row.device_id}>Device {row.device_id}</span>
                </button>
              </li>
            ))}
          </ol>
        )}
        {(lastPage > 0 || snapshot?.next || continuation === "unavailable") && <div className="flex flex-wrap items-center gap-2 border-t border-hairline px-3 py-2 sm:px-4">
          {lastPage > 0 && <>
            <Button type="button" size="sm" variant="ghost" disabled={visiblePage === 0}
              onClick={() => setShownPage(visiblePage - 1)}>Previous page</Button>
            <span className="text-small tabular-nums">Page {visiblePage + 1} of {lastPage + 1} loaded</span>
            <Button type="button" size="sm" variant="ghost" disabled={visiblePage === lastPage}
              onClick={() => setShownPage(visiblePage + 1)}>Next page</Button>
          </>}
          {snapshot?.next && <Button type="button" size="sm" variant="ghost" disabled={continuation === "loading"}
            onClick={() => void readMore()}>{continuation === "loading" ? "Loading more incidents…" : "Load more incidents"}</Button>}
          {continuation === "unavailable" && <p role="alert">Could not read the next incident page.</p>}
        </div>}
      </div>
    </section>
  );
}
