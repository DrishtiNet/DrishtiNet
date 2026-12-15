/**
 * [INPUT]: Uses a generation-scoped page loader and decimal interval counters from monitorClient.
 * [OUTPUT]: Plots discrete RX/TX byte deltas for one session and filters the loaded interval table without changing chart coverage.
 * [POS]: Presents committed history independently of live authorization. A generation change retires outstanding page reads.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useId, useState } from "react";
import { Button } from "../components/Button";
import { EmptyState, ErrorState, LoadingBlock, Select } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { MAX_HISTORY_INTERVALS, type CommittedHistoryPage, type CommittedInterval, type readCommittedHistory } from "./monitorClient";

export type MonitorHistoryProps = {
  generation: number;
  fetchPage: typeof readCommittedHistory;
  onLatestInterval?: (interval: CommittedInterval | null) => void;
};

type PageRequest = { cursors: string[] };
type PageResponse = {
  request: PageRequest;
  fetchPage: MonitorHistoryProps["fetchPage"];
  page: CommittedHistoryPage | null;
};

const sessionStatusLabels: Record<CommittedInterval["session_status"], string> = {
  active: "Active",
  paused: "Paused",
  revoked: "Revoked",
  unavailable: "Source unavailable",
  quit: "App closed",
  interrupted: "Interrupted",
};

export function MonitorHistory({ generation, fetchPage, onLatestInterval }: MonitorHistoryProps) {
  return <HistoryPages key={generation} fetchPage={fetchPage} onLatestInterval={onLatestInterval} />;
}

function HistoryPages({ fetchPage, onLatestInterval }: Omit<MonitorHistoryProps, "generation">) {
  const [request, setRequest] = useState<PageRequest>({ cursors: [] });
  const [response, setResponse] = useState<PageResponse | null>(null);
  const [filter, setFilter] = useState("");
  const filterScopeId = useId();
  const { cursors } = request;
  const current = response?.request === request && response.fetchPage === fetchPage ? response : null;
  const page = current?.page;
  const nextCursor = page?.next_cursor ?? null;
  const windows = page?.windows.slice(0, MAX_HISTORY_INTERVALS) ?? [];
  const query = filter.trim().toLowerCase();
  const visible = query ? windows.filter((row) => [
    row.session_id, row.seq, sessionStatusLabels[row.session_status],
  ].some((value) => value.toLowerCase().includes(query))) : windows;
  const latest = windows[0];
  const earliest = windows[windows.length - 1];

  useEffect(() => {
    let active = true;

    async function readPage() {
      const { cursors } = request;
      let page: CommittedHistoryPage | null;
      try {
        page = await fetchPage(MAX_HISTORY_INTERVALS, cursors[cursors.length - 1]);
      } catch {
        page = null;
      }
      if (active) {
        setResponse({ request, fetchPage, page });
        if (page && cursors.length === 0) onLatestInterval?.(page.windows[0] ?? null);
      }
    }

    void readPage();
    return () => { active = false; };
  }, [fetchPage, onLatestInterval, request]);

  return (
    <Panel title="Monitoring history" bodyClassName="space-y-4 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-prose text-body-sm text-ink-secondary">
          A zero means the observed interface counter did not change. Missing intervals have no coverage.
        </p>
        <Button type="button" variant="ghost" size="sm" disabled={current === null}
          onClick={() => setRequest({ cursors: [] })}>
          Refresh history
        </Button>
      </div>
      {current === null && <div role="status"><LoadingBlock label="Loading saved intervals…" /></div>}
      {page === null && (
        <div className="space-y-2">
          <div role="alert"><ErrorState message="Committed intervals could not be loaded for this workspace." /></div>
          <Button type="button" variant="ghost" size="sm" onClick={() => setRequest({ cursors })}>
            Retry
          </Button>
        </div>
      )}
      {page && (earliest && latest ? (
        <>
          <IntervalChart windows={windows} />
          <p className="text-body-sm text-ink-secondary">
            Committed observations on this page <ObservationTime atMs={earliest.observed_at_ms} />
            {earliest.observed_at_ms !== latest.observed_at_ms && <> to <ObservationTime atMs={latest.observed_at_ms} /></>}
          </p>
          <div className="flex min-w-0 flex-wrap items-end gap-2">
            <label className="grid min-w-0 flex-[1_1_12rem] gap-1 text-body-sm text-ink-primary">
              Filter saved intervals
              <input type="search" value={filter} maxLength={64} placeholder="Session ID, sequence or status"
                aria-describedby={filterScopeId}
                onChange={(event) => setFilter(event.target.value.slice(0, 64))}
                className="w-full min-w-0 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 focus-visible:outline-accent-400" />
            </label>
            <span className="text-body-sm tabular-nums text-ink-secondary" role="status">
              {visible.length} of {windows.length} intervals
            </span>
          </div>
          <p id={filterScopeId} className="text-body-sm text-ink-secondary">Filters this page’s table. The chart shows all loaded intervals for its selected session.</p>
          {!visible.length && <p className="text-body-sm text-ink-secondary">No saved intervals on this page match the filter.</p>}
          {visible.length > 0 && (
            <div role="region" aria-label="Saved intervals" tabIndex={0}
              className="max-h-96 overflow-auto border border-hairline focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400">
              <table className="w-full min-w-[52rem] text-left text-body-sm tabular-nums text-ink-secondary">
                <caption className="sr-only">Saved monitoring intervals</caption>
                <thead className="sticky top-0 bg-surface-2 text-ink-primary [&_th]:px-3 [&_th]:py-1.5">
                  <tr>
                    <th scope="col">Observation end (UTC)</th>
                    <th scope="col">Session</th>
                    <th scope="col">Sequence</th>
                    <th scope="col">Received bytes</th>
                    <th scope="col">Sent bytes</th>
                    <th scope="col">Received packets</th>
                    <th scope="col">Sent packets</th>
                    <th scope="col">Session status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline border-t border-hairline [&_td]:px-4 [&_td]:py-2">
                  {visible.map((interval) => (
                    <tr key={`${interval.session_id}:${interval.seq}`}>
                      <th scope="row" className="whitespace-nowrap px-4 py-2 font-medium text-ink-primary">
                        <ObservationTime atMs={interval.observed_at_ms} />
                      </th>
                      <td className="max-w-44 font-mono text-small [overflow-wrap:anywhere]">{interval.session_id}</td>
                      <td>{interval.seq}</td>
                      <td>{interval.rx_bytes}</td>
                      <td>{interval.tx_bytes}</td>
                      <td>{interval.rx_packets}</td>
                      <td>{interval.tx_packets}</td>
                      <td>{sessionStatusLabels[interval.session_status]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      ) : (
        <div role="status">
          <EmptyState title={cursors.length ? "No committed intervals on this page" : "No committed monitoring intervals"}
            hint={cursors.length ? undefined : "This workspace has no saved counter observations."} />
        </div>
      ))}
      <nav aria-label="Monitoring history pages" className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="ghost" size="sm" disabled={cursors.length === 0}
          onClick={() => setRequest({ cursors: cursors.slice(0, -1) })}>
          Previous page
        </Button>
        <span className="text-body-sm text-ink-secondary" aria-live="polite">Page {cursors.length + 1}</span>
        <Button type="button" variant="ghost" size="sm" disabled={nextCursor === null}
          onClick={() => {
            if (nextCursor !== null) setRequest({ cursors: [...cursors, nextCursor] });
          }}>
          Next page
        </Button>
      </nav>
    </Panel>
  );
}

function ObservationTime({ atMs }: { atMs: number }) {
  const iso = new Date(atMs).toISOString();
  return <time dateTime={iso}>{iso}</time>;
}

export function IntervalChart({ windows }: { windows: CommittedInterval[] }) {
  const headingId = useId();
  const [selected, setSelected] = useState(windows[0].session_id);
  const sessions = [...new Set(windows.map((row) => row.session_id))];
  const session = sessions.includes(selected) ? selected : sessions[0];
  const samples = windows.filter((row) => row.session_id === session).reverse();
  const first = samples[0].observed_at_ms;
  const last = samples[samples.length - 1].observed_at_ms;
  const maximum = samples.reduce((max, row) => {
    const rx = BigInt(row.rx_bytes);
    const tx = BigInt(row.tx_bytes);
    return rx > max && rx > tx ? rx : tx > max ? tx : max;
  }, 0n);
  const gaps = samples.flatMap((row, index) => {
    const prior = samples[index - 1];
    return prior && BigInt(row.seq) > BigInt(prior.seq) + 1n ? [`${prior.seq} and ${row.seq}`] : [];
  });

  return (
    <figure aria-labelledby={headingId} className="space-y-3 rounded-lg border border-hairline p-4 text-body-sm text-ink-secondary">
      <figcaption id={headingId} className="font-semibold text-ink-primary">Bytes per recorded interval</figcaption>
      {sessions.length > 1 ? (
        <label className="flex max-w-md flex-col gap-1">
          Chart session
          <Select value={session} onChange={(event) => setSelected(event.target.value)} className="w-full min-w-0 font-mono text-small">
            {sessions.map((id) => <option key={id} value={id}>{id}</option>)}
          </Select>
        </label>
      ) : <p className="break-all">Session <span className="font-mono text-small">{session}</span></p>}
      <p>Each dot shows the byte change for one interval at its end time (UTC). {maximum > 0n
        ? `Both scales run from 0 to ${maximum} bytes.` : "All recorded byte counts shown here are zero."}</p>
      {(["rx_bytes", "tx_bytes"] as const).map((field) => {
        const direction = field === "rx_bytes" ? "Received (RX)" : "Sent (TX)";
        return (
          <div key={field}>
            <p className="font-medium text-ink-primary">{direction}</p>
            <div className="px-2">
              <svg role="img" aria-label={`${direction} bytes by observation end, ${samples.length} recorded intervals`}
                width="100%" height="58" className="overflow-visible">
                <line x1="0" x2="100%" y1="50" y2="50" className="stroke-current text-ink-muted" />
                {samples.map((row) => {
                  const position = last === first ? 50 : (row.observed_at_ms - first) / (last - first) * 100;
                  const height = maximum === 0n ? 0 : Number(row[field]) / Number(maximum) * 44;
                  return (
                    <circle key={row.seq} cx={`${position}%`} cy={50 - height} r="3.5"
                      className={field === "rx_bytes" ? "fill-current text-accent-400" : "fill-current text-ink-primary"}>
                      <title>{`${new Date(row.observed_at_ms).toISOString()} · Sequence ${row.seq} · ${direction} ${row[field]} bytes`}</title>
                    </circle>
                  );
                })}
              </svg>
            </div>
          </div>
        );
      })}
      <div className={first === last ? "text-center" : "flex flex-wrap justify-between gap-x-4 gap-y-1"}>
        <ObservationTime atMs={first} />
        {first !== last && <ObservationTime atMs={last} />}
      </div>
      {gaps.length > 0 && <p>Missing observations between sequences {gaps.join(", ")}. Counts are unknown for those intervals.</p>}
    </figure>
  );
}
