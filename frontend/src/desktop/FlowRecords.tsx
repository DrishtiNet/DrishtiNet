/**
 * [INPUT]: Uses one validated transient or committed window from flowClient.
 * [OUTPUT]: Lists source coverage and protocol counts, filters one window, and supports keyboard inspection of exact records.
 * [POS]: Shares the passive-flow record view between the live session and saved history.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import { useId, useMemo, useState, type KeyboardEvent } from "react";
import { Button } from "../components/Button";
import { compareDecimals, flowKey, gapLabels, type FlowRecord, type FlowWindow, type SavedWindow } from "./flowClient";
import "./network-workspace.css";

const columns = {
  source: "Source", destination: "Destination", protocol: "Protocol", direction: "Direction",
  packets: "Packets", captured_bytes: "Captured-prefix bytes",
};
type Column = keyof typeof columns;
type Sort = { column: Column; descending: boolean };
type RecordRow = ReturnType<typeof recordRow>;
const protocols = ["TCP", "UDP"] as const;
type Protocol = typeof protocols[number];

export function flowTime(ms: number) {
  const time = new Date(ms);
  return Number.isFinite(time.getTime()) ? time.toISOString() : `${ms} ms since Unix epoch`;
}

function Time({ ms }: { ms: number }) {
  const value = flowTime(ms);
  return value.endsWith("Z") ? <time dateTime={value}>{value}</time> : <span>{value}</span>;
}

function endpoint(address: string, port: number) {
  return address.includes(":") ? `[${address}]:${port}` : `${address}:${port}`;
}

function recordRow(record: FlowRecord) {
  const source = endpoint(record.source_address, record.source_port);
  const destination = endpoint(record.destination_address, record.destination_port);
  return { ...record, source, destination, key: flowKey(record) };
}

export function FlowRecords({ window }: { window: FlowWindow | SavedWindow }) {
  const [filter, setFilter] = useState("");
  const [protocol, setProtocol] = useState<Protocol | null>(null);
  const [sort, setSort] = useState<Sort | null>(null);
  const scopeId = useId();
  const saved = "session_id" in window ? window : null;
  const tableName = saved ? "Saved directional flows" : "Latest live flows";
  const counts = useMemo(() => {
    const result: Record<Protocol, number> = { TCP: 0, UDP: 0 };
    for (const flow of window.flows) result[flow.protocol]++;
    return result;
  }, [window.flows]);
  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const visible = window.flows.map(recordRow).filter((row) =>
      (!protocol || row.protocol === protocol)
      && (!needle || [row.source, row.destination, row.protocol, row.direction].some((field) => field.toLowerCase().includes(needle))));
    if (sort) visible.sort((a, b) => {
      const left = a[sort.column];
      const right = b[sort.column];
      const order = sort.column === "packets" || sort.column === "captured_bytes"
        ? compareDecimals(left, right) : left.localeCompare(right);
      return sort.descending ? -order : order;
    });
    return visible;
  }, [filter, protocol, sort, window.flows]);

  function changeSort(column: Column) {
    setSort((previous) => ({
      column,
      descending: previous?.column === column ? !previous.descending : column === "packets" || column === "captured_bytes",
    }));
  }

  return (
    <div className="network-flow-window min-w-0 max-w-full space-y-3">
      <div className="min-w-0 space-y-1 border-y border-hairline py-2 [overflow-wrap:anywhere]">
        <p className="font-medium text-ink-primary">{saved ? "Committed flow window" : "Transient live window"}</p>
        <p>Window start <Time ms={window.start_ms} /> · End <Time ms={window.end_ms} /> (exclusive)</p>
        {saved && <>
          <p>Interface {saved.interface_index} · Session {saved.session_id}</p>
          <p>Source {saved.source} · Capture generation {saved.generation} · Window sequence {saved.seq}</p>
        </>}
        <p>{saved ? "Coverage within the approved capture scope: " : "Coverage "}{window.coverage}.</p>
        {saved && saved.gaps.length > 0 && (
          <ul className="list-disc pl-5" aria-label="Coverage gaps">
            {saved.gaps.map((gap) => <li key={gap}>{gapLabels[gap]}</li>)}
          </ul>
        )}
      </div>
      {window.flows.length === 0 ? (
        <p role="status">{window.coverage === "complete" ? "No in-scope flows observed."
          : window.coverage === "partial" ? "No flow records returned. Coverage was partial."
          : "No flow records returned. Capture coverage was unavailable."}</p>
      ) : <>
        <fieldset className="network-protocol-filter min-w-0 space-y-1">
          <legend className="font-medium text-ink-primary">Protocol records in this window</legend>
          <div className="flex flex-wrap gap-1.5">
            <Button type="button" size="sm" variant="ghost" aria-pressed={protocol === null} onClick={() => setProtocol(null)}>
              All protocols
            </Button>
            {protocols.map((name) => <Button key={name} type="button" size="sm" variant="ghost"
              aria-pressed={protocol === name} onClick={() => setProtocol(name)}>
              {name} <span className="tabular-nums">{counts[name]}</span>
            </Button>)}
          </div>
        </fieldset>
        <div className="flex flex-wrap items-end gap-x-4 gap-y-1.5">
          <label className="flex min-w-0 flex-[1_1_12rem] flex-col gap-1 font-medium text-ink-primary">
            Filter this window
            <input type="search" maxLength={96} value={filter} aria-describedby={scopeId}
              placeholder="Address, port, protocol or direction" onChange={(event) => setFilter(event.target.value)}
              className="min-w-0 rounded-md border border-hairline bg-surface-1 px-2 py-1 focus-visible:outline-accent-400" />
          </label>
          <span role="status" className="tabular-nums">{rows.length} of {window.flows.length} records</span>
        </div>
        <p id={scopeId}>Filters and sorting apply only to {saved ? "the selected saved window." : "this transient window."}</p>
        <RecordTable key={saved ? `${saved.session_id}/${saved.seq}` : `${window.start_ms}/${window.end_ms}`}
          rows={rows} name={tableName} sort={sort} changeSort={changeSort} />
      </>}
    </div>
  );
}

function RecordTable({ rows, name, sort, changeSort }: {
  rows: RecordRow[]; name: string; sort: Sort | null; changeSort: (column: Column) => void;
}) {
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const captionId = useId();
  const detailId = useId();
  const hintId = useId();
  const selected = rows.find((row) => row.key === selectedKey);

  function move(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    let target = index;
    switch (event.key) {
      case "ArrowDown": target = Math.min(index + 1, rows.length - 1); break;
      case "ArrowUp": target = Math.max(index - 1, 0); break;
      case "Home": target = 0; break;
      case "End": target = rows.length - 1; break;
      case "Escape": setSelectedKey(null); return;
      default: return;
    }
    event.preventDefault();
    const buttons = event.currentTarget.closest("tbody")?.querySelectorAll("button");
    buttons?.[target]?.focus();
    setSelectedKey(rows[target].key);
  }

  return <>
    <p id={hintId} className="sr-only">Select a source to inspect the record. Use the up and down arrow keys for adjacent rows, Home and End for the first and last rows, and Escape to close the details.</p>
    <p id={captionId} className="font-medium text-ink-primary">{name}</p>
    <div role="region" aria-label={`${name} table`} tabIndex={0}
      className="max-h-96 min-w-0 max-w-full overflow-auto border border-hairline focus-visible:outline-accent-400">
      <table className="w-full text-left text-body-sm tabular-nums" aria-describedby={hintId} aria-labelledby={captionId}>
        <thead className="sticky top-0 bg-surface-2 text-ink-primary">
          <tr>{(Object.keys(columns) as Column[]).map((column) => {
            const activeSort = sort?.column === column ? sort : null;
            const Icon = activeSort ? (activeSort.descending ? ArrowDown : ArrowUp) : ArrowUpDown;
            return <th key={column} scope="col" aria-sort={activeSort ? (activeSort.descending ? "descending" : "ascending") : undefined}>
              <button type="button" onClick={() => changeSort(column)} aria-label={`Sort by ${columns[column]}`}
                className="inline-flex items-center gap-1 whitespace-nowrap px-2 py-1.5 focus-visible:outline-accent-400">
                {columns[column]} <Icon size={13} aria-hidden="true" />
              </button>
            </th>;
          })}</tr>
        </thead>
        <tbody className="divide-y divide-hairline [&_td]:whitespace-nowrap [&_td]:px-2 [&_td]:py-1">
          {rows.map((row, index) => (
            <tr key={row.key} className={selected?.key === row.key ? "bg-accent-wash" : undefined}>
              <td>
                <button type="button" tabIndex={(selected ? row.key === selected.key : index === 0) ? 0 : -1}
                  aria-label={`Inspect ${row.protocol} ${row.source} to ${row.destination}`}
                  aria-expanded={selected?.key === row.key} aria-controls={selected?.key === row.key ? detailId : undefined}
                  onKeyDown={(event) => move(event, index)} onClick={() => setSelectedKey(selected?.key === row.key ? null : row.key)}
                  className="network-flow-address whitespace-normal break-all text-left font-mono text-small text-ink-primary underline decoration-dotted underline-offset-2 focus-visible:outline-accent-400">
                  {row.source}
                </button>
              </td>
              <td><span className="network-flow-address block whitespace-normal break-all font-mono text-small">{row.destination}</span></td><td>{row.protocol}</td><td>{row.direction}</td>
              <td>{row.packets}</td><td>{row.captured_bytes}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
    {rows.length === 0 && <p>No records match this filter in this window.</p>}
    {selected && <section id={detailId} aria-label="Selected flow record" className="rounded-lg border border-hairline p-3">
      <h4 className="mb-1 font-medium text-ink-primary">Selected flow record</h4>
      <dl className="grid min-w-0 grid-cols-[auto,minmax(0,1fr)] gap-x-3 tabular-nums [&_dd]:[overflow-wrap:anywhere]">
        <dt>Source</dt><dd>{selected.source}</dd>
        <dt>Destination</dt><dd>{selected.destination}</dd>
        <dt>Direction</dt><dd>{selected.direction}</dd>
        <dt>Protocol</dt><dd>{selected.protocol}</dd>
        <dt>Packets</dt><dd>{selected.packets}</dd>
        <dt>Captured-prefix bytes</dt><dd>{selected.captured_bytes}</dd>
        {selected.observed && <>
          <dt>First packet</dt><dd><Time ms={selected.observed.first} /></dd>
          <dt>Last packet</dt><dd><Time ms={selected.observed.last} /></dd>
        </>}
      </dl>
    </section>}
  </>;
}
