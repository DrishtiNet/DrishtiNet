/**
 * [INPUT]: Uses the workspace generation, capture preview IPC, and desktop presentation primitives.
 * [OUTPUT]: Shows preview budgets, native selection and cancellation, aggregate summary saving, and filtered transient records.
 * [POS]: Starts native file selection on demand and displays packet or flow CSV metadata.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button } from "../components/Button";
import { ErrorState, LoadingBlock } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { formatBytes } from "../lib/format";
import "./network-workspace.css";
import {
  cancelCapturePreview,
  capturePreviewErrorMessage,
  previewCapture,
  readCaptureHistory,
  readCapturePreviewStatus,
  saveCaptureSummary,
  type CaptureFlowEndpoint,
  type CaptureFlowMetadata,
  type CaptureHistoryPage,
  type CaptureHistoryRecord,
  type CapturePreviewStatus,
  type CapturePreviewSummary,
  type FlowCsvSummary,
} from "./capturePreviewClient";

const STATUS_POLL_MS = 250;

type PreviewState =
  | { status: "idle" | "active" | "cancelled" }
  | { status: "failed"; message: string }
  | { status: "flow_csv"; summary: FlowCsvSummary }
  | { status: "completed"; summary: CapturePreviewSummary; previewId?: string; flows?: CaptureFlowMetadata };

export function CapturePreviewPanel({ generation }: { generation: number }) {
  return (
    <Panel title="Offline capture review" bodyClassName="space-y-4 p-5">
      <CapturePreviewSession key={generation} generation={generation} />
    </Panel>
  );
}

function CapturePreviewSession({ generation }: { generation: number }) {
  const [state, setState] = useState<PreviewState>({ status: "idle" });
  const [progress, setProgress] = useState<CapturePreviewStatus | null>(null);
  const [progressUnavailable, setProgressUnavailable] = useState(false);
  const [cancelState, setCancelState] = useState<"idle" | "pending" | "failed">("idle");
  const [showHistory, setShowHistory] = useState(false);
  const [historyRevision, setHistoryRevision] = useState(0);
  const [save, setSave] = useState<{ phase: "idle" | "saving" | "saved" | "error"; message?: string }>({ phase: "idle" });
  const saveToken = useRef<symbol | null>(null);
  const activeRun = useRef<{ cancelling: boolean } | null>(null);
  const busy = state.status === "active";

  useEffect(() => () => { activeRun.current = null; saveToken.current = null; }, []);

  useEffect(() => {
    if (!busy) return;
    const run = activeRun.current;
    if (!run) return;

    let timer: number | undefined;
    let stopped = false;
    const isCurrent = () => !stopped && activeRun.current === run;

    async function poll() {
      if (!isCurrent()) return;
      try {
        const status = await readCapturePreviewStatus();
        if (isCurrent()) {
          setProgress(status);
          setProgressUnavailable(false);
        }
      } catch {
        if (isCurrent()) setProgressUnavailable(true);
      }
      if (isCurrent()) timer = window.setTimeout(() => void poll(), STATUS_POLL_MS);
    }

    void poll();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [busy]);

  async function chooseCapture() {
    if (activeRun.current || saveToken.current) return;
    setSave({ phase: "idle" });
    const run = { cancelling: false };
    activeRun.current = run;
    setProgress(null);
    setProgressUnavailable(false);
    setCancelState("idle");
    setState({ status: "active" });

    let next: PreviewState;
    try {
      const result = await previewCapture(generation);
      switch (result.outcome) {
        case "completed":
          next = { status: "completed", summary: result.summary, previewId: result.preview_id, flows: result.flow_metadata };
          break;
        case "flow_csv":
          next = { status: "flow_csv", summary: result.summary };
          break;
        case "cancelled":
          next = { status: "cancelled" };
          break;
      }
    } catch (error) {
      next = { status: "failed", message: capturePreviewErrorMessage(error) };
    }

    if (activeRun.current === run) {
      activeRun.current = null;
      setState(next);
    }
  }

  async function saveSummary(previewId: string) {
    if (saveToken.current || activeRun.current) return;
    const token = Symbol();
    saveToken.current = token;
    setSave({ phase: "saving" });
    try {
      await saveCaptureSummary(generation, previewId);
      if (saveToken.current === token) {
        setSave({ phase: "saved" });
        setHistoryRevision((current) => current + 1);
      }
    } catch (error) {
      if (saveToken.current === token) setSave({ phase: "error", message: capturePreviewErrorMessage(error) });
    } finally {
      if (saveToken.current === token) saveToken.current = null;
    }
  }

  const requestId = progress?.phase === "idle" ? null : progress?.request_id ?? null;

  async function cancelPreview() {
    const run = activeRun.current;
    if (!run || run.cancelling || requestId === null) return;

    run.cancelling = true;
    setCancelState("pending");
    try {
      await cancelCapturePreview(requestId);
    } catch {
      if (activeRun.current === run) {
        run.cancelling = false;
        setCancelState("failed");
      }
    }
  }

  const previewId = state.status === "completed" ? state.previewId : undefined;
  const loadingLabel = cancelState === "pending" ? "Cancelling preview…"
    : progress?.phase === "reading" ? "Reading capture…" : "Waiting for file choice…";

  return (
    <>
      <p className="text-body-sm text-ink-secondary">Review metadata from an Ethernet PCAP, PCAPNG or flow CSV offline.</p>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant={state.status === "completed" && previewId && save.phase !== "saved" ? "ghost" : "primary"}
          disabled={busy || save.phase === "saving"} onClick={() => void chooseCapture()}>
          Choose capture file
        </Button>
        {busy && (
          <Button type="button" size="sm" variant="ghost" disabled={requestId === null || cancelState === "pending"}
            onClick={() => void cancelPreview()}>
            Cancel preview
          </Button>
        )}
        <Button type="button" size="sm" variant="ghost" className="sm:ml-auto" aria-expanded={showHistory}
          onClick={() => setShowHistory((current) => !current)}>{showHistory ? "Hide capture history" : "View capture history"}</Button>
      </div>

      {state.status === "idle" && <dl className="network-capture-limits text-body-sm text-ink-secondary" aria-label="Capture preview limits">
        <div><dt>File size</dt><dd>32 MiB</dd></div>
        <div><dt>PCAP or PCAPNG</dt><dd>250,000 packets</dd></div>
        <div><dt>Flow CSV</dt><dd>5,120 rows</dd></div>
      </dl>}
      {busy && (
        <div className="space-y-2">
          <div role="status"><LoadingBlock label={loadingLabel} /></div>
          {cancelState === "pending" && progress?.phase === "choosing" && (
            <p className="text-body-sm text-ink-secondary">Dismiss the file picker to finish cancelling.</p>
          )}
          {progress?.phase === "reading" && <CaptureReadProgress progress={progress} />}
          {progressUnavailable && <p className="text-body-sm text-ink-secondary">File progress is unavailable.</p>}
          {cancelState === "failed" && <div role="alert"><ErrorState message="Cancellation could not be confirmed." /></div>}
        </div>
      )}
      {state.status === "idle" && <p className="text-body-sm text-ink-secondary">No capture selected.</p>}
      {state.status === "cancelled" && <p role="status" className="text-body-sm text-ink-secondary">Preview cancelled.</p>}
      {state.status === "failed" && <div role="alert"><ErrorState message={state.message} /></div>}
      {state.status === "flow_csv" && <FlowCsvDetails summary={state.summary} />}
      {state.status === "completed" && (
        <>
          <CaptureSummary summary={state.summary} />
          {previewId && save.phase !== "saved" && (
            <div className="space-y-2">
              <p className="text-body-sm text-ink-secondary">Save aggregate counts and timestamps to workspace history.</p>
              <Button type="button" size="sm" loading={save.phase === "saving"} disabled={save.phase === "saving"}
                onClick={() => void saveSummary(previewId)}>Save summary</Button>
            </div>
          )}
          {save.phase === "saving" && <p role="status">Saving the capture summary…</p>}
          {save.phase === "saved" && <p role="status">Capture summary saved locally.</p>}
          {save.phase === "error" && <div role="alert"><ErrorState message={save.message ?? "Capture summary could not be saved."} /></div>}
          {state.flows && <CaptureFlowDetails metadata={state.flows} />}
        </>
      )}
      {showHistory && <CaptureHistory key={historyRevision} generation={generation} />}
    </>
  );
}

function FlowCsvDetails({ summary }: { summary: FlowCsvSummary }) {
  return (
    <section className="space-y-3 text-body-sm text-ink-secondary">
      <h3 className="font-medium text-ink-primary">Flow CSV summary</h3>
      <p><span className="font-medium text-ink-primary tabular-nums">{summary.row_count.toLocaleString()}</span> flow rows</p>
      <div>
        <h4 className="font-medium text-ink-primary">Rows by protocol</h4>
        {summary.protocols.length === 0 && <p>No protocol counts available.</p>}
        <dl className="grid max-w-md divide-y divide-hairline border-y border-hairline tabular-nums">
          {summary.protocols.map(({ name, flow_count }) => (
            <div key={name} className="flex justify-between gap-3 py-1.5">
              <dt>{name}</dt>
              <dd className="font-medium text-ink-primary tabular-nums">{flow_count.toLocaleString()}</dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}

function CaptureReadProgress({ progress }: { progress: CapturePreviewStatus }) {
  const total = progress.total_bytes;
  const determinate = total !== null && total > 0;
  return (
    <div className="space-y-1 text-body-sm text-ink-secondary">
      <progress className="w-full accent-accent-600" aria-label="Capture read progress"
        value={determinate ? progress.bytes_read : undefined} max={determinate ? total : undefined} />
      <p className="tabular-nums">
        {formatBytes(progress.bytes_read)} read{total !== null ? ` of ${formatBytes(total)}` : ""}
      </p>
    </div>
  );
}

function captureTimestamp(timestamp: number | null) {
  if (timestamp === null) return "No timestamp recorded";
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "Timestamp unavailable";
  return <time dateTime={date.toISOString()}>{date.toLocaleString()}</time>;
}

function CaptureSummary({ summary }: { summary: CapturePreviewSummary }) {
  const rows: [string, ReactNode][] = [
    ["Source", "Imported PCAP"],
    ["Format", summary.format === "pcapng" ? "PCAPNG" : "Classic PCAP"],
    ["Packets", summary.packet_count.toLocaleString()],
    ["Captured bytes", summary.captured_bytes.toLocaleString()],
    ["Original bytes", summary.original_bytes.toLocaleString()],
    ["Truncated packets", summary.truncated_packets.toLocaleString()],
    ["First packet timestamp", captureTimestamp(summary.first_timestamp_ms)],
    ["Last packet timestamp", captureTimestamp(summary.last_timestamp_ms)],
  ];

  return (
    <section className="space-y-3 text-body-sm text-ink-secondary">
      <h3 className="font-medium text-ink-primary">Capture summary</h3>
      <p>Coverage is limited to packets recorded in this file. Protocol counts use the available packet headers.</p>
      {summary.truncated_packets > 0 && <p>Truncated packets contain fewer captured bytes than their original length.</p>}
      {summary.packet_count === 0 && <p>This capture contains no packet records.</p>}
      <dl className="grid gap-3 border-y border-hairline py-3 [grid-template-columns:repeat(auto-fit,minmax(min(100%,12rem),1fr))]">
        {rows.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd className="font-medium text-ink-primary tabular-nums">{value}</dd>
          </div>
        ))}
      </dl>
      <div className="space-y-1">
        <h4 className="font-medium text-ink-primary">Protocol counts</h4>
        {summary.protocols.length === 0 ? <p>No protocol counts available.</p> : (
          <dl className="grid max-w-md divide-y divide-hairline border-y border-hairline tabular-nums">
            {summary.protocols.map(({ name, packet_count }) => (
              <div key={name} className="flex justify-between gap-3 py-1.5">
                <dt className="[overflow-wrap:anywhere]">{name}</dt>
                <dd className="font-medium text-ink-primary tabular-nums">{packet_count.toLocaleString()}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>
    </section>
  );
}

function formatEndpoint({ address, port }: CaptureFlowEndpoint) {
  return `${address.includes(":") ? `[${address}]` : address}:${port}`;
}

function CaptureFlowDetails({ metadata }: { metadata: CaptureFlowMetadata }) {
  const [filter, setFilter] = useState("");
  const query = filter.trim().toLowerCase();
  const flows = metadata.flows.filter((flow) => !query || [
    formatEndpoint(flow.source), formatEndpoint(flow.destination), flow.protocol,
  ].some((value) => value.toLowerCase().includes(query)));
  if (metadata.flows.length === 0) {
    return <p className="text-body-sm text-ink-secondary">No TCP or UDP flows with usable transport headers were found.</p>;
  }
  return (
    <details className="space-y-3 text-body-sm text-ink-secondary">
      <summary className="cursor-pointer font-medium text-ink-primary">Captured flows ({metadata.flows.length})</summary>
      <p>Flows follow recorded TCP or UDP packet direction. Addresses and ports stay in this preview.</p>
      {metadata.flows_omitted && <p role="status">The preview reached its 256-flow limit. Additional flows were omitted.</p>}
      <div className="flex min-w-0 flex-wrap items-end gap-2">
        <label className="grid min-w-0 flex-[1_1_12rem] gap-1 font-medium text-ink-primary">
          Filter captured flows
          <input type="search" maxLength={96} placeholder="Address, port or protocol" value={filter}
            onChange={(event) => setFilter(event.target.value.slice(0, 96))}
            className="w-full min-w-0 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 focus-visible:outline-accent-400" />
        </label>
        <span role="status" className="tabular-nums">{flows.length} of {metadata.flows.length} preview records</span>
      </div>
      {flows.length ? <div role="region" aria-label="Capture flow records" tabIndex={0}
        className="max-h-96 overflow-auto border border-hairline focus-visible:outline-accent-400">
        <table className="w-full min-w-[44rem] text-left tabular-nums [&_td]:px-3 [&_td]:py-1.5 [&_th]:px-3 [&_th]:py-1.5">
          <caption className="sr-only">Directional flows in the capture</caption>
          <thead className="sticky top-0 bg-surface-2 text-ink-primary">
            <tr>
              <th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Protocol</th>
              <th scope="col">Packets</th><th scope="col">Captured bytes</th>
              <th scope="col">First observed</th><th scope="col">Last observed</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-hairline">
            {flows.map((flow) => {
              const source = formatEndpoint(flow.source);
              const destination = formatEndpoint(flow.destination);
              return (
                <tr key={JSON.stringify([source, destination, flow.protocol])}>
                  <td><code>{source}</code></td><td><code>{destination}</code></td><td>{flow.protocol}</td>
                  <td>{flow.packet_count.toLocaleString()}</td><td>{flow.captured_bytes.toLocaleString()}</td>
                  <td>{captureTimestamp(flow.first_timestamp_ms)}</td><td>{captureTimestamp(flow.last_timestamp_ms)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      : <p>No flows match this filter in the preview.</p>}
    </details>
  );
}

function CaptureHistory({ generation }: { generation: number }) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [selected, setSelected] = useState<CaptureHistoryRecord | null>(null);
  const [page, setPage] = useState<CaptureHistoryPage | null>(null);
  const [error, setError] = useState(false);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let current = true;
    readCaptureHistory(generation, cursor).then(
      (result) => { if (current) setPage(result); },
      () => { if (current) setError(true); },
    );
    return () => { current = false; };
  }, [generation, cursor, attempt]);

  function load(after: string | null) {
    setPage(null);
    setSelected(null);
    setError(false);
    setCursor(after);
    setAttempt((current) => current + 1);
  }

  return (
    <section aria-label="Capture history" className="space-y-3 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      <h3 className="font-medium text-ink-primary">Capture history</h3>
      {error && <div role="alert"><ErrorState message="Capture history could not be loaded." onRetry={() => load(cursor)} /></div>}
      {!error && !page && <div role="status"><LoadingBlock label="Reading capture history…" /></div>}
      {page && (page.records.length ? (
        <div role="region" aria-label="Saved capture records" tabIndex={0} className="overflow-x-auto rounded-lg border border-hairline focus-visible:outline-accent-400">
          <table className="w-full text-left tabular-nums [&_td]:px-3 [&_td]:py-2 [&_th]:px-3 [&_th]:py-2">
            <caption className="sr-only">Saved capture summaries</caption>
            <thead className="bg-surface-2 text-ink-primary">
              <tr><th scope="col">Saved</th><th scope="col">Format</th><th scope="col">Packets</th><th scope="col">Captured bytes</th><th scope="col">Summary</th></tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {page.records.map((record) => (
                <tr key={record.record_id}>
                  <td>{captureTimestamp(record.imported_at_ms)}</td>
                  <td>{record.format === "pcapng" ? "PCAPNG" : "PCAP"}</td>
                  <td>{record.packet_count.toLocaleString()}</td>
                  <td>{record.captured_bytes.toLocaleString()}</td>
                  <td><Button type="button" size="sm" variant="ghost" aria-pressed={selected?.record_id === record.record_id}
                    onClick={() => setSelected(record)}>View summary</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p role="status">{cursor ? "No older capture summaries." : "No capture summaries saved."}</p>)}
      {selected && <CaptureSummary summary={{ ...selected, source: "imported_pcap" }} />}
      <div className="flex flex-wrap gap-2">
        {cursor && <Button type="button" size="sm" variant="ghost" onClick={() => load(null)}>Newest captures</Button>}
        {page?.next_cursor && <Button type="button" size="sm" variant="ghost"
          onClick={() => load(page.next_cursor)}>Older captures</Button>}
      </div>
    </section>
  );
}
