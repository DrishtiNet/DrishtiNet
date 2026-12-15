/**
 * [INPUT]: Reads validated committed windows and lossless continuation cursors from flowClient.
 * [OUTPUT]: Exports LiveFlowHistory, which pages on request and scopes the record explorer to the chosen saved window.
 * [POS]: Sits beside saved neighbor observations in Monitoring, independent of capture state.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useId, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import { ErrorState, LoadingBlock, Select } from "../components/primitives";

import { FlowRecords, flowTime } from "./FlowRecords";
import { readFlowPage, type FlowPage } from "./flowClient";

type PageState =
  | { phase: "idle" | "loading" | "unsupported" }
  | { phase: "error"; before: string | null }
  | { phase: "ready"; page: FlowPage; before: string | null };

export function LiveFlowHistory({ generation }: { generation: number }) {
  return <HistoryPage key={generation} generation={generation} />;
}

function HistoryPage({ generation }: { generation: number }) {
  const headingId = useId();
  const [state, setState] = useState<PageState>({ phase: "idle" });
  const [selectedIndex, setSelectedIndex] = useState(0);
  const request = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { request.current = null; }, []);

  async function load(before: string | null) {
    if (request.current) return;
    const token = Symbol();
    request.current = token;
    setState({ phase: "loading" });
    try {
      const page = await readFlowPage(generation, before);
      if (request.current !== token) return;
      setSelectedIndex(0);
      setState({ phase: "ready", page, before });
    } catch (error) {
      if (request.current !== token) return;
      setState(error === "live_flow_history_unsupported" ? { phase: "unsupported" } : { phase: "error", before });
    } finally {
      if (request.current === token) request.current = null;
    }
  }

  const windows = state.phase === "ready" ? state.page.windows : [];
  const nextCursor = state.phase === "ready" ? state.page.next_cursor : null;
  const selected = windows[selectedIndex];

  return (
    <section aria-labelledby={headingId} className="min-w-0 max-w-full space-y-3 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id={headingId} className="font-semibold text-ink-primary">Saved flow history</h3>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="ghost" disabled={state.phase === "loading"} onClick={() => void load(null)}>
            {state.phase === "idle" ? "Load saved flow history" : "Load newest windows"}
          </Button>
          {nextCursor !== null && (
            <Button type="button" size="sm" variant="ghost" onClick={() => void load(nextCursor)}>
              Older windows
            </Button>
          )}
        </div>
      </div>
      {state.phase === "loading" && <div role="status"><LoadingBlock label="Loading saved flow history…" /></div>}
      {state.phase === "unsupported" && <p role="status">Saved flow history requires workspace schema v10 or later.</p>}
      {state.phase === "error" && (
        <div role="alert">
          <ErrorState message="Saved flow history could not be loaded." onRetry={() => void load(state.before)} />
        </div>
      )}
      {state.phase === "ready" && windows.length === 0 && (
        <p role="status">{state.before === null ? "No flow windows saved in this workspace." : "No older flow windows available."}</p>
      )}
      {selected && (
        <>
          <label className="flex min-w-0 max-w-xl flex-col gap-1.5 font-medium text-ink-primary">
            Saved flow window
            <Select value={selectedIndex} onChange={(event) => setSelectedIndex(Number(event.target.value))}
              className="w-full min-w-0 max-w-full text-ellipsis text-ink-primary">
              {windows.map((window, index) => (
                <option key={`${window.session_id}/${window.seq}`} value={index}>
                  {flowTime(window.end_ms)} · Interface {window.interface_index} · {window.coverage}
                </option>
              ))}
            </Select>
          </label>
          <FlowRecords key={`${selected.session_id}/${selected.seq}`} window={selected} />
        </>
      )}
    </section>
  );
}
