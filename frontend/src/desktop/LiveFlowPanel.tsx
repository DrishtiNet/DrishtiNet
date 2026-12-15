/**
 * [INPUT]: Reads validated native live status and requests capture and optional history consent through flowClient.
 * [OUTPUT]: Exports LiveFlowPanel for inspecting transient windows, reviewing consent outcomes and stopping capture.
 * [POS]: Polls only the visible Monitoring panel and fences status and actions to its generation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import { FlowRecords } from "./FlowRecords";
import { readFlowStatus, startFlowCapture, stopFlowCapture, type FlowStatus } from "./flowClient";

const issues: Record<string, string> = {
  permission_denied: "macOS denied capture access for this interface.",
  interface_changed: "The interface changed. Review its scope again to restart.",
  unsupported_interface: "This interface does not support the live-flow source.",
  native_dialog_busy: "Finish the open native dialog and try again.",
  stale_scope: "The monitoring session changed.",
  already_running: "Live flow monitoring is already running.",
  live_flow_storage_unavailable: "Flow history could not be enabled in this workspace.",
};

function issueText(issue: unknown) {
  return typeof issue === "string" && Object.prototype.hasOwnProperty.call(issues, issue)
    ? issues[issue] : "Live flow monitoring is unavailable.";
}

type Action = "transient" | "record" | "stop";

export function LiveFlowPanel({ generation }: { generation: number }) {
  return <LiveSession key={generation} generation={generation} />;
}

function LiveSession({ generation }: { generation: number }) {
  const [status, setStatus] = useState<FlowStatus | { phase: "read_failed" } | null>(null);
  const [pending, setPending] = useState<Action | null>(null);
  const [error, setError] = useState("");
  const [cancelled, setCancelled] = useState(false);
  const panel = useRef<HTMLElement>(null);
  const action = useRef<symbol | null>(null);
  useLayoutEffect(() => () => { action.current = null; }, []);

  useLayoutEffect(() => {
    if (pending !== null) return;
    let timer: number | undefined;
    let read: symbol | null = null;
    let retired = false;
    let visible = false;
    let onScreen = typeof IntersectionObserver === "undefined";

    async function refresh() {
      if (!visible || document.hidden || action.current || read) return;
      const token = Symbol();
      read = token;
      let delay = 1_000;
      try {
        const next = await readFlowStatus(generation);
        if (read !== token || action.current) return;
        setStatus(next);
        if (next.phase === "active" && next.window) delay = 5_000;
      } catch {
        if (read === token && !action.current) setStatus({ phase: "read_failed" });
      } finally {
        if (read === token) {
          read = null;
          if (visible && !document.hidden && !action.current) timer = window.setTimeout(refresh, delay);
        }
      }
    }

    function visibilityChanged() {
      const nextVisible = !retired && onScreen && !document.hidden;
      if (visible === nextVisible) return;
      visible = nextVisible;
      window.clearTimeout(timer);
      read = null;
      if (visible) void refresh();
    }

    const observer = typeof IntersectionObserver === "undefined" ? null : new IntersectionObserver(([entry]) => {
      onScreen = entry.isIntersecting;
      visibilityChanged();
    });
    if (panel.current) observer?.observe(panel.current);
    document.addEventListener("visibilitychange", visibilityChanged);
    visibilityChanged();
    return () => {
      retired = true;
      visible = false;
      read = null;
      observer?.disconnect();
      document.removeEventListener("visibilitychange", visibilityChanged);
      window.clearTimeout(timer);
    };
  }, [generation, pending]);

  async function change(mode: Action) {
    if (action.current) return;
    const token = Symbol();
    action.current = token;
    setPending(mode);
    setCancelled(false);
    setError("");
    try {
      if (mode === "stop") {
        await stopFlowCapture(generation);
        if (action.current === token) setStatus({ phase: "idle" });
      } else {
        const approved = await startFlowCapture(generation, mode === "record");
        if (action.current === token) {
          setStatus({ phase: approved ? "opening" : "idle" });
          setCancelled(!approved);
        }
      }
    } catch (issue) {
      if (action.current === token) setError(issueText(issue));
    } finally {
      if (action.current === token) {
        action.current = null;
        setPending(null);
      }
    }
  }

  return (
    <section ref={panel} aria-label="Live flows" className="min-w-0 max-w-full space-y-3 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      <h3 className="font-semibold text-ink-primary">Live flows</h3>
      <p>Preview directional traffic on the approved local interface. Saving flow windows requires separate approval.</p>
      {status === null ? <p role="status">Reading live flow status…</p> : <div className="flex flex-wrap gap-2">
        {status.phase === "idle" ? (
          <>
            <Button type="button" size="sm" variant="ghost" loading={pending === "transient"} disabled={pending !== null}
              onClick={() => void change("transient")}>Start live flows</Button>
            <Button type="button" size="sm" variant="ghost" loading={pending === "record"} disabled={pending !== null}
              onClick={() => void change("record")}>Start and save live flows</Button>
          </>
        ) : (
          <Button type="button" size="sm" variant="ghost" loading={pending === "stop"} disabled={pending !== null}
            onClick={() => void change("stop")}>Stop live flows</Button>
        )}
      </div>}
      {pending && <p role="status">{pending === "stop" ? "Stopping live flows…" : "Waiting for native approval…"}</p>}
      {cancelled && <p role="status">Capture request cancelled.</p>}
      {error && <p role="alert">{error}</p>}
      {status?.phase === "read_failed" && <p role="alert">Could not read live flow status.</p>}
      {status?.phase === "unavailable" && <p role="status">{issueText(status.issue)}</p>}
      {status?.phase === "opening" && <p role="status">Opening the approved interface…</p>}
      {status?.phase === "active" && <>
        {status.saving_history && (status.delivery_gap
          ? <p role="status">Flow history has a delivery gap. New windows will stay in memory for this session.</p>
          : <p>Flow history saving is enabled for this session.</p>)}
        {status.window ? <FlowRecords window={status.window} /> : <p role="status">Collecting the first five-second window…</p>}
      </>}
    </section>
  );
}
