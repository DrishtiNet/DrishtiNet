/**
 * [INPUT]: Uses the ready engine generation, typed monitor IPC, live flow controls, saved flow history, and shared console components.
 * [OUTPUT]: Groups native interface approval, active counter readings, and independently retained observation histories.
 * [POS]: Scopes transient neighbor and flow controls to the active session. Saved histories belong to the engine generation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { Fragment, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import { EmptyState, ErrorState, LoadingBlock, Select } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { LiveFlowHistory } from "./LiveFlowHistory";
import { LiveFlowPanel } from "./LiveFlowPanel";
import { MonitorPauseAction } from "./MonitorPauseAction";
import "./network-workspace.css";
import {
  pauseMonitor,
  readMonitorCapabilities,
  readMonitorNeighborHistory,
  readMonitorNeighbors,
  readMonitorStatus,
  revokeMonitor,
  saveMonitorNeighbors,
  startMonitor,
  type MonitorCapabilities,
  type MonitorNeighbors,
  type MonitorStatus,
  type SavedMonitorNeighbors,
} from "./monitorClient";

const POLL_INTERVAL_MS = 2_000;
const phaseLabels = {
  idle: "Monitoring is off.",
  running: "Monitoring is running.",
  paused: "Monitoring is paused.",
  denied: "Counter approval was cancelled or denied. Monitoring is off.",
  unavailable: "Monitoring is unavailable.",
  unsupported: "Monitoring is unsupported on this system.",
};
const sourceIssueLabels = {
  permission_changed: "Access to interface counters changed. Start a new session after restoring access.",
  interface_unavailable: "The selected interface is unavailable. Select an available interface to start a new session.",
  unsupported: "The selected counter source is unsupported.",
};
const gapLabels = {
  spool_full: "History delivery gap. The local telemetry queue filled up. Missed time has no coverage.",
  storage_unavailable: "History delivery gap. Local telemetry storage was unavailable. Missed time has no coverage.",
  storage_pressure: "History delivery gap. The workspace reached its storage limit. Missed time has no coverage.",
  counter_discontinuity: "Counter observation gap. Interface counters reset or sampling was interrupted. Missed time has no coverage.",
};

type MonitorSnapshot = {
  capabilities: MonitorCapabilities | null;
  status: MonitorStatus | null;
  revoked: boolean;
};
type MonitorAction = "start" | "pause" | "revoke";
type ActionState = { pending: MonitorAction | null; completed?: MonitorAction; failed: boolean };

export function MonitorPanel({ generation }: { generation: number }) {
  return <MonitorSession key={generation} generation={generation} />;
}

function MonitorSession({ generation }: { generation: number }) {
  const [snapshot, setSnapshot] = useState<MonitorSnapshot | null>(null);
  const [interfaceId, setInterfaceId] = useState("");
  const [actionState, setActionState] = useState<ActionState>({ pending: null, failed: false });
  const actionPending = useRef<symbol | null>(null);
  const scopeId = useId();
  useLayoutEffect(() => () => { actionPending.current = null; }, []);

  useEffect(() => {
    if (actionState.pending) return;

    let active = true;
    let reading = false;
    let confirmRevocation = actionState.completed === "revoke" && !actionState.failed;
    let timer: number | undefined;

    async function refresh(force = false) {
      if ((!force && document.hidden) || reading || actionPending.current) return;

      reading = true;
      const [capabilities, status] = await Promise.all([
        readMonitorCapabilities().catch(() => null),
        readMonitorStatus().catch(() => null),
      ]);
      reading = false;

      if (!active || actionPending.current) return;
      confirmRevocation = confirmRevocation && status?.phase === "idle";
      setSnapshot({ capabilities, status, revoked: confirmRevocation });
      if (capabilities) {
        setInterfaceId((current) => capabilities.interfaces.some(({ id }) => id === current) ? current : "");
      }
      if (!document.hidden) timer = window.setTimeout(refresh, POLL_INTERVAL_MS);
    }

    function visibilityChanged() {
      window.clearTimeout(timer);
      void refresh();
    }

    document.addEventListener("visibilitychange", visibilityChanged);
    // Native dialogs can leave the WebView hidden until the window regains focus.
    void refresh(true);
    return () => {
      active = false;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", visibilityChanged);
    };
  }, [actionState]);

  async function runAction(nextAction: MonitorAction, invokeAction: () => Promise<void>) {
    if (actionPending.current) return;

    const token = Symbol();
    actionPending.current = token;
    setActionState({ pending: nextAction, failed: false });
    let failed = false;
    try {
      await invokeAction();
    } catch {
      failed = true;
    }
    if (actionPending.current !== token) return;
    actionPending.current = null;
    setSnapshot(null);
    setActionState({ pending: null, failed, completed: nextAction });
  }

  const action = actionState.pending;
  const capabilities = snapshot?.capabilities;
  const status = snapshot?.status;
  const phase = status?.phase ?? "unavailable";
  const unsupported = phase === "unsupported" || capabilities?.supported === false;
  const hasSession = phase === "running" || phase === "paused";
  const interfaces = capabilities?.supported && capabilities.mode === "interface_counters"
    ? capabilities.interfaces
    : null;
  const selectedInterface = interfaces?.find(({ id }) => id === interfaceId);
  const sessionInterface = interfaces?.find(({ id }) => id === status?.interface_id);
  const sampleTime = status?.last_sample_at_ms == null ? null : new Date(status.last_sample_at_ms);

  return (
    <Panel title="Local monitoring" bodyClassName="space-y-4 p-5">
      {actionState.failed && snapshot !== null && (
        <div role="alert"><ErrorState message="The monitoring action could not be confirmed." /></div>
      )}
      {status?.coverage_gap && <p role="alert">{gapLabels[status.coverage_gap]}</p>}
      {status?.recovered_interruption && (
        <p role="status">A previous session was interrupted. Its committed intervals remain in history.</p>
      )}
      {snapshot === null ? (
        <div role="status"><LoadingBlock label="Reading monitoring status…" /></div>
      ) : unsupported ? (
        <div role="status"><EmptyState title={phaseLabels.unsupported} /></div>
      ) : (
        <>
          {status?.telemetry_ready === false && status.coverage_gap !== "storage_unavailable" && status.coverage_gap !== "storage_pressure" && (
            <p role="status">Recovering local telemetry. Start after recovery completes.</p>
          )}
          {action ? (
            <p role="status" className="font-display text-h3 font-semibold text-ink-primary">
              {action === "start" ? `Waiting for native counter approval for ${selectedInterface?.label ?? interfaceId}…`
                : action === "pause" ? "Pausing monitoring…" : "Revoking monitoring consent…"}
            </p>
          ) : !status ? (
            <div role="status"><ErrorState message="The current monitoring status could not be read." /></div>
          ) : phase === "unavailable" ? (
            <div role="status"><ErrorState message={status.source_issue ? `Counter source unavailable. ${sourceIssueLabels[status.source_issue]}` : phaseLabels.unavailable} /></div>
          ) : (
            <p role="status" className="font-display text-h3 font-semibold text-ink-primary">
              {snapshot.revoked ? "Monitoring consent was revoked." : phaseLabels[phase]}
            </p>
          )}
          {hasSession && (
            <div className="network-collection-actions">
              <div className="min-w-0 space-y-1 text-body-sm text-ink-secondary">
                {status?.interface_id && <p className="break-words">
                  Approved interface <span className="font-medium text-ink-primary">{sessionInterface?.label ?? status.interface_id}</span>
                  {sessionInterface && sessionInterface.label !== status.interface_id && <> ({status.interface_id})</>}
                </p>}
                <p>This approval covers byte and packet counters only. Live flows and neighbor snapshots require separate approval.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                {phase === "running" && (
                  <Button type="button" disabled={action !== null} loading={action === "pause"}
                    onClick={() => void runAction("pause", pauseMonitor)}>Pause monitoring</Button>
                )}
                <Button type="button" variant="danger" disabled={action !== null} loading={action === "revoke"}
                  onClick={() => void runAction("revoke", revokeMonitor)}>Revoke consent</Button>
              </div>
            </div>
          )}
          {hasSession && sampleTime && (
            <>
              <p className="text-body-sm text-ink-secondary">
                {Number.isFinite(sampleTime.getTime()) ? (
                  <>
                    {phase === "paused" ? "Latest observation before pausing " : "Latest counter observation "}
                    <time dateTime={sampleTime.toISOString()}>{sampleTime.toLocaleString()}</time>
                  </>
                ) : "Latest observation time is unavailable."}
              </p>
              {status?.totals ? <SessionTotals totals={status.totals} /> : (
                <p className="text-body-sm text-ink-secondary">Session counter totals are unavailable.</p>
              )}
            </>
          )}
          {hasSession && !sampleTime && (
            <p className="text-body-sm text-ink-secondary">{phase === "paused" ? "Monitoring paused before the first counter observation." : "Waiting for the first counter observation."}</p>
          )}
          {phase === "running" && action === null && status?.running_epoch && sessionInterface && !sessionInterface.loopback && (
            <Fragment key={`${sessionInterface.id}:${status.running_epoch}`}>
              <NeighborSnapshot generation={generation} />
              <LiveFlowPanel generation={generation} />
            </Fragment>
          )}
          {status && phase !== "running" && (
            interfaces === null ? (
              <div role="status"><ErrorState message="Network interface selection is unavailable." /></div>
            ) : interfaces.length ? (
              <div className="space-y-3 border-t border-hairline pt-3">
                <p id={scopeId} className="max-w-xl text-body-sm text-ink-secondary">
                  Choose an interface on this Mac. Native approval allows one session to read byte and packet counters and save intervals in this workspace.
                </p>
                <div className="flex flex-wrap items-end gap-3">
                  <label className="flex min-w-0 max-w-full flex-col gap-1.5 text-body-sm font-medium text-ink-primary">
                    Network interface
                    <Select aria-describedby={scopeId} className="w-full min-w-0" disabled={action !== null}
                      value={selectedInterface?.id ?? ""} onChange={(event) => setInterfaceId(event.target.value)}>
                      <option value="">Select an interface</option>
                      {interfaces.map(({ id, label, loopback }) => (
                        <option key={id} value={id}>{label}{loopback ? " (loopback)" : ""}</option>
                      ))}
                    </Select>
                  </label>
                  <Button type="button" disabled={!selectedInterface || !status.telemetry_ready || action !== null} loading={action === "start"}
                    onClick={() => {
                      if (selectedInterface) void runAction("start", () => startMonitor(selectedInterface.id));
                    }}>
                    {phase === "paused" ? "Start new session" : "Start monitoring"}
                  </Button>
                </div>
                {selectedInterface && !action && <p className="text-body-sm text-ink-secondary">
                  Selected for approval <strong>{selectedInterface.label}</strong> ({selectedInterface.id})
                </p>}
              </div>
            ) : <EmptyState title="No network interfaces available" />
          )}
        </>
      )}
      <MonitorPauseAction generation={generation}
        runningEpoch={phase === "running" && action === null && status?.telemetry_ready ? status.running_epoch ?? null : null} />
      <div role="group" aria-label="Saved network observations" className="min-w-0 space-y-3 border-t border-hairline pt-3">
        <h3 className="font-semibold text-ink-primary">Saved observations</h3>
        <NeighborHistory generation={generation} />
        <LiveFlowHistory generation={generation} />
      </div>
    </Panel>
  );
}

type NeighborState = { phase: "idle" | "reading" | "cancelled" }
  | { phase: "error"; message: string }
  | { phase: "ready"; snapshot: MonitorNeighbors };

const neighborErrors = {
  stale_scope: "The monitoring session changed. Start a session and try again.",
  native_dialog_busy: "Finish the open native dialog and try again.",
  permission_denied: "macOS denied access to the neighbor cache.",
  dump_limit_exceeded: "The neighbor cache exceeded the snapshot size limit.",
  observation_history_unsupported: "Saved observations require a workspace at schema v8 or later.",
  observation_storage_full: "The workspace is full. The snapshot could not be saved.",
  observation_history_busy: "A saved observation request is already running.",
} as const;

function neighborError(error: unknown, fallback: string) {
  return typeof error === "string" && Object.prototype.hasOwnProperty.call(neighborErrors, error)
    ? neighborErrors[error as keyof typeof neighborErrors] : fallback;
}

function NeighborSnapshot({ generation }: { generation: number }) {
  const [state, setState] = useState<NeighborState>({ phase: "idle" });
  const [saveState, setSaveState] = useState<{ saving: boolean; message?: string; error?: string }>({ saving: false });
  const request = useRef<symbol | null>(null);
  useEffect(() => () => { request.current = null; }, []);

  async function read() {
    if (request.current) return;
    const token = Symbol();
    request.current = token;
    setSaveState({ saving: false });
    setState({ phase: "reading" });
    try {
      const snapshot = await readMonitorNeighbors(generation);
      if (request.current === token) {
        setState(snapshot ? { phase: "ready", snapshot } : { phase: "cancelled" });
      }
    } catch (error) {
      const message = neighborError(error, "The neighbor cache is unavailable.");
      if (request.current === token) setState({ phase: "error", message });
    } finally {
      if (request.current === token) request.current = null;
    }
  }

  async function save(snapshotId: string) {
    if (request.current) return;
    const token = Symbol();
    request.current = token;
    setSaveState({ saving: true });
    try {
      const receipt = await saveMonitorNeighbors(generation, snapshotId);
      if (request.current === token) {
        setSaveState({ saving: false, message: receipt ? "Snapshot saved to this workspace." : "Save cancelled." });
      }
    } catch (error) {
      if (request.current === token) {
        setSaveState({ saving: false, error: neighborError(error, "The snapshot could not be saved.") });
      }
    } finally {
      if (request.current === token) request.current = null;
    }
  }

  return (
    <section aria-label="Cached IPv4 neighbors" className="space-y-3 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      <h3 className="font-semibold text-ink-primary">Neighbor cache</h3>
      <p>Read the IPv4 neighbors already cached for this interface. macOS can hide link addresses.</p>
      <Button type="button" size="sm" variant="ghost" loading={state.phase === "reading"}
        disabled={state.phase === "reading" || saveState.saving} onClick={() => void read()}>Read cached neighbors</Button>
      {state.phase === "reading" && <p role="status">Reading the approved interface’s neighbor cache…</p>}
      {state.phase === "cancelled" && <p role="status">Neighbor snapshot cancelled.</p>}
      {state.phase === "error" && <div role="alert"><ErrorState message={state.message} /></div>}
      {state.phase === "ready" && (
        <>
          {state.snapshot.truncated && <p role="status">Showing the first 256 cached address pairs.</p>}
          <NeighborPairs observations={state.snapshot.observations} />
          <Button type="button" size="sm" variant="ghost" loading={saveState.saving}
            disabled={saveState.saving} onClick={() => void save(state.snapshot.snapshot_id)}>Save snapshot</Button>
          {saveState.saving && <p role="status">Waiting for the snapshot save…</p>}
          {saveState.message && <p role="status">{saveState.message}</p>}
          {saveState.error && <div role="alert"><ErrorState message={saveState.error} /></div>}
        </>
      )}
    </section>
  );
}

function formatLinkAddress(address: number[]) {
  return address.map((byte) => byte.toString(16).padStart(2, "0")).join(":");
}

function NeighborPairs({ observations, filter = "" }: { observations: MonitorNeighbors["observations"]; filter?: string }) {
  if (!observations.length) return <p role="status">No visible IPv4 neighbor entries.</p>;
  const query = filter.trim().toLowerCase();
  const rows = observations.map(({ ipv4, link_address }) => ({ ipv4, link: formatLinkAddress(link_address) }))
    .filter(({ ipv4, link }) => ipv4.includes(query) || link.includes(query));
  if (!rows.length) return <p role="status">No addresses match the filter.</p>;

  return (
    <div className="overflow-x-auto rounded-lg border border-hairline">
      <table className="w-full text-left tabular-nums">
        <caption className="px-4 py-2 text-left font-medium text-ink-primary">Cached IPv4 neighbors</caption>
        <thead className="bg-surface-2 text-ink-primary">
          <tr><th scope="col" className="px-4 py-2">IPv4 address</th><th scope="col" className="px-4 py-2">Link address</th></tr>
        </thead>
        <tbody className="divide-y divide-hairline">
          {rows.map(({ ipv4, link }) => (
            <tr key={`${ipv4}:${link}`}><td className="px-4 py-2">{ipv4}</td><td className="px-4 py-2">{link}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function NeighborHistory({ generation }: { generation: number }) {
  const [records, setRecords] = useState<SavedMonitorNeighbors[] | null>(null);
  const [selectedId, setSelectedId] = useState("");
  const [filter, setFilter] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string>();
  const request = useRef<symbol | null>(null);
  useEffect(() => () => { request.current = null; }, []);

  async function load() {
    if (request.current) return;
    const token = Symbol();
    request.current = token;
    setLoading(true);
    setError(undefined);
    try {
      const { records } = await readMonitorNeighborHistory(generation);
      if (request.current !== token) return;
      setRecords(records);
      setSelectedId((current) => records.some(({ snapshot_id }) => snapshot_id === current)
        ? current : records[0]?.snapshot_id ?? "");
    } catch (error) {
      if (request.current === token) setError(neighborError(error, "Saved observations are unavailable."));
    } finally {
      if (request.current === token) {
        request.current = null;
        setLoading(false);
      }
    }
  }

  const selected = records?.find(({ snapshot_id }) => snapshot_id === selectedId);
  return (
    <section aria-label="Saved device observations" className="space-y-3 border-t border-hairline pt-4 text-body-sm text-ink-secondary">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold text-ink-primary">Saved device observations</h3>
        <Button type="button" size="sm" variant="ghost" loading={loading} disabled={loading} onClick={() => void load()}>
          {records === null ? "Load saved observations" : "Refresh saved observations"}
        </Button>
      </div>
      {loading && <p role="status">Reading saved observations…</p>}
      {error && <div role="alert"><ErrorState message={error} /></div>}
      {records?.length === 0 && <p role="status">No snapshots saved in this workspace.</p>}
      {selected && (
        <>
          <label className="flex flex-col gap-1.5">
            Saved cache snapshot
            <Select className="w-full min-w-0 text-ink-primary" value={selectedId} onChange={(event) => { setSelectedId(event.target.value); setFilter(""); }}>
              {records?.map(({ snapshot_id, interface_index, saved_at_ms }) => (
                <option key={snapshot_id} value={snapshot_id}>
                  {new Date(saved_at_ms).toLocaleString()} · Interface {interface_index}
                </option>
              ))}
            </Select>
          </label>
          <p>IPv4 neighbor cache · {selected.coverage === "truncated" ? "Truncated" : "Partial"} coverage · {selected.observations.length} address pairs</p>
          <p>Read {new Date(selected.acquired_at_ms).toLocaleString()}. Original observation time and current device presence are unknown.</p>
          <label className="flex flex-col gap-1.5">
            Filter by IPv4 or link address
            <input type="search" className="rounded-md border border-hairline bg-surface-2 px-3 py-2 text-ink-primary"
              value={filter} onChange={(event) => setFilter(event.target.value)} />
          </label>
          <NeighborPairs observations={selected.observations} filter={filter} />
        </>
      )}
    </section>
  );
}

function SessionTotals({ totals }: { totals: NonNullable<MonitorStatus["totals"]> }) {
  // Native totals are u64 JSON numbers. Only the committed history carries exact decimal strings.
  const display = (count: number) => Number.isSafeInteger(count) ? count.toLocaleString() : "Exact count unavailable";
  return (
    <div className="overflow-x-auto rounded-lg border border-hairline">
      <table className="w-full text-left text-body-sm tabular-nums text-ink-secondary">
        <caption className="px-4 py-2 text-left font-medium text-ink-primary">Session totals</caption>
        <thead className="bg-surface-2 text-ink-primary">
          <tr>
            <th scope="col" className="px-4 py-2">Direction</th>
            <th scope="col" className="px-4 py-2">Bytes</th>
            <th scope="col" className="px-4 py-2">Packets (OS counter)</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-hairline border-t border-hairline [&_td]:px-4 [&_td]:py-2">
          <tr>
            <th scope="row" className="px-4 py-2">Received</th>
            <td>{display(totals.rx_bytes)}</td>
            <td>{display(totals.rx_packets)}</td>
          </tr>
          <tr>
            <th scope="row" className="px-4 py-2">Sent</th>
            <td>{display(totals.tx_bytes)}</td>
            <td>{display(totals.tx_packets)}</td>
          </tr>
        </tbody>
      </table>
    </div>
  );
}
