/**
 * [INPUT]: Reads a DeviceUxClient and renders only the state that client returns.
 * [OUTPUT]: Exports DevicePanel for enrollment, monitoring, denial, revocation, and stale records.
 * [POS]: DN-U01 device surface. It is not mounted by DesktopApp.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import {
  parseDeviceState,
  type DeviceAction,
  type DeviceCommittedState,
  type DeviceUxClient,
  type FlowCoverage,
} from "./contracts";

const ACTION_LABEL: Record<DeviceAction, string> = {
  startPairing: "Start pairing",
  approveMonitoring: "Approve monitoring",
  revoke: "Revoke device",
};

function actionsFor(phase: DeviceCommittedState["phase"]): readonly DeviceAction[] {
  switch (phase) {
    case "empty":
    case "error":
    case "denied":
    case "revoked":
      return ["startPairing"];
    case "committed":
      return ["approveMonitoring", "revoke"];
    case "monitoring":
    case "stale":
      return ["revoke"];
    case "pending":
      return [];
  }
}

function phaseCopy(state: DeviceCommittedState): string {
  switch (state.phase) {
    case "empty":
      return "No device is enrolled in this session.";
    case "pending":
      return "Pairing is pending a committed enrollment.";
    case "committed":
      return "Enrollment is committed.";
    case "monitoring":
      return "Monitoring is approved for this enrolled device.";
    case "error":
      return "The device action did not commit.";
    case "denied":
      if (state.action === "approveMonitoring") return "Monitoring was denied. Monitoring stays off.";
      if (state.action === "revoke") return "Revoke was denied. The enrolled device was not revoked.";
      return "Pairing was denied. No enrollment was committed.";
    case "revoked":
      return "The device is revoked.";
    case "stale":
      return "The last device record is stale and is not current.";
  }
}

function coverageCopy(coverage: FlowCoverage, stale: boolean): string {
  const detail = coverage === "none" ? "none" : coverage === "counters" ? "counters only" : "partial";
  return stale ? `Stale coverage: ${detail}.` : `Committed coverage: ${detail}.`;
}

function DeviceFacts({ state }: { state: DeviceCommittedState }) {
  if (state.phase === "committed" || state.phase === "monitoring") {
    return (
      <div className="space-y-2">
        <p className="break-all">Device <code>{state.deviceId}</code></p>
        <p className="break-all">Fingerprint <code>{state.peerFingerprint}</code></p>
        <p>
          Scope <code>{state.scopeLabel}</code>. Approving monitoring applies only to this enrolled device and scope. It does not start training.
        </p>
        <p>Enrolled <time dateTime={state.enrolledAt}>{state.enrolledAt}</time></p>
        <p>{state.lastSeenAt ? <>Last seen <time dateTime={state.lastSeenAt}>{state.lastSeenAt}</time></> : "Last seen is unavailable."}</p>
        <p>{coverageCopy(state.flowCoverage, false)}</p>
      </div>
    );
  }
  if (state.phase === "stale") {
    return (
      <div className="space-y-2">
        <p className="break-all">Device <code>{state.deviceId}</code></p>
        <p className="break-all">Fingerprint <code>{state.peerFingerprint}</code></p>
        <p>{state.lastSeenAt ? <>Last seen <time dateTime={state.lastSeenAt}>{state.lastSeenAt}</time></> : "Last seen is unavailable."}</p>
        <p>{coverageCopy(state.flowCoverage, true)}</p>
      </div>
    );
  }
  if (state.phase === "revoked") {
    return (
      <div className="space-y-2">
        <p className="break-all">Device <code>{state.deviceId}</code></p>
        <p>Revoked <time dateTime={state.revokedAt}>{state.revokedAt}</time></p>
      </div>
    );
  }
  return null;
}

export function DevicePanel({ client }: { client: DeviceUxClient }) {
  const [state, setState] = useState<DeviceCommittedState | null>(null);
  const [awaiting, setAwaiting] = useState<DeviceAction | null>(null);
  const [actionError, setActionError] = useState(false);
  const request = useRef(0);
  const awaitingRef = useRef<DeviceAction | null>(null);

  useEffect(() => {
    const id = ++request.current;
    let active = true;
    void client.readDevice().then(
      (value) => {
        if (active && request.current === id) setState(parseDeviceState(value));
      },
      () => {
        if (active && request.current === id) setState({ phase: "error" });
      },
    );
    return () => { active = false; };
  }, [client]);

  async function run(action: DeviceAction) {
    if (awaitingRef.current) return;
    const id = ++request.current;
    awaitingRef.current = action;
    setAwaiting(action);
    setActionError(false);
    try {
      const value = action === "startPairing"
        ? await client.startPairing()
        : action === "approveMonitoring"
          ? await client.approveMonitoring()
          : await client.revoke();
      if (request.current !== id) return;
      setState(parseDeviceState(value));
    } catch {
      if (request.current !== id) return;
      setActionError(true);
    } finally {
      if (request.current === id) {
        awaitingRef.current = null;
        setAwaiting(null);
      }
    }
  }

  const status = `${state ? phaseCopy(state) : "Loading the committed device state."}${
    awaiting ? " Waiting for the committed device state." : ""
  }`;
  const actions = state ? actionsFor(state.phase) : [];

  return (
    <section
      aria-label="Device enrollment"
      className="space-y-3 rounded-xl border border-hairline bg-surface-1 p-4 text-body-sm text-ink-secondary"
      data-renderer-state={JSON.stringify(state)}
    >
      <h2 className="font-display text-h3 font-semibold text-ink-primary">Device enrollment</h2>
      <p role="status">{status}</p>
      {actionError && <p role="alert">The device action was not committed.</p>}
      {state && <DeviceFacts state={state} />}
      {actions.length > 0 && (
        <div className="flex flex-wrap items-end gap-2">
          {actions.map((action) => (
            <Button
              key={action}
              type="button"
              size="sm"
              variant={action === "revoke" ? "danger" : action === "startPairing" ? "ghost" : "primary"}
              disabled={awaiting !== null}
              loading={awaiting === action}
              onClick={() => void run(action)}
            >
              {ACTION_LABEL[action]}
            </Button>
          ))}
        </div>
      )}
    </section>
  );
}
