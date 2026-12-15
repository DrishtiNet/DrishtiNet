/**
 * [INPUT]: Receives the current desktop generation and a selected peer from the Devices registry.
 * [OUTPUT]: Starts native counter, flow and rotation sessions and offers explicit deferred D or renewal consent for eligible listeners.
 * [POS]: Tracks and stops each device credential and source independently. Retires feedback when its scope changes.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { Select } from "../../components/primitives";
import { readMonitorCapabilities } from "../monitorClient";
import { pairingClient, type EnrolledPeer, type PairingInterface } from "../pairingClient";
import { peerConnection, type PeerListenerConsent, type PeerMode, type PeerPhase, type PeerSessionSelector } from "./peerConnectionClient";

type Action = "listen" | "connect" | "stop" | "rotate-host" | "rotate-endpoint";
type Side = "host" | "endpoint";
type Option = { value: string; label: string; scope?: PairingInterface };
type Choice = { side: Side; options: Option[] | null };
type Feedback = { message: string; error?: boolean; peerKey?: string; replacementKey?: string };
type PhaseReading = { selector: PeerSessionSelector; phases: Record<PeerMode, PeerPhase | null> };

const phaseLabels: Record<PeerPhase, string> = {
  off: "Peer collection is off.", awaiting_endpoint: "Waiting for the enrolled endpoint. Share the session file privately.",
  connecting: "Connecting to the enrolled host…", collector_starting: "Starting the approved collection source…",
  renewing: "Renewing the approved collection lease…",
  reconnecting: "Waiting to reconnect within the approved session…",
  monitoring: "Peer collection is active.", disconnected: "The peer connection ended. Start a new session to reconnect.",
  source_unavailable: "The approved interface is unavailable. Check the interface and start a new session.",
  permission_denied: "The source permission was denied. Review macOS permissions before reconnecting.",
  consent_expired: "This collection approval expired. Start a new session to approve collection again.",
  retired: "The peer session ended. Start a new session to resume collection.",
};
const livePhases: PeerPhase[] = ["awaiting_endpoint", "connecting", "collector_starting", "renewing", "monitoring", "reconnecting"];
const messages = new Map([
  ["counter_host_approval_required", "Approve endpoint counters for the selected peer before starting a counter listener."],
  ["counter_deferred_renewal_unavailable", "Deferred D scoring requires a counter listener without automatic renewal."],
  ["peer_monitoring_identity_unavailable", "The enrolled host identity is unavailable. Pair this Mac with its host before reconnecting."],
  ["peer_monitoring_rotation_pending", "Finish the pending credential rotation before reconnecting."],
  ["peer_session_busy", "Stop the existing peer session before starting recovery."],
  ["counter_session_busy", "A counter session is already running."],
  ["flow_session_busy", "A flow session is already running."],
  ["peer_session_scope_conflict", "Use the same enrollment and interface for both sources on this device."],
  ["peer_fleet_capacity", "Four devices already have active listeners. Stop a device’s collection to open a listener for another."],
  ["peer_session_stale", "This device’s credential changed. Reload the enrolled device before opening a listener."],
  ["counter_source_unavailable", "The interface is no longer available. Reload interfaces before reconnecting."],
  ["flow_interface_unavailable", "The selected interface cannot provide scoped packet flows. Choose an interface with a private LAN address."],
  ["counter_descriptor_scope_mismatch", "The counter session file does not match this Mac’s current enrollment. Ask the enrolled host for a new file."],
  ["flow_descriptor_scope_mismatch", "The flow session file does not match this Mac’s current enrollment. Ask the enrolled host for a new file."],
]);

function peerKey(peer: EnrolledPeer) { return `${peer.endpoint_id}:${peer.fingerprint}`; }

export function PeerConnectionControls({ generation, peer, disabled, onRegistryChange }: {
  generation: number; peer: EnrolledPeer | undefined; disabled: boolean; onRegistryChange: () => void;
}) {
  return <ConnectionSession key={generation} generation={generation} peer={peer} disabled={disabled} onRegistryChange={onRegistryChange} />;
}

function ConnectionSession({ generation, peer, disabled, onRegistryChange }: {
  generation: number; peer: EnrolledPeer | undefined; disabled: boolean; onRegistryChange: () => void;
}) {
  const [side, setSide] = useState<Side>("host");
  const [mode, setMode] = useState<PeerMode>("counters");
  const [listenerConsent, setListenerConsent] = useState<PeerListenerConsent>("standard");
  const [reading, setReading] = useState<PhaseReading>();
  const [choice, setChoice] = useState<Choice>();
  const [interfaceAttempt, setInterfaceAttempt] = useState(0);
  const [selection, setSelection] = useState("");
  const [operation, setOperation] = useState<Action | null>(null);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const action = useRef<symbol | null>(null);
  const rotationStop = useRef<Promise<void> | null>(null);
  const revision = useRef(0);
  const deferredDescription = useId();
  const activePeer = peer?.revoked_at_ms === null ? peer : undefined;
  const selectedKey = activePeer ? peerKey(activePeer) : undefined;
  const endpointId = activePeer?.endpoint_id;
  const credentialRevision = activePeer?.fingerprint;
  const selector = useMemo<PeerSessionSelector | undefined>(() => {
    if (side === "endpoint") return { role: "endpoint" };
    if (endpointId && credentialRevision) return { role: "host", endpointId, credentialRevision };
  }, [side, endpointId, credentialRevision]);
  const phases = reading?.selector === selector ? reading?.phases : undefined;
  const phase = selector ? phases?.[mode] : "off";
  const peerRevision = useRef(0);
  useLayoutEffect(() => {
    peerRevision.current++;
    setListenerConsent("standard");
  }, [selectedKey]);
  useLayoutEffect(() => {
    if (disabled) setListenerConsent((current) => current === "deferred_d" ? "standard" : current);
  }, [disabled]);
  useLayoutEffect(() => () => { action.current = null; revision.current++; }, []);

  useEffect(() => {
    if (operation || !selector) return;
    const scope = selector;
    let active = true;
    let timer: number;
    const ticket = revision.current;
    const current = () => active && revision.current === ticket;
    async function poll() {
      const [counters, flows] = await Promise.all([
        peerConnection.status(generation, "counters", scope).catch(() => null),
        peerConnection.status(generation, "flows", scope).catch(() => null),
      ]);
      if (current()) setReading({ selector: scope, phases: { counters, flows } });
      if (current()) timer = window.setTimeout(poll, 1_000);
    }
    void poll();
    return () => { active = false; window.clearTimeout(timer); };
  }, [generation, operation, selector]);

  useEffect(() => {
    let current = true;
    const read = side === "host"
      ? pairingClient.interfaces(generation).then((rows) => rows.map((scope) => ({
        value: `${scope.interface_id}/${scope.address}`, label: `${scope.label} · ${scope.address}`, scope,
      })))
      : readMonitorCapabilities().then((result) => result.interfaces.filter((row) => !row.loopback)
        .map((row) => ({ value: row.id, label: row.label })));
    void read.then((options) => {
      if (current) setChoice({ side, options });
    }, () => {
      if (current) setChoice({ side, options: null });
    });
    return () => { current = false; };
  }, [generation, interfaceAttempt, side]);

  const options = choice?.side === side ? choice.options : undefined;
  const selected = options?.find((option) => option.value === selection);
  const allowStart = !!selector && !disabled && !operation && phase != null && !livePhases.includes(phase);
  const allowRotation = allowStart && phases?.counters != null && phases.flows != null
    && !livePhases.includes(phases.counters) && !livePhases.includes(phases.flows);
  const rotationPending = operation === "rotate-host" || operation === "rotate-endpoint";
  const pending = operation !== null;

  async function execute(kind: Action) {
    const rotating = kind === "rotate-host" || kind === "rotate-endpoint";
    if (action.current || (kind !== "stop" && !(rotating ? allowRotation : allowStart))) return;
    if ((kind === "listen" || kind === "rotate-host") && (!activePeer || !selected?.scope)) return;
    if (kind === "stop" && !selector) return;
    if (kind === "connect" && !selected) return;
    const token = Symbol();
    const scope = side === "host" ? selectedKey : undefined;
    const peerTicket = peerRevision.current;
    const present = () => action.current === token && (!scope || peerRevision.current === peerTicket);
    action.current = token;
    revision.current++;
    setOperation(kind);
    setFeedback(null);
    try {
      if (kind === "stop" && selector) {
        await peerConnection.stop(generation, mode, selector);
        if (present()) setFeedback({ message: "Stop confirmed. Start a new peer session to resume.", peerKey: scope });
      } else if (kind === "rotate-host" || kind === "rotate-endpoint") {
        const receipt = kind === "rotate-host" && activePeer && selected?.scope
          ? await peerConnection.rotateHost(generation, activePeer, selected.scope)
          : await peerConnection.rotateEndpoint(generation);
        if (present()) setFeedback({ peerKey: scope, replacementKey: receipt ? `${receipt.endpointId}:${receipt.replacementFingerprint}` : undefined,
          message: receipt ? `Credential rotation confirmed for ${receipt.endpointId}.` : "Credential rotation cancelled." });
      } else {
        const started = kind === "listen" && activePeer && selected?.scope
          ? await peerConnection.listen(generation, mode, activePeer, selected.scope, listenerConsent)
          : kind === "connect" && selected && await peerConnection.connect(generation, mode, selected.value);
        if (present() && !started) setFeedback({ message: "Peer connection cancelled.", peerKey: scope });
      }
    } catch (error) {
      if (present()) {
        const reason = error instanceof Error ? error.message : error;
        const fallback = kind === "stop" ? "The stop could not be confirmed. Check the current session status."
          : kind === "rotate-host" || kind === "rotate-endpoint" ? "Rotation could not be confirmed. Check the host registry before retrying."
            : "The peer connection could not be confirmed. Check the current session status and use a current session file.";
        setFeedback({ message: typeof reason === "string" ? messages.get(reason) ?? fallback : fallback, error: true, peerKey: scope });
      }
    } finally {
      if (rotationStop.current) await rotationStop.current;
      if (action.current === token) {
        action.current = null;
        rotationStop.current = null;
        setReading(undefined);
        setOperation(null);
        setCancelling(false);
        if (kind === "rotate-host") onRegistryChange();
      }
    }
  }

  function cancelRotation() {
    const token = action.current;
    if (!rotationPending || rotationStop.current || token === null) return;
    setCancelling(true);
    const peerTicket = peerRevision.current;
    rotationStop.current = peerConnection.cancelRotation(generation).catch(() => {
      if (action.current === token) {
        rotationStop.current = null;
        setCancelling(false);
        if (peerRevision.current === peerTicket) setFeedback({
          message: "Rotation cancellation could not be confirmed. Use Cancel in any open native dialog.", error: true,
        });
      }
    });
  }

  return <section aria-label="Peer connections" className="space-y-3 border-t border-hairline pt-3">
    <h4 className="font-semibold text-ink-primary">Peer connections</h4>
    <p role="status">{pending ? rotationPending ? "Waiting for the native rotation session…"
      : operation === "stop" ? "Stopping peer collection…" : "Waiting for the native connection approval…"
      : phase === undefined ? "Reading peer collection status…" : phase === null ? "Peer collection status is unavailable." : phaseLabels[phase]}</p>
    <div className="flex flex-wrap items-end gap-3">
      <label className="grid min-w-0 gap-1">
        <span>Connection role</span>
        <Select value={side} disabled={pending} onChange={(event) => {
          setSide(event.target.value === "endpoint" ? "endpoint" : "host");
          setSelection(""); setChoice(undefined); setFeedback(null); setListenerConsent("standard");
        }}><option value="host">Receive from device</option><option value="endpoint">Send from this Mac</option></Select>
      </label>
      <label className="grid min-w-0 gap-1">
        <span>Telemetry type</span>
        <Select value={mode} disabled={pending} onChange={(event) => {
          setMode(event.target.value === "flows" ? "flows" : "counters"); setFeedback(null); setListenerConsent("standard");
        }}><option value="counters">Interface counters</option><option value="flows">Packet-flow metadata</option></Select>
      </label>
      {!!options?.length && <label className="grid min-w-0 gap-1">
        <span>{side === "host" ? "Listener interface and address" : "Collection interface"}</span>
        <Select value={selection} disabled={pending} onChange={(event) => {
          setSelection(event.target.value);
          setListenerConsent("standard");
        }}>
          <option value="">Select an interface</option>
          {options.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
        </Select>
      </label>}
      {!pending && <Button type="button" variant="ghost" size="sm" onClick={() => {
        setSelection(""); setChoice(undefined); setListenerConsent("standard"); setInterfaceAttempt((value) => value + 1);
      }}>Reload interfaces</Button>}
    </div>
    {side === "host" && <label className="flex items-center gap-2">
      <input type="checkbox" checked={listenerConsent === "renew"} disabled={!allowStart || !selected?.scope}
        onChange={(event) => setListenerConsent(event.target.checked ? "renew" : "standard")} />
      Review automatic lease renewal for up to two hours
    </label>}
    {side === "host" && mode === "counters" && <div className="space-y-1">
      <label className="flex items-center gap-2">
        <input type="checkbox" checked={listenerConsent === "deferred_d"} disabled={!allowStart || !selected?.scope}
          aria-describedby={deferredDescription} onChange={(event) => setListenerConsent(event.target.checked ? "deferred_d" : "standard")} />
        Defer D scoring for this counter listener
      </label>
      <p id={deferredDescription} className="text-ink-secondary">Counters can be saved before D scoring finishes. Automatic renewal is unavailable in this mode.</p>
    </div>}
    {options === undefined && <p role="status">Reading interfaces…</p>}
    {options === null && <p role="alert">Interfaces could not be loaded. Reload interfaces to retry.</p>}
    {options?.length === 0 && <p role="status">No eligible interfaces are available for this role.</p>}
    {side === "host" && <p className="break-all">{activePeer ? <>Selected endpoint <code>{activePeer.endpoint_id}</code></>
      : "Open an enrolled device above to receive its telemetry or rotate its credential."}</p>}
    <div className="flex flex-wrap gap-2">
      <Button type="button" size="sm" disabled={!allowStart || !selected}
        onClick={() => void execute(side === "host" ? "listen" : "connect")}>
        {side === "host" ? `Open ${mode === "counters" ? "counter" : "flow"} listener` : `Connect for ${mode}`}
      </Button>
      {phase != null && phase !== "off" && <Button type="button" size="sm" variant="ghost" disabled={pending}
        onClick={() => void execute("stop")}>Stop {mode === "counters" ? "counter" : "flow"} collection</Button>}
      <Button type="button" size="sm" variant="ghost" disabled={!allowRotation || (side === "host" && !selected)}
        onClick={() => void execute(side === "host" ? "rotate-host" : "rotate-endpoint")}>
        {side === "host" ? "Open credential rotation" : "Open rotation file"}
      </Button>
      {rotationPending && <Button type="button" size="sm" variant="ghost" disabled={cancelling}
        onClick={cancelRotation}>{cancelling ? "Cancelling rotation…" : "Cancel rotation"}</Button>}
    </div>
    {feedback && (!feedback.peerKey || feedback.peerKey === selectedKey || feedback.replacementKey === selectedKey)
      && <p role={feedback.error ? "alert" : "status"}>{feedback.message}</p>}
  </section>;
}
