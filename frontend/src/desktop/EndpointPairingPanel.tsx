/**
 * [INPUT]: Reads enrollment through pairingClient and resolves incident endpoints and exact Fleet identities against the current registry.
 * [OUTPUT]: Presents a registry and responsive inspector, reconciles native enrollment, and links the committed peer to acquisition workflows.
 * [POS]: Devices owns selection and request lifetimes. Native code owns consent, invitations and authorization records.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ChevronRight, Plus, X } from "lucide-react";
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type Ref } from "react";
import { PeerTrainingControls } from "./danie-device/PeerTrainingControls";
import { PeerMonitoringDetails } from "./danie-device/PeerMonitoringDetails";
import { FleetCoverage, type FleetDeviceTarget } from "./danie-device/FleetCoverage";
import { PeerConnectionControls } from "./danie-device/PeerConnectionControls";
import { PeerFlowEvidence } from "./danie-device/PeerFlowEvidence";
import { PeerCounterShadow } from "./danie-device/PeerCounterShadow";
import { PeerCounterHistory } from "./danie-device/PeerCounterHistory";
import { PeerFusionShadow } from "./danie-device/PeerFusionShadow";
import { PeerTwinEvidence } from "./danie-device/PeerTwinEvidence";
import type { FusionTarget } from "./danie-device/peerFusionClient";
import { Button } from "../components/Button";
import { Select } from "../components/primitives";
import {
  MAX_ENROLLED_PEERS, activeInvitationSide, pairingClient, readEnrolledPeers,
  type EnrolledPeer, type PairingHostMethod, type PairingInterface, type PairingJoinMethod, type PairingStatus, type RevocationReceipt,
} from "./pairingClient";
import "./device-workspace.css";

type Props = { generation: number; initialEnrollment?: boolean; initialEndpointId?: string; onOpenMonitoring?: () => void };
type Action =
  | { kind: "interfaces" | "cancel" }
  | { kind: "join"; method?: PairingJoinMethod }
  | { kind: "host"; scope: PairingInterface; method?: PairingHostMethod }
  | { kind: "revoke"; peer: EnrolledPeer };
type Feedback = { area: "pairing" | "registry"; message: string; error?: boolean };
type Recovery = { side: ReturnType<typeof activeInvitationSide>; expired: boolean };
type Registry = { state: "loading" | "ready" | "error"; peers: EnrolledPeer[] | null };
type PeerView = { query: string; filter: string; page: number; selected: string | null };
const initialView: PeerView = { query: "", filter: "all", page: 0, selected: null };

const progress: Record<PairingStatus["phase"], string> = {
  off: "Pairing is off.",
  listening: "Waiting for a device. Share the invitation directly with its operator.",
  enrolling: "Verifying the device. Compare its fingerprint in the native approval dialog.",
  joining: "Waiting for the host operator to confirm this device.",
  paired: "Pairing confirmed by the host.",
  failed: "Enrollment could not be confirmed.",
};
const nativeErrors = new Map([
  ["pairing_dialog_busy", "Finish the open native dialog and try again."],
  ["pairing_busy", "A pairing session is already in progress. Check its status below."],
  ["pairing_peer_credential_changed", "The device credential changed. Review the refreshed registry before revoking it."],
  ["pairing_interface_unavailable", "The address is unavailable. Choose a host interface again."],
  ["pairing_identity_unavailable", "The pairing identity is unavailable in Keychain."],
  ["pairing_workspace_unavailable", "Pairing requires a ready primary workspace on this Mac."],
  ["pairing_qr_unavailable", "The native pairing QR is unavailable. Create another invitation or use a pairing file."],
  ["pairing_text_invalid", "The invitation text is invalid or expired. Ask the host for a fresh invitation."],
  ["pairing_text_unavailable", "The native invitation text dialog could not be opened."],
  ["pairing_camera_unavailable", "No camera scan is available. Open a pairing QR image or invitation file."],
  ["pairing_camera_permission_denied", "Camera access was denied. Open a QR image or allow camera access in macOS System Settings."],
  ["pairing_camera_expired", "The camera scan timed out. Ask the host for a current QR and scan again."],
  ["pairing_camera_multiple_codes", "More than one QR was detected. Show only the host’s pairing QR and scan again."],
]);

function usePeerRegistry(generation: number) {
  const [registry, setRegistry] = useState<Registry>({ state: "loading", peers: null });
  const revision = useRef(0);
  const refresh = useCallback(async () => {
    const ticket = ++revision.current;
    setRegistry((current) => ({ state: "loading", peers: current.peers }));
    try {
      const peers = await readEnrolledPeers(generation);
      if (ticket === revision.current) {
        setRegistry({ state: "ready", peers });
        return peers;
      }
    } catch {
      if (ticket === revision.current) setRegistry((current) => ({ state: "error", peers: current.peers }));
    }
    return undefined;
  }, [generation]);

  useEffect(() => { void refresh(); }, [refresh]);
  useLayoutEffect(() => () => { revision.current++; }, []);

  function commit(receipt: RevocationReceipt) {
    // A list read started before this receipt can still report the old authorization.
    revision.current++;
    setRegistry((current) => ({
      state: "ready",
      peers: current.peers?.map((peer) => peer.endpoint_id === receipt.endpoint_id && peer.fingerprint === receipt.fingerprint
        ? { ...peer, revoked_at_ms: receipt.revoked_at_ms } : peer) ?? null,
    }));
  }
  return { registry, refresh, commit };
}

export function EndpointPairingPanel(props: Props) {
  return <PairingSession key={props.generation} {...props} />;
}

function PairingSession({ generation, initialEnrollment = false, initialEndpointId, onOpenMonitoring }: Props) {
  const { registry, refresh, commit } = usePeerRegistry(generation);
  const [showEnrollment, setShowEnrollment] = useState(initialEnrollment);
  const [showConnections, setShowConnections] = useState<boolean>();
  const [status, setStatus] = useState<PairingStatus | null>();
  const [recovery, setRecovery] = useState<Recovery | null>(null);
  const [interfaces, setInterfaces] = useState<PairingInterface[] | null>(null);
  const [selection, setSelection] = useState("");
  const [operation, setOperation] = useState<Action["kind"] | null>(null);
  const [cameraPending, setCameraPending] = useState(false);
  const [scanStopRequested, setScanStopRequested] = useState(false);
  const [feedback, setFeedback] = useState<Feedback | null>(null);
  const [statusRevision, setStatusRevision] = useState(0);
  const [view, setView] = useState(initialView);
  const [revealIncident, setRevealIncident] = useState(!!initialEndpointId);
  const [fleetSelection, setFleetSelection] = useState<FleetDeviceTarget>();
  const openedRow = useRef<HTMLButtonElement>(null);
  const fleetFocus = useRef(false);
  const action = useRef<symbol | null>(null);
  const cameraStop = useRef<Promise<void> | null>(null);
  const latestStatus = useRef<PairingStatus>();
  const lastSide = useRef<Recovery["side"]>(null);
  const allowReceiptSelection = useRef(!initialEndpointId);
  const pendingReceipt = useRef<{ id: string } | null>(null);
  const epoch = useRef(0);
  const enrollmentId = useId();
  const connectionId = useId();
  const busy = operation !== null;
  const active = activeInvitationSide(status?.phase);
  const expiry = active ? status?.expires_at_ms : null;
  const remaining = useInvitationSeconds(expiry);
  const deadlinePassed = remaining === 0;
  const awaitingRegistry = recovery !== null && recovery.side !== "join" && registry.state !== "ready";
  const canStart = !!status && !active && !busy;
  const canHost = canStart && !awaitingRegistry;
  const incidentEndpoint = revealIncident ? initialEndpointId : undefined;
  const incidentPeer = registry.state === "ready" && incidentEndpoint
    ? registry.peers?.find((peer) => peer.endpoint_id === incidentEndpoint) : undefined;
  const incidentView = incidentPeer && registry.peers ? revealPeer(view, registry.peers, incidentPeer) : undefined;
  const fleetPeer = fleetSelection && findFleetPeer(fleetSelection);
  const fleetView = fleetPeer && registry.peers ? revealPeer(view, registry.peers, fleetPeer) : undefined;
  const visibleView = incidentView ?? fleetView ?? (fleetSelection ? { ...view, selected: null } : view);

  useLayoutEffect(() => {
    if (!incidentView) return;
    setView(incidentView);
    setRevealIncident(false);
    const row = openedRow.current;
    if (row && document.activeElement === row.closest("main")) row.focus();
  }, [incidentView]);

  useLayoutEffect(() => {
    if (!fleetFocus.current || !fleetPeer) return;
    fleetFocus.current = false;
    openedRow.current?.focus();
  }, [fleetSelection, fleetPeer]);

  const refreshRegistry = useCallback(async () => {
    const receipt = pendingReceipt.current;
    const peers = await refresh();
    if (!peers || !receipt || pendingReceipt.current !== receipt) return;
    const peer = peers.find((row) => row.endpoint_id === receipt.id);
    if (peer) {
      pendingReceipt.current = null;
      setView((previous) => revealPeer(previous, peers, peer));
    }
  }, [refresh]);

  function navigate(next: PeerView) {
    allowReceiptSelection.current = false;
    pendingReceipt.current = null;
    setRevealIncident(false);
    fleetFocus.current = false;
    setFleetSelection(undefined);
    setView(next);
  }

  function findFleetPeer(target: FleetDeviceTarget) {
    if (target.generation !== generation || registry.state !== "ready") return undefined;
    return registry.peers?.find(peer => peer.endpoint_id === target.endpointId && peer.fingerprint === target.fingerprint
      && peer.revoked_at_ms === target.revokedAtMs);
  }

  function openFleetDevice(target: FleetDeviceTarget) {
    const peer = findFleetPeer(target);
    if (!peer || !registry.peers) return false;
    navigate(revealPeer(view, registry.peers, peer));
    fleetFocus.current = true;
    setFleetSelection(target);
    return true;
  }

  useLayoutEffect(() => () => { action.current = null; epoch.current++; }, []);

  useEffect(() => {
    if (operation) return;
    let current = true;
    let timer: number;
    const ticket = epoch.current;
    const valid = () => current && epoch.current === ticket;
    async function poll() {
      if (!valid()) return;
      try {
        const next = await pairingClient.status(generation);
        if (!valid()) return;
        setStatus(next);
        const previous = latestStatus.current;
        if (previous?.phase !== next.phase || previous?.committed_endpoint_id !== next.committed_endpoint_id) {
          const side = activeInvitationSide(next.phase);
          if (side) {
            lastSide.current = side;
            setRecovery(null);
          } else if (next.phase === "failed" || (next.phase === "off" && activeInvitationSide(previous?.phase))) {
            const expired = !!activeInvitationSide(previous?.phase) && previous?.expires_at_ms != null
              && previous.expires_at_ms <= Date.now();
            setRecovery({ side: lastSide.current, expired });
            setSelection("");
            setInterfaces(null);
            void refreshRegistry();
          } else if (next.phase === "paired") {
            setRecovery(!next.committed_endpoint_id && lastSide.current === "host"
              ? { side: "host", expired: false } : null);
            setFeedback((current) => current?.area === "pairing" ? null : current);
          }
          pendingReceipt.current = next.committed_endpoint_id && allowReceiptSelection.current
            ? { id: next.committed_endpoint_id } : null;
          if (next.phase === "paired") void refreshRegistry();
        }
        latestStatus.current = next;
      } catch {
        if (valid()) setStatus(null);
      }
      if (valid()) timer = window.setTimeout(poll, 900);
    }
    void poll();
    return () => { current = false; window.clearTimeout(timer); };
  }, [generation, operation, refreshRegistry, statusRevision]);

  function stopCamera() {
    const token = action.current;
    if (!cameraPending || cameraStop.current || token === null) return;
    setScanStopRequested(true);
    cameraStop.current = pairingClient.cancel(generation).catch(() => {
      if (action.current === token) {
        cameraStop.current = null;
        setScanStopRequested(false);
        setFeedback({ area: "pairing", error: true, message: "The scan stop could not be confirmed. Use Cancel in any open native dialog." });
      }
    });
  }

  async function execute(command: Action) {
    if (action.current) return;
    if ((command.kind === "host" || command.kind === "interfaces") && !canHost) return;
    if (command.kind === "join" && !canStart) return;
    setRevealIncident(false);
    const token = Symbol();
    action.current = token;
    epoch.current++;
    if (command.kind === "host" || command.kind === "join" || command.kind === "cancel") {
      pendingReceipt.current = null;
      if (command.kind !== "cancel") allowReceiptSelection.current = true;
    }
    setFeedback(null);
    setOperation(command.kind);
    const isCamera = command.kind === "join" && command.method === "camera";
    if (isCamera) setCameraPending(true);
    const current = () => action.current === token;
    try {
      switch (command.kind) {
        case "interfaces": {
          setSelection("");
          setInterfaces(null);
          const options = await pairingClient.interfaces(generation);
          if (current()) setInterfaces(options);
          break;
        }
        case "host":
        case "join": {
          const started = command.kind === "host"
            ? await pairingClient.host(generation, command.scope, command.method) : await pairingClient.join(generation, command.method);
          if (!current()) return;
          if (started) {
            lastSide.current = command.kind;
            setRecovery(null);
            latestStatus.current = undefined;
            setStatus(undefined);
          } else {
            setFeedback({ area: "pairing", message: command.kind === "host"
              ? "Invitation creation cancelled." : isCamera ? "Camera pairing cancelled." : "Opening the invitation was cancelled." });
          }
          break;
        }
        case "cancel":
          await pairingClient.cancel(generation);
          if (current()) {
            latestStatus.current = undefined;
            setStatus(undefined);
            setSelection("");
            setInterfaces(null);
            setRecovery({ side: active, expired: deadlinePassed });
            if (deadlinePassed) setShowEnrollment(true);
            setFeedback({ area: "pairing", message: "Pairing session closed." });
            void refresh();
          }
          break;
        case "revoke": {
          const receipt = await pairingClient.revoke(generation, command.peer);
          if (!current()) return;
          if (receipt) commit(receipt);
          setFeedback({ area: "registry", message: receipt ? "Device revoked." : "Revocation cancelled." });
          break;
        }
      }
    } catch (failure) {
      if (!current()) return;
      const reason = failure === "pairing_invitation_unavailable" && command.kind === "join" && command.method === "qr"
        ? "The QR image could not be opened. Ask the host for a fresh pairing QR image."
        : failure === "pairing_invitation_unavailable" && command.kind === "join" && (command.method ?? "file") === "file"
        ? "The invitation file could not be opened. Ask the host for a fresh invitation file."
        : failure === "pairing_invitation_unavailable" && command.kind === "host" && (command.method ?? "file") === "file"
          ? "The invitation file could not be saved. Choose a new filename in a writable folder."
          : typeof failure === "string" ? nativeErrors.get(failure) : undefined;
      const registryAction = command.kind === "revoke";
      const fallback = registryAction
        ? "Revocation could not be confirmed. Check the refreshed registry before trying again."
        : command.kind === "interfaces" ? "Host interfaces could not be loaded. Choose a host interface to retry."
          : "The pairing result is uncertain. Check pairing status and the host’s registry before trying again.";
      setFeedback({ area: registryAction ? "registry" : "pairing", error: true, message: reason ?? fallback });
      if (command.kind !== "interfaces" && (!reason || failure === "pairing_peer_credential_changed")) {
        if (command.kind === "host" || command.kind === "join" || command.kind === "cancel") {
          if (command.kind !== "cancel") lastSide.current = command.kind;
          setRecovery({ side: lastSide.current, expired: deadlinePassed });
          setSelection("");
          setInterfaces(null);
          setStatus(undefined);
        }
        void refresh();
      }
    } finally {
      if (isCamera && cameraStop.current) await cameraStop.current;
      if (current()) {
        action.current = null;
        setOperation(null);
        if (isCamera) {
          cameraStop.current = null;
          setCameraPending(false);
          setScanStopRequested(false);
        }
        setStatusRevision((value) => value + 1);
      }
    }
  }

  const selectedScope = selection === "" ? undefined : interfaces?.[Number(selection)];
  const selectedPeer = registry.state === "ready"
    ? registry.peers?.find((peer) => peer.endpoint_id === visibleView.selected && peer.revoked_at_ms === null) : undefined;
  return (
    <section aria-label="Device enrollment and authorization" className="device-workspace min-w-0 text-body-sm text-ink-secondary">
      <div className="min-w-0 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-display text-h3 font-semibold text-ink-primary">Enrolled devices</h2>
            <p>This Mac’s local peer registry</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="ghost" size="sm" disabled={registry.state === "loading" || busy}
              onClick={() => void refreshRegistry()}>Refresh enrolled devices</Button>
            <Button type="button" size="sm" aria-expanded={showEnrollment} aria-controls={enrollmentId}
              onClick={() => setShowEnrollment(!showEnrollment)}>
              {!showEnrollment && <Plus size={14} aria-hidden="true" />}
              {showEnrollment ? "Close enrollment" : "Add device"}
            </Button>
          </div>
        </div>
        <section aria-label="Endpoint pairing" className="device-enrollment">
          <div className="device-enrollment-status">
            <h3 className="font-semibold text-ink-primary">Endpoint pairing</h3>
            <p role="status">{deadlinePassed && status?.phase === "listening" ? "The native listener is still open." : status ? progress[status.phase] : status === null
              ? "Pairing status is unavailable. Checking again…" : "Reading pairing status…"}</p>
          </div>
          {expiry != null && remaining !== null && remaining > 0 && <p>Invitation expires <PeerTime milliseconds={expiry} />.
            {" "}<span className="tabular-nums">{Math.floor(remaining / 60)}:{String(remaining % 60).padStart(2, "0")} remaining</span></p>}
          {(deadlinePassed || recovery?.expired) && <p role="status">Invitation expired.</p>}
          {deadlinePassed && <p>Wait for the pairing result or close this session to stop it.</p>}
          {!active && recovery && <p>{recovery.side === "host"
            ? "Check the device’s SHA-256 fingerprint in this Mac’s enrolled devices. If it is missing, choose a host interface and create a new invitation."
            : "Ask the host operator to check the device’s SHA-256 fingerprint in enrolled devices and share a new invitation if needed."}</p>}
          {awaitingRegistry && <p role="status">{registry.state === "error"
            ? "Refresh enrolled devices to retry the registry read before creating another invitation."
            : "Checking enrolled devices before creating another invitation."}</p>}
          {status?.phase === "paired" && !status.committed_endpoint_id && <p role="status">
            The host’s registry holds the enrollment record. Refresh enrolled devices on the host to see it.
          </p>}
          {status?.phase === "paired" && status.committed_endpoint_id && registry.state === "ready"
            && !registry.peers?.some((peer) => peer.endpoint_id === status.committed_endpoint_id) && <p role="status">
              This registry does not list the confirmed device. Refresh enrolled devices to check again.
            </p>}
          {status?.fingerprint && <p className="break-all">Ask the host operator to compare this Mac’s public SHA-256 fingerprint
            with the one in the approval dialog. <code>{status.fingerprint}</code></p>}
          {active && <Button type="button" variant="ghost" size="sm" disabled={busy}
            onClick={() => void execute({ kind: "cancel" })}>{deadlinePassed ? "Close expired session" : "Cancel pairing"}</Button>}
          <div id={enrollmentId} hidden={!showEnrollment}>
            {showEnrollment && !active && (
              <>
                <p className="device-enrollment-note">Enrollment verifies a device’s identity. Starting counters or flow collection requires separate native approval.</p>
                <div className="device-enrollment-actions">
                  <div className="min-w-0 space-y-2">
                    <h4 className="font-semibold text-ink-primary">Host a device</h4>
                    <p>Choose an address on this Mac and share the invitation privately. Send QR and text invitation codes separately.</p>
                    <Button type="button" size="sm" variant="ghost" disabled={!canHost}
                      onClick={() => void execute({ kind: "interfaces" })}>Choose host interface</Button>
                    {interfaces !== null && (interfaces.length > 0 ? (
                      <label className="flex min-w-0 flex-col gap-1">
                        <span>Host interface and address</span>
                        <Select value={selection} className="w-full min-w-0 text-ink-primary" disabled={!canHost}
                          onChange={(event) => setSelection(event.target.value)}>
                          <option value="">Select an address</option>
                          {interfaces.map((scope, index) => <option key={`${scope.interface_id}/${scope.address}`} value={index}>
                            {scope.label} · {scope.address}
                          </option>)}
                        </Select>
                      </label>
                    ) : <p role="status">No supported local interface addresses found.</p>)}
                    {selectedScope && <div className="flex flex-wrap gap-2">
                      <Button type="button" size="sm" disabled={!canHost}
                        onClick={() => void execute({ kind: "host", scope: selectedScope })}>Create invitation</Button>
                      <Button type="button" variant="ghost" size="sm" disabled={!canHost}
                        onClick={() => void execute({ kind: "host", scope: selectedScope, method: "qr" })}>Show pairing QR</Button>
                      <Button type="button" variant="ghost" size="sm" disabled={!canHost}
                        onClick={() => void execute({ kind: "host", scope: selectedScope, method: "text" })}>Show invitation text</Button>
                    </div>}
                  </div>
                  <div className="min-w-0 space-y-2">
                    <h4 className="font-semibold text-ink-primary">Join a host</h4>
                    <p>Verify the host fingerprint in the native dialog. QR and text invitations require the host’s separate eight-digit code.</p>
                    <div className="device-join-methods">
                      <Button type="button" size="sm" variant="ghost" disabled={!canStart}
                        onClick={() => void execute({ kind: "join" })}>Open pairing invitation</Button>
                      <Button type="button" size="sm" variant="ghost" disabled={!canStart}
                        onClick={() => void execute({ kind: "join", method: "qr" })}>Open pairing QR image</Button>
                      <Button type="button" size="sm" variant="ghost" disabled={!canStart}
                        onClick={() => void execute({ kind: "join", method: "camera" })}>Scan pairing QR</Button>
                      <Button type="button" size="sm" variant="ghost" disabled={!canStart}
                        onClick={() => void execute({ kind: "join", method: "text" })}>Enter invitation text</Button>
                    </div>
                  </div>
                </div>
              </>
            )}
          </div>
          {operation && operation !== "revoke" && <p role="status">{cameraPending ? "Waiting for native camera pairing…"
            : operation === "interfaces" ? "Reading host interfaces…"
            : operation === "cancel" ? "Cancelling pairing…" : "Waiting for the native pairing dialog…"}</p>}
          {cameraPending && <Button type="button" variant="ghost" size="sm" disabled={scanStopRequested}
            onClick={stopCamera}>{scanStopRequested ? "Stopping scan…" : "Stop camera scan"}</Button>}
          {(operation === "host" || operation === "join") && <p>Use Cancel in the native dialog to stop.</p>}
          {feedback?.area === "pairing" && <p role={feedback.error ? "alert" : "status"}>{feedback.message}</p>}
        </section>
        {operation === "revoke" && <p role="status">Waiting for native revocation approval…</p>}
        {feedback?.area === "registry" && <p role={feedback.error ? "alert" : "status"}>{feedback.message}</p>}
        {registry.state === "loading" && <p role="status">{registry.peers ? "Refreshing enrolled devices…" : "Reading enrolled devices…"}</p>}
        {registry.state === "error" && <p role="alert">Enrolled devices could not be loaded. {registry.peers?.length ? "Showing the last read. Refresh before revoking a device." : "Refresh enrolled devices to retry."}</p>}
        {registry.state === "ready" && registry.peers?.length === 0 && <p role="status">No devices are enrolled in this workspace.</p>}
        {registry.state === "ready" && incidentEndpoint && !incidentPeer &&
          <p role="status">The incident’s endpoint record is unavailable in this workspace.</p>}
        {fleetSelection && !fleetPeer && registry.state !== "loading" &&
          <p role="status">The opened Fleet device record is no longer available in the current registry.</p>}
        {registry.peers && registry.peers.length > 0 && (
          <PeerList generation={generation} peers={registry.peers} view={visibleView} navigate={navigate}
            focusRow={incidentView || fleetPeer ? openedRow : undefined} disabled={busy || registry.state !== "ready"}
            revoke={(peer) => void execute({ kind: "revoke", peer })} />
        )}
      </div>
      <section aria-label="Observation availability" className="device-observations">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="font-semibold text-ink-primary">Device observations</h3>
            <p>Open a device to review its monitoring approvals and counter evidence.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {onOpenMonitoring && <Button type="button" size="sm" variant="ghost" onClick={onOpenMonitoring}>Monitor this Mac</Button>}
            <Button type="button" size="sm" variant="ghost" aria-expanded={!!showConnections} aria-controls={connectionId}
              onClick={() => setShowConnections((value) => !value)}>{showConnections ? "Hide peer connections" : "Peer connection controls"}</Button>
          </div>
        </div>
        <FleetCoverage generation={generation} onOpenDevice={openFleetDevice} />
        <div id={connectionId} hidden={!showConnections}>
          {showConnections !== undefined && <PeerConnectionControls generation={generation} peer={selectedPeer} disabled={busy || !!active}
            onRegistryChange={() => void refreshRegistry()} />}
        </div>
      </section>
    </section>
  );
}

const PAGE_SIZE = 10;
const MAX_SEARCH_LENGTH = 64;
function matchesQuery(peer: EnrolledPeer, query: string) {
  const needle = query.trim().toLowerCase();
  return peer.endpoint_id.includes(needle) || peer.fingerprint.includes(needle);
}
function matchesAuthorization(peer: EnrolledPeer, filter: string) {
  return filter === "all" || (filter === "revoked") === (peer.revoked_at_ms !== null);
}
function filterPeers(peers: EnrolledPeer[], query: string, filter: string) {
  return peers.filter((peer) => matchesAuthorization(peer, filter) && matchesQuery(peer, query));
}
function revealPeer(view: PeerView, peers: EnrolledPeer[], peer: EnrolledPeer): PeerView {
  const query = matchesQuery(peer, view.query) ? view.query : "";
  const filter = matchesAuthorization(peer, view.filter) ? view.filter : "all";
  const index = filterPeers(peers, query, filter).indexOf(peer);
  return { query, filter, page: Math.floor(index / PAGE_SIZE), selected: peer.endpoint_id };
}

function PeerList({ generation, peers, view, navigate, focusRow, disabled, revoke }: {
  generation: number; peers: EnrolledPeer[]; view: PeerView; navigate: (view: PeerView) => void;
  focusRow?: Ref<HTMLButtonElement>; disabled: boolean; revoke: (peer: EnrolledPeer) => void;
}) {
  const { query, filter, page, selected } = view;
  const detailPrefix = useId();
  const filtered = filterPeers(peers, query, filter);
  const pages = Math.ceil(filtered.length / PAGE_SIZE);
  const currentPage = Math.max(0, Math.min(page, pages - 1));
  const start = currentPage * PAGE_SIZE;
  const visiblePeers = filtered.slice(start, start + PAGE_SIZE);
  const inspected = visiblePeers.find((peer) => peer.endpoint_id === selected);
  const detailId = `${detailPrefix}-record`;
  const rowId = (endpointId: string) => `${detailPrefix}-row-${endpointId}`;
  function changePage(page: number) { navigate({ ...view, page, selected: null }); }
  function closeRecord(peer: EnrolledPeer) {
    document.getElementById(rowId(peer.endpoint_id))?.focus();
    navigate({ ...view, selected: null });
  }

  return (
    <div className="device-browser">
      <div className="device-registry">
        <div className="device-registry-toolbar">
          <p className="tabular-nums">{peers.length} of {MAX_ENROLLED_PEERS} registry records{peers.length === MAX_ENROLLED_PEERS ? " · Registry limit reached" : ""}</p>
          <label className="grid min-w-0 gap-1">
            <span>Search devices</span>
            <input type="search" placeholder="Endpoint ID or SHA-256 fingerprint" value={query} maxLength={MAX_SEARCH_LENGTH}
              className="w-full min-w-0 rounded-md border border-hairline bg-surface-1 px-3 py-1.5 text-ink-primary focus-visible:outline-accent-500"
              onChange={(event) => navigate({ ...view, query: event.target.value.slice(0, MAX_SEARCH_LENGTH), page: 0, selected: null })} />
          </label>
          <label className="device-registry-filter min-w-0">
            <span>Authorization</span>
            <Select value={filter} onChange={(event) => navigate({ ...view, filter: event.target.value, page: 0, selected: null })}>
              <option value="all">All devices</option><option value="enrolled">Enrolled</option><option value="revoked">Revoked</option>
            </Select>
          </label>
        </div>
        {filtered.length === 0 ? <p role="status" className="device-registry-summary">No devices match this search and filter.</p> : (
          <>
            <p role="status" className="device-registry-summary">Showing {start + 1}–{Math.min(start + PAGE_SIZE, filtered.length)} of {filtered.length} devices</p>
            <ul aria-label="Device registry" className="device-registry-list">
              {visiblePeers.map((peer) => {
                const expanded = selected === peer.endpoint_id;
                const revoked = peer.revoked_at_ms !== null;
                return (
                  <li key={peer.endpoint_id} className="min-w-0">
                    <button type="button" id={rowId(peer.endpoint_id)} aria-expanded={expanded}
                      aria-controls={expanded ? detailId : undefined} ref={expanded ? focusRow : undefined}
                      aria-label={`Details for ${peer.endpoint_id}, ${revoked ? "revoked" : "enrolled"}`}
                      className="device-registry-row"
                      onClick={() => navigate({ ...view, selected: expanded ? null : peer.endpoint_id })}>
                      <code title={peer.endpoint_id}>{peer.endpoint_id.slice(0, 8)}…{peer.endpoint_id.slice(-12)}</code>
                      <span className={revoked ? "text-risk-critical" : "text-ink-secondary"}>{revoked ? "Revoked" : "Enrolled"}</span>
                      <ChevronRight size={15} aria-hidden="true" />
                    </button>
                  </li>
                );
              })}
            </ul>
            {pages > 1 && <nav aria-label="Device pages" className="device-registry-pagination">
              <Button type="button" variant="ghost" size="sm" disabled={currentPage === 0}
                onClick={() => changePage(currentPage - 1)}>Previous page</Button>
              <span>Page {currentPage + 1} of {pages}</span>
              <Button type="button" variant="ghost" size="sm" disabled={currentPage + 1 >= pages}
                onClick={() => changePage(currentPage + 1)}>Next page</Button>
            </nav>}
          </>
        )}
      </div>
      {inspected ? (
        <section id={detailId} aria-label="Selected device record" className="device-inspector">
          <div className="flex min-w-0 items-center justify-between gap-2">
            <h3 className="font-semibold text-ink-primary">Device record</h3>
            <Button type="button" size="sm" variant="ghost" aria-label="Close device record" onClick={() => closeRecord(inspected)}>
              <X size={15} aria-hidden="true" />
            </Button>
          </div>
          <dl className="device-identity">
            <div><dt>Endpoint ID</dt><dd><code>{inspected.endpoint_id}</code></dd></div>
            <div><dt>SHA-256 fingerprint</dt><dd><code>{inspected.fingerprint}</code></dd></div>
            <div><dt>Enrolled</dt><dd><PeerTime milliseconds={inspected.enrolled_at_ms} /></dd></div>
            {inspected.revoked_at_ms !== null && <div><dt>Revoked</dt><dd><PeerTime milliseconds={inspected.revoked_at_ms} /></dd></div>}
          </dl>
          <PeerAnalysis key={`${generation}:${inspected.endpoint_id}:${inspected.fingerprint}:${inspected.revoked_at_ms ?? "active"}`}
            generation={generation} peer={inspected} disabled={disabled} />
          {inspected.revoked_at_ms === null && <div className="device-inspector-revocation">
            <p>Revoking this identity withdraws this Mac’s peer authorization.</p>
            <Button type="button" size="sm" variant="danger" disabled={disabled}
              onClick={() => revoke(inspected)}>Revoke device</Button>
          </div>}
        </section>
      ) : (
        <div className="device-inspector device-inspector-empty">
          <h3 className="font-semibold text-ink-primary">Device record</h3>
          <p>Select a device to inspect its credential and observation history.</p>
        </div>
      )}
    </div>
  );
}

function PeerAnalysis({ generation, peer, disabled }: { generation: number; peer: EnrolledPeer; disabled: boolean }) {
  const [selectedEvidence, setSelectedEvidence] = useState<FusionTarget | null>(null);
  const { endpoint_id: endpointId, fingerprint, revoked_at_ms } = peer;
  const revoked = revoked_at_ms !== null;
  const selectCounter = revoked ? undefined : (evidenceId: string) => setSelectedEvidence({ evidenceId, source: "counter" });
  const selectFlow = revoked ? undefined : (evidenceId: string) => setSelectedEvidence({ evidenceId, source: "flow" });
  return <>
    <PeerMonitoringDetails generation={generation} endpointId={endpointId} fingerprint={fingerprint}
      revoked={revoked} disabled={disabled} onSelectEvidence={selectCounter} />
    <PeerCounterHistory generation={generation} endpointId={endpointId} fingerprint={fingerprint}
      revoked={revoked} onSelectEvidence={selectCounter} />
    {!revoked && <PeerTrainingControls generation={generation} endpointId={endpointId} fingerprint={fingerprint} disabled={disabled} />}
    <PeerFlowEvidence generation={generation} endpointId={endpointId} fingerprint={fingerprint} revoked={revoked}
      onSelectEvidence={selectFlow} />
    <PeerTwinEvidence generation={generation} endpointId={endpointId} fingerprint={fingerprint} revoked={revoked} />
    <PeerCounterShadow generation={generation} endpointId={endpointId} onSelectEvidence={selectCounter} />
    {!revoked && <PeerFusionShadow generation={generation} endpointId={endpointId} credentialRevision={fingerprint}
      selectedEvidence={selectedEvidence} />}
  </>;
}

function useInvitationSeconds(expiry: number | null | undefined) {
  const [, tick] = useState(0);
  const remaining = expiry == null ? null : Math.max(0, Math.ceil((expiry - Date.now()) / 1000));
  useEffect(() => {
    if (expiry == null || !remaining) return;
    const timer = window.setTimeout(() => tick((value) => value + 1), Math.min(1000, Math.max(0, expiry - Date.now())));
    return () => window.clearTimeout(timer);
  }, [expiry, remaining]);
  return remaining;
}

function PeerTime({ milliseconds }: { milliseconds: number }) {
  const time = new Date(milliseconds);
  return Number.isFinite(time.getTime())
    ? <time dateTime={time.toISOString()}>{time.toLocaleString()}</time> : <>{milliseconds} ms since Unix epoch</>;
}
