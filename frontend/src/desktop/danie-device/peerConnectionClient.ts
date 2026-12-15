/**
 * [INPUT]: Takes native interface choices, the ready generation, an enrolled peer and the selected listener consent mode.
 * [OUTPUT]: Validates peer- and source-scoped session phases, stop receipts, connection outcomes and rotation receipts.
 * [POS]: Calls fixed peer telemetry and credential rotation commands. Native code retains descriptor and key custody.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { parsePairingInterface, type EnrolledPeer, type PairingInterface } from "../pairingClient";

export const peerPhases = ["off", "awaiting_endpoint", "connecting", "collector_starting", "renewing", "monitoring", "reconnecting", "disconnected",
  "source_unavailable", "permission_denied", "consent_expired", "retired"] as const;
export type PeerPhase = typeof peerPhases[number];
export type PeerMode = "counters" | "flows";
export type PeerListenerConsent = "standard" | "renew" | "deferred_d";
export type PeerSessionSelector =
  | { role: "endpoint" }
  | { role: "host"; endpointId: string; credentialRevision: string };

const listenCommands = { counters: "endpoint_telemetry_listen", flows: "endpoint_flow_listen" } as const;
const connectCommands = { counters: "endpoint_telemetry_connect", flows: "endpoint_flow_connect" } as const;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const keyDigest = /^[0-9a-f]{64}$/;

function requireResult(condition: unknown): asserts condition {
  if (!condition) throw new Error("Invalid native peer session result");
}

function fields(reply: unknown, expected: string[]): Record<string, unknown> {
  requireResult(reply !== null && typeof reply === "object" && !Array.isArray(reply)
    && Object.keys(reply).length === expected.length
    && expected.every((name) => Object.prototype.hasOwnProperty.call(reply, name)));
  return reply as Record<string, unknown>;
}

function positiveInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function digest(value: unknown): value is string {
  return typeof value === "string" && value.length === 64 && keyDigest.test(value);
}

function endpointId(value: string) {
  return value.length === 36 && uuid.test(value) && value[14] === "4";
}

function scopeArgs(generation: number, peer: EnrolledPeer, scope: PairingInterface) {
  const { interface_id, address } = parsePairingInterface(scope);
  requireResult(positiveInteger(generation) && peer.revoked_at_ms === null
    && endpointId(peer.endpoint_id) && digest(peer.fingerprint));
  return { generation, endpointId: peer.endpoint_id, interfaceId: interface_id, address };
}

function sessionArgs(generation: number, mode: PeerMode, selector: PeerSessionSelector) {
  requireResult(positiveInteger(generation));
  if (selector.role === "host") {
    requireResult(endpointId(selector.endpointId) && digest(selector.credentialRevision));
  }
  return { generation, mode, ...selector };
}

async function started(command: string, args: Record<string, unknown>): Promise<boolean> {
  const reply = await invoke<unknown>(command, args);
  requireResult(typeof reply === "boolean");
  return reply;
}

async function completed(command: string, generation: number): Promise<void> {
  requireResult(positiveInteger(generation));
  requireResult(await invoke<unknown>(command, { generation }) === null);
}

function rotationReceipt(reply: unknown, expected?: { generation: number; peer: EnrolledPeer }) {
  if (reply === null) return null;
  const { scope, runtime_generation, current_fingerprint, replacement_fingerprint, rotated_at_ms } = fields(reply,
    ["scope", "runtime_generation", "current_fingerprint", "replacement_fingerprint", "rotated_at_ms"]);
  const ids = fields(scope, ["installation_id", "workspace_id", "organization_id", "endpoint_id"]);
  const endpointId = ids.endpoint_id;
  requireResult(typeof endpointId === "string" && endpointId[14] === "4"
    && Object.values(ids).every((id) => typeof id === "string" && id.length === 36 && uuid.test(id))
    && positiveInteger(runtime_generation) && positiveInteger(rotated_at_ms)
    && digest(current_fingerprint) && digest(replacement_fingerprint) && current_fingerprint !== replacement_fingerprint);
  if (expected) requireResult(runtime_generation === expected.generation && endpointId === expected.peer.endpoint_id
    && current_fingerprint === expected.peer.fingerprint);
  return { endpointId, replacementFingerprint: replacement_fingerprint };
}

export const peerConnection = {
  async status(generation: number, mode: PeerMode, selector: PeerSessionSelector): Promise<PeerPhase> {
    const reply = await invoke<unknown>("endpoint_telemetry_status", sessionArgs(generation, mode, selector));
    const phase = peerPhases.find((entry) => entry === reply);
    requireResult(phase !== undefined);
    return phase;
  },
  async stop(generation: number, mode: PeerMode, selector: PeerSessionSelector): Promise<void> {
    requireResult(await invoke<unknown>("endpoint_telemetry_stop", sessionArgs(generation, mode, selector)) === null);
  },
  listen(generation: number, mode: PeerMode, peer: EnrolledPeer, scope: PairingInterface, consent: PeerListenerConsent = "standard") {
    requireResult(consent !== "deferred_d" || mode === "counters");
    return started(listenCommands[mode], { ...scopeArgs(generation, peer, scope), credentialRevision: peer.fingerprint,
      ...(consent === "renew" && { renew: true }), ...(consent === "deferred_d" && { deferredD: true }) });
  },
  connect(generation: number, mode: PeerMode, interfaceId: string): Promise<boolean> {
    requireResult(positiveInteger(generation) && /^[1-9]\d{0,9}:[^\r\n\0]+$/.test(interfaceId));
    return started(connectCommands[mode], { generation, interfaceId });
  },
  async rotateHost(generation: number, peer: EnrolledPeer, scope: PairingInterface) {
    const args = scopeArgs(generation, peer, scope);
    return rotationReceipt(await invoke<unknown>("endpoint_rotation_listen", args), { generation, peer });
  },
  async rotateEndpoint(generation: number) {
    requireResult(positiveInteger(generation));
    return rotationReceipt(await invoke<unknown>("endpoint_rotation_connect", { generation }));
  },
  cancelRotation: (generation: number) => completed("endpoint_rotation_cancel", generation),
};
