/**
 * [INPUT]: Reads generation-scoped native pairing results for file, QR, camera and long invitation text enrollment.
 * [OUTPUT]: Validates registry reads, invitation state, interface scope and credential-bound revocation receipts.
 * [POS]: Validates the native enrollment boundary for Devices and the workspace shell.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export const MAX_ENROLLED_PEERS = 256;

export type EnrolledPeer = {
  endpoint_id: string;
  fingerprint: string;
  enrolled_at_ms: number;
  revoked_at_ms: number | null;
};
export type PairingStatus = (
  | { phase: "joining"; fingerprint: string }
  | { phase: "off" | "listening" | "enrolling" | "paired" | "failed"; fingerprint: null }
) & { committed_endpoint_id?: string | null; expires_at_ms?: number | null };
export type PairingInterface = { interface_id: string; label: string; address: string };
export type PairingHostMethod = "file" | "qr" | "text";
export type PairingJoinMethod = PairingHostMethod | "camera";
export type RevocationReceipt = { endpoint_id: string; fingerprint: string; revoked_at_ms: number };

export function activeInvitationSide(phase: PairingStatus["phase"] | undefined) {
  if (phase === "joining") return "join";
  if (phase === "listening" || phase === "enrolling") return "host";
  return null;
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const digest = /^[0-9a-f]{64}$/;

function requireResult(condition: unknown): asserts condition {
  if (!condition) throw new Error("Invalid native pairing result");
}

function fields(value: unknown, names: string[], optional: string[] = []): Record<string, unknown> {
  requireResult(value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).every((name) => names.includes(name) || optional.includes(name))
    && names.every((name) => Object.prototype.hasOwnProperty.call(value, name)));
  return value as Record<string, unknown>;
}

function timestamp(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function fingerprint(value: unknown): value is string {
  return typeof value === "string" && digest.test(value);
}

function privateAddress(value: string): boolean {
  if (/^f[cd][0-9a-f]{2}:/.test(value)) {
    try {
      return new URL(`http://[${value}]/`).hostname === `[${value}]`;
    } catch {
      return false;
    }
  }
  const octets = value.split(".");
  if (octets.length !== 4 || !octets.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)) return false;
  const [a, b] = octets.map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

export function parsePairingInterface(value: unknown): PairingInterface {
  const { interface_id, label, address } = fields(value, ["interface_id", "label", "address"]);
  requireResult(typeof interface_id === "string" && typeof label === "string" && typeof address === "string");
  const index = interface_id.split(":", 1)[0];
  requireResult(/^[1-9]\d{0,9}$/.test(index) && Number(index) <= 0xffffffff
    && interface_id === `${index}:${label}` && label.length > 0 && !label.includes("\0")
    && new TextEncoder().encode(label).length <= 15 && privateAddress(address));
  return { interface_id, label, address };
}

async function pairingStarted(command: string, args: Record<string, unknown>) {
  const result = await invoke<unknown>(command, args);
  requireResult(typeof result === "boolean");
  return result;
}

export async function readEnrolledPeers(generation: number): Promise<EnrolledPeer[]> {
  const rows = await invoke<unknown>("pairing_list_peers", { generation });
  requireResult(Array.isArray(rows) && rows.length <= MAX_ENROLLED_PEERS);
  const ids = new Set<string>();
  const fingerprints = new Set<string>();
  return Array.from(rows, (value: unknown) => {
    const peer = fields(value, ["endpoint_id", "fingerprint", "enrolled_at_ms", "revoked_at_ms"]);
    const { endpoint_id, enrolled_at_ms, revoked_at_ms } = peer;
    requireResult(typeof endpoint_id === "string" && uuid.test(endpoint_id) && fingerprint(peer.fingerprint)
      && timestamp(enrolled_at_ms) && (revoked_at_ms === null || timestamp(revoked_at_ms))
      && !ids.has(endpoint_id) && !fingerprints.has(peer.fingerprint));
    ids.add(endpoint_id);
    fingerprints.add(peer.fingerprint);
    return { endpoint_id, fingerprint: peer.fingerprint, enrolled_at_ms, revoked_at_ms };
  });
}

export const pairingClient = {
  async status(generation: number): Promise<PairingStatus> {
    const result = await invoke<unknown>("pairing_status", { generation });
    const reply = fields(result, ["phase", "fingerprint"], ["committed_endpoint_id", "expires_at_ms"]);
    const { phase, fingerprint: value, committed_endpoint_id, expires_at_ms } = reply;
    requireResult(phase === "off" || phase === "listening" || phase === "enrolling"
      || phase === "joining" || phase === "paired" || phase === "failed");
    const details: Pick<PairingStatus, "committed_endpoint_id" | "expires_at_ms"> = {};
    if ("committed_endpoint_id" in reply) {
      requireResult(committed_endpoint_id === null || (phase === "paired"
        && typeof committed_endpoint_id === "string" && uuid.test(committed_endpoint_id)));
      details.committed_endpoint_id = committed_endpoint_id;
    }
    if ("expires_at_ms" in reply) {
      requireResult(expires_at_ms === null || ((activeInvitationSide(phase) !== null
        || (phase === "paired" && typeof committed_endpoint_id === "string"))
        && timestamp(expires_at_ms)));
      details.expires_at_ms = expires_at_ms;
    }
    if (phase === "joining") {
      requireResult(fingerprint(value));
      return { phase, fingerprint: value, ...details };
    }
    requireResult(value === null);
    return { phase, fingerprint: null, ...details };
  },

  async interfaces(generation: number): Promise<PairingInterface[]> {
    const result = await invoke<unknown>("pairing_interfaces", { generation });
    requireResult(Array.isArray(result) && result.length <= 32);
    const options = Array.from(result, parsePairingInterface);
    requireResult(new Set(options.map((scope) => `${scope.interface_id}/${scope.address}`)).size === options.length);
    return options;
  },

  async host(generation: number, scope: PairingInterface, method: PairingHostMethod = "file"): Promise<boolean> {
    const { interface_id, address } = parsePairingInterface(scope);
    const command = { file: "pairing_host", qr: "pairing_host_qr", text: "pairing_host_text" }[method];
    return pairingStarted(command, { generation, interfaceId: interface_id, address });
  },

  join(generation: number, method: PairingJoinMethod = "file"): Promise<boolean> {
    const command = { file: "pairing_join", qr: "pairing_join_qr", camera: "pairing_join_camera",
      text: "pairing_join_text" }[method];
    return pairingStarted(command, { generation });
  },

  async cancel(generation: number): Promise<void> {
    const result = await invoke<unknown>("pairing_cancel", { generation });
    requireResult(result === null);
  },

  async revoke(generation: number, peer: Pick<EnrolledPeer, "endpoint_id" | "fingerprint">): Promise<RevocationReceipt | null> {
    requireResult(uuid.test(peer.endpoint_id) && fingerprint(peer.fingerprint));
    const result = await invoke<unknown>("pairing_revoke_peer", {
      generation, endpointId: peer.endpoint_id, fingerprint: peer.fingerprint,
    });
    if (result === null) return null;
    const receipt = fields(result, ["endpoint_id", "fingerprint", "revoked_at_ms"]);
    requireResult(receipt.endpoint_id === peer.endpoint_id && receipt.fingerprint === peer.fingerprint
      && timestamp(receipt.revoked_at_ms));
    return { endpoint_id: peer.endpoint_id, fingerprint: peer.fingerprint, revoked_at_ms: receipt.revoked_at_ms };
  },
};
