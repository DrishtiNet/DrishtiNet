/**
 * [INPUT]: Supplies disposable public response fixtures through a fake Tauri invoke.
 * [OUTPUT]: Tests native phases across invitation deadlines, bounded registry reads and identity-bound receipts.
 * [POS]: Exercises the renderer contract independently of the Devices interface and native dialogs.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { afterEach, expect, it, vi } from "vitest";
import { pairingClient, readEnrolledPeers } from "./pairingClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

function peer(index: number) {
  return {
    endpoint_id: `00000000-0000-4000-8000-${index.toString(16).padStart(12, "0")}`,
    fingerprint: index.toString(16).padStart(64, "0"),
    enrolled_at_ms: 0, revoked_at_ms: null,
  };
}
const row = peer(10);
const scope = { interface_id: "7:en7", label: "en7", address: "172.16.7.1" };

it("accepts public registry arrays up to the native bound and lossless integer timestamps", async () => {
  const rows = Array.from({ length: 256 }, (_, index) => ({
    ...peer(index), enrolled_at_ms: Number.MAX_SAFE_INTEGER, revoked_at_ms: index % 2 ? 0 : null,
  }));
  ipc.mockResolvedValueOnce([]).mockResolvedValueOnce(rows);
  await expect(readEnrolledPeers(9)).resolves.toEqual([]);
  await expect(readEnrolledPeers(9)).resolves.toEqual(rows);
  expect(ipc).toHaveBeenCalledWith("pairing_list_peers", { generation: 9 });
});

it("rejects a malformed, duplicate or oversized registry as a whole", async () => {
  const { revoked_at_ms: _omitted, ...incomplete } = row;
  const invalid = [
    { peers: [] }, null, [null], Array(1), [Object.values(row)], [incomplete], [{ ...row, extra: true }],
    [{ ...row, endpoint_id: row.endpoint_id.toUpperCase() }],
    [{ ...row, endpoint_id: row.endpoint_id.replace("-4000-", "-1000-") }],
    [{ ...row, endpoint_id: row.endpoint_id.replace("-8000-", "-f000-") }],
    [{ ...row, fingerprint: row.fingerprint.toUpperCase() }],
    [{ ...row, fingerprint: "aa:".repeat(31) + "aa" }],
    [{ ...row, enrolled_at_ms: -1 }], [{ ...row, enrolled_at_ms: Number.MAX_SAFE_INTEGER + 1 }],
    [{ ...row, revoked_at_ms: 0.5 }], [{ ...row, revoked_at_ms: "10" }],
    [row, { ...peer(11), endpoint_id: row.endpoint_id }], [row, { ...peer(11), fingerprint: row.fingerprint }],
    Array.from({ length: 257 }, (_, index) => peer(index)),
  ];
  for (const value of invalid) {
    ipc.mockResolvedValueOnce(value);
    await expect(readEnrolledPeers(1)).rejects.toThrow("Invalid native pairing result");
  }
});

it("accepts only registered phases and the joining device’s lowercase SHA-256 digest", async () => {
  for (const phase of ["off", "listening", "enrolling", "joining", "paired", "failed"]) {
    const status = { phase, fingerprint: phase === "joining" ? row.fingerprint : null };
    ipc.mockResolvedValueOnce(status);
    await expect(pairingClient.status(3)).resolves.toEqual(status);
  }
  for (const value of [
    { phase: "registered", fingerprint: null }, { phase: "joining", fingerprint: null },
    { phase: "off" }, { phase: "paired", fingerprint: row.fingerprint },
    { phase: "joining", fingerprint: row.fingerprint.toUpperCase() },
    { phase: "joining", fingerprint: "ab:".repeat(31) + "ab" }, { phase: "off", fingerprint: null, extra: 0 },
  ]) {
    ipc.mockResolvedValueOnce(value);
    await expect(pairingClient.status(3)).rejects.toThrow();
  }
  expect(ipc).toHaveBeenCalledWith("pairing_status", { generation: 3 });
});

it("accepts optional status fields independently and rejects invalid or out-of-phase values", async () => {
  const paired = { phase: "paired", fingerprint: null };
  const listening = { phase: "listening", fingerprint: null };
  for (const status of [
    { ...paired, committed_endpoint_id: row.endpoint_id, expires_at_ms: null },
    { ...paired, committed_endpoint_id: null }, { ...listening, expires_at_ms: 1700000000123 },
    { phase: "joining", fingerprint: row.fingerprint, expires_at_ms: 0, committed_endpoint_id: null },
  ]) {
    ipc.mockResolvedValueOnce(status);
    await expect(pairingClient.status(3)).resolves.toEqual(status);
  }
  for (const status of [
    { ...listening, committed_endpoint_id: row.endpoint_id }, { ...paired, committed_endpoint_id: "invalid" },
    { ...paired, expires_at_ms: 1 }, { ...listening, expires_at_ms: -1 },
    { ...listening, expires_at_ms: Number.MAX_SAFE_INTEGER + 1 }, { ...listening, expires_at_ms: "123" },
    { ...listening, expires_at_ms: 1, secret: "private" },
  ]) {
    ipc.mockResolvedValueOnce(status);
    await expect(pairingClient.status(3)).rejects.toThrow("Invalid native pairing result");
  }
});

it("preserves active native phases and the exact host receipt past the invitation deadline", async () => {
  const expiry = Date.now() - 1;
  for (const status of [
    { phase: "enrolling", fingerprint: null, committed_endpoint_id: null, expires_at_ms: expiry },
    { phase: "joining", fingerprint: row.fingerprint, committed_endpoint_id: null, expires_at_ms: expiry },
    { phase: "paired", fingerprint: null, committed_endpoint_id: row.endpoint_id, expires_at_ms: expiry },
  ]) {
    ipc.mockResolvedValueOnce(status);
    await expect(pairingClient.status(3)).resolves.toEqual(status);
  }
  for (const phase of ["off", "failed", "expired"]) {
    ipc.mockResolvedValueOnce({ phase, fingerprint: null, committed_endpoint_id: null, expires_at_ms: expiry });
    await expect(pairingClient.status(3)).rejects.toThrow();
  }
});

it("admits native interface and LAN address pairs and forwards only the chosen address", async () => {
  const scopes = [scope, { ...scope, address: "fd00::2" }];
  ipc.mockResolvedValueOnce(scopes).mockResolvedValueOnce(true);
  await expect(pairingClient.interfaces(4)).resolves.toEqual(scopes);
  await expect(pairingClient.host(4, scopes[1])).resolves.toBe(true);
  expect(ipc).toHaveBeenNthCalledWith(1, "pairing_interfaces", { generation: 4 });
  expect(ipc).toHaveBeenNthCalledWith(2, "pairing_host", { generation: 4, interfaceId: "7:en7", address: "fd00::2" });
  for (const value of [
    {}, [null], Array(1), [scope, scope], Array.from({ length: 33 }, (_, i) => ({ ...scope, address: `10.0.1.${i}` })),
    [{ ...scope, address: "10.4.5.999" }], [{ ...scope, address: "fd00::1/path" }],
    [{ ...scope, address: "fe80::1" }], [{ ...scope, address: "192.0.2.1" }],
    [{ ...scope, interface_id: "en7" }], [{ ...scope, label: "en8" }], [{ ...scope, extra: true }],
  ]) {
    ipc.mockResolvedValueOnce(value);
    await expect(pairingClient.interfaces(4)).rejects.toThrow();
  }
});

it("requires booleans for host and join, and native unit for cancellation", async () => {
  ipc.mockResolvedValueOnce(false).mockResolvedValueOnce(false).mockResolvedValueOnce(null);
  await expect(pairingClient.host(8, scope)).resolves.toBe(false);
  await expect(pairingClient.join(8)).resolves.toBe(false);
  await expect(pairingClient.cancel(8)).resolves.toBeUndefined();
  expect(ipc).toHaveBeenCalledWith("pairing_join", { generation: 8 });
  expect(ipc).toHaveBeenCalledWith("pairing_cancel", { generation: 8 });
  ipc.mockResolvedValueOnce(null).mockResolvedValueOnce(1).mockResolvedValueOnce(true);
  await expect(pairingClient.host(8, scope)).rejects.toThrow();
  await expect(pairingClient.join(8)).rejects.toThrow();
  await expect(pairingClient.cancel(8)).rejects.toThrow();
});

it("distinguishes native cancellation from an exact committed revocation receipt", async () => {
  const receipt = { endpoint_id: row.endpoint_id, fingerprint: row.fingerprint, revoked_at_ms: 0 };
  ipc.mockResolvedValueOnce(null).mockResolvedValueOnce(receipt);
  await expect(pairingClient.revoke(5, row)).resolves.toBeNull();
  await expect(pairingClient.revoke(5, row)).resolves.toEqual(receipt);
  expect(ipc).toHaveBeenCalledWith("pairing_revoke_peer",
    { generation: 5, endpointId: row.endpoint_id, fingerprint: row.fingerprint });
  for (const result of [undefined, false, {}, Object.values(receipt), { ...receipt, endpoint_id: peer(11).endpoint_id },
    { ...receipt, fingerprint: peer(11).fingerprint }, { endpoint_id: row.endpoint_id, revoked_at_ms: 0 },
    { ...receipt, revoked_at_ms: null }, { ...receipt, revoked_at_ms: 0.5 }, { ...receipt, revoked_at_ms: -1 },
    { ...receipt, revoked_at_ms: Number.MAX_SAFE_INTEGER + 1 }, { ...receipt, extra: true }]) {
    ipc.mockResolvedValueOnce(result);
    await expect(pairingClient.revoke(5, row)).rejects.toThrow();
  }
});
