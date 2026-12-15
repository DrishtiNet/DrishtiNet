/**
 * [INPUT]: Supplies peer monitoring receipts and broker failures through a mock invoke.
 * [OUTPUT]: Covers generation binding and rejects invalid grant periods, linked intervals and approval receipts.
 * [POS]: Exercises the public Devices client independently of the native runtime.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { afterEach, expect, it, vi } from "vitest";
import { approvePeerReference, peerMonitoringScopeRetired, readPeerMonitoring } from "./peerMonitoringClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const peer = "09264fc2-79ff-4622-bb63-2c3d0d6bbcd5";
const other = "09264fc2-79ff-4622-bb63-2c3d0d6bbcd6";
const empty = {
  endpoint_id: peer, runtime_generation: 6, grant_recorded: false, state: "enrolled_not_authorized",
  host_authorized: false, endpoint_authorized: false, os_permission: "unknown", source_state: "unknown",
  interval_state: "empty", first_interval: null,
};
const warming = {
  ...empty, endpoint_id: other, grant_recorded: true, state: "warming", os_permission: "granted",
  source_state: "counter_only", host_authorized: true, endpoint_authorized: true, interval_state: "unlinked",
};

it("reads only the selected peer and distinguishes empty history, unlinked commits and revocation", async () => {
  for (const view of [empty, warming, { ...empty, grant_recorded: true, state: "device_revoked", interval_state: "unlinked" }]) {
    ipc.mockResolvedValueOnce(view);
    await expect(readPeerMonitoring(6, view.endpoint_id)).resolves.toEqual(view);
    expect(ipc).toHaveBeenLastCalledWith("danie_peer_monitoring", { generation: 6, endpointId: view.endpoint_id });
  }
  expect(ipc).toHaveBeenCalledTimes(3);
});

it("rejects a foreign peer, a replaced generation, invented intervals and malformed grants", async () => {
  const { first_interval: _missing, ...incomplete } = empty;
  for (const reply of [
    warming, { ...empty, runtime_generation: 5 }, { ...empty, state: "unexpected" },
    { ...empty, interval_state: "observed" }, { ...empty, first_interval: { sequence: 1 } },
    { ...empty, interval_state: null }, { ...empty, behavioural_reference: "normal" },
    { ...empty, profile: { endpoint_id: peer } },
    { ...empty, endpoint_authorized: true }, { ...empty, source_state: "available" },
    { ...warming, endpoint_id: peer, os_permission: "denied" },
    { ...empty, revoked_at_ms: 1 }, incomplete, null, Object.values(empty),
  ]) {
    ipc.mockResolvedValueOnce(reply);
    await expect(readPeerMonitoring(6, peer)).rejects.toThrow("Invalid native peer monitoring result");
  }
});

it("identifies explicit native generation retirement separately from an ordinary read failure", () => {
  expect(peerMonitoringScopeRetired("peer_monitoring_stale")).toBe(true);
  expect(peerMonitoringScopeRetired(new Error("peer_monitoring_stale"))).toBe(true);
  expect(peerMonitoringScopeRetired("peer_monitoring_read_failed")).toBe(false);
});

it("preserves read failures and rejects a bad selector before IPC", async () => {
  for (const failure of ["peer_monitoring_workspace_unavailable", "peer_monitoring_stale", "storage failure"]) {
    ipc.mockRejectedValueOnce(new Error(failure));
    await expect(readPeerMonitoring(6, peer)).rejects.toThrow(failure);
  }
  await expect(readPeerMonitoring(0, peer)).rejects.toThrow("selector");
  await expect(readPeerMonitoring(6, peer.toUpperCase())).rejects.toThrow("selector");
  expect(ipc).toHaveBeenCalledTimes(3);
});

it("rejects a V2 observation without its active authorization and exact linked interval", async () => {
  const interval = { sequence: 5, start_ms: 10, end_ms: 20, available_at_ms: 20, evidence_id: "a".repeat(64) };
  const linked = { ...warming, interval_state: "linked", version: 2, authorization_id: peer, first_interval: interval };
  ipc.mockResolvedValueOnce(linked);
  await expect(readPeerMonitoring(6, other, 2)).resolves.toEqual(linked);
  expect(ipc).toHaveBeenLastCalledWith("danie_peer_monitoring", { generation: 6, endpointId: other, version: 2 });
  for (const reply of [warming, { ...linked, first_interval: null }, { ...linked, authorization_id: null },
    { ...linked, state: "authorized" }, { ...linked, first_interval: { ...interval, available_at_ms: 19 } },
    { ...linked, first_interval: { ...interval, sequence: 0 } }, { ...linked, first_interval: { ...interval, extra: true } }]) {
    ipc.mockResolvedValueOnce(reply);
    await expect(readPeerMonitoring(6, other, 2)).rejects.toThrow("Invalid native peer monitoring result");
  }
});

it("rejects a reference approval for a different endpoint, generation, authorization, or cutoff", async () => {
  const receipt = { runtime_generation: 6, endpoint_id: peer, authorization_id: other, through_sequence: 8, admitted: 2 };
  ipc.mockResolvedValueOnce(null).mockResolvedValueOnce(receipt);
  await expect(approvePeerReference(6, peer, other, 8)).resolves.toBeNull();
  await expect(approvePeerReference(6, peer, other, 8)).resolves.toBe(2);
  for (const invalid of [{ ...receipt, runtime_generation: 7 }, { ...receipt, endpoint_id: other },
    { ...receipt, authorization_id: peer }, { ...receipt, through_sequence: 9 }, { ...receipt, admitted: 9 }]) {
    ipc.mockResolvedValueOnce(invalid);
    await expect(approvePeerReference(6, peer, other, 8)).rejects.toThrow("Invalid native peer monitoring result");
  }
});
