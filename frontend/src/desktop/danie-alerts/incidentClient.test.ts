/**
 * [INPUT]: Supplies incident list and detail receipts through a mocked native invoke.
 * [OUTPUT]: Covers selector binding, versioned cursors, required fields and outbox consistency.
 * [POS]: Exercises the renderer contract for persisted incident reads.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { afterEach, expect, it, vi } from "vitest";
import { listIncidents, listIncidentSnapshot, readIncidentDetail } from "./incidentClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const incident = "92d85051-c7cf-55f9-92ec-8f08a88d63fb";
const other = "92d85051-c7cf-55f9-92ec-8f08a88d63fc";
const common = {
  incident_id: incident, device_id: "553d8ba6-10d8-45a1-9bc9-50b78c52abe1",
  status: "open", calibration_claim: "lab_only",
};
const row = { ...common, kind: "security_anomaly", reason: "lab_k_of_n", confirmed_attack: false, opened_at_ms: 6 };
const page = { runtime_generation: 7, incidents: [row], has_more: false };
const detail = {
  ...common, runtime_generation: 7, evidence_ref: "committed:6", policy_revision: "fixture-k-of-n-v1",
  model_profile: "d_only_lab_fixture", notification_state: "pending", delivered: false,
};

it("reads the first page and preserves explicit truncation even when the page is exactly full", async () => {
  const empty = { ...page, incidents: [] };
  ipc.mockResolvedValueOnce(empty);
  await expect(listIncidents(7)).resolves.toEqual(empty);
  expect(ipc).toHaveBeenLastCalledWith("danie_list_incidents", { generation: 7, limit: 50 });
  for (const has_more of [true, false]) {
    ipc.mockResolvedValueOnce({ ...page, has_more });
    await expect(listIncidents(7, 1)).resolves.toEqual({ ...page, has_more });
    expect(ipc).toHaveBeenLastCalledWith("danie_list_incidents", { generation: 7, limit: 1 });
  }
});

it("rejects wrong generations, page bounds, row order and malformed producer fields", async () => {
  const second = { ...row, incident_id: other };
  for (const [reply, limit] of [
    [{ ...page, runtime_generation: 8 }, 1],
    [{ ...page, incidents: [row, second] }, 1],
    [{ ...page, incidents: [second, row] }, 2],
    [{ ...page, incidents: [row, row] }, 2],
    [{ ...page, has_more: true }, 2],
    [{ ...page, next: other }, 1],
    [{ runtime_generation: 7, incidents: [] }, 1],
    ...[
      { ...row, reason: "gap" }, { ...row, confirmed_attack: true }, { ...row, opened_at_ms: -1 }, { ...row, opened_at_ms: Number.MAX_SAFE_INTEGER },
      { ...row, device_id: incident }, { ...row, status: "confirmed" }, { ...row, raw_payload: "unexpected" },
    ].map(bad => [{ ...page, incidents: [bad] }, 1] as const),
  ] as const) {
    ipc.mockResolvedValueOnce(reply);
    await expect(listIncidents(7, limit)).rejects.toThrow("invalid_incident_reply");
  }
});

it("binds the continuation to the last incident and keeps the snapshot identity", async () => {
  const cursor = { after: incident, snapshot_rowid: 5, runtime_generation: 7 };
  const count = { value: 3, complete: true };
  const first = { version: 2, runtime_generation: 7, incidents: [row], next: cursor, count };
  ipc.mockResolvedValueOnce({ ...first, next: { ...cursor, after: other } });
  await expect(listIncidentSnapshot(7, 1)).rejects.toThrow("invalid_incident_reply");

  ipc.mockResolvedValueOnce(first);
  const snapshot = await listIncidentSnapshot(7, 1);
  expect(snapshot.next).toEqual(cursor);
  expect(snapshot.has_more).toBe(true);

  const next = { ...cursor, after: other };
  const continuation = { ...first, incidents: [{ ...row, incident_id: other }], next };
  ipc.mockResolvedValueOnce({ ...continuation, next: { ...next, snapshot_rowid: 6 } });
  await expect(listIncidentSnapshot(7, 1, cursor)).rejects.toThrow("invalid_incident_reply");

  ipc.mockResolvedValueOnce(continuation);
  await expect(listIncidentSnapshot(7, 1, cursor)).resolves.toMatchObject({ next, count: 3 });
  expect(ipc).toHaveBeenLastCalledWith("danie_list_incidents", { generation: 7, limit: 1, version: 2, cursor });
});

it("reads the selected incident including an absent outbox record or confirmed delivery", async () => {
  for (const notification_state of [null, "unknown", "denied", "pending", "delivered"]) {
    const reply = { ...detail, notification_state, delivered: notification_state === "delivered" };
    ipc.mockResolvedValueOnce(reply);
    await expect(readIncidentDetail(7, incident)).resolves.toEqual(reply);
    expect(ipc).toHaveBeenLastCalledWith("danie_incident_detail", { generation: 7, incidentId: incident });
  }
});

it("rejects a detail for another selector, undeclared fields and contradictory outbox state", async () => {
  const { notification_state: _state, ...missingState } = detail;
  for (const reply of [
    { ...detail, runtime_generation: 6 }, { ...detail, incident_id: other }, { ...detail, delivered: true },
    { ...detail, notification_state: "delivered" }, { ...detail, notification_state: "sent" },
    { ...detail, policy_revision: "" }, { ...detail, evidence_ref: "/workspace/path" },
    { ...detail, model_profile: "unregistered" }, { ...detail, review_token: "unrequested" }, missingState,
  ]) {
    ipc.mockResolvedValueOnce(reply);
    await expect(readIncidentDetail(7, incident)).rejects.toThrow("invalid_incident_reply");
  }
});

it("rejects invalid selectors before IPC and propagates native retirement", async () => {
  for (const limit of [0, 101, 1.5, NaN]) await expect(listIncidents(7, limit)).rejects.toThrow("selector");
  await expect(listIncidents(0)).rejects.toThrow("selector");
  await expect(readIncidentDetail(7, common.device_id)).rejects.toThrow("selector");
  await expect(readIncidentDetail(Infinity, incident)).rejects.toThrow("selector");
  expect(ipc).not.toHaveBeenCalled();
  ipc.mockRejectedValueOnce("stale_generation");
  await expect(readIncidentDetail(7, incident)).rejects.toBe("stale_generation");
});
