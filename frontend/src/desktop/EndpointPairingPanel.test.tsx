/**
 * [INPUT]: Supplies disposable public peer identities and controllable native IPC replies.
 * [OUTPUT]: Tests receipt and Fleet navigation, invitation expiry, QR cancellation and stale registry replies.
 * [POS]: Exercises Devices interactions without opening a native dialog or starting monitoring.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { EndpointPairingPanel } from "./EndpointPairingPanel";
import type { EnrolledPeer, PairingStatus } from "./pairingClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const off = { phase: "off", fingerprint: null } as const;
function peer(index: number): EnrolledPeer {
  return {
    endpoint_id: `10000000-0000-4000-a000-${index.toString(16).padStart(12, "0")}`,
    fingerprint: index.toString(16).padStart(64, "0"),
    enrolled_at_ms: 1700000000000 + index,
    revoked_at_ms: null,
  };
}

function native(overrides: Record<string, (generation: unknown, endpointId: unknown) => unknown> = {}) {
  const handlers: typeof overrides = {
    pairing_interfaces: () => [{ interface_id: "4:en0", label: "en0", address: "192.168.1.8" }],
    danie_peer_monitoring: (generation, endpointId) => peerState(generation, endpointId),
    pairing_status: () => off, pairing_list_peers: () => [], ...overrides };
  ipc.mockImplementation(async (command, args) => {
    const handler = handlers[command];
    if (!handler) throw new Error(`Unexpected command ${command}`);
    return handler(args && "generation" in args ? args.generation : undefined,
      args && "endpointId" in args ? args.endpointId : undefined);
  });
}

function peerState(generation: unknown, endpointId: unknown) {
  return { endpoint_id: endpointId, runtime_generation: generation, grant_recorded: false, state: "enrolled_not_authorized",
    host_authorized: false, endpoint_authorized: false, os_permission: "unknown", source_state: "unknown",
    interval_state: "empty", first_interval: null, version: 2 };
}

async function hostButton() {
  fireEvent.click(screen.getByRole("button", { name: "Choose host interface" }));
  fireEvent.change(await screen.findByRole("combobox", { name: "Host interface and address" }), { target: { value: "0" } });
  return screen.getByRole("button", { name: "Create invitation" });
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

async function showEnrollment() {
  await screen.findByText("Pairing is off.");
  fireEvent.click(screen.getByRole("button", { name: "Add device" }));
}
function detailsName(row: EnrolledPeer) {
  return `Details for ${row.endpoint_id}, ${row.revoked_at_ms === null ? "enrolled" : "revoked"}`;
}

function fleetRow(generation: number, peer: EnrolledPeer) {
  const state = peer.revoked_at_ms === null ? "enrolled" : "revoked";
  const source = { state, authorization_id: null, lease_expires_at_ms: null, latest: null };
  return {
    schema: "danie-fleet-coverage-v1", runtime_generation: generation, writer_generation: 2,
    cutoff_ms: 1700000200000, coverage: { total_devices: 1, counters: { [state]: 1 }, flows: { [state]: 1 } },
    devices: [{ endpoint_id: peer.endpoint_id, credential_revision: peer.fingerprint, enrolled_at_ms: peer.enrolled_at_ms,
      revoked_at_ms: peer.revoked_at_ms, counters: source, flows: source }],
  };
}

async function readFleetDevice(row: EnrolledPeer) {
  fireEvent.click(screen.getByRole("button", { name: "Read fleet coverage" }));
  return screen.findByRole("button", { name: `Open device record for ${row.endpoint_id}` });
}

it("reads the empty registry on entry, independently of status, and opens only local Monitoring on request", async () => {
  const monitoring = vi.fn();
  native({ pairing_status: () => { throw new Error("unavailable"); } });
  render(<EndpointPairingPanel generation={7} onOpenMonitoring={monitoring} />);
  expect(await screen.findByText("No devices are enrolled in this workspace.")).toBeVisible();
  expect(await screen.findByText(/Pairing status is unavailable/)).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("pairing_list_peers", { generation: 7 });
  expect(screen.getByText(/Open a device to review its monitoring approvals/)).toBeVisible();
  expect(monitoring).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Monitor this Mac" }));
  expect(monitoring).toHaveBeenCalledOnce();
  expect(ipc.mock.calls.every(([command]) => ["pairing_status", "pairing_list_peers"].includes(command))).toBe(true);
});

it("shows read failure separately from empty and retries the scoped registry", async () => {
  const read = vi.fn().mockRejectedValueOnce(new Error("read failed")).mockResolvedValue([]);
  native({ pairing_list_peers: read });
  render(<EndpointPairingPanel generation={8} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Enrolled devices could not be loaded");
  expect(screen.queryByText("No devices are enrolled in this workspace.")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  expect(await screen.findByText("No devices are enrolled in this workspace.")).toBeVisible();
  expect(read).toHaveBeenCalledTimes(2);
});

it("requires explicit address selection, reports a cancelled save, then shows listener progress and cancellation", async () => {
  const scope = { interface_id: "7:en7", label: "en7", address: "192.168.7.2" };
  const expiry = Date.now() + 60_000;
  let status: PairingStatus = off;
  let allow = false;
  native({
    pairing_status: () => status, pairing_interfaces: () => [scope],
    pairing_host: () => {
      if (allow) status = { phase: "listening", fingerprint: null, expires_at_ms: expiry };
      return allow;
    },
    pairing_cancel: () => { status = off; return null; },
  });
  render(<EndpointPairingPanel generation={9} />);
  await showEnrollment();
  fireEvent.click(screen.getByRole("button", { name: "Choose host interface" }));
  const list = await screen.findByRole("combobox", { name: "Host interface and address" });
  expect(list).toHaveValue("");
  expect(screen.queryByRole("button", { name: "Create invitation" })).toBeNull();
  fireEvent.change(list, { target: { value: "0" } });
  const create = screen.getByRole("button", { name: "Create invitation" });
  fireEvent.click(create);
  expect(await screen.findByText("Invitation creation cancelled.")).toBeVisible();
  allow = true;
  fireEvent.click(create);
  expect(ipc).toHaveBeenCalledWith("pairing_host", { generation: 9, interfaceId: "7:en7", address: "192.168.7.2" });
  expect(await screen.findByText(/Waiting for a device/)).toBeVisible();
  expect(screen.getByText(/Invitation expires/).querySelector("time")).toHaveAttribute("datetime", new Date(expiry).toISOString());
  fireEvent.click(screen.getByRole("button", { name: "Cancel pairing" }));
  expect(ipc).toHaveBeenCalledWith("pairing_cancel", { generation: 9 });
  expect(await screen.findByText("Pairing is off.")).toBeVisible();
  expect(screen.queryByText(/Invitation expires/)).toBeNull();
});

it("waits past zero for native enrollment and opens only the endpoint from the late host receipt", async () => {
  vi.useFakeTimers();
  try {
    const expiry = Date.now() + 2_000;
    const confirmed = peer(8);
    const other = { ...peer(9), enrolled_at_ms: confirmed.enrolled_at_ms };
    let status: PairingStatus = { phase: "enrolling", fingerprint: null, expires_at_ms: expiry };
    const read = vi.fn().mockResolvedValueOnce([other]).mockResolvedValue([other, confirmed]);
    native({ pairing_status: () => status, pairing_list_peers: read });
    await act(async () => { render(<EndpointPairingPanel generation={9} initialEnrollment />); });
    expect(screen.getByText(/0:02 remaining/)).toBeVisible();
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(screen.getByText("Invitation expired.")).toBeVisible();
    expect(screen.getByText(/Verifying the device/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Close expired session" })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "Choose host interface" })).toBeNull();
    expect(read).toHaveBeenCalledTimes(1);

    status = { phase: "paired", fingerprint: null, committed_endpoint_id: confirmed.endpoint_id, expires_at_ms: expiry };
    await act(async () => { await vi.advanceTimersByTimeAsync(900); });
    expect(screen.queryByText("Invitation expired.")).toBeNull();
    expect(screen.getByRole("button", { name: detailsName(confirmed), expanded: true })).toBeVisible();
    expect(screen.getByRole("button", { name: detailsName(other), expanded: false })).toBeVisible();
    expect(read).toHaveBeenCalledTimes(2);
    expect(ipc.mock.calls.some(([command]) => command === "pairing_host" || command === "pairing_cancel")).toBe(false);
  } finally {
    vi.useRealTimers();
  }
});

it("requires native cancellation and a fresh host registry before replacing an expired invitation", async () => {
  const closed = deferred<null>();
  const device = peer(6);
  let status: PairingStatus = { phase: "listening", fingerprint: null, expires_at_ms: Date.now() - 1 };
  const read = vi.fn().mockResolvedValueOnce([]).mockRejectedValueOnce(new Error("unavailable")).mockResolvedValue([device]);
  native({ pairing_status: () => status, pairing_list_peers: read, pairing_cancel: () => closed.promise });
  render(<EndpointPairingPanel generation={9} initialEnrollment />);
  fireEvent.click(await screen.findByRole("button", { name: "Close expired session" }));
  expect(ipc).toHaveBeenCalledWith("pairing_cancel", { generation: 9 });
  expect(screen.queryByRole("button", { name: "Choose host interface" })).toBeNull();
  status = off;
  await act(async () => { closed.resolve(null); });
  expect(await screen.findByText("Pairing is off.")).toBeVisible();
  const choose = screen.getByRole("button", { name: "Choose host interface" });
  expect(choose).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  expect(await screen.findByRole("button", { name: detailsName(device), expanded: false })).toBeVisible();
  fireEvent.click(choose);
  expect(await screen.findByRole("combobox", { name: "Host interface and address" })).toHaveValue("");
  expect(screen.queryByRole("button", { name: "Create invitation" })).toBeNull();
});

it("keeps the joining fingerprint visible past expiry and directs recovery to the host operator", async () => {
  let status: PairingStatus = { phase: "joining", fingerprint: peer(6).fingerprint, expires_at_ms: Date.now() - 1 };
  native({ pairing_status: () => status, pairing_list_peers: () => { throw new Error("local registry unavailable"); } });
  render(<EndpointPairingPanel generation={7} initialEnrollment />);
  expect(await screen.findByText("Invitation expired.")).toBeVisible();
  expect(screen.getByText(peer(6).fingerprint)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Open pairing invitation" })).toBeNull();
  status = { phase: "failed", fingerprint: null };
  expect(await screen.findByText(/Ask the host operator to check the device’s SHA-256 fingerprint/, {}, { timeout: 3000 })).toBeVisible();
  expect(screen.getByRole("button", { name: "Open pairing invitation" })).toBeEnabled();
});

it("distinguishes a dismissed join from an active session and blocks a repeated native request", async () => {
  const pending = deferred<boolean>();
  const digest = "ab".repeat(32);
  let status: PairingStatus = off;
  const join = vi.fn().mockImplementationOnce(() => pending.promise).mockImplementation(() => {
    status = { phase: "joining", fingerprint: digest };
    return true;
  });
  native({ pairing_join: join, pairing_status: () => status });
  render(<EndpointPairingPanel generation={10} />);
  await showEnrollment();
  const open = screen.getByRole("button", { name: "Open pairing invitation" });
  fireEvent.click(open);
  fireEvent.click(open);
  expect(join).toHaveBeenCalledTimes(1);
  expect(screen.getByText("Waiting for the native pairing dialog…")).toBeVisible();
  await act(async () => { pending.resolve(false); });
  expect(screen.getByText("Opening the invitation was cancelled.")).toBeVisible();
  fireEvent.click(open);
  expect(ipc).toHaveBeenCalledWith("pairing_join", { generation: 10 });
  expect(await screen.findByText(digest)).toBeVisible();
  expect(screen.getByRole("button", { name: "Cancel pairing" })).toBeEnabled();
});

it("shows the registry bound and supports paging, identity search, authorization filtering and detail disclosure", async () => {
  const rows = Array.from({ length: 256 }, (_, index) => peer(index));
  const target = rows[13];
  target.revoked_at_ms = 1700000100000;
  native({ pairing_list_peers: () => rows });
  render(<EndpointPairingPanel generation={11} />);
  expect(await screen.findByText(/256 of 256 registry records/)).toHaveTextContent("Registry limit reached");
  expect(screen.getAllByRole("button", { name: /^Details for/ })).toHaveLength(10);
  expect(screen.queryByRole("button", { name: detailsName(target) })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Next page" }));
  const detail = screen.getByRole("button", { name: detailsName(target) });
  detail.focus();
  expect(detail).toHaveFocus();
  expect(detail).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(detail);
  expect(detail).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByText(target.fingerprint)).toBeVisible();
  const pane = document.getElementById(detail.getAttribute("aria-controls")!);
  expect(pane).toHaveTextContent(target.endpoint_id);
  expect(pane).toBe(screen.getByRole("region", { name: "Selected device record" }));
  expect(pane?.querySelectorAll("time")).toHaveLength(2);
  expect(screen.queryByRole("button", { name: "Revoke device" })).toBeNull();
  fireEvent.click(within(pane!).getByRole("button", { name: "Close device record" }));
  expect(detail).toHaveAttribute("aria-expanded", "false");
  expect(detail).toHaveFocus();
  expect(screen.queryByRole("region", { name: "Selected device record" })).not.toBeInTheDocument();
  fireEvent.click(detail);
  const search = screen.getByRole("searchbox", { name: "Search devices" });
  expect(search).toHaveAttribute("maxlength", "64");
  fireEvent.change(search, { target: { value: target.fingerprint.toUpperCase() + "excess" } });
  expect(search).toHaveValue(target.fingerprint.toUpperCase());
  expect(screen.getAllByRole("button", { name: /^Details for/ })).toHaveLength(1);
  expect(screen.getByRole("button", { name: detailsName(target) })).toHaveAttribute("aria-expanded", "false");
  const filter = screen.getByRole("combobox", { name: "Authorization" });
  fireEvent.change(filter, { target: { value: "enrolled" } });
  expect(screen.getByText("No devices match this search and filter.")).toBeVisible();
  fireEvent.change(search, { target: { value: target.endpoint_id } });
  fireEvent.change(filter, { target: { value: "revoked" } });
  expect(screen.getByRole("button", { name: detailsName(target) })).toBeVisible();
});

it("opens and focuses the exact Fleet device behind incompatible registry filters and paging", async () => {
  const rows = Array.from({ length: 14 }, (_, index) => peer(index + 1));
  const target = rows[12];
  native({ pairing_list_peers: () => rows, danie_fleet_coverage: () => fleetRow(11, target) });
  render(<EndpointPairingPanel generation={11} />);
  const search = await screen.findByRole("searchbox", { name: "Search devices" });
  const filter = screen.getByRole("combobox", { name: "Authorization" });
  fireEvent.change(search, { target: { value: "no-device" } });
  fireEvent.change(filter, { target: { value: "revoked" } });
  const open = await readFleetDevice(target);
  open.focus();
  await act(async () => { fireEvent.click(open); });
  const detail = screen.getByRole("button", { name: detailsName(target), expanded: true });
  expect(detail).toHaveFocus();
  expect(search).toHaveValue("");
  expect(filter).toHaveValue("all");
  expect(screen.getByText("Page 2 of 2")).toBeVisible();
  expect(document.getElementById(detail.getAttribute("aria-controls")!)).toHaveTextContent(target.fingerprint);
  expect(screen.getAllByRole("button", { name: /^Details for/, expanded: true })).toEqual([detail]);
  expect(ipc.mock.calls.map(([command]) => command).every(command =>
    ["pairing_list_peers", "pairing_status", "danie_fleet_coverage", "danie_peer_monitoring"].includes(command))).toBe(true);
});

it.each(["rotated", "missing", "revoked", "read failed"])("declines a Fleet device when the current registry record is %s", async (change) => {
  const target = peer(19);
  const replacement = { ...target, fingerprint: "f".repeat(64) };
  const revoked = { ...target, revoked_at_ms: 1700000100000 };
  const registry = vi.fn().mockResolvedValueOnce([target]);
  if (change === "read failed") registry.mockRejectedValue(new Error("unavailable"));
  else registry.mockResolvedValue([...(change === "missing" ? [] : [change === "rotated" ? replacement : revoked]), peer(20)]);
  native({ pairing_list_peers: registry, danie_fleet_coverage: () => fleetRow(11, target) });
  render(<EndpointPairingPanel generation={11} />);
  await screen.findByRole("button", { name: detailsName(target) });
  const open = await readFleetDevice(target);
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Refresh enrolled devices" })).toBeEnabled());
  fireEvent.click(open);
  expect(screen.getByText(/exact Fleet device record is unavailable/)).toBeVisible();
  expect(screen.queryByRole("button", { name: /^Details for/, expanded: true })).not.toBeInTheDocument();
  expect(ipc.mock.calls.some(([command]) => command === "danie_peer_monitoring")).toBe(false);
});

it("retires an already opened Fleet identity when refresh replaces its credential", async () => {
  const target = peer(19);
  const replacement = { ...target, fingerprint: "f".repeat(64) };
  const staleRead = deferred<ReturnType<typeof peerState>>();
  native({ pairing_list_peers: vi.fn().mockResolvedValueOnce([target]).mockResolvedValue([replacement]),
    danie_fleet_coverage: () => fleetRow(11, target), danie_peer_monitoring: () => staleRead.promise });
  render(<EndpointPairingPanel generation={11} />);
  await screen.findByRole("button", { name: detailsName(target) });
  fireEvent.click(await readFleetDevice(target));
  expect(screen.getByRole("button", { name: detailsName(target), expanded: true })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  expect(await screen.findByText(/opened Fleet device record is no longer available/)).toBeVisible();
  await act(async () => { staleRead.resolve(peerState(11, target.endpoint_id)); });
  expect(screen.getByRole("button", { name: detailsName(replacement), expanded: false })).toBeVisible();
  expect(screen.queryByRole("region", { name: "Peer monitoring" })).not.toBeInTheDocument();
});

it("changes authorization only for the selected receipt and reports cancelled review", async () => {
  const row = peer(1);
  const confirmation = deferred<{ endpoint_id: string; fingerprint: string; revoked_at_ms: number }>();
  const revoke = vi.fn().mockResolvedValueOnce(null).mockReturnValueOnce(confirmation.promise);
  native({ pairing_list_peers: () => [row], pairing_revoke_peer: revoke });
  render(<EndpointPairingPanel generation={12} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(row) }));
  const button = screen.getByRole("button", { name: "Revoke device" });
  fireEvent.click(button);
  expect(await screen.findByText("Revocation cancelled.")).toBeVisible();
  fireEvent.click(button);
  expect(ipc).toHaveBeenCalledWith("pairing_revoke_peer",
    { generation: 12, endpointId: row.endpoint_id, fingerprint: row.fingerprint });
  expect(button).toBeDisabled();
  expect(screen.getByRole("button", { name: detailsName(row) })).toBeVisible();
  await act(async () => { confirmation.resolve({
    endpoint_id: row.endpoint_id, fingerprint: row.fingerprint, revoked_at_ms: 1700000100000,
  }); });
  expect(screen.getByText("Device revoked.")).toBeVisible();
  expect(screen.getByRole("button", { name: `Details for ${row.endpoint_id}, revoked` })).toHaveAttribute("aria-expanded", "true");
  expect(screen.queryByRole("button", { name: "Revoke device" })).toBeNull();
});

it("recovers an uncertain revocation through a new list read without trusting a mismatched receipt", async () => {
  const row = peer(2);
  const retry = deferred<EnrolledPeer[]>();
  const read = vi.fn().mockResolvedValueOnce([row]).mockReturnValueOnce(retry.promise);
  native({ pairing_list_peers: read, pairing_revoke_peer: () =>
    ({ endpoint_id: row.endpoint_id, fingerprint: peer(3).fingerprint, revoked_at_ms: 100 }) });
  render(<EndpointPairingPanel generation={13} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(row) }));
  fireEvent.click(screen.getByRole("button", { name: "Revoke device" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Revocation could not be confirmed.");
  expect(read).toHaveBeenCalledTimes(2);
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeDisabled();
  expect(screen.queryByText("Device revoked.")).toBeNull();
  await act(async () => { retry.resolve([{ ...row, revoked_at_ms: 200 }]); });
  expect(screen.getByRole("button", { name: `Details for ${row.endpoint_id}, revoked` })).toBeVisible();
});

it("refreshes a changed credential before making another revocation request", async () => {
  const before = peer(1);
  const replacement = { ...before, fingerprint: peer(2).fingerprint };
  const read = vi.fn().mockResolvedValueOnce([before]).mockResolvedValueOnce([replacement]);
  native({ pairing_list_peers: read, pairing_revoke_peer: vi.fn().mockRejectedValue("pairing_peer_credential_changed") });
  render(<EndpointPairingPanel generation={14} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(before) }));
  fireEvent.click(screen.getByRole("button", { name: "Revoke device" }));

  expect(await screen.findByRole("alert")).toHaveTextContent("The device credential changed.");
  expect(await screen.findByText(replacement.fingerprint)).toBeVisible();
  expect(screen.queryByText("Device revoked.")).toBeNull();
  expect(read).toHaveBeenCalledTimes(2);
});

it("applies the receipt to its original device after selection changes and discards a pre-action status reply", async () => {
  const original = peer(1);
  const selected = peer(2);
  const status = deferred<PairingStatus>();
  const receipt = deferred<{ endpoint_id: string; fingerprint: string; revoked_at_ms: number }>();
  const read = vi.fn(() => [original, selected]);
  native({ pairing_list_peers: read, pairing_status: vi.fn().mockReturnValueOnce(status.promise).mockResolvedValue(off),
    pairing_revoke_peer: () => receipt.promise });
  render(<EndpointPairingPanel generation={18} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(original) }));
  fireEvent.click(screen.getByRole("button", { name: "Revoke device" }));
  fireEvent.click(screen.getByRole("button", { name: detailsName(selected) }));
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeDisabled();
  await act(async () => { receipt.resolve({ endpoint_id: original.endpoint_id, fingerprint: original.fingerprint, revoked_at_ms: 123 }); });
  expect(await screen.findByText("Pairing is off.")).toBeVisible();
  expect(screen.getByRole("button", { name: detailsName({ ...original, revoked_at_ms: 123 }) })).toBeVisible();
  expect(screen.getByRole("button", { name: detailsName(selected) })).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeEnabled();
  await act(async () => { status.resolve({ phase: "paired", fingerprint: null }); });
  expect(screen.getByText("Pairing is off.")).toBeVisible();
  expect(read).toHaveBeenCalledTimes(1);
});

it("refreshes after a committed phase and ignores an older registry response from the same generation", async () => {
  const before = deferred<EnrolledPeer[]>();
  const rows = [peer(7), peer(8)];
  const read = vi.fn().mockReturnValueOnce(before.promise).mockResolvedValue(rows);
  let status: PairingStatus = off;
  native({ pairing_list_peers: read, pairing_status: () => status,
    pairing_join: () => { status = { phase: "paired", fingerprint: null }; return true; } });
  render(<EndpointPairingPanel generation={14} />);
  await showEnrollment();
  fireEvent.click(screen.getByRole("button", { name: "Open pairing invitation" }));
  expect(await screen.findByText("Pairing confirmed by the host.")).toBeVisible();
  expect(screen.getByText(/host’s registry holds the enrollment record/)).toBeVisible();
  expect(await screen.findByRole("button", { name: detailsName(rows[0]) })).toHaveAttribute("aria-expanded", "false");
  expect(read).toHaveBeenCalledTimes(2);
  await act(async () => { before.resolve([]); });
  expect(screen.getByRole("button", { name: detailsName(rows[1]) })).toHaveAttribute("aria-expanded", "false");
  expect(screen.queryByText("No devices are enrolled in this workspace.")).toBeNull();
});

it("opens each exact receipt once across filters and pages when two enrollments share a timestamp", async () => {
  const rows = Array.from({ length: 12 }, (_, index) => peer(index));
  rows[0].revoked_at_ms = 1700000000100;
  const first = peer(12);
  const second = { ...peer(13), enrolled_at_ms: first.enrolled_at_ms };
  let status: PairingStatus = off;
  native({
    pairing_list_peers: () => [...rows],
    pairing_status: () => status,
    pairing_host: () => {
      const next = rows.length === 12 ? first : second;
      rows.push(next);
      status = { phase: "paired", fingerprint: null, committed_endpoint_id: next.endpoint_id };
      return true;
    },
  });
  render(<EndpointPairingPanel generation={21} initialEnrollment />);
  await screen.findByText("Pairing is off.");
  const search = await screen.findByRole("searchbox");
  fireEvent.change(search, { target: { value: rows[0].endpoint_id } });
  const filter = screen.getByRole("combobox", { name: "Authorization" });
  fireEvent.change(filter, { target: { value: "revoked" } });
  const create = await hostButton();
  fireEvent.click(create);
  const opened = await screen.findByRole("button", { name: detailsName(first), expanded: true });
  expect(search).toHaveValue("");
  expect(filter).toHaveValue("all");
  expect(screen.getByText("Page 2 of 2")).toBeVisible();
  fireEvent.click(opened);
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Refresh enrolled devices" })).toBeEnabled());
  expect(opened).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(create);
  expect(await screen.findByRole("button", { name: detailsName(second), expanded: true })).toBeVisible();
  expect(opened).toHaveAttribute("aria-expanded", "false");
});

it("keeps the user's selection when the enrollment status itself returns late", async () => {
  const selected = peer(1);
  const confirmed = peer(2);
  const status = deferred<PairingStatus>();
  const read = vi.fn(() => [selected, confirmed]);
  native({ pairing_status: () => status.promise, pairing_list_peers: read });
  render(<EndpointPairingPanel generation={22} />);
  const row = await screen.findByRole("button", { name: detailsName(selected) });
  fireEvent.click(row);
  await act(async () => {
    status.resolve({ phase: "paired", fingerprint: null, committed_endpoint_id: confirmed.endpoint_id });
  });
  await waitFor(() => expect(read).toHaveBeenCalledTimes(2));
  expect(row).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByRole("button", { name: detailsName(confirmed) })).toHaveAttribute("aria-expanded", "false");
});

it("keeps the user's selection when a confirmed registry read returns late", async () => {
  const selected = peer(1);
  const confirmed = peer(2);
  const status = deferred<PairingStatus>();
  const late = deferred<EnrolledPeer[]>();
  native({
    pairing_status: () => status.promise,
    pairing_list_peers: vi.fn().mockResolvedValueOnce([selected]).mockReturnValue(late.promise),
  });
  render(<EndpointPairingPanel generation={22} />);
  const row = await screen.findByRole("button", { name: detailsName(selected) });
  await act(async () => {
    status.resolve({ phase: "paired", fingerprint: null, committed_endpoint_id: confirmed.endpoint_id });
  });
  expect(screen.getByText("Refreshing enrolled devices…")).toBeVisible();
  fireEvent.click(row);
  await act(async () => { late.resolve([confirmed, selected]); });
  expect(row).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByRole("button", { name: detailsName(confirmed) })).toHaveAttribute("aria-expanded", "false");
});

it("preserves a device opened between status polls while an invitation is active", async () => {
  const selected = peer(1);
  const confirmed = peer(2);
  let status: PairingStatus = off;
  native({
    pairing_status: () => status,
    pairing_list_peers: () => status.phase === "paired" ? [confirmed, selected] : [selected],
    pairing_host: () => { status = { phase: "listening", fingerprint: null }; return true; },
  });
  render(<EndpointPairingPanel generation={23} initialEnrollment />);
  await screen.findByText("Pairing is off.");
  fireEvent.click(await hostButton());
  await screen.findByText(/Waiting for a device/);
  const row = screen.getByRole("button", { name: detailsName(selected) });
  fireEvent.click(row);
  status = { phase: "paired", fingerprint: null, committed_endpoint_id: confirmed.endpoint_id };
  expect(await screen.findByRole("button", { name: detailsName(confirmed), expanded: false }, { timeout: 3000 })).toBeVisible();
  expect(row).toHaveAttribute("aria-expanded", "true");
});

it("offers a refresh when the confirmed ID is absent from the bounded reply and opens it on retry", async () => {
  const rows = Array.from({ length: 256 }, (_, index) => peer(index));
  const confirmed = peer(300);
  const read = vi.fn().mockResolvedValueOnce(rows).mockResolvedValueOnce(rows)
    .mockResolvedValue([...rows.slice(1), confirmed]);
  native({ pairing_status: () => ({ phase: "paired", fingerprint: null, committed_endpoint_id: confirmed.endpoint_id }),
    pairing_list_peers: read });
  render(<EndpointPairingPanel generation={23} />);
  expect(await screen.findByText(/registry does not list the confirmed device/)).toBeVisible();
  expect(screen.queryByRole("button", { name: /^Details for/, expanded: true })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  expect(await screen.findByRole("button", { name: detailsName(confirmed), expanded: true })).toBeVisible();
  expect(screen.getByText("Page 26 of 26")).toBeVisible();
});

it("discards a late receipt refresh after another enrollment replaces it in the same generation", async () => {
  const previous = peer(1);
  const next = peer(2);
  const late = deferred<EnrolledPeer[]>();
  let id = previous.endpoint_id;
  native({
    pairing_status: () => ({ phase: "paired", fingerprint: null, committed_endpoint_id: id }),
    pairing_list_peers: vi.fn().mockResolvedValueOnce([]).mockReturnValueOnce(late.promise).mockResolvedValue([next]),
    pairing_host: () => { id = next.endpoint_id; return true; },
  });
  render(<EndpointPairingPanel generation={24} initialEnrollment />);
  await screen.findByText("Pairing confirmed by the host.");
  fireEvent.click(await hostButton());
  const current = await screen.findByRole("button", { name: detailsName(next), expanded: true });
  await act(async () => { late.resolve([previous]); });
  expect(current).toBeVisible();
  expect(screen.queryByRole("button", { name: detailsName(previous) })).toBeNull();
});

it("recovers status and registry after an uncertain join reply", async () => {
  let status: PairingStatus = off;
  const read = vi.fn(() => []);
  native({ pairing_status: () => status, pairing_list_peers: read, pairing_join: () => {
    status = { phase: "failed", fingerprint: null };
    return "unexpected";
  } });
  render(<EndpointPairingPanel generation={15} />);
  await showEnrollment();
  fireEvent.click(screen.getByRole("button", { name: "Open pairing invitation" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The pairing result is uncertain.");
  expect(await screen.findByText(/Enrollment could not be confirmed/)).toBeVisible();
  expect(read.mock.calls.length).toBeGreaterThan(1);
});

it("holds an uncertain host retry until a fresh registry read and leaves unmatched devices unselected", async () => {
  const recovered = deferred<EnrolledPeer[]>();
  const existing = peer(1);
  const another = { ...peer(2), enrolled_at_ms: existing.enrolled_at_ms };
  native({
    pairing_host: () => "unexpected",
    pairing_list_peers: vi.fn().mockResolvedValueOnce([existing]).mockReturnValue(recovered.promise),
  });
  render(<EndpointPairingPanel generation={15} initialEnrollment />);
  await screen.findByText("Pairing is off.");
  fireEvent.click(await hostButton());
  expect(await screen.findByRole("alert")).toHaveTextContent("The pairing result is uncertain.");
  expect(screen.getByRole("button", { name: "Choose host interface" })).toBeDisabled();
  await act(async () => { recovered.resolve([existing, another]); });
  expect(screen.getByRole("button", { name: detailsName(another), expanded: false })).toBeVisible();
  expect(screen.queryByRole("button", { name: /^Details for/, expanded: true })).toBeNull();
  expect(screen.getByRole("button", { name: "Choose host interface" })).toBeEnabled();
  expect(screen.queryByRole("button", { name: "Create invitation" })).toBeNull();
});

it("discards both registry and native action replies after generation retirement", async () => {
  const list = deferred<EnrolledPeer[]>();
  const join = deferred<boolean>();
  native({ pairing_list_peers: (generation) => generation === 16 ? list.promise : [],
    pairing_join: () => join.promise });
  const view = render(<EndpointPairingPanel generation={16} />);
  await showEnrollment();
  fireEvent.click(screen.getByRole("button", { name: "Open pairing invitation" }));
  view.rerender(<EndpointPairingPanel generation={17} />);
  expect(await screen.findByText("No devices are enrolled in this workspace.")).toBeVisible();
  await act(async () => { list.resolve([peer(1)]); join.resolve(false); });
  expect(screen.queryByRole("button", { name: detailsName(peer(1)) })).toBeNull();
  expect(screen.queryByText("Opening the invitation was cancelled.")).toBeNull();
  expect(screen.getByRole("button", { name: "Add device" })).toHaveAttribute("aria-expanded", "false");
  await waitFor(() => expect(ipc).toHaveBeenCalledWith("pairing_status", { generation: 17 }));
});

it("ignores a delayed cancellation after its generation retires", async () => {
  const cancel = deferred<null>();
  const read = vi.fn(() => []);
  native({ pairing_list_peers: read, pairing_cancel: () => cancel.promise,
    pairing_status: (generation) => generation === 19 ? { phase: "listening", fingerprint: null } : off });
  const view = render(<EndpointPairingPanel generation={19} />);
  const stop = await screen.findByRole("button", { name: "Cancel pairing" });
  fireEvent.click(stop);
  fireEvent.click(stop);
  expect(ipc.mock.calls.filter(([command]) => command === "pairing_cancel")).toEqual([
    ["pairing_cancel", { generation: 19 }],
  ]);
  view.rerender(<EndpointPairingPanel generation={20} />);
  expect(await screen.findByText("Pairing is off.")).toBeVisible();
  await act(async () => { cancel.resolve(null); });
  expect(screen.queryByText(/Pairing session closed/)).toBeNull();
  expect(read).toHaveBeenCalledTimes(2);
});

it("keeps last-read identity visible and disables revocation when refreshing the registry fails", async () => {
  const device = peer(19);
  native({ pairing_list_peers: vi.fn().mockResolvedValueOnce([device]).mockRejectedValue(new Error("retired")) });
  render(<EndpointPairingPanel generation={3} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(device) }));
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Refresh enrolled devices" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Showing the last read");
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeDisabled();
  expect(screen.getByRole("button", { name: detailsName(device) })).toBeVisible();
});

it("reads only the expanded peer and retires its reply when another peer is selected", async () => {
  const previous = peer(1), selected = peer(2);
  const slow = deferred<ReturnType<typeof peerState>>();
  const read = vi.fn((generation: unknown, id: unknown) => id === previous.endpoint_id ? slow.promise
    : { ...peerState(generation, id), grant_recorded: true, state: "warming", host_authorized: true,
      endpoint_authorized: true, os_permission: "granted", source_state: "counter_only", interval_state: "unlinked" });
  native({ pairing_list_peers: () => [previous, selected], danie_peer_monitoring: read });
  render(<EndpointPairingPanel generation={7} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(previous) }));
  fireEvent.click(screen.getByRole("button", { name: detailsName(selected) }));
  const detail = within(screen.getByRole("region", { name: "Peer monitoring" }));
  expect(await detail.findByText("Warming up")).toBeVisible();
  expect(detail.getByText("Interface counters only")).toBeVisible();
  expect(detail.getByText(/authorization period is unknown/)).toBeVisible();
  await act(async () => slow.resolve(peerState(7, previous.endpoint_id)));
  expect(detail.queryByText(/No counter interval/)).toBeNull();
  expect(read.mock.calls).toEqual([[7, previous.endpoint_id], [7, selected.endpoint_id]]);
  expect(ipc.mock.calls.map(([cmd]) => cmd).every(cmd =>
    ["pairing_list_peers", "pairing_status", "danie_peer_monitoring"].includes(cmd))).toBe(true);
});

it("keeps peer read failure distinct from empty history and retires approval on registry revocation", async () => {
  const selected = peer(5);
  const grant = { ...peerState(4, selected.endpoint_id), grant_recorded: true, state: "authorized",
    host_authorized: true, endpoint_authorized: true };
  const read = vi.fn().mockRejectedValueOnce(new Error("unavailable")).mockResolvedValue(grant);
  native({ pairing_list_peers: () => [selected], danie_peer_monitoring: read,
    pairing_revoke_peer: () => ({ endpoint_id: selected.endpoint_id, fingerprint: selected.fingerprint, revoked_at_ms: 1700000000100 }) });
  render(<EndpointPairingPanel generation={4} />);
  fireEvent.click(await screen.findByRole("button", { name: detailsName(selected) }));
  fireEvent.click(await screen.findByRole("button", { name: "Retry peer status" }));
  expect(await screen.findByText("Authorized")).toBeVisible();
  expect(screen.getByText(/No counter interval has been committed/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Revoke device" }));
  expect(await screen.findByText("Device revoked.")).toBeVisible();
  expect(await screen.findByText("This device’s monitoring status is unavailable.")).toBeVisible();
  expect(screen.queryByText("Authorized")).toBeNull();
});

it("uses native QR host and image join commands with only the chosen scope", async () => {
  native({ pairing_host_qr: () => false, pairing_join_qr: () => false });
  render(<EndpointPairingPanel generation={22} />);
  await showEnrollment();
  await hostButton();
  fireEvent.click(screen.getByRole("button", { name: "Show pairing QR" }));
  expect(await screen.findByText("Invitation creation cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("pairing_host_qr", { generation: 22, interfaceId: "4:en0", address: "192.168.1.8" });
  fireEvent.click(screen.getByRole("button", { name: "Open pairing QR image" }));
  expect(await screen.findByText("Opening the invitation was cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("pairing_join_qr", { generation: 22 });
});

it("keeps long invitation text inside native dialogs and treats cancellation as idle", async () => {
  native({ pairing_host_text: () => false, pairing_join_text: () => false });
  render(<EndpointPairingPanel generation={22} />);
  await showEnrollment();
  await hostButton();
  fireEvent.click(screen.getByRole("button", { name: "Show invitation text" }));
  expect(await screen.findByText("Invitation creation cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("pairing_host_text", { generation: 22, interfaceId: "4:en0", address: "192.168.1.8" });
  const join = screen.getByRole("button", { name: "Enter invitation text" });
  fireEvent.click(join);
  expect(await screen.findByText("Opening the invitation was cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("pairing_join_text", { generation: 22 });
  expect(join).toBeEnabled();
  expect(screen.queryByRole("textbox", { name: /invitation text/i })).not.toBeInTheDocument();
});

it("holds a camera operation until both the scan and stop acknowledgements settle", async () => {
  const scan = deferred<boolean>();
  const stopped = deferred<null>();
  native({ pairing_join_camera: () => scan.promise, pairing_cancel: () => stopped.promise });
  render(<EndpointPairingPanel generation={23} />);
  await showEnrollment();
  const start = screen.getByRole("button", { name: "Scan pairing QR" });
  fireEvent.click(start);
  fireEvent.click(screen.getByRole("button", { name: "Stop camera scan" }));
  expect(ipc).toHaveBeenCalledWith("pairing_join_camera", { generation: 23 });
  expect(ipc).toHaveBeenCalledWith("pairing_cancel", { generation: 23 });
  await act(async () => scan.resolve(false));
  expect(start).toBeDisabled();
  await act(async () => stopped.resolve(null));
  expect(await screen.findByText("Camera pairing cancelled.")).toBeVisible();
  expect(start).toBeEnabled();
});
