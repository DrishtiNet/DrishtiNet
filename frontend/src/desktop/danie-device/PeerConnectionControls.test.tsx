/**
 * [INPUT]: Supplies synthetic generation-scoped command replies and enrolled peers.
 * [OUTPUT]: Exercises per-device status, mutually exclusive listener consent, scope reset and credential rotation fencing.
 * [POS]: Verifies the interactive native session controls without opening OS dialogs or using the network.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { PeerConnectionControls } from "./PeerConnectionControls";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
afterEach(() => ipc.mockReset());

const peer = { endpoint_id: "09264fc2-79ff-4622-bb63-2c3d0d6bbcd5",
  fingerprint: "a".repeat(64), enrolled_at_ms: 1, revoked_at_ms: null };
const other = { ...peer, endpoint_id: "09264fc2-79ff-4622-bb63-2c3d0d6bbcd6", fingerprint: "b".repeat(64) };
const scope = { interface_id: "7:en7", label: "en7", address: "192.168.1.8" };
const options = { supported: true, mode: "interface_counters", interfaces: [{ id: scope.interface_id, label: scope.label, loopback: false }] };
const rotation = { scope: { installation_id: peer.endpoint_id, workspace_id: other.endpoint_id,
  organization_id: other.endpoint_id, endpoint_id: peer.endpoint_id }, runtime_generation: 6,
  current_fingerprint: peer.fingerprint, replacement_fingerprint: "c".repeat(64), rotated_at_ms: 9 };

function native(commands: Record<string, unknown>) {
  const handlers = { pairing_interfaces: [scope], monitor_capabilities: options, endpoint_telemetry_status: "off", ...commands };
  ipc.mockImplementation(async (command, args) => {
    const value = (handlers as Record<string, unknown>)[command];
    if (value === undefined) throw new Error(`Unexpected native command ${command}`);
    return typeof value === "function" ? value(args) : value;
  });
}

async function selectAddress() {
  fireEvent.change(await screen.findByRole("combobox", { name: "Listener interface and address" }),
    { target: { value: `${scope.interface_id}/${scope.address}` } });
}

it("opens a counter listener for the selected peer and stops the verified session", async () => {
  const phases = { counters: "off", flows: "off" };
  native({ endpoint_telemetry_status: ({ mode }: { mode: keyof typeof phases }) => phases[mode],
    endpoint_telemetry_listen: () => { phases.counters = "awaiting_endpoint"; return true; },
    endpoint_flow_listen: () => { phases.flows = "awaiting_endpoint"; return true; },
    endpoint_telemetry_stop: ({ mode }: { mode: keyof typeof phases }) => { phases[mode] = "off"; return null; } });
  render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
  await screen.findByText("Peer collection is off.");
  await selectAddress();
  fireEvent.click(screen.getByRole("button", { name: "Open counter listener" }));
  expect(await screen.findByText(/Waiting for the enrolled endpoint/)).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_listen", { generation: 6, endpointId: peer.endpoint_id,
    interfaceId: scope.interface_id, address: scope.address, credentialRevision: peer.fingerprint });
  const mode = screen.getByRole("combobox", { name: "Telemetry type" });
  fireEvent.change(mode, { target: { value: "flows" } });
  expect(screen.getByRole("button", { name: "Open credential rotation" })).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "Open flow listener" }));
  expect(await screen.findByRole("button", { name: "Stop flow collection" })).toBeEnabled();
  fireEvent.change(mode, { target: { value: "counters" } });
  fireEvent.click(screen.getByRole("button", { name: "Stop counter collection" }));
  expect(await screen.findByText(/Stop confirmed/)).toBeVisible();
  expect(await screen.findByText("Peer collection is off.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_stop", { generation: 6, mode: "counters", role: "host",
    endpointId: peer.endpoint_id, credentialRevision: peer.fingerprint });
  fireEvent.change(mode, { target: { value: "flows" } });
  expect(screen.getByText(/Waiting for the enrolled endpoint/)).toBeVisible();
});

it("offers separate flow listen and endpoint connect commands and preserves native failure", async () => {
  native({ endpoint_flow_listen: false, endpoint_flow_connect: () => { throw "flow_descriptor_scope_mismatch"; } });
  render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
  await screen.findByText("Peer collection is off.");
  await selectAddress();
  fireEvent.change(screen.getByRole("combobox", { name: "Telemetry type" }), { target: { value: "flows" } });
  fireEvent.click(screen.getByRole("button", { name: "Open flow listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_flow_listen", { generation: 6, endpointId: peer.endpoint_id,
    interfaceId: scope.interface_id, address: scope.address, credentialRevision: peer.fingerprint });
  fireEvent.change(screen.getByRole("combobox", { name: "Connection role" }), { target: { value: "endpoint" } });
  fireEvent.change(await screen.findByRole("combobox", { name: "Collection interface" }), { target: { value: scope.interface_id } });
  await screen.findByText("Peer collection is off.");
  fireEvent.click(screen.getByRole("button", { name: "Connect for flows" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("does not match this Mac’s current enrollment");
  expect(ipc).toHaveBeenCalledWith("endpoint_flow_connect", { generation: 6, interfaceId: scope.interface_id });
  expect(screen.queryByText("Peer collection is active.")).toBeNull();
});

it("keeps collection off until an interrupted rotation is reconciled", async () => {
  native({ endpoint_flow_connect: () => { throw "peer_monitoring_rotation_pending"; } });
  render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
  await screen.findByText("Peer collection is off.");
  fireEvent.change(screen.getByRole("combobox", { name: "Connection role" }), { target: { value: "endpoint" } });
  fireEvent.change(screen.getByRole("combobox", { name: "Telemetry type" }), { target: { value: "flows" } });
  fireEvent.change(await screen.findByRole("combobox", { name: "Collection interface" }), { target: { value: scope.interface_id } });
  await screen.findByText("Peer collection is off.");
  fireEvent.click(screen.getByRole("button", { name: "Connect for flows" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Finish the pending credential rotation before reconnecting.");
  expect(screen.getByText("Peer collection is off.")).toBeVisible();
});

it("reconciles rotation with the registry and discards receipts after the selected peer changes", async () => {
  let resolve!: (receipt: unknown) => void;
  const pending = new Promise((finish) => { resolve = finish; });
  native({ endpoint_rotation_listen: () => pending });
  const refresh = vi.fn();
  const { rerender } = render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={refresh} />);
  await screen.findByText("Peer collection is off.");
  await selectAddress();
  fireEvent.click(screen.getByRole("button", { name: "Open credential rotation" }));
  expect(ipc).toHaveBeenCalledWith("endpoint_rotation_listen", { generation: 6, endpointId: peer.endpoint_id,
    interfaceId: scope.interface_id, address: scope.address });
  rerender(<PeerConnectionControls generation={6} peer={other} disabled={false} onRegistryChange={refresh} />);
  rerender(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={refresh} />);
  await act(async () => resolve(rotation));
  expect(screen.queryByText(/Credential rotation confirmed/)).toBeNull();
  expect(refresh).toHaveBeenCalledOnce();
});

it("does not report a host rotation if the native receipt belongs to another generation", async () => {
  native({ endpoint_rotation_listen: { ...rotation, runtime_generation: 5 } });
  render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
  await screen.findByText("Peer collection is off.");
  await selectAddress();
  fireEvent.click(screen.getByRole("button", { name: "Open credential rotation" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Rotation could not be confirmed");
  expect(screen.queryByText(/Credential rotation confirmed/)).toBeNull();
});

it("keeps renewal off unless explicitly selected for the current source", async () => {
  native({ endpoint_telemetry_listen: false, endpoint_flow_listen: false });
  render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
  await screen.findByText("Peer collection is off.");
  await selectAddress();
  const renew = screen.getByRole("checkbox", { name: /automatic lease renewal/ });
  expect(renew).not.toBeChecked();
  fireEvent.click(renew);
  fireEvent.click(screen.getByRole("button", { name: "Open counter listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_listen", expect.objectContaining({ renew: true }));
  fireEvent.change(screen.getByRole("combobox", { name: "Telemetry type" }), { target: { value: "flows" } });
  expect(renew).not.toBeChecked();
  fireEvent.click(screen.getByRole("button", { name: "Open flow listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_flow_listen", {
    generation: 6, endpointId: peer.endpoint_id, interfaceId: scope.interface_id, address: scope.address,
    credentialRevision: peer.fingerprint,
  });
});

it("sends deferred D only for an explicit host counter opt-in and excludes renewal in both directions", async () => {
  native({ endpoint_telemetry_listen: false, endpoint_flow_listen: false });
  render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
  await screen.findByText("Peer collection is off.");
  const deferred = screen.getByRole("checkbox", { name: "Defer D scoring for this counter listener" });
  const renew = screen.getByRole("checkbox", { name: /automatic lease renewal/ });
  expect(deferred).not.toBeChecked();
  expect(deferred).toBeDisabled();
  expect(deferred).toHaveAccessibleDescription("Counters can be saved before D scoring finishes. Automatic renewal is unavailable in this mode.");
  await selectAddress();
  fireEvent.click(renew);
  expect(renew).toBeChecked();
  fireEvent.click(deferred);
  expect(deferred).toBeChecked();
  expect(renew).not.toBeChecked();
  fireEvent.click(screen.getByRole("button", { name: "Open counter listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();

  const args = { generation: 6, endpointId: peer.endpoint_id, interfaceId: scope.interface_id,
    address: scope.address, credentialRevision: peer.fingerprint };
  expect(ipc.mock.calls.filter(([command]) => command === "endpoint_telemetry_listen")).toEqual([
    ["endpoint_telemetry_listen", { ...args, deferredD: true }],
  ]);
  await screen.findByText("Peer collection is off.");
  fireEvent.click(renew);
  expect(renew).toBeChecked();
  expect(deferred).not.toBeChecked();
  fireEvent.click(screen.getByRole("button", { name: "Open counter listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();
  expect(ipc.mock.calls.filter(([command]) => command === "endpoint_telemetry_listen")).toEqual([
    ["endpoint_telemetry_listen", { ...args, deferredD: true }],
    ["endpoint_telemetry_listen", { ...args, renew: true }],
  ]);
  await screen.findByText("Peer collection is off.");
  fireEvent.click(deferred);
  fireEvent.change(screen.getByRole("combobox", { name: "Telemetry type" }), { target: { value: "flows" } });
  expect(screen.queryByRole("checkbox", { name: /Defer D scoring/ })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Open flow listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();
  expect(ipc.mock.calls.filter(([command]) => command === "endpoint_flow_listen")).toEqual([["endpoint_flow_listen", args]]);
});

it("requires a new deferred D choice after a host scope change or temporary disablement", async () => {
  const secondScope = { ...scope, interface_id: "8:en8", label: "en8", address: "192.168.1.9" };
  native({ pairing_interfaces: [scope, secondScope] });
  const refresh = vi.fn();
  const { rerender } = render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={refresh} />);
  await screen.findByText("Peer collection is off.");
  await selectAddress();
  const deferred = () => screen.getByRole("checkbox", { name: /Defer D scoring/ });
  fireEvent.click(deferred());
  expect(deferred()).toBeChecked();
  fireEvent.change(screen.getByRole("combobox", { name: "Listener interface and address" }),
    { target: { value: `${secondScope.interface_id}/${secondScope.address}` } });
  expect(deferred()).not.toBeChecked();

  fireEvent.click(deferred());
  const replacement = { ...peer, fingerprint: "c".repeat(64) };
  rerender(<PeerConnectionControls generation={6} peer={replacement} disabled={false} onRegistryChange={refresh} />);
  expect(deferred()).not.toBeChecked();
  await screen.findByText("Peer collection is off.");
  fireEvent.click(deferred());
  expect(deferred()).toBeChecked();
  rerender(<PeerConnectionControls generation={6} peer={replacement} disabled onRegistryChange={refresh} />);
  expect(deferred()).not.toBeChecked();
  expect(deferred()).toBeDisabled();
  rerender(<PeerConnectionControls generation={6} peer={replacement} disabled={false} onRegistryChange={refresh} />);
  fireEvent.click(deferred());
  expect(deferred()).toBeChecked();

  const role = screen.getByRole("combobox", { name: "Connection role" });
  await act(async () => { fireEvent.change(role, { target: { value: "endpoint" } }); });
  expect(screen.queryByRole("checkbox", { name: /Defer D scoring/ })).toBeNull();
  await act(async () => { fireEvent.change(role, { target: { value: "host" } }); });
  expect(deferred()).not.toBeChecked();
  expect(deferred()).toBeDisabled();
});

it("shows renewal, reconnect and consent expiry without changing the other source", async () => {
  vi.useFakeTimers();
  try {
    const phases = { counters: "renewing", flows: "monitoring" };
    native({ endpoint_telemetry_status: ({ mode }: { mode: keyof typeof phases }) => phases[mode] });
    await act(async () => {
      render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={vi.fn()} />);
    });
    fireEvent.change(screen.getByRole("combobox", { name: "Listener interface and address" }),
      { target: { value: `${scope.interface_id}/${scope.address}` } });

    expect(screen.getByText("Renewing the approved collection lease…")).toBeVisible();
    expect(screen.getByRole("button", { name: "Stop counter collection" })).toBeEnabled();
    phases.counters = "reconnecting";
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(screen.getByText("Waiting to reconnect within the approved session…")).toBeVisible();
    expect(screen.getByRole("button", { name: "Open counter listener" })).toBeDisabled();
    phases.counters = "consent_expired";
    await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    expect(screen.getByText("This collection approval expired. Start a new session to approve collection again.")).toBeVisible();
    expect(screen.queryByText("Peer collection is active.")).toBeNull();
    expect(screen.getByRole("button", { name: "Open counter listener" })).toBeEnabled();

    fireEvent.change(screen.getByRole("combobox", { name: "Telemetry type" }), { target: { value: "flows" } });
    expect(screen.getByText("Peer collection is active.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Stop flow collection" })).toBeEnabled();
    expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_status", { generation: 6, mode: "counters", role: "host",
      endpointId: peer.endpoint_id, credentialRevision: peer.fingerprint });
  } finally {
    vi.useRealTimers();
  }
});

it("requires a fresh renewal choice when the selected credential or interface changes", async () => {
  const secondScope = { ...scope, interface_id: "8:en8", label: "en8", address: "192.168.1.9" };
  native({ pairing_interfaces: [scope, secondScope], endpoint_telemetry_listen: false });
  const refresh = vi.fn();
  const { rerender } = render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={refresh} />);
  await screen.findByText("Peer collection is off.");
  const renew = screen.getByRole("checkbox", { name: /automatic lease renewal/ });
  expect(renew).toBeDisabled();
  await selectAddress();
  fireEvent.click(renew);
  expect(renew).toBeChecked();

  fireEvent.change(screen.getByRole("combobox", { name: "Listener interface and address" }),
    { target: { value: `${secondScope.interface_id}/${secondScope.address}` } });
  expect(renew).not.toBeChecked();
  fireEvent.click(renew);
  const renewedCredential = { ...peer, fingerprint: "c".repeat(64) };
  rerender(<PeerConnectionControls generation={6} peer={renewedCredential} disabled={false} onRegistryChange={refresh} />);
  expect(renew).not.toBeChecked();
  await screen.findByText("Peer collection is off.");
  fireEvent.click(screen.getByRole("button", { name: "Open counter listener" }));
  expect(await screen.findByText("Peer connection cancelled.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_listen", {
    generation: 6, endpointId: peer.endpoint_id, interfaceId: secondScope.interface_id,
    address: secondScope.address, credentialRevision: renewedCredential.fingerprint,
  });
});

it("discards another peer’s late status and stops the selected credential only", async () => {
  let resolve!: (phase: string) => void;
  const pending = new Promise<string>((finish) => { resolve = finish; });
  let stopped = false;
  native({ endpoint_telemetry_status: ({ endpointId, mode }: { endpointId: string; mode: string }) => {
    if (mode === "flows") return "off";
    return endpointId === peer.endpoint_id ? pending : stopped ? "off" : "reconnecting";
  }, endpoint_telemetry_stop: () => { stopped = true; return null; } });
  const refresh = vi.fn();
  const { rerender } = render(<PeerConnectionControls generation={6} peer={peer} disabled={false} onRegistryChange={refresh} />);
  await selectAddress();
  rerender(<PeerConnectionControls generation={6} peer={other} disabled={false} onRegistryChange={refresh} />);
  expect(await screen.findByText(/Waiting to reconnect within the approved session/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Open counter listener" })).toBeDisabled();
  await act(async () => resolve("monitoring"));
  expect(screen.queryByText("Peer collection is active.")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Stop counter collection" }));
  expect(await screen.findByText("Peer collection is off.")).toBeVisible();
  expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_stop", { generation: 6, role: "host", mode: "counters",
    endpointId: other.endpoint_id, credentialRevision: other.fingerprint });
});

it("does not query host worker status without a live selected credential", async () => {
  native({});
  render(<PeerConnectionControls generation={6} peer={undefined} disabled={false} onRegistryChange={vi.fn()} />);
  await selectAddress();
  expect(screen.getByRole("button", { name: "Open counter listener" })).toBeDisabled();
  expect(ipc.mock.calls.filter(([command]) => command === "endpoint_telemetry_status")).toEqual([]);
  fireEvent.change(screen.getByRole("combobox", { name: "Connection role" }), { target: { value: "endpoint" } });
  await screen.findByText("Peer collection is off.");
  expect(ipc).toHaveBeenCalledWith("endpoint_telemetry_status", { generation: 6, mode: "counters", role: "endpoint" });
});
