/**
 * [INPUT]: Supplies a fake DeviceUxClient and Testing Library clicks.
 * [OUTPUT]: Checks empty, pending, committed, monitoring, error, denied, revoked, and stale results.
 * [POS]: Exercises DN-U01 without a socket, native dialog, or desktop shell.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import type { DeviceUxClient } from "./contracts";
import { DevicePanel } from "./DevicePanel";

const fingerprint = "ab".repeat(32);

const committed = {
  phase: "committed",
  deviceId: "endpoint-1",
  peerFingerprint: fingerprint,
  scopeLabel: "en0 192.168.8.2",
  enrolledAt: "2026-01-01T00:00:00Z",
  lastSeenAt: "2026-01-01T00:05:00Z",
  flowCoverage: "counters",
  apiKey: "sk-live-secret",
  token: "tok-secret",
  raw_secret: "raw-secret-value",
};

function deferred<T>() {
  let resolve: (value: T) => void = () => {};
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}

function panel(methods: Partial<DeviceUxClient>) {
  const client: DeviceUxClient = {
    readDevice: methods.readDevice ?? vi.fn(async () => ({ phase: "empty" })),
    startPairing: methods.startPairing ?? vi.fn(async () => { throw new Error("unexpected startPairing"); }),
    approveMonitoring: methods.approveMonitoring ?? vi.fn(async () => { throw new Error("unexpected approveMonitoring"); }),
    revoke: methods.revoke ?? vi.fn(async () => { throw new Error("unexpected revoke"); }),
  };
  render(<DevicePanel client={client} />);
  return client;
}

it("renders an empty committed result and does not show enrollment", async () => {
  const gate = deferred<unknown>();
  const startPairing = vi.fn(() => gate.promise);
  panel({
    readDevice: async () => ({ phase: "empty" }),
    startPairing,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Start pairing" }));
  expect(screen.getByRole("status")).toHaveTextContent("No device is enrolled in this session.");
  expect(screen.getByRole("status")).toHaveTextContent("Waiting for the committed device state.");
  expect(screen.queryByText("Enrollment is committed.")).not.toBeInTheDocument();
  gate.resolve({ phase: "empty", token: "tok-secret" });
  await waitFor(() => {
    expect(screen.getByRole("status")).not.toHaveTextContent("Waiting for the committed device state.");
  });
  expect(screen.getByRole("status")).toHaveTextContent("No device is enrolled in this session.");
  expect(screen.queryByText("Enrollment is committed.")).not.toBeInTheDocument();
  expect(screen.queryByText("tok-secret")).not.toBeInTheDocument();
  expect(startPairing).toHaveBeenCalledTimes(1);
});

it("shows pending only after start pairing returns pending", async () => {
  const gate = deferred<unknown>();
  panel({ startPairing: () => gate.promise });
  fireEvent.click(await screen.findByRole("button", { name: "Start pairing" }));
  expect(screen.queryByText("Pairing is pending a committed enrollment.")).not.toBeInTheDocument();
  gate.resolve({ phase: "pending" });
  expect(await screen.findByText("Pairing is pending a committed enrollment.")).toBeVisible();
  expect(screen.queryByText("Enrollment is committed.")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Approve monitoring" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Revoke device" })).not.toBeInTheDocument();
});

it("shows committed enrollment only after the client returns it", async () => {
  const gate = deferred<unknown>();
  panel({ startPairing: () => gate.promise });
  fireEvent.click(await screen.findByRole("button", { name: "Start pairing" }));
  expect(screen.queryByText(fingerprint)).not.toBeInTheDocument();
  gate.resolve(committed);
  expect(await screen.findByText("Enrollment is committed.")).toBeVisible();
  expect(screen.getByText(fingerprint)).toBeVisible();
  expect(screen.getByText("Committed coverage: counters only.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Approve monitoring" })).toBeVisible();
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeVisible();
  const stored = screen.getByRole("region", { name: "Device enrollment" }).getAttribute("data-renderer-state");
  expect(stored).not.toContain("sk-live-secret");
  expect(stored).not.toContain("tok-secret");
  expect(stored).not.toContain("raw-secret-value");
  expect(stored).not.toContain("apiKey");
});

it("shows monitoring only after approve monitoring returns that state", async () => {
  const gate = deferred<unknown>();
  panel({
    readDevice: async () => committed,
    approveMonitoring: () => gate.promise,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Approve monitoring" }));
  expect(screen.queryByText("Monitoring is approved for this enrolled device.")).not.toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Enrollment is committed.");
  gate.resolve({ ...committed, phase: "monitoring" });
  expect(await screen.findByText("Monitoring is approved for this enrolled device.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Approve monitoring" })).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeVisible();
});

it("shows the error phase when the client returns an uncommitted result", async () => {
  const gate = deferred<unknown>();
  panel({ startPairing: () => gate.promise });
  fireEvent.click(await screen.findByRole("button", { name: "Start pairing" }));
  gate.resolve({ phase: "error", token: "tok-secret" });
  expect(await screen.findByText("The device action did not commit.")).toBeVisible();
  expect(screen.queryByText("Enrollment is committed.")).not.toBeInTheDocument();
  expect(screen.queryByText("tok-secret")).not.toBeInTheDocument();
});

it("keeps the previous device state when the client throws", async () => {
  const startPairing = vi.fn(async () => { throw new Error("denied"); });
  panel({ startPairing });
  fireEvent.click(await screen.findByRole("button", { name: "Start pairing" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The device action was not committed.");
  expect(screen.getByRole("status")).toHaveTextContent("No device is enrolled in this session.");
  expect(screen.queryByText("Enrollment is committed.")).not.toBeInTheDocument();
  expect(startPairing).toHaveBeenCalledTimes(1);
});

it("shows pairing denial without enrollment", async () => {
  const gate = deferred<unknown>();
  panel({ startPairing: () => gate.promise });
  fireEvent.click(await screen.findByRole("button", { name: "Start pairing" }));
  gate.resolve({ phase: "denied", action: "startPairing" });
  expect(await screen.findByText("Pairing was denied. No enrollment was committed.")).toBeVisible();
  expect(screen.queryByText("Enrollment is committed.")).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Start pairing" })).toBeVisible();
});

it("shows monitoring denial and leaves monitoring off", async () => {
  const gate = deferred<unknown>();
  panel({
    readDevice: async () => committed,
    approveMonitoring: () => gate.promise,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Approve monitoring" }));
  expect(screen.queryByText("Monitoring was denied. Monitoring stays off.")).not.toBeInTheDocument();
  gate.resolve({ phase: "denied", action: "approveMonitoring" });
  expect(await screen.findByText("Monitoring was denied. Monitoring stays off.")).toBeVisible();
  expect(screen.queryByText("Monitoring is approved for this enrolled device.")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Approve monitoring" })).not.toBeInTheDocument();
});

it("shows revoke denial without a revoked device", async () => {
  const gate = deferred<unknown>();
  panel({
    readDevice: async () => committed,
    revoke: () => gate.promise,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Revoke device" }));
  gate.resolve({ phase: "denied", action: "revoke" });
  expect(await screen.findByText("Revoke was denied. The enrolled device was not revoked.")).toBeVisible();
  expect(screen.queryByText("The device is revoked.")).not.toBeInTheDocument();
});

it("shows revocation only after the client returns the revoked state", async () => {
  const gate = deferred<unknown>();
  const revoke = vi.fn(() => gate.promise);
  panel({
    readDevice: async () => committed,
    revoke,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Revoke device" }));
  expect(revoke).toHaveBeenCalledTimes(1);
  expect(screen.queryByText("The device is revoked.")).not.toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Enrollment is committed.");
  gate.resolve({
    phase: "revoked",
    deviceId: "endpoint-1",
    revokedAt: "2026-01-01T00:06:00Z",
    token: "tok-secret",
  });
  expect(await screen.findByText("The device is revoked.")).toBeVisible();
  expect(screen.getByText("2026-01-01T00:06:00Z")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Revoke device" })).not.toBeInTheDocument();
  expect(screen.queryByText("tok-secret")).not.toBeInTheDocument();
});

it("marks a returned stale device record as not current", async () => {
  const gate = deferred<unknown>();
  panel({
    readDevice: async () => committed,
    approveMonitoring: () => gate.promise,
  });
  fireEvent.click(await screen.findByRole("button", { name: "Approve monitoring" }));
  gate.resolve({
    phase: "stale",
    deviceId: "endpoint-1",
    peerFingerprint: fingerprint,
    lastSeenAt: "2026-01-01T00:05:00Z",
    flowCoverage: "counters",
  });
  expect(await screen.findByText("The last device record is stale and is not current.")).toBeVisible();
  expect(screen.getByText("Stale coverage: counters only.")).toBeVisible();
  expect(screen.queryByText("Committed coverage: counters only.")).not.toBeInTheDocument();
  expect(screen.queryByText("Monitoring is approved for this enrolled device.")).not.toBeInTheDocument();
  expect(screen.queryByText(/Current coverage/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Revoke device" })).toBeVisible();
  expect(screen.queryByRole("button", { name: "Approve monitoring" })).not.toBeInTheDocument();
});
