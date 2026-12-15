/**
 * [INPUT]: Uses validated synthetic peer records and scoped native IPC replies.
 * [OUTPUT]: Verifies explicit peer selection, credential scope and stale-generation retirement.
 * [POS]: Covers the dedicated intelligence route without starting collection or training automatically.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { IntelligenceWorkspace } from "./IntelligenceWorkspace";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const ipc = vi.mocked(invoke);
const active = { endpoint_id: "10000000-0000-4000-a000-000000000001", fingerprint: "ab".repeat(32), enrolled_at_ms: 10, revoked_at_ms: null };
const revoked = { ...active, endpoint_id: "10000000-0000-4000-a000-000000000002", fingerprint: "cd".repeat(32), revoked_at_ms: 20 };
afterEach(() => ipc.mockReset());

it("opens scoped intelligence only after a validated read and operator selection", async () => {
  const openDevices = vi.fn();
  ipc.mockResolvedValueOnce([active, revoked]);
  render(<IntelligenceWorkspace generation={8} openDevices={openDevices} />);
  expect(ipc).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Read enrolled identities" }));
  const select = await screen.findByRole("combobox", { name: "Enrolled identity" });
  expect(ipc).toHaveBeenCalledWith("pairing_list_peers", { generation: 8 });
  fireEvent.change(select, { target: { value: active.endpoint_id } });
  expect(screen.getByText(active.fingerprint)).toBeVisible();
  expect(screen.getByRole("region", { name: "DANIE shadow fusion" })).toBeVisible();
  expect(screen.getByRole("region", { name: "Local laboratory training" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Open current device record" }));
  expect(openDevices).toHaveBeenCalledWith(active.endpoint_id);
  fireEvent.change(select, { target: { value: revoked.endpoint_id } });
  expect(screen.getByText(revoked.fingerprint)).toBeVisible();
  expect(screen.queryByRole("region", { name: "DANIE shadow fusion" })).toBeNull();
  expect(screen.queryByRole("region", { name: "Local laboratory training" })).toBeNull();
  expect(ipc).toHaveBeenCalledTimes(1);
});

it("discards a registry read when the ready generation changes", async () => {
  let finish!: (peers: (typeof active)[]) => void;
  ipc.mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
  const { rerender } = render(<IntelligenceWorkspace generation={8} openDevices={vi.fn()} />);
  fireEvent.click(screen.getByRole("button", { name: "Read enrolled identities" }));
  rerender(<IntelligenceWorkspace generation={9} openDevices={vi.fn()} />);
  await act(async () => finish([active]));
  expect(screen.queryByRole("combobox", { name: "Enrolled identity" })).toBeNull();
  expect(screen.getByRole("button", { name: "Read enrolled identities" })).toBeEnabled();
});
