/**
 * [INPUT]: Uses the desktop React entry, an IPC fixture, and Testing Library.
 * [OUTPUT]: Checks onboarding, keyboard focus, scoped incident navigation, file actions, local forecast notes, recovery, AI settings and Windows IPC scope.
 * [POS]: Exercises the renderer without mounting browser routes or network clients.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { invoke } from "@tauri-apps/api/core";
import { DesktopApp } from "./DesktopApp";
import { readRuntimeStatus, readWorkspaceDiagnostics, type DesktopGraph, type DesktopInventory } from "./desktopClient";
import type { MonitorStatus } from "./monitorClient";
import type { EnrolledPeer } from "./pairingClient";

// Production routes can use committed incident fixtures only through explicit previews or tests.
vi.mock("./danie-alerts/fixtures", () => { throw new Error("Production shell imported fabricated incident data"); });
vi.mock("@tauri-apps/api/core", () => ({ isTauri: () => true, invoke: vi.fn() }));

const idleMonitorStatus: MonitorStatus = {
  phase: "idle", interface_id: null, totals: null, last_sample_at_ms: null, source_issue: null,
  telemetry_ready: true, recovered_interruption: false, coverage_gap: null,
};

afterEach(() => {
  vi.mocked(invoke).mockReset();
  vi.unstubAllEnvs();
  localStorage.clear();
});

it("limits the Windows tester to the primary workspace views and IPC", async () => {
  let phase = "ready";
  vi.stubEnv("DRISHTI_WINDOWS_TESTER", "true");
  vi.resetModules();
  const { DesktopApp: WindowsDesktopApp } = await import("./DesktopApp");
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") {
      if (phase === "unknown") throw new Error("Supervisor unavailable");
      return { phase, generation: 1 };
    }
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "desktop_graph") return { nodes: [], edges: [], truncated: false };
    if (command === "desktop_workspace_diagnostics") return {
      profile: "desktop-release", egress: "offline", schema_version: 4,
      database_bytes: 4096, workspace_limit_bytes: 512 * 1024 * 1024, retention_days: 30,
      last_committed_interval_at_ms: null, latest_session_status: null,
    };
    throw new Error("Unexpected Windows tester command");
  });
  render(<WindowsDesktopApp />);
  await screen.findByText("No assets in this workspace yet");
  fireEvent.click(screen.getByRole("button", { name: "Graph" }));
  expect(await screen.findByText("No stored topology in this workspace")).toBeInTheDocument();
  expect(screen.queryByRole("searchbox", { name: "Search topology" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Diagnostics" }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("desktop_workspace_diagnostics"));
  phase = "unknown";
  await screen.findByText("Local engine unavailable.", { selector: "#runtime-status" });
  fireEvent.click(screen.getByRole("button", { name: "Inventory" }));
  expect(screen.queryByRole("region", { name: "Last-known inventory" })).toBeNull();
  phase = "unavailable";
  expect(await screen.findByRole("region", { name: "Last-known inventory" })).toHaveTextContent("stale");
  fireEvent.click(screen.getByRole("button", { name: "Graph" }));
  expect(screen.getByRole("region", { name: "Last-known stored topology" })).toHaveTextContent("stale");
  expect(screen.getAllByRole("navigation")[0]).toHaveTextContent(/^InventoryGraphDiagnostics$/);
  expect(screen.queryByRole("button", { name: /save|export|recovery|monitor|forecast|AI settings/i })).not.toBeInTheDocument();
  expect(new Set(vi.mocked(invoke).mock.calls.map(([command]) => command))).toEqual(new Set([
    "runtime_status", "desktop_inventory", "desktop_graph", "desktop_workspace_diagnostics",
  ]));
});

it("opens and retries AI settings before the local engine is ready", async () => {
  let attempts = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "starting", generation: 1 };
    if (command === "ai_ollama_status") {
      if (++attempts === 1) throw new Error("Fixture status failure");
      return {
        enabled: false, host: "127.0.0.1", port: 11434, phase: "off", models: [],
        selected_model: null, request_id: null, received_bytes: 0, reason: null,
      };
    }
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<DesktopApp />);
  expect(invoke).not.toHaveBeenCalledWith("ai_ollama_status");
  fireEvent.click(screen.getByRole("button", { name: "AI settings" }));
  expect(await screen.findByText("AI provider status is unavailable.")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("Local Ollama is off.")).toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === "ai_ollama_status"))
    .toEqual([["ai_ollama_status"], ["ai_ollama_status"]]);
  expect(screen.getByRole("button", { name: "Open local workspace" })).toBeDisabled();
});

it("uses native file actions and keeps an imported forecast distinct from the sample", async () => {
  let importAttempts = 0;
  const jobId = "1".repeat(32);
  const checkpoint = "a".repeat(64);
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "desktop_export_report") return { status: "saved" };
    if (command === "desktop_import_forecast") {
      if (++importAttempts === 1) return { status: "cancelled" };
      return {
        status: "imported",
        source: "imported_capture",
        forecast: {
          job_id: jobId,
          evidence_status: "insufficient_evidence",
          input_coverage: { observed_flows: 10, flow_windows: 2 },
          model_contract: { schema_version: 1, model_id: "drishtinet-baseline-cpu", feature_schema: "drishtinet-temporal-v1",
            graph_schema: null, graph_mode: "temporal_only", graph_reason: "no_topology", score_semantics: "uncalibrated_score",
            artifact_sha256: checkpoint },
          rollout_steps: [{ step: 1, predicted_class: "NORMAL", prediction_confidence: 0.8, threat_score: 0.2 }],
        },
      };
    }
    throw new Error(`Unexpected native command ${command}`);
  });

  render(<DesktopApp />);
  fireEvent.click(screen.getByRole("button", { name: "Files and backups" }));
  const importButton = await screen.findByRole("button", { name: "Import flow CSV" });
  fireEvent.click(importButton);
  expect(await screen.findByText("Capture import cancelled.")).toBeInTheDocument();
  fireEvent.click(importButton);
  expect(await screen.findByRole("heading", { name: "Imported capture forecast" })).toBeInTheDocument();
  expect(screen.getByText("NORMAL")).toBeInTheDocument();
  const nativeCalls = vi.mocked(invoke).mock.calls.length;
  fireEvent.click(screen.getByText("Draft a local forecast note"));
  fireEvent.change(screen.getByRole("combobox", { name: "Choose a model step" }), { target: { value: "1" } });
  const note = screen.getByRole("region", { name: "Local forecast note" });
  expect(note).toHaveTextContent(jobId);
  expect(note).toHaveTextContent(checkpoint);
  expect(vi.mocked(invoke).mock.calls).toHaveLength(nativeCalls);
  fireEvent.click(screen.getByRole("button", { name: "Inventory" }));
  expect(screen.queryByRole("heading", { name: "Imported capture forecast" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Files and backups" }));
  expect(screen.getByRole("heading", { name: "Imported capture forecast" })).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Export workspace report" }));
  expect(await screen.findByText("Workspace report saved.")).toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.filter(([cmd]) => ["desktop_import_forecast", "desktop_export_report"].includes(cmd))
    .every((call) => call.length === 1)).toBe(true);
  expect(localStorage.length).toBe(1);
});

it("opens device enrollment from the compact navigation without starting monitoring", async () => {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "pairing_status") return { phase: "off", fingerprint: null };
    if (command === "pairing_list_peers") return [];
    if (command === "danie_list_incidents") return { runtime_generation: 1, has_more: false, incidents: [] };
    throw new Error(`Unexpected navigation command ${command}`);
  });
  render(<DesktopApp />);
  await screen.findByRole("button", { name: "Add device" });
  const sections = screen.getByRole("button", { name: "Overview, workspace sections" });
  fireEvent.click(sections);
  const devices = screen.getByRole("button", { name: "Devices" });
  const workspace = screen.getByRole("main");
  workspace.focus();
  fireEvent.keyDown(workspace, { key: "Escape" });
  expect(sections).toHaveAttribute("aria-expanded", "false");
  expect(sections).toHaveFocus();
  fireEvent.click(sections);
  fireEvent.click(devices);
  expect(sections).toHaveAccessibleName("Devices, workspace sections");
  expect(sections).toHaveAttribute("aria-expanded", "false");
  expect(devices).toHaveAttribute("aria-current", "page");
  expect(await screen.findByRole("heading", { name: "Endpoint pairing" })).toBeInTheDocument();
  const commands = vi.mocked(invoke).mock.calls.map(([command]) => command);
  expect(commands).toContain("pairing_status");
  const navigationReads = ["runtime_status", "desktop_prediction_status", "desktop_workspace_diagnostics", "desktop_telemetry_history",
    "monitor_status", "pairing_status", "pairing_list_peers", "danie_list_incidents", "danie_notification_open"];
  expect(commands.every((command) => navigationReads.includes(command))).toBe(true);
});

it("finds a supported workspace view by keyboard and restores focus on dismissal", async () => {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "pairing_list_peers") return [];
    throw new Error(`Unexpected navigation command ${command}`);
  });
  render(<DesktopApp />);
  const trigger = await screen.findByRole("button", { name: "Search workspace views" });
  trigger.focus();
  fireEvent.keyDown(trigger, { key: "k", metaKey: true });
  const search = screen.getByRole("combobox", { name: "Search workspace views" });
  expect(search).toHaveFocus();
  fireEvent.change(search, { target: { value: "unknown selection" } });
  expect(screen.getByText("No matching workspace views.")).toBeVisible();
  fireEvent.keyDown(search, { key: "Escape" });
  expect(trigger).toHaveFocus();

  fireEvent.click(trigger);
  const reopened = screen.getByRole("combobox", { name: "Search workspace views" });
  fireEvent.change(reopened, { target: { value: "stored inventory" } });
  expect(screen.getByRole("option", { name: /Inventory/, selected: true })).toBeVisible();
  fireEvent.keyDown(reopened, { key: "Enter" });
  expect(await screen.findByRole("heading", { name: "Stored assets" })).toBeVisible();
  expect(screen.getByRole("main")).toHaveFocus();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
});

it("persists only explicit desktop appearance and sidebar choices", async () => {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "pairing_list_peers") return [];
    if (command === "monitor_status") return idleMonitorStatus;
    throw new Error(`Unexpected preferences command ${command}`);
  });
  const first = render(<DesktopApp />);
  await screen.findByText("Local workspace ready.");
  fireEvent.click(screen.getByRole("button", { name: "Open settings" }));
  expect(await screen.findByRole("button", { name: "Local counters · off" })).toBeVisible();
  fireEvent.click(screen.getByRole("radio", { name: "Dark" }));
  expect(first.container.querySelector(".desktop-workspace")).toHaveAttribute("data-theme", "dark");
  fireEvent.click(screen.getByRole("button", { name: "Collapse sidebar" }));
  expect(screen.getByRole("button", { name: "Expand sidebar" })).toHaveAttribute("aria-pressed", "true");
  expect(localStorage.getItem("drishtinet.desktop.appearance")).toBe("dark");
  first.unmount();

  const next = render(<DesktopApp />);
  await screen.findByText("Local workspace ready.");
  expect(next.container.querySelector(".desktop-workspace")).toHaveAttribute("data-theme", "dark");
  expect(screen.getByRole("button", { name: "Expand sidebar" })).toHaveAttribute("aria-pressed", "true");
  fireEvent.click(screen.getByRole("button", { name: "Open settings" }));
  expect(await screen.findByRole("button", { name: "Local counters · off" })).toBeVisible();
  fireEvent.click(screen.getByRole("radio", { name: "Light" }));
  expect(next.container.querySelector(".desktop-workspace")).toHaveAttribute("data-theme", "light");
});

it("keeps Copilot local until the operator selects stored evidence or a provider view", async () => {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "pairing_list_peers") return [];
    throw new Error(`Unavailable fixture command ${command}`);
  });
  render(<DesktopApp />);
  await screen.findByText("Local workspace ready.");
  fireEvent.click(screen.getByRole("button", { name: "Security Copilot" }));
  expect(screen.getByRole("heading", { name: "Local evidence assistant" })).toBeVisible();
  expect(vi.mocked(invoke).mock.calls.some(([command]) => command === "desktop_evidence_graph" || command.startsWith("ai_"))).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Load stored evidence for explanation" }));
  expect(screen.getByRole("region", { name: "Evidence explanation workspace" })).toHaveFocus();
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("desktop_evidence_graph"));
  expect(vi.mocked(invoke).mock.calls.some(([command]) => command.startsWith("ai_"))).toBe(false);
});

it("opens the local workspace and discards a read from a replaced engine", async () => {
  let generation = 1;
  let completePreviousRead!: (inventory: DesktopInventory) => void;
  const previousRead = new Promise<DesktopInventory>((resolve) => {
    completePreviousRead = resolve;
  });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation };
    if (command === "desktop_inventory") {
      return generation === 1 ? previousRead : { assets: [], truncated: false };
    }
    throw new Error(`Unexpected native command ${command}`);
  });

  render(<DesktopApp />);
  expect(screen.getByRole("heading", { name: "Welcome to DrishtiNet" })).toBeInTheDocument();
  const open = screen.getByRole("button", { name: "Open local workspace" });
  await waitFor(() => expect(open).toBeEnabled());
  fireEvent.click(open);
  fireEvent.click(screen.getByRole("button", { name: "Inventory" }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("desktop_inventory"));

  generation = 2;
  await act(async () => {
    completePreviousRead({
      assets: [{ id: "replaced", name: "Previous generation asset", kind: "server", zone: null }],
      truncated: false,
    });
  });
  expect(screen.queryByText("Previous generation asset")).toBeNull();
  expect(await screen.findByText("No assets in this workspace yet")).toBeInTheDocument();
  expect(localStorage.length).toBe(1);
  expect(localStorage.getItem("drishtinet.desktop.workspaceOpened")).toBe("true");
  expect(vi.mocked(invoke).mock.calls.filter(([cmd]) => cmd === "desktop_inventory")
    .every((call) => call.length === 1)).toBe(true);
});

it("offers isolated recovery when the live engine is unavailable", async () => {
  const recoveryId = "00000000-0000-4000-8000-000000000012";
  let attempts = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "unavailable", generation: 2 };
    if (command === "desktop_backup_recover") {
      if (++attempts === 1) throw "backup_keychain_access_denied";
      return { status: "recovered", recovery_id: recoveryId, schema_version: 4 };
    }
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<DesktopApp />);
  const recover = await screen.findByRole("button", { name: "Recover workspace copy" });
  expect(screen.queryByRole("button", { name: "Save encrypted backup" })).not.toBeInTheDocument();
  fireEvent.click(recover);
  expect(await screen.findByText("Keychain access was denied.")).toBeInTheDocument();
  fireEvent.click(recover);
  expect(await screen.findByText(`Recovery copy ${recoveryId} saved under workspace-data/recoveries.`)).toBeInTheDocument();
  expect(invoke).toHaveBeenCalledWith("desktop_backup_recover");
});

it("reports workspace export cancellation, failure, and a separate copy without selecting it", async () => {
  const recoveryId = "00000000-0000-4000-8000-000000000014";
  let attempts = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "unavailable", generation: 1 };
    if (command === "recovery_workspace_status") return {
      active_recovery_id: null, active_selection_invalid: false,
      next_launch_recovery_id: null, next_selection_invalid: false,
      recovery_ids: attempts === 3 ? [recoveryId] : [], listing_unavailable: false, truncated: false,
    };
    if (command === "desktop_import_legacy_copy") {
      if (++attempts === 1) return { status: "cancelled" };
      if (attempts === 2) throw "The selected workspace export could not be verified";
      return { status: "imported", recovery_id: recoveryId };
    }
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<DesktopApp />);
  fireEvent.click(screen.getByRole("button", { name: "Recovery" }));
  await screen.findByText("No recovered workspaces listed");
  const importExport = screen.getByRole("button", { name: "Import workspace export" });
  fireEvent.click(importExport);
  expect(await screen.findByText("Workspace export import cancelled.")).toBeInTheDocument();
  fireEvent.click(importExport);
  expect(await screen.findByText("Choose a valid, closed legacy SQLite export from one non-demo organization.")).toBeInTheDocument();
  fireEvent.click(importExport);
  expect(await screen.findByText(`Recovery copy ${recoveryId} saved. Refresh the Recovery list, choose the copy for next launch, then quit and reopen DrishtiNet.`)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Refresh recovered workspaces" }));
  expect(await screen.findByRole("button", { name: `Use on next launch (Recovery ${recoveryId})` })).toBeEnabled();
  expect(screen.getByRole("button", { name: "Selected for next launch (Primary workspace)" })).toBeDisabled();
  const calls = vi.mocked(invoke).mock.calls;
  expect(calls.filter(([command]) => command === "desktop_import_legacy_copy")).toEqual([
    ["desktop_import_legacy_copy"], ["desktop_import_legacy_copy"], ["desktop_import_legacy_copy"],
  ]);
  expect(calls.some(([command]) => command === "recovery_select_workspace")).toBe(false);
});

it("can schedule the primary workspace after an invalid selection with the engine unavailable", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "unavailable", generation: 1 };
    if (command === "recovery_workspace_status") return {
      active_recovery_id: null, active_selection_invalid: true,
      next_launch_recovery_id: null, next_selection_invalid: true,
      recovery_ids: [], listing_unavailable: false, truncated: false,
    };
    if (command === "recovery_select_workspace") return {
      outcome: "scheduled", next_launch_recovery_id: null, next_selection_invalid: false,
    };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<DesktopApp />);
  await screen.findByText("Local engine unavailable.");
  expect(vi.mocked(invoke).mock.calls.map(([command]) => command)).not.toContain("recovery_workspace_status");
  fireEvent.click(screen.getByRole("button", { name: "Recovery" }));
  const selectPrimary = await screen.findByRole("button", { name: "Use on next launch (Primary workspace)" });
  fireEvent.click(selectPrimary);
  expect(await screen.findByText("Primary workspace is scheduled for next launch.")).toBeInTheDocument();
  expect(screen.getByText("Selection unavailable")).toBeInTheDocument();
  expect(invoke).toHaveBeenCalledWith("recovery_workspace_status");
  expect(invoke).toHaveBeenCalledWith("recovery_select_workspace", { recoveryId: null });
});

it("shows the paired startup outcome and can replace the next-launch choice", async () => {
  const pairedId = "00000000-0000-4000-8000-000000000017";
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "recovery_workspace_status") return {
      active_recovery_id: null, active_paired_recovery_id: pairedId, active_selection_invalid: false,
      next_launch_recovery_id: null, next_launch_paired_recovery_id: pairedId, next_selection_invalid: false,
      paired_activation: "activated", recovery_ids: [], listing_unavailable: false, truncated: false,
    };
    if (command === "recovery_select_workspace") return {
      outcome: "scheduled", next_launch_recovery_id: null, next_launch_paired_recovery_id: null,
      next_selection_invalid: false,
    };
    throw new Error(`Unexpected native command ${command}`);
  });
  render(<DesktopApp />);
  fireEvent.click(screen.getByRole("button", { name: "Recovery" }));
  await screen.findByText("Paired recovery is active. Start monitoring to grant fresh consent.");
  expect(screen.getAllByText(`Paired recovery ${pairedId}`)).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: "Use on next launch (Primary workspace)" }));
  await screen.findByText("Primary workspace is scheduled for next launch.");
  expect(screen.getAllByText(`Paired recovery ${pairedId}`)).toHaveLength(1);
});

async function openGraph() {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  render(<DesktopApp />);
  await screen.findByText("Local workspace ready.");
  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Graph" })));
}

it("shows returned directed topology and filters and selects assets and connections", async () => {
  const graph: DesktopGraph = {
    nodes: [
      { id: "router-01", label: "Branch router", kind: "router" },
      { id: "store-01", label: "Audit store", kind: "server" },
      { id: "archive-01", label: "Archive host", kind: "server" },
    ],
    edges: [
      { source: "router-01", target: "store-01" },
      { source: "store-01", target: "router-01" },
      { source: "store-01", target: "archive-01" },
    ],
    truncated: true,
  };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "desktop_graph") return graph;
    throw new Error(`Unexpected native command ${command}`);
  });

  await openGraph();
  const diagram = await screen.findByRole("img", { name: "Stored topology diagram" });
  expect(diagram.querySelectorAll("path[marker-end]")).toHaveLength(3);
  expect(screen.getByText(/The engine limited this response/)).toBeInTheDocument();
  const assets = within(screen.getByRole("list", { name: "Topology assets" }));
  const connections = within(screen.getByRole("list", { name: "Topology connections" }));
  const router = assets.getByRole("button", { name: /Branch router/ });
  const outbound = connections.getByRole("button", { name: /Branch router to Audit store/ });
  const inbound = connections.getByRole("button", { name: /Audit store to Branch router/ });

  fireEvent.click(router);
  expect(router).toHaveAttribute("aria-pressed", "true");
  expect(diagram.querySelectorAll('path[stroke-width="3"]')).toHaveLength(2);
  fireEvent.click(outbound);
  expect(outbound).toHaveAttribute("aria-pressed", "true");
  expect(inbound).toHaveAttribute("aria-pressed", "false");
  expect(router).toHaveAttribute("aria-pressed", "false");
  expect(diagram.querySelectorAll('path[stroke-width="3"]')).toHaveLength(1);

  const search = screen.getByRole("searchbox", { name: "Search topology" });
  fireEvent.change(search, { target: { value: " ROUTER-01 " } });
  expect(assets.getAllByRole("button")).toHaveLength(2);
  expect(connections.getAllByRole("button")).toHaveLength(2);
  expect(assets.queryByRole("button", { name: /Archive host/ })).not.toBeInTheDocument();
  expect(outbound).toHaveAttribute("aria-pressed", "false");
  expect(diagram.querySelectorAll("path[marker-end]")).toHaveLength(2);

  fireEvent.change(search, { target: { value: "nonexistent" } });
  expect(screen.getByText("No matching topology records")).toBeInTheDocument();
  expect(screen.queryByRole("img", { name: "Stored topology diagram" })).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.filter(([command]) => command === "desktop_graph")).toEqual([["desktop_graph"]]);
});

it("keeps assets visible when the graph returns zero connections", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "desktop_graph") return {
      nodes: [{ id: "asset-01", label: "Stored workstation", kind: "workstation" }], edges: [], truncated: false,
    };
    throw new Error(`Unexpected native command ${command}`);
  });

  await openGraph();
  const diagram = await screen.findByRole("img", { name: "Stored topology diagram" });
  expect(diagram.querySelectorAll("path[marker-end]")).toHaveLength(0);
  expect(screen.getByText("No stored connections were returned.")).toBeInTheDocument();
  const asset = screen.getByRole("button", { name: /Stored workstation/ });
  fireEvent.click(asset);
  expect(asset).toHaveAttribute("aria-pressed", "true");
});

it("distinguishes an unavailable graph read from a genuinely empty result", async () => {
  let reads = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation: 1 };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "desktop_graph") {
      if (++reads === 1) throw new Error("Fixture graph read failure");
      return { nodes: [], edges: [], truncated: false };
    }
    throw new Error(`Unexpected native command ${command}`);
  });

  await openGraph();
  const error = await screen.findByRole("alert");
  expect(error).toHaveTextContent("The stored topology could not be read from the local workspace.");
  expect(screen.queryByText("No stored topology in this workspace")).not.toBeInTheDocument();
  await act(async () => fireEvent.click(within(error).getByRole("button", { name: "Retry" })));
  expect(await screen.findByText("No stored topology in this workspace")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Forecast preview" })).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.some(([command]) => command === "desktop_forecast")).toBe(false);
});

it("discards a delayed graph reply from a replaced engine", async () => {
  let generation = 1;
  let completePreviousRead!: (graph: DesktopGraph) => void;
  const previousRead = new Promise<DesktopGraph>((resolve) => { completePreviousRead = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase: "ready", generation };
    if (command === "desktop_inventory") return { assets: [], truncated: false };
    if (command === "desktop_graph") {
      return generation === 1 ? previousRead : {
        nodes: [{ id: "asset-01", label: "Current generation asset", kind: "server" }], edges: [], truncated: false,
      };
    }
    throw new Error(`Unexpected native command ${command}`);
  });

  await openGraph();
  expect(await screen.findByText("Loading stored topology…")).toBeInTheDocument();
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("desktop_graph"));
  generation = 2;
  await act(async () => {
    completePreviousRead({
      nodes: [{ id: "asset-01", label: "Previous generation asset", kind: "server" }], edges: [], truncated: false,
    });
  });
  expect(screen.queryByRole("button", { name: /Previous generation asset/ })).not.toBeInTheDocument();
  expect(await screen.findByRole("button", { name: /Current generation asset/ })).toBeInTheDocument();
});

it("keeps graph search focused and its timestamped snapshot stale until the same engine replies", async () => {
  let phase = "ready";
  let generation = 1;
  let reads = 0;
  let refresh!: (graph: DesktopGraph) => void;
  const nextGraph = new Promise<DesktopGraph>((resolve) => { refresh = resolve; });
  const graph = (label: string) => ({ nodes: [{ id: "server", label, kind: "server" }], edges: [], truncated: false });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase, generation };
    if (command === "desktop_graph") return ++reads === 1 ? graph("First server") : nextGraph;
    throw new Error("Source unavailable");
  });
  await openGraph();
  const search = await screen.findByRole("searchbox", { name: "Search topology" });
  search.focus();
  fireEvent.change(search, { target: { value: "server" } });

  phase = "restarting";
  const stale = await screen.findByRole("region", { name: "Last-known stored topology" });
  expect(stale).toHaveTextContent("First server");
  expect(stale.querySelector("time")).toHaveAttribute("datetime");
  expect(search).toHaveFocus();
  expect(reads).toBe(1);

  phase = "ready";
  await waitFor(() => expect(reads).toBe(2));
  expect(stale).toHaveTextContent("stale");
  expect(search).toHaveFocus();
  await act(async () => refresh(graph("Refreshed server")));
  expect(screen.queryByRole("region", { name: "Last-known stored topology" })).toBeNull();
  expect(screen.getByRole("button", { name: /Refreshed server/ })).toBeVisible();
  expect(search).toHaveValue("server");
  expect(search).toHaveFocus();

  generation = 2;
  phase = "starting";
  await screen.findByText("Starting local engine…", { selector: "#runtime-status" });
  expect(screen.queryByText("Refreshed server")).toBeNull();
  expect(screen.queryByRole("searchbox", { name: "Search topology" })).toBeNull();
  expect(screen.getByRole("main", { name: "Graph" })).toHaveFocus();
});

async function interruptFocusedExport() {
  const runtime = { phase: "ready", generation: 1 };
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { ...runtime };
    throw new Error("Source unavailable");
  });
  render(<DesktopApp />);
  fireEvent.click(screen.getByRole("button", { name: "Files and backups" }));
  const action = await screen.findByRole("button", { name: "Export workspace report" });
  action.focus();
  runtime.phase = "unavailable";
  await screen.findByText("Local engine unavailable.", { selector: "#runtime-status" });
  expect(action).not.toBeInTheDocument();
  expect(screen.getByRole("main", { name: "Files and backups" })).toHaveFocus();

  return async (generation = 1) => {
    runtime.generation = generation;
    runtime.phase = "ready";
    return screen.findByRole("button", { name: "Export workspace report" });
  };
}

it("returns focus to the interrupted export action when the same engine reconnects", async () => {
  const reconnect = await interruptFocusedExport();
  expect(await reconnect()).toHaveFocus();
});

it("waits for the current registry before restoring focus to Add device on reconnect", async () => {
  const runtime = { phase: "ready", generation: 1 };
  let reads = 0;
  let complete!: () => void;
  const pending = new Promise<never[]>(resolve => { complete = () => resolve([]); });
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  vi.mocked(invoke).mockImplementation(async command => {
    if (command === "runtime_status") return { ...runtime };
    if (command === "pairing_list_peers") return ++reads === 1 ? [] : pending;
    throw new Error("Source unavailable");
  });
  render(<DesktopApp />);
  (await screen.findByRole("button", { name: "Add device" })).focus();
  runtime.phase = "unavailable";
  await screen.findByText("Local engine unavailable.", { selector: "#runtime-status" });
  const main = screen.getByRole("main", { name: "Overview" });
  expect(main).toHaveFocus();
  runtime.phase = "ready";
  await waitFor(() => expect(reads).toBe(2));
  expect(main).toHaveFocus();
  await act(async () => complete());
  expect(screen.getByRole("button", { name: "Add device" })).toHaveFocus();
});

it("retires export focus when the user visits Recovery and comes back before reconnecting", async () => {
  const reconnect = await interruptFocusedExport();
  fireEvent.click(screen.getByRole("button", { name: "Recovery" }));
  expect(screen.getByRole("button", { name: "Import workspace export" })).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "Files and backups" }));
  await reconnect();
  expect(screen.getByRole("main", { name: "Files and backups" })).toHaveFocus();
});

it("keeps focus on the user's chosen control during a same-generation reconnect", async () => {
  const reconnect = await interruptFocusedExport();
  const recovery = screen.getByRole("button", { name: "Recovery" });
  recovery.focus();
  await reconnect();
  expect(recovery).toHaveFocus();
});

it("keeps focus on Files and backups when a replacement engine offers the same export action", async () => {
  const reconnect = await interruptFocusedExport();
  await reconnect(2);
  expect(screen.getByRole("main", { name: "Files and backups" })).toHaveFocus();
});

it("opens enrollment from Overview and keeps the local monitoring handoff read-only", async () => {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  const incidentId = "10000000-0000-5000-a000-000000000001";
  const deviceId = "10000000-0000-4000-a000-000000000002";
  const feedbackId = "c4d67ef9-e535-40e1-8e0e-ab4ad6563fc4";
  let openNotification = false;
  let peers: EnrolledPeer[] = [];
  vi.mocked(invoke).mockImplementation(async (command, args) => {
    switch (command) {
      case "runtime_status": return { phase: "ready", generation: 7 };
      case "danie_list_incidents": {
        const incidents = [{ incident_id: incidentId, device_id: deviceId,
        status: "open", kind: "security_anomaly", reason: "lab_k_of_n", calibration_claim: "lab_only",
        confirmed_attack: false, opened_at_ms: 100,
        }];
        return args && "version" in args ? { version: 2, runtime_generation: 7, incidents, next: null, count: { value: 1, complete: true } }
          : { runtime_generation: 7, has_more: false, incidents };
      }
      case "danie_incident_detail": return { runtime_generation: 7, incident_id: incidentId,
        device_id: deviceId, status: "open", calibration_claim: "lab_only",
        model_profile: "d_only_lab_fixture", policy_revision: "fixture-v1", evidence_ref: "counter:1",
        notification_state: "denied", delivered: false };
      case "danie_incident_evidence": return { runtime_generation: 7, incident_id: incidentId, evidence_ref: "counter:1",
        observation: { source_kind: "endpoint_counter_v1", coverage: "observed_complete", start_ms: 76, end_ms: 99, available_at_ms: 101 } };
      case "danie_incident_review": return args && "feedbackId" in args && args.feedbackId === feedbackId ? {
        result: "committed", runtime_generation: 7, receipt: { incident_id: incidentId, action: "acknowledge",
          status: "acknowledged", feedback_id: feedbackId, applied_to_model: false },
      } : { result: "uncertain", runtime_generation: 7, feedback_id: feedbackId };
      case "danie_notification_permission": return "denied";
      case "danie_notification_open": return openNotification ? { runtime_generation: 7, incident_id: incidentId,
        notification_id: "e3a71a9e-37f2-5975-afea-3881c3f5d826" } : null;
      case "pairing_list_peers": return peers;
      case "pairing_status": return { phase: "off", fingerprint: null };
      case "monitor_status": return idleMonitorStatus;
      case "monitor_capabilities": return { supported: true, mode: "interface_counters", interfaces: [] };
      case "desktop_telemetry_history": return { source: "interface_counters", windows: [], next_cursor: null };
      case "desktop_workspace_diagnostics": return { profile: "desktop-release", egress: "offline", retention_days: 30,
        database_bytes: 0, workspace_limit_bytes: 536870912, schema_version: 12, last_committed_interval_at_ms: null, latest_session_status: null };
      default: throw new Error("Unexpected workspace command");
    }
  });
  render(<DesktopApp />);
  fireEvent.click(await screen.findByRole("button", { name: "Add device" }));
  expect(await screen.findByRole("button", { name: "Open pairing invitation" })).toBeEnabled();
  expect(screen.getByRole("button", { name: "Choose host interface" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Monitor this Mac" }));
  expect(await screen.findByText("Monitoring is off.")).toBeVisible();
  expect(await screen.findByText("No committed monitoring intervals")).toBeVisible();
  expect(new Set(vi.mocked(invoke).mock.calls.map(([command]) => command))).toEqual(new Set([
    "runtime_status", "desktop_workspace_diagnostics", "desktop_telemetry_history", "pairing_list_peers",
    "pairing_status", "monitor_capabilities", "monitor_status", "danie_list_incidents", "desktop_prediction_status", "danie_notification_open",
  ]));
  fireEvent.click(screen.getByRole("button", { name: "Notification status" }));
  expect(await screen.findByRole("region", { name: "Incident investigation" })).toHaveFocus();
  const incident = await screen.findByRole("button", { name: /Security anomaly.*10000000-0000-5000/i });
  fireEvent.click(incident);
  expect(await screen.findByText("Inbox only · permission denied")).toBeVisible();
  expect(screen.getByText("counter:1")).toBeVisible();
  expect(screen.getByRole("group", { name: "Selected incident" })).toHaveFocus();
  fireEvent.click(screen.getByRole("button", { name: "Read saved evidence" }));
  expect(await screen.findByText("Complete observed interval")).toBeVisible();
  fireEvent.change(screen.getByLabelText("Review decision"), { target: { value: "acknowledge" } });
  fireEvent.click(screen.getByRole("button", { name: "Record review" }));
  expect(await screen.findByText(`Recorded as acknowledged. Feedback ID ${feedbackId}.`)).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("danie_incident_review", { generation: 7, incidentId, action: "acknowledge", feedbackId });
  fireEvent.click(screen.getByRole("button", { name: "Back to incident list" }));
  expect(incident).toHaveFocus();
  fireEvent.click(screen.getByRole("button", { name: "Investigate stored findings in Evidence" }));
  await waitFor(() => expect(invoke).toHaveBeenCalledWith("desktop_evidence_graph"));
  openNotification = true;
  fireEvent.click(screen.getByRole("button", { name: "Search workspace views" }));
  expect(screen.getByRole("dialog")).toBeVisible();
  fireEvent.focus(window);
  expect(await screen.findByRole("group", { name: "Selected incident" })).toHaveFocus();
  expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

  openNotification = false;
  peers = Array.from({ length: 11 }, (_, index) => ({
    endpoint_id: index === 10 ? deviceId : `20000000-0000-4000-a000-${String(index).padStart(12, "0")}`,
    fingerprint: index.toString(16).repeat(64), enrolled_at_ms: 1, revoked_at_ms: null,
  }));
  const beforeNavigation = vi.mocked(invoke).mock.calls.length;
  fireEvent.click(await screen.findByRole("button", { name: "Open device record" }));
  const device = await screen.findByRole("button", { name: `Details for ${deviceId}, enrolled` });
  expect(device).toHaveAttribute("aria-expanded", "true");
  expect(device).toHaveFocus();
  expect(screen.getByText("Page 2 of 2")).toBeVisible();
  const deviceReads = vi.mocked(invoke).mock.calls.slice(beforeNavigation).map(([command]) => command);
  expect(deviceReads.every((command) => ["runtime_status", "pairing_list_peers", "pairing_status", "monitor_status",
    "danie_notification_open", "danie_peer_monitoring"].includes(command))).toBe(true);
});

it.each(["a missing endpoint", "a replacement engine"])("keeps incident navigation scoped with %s", async (scenario) => {
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  const incidentId = "10000000-0000-5000-a000-000000000001";
  const endpoint = { endpoint_id: "10000000-0000-4000-a000-000000000002",
    fingerprint: "a".repeat(64), enrolled_at_ms: 1, revoked_at_ms: null };
  const other = { ...endpoint, endpoint_id: "10000000-0000-4000-a000-000000000003" };
  let generation = 7;
  let requestedDevice = false;
  let finishRegistry!: (peers: EnrolledPeer[]) => void;
  const delayedRegistry = new Promise<EnrolledPeer[]>((resolve) => { finishRegistry = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "runtime_status": return { phase: "ready", generation };
      case "danie_notification_open": return generation === 7 && !requestedDevice
        ? { runtime_generation: 7, incident_id: incidentId, notification_id: "e3a71a9e-37f2-5975-afea-3881c3f5d826" } : null;
      case "danie_incident_detail": return { runtime_generation: 7, incident_id: incidentId, device_id: endpoint.endpoint_id,
        status: "open", calibration_claim: "lab_only", model_profile: "d_only_lab_fixture", policy_revision: "fixture-v1",
        evidence_ref: "counter:1", notification_state: "denied", delivered: false };
      case "pairing_list_peers": return generation === 8 ? [endpoint] : requestedDevice ? delayedRegistry : [];
      default: throw new Error("Source unavailable");
    }
  });
  render(<DesktopApp />);
  const openDevice = await screen.findByRole("button", { name: "Open device record" });
  requestedDevice = true;
  fireEvent.click(openDevice);
  expect(await screen.findByText("Reading enrolled devices…")).toBeVisible();
  if (scenario === "a replacement engine") {
    generation = 8;
    expect(await screen.findByRole("button", { name: `Details for ${endpoint.endpoint_id}, enrolled` }))
      .toHaveAttribute("aria-expanded", "false");
    await act(async () => finishRegistry([endpoint]));
    expect(screen.getByRole("button", { name: `Details for ${endpoint.endpoint_id}, enrolled` }))
      .toHaveAttribute("aria-expanded", "false");
  } else {
    await act(async () => finishRegistry([other]));
    expect(await screen.findByText("The incident’s endpoint record is unavailable in this workspace.")).toBeVisible();
    expect(screen.getByRole("button", { name: `Details for ${other.endpoint_id}, enrolled` }))
      .toHaveAttribute("aria-expanded", "false");
  }
  expect(invoke).not.toHaveBeenCalledWith("danie_peer_monitoring", expect.anything());
});

it("rejects invalid runtime generation, phase and diagnostic fields before mounting workspace data", async () => {
  vi.mocked(invoke).mockResolvedValueOnce({ phase: "ready", generation: -1 })
    .mockResolvedValueOnce({ phase: "guessed", generation: 1 })
    .mockResolvedValueOnce(null).mockResolvedValueOnce({ retention_days: 30 });
  await expect(readRuntimeStatus()).rejects.toThrow("Invalid engine generation");
  await expect(readRuntimeStatus()).rejects.toThrow("Invalid engine status");
  await expect(readWorkspaceDiagnostics()).rejects.toThrow("Invalid workspace diagnostics");
  await expect(readWorkspaceDiagnostics()).rejects.toThrow("Invalid workspace diagnostics");
});

it("keeps the last committed interval when its engine goes offline and forgets it on replacement", async () => {
  let phase = "ready";
  let generation = 1;
  const interval = { session_id: "771e0313-8b2b-4691-9664-7830fb6a3a28", seq: "5", observed_at_ms: 1700000000000,
    rx_bytes: "831", tx_bytes: "24", rx_packets: "7", tx_packets: "1", session_status: "active" };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "runtime_status") return { phase, generation };
    if (command === "desktop_telemetry_history") return { source: "interface_counters", windows: [interval], next_cursor: null };
    throw new Error("Source unavailable");
  });
  localStorage.setItem("drishtinet.desktop.workspaceOpened", "true");
  render(<DesktopApp />);
  await screen.findByRole("figure", { name: "Bytes per recorded interval" });
  screen.getByRole("button", { name: "Refresh overview" }).focus();
  phase = "unavailable";
  const stale = await screen.findByRole("region", { name: "Last-known counter interval" });
  expect(stale).toHaveTextContent("stale");
  expect(stale).toHaveTextContent("Received 831 bytes · Sent 24 bytes");
  expect(stale.querySelector("time")).toHaveAttribute("datetime", new Date(interval.observed_at_ms).toISOString());
  expect(screen.getByRole("main", { name: "Overview" })).toHaveFocus();
  fireEvent.click(screen.getByRole("button", { name: "Recovery" }));
  expect(screen.getByRole("button", { name: "Import workspace export" })).toBeEnabled();
  fireEvent.click(screen.getByRole("button", { name: "AI settings" }));
  expect(screen.getByRole("button", { name: "Local Ollama" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Monitoring" }));
  expect(screen.getByRole("region", { name: "Last-known counter interval" })).toHaveTextContent("stale");
  const overview = screen.getByRole("button", { name: "Overview" });
  overview.focus();
  phase = "ready";
  await screen.findByText("Local workspace ready.");
  expect(overview).toHaveFocus();
  phase = "unavailable";
  await screen.findByRole("region", { name: "Last-known counter interval" });
  generation++;
  await waitFor(() => expect(screen.queryByRole("region", { name: "Last-known counter interval" })).toBeNull());
});
