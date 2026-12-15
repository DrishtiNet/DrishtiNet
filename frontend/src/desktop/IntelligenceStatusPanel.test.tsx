/**
 * [INPUT]: Renders IntelligenceStatusPanel with synthetic responses from Tauri core IPC.
 * [OUTPUT]: Tests retention and export scope, provider configuration, independent collection reads and retired results.
 * [POS]: Limits the macOS intelligence view to an explicit set of read-only native commands.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { IntelligenceStatusPanel } from "./IntelligenceStatusPanel";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn(), isTauri: () => true }));
const nativeInvoke = vi.mocked(invoke);

const allowedReads = [
  "desktop_workspace_diagnostics", "monitor_status", "monitor_live_flow_status", "ai_ollama_status", "ai_gemini_status",
  "ai_openai_status", "ai_anthropic_status", "ai_groq_status", "ai_nvidia_status", "ai_custom_status",
];
const diagnostics = {
  retention_days: 19, profile: "desktop-release", egress: "offline", schema_version: 10,
  database_bytes: 8192, workspace_limit_bytes: 536870912, last_committed_interval_at_ms: null,
  latest_session_status: null,
};
const monitor = {
  phase: "running", interface_id: "7:en0", source_issue: null, telemetry_ready: true,
  coverage_gap: null, recovered_interruption: false, last_sample_at_ms: null, totals: null,
};
const external = {
  enabled: false, phase: "off", credential_present: false, models: [], selected_model: null,
  request_id: null, reason: null,
};
const ollama = {
  enabled: false, phase: "off", host: "127.0.0.1", port: 11434, models: [], selected_model: null,
  request_id: null, received_bytes: 0, reason: null,
};

function nativeReply(command: string) {
  if (!allowedReads.includes(command)) throw new Error("Unexpected native command");
  switch (command) {
    case "desktop_workspace_diagnostics": return diagnostics;
    case "monitor_status": return monitor;
    case "monitor_live_flow_status": return { phase: "idle" };
    case "ai_ollama_status": return ollama;
    case "ai_gemini_status": return { ...external, enabled: true, credential_present: true, phase: "configured" };
    case "ai_openai_status": return { ...external, credential_present: true };
    default: return external;
  }
}

function props() {
  return {
    generation: 1, onOpenEvidence: vi.fn(), onOpenMonitoring: vi.fn(),
    onOpenProviderSettings: vi.fn(), onOpenDiagnostics: vi.fn(),
  };
}

function valueFor(label: string | RegExp) {
  return screen.getByText(label, { selector: "dt" }).nextElementSibling;
}

afterEach(() => { nativeInvoke.mockReset(); });

it("shows scoped configuration and opens the four destinations using only the allowed status reads", async () => {
  nativeInvoke.mockImplementation(async (command) => nativeReply(command));
  const navigation = props();
  render(<IntelligenceStatusPanel {...navigation} />);
  expect(await screen.findByText(/closed counter sessions and saved flow windows.*after 19 days/i))
    .toHaveTextContent("desktop-release engine reports an offline egress policy");
  expect(screen.getByText(/In Diagnostics, preview this workspace’s runtime, storage and monitoring summary/i)).toBeVisible();
  expect(valueFor(/interface counters on this Mac/i)).toHaveTextContent("Running · 7:en0");
  expect(valueFor("Live flow metadata")).toHaveTextContent("Off");
  expect(screen.getByText(/flow summaries exclude packet payloads/i))
    .toHaveTextContent(/for a paired device, open Devices to see its recorded monitoring approvals/i);
  expect(valueFor("Ollama")).toHaveTextContent("Off");
  expect(valueFor("Gemini")).toHaveTextContent("Enabled · key present");
  expect(valueFor("OpenAI")).toHaveTextContent("Off · key present");
  expect(valueFor("Custom compatible")).toHaveTextContent("Off · no key");
  expect(screen.getByText(/an enabled provider or saved key shows configuration only/i))
    .toHaveTextContent(/each outbound request needs native approval.*outbound request history is unavailable/i);
  expect(screen.queryByRole("button", { name: /export|erase|delete/i })).toBeNull();

  fireEvent.click(screen.getByRole("button", { name: /investigate stored findings in Evidence/i }));
  fireEvent.click(screen.getByRole("button", { name: "Monitoring" }));
  fireEvent.click(screen.getByRole("button", { name: "Provider settings" }));
  fireEvent.click(screen.getByRole("button", { name: "Diagnostics" }));
  expect(navigation.onOpenEvidence).toHaveBeenCalledOnce();
  expect(navigation.onOpenMonitoring).toHaveBeenCalledOnce();
  expect(navigation.onOpenProviderSettings).toHaveBeenCalledOnce();
  expect(navigation.onOpenDiagnostics).toHaveBeenCalledOnce();
  expect(nativeInvoke.mock.calls.map(([command]) => command).sort()).toEqual([...allowedReads].sort());
  expect(nativeInvoke).toHaveBeenCalledWith("monitor_live_flow_status", { generation: 1 });
  expect(nativeInvoke.mock.calls.filter(([command]) => command !== "monitor_live_flow_status")
    .every((call) => call.length === 1)).toBe(true);
});

it("keeps available reads visible when other reads fail or return malformed values", async () => {
  nativeInvoke.mockImplementation(async (command) => {
    if (command === "desktop_workspace_diagnostics") return { ...diagnostics, retention_days: -1 };
    if (command === "ai_ollama_status") return { ...ollama, enabled: "false" };
    if (command === "monitor_live_flow_status") return { phase: "active" };
    if (command === "ai_gemini_status") throw new Error("private native failure");
    if (command === "ai_custom_status") return { ...external, credential_present: "private key text" };
    return nativeReply(command);
  });
  render(<IntelligenceStatusPanel {...props()} />);
  await waitFor(() => expect(valueFor("Custom compatible")).toHaveTextContent("Unavailable"));
  expect(valueFor(/Workspace retention/)).toHaveTextContent("Unavailable");
  expect(valueFor("Live flow metadata")).toHaveTextContent("Unavailable");
  expect(valueFor("Ollama")).toHaveTextContent("Unavailable");
  expect(valueFor("Gemini")).toHaveTextContent("Unavailable");
  expect(valueFor(/interface counters on this Mac/i)).toHaveTextContent("Running");
  expect(valueFor("OpenAI")).toHaveTextContent("Off · key present");
  expect(screen.queryByText(/private native failure|private key text|-1 days/)).toBeNull();
});

it("does not infer an incident count from idle counters", async () => {
  nativeInvoke.mockImplementation(async (command) =>
    command === "monitor_status" ? { ...monitor, phase: "idle", interface_id: null } : nativeReply(command));
  render(<IntelligenceStatusPanel {...props()} />);
  expect(await screen.findByText("Idle")).toBeVisible();
  expect(screen.queryByText(/no incidents|0 incidents|empty inbox|inbox is empty/i)).toBeNull();
  expect(screen.queryByRole("button", { name: /acknowledge|dismiss|resolve/i })).toBeNull();
  expect(screen.getByRole("button", { name: /stored findings in Evidence/i })).toBeEnabled();
});

it.each([
  [{ phase: "opening" }, "Opening the approved interface"],
  [{ phase: "unavailable", issue: "permission_denied" }, "Permission denied"],
  [{ phase: "unavailable", issue: "interface_changed" }, "Source unavailable"],
  [{ phase: "active", window: null, saving_history: false, delivery_gap: false }, "Active · in memory only"],
  [{ phase: "active", window: null, saving_history: true, delivery_gap: false }, "Active · saving to workspace enabled"],
  [{ phase: "active", window: null, saving_history: true, delivery_gap: true }, "Active · storage interrupted, new windows stay in memory"],
] as const)("reports the live flow scope for %j even if counters cannot be read", async (flow, expected) => {
  nativeInvoke.mockImplementation(async (command) => {
    if (command === "monitor_status") throw new Error("unavailable");
    if (command === "monitor_live_flow_status") return flow;
    return nativeReply(command);
  });
  render(<IntelligenceStatusPanel {...props()} />);
  expect(await screen.findByText(expected)).toBeVisible();
  expect(valueFor(/interface counters on this Mac/i)).toHaveTextContent("Unavailable");
});

it("keeps engine egress unknown when diagnostics return an unsupported policy", async () => {
  nativeInvoke.mockImplementation(async (command) =>
    command === "desktop_workspace_diagnostics" ? { ...diagnostics, egress: "online" } : nativeReply(command));
  render(<IntelligenceStatusPanel {...props()} />);
  await waitFor(() => expect(valueFor(/Workspace retention/)).toHaveTextContent("Unavailable"));
  expect(screen.queryByText(/engine reports an offline egress policy/)).toBeNull();
  expect(valueFor("Gemini")).toHaveTextContent("Enabled · key present");
});

it("discards diagnostics, flow and provider results from a retired generation", async () => {
  let finishDiagnostics!: (value: typeof diagnostics) => void;
  let finishGemini!: (value: typeof external) => void;
  let finishFlow!: (value: { phase: string }) => void;
  const pendingDiagnostics = new Promise<typeof diagnostics>((resolve) => { finishDiagnostics = resolve; });
  const pendingGemini = new Promise<typeof external>((resolve) => { finishGemini = resolve; });
  const pendingFlow = new Promise<{ phase: string }>((resolve) => { finishFlow = resolve; });
  nativeInvoke.mockImplementation(async (command) => {
    if (command === "desktop_workspace_diagnostics") return pendingDiagnostics;
    if (command === "ai_gemini_status") return pendingGemini;
    if (command === "monitor_live_flow_status") return pendingFlow;
    return nativeReply(command);
  });
  const navigation = props();
  const { rerender } = render(<IntelligenceStatusPanel {...navigation} />);
  expect(await screen.findByText("Running · 7:en0")).toBeVisible();
  expect(valueFor("Gemini")).toHaveTextContent("Reading…");
  expect(valueFor("Live flow metadata")).toHaveTextContent("Reading…");
  nativeInvoke.mockImplementation(async (command) =>
    command === "monitor_status" ? { ...monitor, phase: "idle", interface_id: null } : nativeReply(command));
  rerender(<IntelligenceStatusPanel {...navigation} generation={2} />);
  expect(valueFor(/interface counters on this Mac/i)).toHaveTextContent("Reading…");
  expect(screen.queryByText(/7:en0/)).toBeNull();
  expect(await screen.findByText(/after 19 days/)).toBeVisible();
  expect(nativeInvoke).toHaveBeenCalledWith("monitor_live_flow_status", { generation: 2 });
  await act(async () => {
    finishDiagnostics({ ...diagnostics, retention_days: 27 });
    finishGemini(external);
    finishFlow({ phase: "opening" });
    await Promise.all([pendingDiagnostics, pendingGemini, pendingFlow]);
  });
  expect(valueFor(/Workspace retention/)).toHaveTextContent(/19 days/);
  expect(valueFor("Live flow metadata")).toHaveTextContent("Off");
  expect(valueFor(/interface counters on this Mac/i)).toHaveTextContent("Idle");
  expect(valueFor("Gemini")).toHaveTextContent("Enabled · key present");
  expect(screen.queryByText(/27 days/)).toBeNull();
});
