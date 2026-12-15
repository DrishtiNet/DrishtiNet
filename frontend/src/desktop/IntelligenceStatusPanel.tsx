/**
 * [INPUT]: Reads workspace diagnostics, counter and live flow status, and native AI provider settings.
 * [OUTPUT]: Exports IntelligenceStatusPanel and its ready-generation and navigation props.
 * [POS]: Discloses macOS collection, retention and provider scope for the current generation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useCallback, useEffect, useState } from "react";
import { Button } from "../components/Button";
import { Panel } from "../components/ui/console";
import { readOllamaStatus } from "./ai-settings/aiSettingsClient";
import {
  externalAIProviderNames, externalAISettingsClients, type ExternalAIProvider,
} from "./ai-settings/geminiSettingsClient";
import { readWorkspaceDiagnostics } from "./desktopClient";
import { readFlowStatus } from "./flowClient";
import { readMonitorStatus, type MonitorStatus } from "./monitorClient";

export type IntelligenceStatusPanelProps = {
  generation: number;
  onOpenEvidence: () => void;
  onOpenMonitoring: () => void;
  onOpenProviderSettings: () => void;
  onOpenDiagnostics: () => void;
};

async function readWorkspacePolicy(): Promise<string> {
  const { retention_days, profile, egress } = await readWorkspaceDiagnostics();
  return `Closed counter sessions and saved flow windows are eligible for removal after ${retention_days} ${retention_days === 1 ? "day" : "days"}. The ${profile} engine reports an ${egress} egress policy.`;
}

const monitorPhases: Record<MonitorStatus["phase"], string> = {
  idle: "Idle", running: "Running", paused: "Paused", denied: "Permission denied",
  unsupported: "Unsupported", unavailable: "Source unavailable",
};

async function readCounterSource(): Promise<string> {
  const { phase, interface_id } = await readMonitorStatus();
  return interface_id ? `${monitorPhases[phase]} · ${interface_id}` : monitorPhases[phase];
}

async function readFlowCollection(generation: number): Promise<string> {
  const status = await readFlowStatus(generation);
  switch (status.phase) {
    case "idle": return "Off";
    case "opening": return "Opening the approved interface";
    case "unavailable": return status.issue === "permission_denied" ? "Permission denied" : "Source unavailable";
    case "active":
      if (status.delivery_gap) return "Active · storage interrupted, new windows stay in memory";
      return status.saving_history ? "Active · saving to workspace enabled" : "Active · in memory only";
  }
}

async function readLocalProvider(): Promise<string> {
  const { enabled, phase } = await readOllamaStatus();
  if (phase === "off" && enabled === false) return "Off";
  if (enabled === true && ["configured", "checking", "connected", "generating", "unavailable"].includes(phase)) {
    return phase === "unavailable" ? "Enabled · unavailable" : "Enabled";
  }
  throw new Error("Invalid Ollama status");
}

const workspaceProviders = (Object.keys(externalAIProviderNames) as ExternalAIProvider[]).map((provider) => ({
  name: externalAIProviderNames[provider],
  async read() {
    const { enabled, credential_present, phase } = await externalAISettingsClients[provider].readStatus();
    if (phase === "unavailable") return enabled ? "Enabled · unavailable" : "Unavailable";
    if (enabled !== (phase !== "off")) throw new Error("Inconsistent provider status");
    return `${enabled ? "Enabled" : "Off"} · ${credential_present ? "key present" : "no key"}`;
  },
}));

function StatusRow({ label, read }: { label: string; read: () => Promise<string> }) {
  const [value, setValue] = useState("Reading…");
  useEffect(() => {
    let active = true;
    void read().then(
      (result) => { if (active) setValue(result); },
      () => { if (active) setValue("Unavailable"); },
    );
    return () => { active = false; };
  }, [read]);

  return (
    <div className="min-w-0">
      <dt className="text-ink-secondary">{label}</dt>
      <dd className="font-medium text-ink-primary">{value}</dd>
    </div>
  );
}

export function IntelligenceStatusPanel({
  generation, onOpenEvidence, onOpenMonitoring, onOpenProviderSettings, onOpenDiagnostics,
}: IntelligenceStatusPanelProps) {
  const readFlows = useCallback(() => readFlowCollection(generation), [generation]);
  return (
    <Panel key={generation} title="Workspace policy and sources" bodyClassName="space-y-4 p-5 text-body-sm">
      <section aria-label="Workspace retention and export">
        <dl><StatusRow label="Workspace retention and engine policy" read={readWorkspacePolicy} /></dl>
        <p className="mt-2 text-ink-secondary">
          In Diagnostics, preview this workspace’s runtime, storage and monitoring summary before saving a local file.
        </p>
      </section>
      <section aria-label="Collection on this Mac" className="border-t border-hairline pt-3">
        <h3 className="font-semibold text-ink-primary">Collection on this Mac</h3>
        <p className="mb-2 text-ink-secondary">
          Counters measure bytes and packets on the approved interface. Live flows require separate approval
          and summarize TCP and UDP addresses, ports and counts. Flow summaries exclude packet payloads.
          Reading cached neighbors and saving a snapshot also require separate approvals.
          For a paired device, open Devices to see its recorded monitoring approvals.
        </p>
        <dl className="grid gap-3 sm:grid-cols-2" aria-label="Collection status when opened">
          <StatusRow label="Interface counters on this Mac" read={readCounterSource} />
          <StatusRow label="Live flow metadata" read={readFlows} />
        </dl>
      </section>
      <div className="border-t border-hairline pt-3">
        <h3 className="font-semibold text-ink-primary">Optional providers</h3>
        <p className="mb-2 text-ink-secondary">
          Ollama uses loopback when enabled for this app session. External provider settings apply to this workspace.
          An enabled provider or saved key shows configuration only. Each outbound request needs native approval.
          Outbound request history is unavailable here.
        </p>
        <dl aria-label="Native provider settings" className="grid grid-cols-2 gap-2 sm:grid-cols-3">
          <StatusRow label="Ollama" read={readLocalProvider} />
          {workspaceProviders.map(({ name, read }) => <StatusRow key={name} label={name} read={read} />)}
        </dl>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" onClick={onOpenEvidence}>Investigate stored findings in Evidence</Button>
        <Button type="button" size="sm" variant="ghost" onClick={onOpenMonitoring}>Monitoring</Button>
        <Button type="button" size="sm" variant="ghost" onClick={onOpenProviderSettings}>Provider settings</Button>
        <Button type="button" size="sm" variant="ghost" onClick={onOpenDiagnostics}>Diagnostics</Button>
      </div>
    </Panel>
  );
}
