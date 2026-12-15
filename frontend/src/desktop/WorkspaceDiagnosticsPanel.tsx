/**
 * [INPUT]: Uses the supervisor phase and generation, a diagnostics read, and an optional file export operation.
 * [OUTPUT]: Groups runtime, storage policy and last committed observations, with refresh and optional native export.
 * [POS]: Displays local workspace diagnostics for the current ready engine generation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useState, type ReactNode } from "react";
import { Button } from "../components/Button";
import { ErrorState, LoadingBlock } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { formatBytes } from "../lib/format";
import type { DesktopReportExport, RuntimeStatus } from "./desktopClient";

export type WorkspaceDiagnostics = {
  profile: string;
  egress: string;
  schema_version: number;
  database_bytes: number;
  workspace_limit_bytes: number;
  retention_days: number;
  last_committed_interval_at_ms: number | null;
  latest_session_status: string | null;
};

export type WorkspaceDiagnosticsPanelProps = {
  phase: RuntimeStatus["phase"] | "browser";
  generation: number | null;
  readDiagnostics: () => Promise<WorkspaceDiagnostics>;
  exportDiagnostics?: () => Promise<DesktopReportExport>;
};

const engineLabels: Record<WorkspaceDiagnosticsPanelProps["phase"], string> = {
  starting: "The local engine is starting…",
  ready: "The local engine is ready.",
  restarting: "The local engine is restarting…",
  unavailable: "The local engine is unavailable.",
  stopping: "The local engine is stopping…",
  browser: "The local engine is available in the desktop app.",
};

const sessionLabels = new Map([
  ["active", "Active"],
  ["paused", "Paused"],
  ["revoked", "Revoked"],
  ["unavailable", "Unavailable"],
  ["quit", "Quit"],
  ["interrupted", "Interrupted"],
]);

type DiagnosticsState =
  | { status: "loading"; read: WorkspaceDiagnosticsPanelProps["readDiagnostics"] }
  | { status: "ready"; data: WorkspaceDiagnostics }
  | { status: "failed" };

export function WorkspaceDiagnosticsPanel({ phase, generation, readDiagnostics, exportDiagnostics }: WorkspaceDiagnosticsPanelProps) {
  return (
    <Panel title="Workspace diagnostics" bodyClassName="space-y-4 p-5">
      <p role="status" className="text-body-sm text-ink-secondary">{engineLabels[phase]}</p>
      {phase === "ready" && generation !== null && (
        <DiagnosticsRead key={generation} readDiagnostics={readDiagnostics} exportDiagnostics={exportDiagnostics} />
      )}
    </Panel>
  );
}

function DiagnosticsRead({ readDiagnostics, exportDiagnostics }: Pick<WorkspaceDiagnosticsPanelProps, "readDiagnostics" | "exportDiagnostics">) {
  const [state, setState] = useState<DiagnosticsState>(() => ({ status: "loading", read: readDiagnostics }));
  const [exportState, setExportState] = useState<"idle" | "pending" | "saved" | "cancelled" | "failed">("idle");
  const loading = state.status === "loading";

  useEffect(() => {
    if (state.status !== "loading") return;
    let active = true;

    const read = async () => {
      try {
        const data = await state.read();
        if (active) setState({ status: "ready", data });
      } catch {
        if (active) setState({ status: "failed" });
      }
    };

    void read();
    return () => { active = false; };
  }, [state]);

  async function saveDiagnostics() {
    if (!exportDiagnostics) return;
    setExportState("pending");
    try {
      setExportState((await exportDiagnostics()).status);
    } catch {
      setExportState("failed");
    }
  }

  return (
    <div className="space-y-4">
      <Button
        type="button"
        variant="primary"
        size="sm"
        aria-disabled={loading}
        className="aria-disabled:cursor-not-allowed aria-disabled:opacity-55"
        onClick={() => {
          if (!loading) setState({ status: "loading", read: readDiagnostics });
        }}
      >
        {state.status === "failed" ? "Retry diagnostics" : "Refresh diagnostics"}
      </Button>
      {loading && <div role="status"><LoadingBlock label="Reading workspace diagnostics…" /></div>}
      {state.status === "failed" && (
        <div role="alert"><ErrorState message="Workspace diagnostics are unavailable." /></div>
      )}
      {state.status === "ready" && (
        <>
          <DiagnosticsDetails data={state.data} />
          {exportDiagnostics && (
            <>
              <Button type="button" variant="ghost" size="sm" disabled={exportState === "pending"}
                loading={exportState === "pending"} onClick={() => void saveDiagnostics()}>
                Preview and save diagnostics
              </Button>
              <div role="status" className="text-body-sm text-ink-secondary">
                {exportState === "pending" && "Preparing diagnostics for native review…"}
                {exportState === "saved" && "Diagnostics saved."}
                {exportState === "cancelled" && "Diagnostics export cancelled."}
              </div>
              {exportState === "failed" && <div role="alert"><ErrorState message="Diagnostics could not be saved." /></div>}
            </>
          )}
        </>
      )}
    </div>
  );
}

function DiagnosticsDetails({ data }: { data: WorkspaceDiagnostics }) {
  const interval = data.last_committed_interval_at_ms === null ? null : new Date(data.last_committed_interval_at_ms);
  const groups: { title: string; rows: [string, ReactNode][] }[] = [
    { title: "Runtime", rows: [
      ["Runtime profile", data.profile === "desktop-release" ? data.profile : "Unknown"],
      ["Egress", data.egress === "offline" ? "Offline" : "Unknown"],
      ["Schema version", data.schema_version],
    ] },
    { title: "Workspace storage", rows: [
      ["Workspace database size", formatBytes(data.database_bytes)],
      ["Workspace storage limit", formatBytes(data.workspace_limit_bytes)],
      ["Retention", `${data.retention_days} ${data.retention_days === 1 ? "day" : "days"}`],
    ] },
    { title: "Monitoring records", rows: [
      ["Last committed interval", interval && !Number.isNaN(interval.getTime())
        ? <time dateTime={interval.toISOString()}>{interval.toLocaleString()}</time>
        : "No interval recorded"],
      ["Latest recorded session status", data.latest_session_status === null
        ? "No session recorded"
        : sessionLabels.get(data.latest_session_status) ?? "Unknown"],
    ] },
  ];

  return (
    <div className="grid gap-3 text-body-sm [grid-template-columns:repeat(auto-fit,minmax(min(100%,15rem),1fr))]">
      {groups.map(({ title, rows }) => (
        <section key={title} className="min-w-0 rounded-lg border border-hairline p-3">
          <h3 className="font-semibold text-ink-primary">{title}</h3>
          <dl className="mt-2 divide-y divide-hairline">
            {rows.map(([label, value]) => (
              <div key={label} className="py-2 last:pb-0">
                <dt className="text-ink-secondary">{label}</dt>
                <dd className="font-medium text-ink-primary tabular-nums [overflow-wrap:anywhere]">{value}</dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
    </div>
  );
}
