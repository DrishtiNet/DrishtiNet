/**
 * [INPUT]: Uses the platform route inventory, renderer preferences, desktop IPC, supervisor status and eager or on-demand workspace panels.
 * [OUTPUT]: Keeps timestamped evidence across interruptions and routes incidents, endpoint records and imported forecast explanations within the ready generation.
 * [POS]: Desktop entry for device enrollment, monitoring and workspace files. Recovery and AI settings also work before engine readiness.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ArchiveRestore, ArrowRight, Bell, Search, Settings, Shield } from "lucide-react";
import { lazy, useCallback, useEffect, useLayoutEffect, useRef, useState, type MutableRefObject, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { Button } from "../components/Button";
import { EmptyState, ErrorState, LoadingBlock } from "../components/primitives";
import { Panel } from "../components/ui/console";
import { ForecastModelDetails } from "../features/forecast/ForecastModelDetails";
import "../styles/index.css";
import "./workspace.css";
import {
  exportDesktopBackup,
  exportDesktopReport,
  exportWorkspaceDiagnostics,
  importDesktopForecast,
  importDesktopLegacyCopy,
  importOfflineIntel,
  readDesktopGraph,
  readDesktopInventory,
  readOfflineIntelMatches,
  readOfflineIntelStatus,
  readRuntimeStatus,
  readTelemetryHistory,
  readWorkspaceDiagnostics,
  recoverDesktopBackup,
  rollbackOfflineIntel,
  type DesktopBackup,
  type DesktopForecast, type DesktopForecastImport,
  type DesktopGraph, type DesktopInventory,
  type DesktopLegacyImport, type DesktopReportExport,
} from "./desktopClient";
import { useWorkspaceFocus } from "./useWorkspaceFocus";
import { WorkspaceCommandPalette } from "./WorkspaceCommandPalette";
import { CopilotWorkspace } from "./CopilotWorkspace";
import { DeferredWorkspaceView } from "./DeferredWorkspaceView";
import { WorkspaceNavigation } from "./WorkspaceNavigation";
import { useWorkspacePreferences, WorkspaceSettings } from "./WorkspaceSettings";
import { isWindowsTester, workspaceViews, type WorkspaceDestination as View } from "./workspaceViews";
import { useRuntimeStatus } from "./runtimeStatus";
import { CapturePreviewPanel } from "./CapturePreviewPanel";
import { readMonitorStatus, type CommittedInterval, type MonitorStatus } from "./monitorClient";
import { MonitorPanel } from "./MonitorPanel";
import { readEnrolledPeers } from "./pairingClient";
import { SecurityOverview } from "./SecurityOverview";
import { IntelligenceStatusPanel } from "./IntelligenceStatusPanel";
import { IncidentWorkspace } from "./danie-alerts/IncidentWorkspace";
import { readNotificationOpen } from "./danie-alerts/incidentClient";
import { ModelHealthPanel } from "./danie-device/ModelHealthPanel";
import { ModelArtifactPanel } from "./danie-device/ModelArtifactPanel";
import { IntelligenceWorkspace } from "./danie-device/IntelligenceWorkspace";
import { MonitorHistory } from "./MonitorHistory";
import { WorkspaceDiagnosticsPanel } from "./WorkspaceDiagnosticsPanel";
import { DesktopTopologyPanel } from "./DesktopTopologyPanel";
import { ImportedForecastEvidence } from "./ImportedForecastEvidence";
import { OfflineIntelPanel } from "./OfflineIntelPanel";
import { OfflineAnalysisPanel } from "./OfflineAnalysisPanel";
import { AISettingsPanel } from "./ai-settings/AISettingsPanel";
import { RecoveredWorkspacePanel } from "./recovery/RecoveredWorkspacePanel";
import { readRecoverySelection, selectRecoveryWorkspace } from "./recovery/recoveryClient";

const workspaceOpenedKey = "drishtinet.desktop.workspaceOpened";
const EndpointPairingPanel = lazy(() => import("./EndpointPairingPanel").then(({ EndpointPairingPanel }) => ({ default: EndpointPairingPanel })));
const ScopedEvidenceView = lazy(() => import("./ScopedEvidenceView").then(({ ScopedEvidenceView }) => ({ default: ScopedEvidenceView })));
const statusLabels = {
  starting: "Starting local engine…",
  ready: "Local workspace ready.",
  restarting: "Restarting local engine…",
  unavailable: "Local engine unavailable.",
  stopping: "Stopping local engine…",
  browser: "Desktop app required.",
};
const {
  inventory: inventoryView, overview: overviewView, aiSettings: aiSettingsView, recovery: recoveryView,
  devices: devicesView, monitor: monitorView, evidence: evidenceView, diagnostics: diagnosticsView, incidents: incidentsView,
} = workspaceViews;
const initialView = isWindowsTester ? inventoryView : overviewView;
const diagnosticsExport = isWindowsTester ? undefined : exportWorkspaceDiagnostics;

type LastInterval = Pick<CommittedInterval, "observed_at_ms" | "rx_bytes" | "tx_bytes">;
type RememberInterval = (interval: CommittedInterval | null) => void;
type StoredRead<T> = { generation: number; readAt: Date; data: T };
type StoredReadRef<T> = MutableRefObject<StoredRead<T> | null>;
type WorkspaceActionState<T> = T | { status: "idle" | "pending" } | { status: "failed"; reason: string };

export function DesktopApp() {
  const status = useRuntimeStatus();
  const preferences = useWorkspacePreferences();
  const [workspaceOpened, setWorkspaceOpened] = useState(() => {
    try {
      return localStorage.getItem(workspaceOpenedKey) === "true";
    } catch {
      return false;
    }
  });
  const [view, setView] = useState<View>(initialView);
  const [commandOpen, setCommandOpen] = useState(false);
  const commandTrigger = useRef<HTMLButtonElement>(null);
  const commandOrigin = useRef<HTMLElement | null>(null);
  const [notification, setNotification] = useState<{ generation: number; incidentId: string }>();
  const [deviceTarget, setDeviceTarget] = useState<{ generation: number; endpointId: string }>();
  const [enrollGeneration, setEnrollGeneration] = useState<number | null>(null);
  const content = useRef<HTMLElement>(null);
  const openCommands = useCallback(() => {
    commandOrigin.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setCommandOpen(true);
  }, []);
  useEffect(() => {
    if (!workspaceOpened || commandOpen) return;
    function shortcut(event: KeyboardEvent) {
      if (event.defaultPrevented || event.isComposing || event.repeat || event.altKey || event.shiftKey
        || !(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k") return;
      event.preventDefault();
      openCommands();
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, [workspaceOpened, commandOpen, openCommands]);
  const { trackFocus, cancelRestoration } = useWorkspaceFocus(content, view.id, status.phase === "ready", status.generation);
  const [lastRead, setLastRead] = useState<{ status: typeof status; interval: LastInterval } | null>(null);
  const inventoryRead = useRef<StoredRead<DesktopInventory> | null>(null);
  const graphRead = useRef<StoredRead<DesktopGraph> | null>(null);
  useLayoutEffect(() => {
    if (status.generation === null) return;
    if (inventoryRead.current?.generation !== status.generation) inventoryRead.current = null;
    if (graphRead.current?.generation !== status.generation) graphRead.current = null;
    setLastRead((last) => last?.status.generation === status.generation ? last : null);
  }, [status.generation]);
  useLayoutEffect(() => {
    if (status.phase !== "ready") setEnrollGeneration(null);
    setDeviceTarget((target) => status.phase === "ready" && target?.generation === status.generation ? target : undefined);
  }, [status.phase, status.generation]);
  const rememberInterval = useCallback<RememberInterval>((interval) => {
    if (interval && status.phase === "ready") {
      const { observed_at_ms, rx_bytes, tx_bytes } = interval;
      setLastRead({ status, interval: { observed_at_ms, rx_bytes, tx_bytes } });
    } else setLastRead(null);
  }, [status]);
  const lastInterval = lastRead && lastRead.status !== status && lastRead.status.generation === status.generation
    ? lastRead.interval : null;
  const focusIncidentStatus = useRef(false);
  const notificationGeneration = status.phase === "ready" && workspaceOpened && !isWindowsTester ? status.generation : null;
  useEffect(() => {
    const generation = notificationGeneration;
    if (generation === null) return;
    let current = true;
    let checking = false;
    const check = async () => {
      if (checking) return;
      checking = true;
      try {
        const incidentId = await readNotificationOpen(generation);
        if (current && incidentId) {
          cancelRestoration();
          focusIncidentStatus.current = false;
          setCommandOpen(false);
          setNotification({ generation, incidentId });
          setDeviceTarget(undefined);
          setView(incidentsView);
          if (content.current) content.current.scrollTop = 0;
        }
      } catch {
        // The native slot can be retried after focus or a workspace change.
      } finally { checking = false; }
    };
    const refresh = () => { if (!document.hidden) void check(); };
    refresh();
    window.addEventListener("focus", refresh);
    const timer = window.setInterval(refresh, 5000);
    return () => { current = false; window.removeEventListener("focus", refresh); window.clearInterval(timer); };
  }, [notificationGeneration, cancelRestoration]);
  useLayoutEffect(() => {
    if (view.id === "incidents" && focusIncidentStatus.current) {
      document.getElementById("incident-status")?.focus();
      focusIncidentStatus.current = false;
    }
  }, [view]);
  const [legacyImport, setLegacyImport] = useState<WorkspaceActionState<DesktopLegacyImport>>({ status: "idle" });

  async function importWorkspaceExport() {
    if (legacyImport.status === "pending") return;
    setLegacyImport({ status: "pending" });
    try {
      setLegacyImport(await importDesktopLegacyCopy());
    } catch (error) {
      setLegacyImport({ status: "failed", reason: typeof error === "string" ? error : "" });
    }
  }

  const recovery = !isWindowsTester && view.id === "recovery" && (
    <RecoveryView result={legacyImport} onImport={importWorkspaceExport}
      runtimeKey={status.generation} />
  );
  const providerScope = status.phase === "ready" ? status.generation : "offline";
  const recoveryOnly = status.phase !== "ready";
  const showFileActions = view.id === "files" && status.phase === "ready"
    || (view.id === "files" || view.id === "recovery") && status.phase === "unavailable";

  function openWorkspace() {
    setView(initialView);
    setWorkspaceOpened(true);
    try {
      localStorage.setItem(workspaceOpenedKey, "true");
    } catch {
      // The current session can proceed when UI preferences cannot be saved.
    }
  }

  function selectView(next: View, enroll = false, endpointId?: string) {
    cancelRestoration();
    if (next.id !== "incidents") setNotification(undefined);
    setEnrollGeneration(enroll ? status.generation : null);
    setDeviceTarget(status.phase === "ready" && next.id === "devices" && endpointId
      ? { generation: status.generation, endpointId } : undefined);
    setView(next);
    if (content.current) {
      content.current.scrollTop = 0;
      content.current.focus({ preventScroll: true });
    }
  }

  return (
    <div className="desktop-workspace flex h-[100dvh] flex-col text-ink-primary" data-theme={preferences.theme}
      onFocusCapture={trackFocus}>
      <header className="workspace-toolbar">
        <div className="workspace-brand">
            <span className="workspace-mark">
              <Shield size={17} aria-hidden="true" />
            </span>
            DrishtiNet
            {workspaceOpened && <span className="workspace-identity hidden lg:inline">Local workspace</span>}
        </div>
        <div className="workspace-toolbar-actions">
          {workspaceOpened && (
            <button ref={commandTrigger} type="button" className="workspace-find" aria-label="Search workspace views"
              aria-keyshortcuts="Meta+K Control+K" title="Search workspace views" onClick={openCommands}>
              <Search size={16} aria-hidden="true" /> <span>Find a view</span> <kbd>{isWindowsTester ? "Ctrl K" : "⌘ K"}</kbd>
            </button>
          )}
          {!isWindowsTester && workspaceOpened && status.phase === "ready" && <>
            {view.id !== "overview" && view.id !== "monitor" && view.id !== "intelligence" && view.id !== "incidents" && (
              <LocalCounterStatus key={status.generation} onOpen={() => selectView(monitorView)} />
            )}
            <button type="button" className="workspace-icon-button"
              aria-label="Notification status" title="Notification status" onClick={() => {
                if (view.id === "incidents") document.getElementById("incident-status")?.focus();
                else { focusIncidentStatus.current = true; selectView(incidentsView); }
              }}>
              <Bell width={16} aria-hidden="true" />
            </button>
          </>}
          {!isWindowsTester && workspaceOpened && <button type="button" className="workspace-icon-button"
            aria-label="Open settings" title="Open settings" onClick={() => selectView(workspaceViews.settings)}>
            <Settings size={16} aria-hidden="true" />
          </button>}
          <p id="runtime-status" role="status" className="workspace-runtime-status">
            <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${status.phase === "ready" ? "bg-risk-safe" : status.phase === "unavailable" ? "bg-risk-medium" : "bg-ink-muted"}`} />
            {statusLabels[status.phase]}
          </p>
        </div>
      </header>
      {commandOpen && <WorkspaceCommandPalette onDismiss={() => {
        setCommandOpen(false);
        const target = commandOrigin.current;
        if (target?.isConnected && target !== document.body) target.focus();
        else commandTrigger.current?.focus();
      }} onSelect={(destination) => { setCommandOpen(false); selectView(destination); }} />}

      {workspaceOpened ? (
        <div className="flex min-h-0 flex-1 flex-col md:flex-row">
          <WorkspaceNavigation view={view} onSelect={selectView} collapsed={preferences.collapsed} onToggleCollapsed={preferences.toggleSidebar} />
          <main id="workspace-view" ref={content} aria-labelledby="view-title" tabIndex={-1}
            className="min-w-0 flex-1 overflow-y-auto">
            <div className="workspace-content">
              <h1 id="view-title" className="workspace-view-title sr-only md:not-sr-only">
                {view.label}
              </h1>
              {!isWindowsTester && view.id === "settings" ? (
                <WorkspaceSettings appearance={preferences.appearance} onChange={preferences.changeAppearance} onOpen={selectView} />
              ) : !isWindowsTester && view.id === "ai-settings" ? (
                <AISettingsPanel key={providerScope} />
              ) : !isWindowsTester && view.id === "recovery" ? (
                recovery
              ) : view.id === "diagnostics" ? (
                <WorkspaceDiagnosticsPanel phase={status.phase} generation={status.generation}
                  readDiagnostics={readWorkspaceDiagnostics} exportDiagnostics={diagnosticsExport} />
              ) : view.id === "inventory" || view.id === "graph" ? (
                <Panel title={view.id === "inventory" ? "Stored assets" : "Stored topology"} icon={view.icon}>
                  <StoredWorkspaceView key={`${view.id}:${status.generation}`} view={view.id}
                    phase={status.phase} generation={status.generation} inventoryRead={inventoryRead} graphRead={graphRead}
                    openRecovery={() => selectView(recoveryView)} />
                </Panel>
              ) : status.phase === "ready" ? (
                <WorkspaceView key={`${status.generation}:${view.id}`} view={view} generation={status.generation}
                  notification={notification?.generation === status.generation ? notification : undefined}
                  endpointId={deviceTarget?.generation === status.generation ? deviceTarget.endpointId : undefined}
                  restarted={status.restarted} rememberInterval={rememberInterval} openView={selectView} enroll={enrollGeneration === status.generation} />
              ) : (
                <Panel><RuntimeNotice phase={status.phase} /></Panel>
              )}
              {lastInterval && (view.id === "overview" || view.id === "monitor") && (
                <section className="space-y-1 border-t border-hairline p-4 text-body-sm" aria-label="Last-known counter interval">
                  <h2 className="font-semibold">Last-known counter interval · stale</h2>
                  <p>Saved observation end <time dateTime={new Date(lastInterval.observed_at_ms).toISOString()}>
                    {new Date(lastInterval.observed_at_ms).toLocaleString()}
                  </time></p>
                  <p className="tabular-nums">Received {lastInterval.rx_bytes} bytes · Sent {lastInterval.tx_bytes} bytes</p>
                </section>
              )}
              {!isWindowsTester && (
                <div hidden={!showFileActions}>
                  <WorkspaceActions key={status.generation} generation={status.generation} recoveryOnly={recoveryOnly} />
                </div>
              )}
            </div>
          </main>
        </div>
      ) : (
        <main ref={content} aria-labelledby="welcome-title" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-3xl space-y-6 px-4 py-8 sm:px-7 sm:py-12">
            <div className="space-y-2">
              <h1 id="welcome-title" className="font-display text-display font-semibold text-ink-primary">Welcome to DrishtiNet</h1>
              <p className="text-body text-ink-secondary">{isWindowsTester
                ? "Open your local inventory, stored graph and workspace diagnostics."
                : "DrishtiNet sets up your workspace on this device. You can open it offline without an account."}</p>
            </div>
            <Panel title="Open your workspace" bodyClassName="space-y-4 p-5">
              {status.phase !== "ready" && <RuntimeNotice phase={status.phase} />}
              <div className="flex flex-wrap items-center gap-2">
                <Button type="button" onClick={openWorkspace} disabled={status.phase !== "ready"}>
                  Open local workspace <ArrowRight className="h-4 w-4" aria-hidden="true" />
                </Button>
                {!isWindowsTester && (
                  <>
                    <Button type="button" variant="ghost" aria-expanded={view.id === "ai-settings"}
                      onClick={() => setView(view.id === "ai-settings" ? inventoryView : aiSettingsView)}>
                      <Settings className="h-4 w-4" aria-hidden="true" /> AI settings
                    </Button>
                    <Button type="button" variant="ghost" aria-expanded={view.id === "recovery"}
                      onClick={() => setView(view.id === "recovery" ? inventoryView : recoveryView)}>
                      <ArchiveRestore className="h-4 w-4" aria-hidden="true" /> Recovery
                    </Button>
                  </>
                )}
              </div>
            </Panel>
            {!isWindowsTester && view.id === "ai-settings" && <AISettingsPanel key={providerScope} />}
            {recovery}
            {status.phase === "unavailable" && (
              <WorkspaceDiagnosticsPanel phase={status.phase} generation={status.generation}
                readDiagnostics={readWorkspaceDiagnostics} exportDiagnostics={diagnosticsExport} />
            )}
            {!isWindowsTester && status.phase === "unavailable" && (
              <WorkspaceActions generation={status.generation} recoveryOnly />
            )}
          </div>
        </main>
      )}
    </div>
  );
}

const counterStatusLabels: Record<MonitorStatus["phase"], string> = {
  running: "running", paused: "paused", denied: "permission denied",
  idle: "off", unavailable: "source unavailable", unsupported: "unsupported",
};

function LocalCounterStatus({ onOpen }: { onOpen: () => void }) {
  const [label, setLabel] = useState("reading…");
  useEffect(() => {
    let active = true;
    let revision = 0;
    let timer: number | undefined;
    async function refresh() {
      window.clearTimeout(timer);
      const current = ++revision;
      if (document.hidden) return;
      const next = await readMonitorStatus().then((status) => counterStatusLabels[status.phase], () => "unavailable");
      if (!active || current !== revision) return;
      setLabel(next);
      timer = window.setTimeout(refresh, 10_000);
    }
    void refresh();
    document.addEventListener("visibilitychange", refresh);
    return () => {
      active = false;
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, []);
  return <button type="button" onClick={onOpen} className="rounded px-1 py-1 text-small text-ink-secondary hover:bg-surface-2">
    Local counters · {label}
  </button>;
}

function RuntimeNotice({ phase }: { phase: Exclude<keyof typeof statusLabels, "ready"> }) {
  if (phase === "browser") {
    return <ErrorState message="Open the DrishtiNet desktop app to access your local workspace." />;
  }
  if (phase === "unavailable") {
    return <ErrorState message="The workspace is unavailable. Reopen DrishtiNet if the local engine does not recover." />;
  }
  return <LoadingBlock label={statusLabels[phase]} />;
}

const legacyImportErrors = new Map([
  ["Pause monitoring before importing a workspace export", "Pause monitoring before importing a workspace export."],
  ["The selected workspace export could not be verified", "Choose a valid, closed legacy SQLite export from one non-demo organization."],
  ["The selected workspace export exceeds the size limit", "Choose a workspace export of 512 MiB or less."],
  ["There is insufficient space for the workspace import", "Free space on the workspace volume and try again."],
  ["Another native action is active", "Finish the current native file action and try again."],
]);

function RecoveryView({ result, onImport, runtimeKey }: {
  result: WorkspaceActionState<DesktopLegacyImport>;
  onImport: () => Promise<void>;
  runtimeKey: number | null;
}) {
  const pending = result.status === "pending";
  return (
    <div className="space-y-4">
      <RecoveredWorkspacePanel key={runtimeKey} readSelection={readRecoverySelection} selectWorkspace={selectRecoveryWorkspace} />
      <Panel title="Import a legacy workspace" bodyClassName="space-y-3 p-5">
          <p className="text-body-sm text-ink-secondary">Choose a closed legacy SQLite export. DrishtiNet verifies it and saves a separate recovery copy for a later launch.</p>
        <Button type="button" variant="ghost" disabled={pending} onClick={() => void onImport()}>
          Import workspace export
        </Button>
        {result.status === "failed" && (
          <div role="alert"><ErrorState message={legacyImportErrors.get(result.reason) ?? "The workspace export could not be imported."} /></div>
        )}
        <div role="status" className="text-body-sm text-ink-secondary">
          {pending && <LoadingBlock label="Workspace export import in progress…" />}
          {result.status === "cancelled" && <p>Workspace export import cancelled.</p>}
          {result.status === "imported" && (
            <p className="[overflow-wrap:anywhere]">
              Recovery copy {result.recovery_id} saved. Refresh the Recovery list, choose the copy for next launch, then quit and reopen DrishtiNet.
            </p>
          )}
        </div>
      </Panel>
    </div>
  );
}

const backupErrors = new Map([
  ["backup_key_not_found", "The original backup key is missing from this Mac’s Keychain."],
  ["backup_keychain_locked", "Unlock your Keychain and try again."],
  ["backup_keychain_access_denied", "Keychain access was denied."],
  ["backup_key_invalid_item", "The stored Keychain backup key is invalid."],
  ["Pause monitoring before working with workspace backups", "Pause monitoring before starting a backup or recovery."],
  ["The selected archive or its Keychain key could not be verified", "The archive could not be verified with this Mac’s Keychain key."],
  ["There is insufficient space for the workspace backup", "Free space on the workspace volume and try again."],
  ["There is insufficient space on the backup destination", "Choose a destination with more available space."],
  ["The backup was saved, but the destination sync could not be confirmed", "The backup file was saved. macOS could not confirm it was synced to disk."],
  ["A file already exists at the backup destination", "Choose a new backup filename."],
]);

function WorkspaceActions({ generation, recoveryOnly = false }: { generation: number | null; recoveryOnly?: boolean }) {
  const [importResult, setImportResult] = useState<WorkspaceActionState<DesktopForecastImport>>({ status: "idle" });
  const [exportResult, setExportResult] = useState<WorkspaceActionState<DesktopReportExport>>({ status: "idle" });
  const [backupResult, setBackupResult] = useState<WorkspaceActionState<DesktopBackup>>({ status: "idle" });
  const actionPending = useRef(false);
  const active = useRef(true);
  const pending = importResult.status === "pending" || exportResult.status === "pending" || backupResult.status === "pending";

  useEffect(() => {
    active.current = true;
    return () => { active.current = false; };
  }, []);

  async function runAction<T>(
    action: () => Promise<T>, setResult: (result: WorkspaceActionState<T>) => void, requireReady = true,
  ) {
    if (actionPending.current) return;
    actionPending.current = true;
    setResult({ status: "pending" });
    try {
      const result = await action();
      if (!active.current) return;

      if (!requireReady) {
        setResult(result);
        return;
      }
      // The native dialog can outlast the generation that opened it.
      const status = await readRuntimeStatus();
      if (active.current) {
        setResult(status.phase === "ready" && status.generation === generation ? result : { status: "idle" });
      }
    } catch (error) {
      if (active.current) setResult({ status: "failed", reason: typeof error === "string" ? error : "" });
    } finally {
      actionPending.current = false;
    }
  }

  const importCapture = () => void runAction(importDesktopForecast, setImportResult);
  const exportReport = () => void runAction(exportDesktopReport, setExportResult);

  return (
    <Panel title={recoveryOnly ? "Workspace recovery" : "Workspace files"} bodyClassName="space-y-4 p-4">
      {!recoveryOnly && <div className="workspace-file-actions">
        <section className="min-w-0 space-y-2" aria-label="Capture forecast import">
          <h3 className="font-display text-h3 font-semibold">Capture forecast</h3>
          <p className="text-body-sm text-ink-secondary">Forecast from a local flow CSV with up to 5,120 rows.</p>
          {importResult.status === "failed" ? (
            <div role="alert">
              <ErrorState message="The capture forecast is unavailable." onRetry={pending ? undefined : importCapture} />
            </div>
          ) : (
            <Button type="button" onClick={importCapture} disabled={pending} loading={importResult.status === "pending"}>
              Import flow CSV
            </Button>
          )}
          <div role="status" className="text-body-sm text-ink-secondary">
            {importResult.status === "pending" && <LoadingBlock label="Import and forecast in progress…" />}
            {importResult.status === "cancelled" && <p>Capture import cancelled.</p>}
            {importResult.status === "imported" && <p>Capture imported.</p>}
          </div>
        </section>
        <section className="min-w-0 space-y-2" aria-label="Redacted workspace report export">
          <h3 className="font-display text-h3 font-semibold">Workspace report</h3>
          <p className="text-body-sm text-ink-secondary">Save a redacted HTML summary of the workspace and its latest saved forecast.</p>
          {exportResult.status === "failed" ? (
            <div role="alert">
              <ErrorState message="Report export could not be confirmed." onRetry={pending ? undefined : exportReport} />
            </div>
          ) : (
            <Button type="button" variant="ghost" onClick={exportReport} disabled={pending} loading={exportResult.status === "pending"}>
              Export workspace report
            </Button>
          )}
          <div role="status" className="text-body-sm text-ink-secondary">
            {exportResult.status === "pending" && <LoadingBlock label="Report export in progress…" />}
            {exportResult.status === "cancelled" && <p>Report export cancelled.</p>}
            {exportResult.status === "saved" && <p>Workspace report saved.</p>}
          </div>
        </section>
      </div>}
      <section aria-label="Encrypted workspace backup" className={recoveryOnly ? "space-y-2" : "space-y-2 border-t border-hairline pt-4"}>
        {!recoveryOnly && <h3 className="font-display text-h3 font-semibold">Encrypted workspace backup</h3>}
        <p className="text-body-sm text-ink-secondary">{!recoveryOnly && "Pause monitoring first. "}Recovery uses the original Keychain key and saves a separate workspace copy.</p>
        <div className="flex flex-wrap gap-2">
          {!recoveryOnly && <Button type="button" variant="ghost" disabled={pending} onClick={() => void runAction(exportDesktopBackup, setBackupResult)}>
            Save encrypted backup
          </Button>}
          <Button type="button" variant="ghost" disabled={pending} onClick={() => void runAction(recoverDesktopBackup, setBackupResult, false)}>
            Recover workspace copy
          </Button>
        </div>
        {backupResult.status === "failed" && (
          <div role="alert"><ErrorState message={backupErrors.get(backupResult.reason) ?? "The backup action could not be completed."} /></div>
        )}
        <div role="status" className="text-body-sm text-ink-secondary">
          {backupResult.status === "pending" && <LoadingBlock label="Workspace backup action in progress…" />}
          {backupResult.status === "cancelled" && <p>Backup action cancelled.</p>}
          {backupResult.status === "saved" && <p>Encrypted backup saved.</p>}
          {backupResult.status === "recovered" && <p>Recovery copy {backupResult.recovery_id} saved under workspace-data/recoveries.</p>}
        </div>
      </section>
      {!recoveryOnly && importResult.status === "imported" && (
        <section aria-labelledby="imported-forecast" className="space-y-2">
          <h3 id="imported-forecast" className="font-display text-h3 font-semibold">Imported capture forecast</h3>
          <ForecastView forecast={importResult.forecast} label="Imported capture forecast steps" />
          {generation !== null && <ImportedForecastEvidence generation={generation} imported={importResult} />}
        </section>
      )}
    </Panel>
  );
}

function WorkspaceView({ view, generation, restarted, openView, enroll, rememberInterval, notification, endpointId }: {
  view: View; generation: number; restarted: boolean; openView: (next: View, enroll?: boolean, endpointId?: string) => void;
  enroll: boolean; rememberInterval: RememberInterval; endpointId?: string;
  notification?: { incidentId: string };
}) {
  if (view.id === "overview") return <SecurityOverview generation={generation} readPeers={readEnrolledPeers} onLatestInterval={rememberInterval}
    onOpenDevices={(add) => openView(devicesView, add)} onOpenMonitoring={() => openView(monitorView)}
    onOpenEvidence={() => openView(evidenceView)} onOpenIncidents={() => openView(incidentsView)} />;
  if (view.id === "incidents") return <>
    <IncidentWorkspace key={generation} generation={generation} notification={notification}
      onOpenEndpoint={(id) => openView(devicesView, false, id)} />
    <div className="workspace-related-actions">
      <Button type="button" size="sm" variant="ghost" onClick={() => openView(evidenceView)}>
        Investigate stored findings in Evidence
      </Button>
    </div>
  </>;
  if (view.id === "intelligence") return <>
    <div className="workspace-intelligence-grid">
      <Panel title="Served model and controls" bodyClassName="p-4">
        <ModelHealthPanel runtime={{ phase: "ready", generation }} />
        <ModelArtifactPanel generation={generation} />
      </Panel>
      <IntelligenceWorkspace generation={generation} openDevices={(endpointId) => openView(devicesView, false, endpointId)} />
    </div>
    <IntelligenceStatusPanel generation={generation} onOpenEvidence={() => openView(evidenceView)}
      onOpenMonitoring={() => openView(monitorView)} onOpenProviderSettings={() => openView(aiSettingsView)}
      onOpenDiagnostics={() => openView(diagnosticsView)} />
  </>;
  if (view.id === "devices") return <DeferredWorkspaceView label="Devices">
    <EndpointPairingPanel generation={generation} initialEnrollment={enroll}
      initialEndpointId={endpointId} onOpenMonitoring={() => openView(monitorView)} />
  </DeferredWorkspaceView>;
  if (view.id === "monitor") {
    return (
      <div className="space-y-4">
        {restarted && <p role="status" className="rounded-lg border border-hairline px-4 py-3 text-body-sm text-ink-secondary">
          The local engine restarted and cleared the previous monitoring consent.
        </p>}
        <MonitorPanel generation={generation} />
        <MonitorHistory generation={generation} fetchPage={readTelemetryHistory} onLatestInterval={rememberInterval} />
      </div>
    );
  }
  if (view.id === "capture") return <CapturePreviewPanel generation={generation} />;
  if (view.id === "analysis") return <OfflineAnalysisPanel generation={generation} />;
  if (view.id === "intel") {
    return <OfflineIntelPanel generation={generation} readStatus={readOfflineIntelStatus}
      importPack={importOfflineIntel} rollbackPack={rollbackOfflineIntel} matchScope={null}
      readMatches={readOfflineIntelMatches} />;
  }
  if (view.id === "evidence") {
    return <DeferredWorkspaceView label="Evidence">
      <ScopedEvidenceView key={generation} generation={generation} />
    </DeferredWorkspaceView>;
  }
  if (view.id === "copilot") return <CopilotWorkspace generation={generation} openView={openView} />;
  return null;
}

function StoredWorkspaceView({ view, phase, generation, inventoryRead, graphRead, openRecovery }: {
  view: "inventory" | "graph";
  phase: keyof typeof statusLabels;
  generation: number | null;
  inventoryRead: StoredReadRef<DesktopInventory>;
  graphRead: StoredReadRef<DesktopGraph>;
  openRecovery: () => void;
}) {
  switch (view) {
    case "inventory":
      return (
        <WorkspaceRead generation={generation} phase={phase} saved={inventoryRead} label="inventory" load={readDesktopInventory}>
          {(inventory) => <InventoryView inventory={inventory} openRecovery={openRecovery} />}
        </WorkspaceRead>
      );
    case "graph":
      return (
        <WorkspaceRead generation={generation} phase={phase} saved={graphRead} label="stored topology" load={readDesktopGraph}
          errorMessage="The stored topology could not be read from the local workspace.">
          {(graph) => <DesktopTopologyPanel graph={graph} canRecover={!isWindowsTester} />}
        </WorkspaceRead>
      );
  }
}

function WorkspaceRead<T>({ generation, phase, saved, label, load, errorMessage, children }: {
  generation: number | null;
  phase: keyof typeof statusLabels;
  saved: StoredReadRef<T>;
  label: string;
  load: () => Promise<T>;
  errorMessage?: string;
  children: (data: T) => ReactNode;
}) {
  const [readState, setReadState] = useState<"loading" | "ready" | "failed">("loading");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    setReadState("loading");
    if (phase !== "ready" || generation === null) return;
    let active = true;

    const read = async () => {
      try {
        const data = await load();
        if (!active) return;

        // The supervisor can restart between a view read and the next status poll.
        const status = await readRuntimeStatus();
        if (!active) return;
        if (status.phase === "ready" && status.generation === generation) {
          saved.current = { data, generation, readAt: new Date() };
          setReadState("ready");
        } else {
          if (status.generation !== generation) saved.current = null;
          setReadState("failed");
        }
      } catch {
        if (active) setReadState("failed");
      }
    };

    void read();
    return () => { active = false; };
  }, [attempt, generation, phase, saved, load]);

  const last = saved.current?.generation === generation ? saved.current : null;
  const stale = phase !== "ready" || readState !== "ready";
  return <>
    {phase !== "ready" ? <RuntimeNotice phase={phase} /> : readState === "failed" ? (
      <div role="alert">
        <ErrorState
          message={errorMessage ?? `The ${label} is unavailable.`}
          onRetry={() => setAttempt((current) => current + 1)}
        />
      </div>
    ) : readState === "loading" && <div role="status"><LoadingBlock label={`Loading ${label}…`} /></div>}
    {last && (
      <section aria-label={stale ? `Last-known ${label}` : undefined} className="space-y-3">
        {stale && <p className="text-body-sm text-ink-secondary">Last-known {label} · stale. Last read{" "}
          <time dateTime={last.readAt.toISOString()}>{last.readAt.toLocaleString()}</time></p>}
        {children(last.data)}
      </section>
    )}
  </>;
}

function InventoryView({ inventory, openRecovery }: { inventory: DesktopInventory; openRecovery: () => void }) {
  return (
    <div className="space-y-4">
      {inventory.truncated && <TruncatedNotice>Showing part of the local inventory.</TruncatedNotice>}
      {inventory.assets.length ? (
        <DataTable label="Local inventory" columns={["Asset", "Kind", "Zone"]}>
          {inventory.assets.map((asset) => (
            <tr key={asset.id}>
              <td className="font-medium text-ink-primary">{asset.name}</td>
              <td>{asset.kind}</td>
              <td>{asset.zone ?? "Unknown"}</td>
            </tr>
          ))}
        </DataTable>
      ) : (
        <EmptyState title={inventory.truncated ? "No assets returned" : "No assets in this workspace yet"}
          hint={isWindowsTester || inventory.truncated ? undefined : "Import a workspace export in Recovery to review its stored assets."}
          action={!isWindowsTester && !inventory.truncated && (
            <Button type="button" size="sm" variant="ghost" onClick={openRecovery}>Open Recovery</Button>
          )} />
      )}
    </div>
  );
}

function ForecastView({ forecast, label }: { forecast: DesktopForecast["forecast"]; label: string }) {
  const steps = forecast.rollout_steps;
  if (!steps.length) return <EmptyState title="No forecast steps available" />;

  return (
    <div className="space-y-2">
      <ForecastModelDetails {...forecast} />
      <p className="text-body-sm text-ink-secondary">Step duration is unverified.</p>
      <DataTable label={label} columns={["Model step", "Predicted class", "Class confidence", "Uncalibrated threat score"]}>
        {steps.map((step) => (
          <tr key={step.step}>
            <td>{step.step}</td>
            <td>{step.predicted_class.replace(/_/g, " ")}</td>
            <td>{Math.round(step.prediction_confidence * 100)}%</td>
            <td>{Math.round(step.threat_score * 100)}/100</td>
          </tr>
        ))}
      </DataTable>
    </div>
  );
}

function TruncatedNotice({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="rounded-lg border border-hairline bg-bg-inset px-4 py-3 text-body-sm text-ink-primary">
      {children} The engine limited this response.
    </p>
  );
}

function DataTable({ label, columns, children }: { label: string; columns: string[]; children: ReactNode }) {
  return (
    <div role="region" aria-label={label} tabIndex={0} className="overflow-x-auto rounded-lg border border-hairline">
      <table className="w-full text-left text-body-sm text-ink-secondary [overflow-wrap:anywhere]">
        <caption className="sr-only">{label}</caption>
        <thead className="bg-surface-2 text-ink-primary">
          <tr>{columns.map((column) => <th key={column} scope="col" className="px-4 py-3 font-semibold">{column}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-hairline border-t border-hairline [&_td]:px-4 [&_td]:py-3">{children}</tbody>
      </table>
    </div>
  );
}

const root = document.getElementById("root");
if (root) createRoot(root).render(<DesktopApp />);
