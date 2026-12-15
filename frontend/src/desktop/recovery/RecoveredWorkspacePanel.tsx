/**
 * [INPUT]: DesktopApp supplies the recoveryClient callbacks. Shared console components render selection state.
 * [OUTPUT]: Compares active and scheduled workspaces and explains the local recovery state.
 * [POS]: Shows ordinary and paired selections plus the outcome of a paired startup trial.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { EmptyState, ErrorState, LoadingBlock } from "../../components/primitives";
import { Panel } from "../../components/ui/console";
import { LocalOperationalEvidence, recoveryEvidenceReport } from "../LocalOperationalEvidence";

export type RecoveredWorkspaceSelection = {
  active_recovery_id: string | null;
  active_paired_recovery_id?: string | null;
  active_selection_invalid: boolean;
  next_launch_recovery_id: string | null;
  next_launch_paired_recovery_id?: string | null;
  next_selection_invalid: boolean;
  recovery_ids: readonly string[];
  listing_unavailable: boolean;
  truncated: boolean;
  paired_activation?: "activated" | "failed" | "unavailable" | "durability_uncertain" | null;
};

export type RecoveredWorkspaceSelectionResult = {
  outcome: "scheduled" | "cancelled";
  next_launch_recovery_id: string | null;
  next_launch_paired_recovery_id?: string | null;
  next_selection_invalid: boolean;
};

export type RecoveredWorkspacePanelProps = {
  readSelection: () => Promise<RecoveredWorkspaceSelection>;
  selectWorkspace: (recoveryId: string | null) => Promise<RecoveredWorkspaceSelectionResult>;
};

type SelectionSession = RecoveredWorkspacePanelProps & { busy: boolean };
type SelectionAction =
  { status: "idle" | "scheduled" | "cancelled" | "pending" | "failed" };
type PanelState = { session: SelectionSession } & (
  | { status: "loading" | "failed" }
  | { status: "ready"; selection: RecoveredWorkspaceSelection; action: SelectionAction }
);

export function RecoveredWorkspacePanel({ readSelection, selectWorkspace }: RecoveredWorkspacePanelProps) {
  const [state, setState] = useState<PanelState | null>(null);
  const currentSession = useRef<SelectionSession | null>(null);

  const loadSelection = useCallback(async (session: SelectionSession) => {
    if (currentSession.current !== session || session.busy) return;
    session.busy = true;
    setState({ session, status: "loading" });
    try {
      const selection = await session.readSelection();
      if (currentSession.current === session) {
        setState({ session, status: "ready", selection, action: { status: "idle" } });
      }
    } catch {
      if (currentSession.current === session) setState({ session, status: "failed" });
    } finally {
      session.busy = false;
    }
  }, []);

  useEffect(() => {
    const session = { readSelection, selectWorkspace, busy: false };
    currentSession.current = session;
    void loadSelection(session);
    return () => { currentSession.current = null; };
  }, [readSelection, selectWorkspace, loadSelection]);

  const view = state && state.session.readSelection === readSelection && state.session.selectWorkspace === selectWorkspace
    ? state
    : null;

  async function chooseWorkspace(recoveryId: string | null) {
    if (view?.status !== "ready") return;
    const { session, selection } = view;
    if (currentSession.current !== session || session.busy ||
      (!selection.next_selection_invalid && !selection.next_launch_paired_recovery_id &&
        recoveryId === selection.next_launch_recovery_id)) return;

    session.busy = true;
    setState({ ...view, action: { status: "pending" } });
    try {
      const result = await session.selectWorkspace(recoveryId);
      if (currentSession.current === session) {
        setState({
          ...view,
          selection: { ...selection, next_launch_recovery_id: result.next_launch_recovery_id,
            next_launch_paired_recovery_id: result.next_launch_paired_recovery_id,
            next_selection_invalid: result.next_selection_invalid },
          action: { status: result.outcome },
        });
      }
    } catch {
      if (currentSession.current === session) {
        setState({ ...view, action: { status: "failed" } });
      }
    } finally {
      session.busy = false;
    }
  }

  return (
    <Panel title="Recovered workspaces" bodyClassName="space-y-4 p-5">
      <p className="text-body-sm text-ink-secondary">Changes take effect after you quit and reopen DrishtiNet.</p>
      {(!view || view.status === "loading") && (
        <div role="status"><LoadingBlock label="Reading recovered workspaces…" /></div>
      )}
      {view?.status === "failed" && (
        <div role="alert">
          <ErrorState message="Recovered workspaces could not be loaded." onRetry={() => void loadSelection(view.session)} />
        </div>
      )}
      {view?.status === "ready" && (
        <WorkspaceChoices selection={view.selection} action={view.action} onSelect={chooseWorkspace}
          onRefresh={() => void loadSelection(view.session)} />
      )}
    </Panel>
  );
}

function WorkspaceChoices({ selection, action, onSelect, onRefresh }: {
  selection: RecoveredWorkspaceSelection;
  action: SelectionAction;
  onSelect: (recoveryId: string | null) => Promise<void>;
  onRefresh: () => void;
}) {
  const { active_recovery_id: active, next_launch_recovery_id: next, recovery_ids: recoveries, truncated,
    active_paired_recovery_id: pairedActive, next_launch_paired_recovery_id: pairedNext, paired_activation: activation } = selection;
  const choices = [...new Set([null, ...recoveries])];
  const ids = [...new Set([...recoveries, active, next])];
  const pending = action.status === "pending";
  const activationMessage = {
    failed: "The paired recovery could not be opened. DrishtiNet kept your previous workspace selection.",
    unavailable: "The paired recovery is unavailable. Check that you are using the approved app and that its recovery key is available.",
    durability_uncertain: "Paired recovery is active. The saved selection could not be confirmed for the next launch.",
    activated: "Paired recovery is active. Start monitoring to grant fresh consent.",
  };

  function label(id: string | null, pairedId?: string | null) {
    if (pairedId) return `Paired recovery ${pairedId}`;
    if (id === null) return "Primary workspace";
    return /[/\\]/.test(id) ? `Recovered workspace ${ids.indexOf(id) + 1}` : `Recovery ${id}`;
  }

  return (
    <>
      <dl className="grid gap-3 rounded-lg border border-hairline bg-bg-inset p-3 text-body-sm [grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr))]">
        <div>
          <dt className="text-ink-secondary">Workspace selected for this launch</dt>
          <dd className="mt-1 font-medium text-ink-primary [overflow-wrap:anywhere]">
            {selection.active_selection_invalid ? "Selection unavailable" : label(active, pairedActive)}
          </dd>
        </div>
        <div>
          <dt className="text-ink-secondary">Workspace on next launch</dt>
          <dd className="mt-1 font-medium text-ink-primary [overflow-wrap:anywhere]">
            {selection.next_selection_invalid ? "Selection unavailable" : label(next, pairedNext)}
          </dd>
        </div>
      </dl>
      {activation && <p role="status" className="text-body-sm text-ink-primary">{activationMessage[activation]}</p>}
      <LocalOperationalEvidence title="Explain recovery selection" report={recoveryEvidenceReport(selection)} />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-body-sm font-semibold text-ink-primary">Available workspaces</h3>
        <Button type="button" variant="ghost" size="sm" disabled={pending} onClick={onRefresh}>
          Refresh recovered workspaces
        </Button>
      </div>
      <ul aria-label="Workspace options" className="divide-y divide-hairline border-y border-hairline">
        {choices.map((id) => {
          const workspace = label(id);
          const selected = !selection.next_selection_invalid && !pairedNext && id === next;
          const buttonLabel = selected ? "Selected for next launch" : "Use on next launch";
          return (
            <li key={id === null ? "primary" : `recovery:${id}`} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <span className="min-w-0 text-body-sm text-ink-primary [overflow-wrap:anywhere]">{workspace}</span>
              <Button type="button" variant="ghost" size="sm" disabled={pending || selected}
                aria-label={`${buttonLabel} (${workspace})`} onClick={() => void onSelect(id)}>
                {buttonLabel}
              </Button>
            </li>
          );
        })}
      </ul>
      {selection.listing_unavailable ? <p role="alert">Recovered workspaces could not be listed.</p>
        : recoveries.length === 0 && <EmptyState title="No recovered workspaces listed" />}
      {truncated && <p className="text-body-sm text-ink-secondary">Only part of the recovery list is shown.</p>}
      <div role="status" className="text-body-sm text-ink-secondary empty:sr-only">
        {action.status === "pending" && <p>Waiting for workspace selection…</p>}
        {action.status === "scheduled" && <p>{label(next, pairedNext)} is scheduled for next launch.</p>}
        {action.status === "cancelled" && <p>Workspace selection cancelled.</p>}
      </div>
      {action.status === "failed" && (
        <div role="alert">
          <ErrorState message="The workspace selection could not be confirmed." onRetry={onRefresh} />
        </div>
      )}
    </>
  );
}
