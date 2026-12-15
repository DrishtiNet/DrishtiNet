/**
 * [INPUT]: Uses the ready generation and the scoped evidence read and bundled inspector.
 * [OUTPUT]: Loads local evidence explanations on request and offers navigation to context-specific workflows.
 * [POS]: Gives analysts a provider-independent starting point without transmitting workspace evidence.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ArrowUpRight } from "lucide-react";
import { lazy, useLayoutEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import { Panel } from "../components/ui/console";
import { DeferredWorkspaceView } from "./DeferredWorkspaceView";
import { readEvidenceGraph } from "./desktopClient";
import { workspaceViews, type WorkspaceDestination } from "./workspaceViews";

const EvidenceGraphPanel = lazy(() => import("./EvidenceGraphPanel").then(({ EvidenceGraphPanel }) => ({ default: EvidenceGraphPanel })));

const contexts = [
  [workspaceViews.incidents, "Incident evidence", "Explain the original decision, retained source evidence and review receipt."],
  [workspaceViews.intelligence, "Model and prediction", "Inspect the served model or trace a selected peer’s shadow result."],
  [workspaceViews.files, "Imported forecast", "Import a flow CSV and draft a note for one model step."],
  [workspaceViews.recovery, "Recovery evidence", "Explain the current and next-launch workspace selection."],
  [workspaceViews.evidence, "Twin and defensive review", "Compare a stored graph snapshot and review eligible simulated changes."],
] as const;

export function CopilotWorkspace({ generation, openView }: {
  generation: number;
  openView: (view: WorkspaceDestination) => void;
}) {
  const [started, setStarted] = useState(false);
  const evidence = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => { if (started) evidence.current?.focus(); }, [started]);
  return <div className="space-y-3">
    <Panel title="Local evidence assistant" bodyClassName="space-y-3 p-4 text-body-sm">
      <p className="text-ink-secondary">Explain a selected asset, connection, reachability path or advisory using this workspace’s stored evidence. Local explanations work with every provider off.</p>
      {!started && <Button type="button" size="sm" onClick={() => setStarted(true)}>Load stored evidence for explanation</Button>}
    </Panel>
    {started && <div ref={evidence} role="region" aria-label="Evidence explanation workspace" tabIndex={-1}>
      <DeferredWorkspaceView label="the evidence inspector">
        <EvidenceGraphPanel generation={generation} readSnapshot={readEvidenceGraph} explanationOnly />
      </DeferredWorkspaceView>
    </div>}
    <Panel title="Explain an existing result" bodyClassName="p-4">
      <ul className="workspace-settings-links">
        {contexts.map(([view, title, detail]) => <li key={view.id}>
          <button type="button" onClick={() => openView(view)}>
            <view.icon size={17} aria-hidden="true" />
            <span><strong>{title}</strong><span>{detail}</span></span>
            <ArrowUpRight size={16} aria-hidden="true" />
          </button>
        </li>)}
      </ul>
    </Panel>
    <Panel title="Optional providers" bodyClassName="space-y-2 p-4 text-body-sm">
      <p className="text-ink-secondary">Hosted requests use their own approved input. Scoped defensive suggestions use an eligible local Ollama model and separate native consent.</p>
      <Button type="button" size="sm" variant="ghost" onClick={() => openView(workspaceViews.aiSettings)}>Open provider settings</Button>
    </Panel>
  </div>;
}
