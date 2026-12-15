/**
 * [INPUT]: Reads the shell's runtime snapshot and the ready generation's served prediction profile.
 * [OUTPUT]: Exports ModelHealthPanel with engine availability and DANIE model data availability.
 * [POS]: Read-only served-model summary in DANIE Intelligence. The shell owns runtime polling.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useState } from "react";
import { readPredictionStatus, type RuntimeStatus } from "../desktopClient";
import { Button } from "../../components/Button";

const engineLabels: Record<RuntimeStatus["phase"], string> = {
  starting: "Starting",
  ready: "Ready",
  restarting: "Restarting",
  stopping: "Stopping",
  unavailable: "Unavailable",
};

export function ModelHealthPanel({ runtime }: { runtime: RuntimeStatus | null }) {
  return (
    <section aria-label="DANIE model health" className="space-y-2 text-body-sm">
      <h3 className="font-semibold text-ink-primary">DANIE model health</h3>
      <dl className="workspace-evidence-metadata">
        <div>
          <dt className="text-ink-secondary">Local engine</dt>
          <dd className="font-medium text-ink-primary">
            {runtime ? `${engineLabels[runtime.phase]} · generation ${runtime.generation}` : "Status unknown"}
          </dd>
        </div>
        <div>
          <dt className="text-ink-secondary">Training authorization</dt>
          <dd className="font-medium text-ink-primary">Unknown</dd>
        </div>
      </dl>
      {runtime?.phase === "ready" && <ProfileRead key={runtime.generation} generation={runtime.generation} />}
    </section>
  );
}

function ProfileRead({ generation }: { generation: number }) {
  const [attempt, setAttempt] = useState(0);
  const [profile, setProfile] = useState<Awaited<ReturnType<typeof readPredictionStatus>> | null>();
  useEffect(() => {
    let current = true;
    void readPredictionStatus(generation).then(value => { if (current) setProfile(value); },
      () => { if (current) setProfile(null); });
    return () => { current = false; };
  }, [generation, attempt]);
  if (profile === undefined) return <p role="status">Reading served profile…</p>;
  if (profile === null) return <div className="flex flex-wrap items-center gap-2">
    <p role="status">Served profile unavailable.</p>
    <Button type="button" variant="ghost" size="sm" onClick={() => { setProfile(undefined); setAttempt(n => n + 1); }}>Retry model status</Button>
  </div>;
  return <dl className="workspace-evidence-metadata">
    <div><dt>Served detection profile</dt><dd>{profile.activeProfile} · {profile.runtimeProfile}</dd></div>
    <div><dt>Profile qualification</dt><dd>{profile.laboratory ? "Laboratory profile" : "Not reported"}</dd></div>
    <div><dt>Graph mode</dt><dd>{profile.graphMode.replace(/_/g, " ")} · graph neural network {profile.graphActive ? "active" : "inactive"}</dd></div>
    <div><dt>Model checkpoint</dt><dd>{profile.checkpointLoaded ? "Loaded" : "No checkpoint loaded"}</dd></div>
  </dl>;
}
