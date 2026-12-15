/**
 * [INPUT]: Uses the ready primary workspace's selected asset, snapshot and operator-entered package facts.
 * [OUTPUT]: Requests native consent, reconciles one exact receipt and displays scoped observation history.
 * [POS]: Records operator attestations independently of offline publisher comparisons and installed inventory.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { Button } from "../components/Button";
import {
  PACKAGE_NAME_LIMIT, PACKAGE_VERSION_LIMIT, checkPackageObservation, listPackageObservations, parseObservationTime,
  recordPackageObservation, validPackageName, validPackageVersion, type ObservationRecord, type ObservationRequest,
  type ObservationScope, type ObservationTicket,
} from "./assetPackageObservationClient";

type Uncertain = { request: ObservationRequest; ticket: ObservationTicket };
type SaveState = { phase: "saving" | "cancelled" }
  | { phase: "uncertain" | "checking" | "missing"; pending: Uncertain }
  | { phase: "error"; message: string; retry: boolean }
  | { phase: "recorded"; record: ObservationRecord };
type History = Awaited<ReturnType<typeof listPackageObservations>>;
type HistoryState = { phase: "loading" | "error"; before: string | null }
  | { phase: "ready"; before: string | null; page: History };
const fieldClass = "min-w-0 w-full rounded-lg border border-hairline bg-surface-1 px-3 py-2 text-body-sm text-ink-primary";

function rejectedSave(error: unknown): Extract<SaveState, { phase: "error" }> {
  switch (error instanceof Error ? error.message : error) {
    case "stale_snapshot":
    case "asset_not_in_snapshot":
    case "stale_generation":
    case "package_observation_scope_changed":
      return { phase: "error", message: "Reload evidence and open the asset in the current snapshot.", retry: false };
    case "asset_package_observation_busy":
    case "asset_package_observation_confirmation_busy":
    case "package_observation_confirmation_busy":
      return { phase: "error", message: "Finish the open native action before recording an observation.", retry: true };
    case "package_observation_limit":
      return { phase: "error", message: "The workspace has reached its package observation history limit.", retry: false };
    default:
      return { phase: "error", message: "The save could not be verified. Check saved package observations.", retry: false };
  }
}

export function AssetPackageObservations(scope: ObservationScope) {
  return <ObservationSession key={JSON.stringify([scope.generation, scope.assetId, scope.snapshotId])} {...scope} />;
}

function ObservationSession({ generation, assetId, snapshotId }: ObservationScope) {
  const [packageName, setPackageName] = useState("");
  const [version, setVersion] = useState("");
  const [observedAt, setObservedAt] = useState("");
  const [save, setSave] = useState<SaveState>();
  const [history, setHistory] = useState<HistoryState>();
  const writeToken = useRef<symbol | null>(null);
  const historyToken = useRef<symbol | null>(null);
  const description = useId();
  useLayoutEffect(() => () => { writeToken.current = null; historyToken.current = null; }, []);

  const nameValid = validPackageName(packageName);
  const versionValid = version === "" || validPackageVersion(version);
  const observedAtMs = parseObservationTime(observedAt);
  const timeValid = observedAtMs !== undefined && (observedAtMs === null || observedAtMs <= Date.now());
  const inputLocked = save?.phase === "saving" || save?.phase === "checking" || save?.phase === "uncertain"
    || save?.phase === "missing";
  const canRecord = !inputLocked && save?.phase !== "recorded" && (save?.phase !== "error" || save.retry)
    && nameValid && versionValid && timeValid;

  function changed() {
    setSave(undefined);
  }

  async function readHistory(before: string | null) {
    const token = Symbol();
    historyToken.current = token;
    setHistory({ phase: "loading", before });
    try {
      const page = await listPackageObservations(generation, assetId, before);
      if (historyToken.current === token) setHistory({ phase: "ready", before, page });
    } catch {
      if (historyToken.current === token) setHistory({ phase: "error", before });
    }
  }

  function acceptSave(record: ObservationRecord) {
    setSave({ phase: "recorded", record });
    if (historyToken.current !== null) void readHistory(null);
  }

  async function record(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (writeToken.current || !canRecord || observedAtMs === undefined) return;
    const request: ObservationRequest = { generation, assetId, snapshotId, packageName, version: version || null, observedAtMs };
    const token = Symbol();
    writeToken.current = token;
    setSave({ phase: "saving" });
    try {
      const result = await recordPackageObservation(request);
      if (writeToken.current !== token) return;
      switch (result.status) {
        case "cancelled": setSave({ phase: "cancelled" }); break;
        case "recorded": acceptSave(result.record); break;
        case "uncertain": setSave({ phase: "uncertain", pending: { request, ticket: result } }); break;
      }
    } catch (error) {
      if (writeToken.current === token) setSave(rejectedSave(error));
    } finally {
      if (writeToken.current === token) writeToken.current = null;
    }
  }

  async function check(pending: Uncertain) {
    if (writeToken.current) return;
    const token = Symbol();
    writeToken.current = token;
    setSave({ phase: "checking", pending });
    try {
      const receipt = await checkPackageObservation(pending.request, pending.ticket);
      if (writeToken.current !== token) return;
      if (receipt) acceptSave(receipt);
      else setSave({ phase: "missing", pending });
    } catch {
      if (writeToken.current === token) setSave({ phase: "uncertain", pending });
    } finally {
      if (writeToken.current === token) writeToken.current = null;
    }
  }

  return (
    <section aria-label="Package observations" className="space-y-3 border-t border-hairline pt-3">
      <h5 className="font-medium text-ink-primary">Package observations</h5>
      <p id={description}>Record what you observed for this asset. The saved source is operator attestation. Installed software remains unverified.</p>
      <form className="space-y-2" onSubmit={(event) => void record(event)}>
        <fieldset disabled={inputLocked} className="grid min-w-0 gap-2 sm:grid-cols-2">
          <label className="grid gap-1">
            <span>Observed npm package name</span>
            <input required className={fieldClass} value={packageName} maxLength={PACKAGE_NAME_LIMIT} autoComplete="off" spellCheck={false}
              aria-invalid={packageName !== "" && !nameValid} aria-describedby={description}
              onChange={(event) => { setPackageName(event.target.value); changed(); }} />
          </label>
          <label className="grid gap-1">
            <span>Observed exact version (optional)</span>
            <input className={fieldClass} value={version} maxLength={PACKAGE_VERSION_LIMIT} autoComplete="off" spellCheck={false}
              placeholder="1.2.3" aria-invalid={!versionValid}
              onChange={(event) => { setVersion(event.target.value); changed(); }} />
          </label>
          <label className="grid gap-1 sm:col-span-2">
            <span>Observation time in UTC (optional)</span>
            <input type="datetime-local" step="0.001" className={fieldClass} value={observedAt} aria-invalid={!timeValid}
              onChange={(event) => { setObservedAt(event.target.value); changed(); }} />
          </label>
        </fieldset>
        {packageName !== "" && !nameValid && <p>Enter a lowercase npm package name, such as package-name or @scope/package-name.</p>}
        {!versionValid && <p>Enter an exact X.Y.Z release, or leave the version blank.</p>}
        {!timeValid && <p>Enter a valid UTC observation time at or before the present, or leave it blank.</p>}
        <Button type="submit" size="sm" disabled={!canRecord}>
          Record package observation
        </Button>
      </form>
      {save?.phase === "saving" && <p role="status">Waiting for native confirmation and local save…</p>}
      {save?.phase === "checking" && <p role="status">Checking the exact saved observation receipt…</p>}
      {save?.phase === "cancelled" && <p role="status">Package observation cancelled.</p>}
      {save?.phase === "recorded" && <p role="status" className="[overflow-wrap:anywhere]">Observation saved locally. Receipt <code>{save.record.approval_id}</code>.</p>}
      {save?.phase === "error" && <p role="alert">{save.message}</p>}
      {(save?.phase === "uncertain" || save?.phase === "missing") && <div className="space-y-2">
        {save.phase === "missing" ? <p role="status">No exact saved observation receipt was returned.</p>
          : <p role="alert">The save could not be verified. Check the exact local receipt.</p>}
        <Button type="button" size="sm" variant="ghost" onClick={() => void check(save.pending)}>Check saved observation</Button>
      </div>}

      <div className="space-y-2">
        <Button type="button" size="sm" variant="ghost" disabled={history?.phase === "loading"}
          onClick={() => void readHistory(null)}>{history ? "Refresh package observation history" : "View saved package observations"}</Button>
        {history?.phase === "loading" && <p role="status">Reading saved package observations…</p>}
        {history?.phase === "error" && <p role="alert">Saved package observations are unavailable for this asset.</p>}
        {history?.phase === "ready" && (history.page.items.length > 0
          ? <ul className="max-h-96 space-y-2 overflow-auto" aria-label="Saved package observations">
            {history.page.items.map((item) => <li key={item.approval_id}><SavedObservation record={item} snapshotId={snapshotId} /></li>)}
          </ul> : <p role="status">{history.before === null ? "No saved package observations for this asset." : "No additional saved package observations."}</p>)}
        {history?.phase === "ready" && history.page.next !== null && (
          <Button type="button" size="sm" variant="ghost" onClick={() => void readHistory(history.page.next)}>Older package observations</Button>
        )}
      </div>
    </section>
  );
}

function Time({ ms }: { ms: number }) {
  const utc = new Date(ms).toISOString();
  return <time dateTime={utc}>{utc}</time>;
}

function SavedObservation({ record, snapshotId }: { record: ObservationRecord; snapshotId: string }) {
  return <div className="space-y-1 rounded border border-hairline p-2 [overflow-wrap:anywhere]">
    <p className="font-medium text-ink-primary"><code>{record.package_name}</code> · {record.version ?? "Version unknown"}</p>
    <p>Operator attestation · {record.observed_at_ms === null ? "Observation time unknown" : <>Observed <Time ms={record.observed_at_ms} /></>}</p>
    <p>Saved <Time ms={record.saved_at_ms} />{record.snapshot_id !== snapshotId && " · Saved against an earlier topology snapshot"}</p>
    <details className="space-y-1">
      <summary className="cursor-pointer">Observation provenance</summary>
      <dl>
        <div><dt>Local review prepared</dt><dd><Time ms={record.reviewed_at_ms} /></dd></div>
        <div><dt>Topology snapshot</dt><dd><code>{record.snapshot_id}</code></dd></div>
        <div><dt>Approval receipt</dt><dd><code>{record.approval_id}</code></dd></div>
      </dl>
    </details>
  </div>;
}
