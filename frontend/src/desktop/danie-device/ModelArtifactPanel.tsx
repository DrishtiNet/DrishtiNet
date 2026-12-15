/**
 * [INPUT]: Calls the primary Mac's model status and consent-bound model IPC for a ready generation.
 * [OUTPUT]: Shows verified change receipts independently and compares them with the latest scoped served digest.
 * [POS]: The native broker approves changes and reconciles interrupted writes. The renderer only requests them.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { LocalOperationalEvidence, modelEvidenceReport, type ModelEvidenceReceipt } from "../LocalOperationalEvidence";

type ModelAction = "activate" | "rollback";
type Change = { action: ModelAction; digest: string | null };
type ReceiptRequest = Change & { approvalId: string };
type Outcome = { kind: "cancelled" } | { kind: "uncertain"; request: ReceiptRequest } | { kind: "committed"; receipt: ModelEvidenceReceipt };
type Artifact = { digest: string; loaded: boolean; revision: number };
type ArtifactRead = { revision: number; artifact: Artifact | null };

const sha256 = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
const approvalId = (value: unknown): value is string => typeof value === "string"
  && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const integer = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

function exact(value: unknown, keys: string[]): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.prototype.hasOwnProperty.call(value, key));
}

async function readArtifact(generation: number): Promise<Artifact> {
  const reply: unknown = await invoke("danie_model_status", { generation });
  if (!exact(reply, ["active_digest", "artifact_loaded", "model_revision", "runtime_generation", "calibration_claim"])
    || reply.runtime_generation !== generation || reply.calibration_claim !== "lab_only" || !sha256(reply.active_digest)
    || typeof reply.artifact_loaded !== "boolean" || !integer(reply.model_revision)) throw new Error("invalid_model_status");
  return { digest: reply.active_digest, loaded: reply.artifact_loaded, revision: reply.model_revision };
}

async function requestChange(generation: number, change: Change, approval?: string): Promise<Outcome> {
  const reply: unknown = await invoke("danie_model_change", {
    generation, action: change.action, candidateDigest: change.digest, approvalId: approval ?? null,
  });
  if (!approval && exact(reply, ["result", "runtime_generation"]) && reply.result === "cancelled"
    && reply.runtime_generation === generation) return { kind: "cancelled" };
  if (!approval && exact(reply, ["result", "runtime_generation", "approval_id"]) && reply.result === "uncertain"
    && reply.runtime_generation === generation && approvalId(reply.approval_id)) {
    return { kind: "uncertain", request: { ...change, approvalId: reply.approval_id } };
  }
  if (!exact(reply, ["result", "receipt"]) || reply.result !== "committed") throw new Error("invalid_model_receipt");
  const receipt = reply.receipt;
  if (!exact(receipt, ["approval_id", "action", "active_digest", "previous_digest", "runtime_generation",
    "committed_runtime_generation", "reactivated_training"]) || receipt.action !== change.action
    || receipt.runtime_generation !== generation || !sha256(receipt.active_digest) || !sha256(receipt.previous_digest)
    || receipt.active_digest === receipt.previous_digest || !approvalId(receipt.approval_id)
    || !integer(receipt.committed_runtime_generation) || receipt.committed_runtime_generation < 1
    || (approval ? approval !== receipt.approval_id : receipt.committed_runtime_generation !== generation)
    || (change.digest !== null && receipt.active_digest !== change.digest) || receipt.reactivated_training !== false) {
    throw new Error("invalid_model_receipt");
  }
  return { kind: "committed", receipt: {
    action: change.action, approvalId: receipt.approval_id, activeDigest: receipt.active_digest,
    previousDigest: receipt.previous_digest, committedGeneration: receipt.committed_runtime_generation,
  } };
}

export function ModelArtifactPanel({ generation }: { generation: number }) {
  return <ScopedModelArtifactPanel key={generation} generation={generation} />;
}

function ScopedModelArtifactPanel({ generation }: { generation: number }) {
  const [artifactRead, setArtifactRead] = useState<ArtifactRead>();
  const [readRevision, refresh] = useState(0);
  const [candidate, setCandidate] = useState("");
  const [message, setMessage] = useState("");
  const [pending, setPending] = useState(false);
  const [uncertain, setUncertain] = useState<ReceiptRequest>();
  const [receipt, setReceipt] = useState<ModelEvidenceReceipt>();
  const operation = useRef<symbol>();
  const artifact = artifactRead?.revision === readRevision ? artifactRead.artifact : undefined;
  useEffect(() => () => { operation.current = undefined; }, []);
  useEffect(() => {
    let current = true;
    void readArtifact(generation).then(
      value => { if (current) setArtifactRead({ revision: readRevision, artifact: value }); },
      () => { if (current) setArtifactRead({ revision: readRevision, artifact: null }); },
    );
    return () => { current = false; };
  }, [generation, readRevision]);

  async function changeModel(change: Change, approval?: string) {
    if (operation.current) return;
    const token = Symbol();
    operation.current = token;
    setPending(true);
    setMessage(approval ? "Reading the saved model receipt…" : "Waiting for native confirmation…");
    try {
      const outcome = await requestChange(generation, change, approval);
      if (operation.current !== token) return;
      switch (outcome.kind) {
        case "cancelled": setMessage("Model change cancelled."); break;
        case "committed":
          setReceipt(outcome.receipt);
          setUncertain(undefined);
          setCandidate("");
          setMessage(`Saved model ${change.action === "activate" ? "activation" : "rollback"} · ${outcome.receipt.activeDigest}`);
          refresh(value => value + 1);
          break;
        case "uncertain":
          setUncertain(outcome.request);
          setMessage("The model change may have been saved. Check the saved receipt.");
          break;
      }
    } catch {
      if (operation.current === token) {
        setMessage(approval ? "The saved receipt could not be verified." : "The model change could not be verified. The served model will be rechecked.");
        refresh(value => value + 1);
      }
    } finally {
      if (operation.current === token) { operation.current = undefined; setPending(false); }
    }
  }

  return <section aria-label="Laboratory model artifact" className="mt-4 space-y-3 border-t border-hairline pt-3 text-body-sm">
    <h3 className="font-semibold text-ink-primary">Laboratory model artifact</h3>
    {artifact === undefined && <p role="status">Reading the served artifact…</p>}
    {artifact === null && <div className="flex items-center gap-2">
      <p role="status">Artifact status unavailable.</p>
      <Button type="button" size="sm" variant="ghost" onClick={() => refresh(value => value + 1)}>Retry artifact status</Button>
    </div>}
    {artifact && <dl className="workspace-evidence-metadata">
      <div><dt>Served digest</dt><dd className="break-all"><code>{artifact.digest}</code></dd></div>
      <div><dt>Artifact status</dt><dd>{artifact.loaded ? "Evaluated artifact loaded" : "Built-in detector"} · revision {artifact.revision}</dd></div>
    </dl>}
    {(artifact || receipt) && <LocalOperationalEvidence title="Explain served model and receipt"
      report={modelEvidenceReport(pending || uncertain ? null : artifact ?? null, receipt)} />}
    {artifact && <>
      <p className="text-ink-secondary">Activation requires a candidate sealed by the independent laboratory evaluator and native confirmation.</p>
      <label className="grid max-w-xl gap-1">Evaluated candidate digest
        <input value={candidate} onChange={event => setCandidate(event.target.value)} maxLength={64} disabled={pending || !!uncertain}
          autoCapitalize="none" spellCheck={false} className="min-w-0 rounded border border-hairline bg-surface px-2 py-1 text-ink-primary" />
      </label>
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" disabled={pending || !!uncertain || !sha256(candidate) || candidate === artifact.digest}
          onClick={() => void changeModel({ action: "activate", digest: candidate })}>Request activation</Button>
        <Button type="button" size="sm" variant="ghost" disabled={pending || !!uncertain || !artifact.loaded}
          onClick={() => void changeModel({ action: "rollback", digest: null })}>Request rollback</Button>
      </div>
    </>}
    {message && <p role="status" className="break-words">{message}</p>}
    {uncertain && <Button type="button" size="sm" variant="ghost" disabled={pending}
      onClick={() => void changeModel(uncertain, uncertain.approvalId)}>Read saved model receipt</Button>}
  </section>;
}
