/**
 * [INPUT]: Uses the selected stored asset, its engine generation and snapshot, and explicit npm input.
 * [OUTPUT]: Reviews a native-picked publisher file and displays bounded advisory matches with source and freshness.
 * [POS]: Keeps the comparison in the current asset view. Native code owns file access and pack verification.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { useId, useLayoutEffect, useRef, useState, type FormEvent } from "react";
import { Button } from "../components/Button";

type Scope = { generation: number; assetId: string; snapshotId: string };
type ReviewRequest = { generation: number; asset_id: string; snapshot_id: string; package_name: string; version: string | null };
type Applicability = "range_match" | "version_unknown";
type Review = {
  packageName: string;
  version: string | null;
  reviewedAt: number;
  packId: string;
  revision: string;
  keyId: string;
  packDigest: string;
  rangeDigest: string;
  freshness: "fresh" | "stale";
  advisories: { cveId: string; applicability: Applicability }[];
  truncated: boolean;
};
type Outcome = { kind: "cancelled" } | { kind: "error"; message: string } | { kind: "reviewed"; review: Review };

const packageNameLimit = 214;
const versionLimit = 29;
const npmName = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const npmVersion = /^(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}$/;
const packIdentifier = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/;
const digest = /^[a-f0-9]{64}$/;
const decimalRevision = /^[1-9][0-9]{0,18}$/;
const cveIdentifier = /^CVE-[0-9]{4}-[0-9]{4,}$/;
const fieldClass = "w-full rounded-lg border border-hairline bg-surface-1 px-3 py-2 text-body-sm text-ink-primary";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function matches(value: unknown, pattern: RegExp): value is string {
  return typeof value === "string" && pattern.exec(value)?.[0] === value;
}

function projectReview(value: unknown, request: ReviewRequest): Review | null {
  if (!isRecord(value) || value.status !== "reviewed" || value.runtime_generation !== request.generation
    || value.asset_id !== request.asset_id || value.snapshot_id !== request.snapshot_id
    || !isRecord(value.observation) || !isRecord(value.pack) || typeof value.truncated !== "boolean"
    || !Array.isArray(value.advisories) || value.advisories.length > 200
    || (value.truncated && value.advisories.length !== 200)) return null;

  const { observation, pack } = value;
  if (observation.source !== "operator_supplied" || observation.ecosystem !== "npm"
    || observation.package_name !== request.package_name || observation.version !== request.version
    || typeof observation.reviewed_at_ms !== "number" || !Number.isSafeInteger(observation.reviewed_at_ms)
    || observation.reviewed_at_ms <= 0 || observation.reviewed_at_ms > 8_640_000_000_000_000
    || !matches(pack.pack_id, packIdentifier) || !matches(pack.signing_key_id, packIdentifier)
    || !matches(pack.payload_sha256, digest) || !matches(pack.range_source_sha256, digest)
    || !matches(pack.revision, decimalRevision) || BigInt(pack.revision) > 9_223_372_036_854_775_807n
    || (pack.status !== "fresh" && pack.status !== "stale")) return null;

  const advisories: Review["advisories"] = [];
  let previousId = "";
  for (const item of value.advisories) {
    if (!isRecord(item) || !matches(item.cve_id, cveIdentifier) || item.cve_id.length > 32 || item.cve_id <= previousId
      || (item.applicability !== "version_unknown" && !(item.applicability === "range_match" && request.version !== null))) {
      return null;
    }
    previousId = item.cve_id;
    advisories.push({ cveId: item.cve_id, applicability: item.applicability });
  }

  return { packageName: request.package_name, version: request.version, reviewedAt: observation.reviewed_at_ms,
    packId: pack.pack_id, revision: pack.revision, keyId: pack.signing_key_id, packDigest: pack.payload_sha256,
    rangeDigest: pack.range_source_sha256, freshness: pack.status, advisories, truncated: value.truncated };
}

function reviewError(error: unknown) {
  switch (error instanceof Error ? error.message : error) {
    case "stale_snapshot":
    case "asset_not_in_snapshot":
      return "Reload evidence and select the asset from the current snapshot.";
    case "intel_pack_busy":
      return "The advisory pack is busy. Try again after the current operation finishes.";
    case "intel_pack_trust_unconfigured":
      return "Offline advisory pack trust is unavailable in this installation.";
    case "intel_pack_missing":
    case "intel_pack_unavailable":
      return "A verified offline advisory pack is required. Check Offline intelligence.";
    case "invalid_or_unbound_package_ranges":
    case "invalid_package_ranges":
    case "unbound_package_ranges":
    case "invalid_package_range_file":
      return "Choose the publisher’s package range JSON verified by the active advisory pack.";
    case "asset_package_picker_unavailable":
      return "The native file picker is unavailable. Close any open file dialog and try again.";
    case "asset_package_primary_workspace_required":
    case "asset_package_review_workspace_unavailable":
      return "Package review requires the active primary workspace.";
    default:
      return "The local package review is unavailable.";
  }
}

export function AssetPackageReview(scope: Scope) {
  return <AssetPackageReviewForm key={JSON.stringify([scope.generation, scope.snapshotId, scope.assetId])} {...scope} />;
}

function AssetPackageReviewForm({ generation, assetId, snapshotId }: Scope) {
  const [packageName, setPackageName] = useState("");
  const [version, setVersion] = useState("");
  const [pending, setPending] = useState(false);
  const [outcome, setOutcome] = useState<Outcome>();
  const operation = useRef<{ inputCurrent: boolean } | null>(null);
  const helpId = useId();
  useLayoutEffect(() => () => { operation.current = null; }, []);

  const packageValid = packageName.length <= packageNameLimit && matches(packageName, npmName);
  const versionValid = version === "" || (version.length <= versionLimit && matches(version, npmVersion));

  function clearReview() {
    if (operation.current) operation.current.inputCurrent = false;
    setOutcome(undefined);
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (operation.current || !packageValid || !versionValid) return;
    const active = { inputCurrent: true };
    operation.current = active;
    setOutcome(undefined);
    setPending(true);
    const request: ReviewRequest = {
      generation, asset_id: assetId, snapshot_id: snapshotId, package_name: packageName, version: version || null,
    };
    try {
      const response = await invoke<unknown>("desktop_review_asset_package", { request });
      if (operation.current !== active || !active.inputCurrent) return;
      const review = projectReview(response, request);
      setOutcome(response === null ? { kind: "cancelled" } : review ? { kind: "reviewed", review }
        : { kind: "error", message: "The review could not be verified for the selected asset, snapshot and package." });
    } catch (error) {
      if (operation.current === active && active.inputCurrent) setOutcome({ kind: "error", message: reviewError(error) });
    } finally {
      if (operation.current === active) {
        operation.current = null;
        setPending(false);
      }
    }
  }

  return (
    <section aria-label="Review npm package advisories" className="space-y-3 border-t border-hairline pt-3">
      <h5 className="font-medium text-ink-primary">Review npm package advisories</h5>
      <p id={helpId}>Compare package details you supply using a publisher’s JSON file and the active offline advisory pack. The review stays in this view and uses no network.</p>
      <form onSubmit={(event) => void submit(event)} className="space-y-2">
        <div className="grid items-start gap-2 sm:grid-cols-2">
          <label className="grid gap-1">
            <span>npm package name</span>
            <input className={fieldClass} aria-describedby={helpId} autoComplete="off" spellCheck={false} required
              aria-invalid={packageName !== "" && !packageValid} maxLength={packageNameLimit} value={packageName}
              onChange={(event) => { setPackageName(event.target.value); clearReview(); }} />
          </label>
          <label className="grid gap-1">
            <span>Exact version (optional)</span>
            <input className={fieldClass} autoComplete="off" spellCheck={false} placeholder="1.2.3"
              aria-invalid={!versionValid} maxLength={versionLimit} value={version}
              onChange={(event) => { setVersion(event.target.value); clearReview(); }} />
          </label>
        </div>
        {packageName !== "" && !packageValid && <p>Enter a lowercase npm package name, such as package-name or @scope/package-name.</p>}
        {!versionValid && <p>Enter an exact X.Y.Z release, or leave the version blank.</p>}
        <Button type="submit" size="sm" disabled={pending || !packageValid || !versionValid}>Choose publisher JSON</Button>
      </form>
      {pending && <p role="status">Waiting for file selection and offline verification…</p>}
      {outcome?.kind === "cancelled" && <p role="status">Package review cancelled.</p>}
      {outcome?.kind === "error" && <p role="alert">{outcome.message}</p>}
      {outcome?.kind === "reviewed" && <ReviewResult review={outcome.review} />}
    </section>
  );
}

function ReviewResult({ review }: { review: Review }) {
  const time = new Date(review.reviewedAt);
  return (
    <div className="space-y-2 rounded-lg border border-hairline bg-bg-inset p-3" aria-label="Offline package review result">
      <p className="font-medium text-ink-primary">Operator-supplied comparison · <code>{review.packageName}</code> · {review.version ?? "Version unknown"}</p>
      <p>Verified offline pack <code>{review.packId}</code>, revision {review.revision} · {review.freshness === "stale" ? "Stale pack" : "Fresh pack"}</p>
      {review.advisories.length > 0 ? <ul aria-label="Advisories from the offline package comparison" className="list-disc space-y-1 pl-5">
        {review.advisories.map(({ cveId, applicability }) => <li key={cveId}>
          <code>{cveId}</code> · {applicability === "range_match" ? "Supplied version matches a published range" : "Version applicability unknown"}
        </li>)}
      </ul> : <p role="status">The reviewed file returned no matching advisories for this comparison.</p>}
      {review.truncated && <p>Results are limited to 200 advisories.</p>}
      <p>Installed software, actual exposure and live advisory data remain unverified.</p>
      <details className="[overflow-wrap:anywhere]">
        <summary className="cursor-pointer">Review provenance</summary>
        <dl className="mt-2 space-y-1">
          <div><dt>Reviewed locally</dt><dd><time dateTime={time.toISOString()}>{time.toLocaleString()}</time></dd></div>
          <div><dt>Signing key</dt><dd><code>{review.keyId}</code></dd></div>
          <div><dt>Pack payload SHA-256</dt><dd><code>{review.packDigest}</code></dd></div>
          <div><dt>Reviewed range file SHA-256</dt><dd><code>{review.rangeDigest}</code></dd></div>
        </dl>
      </details>
    </div>
  );
}
