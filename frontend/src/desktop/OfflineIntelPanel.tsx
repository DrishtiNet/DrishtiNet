/**
 * [INPUT]: Uses a ready runtime generation, caller-scoped advisory reads, and injected native pack actions.
 * [OUTPUT]: Separates signed pack maintenance and provenance from scoped product lookup and its evidence states.
 * [POS]: Displays offline pack provenance and advisory applicability in the desktop workspace.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useRef, useState } from "react";
import { Button } from "../components/Button";
import { EmptyState, ErrorState, LoadingBlock } from "../components/primitives";
import { Panel } from "../components/ui/console";

export type OfflineIntelPack = {
  pack_id: string;
  revision: number | string;
  key_id: string;
  created_at: string;
  expires_at: string;
  advisory_count: number;
};

export type OfflineIntelPackStatus = { trust_configured?: boolean } & (
  | { status: "missing" }
  | { status: "unavailable"; can_rollback?: boolean }
  | { status: "fresh" | "stale"; pack: OfflineIntelPack; can_rollback: boolean });

export type OfflineIntelMatchScope = { product_id: string; version: string | null };

export type OfflineIntelMatchResult =
  | {
      status: "exact_match" | "version_unknown";
      advisories: readonly { cve_id: string; summary: string }[];
      truncated?: boolean;
    }
  | { status: "no_exact_match" };

type NativeActionOutcome<Success extends string> = { status: Success | "cancelled" | "failed" };

export type OfflineIntelPanelProps = {
  generation: number;
  readStatus: () => Promise<OfflineIntelPackStatus>;
  importPack: () => Promise<NativeActionOutcome<"imported">>;
  // The native action prompts for confirmation before changing the active pack.
  rollbackPack: () => Promise<NativeActionOutcome<"rolled_back">>;
  matchScope: OfflineIntelMatchScope | null;
  readMatches: (scope: OfflineIntelMatchScope) => Promise<OfflineIntelMatchResult>;
};

const SUMMARY_LIMIT = 512;
const actionMessages = {
  import: {
    pending: "Importing advisory pack…",
    succeeded: "Advisory pack imported.",
    cancelled: "Advisory pack import cancelled.",
    failed: "The advisory pack could not be imported.",
  },
  rollback: {
    pending: "Waiting for advisory pack rollback…",
    succeeded: "Previous advisory pack restored.",
    cancelled: "Advisory pack rollback cancelled.",
    failed: "The advisory pack could not be rolled back.",
  },
};

type Action = keyof typeof actionMessages;
type ActionState = { action: Action; status: keyof typeof actionMessages[Action] };

export function OfflineIntelPanel(props: OfflineIntelPanelProps) {
  return (
    <Panel title="Offline intelligence" bodyClassName="space-y-4 p-5">
      <PackSession key={props.generation} {...props} />
    </Panel>
  );
}

function PackSession({ readStatus, importPack, rollbackPack, matchScope, readMatches }: OfflineIntelPanelProps) {
  const [packStatus, setPackStatus] = useState<OfflineIntelPackStatus | null>(null);
  const [reloadCount, setReloadCount] = useState(0);
  const [actionState, setActionState] = useState<ActionState | null>(null);
  const [product, setProduct] = useState("");
  const [catalogProduct, setCatalogProduct] = useState("");
  const actionPending = useRef(false);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const status = await readStatus();
        if (active) setPackStatus(status);
      } catch {
        if (active) setPackStatus({ status: "unavailable" });
      }
    }

    void load();
    return () => { active = false; };
  }, [readStatus, reloadCount]);

  function reload() {
    setPackStatus(null);
    setReloadCount((current) => current + 1);
  }

  async function runAction(action: Action) {
    if (actionPending.current) return;
    actionPending.current = true;
    setActionState({ action, status: "pending" });

    let status: ActionState["status"];
    try {
      const outcome = await (action === "import" ? importPack() : rollbackPack());
      status = outcome.status === "imported" || outcome.status === "rolled_back" ? "succeeded" : outcome.status;
    } catch {
      status = "failed";
    }

    if (status !== "cancelled") reload();
    setActionState({ action, status });
    actionPending.current = false;
  }

  const activePack = packStatus?.status === "fresh" || packStatus?.status === "stale" ? packStatus : null;
  const pending = actionState?.status === "pending" ? actionState.action : null;
  const busy = packStatus === null || pending !== null;
  const scope = matchScope ?? (catalogProduct ? { product_id: catalogProduct, version: null } : null);
  const validProduct = /^[a-z0-9][a-z0-9._+-]*:[a-z0-9][a-z0-9._+-]*$/.test(product.trim());

  return (
    <>
      <div className="space-y-2">
        <h3 className="text-body-sm font-semibold text-ink-primary">Advisory pack</h3>
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant={activePack ? "ghost" : "primary"} disabled={busy || packStatus?.trust_configured !== true} loading={pending === "import"}
            onClick={() => void runAction("import")}>
            Import advisory pack
          </Button>
          <Button type="button" size="sm" variant="ghost"
            disabled={busy || !packStatus || packStatus.status === "missing" || !packStatus.can_rollback}
            loading={pending === "rollback"} onClick={() => void runAction("rollback")}>
            Roll back advisory pack
          </Button>
          <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={reload}>
            Reload intelligence
          </Button>
        </div>
      </div>
      {packStatus?.trust_configured === false && (
        <p className="text-body-sm text-ink-secondary">This build has no trusted advisory signing key. Pack import is unavailable.</p>
      )}
      <div role="status" className="text-body-sm text-ink-secondary empty:sr-only">
        {actionState && actionState.status !== "failed" && actionMessages[actionState.action][actionState.status]}
      </div>
      {actionState?.status === "failed" && (
        <div role="alert"><ErrorState message={actionMessages[actionState.action].failed} /></div>
      )}
      {packStatus === null && <div role="status"><LoadingBlock label="Reading advisory pack status…" /></div>}
      {packStatus?.status === "missing" && (
        <div role="status"><EmptyState title="No advisory pack installed" /></div>
      )}
      {packStatus?.status === "unavailable" && (
        <div role="alert"><ErrorState message="Advisory pack status is unavailable." /></div>
      )}
      {activePack && (
        <>
          <p role="status" className="text-body-sm text-ink-secondary">
            {activePack.status === "stale" ? "Stale pack. Its match results are historical." : "Fresh pack."}
          </p>
          <PackProvenance pack={activePack.pack} />
          <form className="space-y-3 border-t border-hairline pt-4" onSubmit={(event) => {
            event.preventDefault();
            if (validProduct) setCatalogProduct(product.trim());
          }}>
            <h3 className="text-body-sm font-semibold text-ink-primary">Product lookup</h3>
            <div className="flex flex-wrap items-end gap-2">
              <label className="grid min-w-0 max-w-sm flex-auto gap-1 text-body-sm text-ink-secondary">
                Product ID (vendor:product)
                <input className="w-full min-w-0 rounded-lg border border-hairline bg-bg-inset px-3 py-2 text-ink-primary"
                  maxLength={128} value={product} onChange={(event) => setProduct(event.target.value)} />
              </label>
              <Button type="submit" size="sm" disabled={!validProduct || busy}>Look up advisories</Button>
            </div>
          </form>
          {scope && (
            <ScopedMatches key={JSON.stringify([activePack.pack.pack_id, activePack.pack.revision, scope.product_id, scope.version])}
              scope={scope} readMatches={readMatches} />
          )}
        </>
      )}
    </>
  );
}

function PackProvenance({ pack }: { pack: OfflineIntelPack }) {
  const rows = [
    ["Pack ID", pack.pack_id],
    ["Revision", pack.revision],
    ["Signing key ID", pack.key_id],
    ["Created (UTC)", <time dateTime={pack.created_at}>{pack.created_at}</time>],
    ["Expires (UTC)", <time dateTime={pack.expires_at}>{pack.expires_at}</time>],
    ["Advisory count", pack.advisory_count.toLocaleString()],
  ] as const;

  return (
    <dl className="grid gap-3 rounded-lg border border-hairline bg-bg-inset p-3 text-body-sm [grid-template-columns:repeat(auto-fit,minmax(min(100%,13rem),1fr))]">
      {rows.map(([label, value]) => (
        <div key={label} className="min-w-0">
          <dt className="text-ink-secondary">{label}</dt>
          <dd className="mt-1 break-all font-medium tabular-nums text-ink-primary">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ScopedMatches({ scope: { product_id, version }, readMatches }: {
  scope: OfflineIntelMatchScope;
  readMatches: OfflineIntelPanelProps["readMatches"];
}) {
  const [result, setResult] = useState<OfflineIntelMatchResult | "failed" | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const matches = await readMatches({ product_id, version });
        if (active) setResult(matches);
      } catch {
        if (active) setResult("failed");
      }
    }

    void load();
    return () => { active = false; };
  }, [product_id, version, readMatches]);

  return (
    <div className="space-y-3">
      <h3 className="text-body-sm font-medium text-ink-primary [overflow-wrap:anywhere]">Advisories for {product_id}</h3>
      {result === null ? (
        <div role="status"><LoadingBlock label="Reading scoped advisory results…" /></div>
      ) : result === "failed" ? (
        <div role="alert"><ErrorState message="Scoped advisory results are unavailable." /></div>
      ) : result.status === "no_exact_match" ? (
        <div role="status"><EmptyState title="No exact match in this pack" /></div>
      ) : (
        <>
          <p role="status" className="text-body-sm text-ink-secondary">
            {result.status === "exact_match" ? "Exact version match." : "Missing version evidence leaves applicability unknown."}
          </p>
          {result.truncated && <p className="text-body-sm text-ink-secondary">Showing the first 200 advisories in this pack.</p>}
          {result.advisories.length === 0 ? <p role="status" className="text-body-sm text-ink-secondary">No advisory records were returned.</p> : (
            <ul className="divide-y divide-hairline text-body-sm">
              {result.advisories.map(({ cve_id, summary }) => (
                <li key={cve_id} className="break-words py-2">
                  <p className="font-medium text-ink-primary">{cve_id}</p>
                  <p className="text-ink-secondary">
                    {summary.length > SUMMARY_LIMIT ? `${summary.slice(0, SUMMARY_LIMIT - 1)}…` : summary}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
