/**
 * [INPUT]: depends on @tanstack/react-query, react-router-dom, api/client, RiskPill, SeverityBadge, MoneyValue
 * [OUTPUT]: exports AssetDetailPanel component displaying host metadata, blast impact, services, and CVEs
 * [POS]: shared asset inspection panel rendered inside AttackMap Drawer and AssetDetailPage
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useQuery } from "@tanstack/react-query";
import { MapPin, Wrench } from "lucide-react";
import { Link } from "react-router-dom";
import { api } from "../../api/client";
import { MoneyValue } from "../../components/MoneyValue";
import { RiskPill } from "../../components/RiskPill";
import { SeverityBadge } from "../../components/SeverityBadge";
import { ErrorState, LoadingBlock } from "../../components/primitives";

/** Reused in the graph drawer and the full asset page. */
export function AssetDetailPanel({
  assetId,
  showViewOnMap = false,
}: {
  assetId: string;
  showViewOnMap?: boolean;
}) {
  const q = useQuery({ queryKey: ["asset", assetId], queryFn: () => api.asset(assetId) });

  if (q.isLoading) return <LoadingBlock label="Loading asset..." />;
  if (q.isError || !q.data)
    return <ErrorState message="Couldn't load this asset." onRetry={() => q.refetch()} />;
  const a = q.data;

  return (
    <div className="space-y-5">
      <div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-display text-h2 text-ink-primary">{a.hostname ?? a.ip}</div>
          <RiskPill score={a.risk_score} />
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-small text-ink-muted">
          <span>{a.ip}</span>
          <span>· {a.asset_type}</span>
          {a.zone && <span>· {a.zone}</span>}
          <span>· {a.criticality}</span>
          {a.os && <span>· {a.os}</span>}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <MiniStat label="Exposure tier">
          <MoneyValue value={a.business_value} />
        </MiniStat>
        <MiniStat label="Downstream blast">
          <span className="font-mono text-body text-ink-primary">
            {a.blast_radius_count ?? 0} connected hosts
          </span>
        </MiniStat>
      </div>
      <div className="rounded-md border border-risk-critical/25 bg-risk-critical/5 p-3 text-small text-ink-secondary">
        If compromised, this host can pivot to{" "}
        <span className="font-mono font-bold text-ink-primary">{a.blast_radius_count ?? 0}</span> downstream assets with{" "}
        <MoneyValue value={a.downstream_value} tint className="text-small" /> risk index.
      </div>

      {showViewOnMap && (
        <div>
          <Link
            to={`/app/graph?focus=${a.id}`}
            className="inline-flex min-h-[36px] items-center gap-1.5 rounded-md border border-edge-strong bg-surface-1 px-3 py-1.5 text-[12px] font-medium text-ink-primary shadow-card transition-[border-color,background-color,transform] duration-150 hover:border-accent-border hover:bg-accent-wash motion-safe:active:scale-[0.97]"
          >
            <MapPin className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" /> View on map
          </Link>
        </div>
      )}

      {(a.services?.length ?? 0) > 0 && (
        <section>
          <SectionLabel>Services</SectionLabel>
          <div className="overflow-x-auto rounded-md border border-hairline bg-surface-1">
            <table className="w-full text-small">
              <tbody className="divide-y divide-hairline font-mono">
                {a.services.map((s) => (
                  <tr key={s.id} className="text-ink-secondary">
                    <td className="px-3 py-1.5 font-medium text-ink-primary">
                      {s.port}/{s.protocol}
                    </td>
                    <td className="px-3 py-1.5">{s.name}</td>
                    <td className="px-3 py-1.5 text-ink-muted">{s.version ?? "--"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {(a.findings?.length ?? 0) > 0 && (
        <section>
          <SectionLabel>Findings</SectionLabel>
          <div className="space-y-2">
            {a.findings.map((f) => (
              <div
                key={f.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-hairline bg-surface-1 p-2.5 shadow-card"
              >
                <div className="min-w-0 flex-1">
                  <div className="truncate text-small font-medium text-ink-primary">{f.title}</div>
                  <div className="whitespace-nowrap shrink-0 font-mono text-[11px] text-ink-muted">{f.cve_id ?? "--"}</div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <SeverityBadge severity={f.severity} score={f.cvss} />
                  {f.status === "open" && (
                    <Link
                      to={`/app/remediate/${f.id}`}
                      className="inline-flex min-h-[32px] items-center gap-1.5 whitespace-nowrap shrink-0 rounded-md border border-edge-strong bg-surface-2 px-2.5 py-1 text-[12px] font-medium text-ink-primary transition-[border-color,background-color,transform] duration-150 hover:border-accent-border hover:bg-accent-wash motion-safe:active:scale-[0.97]"
                    >
                      <Wrench className="h-3 w-3 text-accent-400" aria-hidden="true" /> Fix
                    </Link>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

function MiniStat({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border border-hairline bg-surface-1 p-3">
      <div className="text-[11px] font-medium uppercase tracking-[0.02em] text-ink-muted">{label}</div>
      <div className="mt-1">{children}</div>
    </div>
  );
}
function SectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <div className="mb-2 text-[11px] font-medium uppercase tracking-[0.02em] text-ink-muted">{children}</div>
  );
}
