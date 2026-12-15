/**
 * [INPUT]: depends on @tanstack/react-query, react-router-dom, lucide-react, api/client, components
 * [OUTPUT]: exports enterprise AssetsPage with zone filtering, search, and blast radius analytics
 * [POS]: assets inventory management page under /app/assets
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useQuery } from "@tanstack/react-query";
import { ExternalLink, Filter, Globe, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api/client";
import { MoneyValue } from "../../components/MoneyValue";
import { RiskPill } from "../../components/RiskPill";
import { Card, EmptyState, ErrorState, Skeleton } from "../../components/primitives";

export function AssetsPage() {
  const q = useQuery({ queryKey: ["assets"], queryFn: () => api.assets() });
  const [search, setSearch] = useState("");
  const [selectedZone, setSelectedZone] = useState<string>("ALL");

  const assets = q.data ?? [];
  const exposed = assets.filter((a) => a.internet_facing).length;
  const critical = assets.filter((a) => a.criticality === "critical" || Number(a.criticality) >= 4).length;
  const totalOpenFindings = assets.reduce((sum, a) => sum + (a.open_findings ?? 0), 0);

  const zones = useMemo(() => {
    const set = new Set<string>();
    assets.forEach((a) => {
      if (a.zone) set.add(a.zone);
    });
    return Array.from(set);
  }, [assets]);

  const filteredAssets = useMemo(() => {
    return assets.filter((a) => {
      const matchSearch =
        search === "" ||
        (a.hostname && a.hostname.toLowerCase().includes(search.toLowerCase())) ||
        (a.ip && a.ip.includes(search)) ||
        (a.asset_type && a.asset_type.toLowerCase().includes(search.toLowerCase()));

      const matchZone = selectedZone === "ALL" || a.zone === selectedZone;
      return matchSearch && matchZone;
    });
  }, [assets, search, selectedZone]);

  return (
    <div className="console-atmos min-h-screen">
      <div className="mx-auto w-full max-w-[1600px] space-y-6 p-4 sm:p-6 lg:p-8 xl:px-12">
        {/* Header */}
        <header className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
              Asset &amp; Host Catalog
            </h1>
            <p className="mt-1.5 max-w-xl text-small text-ink-secondary">
              Real-time enterprise inventory with reachability, exposure rating, blast radius, and crown jewel classification.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <Link
              to="/app/graph"
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-hairline bg-surface-1 px-3.5 py-2 text-small font-medium text-ink-primary shadow-card transition-[border-color,background-color,transform] duration-150 hover:border-edge-strong hover:bg-surface-2 motion-safe:active:scale-[0.97]"
            >
              <Globe className="h-4 w-4 text-accent-400" aria-hidden="true" /> View in Topology Map
            </Link>
          </div>
        </header>

        {/* Metric KPI cards */}
        {assets.length > 0 && (
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-ink-muted">Total Hosts</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-ink-primary">{assets.length}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Active telemetry attached</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-risk-high">Internet Exposed</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-risk-high">{exposed}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Perimeter boundary nodes</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-risk-critical">Crown Jewels</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-risk-critical">{critical}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Critical business data stores</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-accent-400">Open Findings</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-ink-primary">{totalOpenFindings}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Across inventoried hosts</span>
            </div>
          </div>
        )}

        {/* Filter & Search Bar */}
        <div className="flex flex-col gap-3 rounded-xl border border-hairline bg-surface-1 p-3 shadow-card sm:flex-row sm:items-center sm:justify-between">
          <div className="relative max-w-md flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-ink-muted" aria-hidden="true" />
            <input
              type="text"
              aria-label="Search hostname, IP, or service type"
              placeholder="Search hostname, IP, or service type..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="neu-inset w-full rounded-lg border border-hairline bg-bg-inset py-1.5 pl-9 pr-4 text-small text-ink-primary placeholder:text-ink-muted shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
            />
          </div>
          <div className="flex items-center gap-1.5 overflow-x-auto">
            <span className="mr-1 flex shrink-0 items-center gap-1 font-mono text-micro uppercase text-ink-muted">
              <Filter className="h-3 w-3" aria-hidden="true" /> Zone:
            </span>
            <button
              type="button"
              aria-pressed={selectedZone === "ALL"}
              onClick={() => setSelectedZone("ALL")}
              className={`min-h-[34px] shrink-0 rounded-md px-2.5 py-1 font-mono text-micro font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
                selectedZone === "ALL"
                  ? "bg-accent-500 text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_2px_8px_-1px_rgba(32,138,104,0.20)]"
                  : "bg-surface-2 text-ink-secondary hover:text-ink-primary"
              }`}
            >
              ALL ({assets.length})
            </button>
            {zones.map((z) => (
              <button
                key={z}
                type="button"
                aria-pressed={selectedZone === z}
                onClick={() => setSelectedZone(z)}
                className={`min-h-[34px] shrink-0 rounded-md px-2.5 py-1 font-mono text-micro font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
                  selectedZone === z
                    ? "bg-accent-500 text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_2px_8px_-1px_rgba(32,138,104,0.20)]"
                    : "bg-surface-2 text-ink-secondary hover:text-ink-primary"
                }`}
              >
                {z.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        {/* Assets Table */}
        {q.isLoading && <Skeleton className="h-80" />}
        {q.isError && <ErrorState message="Couldn't load assets." onRetry={() => q.refetch()} />}
        {filteredAssets.length === 0 && !q.isLoading && !q.isError && (
          <EmptyState
            title="No matching assets found"
            hint="Try adjusting your search criteria or zone filter."
          />
        )}

        {filteredAssets.length > 0 && (
          <Card className="overflow-hidden border border-hairline shadow-card">
            <div className="overflow-x-auto">
              <table className="w-full text-small">
                <thead className="border-b border-hairline bg-surface-2 text-left font-mono text-[11px] uppercase tracking-[0.05em] text-ink-muted">
                  <tr>
                    <th className="px-2 py-3 font-semibold 2xl:px-3.5">Host &amp; Address</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Security Zone</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Classification</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Exposure Rating</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Blast Radius</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Risk Score</th>
                    <th className="whitespace-nowrap px-2 py-3 text-right font-semibold 2xl:px-3.5">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {filteredAssets.map((a) => (
                    <tr key={a.id} className="transition-colors hover:bg-surface-2">
                      <td className="max-w-[160px] px-2 py-3 2xl:max-w-[220px] 2xl:px-3.5">
                        <div className="flex items-center gap-2">
                          {a.internet_facing ? (
                            <span className="flex h-2 w-2 shrink-0 rounded-full bg-risk-high" title="Internet Exposed" aria-hidden="true" />
                          ) : (
                            <span className="flex h-2 w-2 shrink-0 rounded-full bg-risk-safe" title="Internal Network" aria-hidden="true" />
                          )}
                          <Link
                            to={`/app/assets/${a.id}`}
                            className="truncate font-mono font-semibold text-ink-primary transition-colors hover:text-accent-400"
                            title={a.hostname ?? a.ip}
                          >
                            {a.hostname ?? a.ip}
                          </Link>
                        </div>
                        <div className="truncate pl-4 font-mono text-[11px] text-ink-muted">{a.ip}</div>
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 2xl:px-3.5">
                        <span className="inline-flex rounded-md border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-micro text-ink-secondary">
                          {a.zone ?? "Internal"}
                        </span>
                      </td>
                      <td className="px-2 py-3 2xl:px-3.5">
                        <div className="flex flex-wrap items-center gap-1">
                          <span className="font-mono text-micro uppercase text-ink-muted">
                            {a.asset_type || "server"}
                          </span>
                          {(a.criticality === "critical" || a.business_value >= 100000) && (
                            <span className="whitespace-nowrap rounded border border-risk-critical/25 bg-risk-critical/10 px-1.5 py-0.5 font-mono text-[11px] font-bold uppercase text-risk-critical">
                              Crown Jewel
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 2xl:px-3.5">
                        <MoneyValue value={a.business_value} className="text-small font-semibold" />
                      </td>
                      <td className="px-2 py-3 2xl:px-3.5">
                        <div className="flex flex-wrap items-baseline gap-1">
                          <span className="font-mono font-semibold tabular-nums text-ink-primary">
                            {a.blast_radius_count ?? 0}
                          </span>
                          <span className="text-[11px] text-ink-muted">connected</span>
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 2xl:px-3.5">
                        <RiskPill score={a.risk_score} />
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 text-right 2xl:px-3.5">
                        <Link
                          to={`/app/assets/${a.id}`}
                          className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap font-mono text-micro font-medium text-accent-400 hover:text-ink-primary hover:underline"
                        >
                          Details <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
