/**
 * [INPUT]: depends on @tanstack/react-query, react-router-dom, lucide-react, api/client, components
 * [OUTPUT]: exports PathsPage component listing ranked breach routes with filters and metrics
 * [POS]: primary view for /app/paths route
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, ChevronRight, Filter, Route as RouteIcon, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api/client";
import { MoneyValue } from "../../components/MoneyValue";
import { RiskPill } from "../../components/RiskPill";
import { EmptyState, ErrorState, Skeleton } from "../../components/primitives";
import { percent } from "../../lib/format";

export function PathsPage() {
  const q = useQuery({ queryKey: ["paths"], queryFn: () => api.paths() });
  const [filterHops, setFilterHops] = useState<string>("ALL");
  const [search, setSearch] = useState("");

  const paths = q.data ?? [];

  const filtered = useMemo(() => {
    return paths.filter((p) => {
      if (filterHops === "1-2" && p.hop_count > 2) return false;
      if (filterHops === "3+" && p.hop_count < 3) return false;
      if (search.trim()) {
        const term = search.toLowerCase();
        const matchEntry = p.entry_label?.toLowerCase().includes(term);
        const matchTarget = p.target_hostname?.toLowerCase().includes(term);
        if (!matchEntry && !matchTarget) return false;
      }
      return true;
    });
  }, [paths, filterHops, search]);

  const distinctTargets = new Set(paths.map((p) => p.target_asset_id)).size;
  const topRisk = Math.max(...paths.map((p) => p.path_risk), 0);
  const peakImpact = Math.max(...paths.map((p) => p.impact_usd), 0);

  return (
    <div className="console-atmos min-h-screen">
      <div className="mx-auto w-full max-w-[1600px] space-y-6 p-4 sm:p-6 lg:p-8 xl:px-12">
        {/* Header */}
        <header className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div>
            <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
              Ranked Attack Paths &amp; Breach Routes
            </h1>
            <p className="mt-1.5 max-w-2xl text-small text-ink-secondary">
              Determined by Yen's K-shortest paths algorithm across observed network connections, open vulnerabilities, and asset trust boundaries.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <Link
              to="/app/graph"
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-hairline bg-surface-1 px-3.5 py-2 text-small font-medium text-ink-primary shadow-card transition-[border-color,background-color,transform] duration-150 hover:border-edge-strong hover:bg-surface-2 motion-safe:active:scale-[0.97]"
            >
              <RouteIcon className="h-4 w-4 text-accent-400" aria-hidden="true" />
              <span>View in Attack Map</span>
            </Link>
            <Link
              to="/app/forecast"
              className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-accent-border bg-accent-wash px-3.5 py-2 text-small font-semibold text-accent-400 shadow-card transition-[color,background-color,border-color,transform] duration-150 hover:border-accent-500 hover:bg-accent-500 hover:text-on-primary motion-safe:active:scale-[0.97]"
            >
              Simulate AI Trajectory
            </Link>
          </div>
        </header>

        {/* Metric KPI cards */}
        {paths.length > 0 && (
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-ink-muted">Ranked Routes</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-ink-primary">{paths.length}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Reachable traversals</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-risk-high">Targets at Risk</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-risk-high">{distinctTargets}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Distinct crown jewels</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-risk-critical">Peak Route Risk</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-risk-critical">{topRisk.toFixed(1)} / 10.0</div>
              <span className="mt-1 block font-mono text-[11px] text-risk-critical">Maximum reachability index</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-accent-400">Peak Route Exposure</span>
              <div className="mt-2">
                <MoneyValue value={peakImpact} size="lg" tint className="font-display text-xl font-bold" />
              </div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Highest-severity path</span>
            </div>
          </div>
        )}

        {/* Filter and Search Bar */}
        <div className="flex flex-col gap-3 rounded-xl border border-hairline bg-surface-1 p-3 shadow-card sm:flex-row sm:items-center sm:justify-between">
          <div className="relative max-w-md flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-ink-muted" aria-hidden="true" />
            <input
              type="text"
              aria-label="Search entry point or crown jewel target"
              placeholder="Search entry point or crown jewel target..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="neu-inset w-full rounded-lg border border-hairline bg-bg-inset py-1.5 pl-9 pr-4 text-small text-ink-primary placeholder:text-ink-muted shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 flex items-center gap-1 font-mono text-micro uppercase text-ink-muted">
              <Filter className="h-3 w-3" aria-hidden="true" /> Hops:
            </span>
            {["ALL", "1-2", "3+"].map((h) => (
              <button
                key={h}
                type="button"
                aria-pressed={filterHops === h}
                onClick={() => setFilterHops(h)}
                className={`min-h-[34px] rounded-md px-2.5 py-1 font-mono text-micro font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
                  filterHops === h
                    ? "bg-accent-500 text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_2px_8px_-1px_rgba(32,138,104,0.20)]"
                    : "bg-surface-2 text-ink-secondary hover:text-ink-primary"
                }`}
              >
                {h === "ALL" ? "ALL HOPS" : `${h} HOPS`}
              </button>
            ))}
          </div>
        </div>

        {/* Path List */}
        {q.isLoading && <Skeleton className="h-80" />}
        {q.isError && <ErrorState message="Couldn't load attack paths." onRetry={() => q.refetch()} />}
        {filtered.length === 0 && !q.isLoading && !q.isError && (
          <EmptyState title="No attack paths match criteria" hint="Try adjusting your search terms or hop filters." />
        )}

        {filtered.length > 0 && (
          <div className="space-y-3">
            {filtered.map((p, i) => (
              <Link
                key={p.id}
                to={`/app/paths/${p.id}`}
                className="group relative flex flex-col justify-between gap-4 rounded-xl border border-hairline bg-surface-1 p-5 shadow-card transition-colors hover:border-edge-strong hover:bg-surface-2/60 md:flex-row md:items-center"
              >
                <div className="flex items-center gap-4">
                  <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-surface-2 font-mono text-[13px] font-bold text-ink-secondary transition-colors group-hover:bg-accent-500/10 group-hover:text-accent-400">
                    #{String(i + 1).padStart(2, "0")}
                  </span>

                  <div className="min-w-0 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-small">
                      <span className="rounded-md bg-accent-500/10 px-2 py-0.5 font-semibold text-accent-400">
                        {p.entry_label}
                      </span>
                      <ArrowRight className="h-4 w-4 text-ink-muted" aria-hidden="true" />
                      <span className="font-semibold text-ink-primary transition-colors group-hover:text-accent-400">
                        {p.target_hostname}
                      </span>
                      <span className="font-mono text-micro text-ink-muted">
                        Target ID: {p.target_asset_id.slice(0, 8)}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-muted">
                      <span>{p.hop_count} network hops</span>
                      <span aria-hidden="true">·</span>
                      <span>Reachability likelihood: {percent(p.likelihood)}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-medium text-ink-secondary">Ranked #{i + 1} priority</span>
                    </div>
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap items-center gap-5 border-t border-hairline pt-3 md:border-t-0 md:pt-0">
                  <div className="text-right">
                    <div className="font-mono text-[11px] uppercase tracking-wider text-ink-muted">Threat Rating</div>
                    <MoneyValue value={p.impact_usd} size="md" tint className="mt-0.5 block font-bold" />
                  </div>

                  <div className="text-right">
                    <div className="font-mono text-[11px] uppercase tracking-wider text-ink-muted">Path Risk</div>
                    <div className="mt-0.5">
                      <RiskPill score={p.path_risk} />
                    </div>
                  </div>

                  <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-surface-2 text-ink-muted transition-colors group-hover:bg-accent-500 group-hover:text-on-primary">
                    <ChevronRight className="h-4 w-4" aria-hidden="true" />
                  </div>
                </div>
              </Link>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
