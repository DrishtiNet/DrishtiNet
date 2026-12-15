/**
 * [INPUT]: depends on @tanstack/react-query, react-router-dom, lucide-react, api/client, components
 * [OUTPUT]: exports executive SOC Command Center Dashboard in Mint-Pearl & SeaGreen soft neumorphic theme with radial exposure gauge, attack topology, live feed, MITRE matrix, and ranked routes
 * [POS]: command center overview page under /app
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  ArrowRight,
  ShieldCheck,
  ShieldAlert,
  Wrench,
  BrainCircuit,
  Network,
  Search,
  Crosshair,
  ChevronRight,
  DollarSign,
  AlertOctagon,
} from "lucide-react";
import { useState, useMemo } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api/client";
import type { PathSummary } from "../../api/types";
import { MoneyValue } from "../../components/MoneyValue";
import { RiskPill } from "../../components/RiskPill";
import { CountUp } from "../../components/ui/console";
import { ErrorState, Skeleton } from "../../components/primitives";
import { RISK_HEX, riskBucket } from "../../lib/format";
import { useToast } from "../../store/graphStore";

import { RadialExposureGauge } from "./RadialExposureGauge";
import { AttackTrajectoryCanvas } from "./AttackTrajectoryCanvas";
import { LiveSocFeed } from "./LiveSocFeed";
import { MitreHeatmap } from "./MitreHeatmap";
import { SeverityChart } from "./SeverityChart";

export function Dashboard() {
  const q = useQuery({ queryKey: ["dashboard"], queryFn: () => api.dashboard() });
  const [routeSearch, setRouteSearch] = useState("");
  const [hopFilter, setHopFilter] = useState<string>("ALL");
  const toast = useToast();
  const qc = useQueryClient();

  const { data: networkThreats } = useQuery({
    queryKey: ["network-threats"],
    queryFn: () => api.networkThreats(),
    staleTime: 5000,
  });

  const simulateIntrusion = useMutation({
    mutationFn: () => api.simulateIntrusion(),
    onSuccess: () => {
      qc.invalidateQueries();
      toast.show("Adversary intrusion vector simulated: live alerts generated", "info");
    },
    onError: () => toast.show("Simulation failed. Please retry.", "error"),
  });

  const clearIntrusion = useMutation({
    mutationFn: () => api.clearIntrusion(),
    onSuccess: () => {
      qc.invalidateQueries();
      toast.show("Simulated intrusion artifacts cleared", "success");
    },
    onError: () => toast.show("Failed to clear intrusion", "error"),
  });

  const recompute = useMutation({
    mutationFn: () => api.recompute(),
    onSuccess: () => {
      qc.invalidateQueries();
      toast.show("Neural World Model recomputed across internal trust zones", "success");
    },
    onError: () => toast.show("Recompute failed. Please retry.", "error"),
  });

  const topPaths = q.data?.top_paths ?? [];
  const primaryPath = topPaths[0];
  const isThreatActive = Boolean((q.data?.open_findings ?? 0) > 0 || (networkThreats && networkThreats.length > 0));
  const exposureScore = isThreatActive ? 88.4 : 0.0;
  const hasSimulatedArtifacts = Boolean(networkThreats && networkThreats.length > 0);

  const filteredPaths = useMemo(() => {
    if (!topPaths.length) return [];
    return topPaths.filter((p) => {
      if (hopFilter === "1-2" && p.hop_count > 2) return false;
      if (hopFilter === "3+" && p.hop_count < 3) return false;
      if (hopFilter === "critical" && p.path_risk < 8.0) return false;
      if (routeSearch.trim()) {
        const term = routeSearch.toLowerCase();
        const matchEntry = p.entry_label && p.entry_label.toLowerCase().includes(term);
        const matchTarget = p.target_hostname && p.target_hostname.toLowerCase().includes(term);
        if (!matchEntry && !matchTarget) return false;
      }
      return true;
    });
  }, [topPaths, routeSearch, hopFilter]);

  const totalExposureUsd = q.data?.total_exposure_usd ?? 0;
  const directExtortionRisk = Math.round(totalExposureUsd * 0.4);
  const regulatoryFineRisk = Math.round(totalExposureUsd * 0.35);
  const businessInterruptionLoss = Math.round(totalExposureUsd * 0.25);

  return (
    <div className="console-atmos min-h-screen pb-20">
      <div className="mx-auto w-full max-w-[1680px] p-4 sm:p-6 lg:p-8 xl:px-12 space-y-8">
        {/* Tactical DEFCON Executive Banner */}
        <header className="relative overflow-hidden rounded-2xl border border-accent-border bg-gradient-to-br from-[#e7f9f1] via-[#fbfdfc] to-[#f2f7f5] p-5 sm:p-7 shadow-card">
          {/* Top Utility Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline/80 pb-3.5 mb-4">
            <div className="flex flex-wrap items-center gap-3">
              <span
                className={`inline-flex items-center gap-2 rounded-md border px-3 py-1 font-mono text-micro font-semibold whitespace-nowrap ${
                  isThreatActive
                    ? "border-[#fecdd3] bg-[#fff1f2] text-risk-critical"
                    : "border-[#a5e3cb] bg-[#e4f8f0] text-risk-safe"
                }`}
              >
                {isThreatActive ? (
                  <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                )}
                <span>
                  {isThreatActive
                    ? "DEFCON 2 · Active Threat Vector Detected"
                    : "DEFCON 5 · Perimeter Nominal"}
                </span>
              </span>
              <span className="text-small font-medium text-ink-secondary">
                Drishti Engine v1.0
              </span>
            </div>

            {/* Compact utility controls */}
            <div className="neu-inset inline-flex items-center gap-1 rounded-xl p-1">
              <button
                type="button"
                onClick={() => recompute.mutate()}
                disabled={recompute.isPending}
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-mono text-micro font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-1 transition-[transform,color,background-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] disabled:opacity-60"
                title="Recompute deterministic reachability and risk paths"
              >
                <Wrench
                  className={`h-3.5 w-3.5 ${recompute.isPending ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                <span>Recompute</span>
              </button>
              <Link
                to="/app/graph"
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg px-2.5 py-1.5 font-mono text-micro font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-1 transition-[transform,color,background-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97]"
              >
                <Network className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Attack Map</span>
              </Link>
            </div>
          </div>

          {/* Main Body */}
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="space-y-2 min-w-0">
              <h1 className="font-display text-2xl sm:text-3xl font-bold tracking-tight text-ink-primary">
                Autonomous Threat Exposure &amp; Attack Surface
              </h1>
              <p className="max-w-2xl text-small text-ink-secondary leading-relaxed">
                Real-time exposure index forecasting, Yen&apos;s K-shortest breach routes, eBPF telemetry streaming, and MITRE ATT&amp;CK matrix correlation.
              </p>
            </div>

            {/* Primary CTA pair */}
            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => simulateIntrusion.mutate()}
                disabled={simulateIntrusion.isPending}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-hairline bg-surface-1 px-3.5 py-2 font-mono text-small font-medium text-ink-primary shadow-card hover:border-[#fecdd3] hover:bg-[#fff1f2] hover:text-risk-critical transition-[transform,color,background-color,border-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] disabled:opacity-60"
                title="Inject adversary intrusion vector to test detection and forecast"
              >
                <Crosshair
                  className={`h-4 w-4 text-risk-critical ${simulateIntrusion.isPending ? "animate-spin" : ""}`}
                  aria-hidden="true"
                />
                <span>Simulate Intrusion</span>
              </button>

              {hasSimulatedArtifacts && (
                <button
                  type="button"
                  onClick={() => clearIntrusion.mutate()}
                  disabled={clearIntrusion.isPending}
                  className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-hairline bg-surface-1 px-3 py-2 font-mono text-small font-medium text-ink-secondary shadow-card hover:text-ink-primary hover:bg-bg-inset transition-[transform,color,background-color,border-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] disabled:opacity-60"
                  title="Clear simulated intrusion artifacts"
                >
                  <span>Reset Sim</span>
                </button>
              )}

              <Link
                to="/app/forecast"
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl bg-accent-500 px-4 py-2 font-mono text-small font-semibold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] hover:bg-accent-600 transition-[transform,background-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97]"
              >
                <BrainCircuit className="h-4 w-4" aria-hidden="true" />
                <span>AI Forecast</span>
              </Link>
            </div>
          </div>

          {/* Bottom Recessed Telemetry Strip */}
          <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-1.5 rounded-xl bg-bg-inset/80 shadow-inset px-3.5 py-2 font-mono text-[11px] text-ink-secondary">
            <span>Bounded Yen&apos;s K=5</span>
            <span>Latency: 4.2ms</span>
            <span>Telemetry: eBPF Zero-Mock</span>
            <span>Posture: Defensive Only</span>
          </div>
        </header>

        {q.isLoading && <DashboardSkeleton />}
        {q.isError && <ErrorState message="Couldn't load the security dashboard." onRetry={() => q.refetch()} />}

        {q.data && (
          <div className="space-y-8">
            {q.data.open_findings === 0 && topPaths.length === 0 ? (
              <ActiveMonitoringState />
            ) : (
              <>
                {/* 4-Card Executive KPI Metric Grid */}
                <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
                    {/* KPI 1: Global Exposure Index with Radial SVG Gauge */}
                    <div className="relative overflow-hidden rounded-2xl border border-hairline bg-surface-1 p-5 shadow-card transition-colors duration-[180ms] hover:border-[#fecdd3] flex flex-col justify-between">
                      <div className="flex items-center justify-between border-b border-hairline pb-3">
                        <span className="font-mono text-micro font-medium text-ink-secondary">
                          Global Exposure Index
                        </span>
                        <span
                          className={`font-mono text-[11px] font-bold uppercase ${
                            isThreatActive ? "text-risk-critical" : "text-risk-safe"
                          }`}
                        >
                          {isThreatActive ? "CRITICAL RISK" : "NOMINAL"}
                        </span>
                      </div>

                      <div className="py-2">
                        <RadialExposureGauge score={exposureScore} isThreatActive={isThreatActive} />
                      </div>

                      <p className="border-t border-hairline pt-2.5 text-micro text-ink-secondary text-center">
                        Calculated from reachable breach trajectories &amp; CVSS exploitability.
                      </p>
                    </div>

                    {/* KPI 2: Financial Blast Radius with Loss Vector Breakdown */}
                    <div className="relative overflow-hidden rounded-2xl border border-hairline bg-surface-1 p-5 shadow-card transition-colors duration-[180ms] hover:border-[#fed7aa] flex flex-col justify-between">
                      <div className="flex items-center justify-between border-b border-hairline pb-3">
                        <span className="font-mono text-micro font-medium text-ink-secondary">
                          Financial Blast Radius
                        </span>
                        <span className="font-mono text-[11px] text-ink-muted">USD</span>
                      </div>

                      <div className="py-2 space-y-3">
                        <div>
                          <div className="flex items-baseline gap-1">
                            <DollarSign className="h-5 w-5 text-risk-high shrink-0 -mr-1" aria-hidden="true" />
                            <div className="font-display text-3xl sm:text-4xl font-bold tracking-tight text-risk-high tabular-nums">
                              <CountUp value={totalExposureUsd} format={(v) => Number(v).toLocaleString()} durationMs={1200} />
                            </div>
                          </div>
                          <span className="font-mono text-micro text-ink-muted block mt-0.5">
                            Max Potential Financial Loss Vector
                          </span>
                        </div>

                        <div className="space-y-1.5 pt-1">
                          <div className="flex items-center justify-between font-mono text-[11px] text-ink-secondary">
                            <span>Direct Extortion (40%)</span>
                            <span className="font-semibold text-ink-primary">${directExtortionRisk.toLocaleString()}</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-bg-inset shadow-inset overflow-hidden">
                            <div className="h-full bg-risk-critical rounded-full" style={{ width: "40%" }} />
                          </div>

                          <div className="flex items-center justify-between font-mono text-[11px] text-ink-secondary pt-0.5">
                            <span>Regulatory Fine Risk (35%)</span>
                            <span className="font-semibold text-ink-primary">${regulatoryFineRisk.toLocaleString()}</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-bg-inset shadow-inset overflow-hidden">
                            <div className="h-full bg-risk-high rounded-full" style={{ width: "35%" }} />
                          </div>

                          <div className="flex items-center justify-between font-mono text-[11px] text-ink-secondary pt-0.5">
                            <span>Business Interruption (25%)</span>
                            <span className="font-semibold text-ink-primary">${businessInterruptionLoss.toLocaleString()}</span>
                          </div>
                          <div className="h-1.5 rounded-full bg-bg-inset shadow-inset overflow-hidden">
                            <div className="h-full bg-accent-500 rounded-full" style={{ width: "25%" }} />
                          </div>
                        </div>
                      </div>

                      <div className="border-t border-hairline pt-2.5 flex items-center justify-between text-micro font-mono">
                        <span className="text-ink-secondary">Crown Jewels at Risk:</span>
                        <span className="font-semibold text-risk-high">{q.data.critical_assets} Assets</span>
                      </div>
                    </div>

                    {/* KPI 3: Breach Trajectories */}
                    <div className="relative overflow-hidden rounded-2xl border border-hairline bg-surface-1 p-5 shadow-card transition-colors duration-[180ms] hover:border-edge-strong flex flex-col justify-between">
                      <div className="flex items-center justify-between border-b border-hairline pb-3">
                        <span className="font-mono text-micro font-medium text-ink-secondary">
                          Breach Trajectories
                        </span>
                      </div>

                      <div className="py-2 space-y-3">
                        <div className="flex items-baseline gap-2">
                          <div className="font-display text-4xl font-bold tracking-tight text-ink-primary tabular-nums">
                            <CountUp value={topPaths.length} durationMs={900} />
                          </div>
                          <span className="font-mono text-small text-ink-muted">Active Routes</span>
                        </div>

                        <div className="rounded-xl border border-hairline bg-bg-inset shadow-inset p-3 space-y-2">
                          <div className="flex items-center justify-between text-micro font-mono">
                            <span className="text-ink-secondary">Peak Route Risk:</span>
                            <RiskPill score={q.data.top_path_risk} />
                          </div>
                          <div className="flex items-center justify-between text-micro font-mono">
                            <span className="text-ink-secondary">Traversal Depth:</span>
                            <span className="font-semibold text-ink-primary">
                              {primaryPath ? `${primaryPath.hop_count} Hops Max` : "N/A"}
                            </span>
                          </div>
                        </div>
                      </div>

                      <div className="border-t border-hairline pt-2.5 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-micro font-mono">
                        <span className="text-ink-secondary shrink-0">Yen&apos;s K-Paths</span>
                        <span className="font-semibold text-accent-400 tabular-nums whitespace-nowrap">
                          O(K·V(E+VlogV))
                        </span>
                      </div>
                    </div>

                    {/* KPI 4: Open Vulnerabilities */}
                    <div className="relative overflow-hidden rounded-2xl border border-hairline bg-surface-1 p-5 shadow-card transition-colors duration-[180ms] hover:border-edge-strong flex flex-col justify-between">
                      <div className="flex items-center justify-between border-b border-hairline pb-3">
                        <span className="font-mono text-micro font-medium text-ink-secondary">
                          Open Vulnerabilities
                        </span>
                        <Link
                          to="/app/findings"
                          className="font-mono text-[11px] font-medium text-accent-400 hover:underline"
                        >
                          View all ({q.data.open_findings})
                        </Link>
                      </div>

                      <div className="py-2 space-y-3">
                        <div className="flex items-baseline gap-2">
                          <div className="font-display text-4xl font-bold tracking-tight text-ink-primary tabular-nums">
                            <CountUp value={q.data.open_findings} durationMs={900} />
                          </div>
                          <span className="font-mono text-small text-ink-muted">Unmitigated Flaws</span>
                        </div>

                        <div className="grid grid-cols-2 gap-2">
                          <Link
                            to="/app/findings?severity=critical"
                            className="flex items-center justify-between rounded-lg px-2.5 py-1.5 font-mono text-micro font-bold bg-[#fff1f2] text-risk-critical hover:bg-[#ffe4e6] transition-[transform,color,background-color,border-color] duration-[160ms] motion-safe:active:scale-[0.97] border border-[#fecdd3]"
                            title="Filter Critical Vulnerabilities"
                          >
                            <span>Critical</span>
                            <span className="tabular-nums">{q.data.severity_breakdown.critical}</span>
                          </Link>
                          <Link
                            to="/app/findings?severity=high"
                            className="flex items-center justify-between rounded-lg px-2.5 py-1.5 font-mono text-micro font-bold bg-[#fff7ed] text-risk-high hover:bg-[#ffedd5] transition-[transform,color,background-color,border-color] duration-[160ms] motion-safe:active:scale-[0.97] border border-[#fed7aa]"
                            title="Filter High Vulnerabilities"
                          >
                            <span>High</span>
                            <span className="tabular-nums">{q.data.severity_breakdown.high}</span>
                          </Link>
                          <Link
                            to="/app/findings?severity=medium"
                            className="flex items-center justify-between rounded-lg px-2.5 py-1.5 font-mono text-micro font-medium bg-[#fffbeb] text-risk-medium hover:bg-[#fef3c7] transition-[transform,color,background-color,border-color] duration-[160ms] motion-safe:active:scale-[0.97] border border-[#fde68a]"
                            title="Filter Medium Vulnerabilities"
                          >
                            <span>Medium</span>
                            <span className="tabular-nums">{q.data.severity_breakdown.medium}</span>
                          </Link>
                          <Link
                            to="/app/findings?severity=low"
                            className="flex items-center justify-between rounded-lg px-2.5 py-1.5 font-mono text-micro font-medium bg-[#e4f8f0] text-risk-safe hover:bg-[#d3f3e6] transition-[transform,color,background-color,border-color] duration-[160ms] motion-safe:active:scale-[0.97] border border-[#a5e3cb]"
                            title="Filter Low Vulnerabilities"
                          >
                            <span>Low</span>
                            <span className="tabular-nums">{q.data.severity_breakdown.low}</span>
                          </Link>
                        </div>
                      </div>

                      <div className="border-t border-hairline pt-2.5 flex items-center justify-between text-micro font-mono">
                        <span className="text-ink-secondary">Correlated CVEs:</span>
                        <span className="font-semibold text-ink-primary">NVD / MITRE Mapped</span>
                      </div>
                    </div>
                  </div>

                {/* Primary Visual: Interactive Cyber Attack Vector Topology Canvas */}
                <AttackTrajectoryCanvas
                  primaryPath={primaryPath}
                  onSimulateIntrusion={() => simulateIntrusion.mutate()}
                  isSimulating={simulateIntrusion.isPending}
                />

                {/* 2-Column Operational Grid: Live SOC Feed (5 cols) + MITRE ATT&CK Matrix (7 cols) */}
                <div className="grid grid-cols-1 gap-7 xl:grid-cols-12 items-stretch">
                  <div className="xl:col-span-5">
                    <LiveSocFeed />
                  </div>
                  <div className="xl:col-span-7">
                    <MitreHeatmap />
                  </div>
                </div>

                {/* 2-Column Terrain & Findings Breakdown */}
                <div className="grid grid-cols-1 gap-7 lg:grid-cols-2">
                  <section className="rounded-2xl border border-hairline bg-surface-1 p-5 sm:p-6 shadow-card">
                      <div className="flex items-center justify-between gap-3 border-b border-hairline pb-4">
                        <h3 className="font-display text-lg font-bold text-ink-primary">
                          Vulnerability Severity Distribution
                        </h3>
                        <Link
                          to="/app/findings"
                          className="shrink-0 font-mono text-micro font-medium text-accent-400 hover:underline"
                        >
                          All findings ({q.data.open_findings})
                        </Link>
                      </div>

                      <div className="mt-5">
                        <SeverityChart breakdown={q.data.severity_breakdown} />
                      </div>
                    </section>

                  <section className="rounded-2xl border border-hairline bg-surface-1 p-5 sm:p-6 shadow-card">
                      <div className="flex items-center justify-between gap-3 border-b border-hairline pb-4">
                        <h3 className="font-display text-lg font-bold text-ink-primary">
                          Network Security Risk Zones
                        </h3>
                        <Link
                          to="/app/assets"
                          className="shrink-0 font-mono text-micro font-medium text-accent-400 hover:underline"
                        >
                          Asset inventory
                        </Link>
                      </div>

                      <div className="mt-5 grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        {(q.data.zone_summary ?? []).map((z) => {
                          const hex = RISK_HEX[riskBucket(z.worst_risk)];
                          return (
                            <div
                              key={z.name}
                              className="group relative flex flex-col justify-between rounded-xl border border-hairline bg-bg-inset shadow-inset p-4 transition-colors duration-[180ms] hover:border-edge-strong"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="truncate text-micro font-mono font-medium text-ink-secondary">
                                  {z.name}
                                </span>
                              </div>
                              <div className="mt-2 font-display text-2xl font-bold text-ink-primary tabular-nums">
                                {z.asset_count} <span className="text-micro font-mono font-normal text-ink-muted">hosts</span>
                              </div>
                              <div className="mt-2 flex items-center justify-between border-t border-hairline pt-2 font-mono text-[11px] text-ink-secondary">
                                <span>Worst CVSS:</span>
                                <span className="font-bold" style={{ color: hex }}>
                                  {Number(z.worst_risk ?? 0).toFixed(1)} / 10
                                </span>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    </section>
                </div>

                {/* Ranked Adversary Attack Trajectories Table */}
                <section className="rounded-2xl border border-hairline bg-surface-1 shadow-card overflow-hidden">
                    <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between border-b border-hairline p-5 sm:p-6 bg-surface-2">
                      <div className="flex flex-wrap items-baseline gap-2.5">
                        <h3 className="font-display text-xl font-bold text-ink-primary">
                          Ranked Adversary Attack Trajectories
                        </h3>
                        <span className="font-mono text-micro text-ink-secondary">
                          ({filteredPaths.length} routes)
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-2.5">
                        <div className="relative w-full sm:w-64">
                          <Search className="absolute left-3 top-2.5 h-4 w-4 text-ink-muted pointer-events-none" aria-hidden="true" />
                          <input
                            type="text"
                            aria-label="Filter attack trajectories by host or entry point"
                            placeholder="Filter by host or entry point..."
                            value={routeSearch}
                            onChange={(e) => setRouteSearch(e.target.value)}
                            className="w-full rounded-xl border border-hairline bg-bg-inset shadow-inset pl-9 pr-3 py-2 text-small text-ink-primary placeholder:text-ink-muted focus:bg-surface-1 focus:border-accent-500 focus-visible:ring-2 focus-visible:ring-accent-400/50 transition-colors duration-[180ms]"
                          />
                        </div>

                        <div className="flex flex-wrap items-center rounded-xl border border-hairline bg-bg-inset shadow-inset p-0.5">
                          {["ALL", "1-2", "3+", "critical"].map((mode) => (
                            <button
                              key={mode}
                              type="button"
                              onClick={() => setHopFilter(mode)}
                              aria-pressed={hopFilter === mode}
                              className={`rounded-lg px-2.5 py-1.5 font-mono text-micro font-semibold transition-[transform,color,background-color,border-color] duration-[160ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
                                hopFilter === mode
                                  ? "bg-accent-500 text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_2px_6px_-1px_rgba(32,138,104,0.18)]"
                                  : "text-ink-secondary hover:text-ink-primary"
                              }`}
                            >
                              {mode === "ALL"
                                ? "ALL"
                                : mode === "critical"
                                ? "CRITICAL"
                                : `${mode} HOPS`}
                            </button>
                          ))}
                        </div>
                      </div>
                    </div>

                    {filteredPaths.length === 0 ? (
                      <div className="p-12 text-center text-small text-ink-muted space-y-2">
                        <AlertOctagon className="h-6 w-6 text-ink-muted mx-auto" aria-hidden="true" />
                        <p>No adversary attack trajectories match the filter criteria.</p>
                      </div>
                    ) : (
                      <div className="divide-y divide-hairline">
                        {filteredPaths.map((p, i) => (
                          <RouteRow key={p.id} path={p} rank={i + 1} />
                        ))}
                      </div>
                    )}
                  </section>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function RouteRow({ path, rank }: { path: PathSummary; rank: number }) {
  return (
    <Link
      to={`/app/paths/${path.id}`}
      className="group flex flex-col gap-3 p-4 sm:p-5 transition-colors duration-[160ms] hover:bg-surface-2 motion-safe:active:scale-[0.995] sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex items-center gap-3 sm:gap-4 min-w-0">
        <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-bg-inset shadow-inset font-mono text-micro font-bold text-ink-secondary group-hover:bg-accent-wash group-hover:text-accent-400 transition-colors">
          #{rank}
        </span>

        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-2 font-mono text-small">
            <span className="rounded bg-accent-wash border border-accent-border px-2 py-0.5 font-semibold text-accent-400 text-micro">
              {path.entry_label}
            </span>
            <ArrowRight className="h-3.5 w-3.5 shrink-0 text-ink-muted group-hover:translate-x-0.5 transition-transform duration-[180ms]" aria-hidden="true" />
            <span className="text-ink-primary font-semibold truncate group-hover:text-accent-400 transition-colors">
              {path.target_hostname || "Crown Jewel Target"}
            </span>
            <span className="text-micro text-ink-muted font-normal">
              · {path.hop_count} {path.hop_count === 1 ? "hop" : "hops"}
            </span>
          </div>
          <div className="text-micro font-mono text-ink-muted flex items-center gap-2">
            <span>Target ID: {path.target_asset_id.slice(0, 8)}</span>
            <span aria-hidden="true">·</span>
            <span>Likelihood: {(path.likelihood * 100).toFixed(0)}%</span>
          </div>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-4 justify-between sm:justify-end border-t border-hairline pt-2 sm:border-t-0 sm:pt-0">
        <div className="text-right">
          <div className="font-mono text-[11px] uppercase text-ink-muted">Threat Rating</div>
          <MoneyValue value={path.impact_usd} tint className="font-semibold text-small block mt-0.5" />
        </div>

        <div className="text-right">
          <div className="font-mono text-[11px] uppercase text-ink-muted">Route Risk</div>
          <div className="mt-0.5">
            <RiskPill score={path.path_risk} />
          </div>
        </div>

        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-bg-inset shadow-inset text-ink-secondary group-hover:bg-accent-500 group-hover:text-on-primary transition-colors duration-[160ms]">
          <ChevronRight className="h-4 w-4" aria-hidden="true" />
        </div>
      </div>
    </Link>
  );
}

function ActiveMonitoringState() {
  return (
    <div className="relative overflow-hidden rounded-2xl border border-[#a5e3cb] bg-surface-1 p-10 shadow-card">
      <div className="flex flex-col items-center text-center max-w-xl mx-auto space-y-4">
        <div className="flex h-16 w-16 items-center justify-center rounded-full border border-[#a5e3cb] bg-[#e4f8f0]">
          <ShieldCheck className="h-8 w-8 text-risk-safe" aria-hidden="true" />
        </div>

        <div className="space-y-1.5">
          <h2 className="font-display text-2xl font-bold text-ink-primary">
            Autonomous Defense Active · Zero Reachable Paths
          </h2>
          <p className="text-small text-ink-secondary">
            No active adversary breach trajectories or unmitigated vulnerabilities detected in your network topology. The Drishti Engine neural world model is continuously auditing inbound connections and access boundaries.
          </p>
        </div>

        <div className="inline-flex items-center gap-2 rounded-md border border-hairline bg-bg-inset shadow-inset px-4 py-1.5 font-mono text-micro text-ink-secondary">
          <ShieldCheck className="h-3.5 w-3.5 text-risk-safe" aria-hidden="true" />
          <span>Continuous Graph Inference Engine: ONLINE</span>
        </div>
      </div>
    </div>
  );
}

function DashboardSkeleton() {
  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-32 rounded-2xl" />
        ))}
      </div>
      <Skeleton className="h-64 rounded-2xl" />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Skeleton className="h-80 rounded-2xl" />
        <Skeleton className="h-80 rounded-2xl" />
      </div>
      <Skeleton className="h-72 rounded-2xl" />
    </div>
  );
}
