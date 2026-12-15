/**
 * [INPUT]: depends on @tanstack/react-query, lucide-react, api/client, NetworkConfigSection, Button, SeverityBadge, primitives, ui/console, lib/format
 * [OUTPUT]: exports ReportPage component presenting network intelligence summary, risk distribution, hardening plan, CVEs, and ML anomalies in Mint-Pearl & SeaGreen theme
 * [POS]: network intelligence assessment report page under /app/report
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useMutation, useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowRight,
  Boxes,
  BrainCircuit,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
  FileText,
  Wrench,
} from "lucide-react";
import { api } from "../../api/client";
import type { CveRow, NodeHardening, RiskBand, SecuritySegment } from "../../api/types";
import { NetworkConfigSection } from "./NetworkConfigSection";
import { Button } from "../../components/Button";
import { SeverityBadge } from "../../components/SeverityBadge";
import { EmptyState, ErrorState, LoadingBlock, Skeleton } from "../../components/primitives";
import { Panel, StatReadout } from "../../components/ui/console";
import { RISK_HEX, riskBucket, type RiskToken } from "../../lib/format";

const BAND_TOKEN: Record<string, RiskToken> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  safe: "safe",
};
const BAND_LABEL: Record<string, string> = {
  critical: "CRITICAL",
  high: "HIGH",
  medium: "MEDIUM",
  safe: "SAFE",
};
const SEG_STYLE: Record<string, { dot: string; badge: string }> = {
  HIGH: { dot: RISK_HEX.high, badge: "bg-[#fff7ed] border-[#fed7aa] text-risk-high" },
  MEDIUM: { dot: RISK_HEX.medium, badge: "bg-[#fffbeb] border-[#fde68a] text-risk-medium" },
  LOW: { dot: RISK_HEX.safe, badge: "bg-[#e4f8f0] border-[#a5e3cb] text-risk-safe" },
};

export function ReportPage() {
  return (
    <div className="console-atmos min-h-screen">
      <div className="mx-auto max-w-5xl space-y-6 p-4 sm:p-6 lg:p-8">
        <header className="mb-1">
          <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
            Assessment report
          </h1>
          <p className="mt-2 max-w-2xl text-small text-ink-secondary">
            Whole-network view: an AI executive summary, risk distribution, aggregated CVEs, and
            unsupervised ML (IsolationForest + KMeans), all from real engine output.
          </p>
        </header>

        <AssessmentHeader />
        <ExecutiveSummary />
        <NetworkConfigSection />
        <HardeningSection />
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <DistributionCard />
          <MlSegments />
        </div>
        <CveTable />
        <MlAnomalies />
      </div>
    </div>
  );
}

/* Assessment header: at-a-glance stats over real engine output */
function AssessmentHeader() {
  const dist = useQuery({ queryKey: ["report", "dist"], queryFn: () => api.reportDistribution() });
  const cves = useQuery({ queryKey: ["report", "cves"], queryFn: () => api.reportCves() });
  const hard = useQuery({ queryKey: ["report", "hardening"], queryFn: () => api.reportHardening() });

  const bands = dist.data?.bands ?? [];
  const critHigh = dist.data
    ? bands
        .filter((b) => b.band === "critical" || b.band === "high")
        .reduce((s, b) => s + (b.count ?? 0), 0)
    : null;
  const cveList = cves.data ?? [];
  const hardList = hard.data ?? [];
  const top = hardList[0];

  const tiles: { label: string; value: string; hint?: string }[] = [
    { label: "Devices scanned", value: dist.data ? String(dist.data.total_assets ?? 0) : dist.isError ? "-" : "..." },
    {
      label: "Avg vulnerability",
      value: dist.data ? `${dist.data.average_risk ?? 0}/100` : dist.isError ? "-" : "...",
    },
    { label: "Unique CVEs", value: cves.data ? String(cveList.length) : cves.isError ? "-" : "..." },
    { label: "Critical + high", value: critHigh != null ? String(critHigh) : dist.isError ? "-" : "..." },
    {
      label: "Highest-risk device",
      value: top ? (top.hostname ?? top.ip) : hard.isError ? "-" : hard.data ? "None" : "...",
      hint: top && top.current_score != null ? `score ${top.current_score.toFixed(1)}` : undefined,
    },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {tiles.map((t) => (
        <StatReadout key={t.label} label={t.label} className="!py-3.5">
          <span className="block truncate text-h2">{t.value}</span>
          {t.hint && (
            <span className="mt-1 block font-mono text-[11px] font-normal uppercase tracking-wider text-ink-muted">
              {t.hint}
            </span>
          )}
        </StatReadout>
      ))}
    </div>
  );
}

/* Engine-grounded node hardening (real quantified deltas) */
const ACTION_ICON: Record<string, typeof Lock> = {
  CLOSE_PORT: Lock,
  PATCH: Wrench,
  VLAN_SEGMENT: Network,
  ISOLATE_CONNECTION: Network,
};

function HardeningSection() {
  const q = useQuery({ queryKey: ["report", "hardening"], queryFn: () => api.reportHardening() });
  const nodes = q.data ?? [];
  return (
    <Panel
      title="Node hardening plan"
      icon={ShieldCheck}
      tone="safe"
    >
      <p className="-mt-1 mb-4 max-w-2xl text-micro text-ink-muted">
        Every reduction is <span className="text-ink-secondary font-medium">measured, not estimated</span>: the
        engine is re-run with each change applied and reports the actual drop in risk score.
      </p>
      {q.isLoading && <Skeleton className="h-40" />}
      {q.isError && <ErrorState message="Couldn't load hardening plan." onRetry={() => q.refetch()} />}
      {q.data && nodes.length === 0 && <EmptyState title="No high-risk nodes to harden." />}
      {q.data && nodes.length > 0 && (
        <div className="space-y-4">
          {nodes.map((n) => (
            <HardeningNode key={n.ip} node={n} />
          ))}
        </div>
      )}
    </Panel>
  );
}

function HardeningNode({ node: n }: { node: NodeHardening }) {
  const currentScore = n.current_score ?? 0;
  const projectedScore = n.projected_score ?? 0;
  const beforeHex = RISK_HEX[riskBucket(currentScore)];
  const afterHex = RISK_HEX[riskBucket(projectedScore)];
  const actions = n.actions ?? [];
  return (
    <div className="rounded-md border border-hairline bg-surface-1 shadow-card p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <span className="text-body font-medium text-ink-primary">{n.hostname ?? n.ip}</span>
          <span className="font-mono text-[11px] text-ink-muted">{n.ip}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-small">
          <span className="font-mono font-semibold" style={{ color: beforeHex }}>
            {currentScore.toFixed(1)}
          </span>
          <ArrowRight className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
          <span className="font-mono font-semibold" style={{ color: afterHex }}>
            {projectedScore.toFixed(1)}
          </span>
          <span className="rounded-sm border border-[#a5e3cb] bg-[#e4f8f0] px-1.5 py-0.5 text-[11px] font-medium text-risk-safe whitespace-nowrap">
            ↓ {n.reduction_pct ?? 0}%
          </span>
          <span className="text-[11px] text-ink-muted">
            {n.band_before} → {n.band_after}
          </span>
        </div>
      </div>
      {actions.length > 0 && (
        <ul className="mt-3 space-y-1.5">
          {actions.map((a, i) => {
            const Icon = ACTION_ICON[a.kind] ?? Wrench;
            return (
              <li key={i} className="flex flex-wrap items-center gap-2 text-small text-ink-secondary">
                <Icon className="h-3.5 w-3.5 shrink-0 text-accent-400" aria-hidden="true" />
                <span className="rounded-sm border border-hairline bg-bg-inset shadow-inset px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary whitespace-nowrap">
                  {a.kind}
                </span>
                <span className="flex-1 min-w-[180px]">{a.label}</span>
                <span className="shrink-0 font-mono text-[11px] font-medium text-risk-safe">
                  ~{a.risk_reduction_pct}%
                </span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

/* AI executive summary */
function ExecutiveSummary() {
  const gen = useMutation({ mutationFn: () => api.reportSummary() });
  const s = gen.data;
  const topRisks = s?.top_risks ?? [];
  const priorityActions = s?.priority_actions ?? [];
  return (
    <Panel
      title="Executive threat narrative"
      icon={BrainCircuit}
      meta={
        <Button loading={gen.isPending} onClick={() => gen.mutate()}>
          <FileText className="h-4 w-4" aria-hidden="true" /> {s ? "Regenerate" : "Generate summary"}
        </Button>
      }
    >
      {gen.isPending && (
        <div className="mt-4">
          <LoadingBlock label="Analyzing the whole network..." />
        </div>
      )}
      {gen.isError && !gen.isPending && (
        <div className="mt-4">
          <ErrorState message="Couldn't generate executive threat narrative." onRetry={() => gen.mutate()} />
        </div>
      )}
      {!s && !gen.isPending && !gen.isError && (
        <p className="mt-2 text-small text-ink-secondary">
          Generate a board-ready summary of the network&apos;s systemic risks and priority actions.
        </p>
      )}
      {s && !s.refused && (
        <div className="mt-4 space-y-4">
          <div className="text-body font-semibold text-ink-primary">{s.headline}</div>
          <p className="text-small leading-relaxed text-ink-secondary">{s.narrative}</p>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <ListBlock title="Top systemic risks" icon={ShieldAlert} items={topRisks} />
            <ListBlock title="Priority actions" icon={AlertTriangle} items={priorityActions} />
          </div>
        </div>
      )}
      {s?.refused && (
        <p className="mt-4 text-small text-ink-secondary">{s.reason ?? "Could not summarize."}</p>
      )}
    </Panel>
  );
}

function ListBlock({
  title,
  items,
  icon: Icon,
}: {
  title: string;
  items: string[];
  icon: typeof ShieldAlert;
}) {
  const safeItems = items ?? [];
  return (
    <div className="rounded-md border border-hairline bg-bg-inset shadow-inset p-3.5">
      <div className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-ink-secondary">
        <Icon className="h-3.5 w-3.5" aria-hidden="true" /> {title}
      </div>
      {safeItems.length === 0 ? (
        <p className="text-small text-ink-muted">None reported.</p>
      ) : (
        <ul className="space-y-1.5">
          {safeItems.map((it, i) => (
            <li key={i} className="flex gap-2 text-small text-ink-secondary">
              <span className="text-ink-muted" aria-hidden="true">•</span>
              <span>{it}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/* Risk-band distribution */
function DistributionCard() {
  const q = useQuery({ queryKey: ["report", "dist"], queryFn: () => api.reportDistribution() });
  const bands = q.data?.bands ?? [];
  return (
    <Panel
      title="Risk distribution"
      meta={
        q.data ? (
          <span className="font-mono text-[11px] text-ink-muted">
            avg <span className="text-ink-secondary font-medium">{q.data.average_risk ?? 0}</span>/100 ·{" "}
            {q.data.total_assets ?? 0} assets
          </span>
        ) : undefined
      }
    >
      {q.isLoading && <Skeleton className="mt-1 h-32" />}
      {q.isError && <ErrorState message="Couldn't load distribution." onRetry={() => q.refetch()} />}
      {q.data && bands.length === 0 && <EmptyState title="No risk distribution data yet." />}
      {q.data && bands.length > 0 && (
        <div className="space-y-3">
          {bands.map((b) => (
            <BandBar key={b.band} band={b} />
          ))}
        </div>
      )}
    </Panel>
  );
}

function BandBar({ band }: { band: RiskBand }) {
  const hex = RISK_HEX[BAND_TOKEN[band.band] ?? "safe"];
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-small">
        <span className="flex items-center gap-2 text-ink-secondary">
          <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: hex }} aria-hidden="true" />
          {BAND_LABEL[band.band] ?? band.band}
        </span>
        <span className="font-mono text-ink-secondary">
          {band.count ?? 0} · {band.pct ?? 0}%
        </span>
      </div>
      <div className="h-2 overflow-hidden rounded-full bg-bg-inset shadow-inset border border-hairline">
        <div
          className="h-full rounded-full transition-[width] duration-300 ease-[cubic-bezier(0.23,1,0.32,1)] motion-reduce:transition-none"
          style={{ width: `${band.pct ?? 0}%`, backgroundColor: hex }}
        />
      </div>
    </div>
  );
}

/* High-severity CVE table */
function CveTable() {
  const q = useQuery({ queryKey: ["report", "cves"], queryFn: () => api.reportCves() });
  const rows = q.data ?? [];
  return (
    <Panel title="High-severity CVEs detected" icon={ShieldAlert} tone="critical">
      {q.isLoading && <Skeleton className="h-40" />}
      {q.isError && <ErrorState message="Couldn't load CVEs." onRetry={() => q.refetch()} />}
      {q.data && rows.length === 0 && <EmptyState title="No open findings." />}
      {q.data && rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-small">
            <thead>
              <tr className="border-b border-hairline text-left text-[11px] uppercase tracking-wider text-ink-muted">
                <th className="py-2 pr-3 font-medium">CVE</th>
                <th className="py-2 pr-3 font-medium">CVSS</th>
                <th className="py-2 pr-3 font-medium">Title</th>
                <th className="py-2 pr-3 font-medium">Affected hosts</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <CveRowView key={(r.cve_id ?? "") + r.title} row={r} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

function CveRowView({ row }: { row: CveRow }) {
  const affected = row.affected ?? [];
  return (
    <tr className="border-b border-hairline/70 align-top">
      <td className="py-2.5 pr-3 font-mono text-ink-secondary whitespace-nowrap shrink-0">{row.cve_id ?? "N/A"}</td>
      <td className="py-2.5 pr-3 whitespace-nowrap">
        <SeverityBadge severity={row.severity} score={row.cvss} />
      </td>
      <td className="py-2.5 pr-3 text-ink-primary">{row.title}</td>
      <td className="py-2.5 pr-3 text-ink-secondary">
        <span className="font-mono text-ink-muted">×{row.affected_count ?? affected.length}</span>{" "}
        {affected.map((h) => h.hostname ?? h.ip).join(", ")}
      </td>
    </tr>
  );
}

/* KMeans security segments */
function MlSegments() {
  const q = useQuery({ queryKey: ["report", "ml"], queryFn: () => api.reportMl() });
  const segments = q.data?.segments ?? [];
  return (
    <Panel title="Security segments" icon={Boxes}>
      {q.isLoading && <Skeleton className="h-32" />}
      {q.isError && <ErrorState message="Couldn't load ML analysis." onRetry={() => q.refetch()} />}
      {q.data && !q.data.available && (
        <p className="text-small text-ink-muted">{q.data.algorithm_note}</p>
      )}
      {q.data?.available && segments.length === 0 && (
        <EmptyState title="No security segments computed." />
      )}
      {q.data?.available && segments.length > 0 && (
        <div className="space-y-2.5">
          {segments.map((s) => (
            <SegmentRow key={s.segment} seg={s} />
          ))}
        </div>
      )}
    </Panel>
  );
}

function SegmentRow({ seg }: { seg: SecuritySegment }) {
  const st = SEG_STYLE[seg.label] ?? SEG_STYLE.LOW;
  const members = seg.members ?? [];
  return (
    <div className="rounded-md border border-hairline bg-bg-inset shadow-inset p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="flex items-center gap-2 text-small text-ink-primary">
          <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: st.dot }} aria-hidden="true" />
          Segment {seg.segment}
          <span className={`rounded-sm border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${st.badge}`}>
            {seg.label}
          </span>
        </span>
        <span className="font-mono text-small text-ink-secondary">risk {seg.risk_pct ?? 0}%</span>
      </div>
      <div className="mt-1.5 text-[11px] text-ink-muted">{members.join(", ")}</div>
    </div>
  );
}

/* IsolationForest anomalies */
function MlAnomalies() {
  const q = useQuery({ queryKey: ["report", "ml"], queryFn: () => api.reportMl() });
  const anomalies = q.data?.anomalies ?? [];
  return (
    <Panel title="Anomalous nodes" icon={BrainCircuit} tone="critical">
      <p className="-mt-1 mb-3 text-micro text-ink-muted">
        Outlier assets vs the fleet&apos;s risk / exposure profile.
      </p>
      {q.isLoading && <Skeleton className="h-32" />}
      {q.isError && <ErrorState message="Couldn't load anomaly analysis." onRetry={() => q.refetch()} />}
      {q.data && !q.data.available && (
        <p className="text-small text-ink-muted">{q.data.algorithm_note}</p>
      )}
      {q.data?.available && anomalies.length === 0 && (
        <EmptyState title="No anomalous nodes detected." />
      )}
      {q.data?.available && anomalies.length > 0 && (
        <div className="space-y-2">
          {anomalies.map((a) => (
            <div
              key={a.ip}
              className="flex items-center justify-between gap-3 rounded-md border border-hairline bg-surface-1 shadow-card px-3 py-2.5"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <AlertTriangle className="h-4 w-4 shrink-0 text-risk-high" aria-hidden="true" />
                <div className="min-w-0">
                  <div className="text-small text-ink-primary">
                    {a.hostname ?? a.ip}{" "}
                    <span className="font-mono text-[11px] text-ink-muted">{a.ip}</span>
                  </div>
                  <div className="text-[11px] text-ink-secondary">{a.reason}</div>
                </div>
              </div>
              <div className="shrink-0 text-right">
                <div className="font-mono text-small font-semibold text-risk-high">
                  {(a.anomaly_score ?? 0).toFixed(3)}
                </div>
                <div className="text-[11px] uppercase tracking-wider text-ink-muted">
                  anomaly
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  );
}
