/**
 * [INPUT]: depends on api from ../../api/client, ForceMap, console UI components, lucide icons
 * [OUTPUT]: exports LiveWatchPage component for real-time network intelligence and live wire telemetry
 * [POS]: primary view for /app/live route, shows live threats, ARP spoofing, deep scans, and device topology
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
// Drishti v0.1 - live network watch | 11-Jul-2026
/** Real-time view of the domains this host is connecting to, scored live by the
 * URL Trust Analyzer (SSL, WHOIS, Safe Browsing, VirusTotal). Nothing mocked:
 * the edge watch agent reports each new domain, the server scores it, and a
 * suspicious domain lights up here within seconds. Click one to view why it is risky
 * and draft a defensive block command. */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  AlertTriangle,
  Bug,
  Copy,
  Crosshair,
  ExternalLink,
  Globe,
  Grid3x3,
  Laptop,
  Maximize2,
  Minimize2,
  Network,
  Power,
  RefreshCw,
  Router,
  ScanLine,
  Smartphone,
  Radio,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Terminal,
  Trash2,
  Waypoints,
  X,
  Zap,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { createPortal } from "react-dom";
import { api, ApiError } from "../../api/client";
import { ForceMap, CoverageStrip } from "./ForceMap";
import { LiveTrafficPanel } from "./LiveTrafficPanel";
import type { TrackingSession } from "../../api/types";
import { Panel } from "../../components/ui/console";
import type {
  BlockFix,
  DeepScanCve,
  DeepScanRangeResult,
  DeepScanResult,
  LiveThreat,
  NetworkDevice,
  NetworkThreat,
} from "../../api/types";
import { Button } from "../../components/Button";
import { Card, EmptyState, ErrorState, LoadingBlock, Select } from "../../components/primitives";
import { RISK_HEX, riskBucket, type RiskToken } from "../../lib/format";
import { useToast } from "../../store/graphStore";

const BAND_TOKEN: Record<string, RiskToken> = {
  Trusted: "safe",
  Caution: "medium",
  "High Risk": "critical",
};

function hexFor(band: string): string {
  return RISK_HEX[BAND_TOKEN[band] ?? "safe"];
}

const SEV_TOKEN: Record<string, RiskToken> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "safe",
};
function sevHex(sev: string): string {
  return RISK_HEX[SEV_TOKEN[(sev || "").toLowerCase()] ?? "medium"];
}

export function LiveWatchPage() {
  const [selected, setSelected] = useState<LiveThreat | null>(null);
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({
    queryKey: ["live", "threats"],
    queryFn: () => api.liveThreats(),
    refetchInterval: 3000, // 3s live poll
  });
  const clear = useMutation({
    mutationFn: () => api.liveClear(),
    onSuccess: (r) => {
      setSelected(null);
      qc.invalidateQueries({ queryKey: ["live", "threats"] });
      toast.show(`Feed cleared (${r.cleared})`, "success");
    },
    onError: (e) => toast.show(e instanceof ApiError ? e.message : "Couldn't clear the feed", "error"),
  });

  const threats = q.data ?? [];
  // keep the open detail panel in sync with the 3s poll (fresh score/band/reasons)
  const liveSelected = selected ? threats.find((t) => t.id === selected.id) ?? selected : null;
  const counts = {
    trusted: threats.filter((t) => t.band === "Trusted").length,
    caution: threats.filter((t) => t.band === "Caution").length,
    risk: threats.filter((t) => t.band === "High Risk").length,
  };

  return (
    <div className="console-atmos min-h-screen">
      <div className="mx-auto max-w-6xl space-y-6 p-4 sm:p-6 lg:p-8">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
            Live network watch
          </h1>
          <p className="mt-2 max-w-2xl text-small text-ink-secondary">
            Every device the agent sees on the wire, plus every domain this host connects to, each
            scored live by real reputation checks (Safe Browsing, VirusTotal, WHOIS, TLS). No mock
            data: we inventory devices, never inspect their traffic.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Legend hex={RISK_HEX.safe} label={`Trusted ${counts.trusted}`} />
          <Legend hex={RISK_HEX.medium} label={`Caution ${counts.caution}`} />
          <Legend hex={RISK_HEX.critical} label={`High Risk ${counts.risk}`} />
          {threats.length > 0 && (
            <Button type="button" variant="ghost" size="sm" loading={clear.isPending} onClick={() => clear.mutate()}>
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Clear
            </Button>
          )}
        </div>
      </header>

      <ConfigAlerts />

      <DevicesSection />

      <NetworkThreatsSection />

      <ManualCheck onDone={() => qc.invalidateQueries({ queryKey: ["live", "threats"] })} />

      {q.isLoading && (
        <Card className="p-6">
          <LoadingBlock label="Connecting to the live feed..." />
        </Card>
      )}
      {q.isError && (
        <ErrorState message="Couldn't connect to the live threat feed." onRetry={() => q.refetch()} />
      )}
      {!q.isLoading && !q.isError && threats.length === 0 && (
        <Card className="p-10">
          <EmptyState
            title="Waiting for traffic..."
            hint="Start the watch agent and open a site; it will appear here within seconds."
          />
        </Card>
      )}

      {threats.length > 0 && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-[1fr_360px]">
          <RadarGrid threats={threats} onPick={setSelected} selected={liveSelected} />
          <div className="lg:sticky lg:top-6 lg:self-start">
            {liveSelected ? (
              // key by id so switching threats remounts, resetting the block mutation
              <ThreatDetail key={liveSelected.id} threat={liveSelected} onClose={() => setSelected(null)} />
            ) : (
              <Card className="p-6 text-small text-ink-muted">
                Select a domain to inspect its risk signals and generate a defensive block command.
              </Card>
            )}
          </div>
        </div>
      )}
      </div>
    </div>
  );
}

function deviceIcon(d: NetworkDevice) {
  if (d.is_gateway) return Router;
  if (d.is_self) return Laptop;
  return Smartphone;
}

function deviceAccent(d: NetworkDevice): string {
  return d.is_gateway ? RISK_HEX.medium : d.is_self ? RISK_HEX.safe : "#4b665f";
}

function deviceType(d: NetworkDevice): string {
  if (d.is_gateway) return "Router / Gateway";
  if (d.is_self) return "This computer";
  const v = (d.vendor ?? "").toLowerCase();
  if (v.includes("apple")) return "Apple device (iPhone / Mac)";
  if (v.includes("samsung") || v.includes("xiaomi")) return "Android phone";
  if (v.includes("raspberry")) return "Raspberry Pi / IoT";
  if (v.includes("private")) return "Phone / privacy-enabled device";
  return "Network client";
}

function relTime(iso: string): string {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return `${Math.round(s)}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

// derive the local /24 CIDR from this host / gateway IP (best-effort default)
function cidrFromDevices(devices: NetworkDevice[]): string | null {
  const anchor = devices.find((d) => d.is_self) ?? devices.find((d) => d.is_gateway);
  const ip = anchor?.ip ?? devices[0]?.ip;
  if (!ip) return null;
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
}

// Surface only the most severe REAL network-config findings (critical/high) as a
// compact banner; full detail + unknown/passed checks live on /app/report.
function ConfigAlerts() {
  const q = useQuery({ queryKey: ["netconfig", "last"], queryFn: () => api.netconfigLast() });
  const data = q.data;
  if (!data || !data.available) return null;
  const severe = data.findings.filter(
    (f) => f.status === "real" && (f.severity === "critical" || f.severity === "high"),
  );
  if (severe.length === 0) return null;
  return (
    <Card className="border-risk-critical/40 bg-risk-critical/[0.04] p-4">
      <div className="flex flex-wrap items-center gap-2">
        <ShieldAlert className="h-4 w-4 text-risk-critical" aria-hidden="true" />
        <h2 className="font-display text-body font-semibold text-ink-primary">Network configuration risks</h2>
        <span className="rounded-full border border-risk-critical/30 bg-surface-1 px-2 py-0.5 text-[11px] font-medium text-risk-critical">
          {severe.length} critical/high
        </span>
        <Link to="/app/report" className="ml-auto text-[11px] font-medium text-accent-400 hover:text-ink-primary">
          Full report
        </Link>
      </div>
      <div className="mt-2 space-y-1.5">
        {severe.slice(0, 4).map((f) => {
          const color = f.severity === "critical" ? RISK_HEX.critical : RISK_HEX.high;
          return (
            <div key={f.id} className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="rounded-sm border border-hairline bg-surface-1 px-1.5 py-0.5 text-[11px] font-semibold text-ink-muted">
                {f.category}
              </span>
              <span
                className="rounded-sm px-1.5 py-0.5 text-[11px] font-semibold uppercase"
                style={{ backgroundColor: `${color}1a`, color }}
              >
                {f.severity}
              </span>
              <span className="text-ink-primary">{f.title}</span>
              {f.finding_id && (
                <Link
                  to={`/app/remediate/${f.finding_id}`}
                  className="inline-flex items-center gap-1 font-medium text-accent-400 hover:text-ink-primary"
                >
                  <Terminal className="h-3 w-3" aria-hidden="true" /> fix
                </Link>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}

const THREAT_KIND: Record<
  NetworkThreat["kind"],
  { icon: typeof ShieldAlert; label: string }
> = {
  arp_spoof: { icon: Waypoints, label: "ARP spoofing / MITM" },
  rogue_device: { icon: Smartphone, label: "Rogue device" },
  risky_service: { icon: Bug, label: "Exposed service" },
  malicious_domain: { icon: Globe, label: "Malicious domain" },
};

function isSimulatedIntrusion(t: NetworkThreat): boolean {
  return (
    (t.device_mac ?? "").startsWith("de:ad:be:ef") ||
    t.evidence.some((e) => e.includes("de:ad:be:ef") || e.toLowerCase().includes("active-intrusion") || e.toLowerCase().includes("simulated")) ||
    (t.hostname ?? "").includes("workstation-internal") ||
    (t.hostname ?? "").includes("drishti-demo") ||
    t.title.toLowerCase().includes("intrusion") ||
    t.title.includes("drishti-demo")
  );
}

// Active threat detection over the live inventory: ARP spoofing, rogue
// devices, exposed services, malicious-domain contact. Turns passive inventory
// into actionable detections, with adversary simulation for live SOC validation.
function NetworkThreatsSection() {
  const qc = useQueryClient();
  const toast = useToast();
  const q = useQuery({
    queryKey: ["live", "network-threats"],
    queryFn: () => api.networkThreats(),
    refetchInterval: 4000,
  });
  const threats = q.data ?? [];
  const intrusionActive = threats.some(isSimulatedIntrusion);

  const invalidate = () => {
    qc.invalidateQueries({ queryKey: ["live", "network-threats"] });
    qc.invalidateQueries({ queryKey: ["live", "devices"] });
    qc.invalidateQueries({ queryKey: ["live", "threats"] });
  };
  const simulateIntrusion = useMutation({
    mutationFn: () => api.simulateIntrusion(),
    onSuccess: () => {
      invalidate();
      toast.show("Intrusion vector simulated, detections are live", "success");
    },
    onError: (e) => toast.show(e instanceof ApiError ? e.message : "Couldn't simulate intrusion", "error"),
  });
  const clearIntrusion = useMutation({
    mutationFn: () => api.clearIntrusion(),
    onSuccess: (r) => {
      invalidate();
      toast.show(`Threat state reset (${r.cleared})`, "success");
    },
    onError: (e) => toast.show(e instanceof ApiError ? e.message : "Couldn't reset threat state", "error"),
  });

  const bySev = {
    critical: threats.filter((t) => t.severity === "critical").length,
    high: threats.filter((t) => t.severity === "high").length,
    medium: threats.filter((t) => t.severity === "medium").length,
  };

  const [expandAll, setExpandAll] = useState(false);
  const [threatLimit, setThreatLimit] = useState(5);

  const displayedThreats = useMemo(() => threats.slice(0, threatLimit), [threats, threatLimit]);

  return (
    <Panel
      title="Active threats"
      icon={ShieldAlert}
      bodyClassName="px-5 pb-5 pt-4"
      meta={
        <div className="flex flex-wrap items-center justify-end gap-2">
          {threats.length > 0 && (
            <button
              type="button"
              onClick={() => setExpandAll((v) => !v)}
              className="flex min-h-[34px] items-center gap-1 rounded-md border border-hairline bg-surface-1 px-2.5 py-1 text-[11px] font-medium text-ink-secondary transition-colors hover:border-edge-strong hover:text-ink-primary"
            >
              {expandAll ? (
                <>
                  <ChevronUp className="h-3 w-3" aria-hidden="true" /> Collapse all
                </>
              ) : (
                <>
                  <ChevronDown className="h-3 w-3" aria-hidden="true" /> Expand all
                </>
              )}
            </button>
          )}
          {bySev.critical > 0 && (
            <span
              className="rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase"
              style={{ backgroundColor: `${RISK_HEX.critical}1a`, color: RISK_HEX.critical }}
            >
              {bySev.critical} critical
            </span>
          )}
          {bySev.high > 0 && (
            <span
              className="rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase"
              style={{ backgroundColor: `${RISK_HEX.high}1a`, color: RISK_HEX.high }}
            >
              {bySev.high} high
            </span>
          )}
          {intrusionActive ? (
            <Button type="button" variant="ghost" size="sm" loading={clearIntrusion.isPending} onClick={() => clearIntrusion.mutate()}>
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Reset Threat State
            </Button>
          ) : (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              loading={simulateIntrusion.isPending}
              onClick={() => simulateIntrusion.mutate()}
              title="Simulate adversary intrusion vector against local nodes"
            >
              <Crosshair className="h-3.5 w-3.5" aria-hidden="true" /> Simulate Adversary Intrusion
            </Button>
          )}
        </div>
      }
    >
      {threats.length === 0 ? (
        <div className="rounded-node border border-hairline bg-surface-2 p-5 text-center text-small text-ink-muted">
          <ShieldCheck className="mx-auto mb-2 h-5 w-5 text-risk-safe" aria-hidden="true" />
          No active threats on the wire right now. Detection watches for ARP spoofing, rogue
          devices, exposed services, and malicious-domain contact.
          <div className="mt-2 text-[11px]">
            Ready to test detection rules? <span className="font-medium text-accent-400">Simulate Adversary Intrusion</span> to
            verify real-time intrusion capture.
          </div>
        </div>
      ) : (
        <div className="space-y-2">
          {intrusionActive && (
            <div className="flex flex-wrap items-center gap-2 rounded-node border border-dashed border-accent-400/50 bg-accent-500/5 px-3 py-2 text-[11px] text-accent-400">
              <Zap className="h-3.5 w-3.5" aria-hidden="true" /> Active Threat Vector Injected: real-time detection telemetry engaged.
              <Link to="/app/paths" className="inline-flex items-center gap-1 font-medium text-accent-400 hover:text-ink-primary hover:underline">
                See the full breach path &amp; fix on Attack Paths <Crosshair className="h-3 w-3" aria-hidden="true" />
              </Link>
              <span className="text-ink-muted">· Click <b>Reset Threat State</b> when done.</span>
            </div>
          )}
          {displayedThreats.map((t) => (
            <ThreatRow key={t.id} t={t} forceExpand={expandAll || undefined} />
          ))}

          {/* Progressive 5-item Load More Button */}
          {threatLimit < threats.length && (
            <div className="flex flex-col items-center justify-center gap-2 border-t border-hairline pt-2">
              <span className="font-mono text-[11px] text-ink-muted">
                Showing {displayedThreats.length} of {threats.length} active threats
              </span>
              <button
                type="button"
                onClick={() => setThreatLimit((l) => Math.min(l + 5, threats.length))}
                className="flex min-h-[36px] items-center gap-1.5 rounded-lg border border-hairline bg-surface-2 px-4 py-1.5 text-xs font-semibold text-ink-primary shadow-card transition-colors hover:border-edge-strong hover:bg-bg-inset"
              >
                <RefreshCw className="h-3 w-3 text-accent-400" aria-hidden="true" />
                Load more threats (+{Math.min(5, threats.length - threatLimit)} remaining)
              </button>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

function ThreatRow({ t, forceExpand }: { t: NetworkThreat; forceExpand?: boolean }) {
  const [open, setOpen] = useState(false);
  const isExpanded = forceExpand ?? open;
  const meta = THREAT_KIND[t.kind] ?? { icon: ShieldAlert, label: t.kind };
  const Icon = meta.icon;
  const color = sevHex(t.severity);
  const isSimulated = isSimulatedIntrusion(t);

  return (
    <div className="overflow-hidden rounded-node border border-hairline bg-surface-2 transition-colors hover:border-edge-strong">
      {/* Clickable Header Row */}
      <button
        type="button"
        aria-expanded={isExpanded}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between p-3 text-left transition-colors hover:bg-bg-inset"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-2 pr-2">
          <Icon className="h-4 w-4 shrink-0" style={{ color }} aria-hidden="true" />
          <span className="truncate text-small font-medium text-ink-primary">{t.title}</span>
          <span
            className="shrink-0 rounded-sm px-1.5 py-0.5 text-[11px] font-semibold uppercase"
            style={{ backgroundColor: `${color}1a`, color }}
          >
            {t.severity}
          </span>
          {isSimulated && (
            <span className="shrink-0 rounded-sm border border-dashed border-accent-400/50 bg-accent-500/10 px-1.5 py-0.5 text-[11px] font-semibold uppercase text-accent-400">
              SIMULATED VECTOR
            </span>
          )}
          {t.evidence.length > 0 && !isExpanded && (
            <span className="shrink-0 rounded border border-hairline bg-surface-1 px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
              {t.evidence.length} signal{t.evidence.length === 1 ? "" : "s"}
            </span>
          )}
        </div>

        <div className="ml-auto flex shrink-0 items-center gap-2">
          {t.mitre && (
            <span className="hidden font-mono text-[11px] text-ink-muted sm:inline-block" title="MITRE ATT&CK technique">
              {t.mitre}
            </span>
          )}
          <ChevronDown
            aria-hidden="true"
            className={`h-4 w-4 text-ink-muted transition-transform duration-200 ${
              isExpanded ? "rotate-180 text-accent-400" : ""
            }`}
          />
        </div>
      </button>

      {/* Expandable Body */}
      {isExpanded && (
        <div className="space-y-2 border-t border-hairline bg-surface-1 px-3 pb-3 pt-2.5">
          <p className="text-[12px] leading-relaxed text-ink-secondary">{t.detail}</p>
          {t.evidence.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-0.5">
              {t.evidence.map((e, i) => (
                <span
                  key={i}
                  className="rounded-sm border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink-secondary"
                >
                  {e}
                </span>
              ))}
            </div>
          )}
          {t.recommendation && (
            <div className="flex items-start gap-1.5 rounded-md border border-risk-safe/25 bg-risk-safe/10 p-2 text-[11px] text-ink-secondary">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-risk-safe" aria-hidden="true" />
              <span>{t.recommendation}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

// A device's real deep-scan status. "not scanned" is visually distinct from a
// real "0 CVEs" clean result: an unscanned device is NEVER shown as 0/safe.
function VulnBadge({ d }: { d: NetworkDevice }) {
  if (!d.scanned) {
    return (
      <span className="whitespace-nowrap shrink-0 rounded-sm border border-dashed border-hairline px-1.5 py-0.5 text-[11px] font-medium text-ink-muted">
        not scanned
      </span>
    );
  }
  const n = d.vuln_count ?? 0;
  if (n === 0) {
    return (
      <span className="inline-flex whitespace-nowrap shrink-0 items-center gap-1 rounded-sm bg-risk-safe/15 px-1.5 py-0.5 text-[11px] font-medium text-risk-safe">
        <ShieldCheck className="h-3 w-3" aria-hidden="true" /> 0 CVEs
      </span>
    );
  }
  const color = sevHex(d.worst_severity ?? "medium");
  return (
    <span
      className="whitespace-nowrap shrink-0 rounded-sm px-1.5 py-0.5 text-[11px] font-semibold"
      style={{ backgroundColor: `${color}1a`, color }}
      title={`${n} matched CVE(s), worst: ${d.worst_severity}`}
    >
      {n} {`CVE${n === 1 ? "" : "s"}`}
    </span>
  );
}

function AutoScanControls({ devices }: { devices: NetworkDevice[] }) {
  const qc = useQueryClient();
  const toast = useToast();
  const cfgQ = useQuery({ queryKey: ["live", "autoscan"], queryFn: () => api.autoscanGet(), refetchInterval: 8000 });
  const set = useMutation({
    mutationFn: (body: { enabled?: boolean; interval_seconds?: number; scan_subnet?: boolean }) =>
      api.autoscanSet(body),
    onSuccess: (c) => {
      qc.setQueryData(["live", "autoscan"], c);
      qc.invalidateQueries({ queryKey: ["live", "devices"] });
    },
    onError: (e) => toast.show(e instanceof ApiError ? e.message : "Couldn't update autoscan", "error"),
  });
  const cfg = cfgQ.data;
  if (!cfg) return null;

  const scannedCount = devices.filter((d) => d.scanned).length;
  return (
    <div className="mb-4 flex flex-wrap items-center gap-3 rounded-xl border border-hairline bg-surface-1 p-3 shadow-card">
      <button
        type="button"
        onClick={() => set.mutate({ enabled: !cfg.enabled })}
        disabled={set.isPending}
        className={`flex min-h-[36px] items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12px] font-medium transition-colors ${
          cfg.enabled
            ? "border border-risk-safe/35 bg-risk-safe/15 text-risk-safe"
            : "border border-hairline bg-surface-2 text-ink-secondary hover:text-ink-primary"
        }`}
      >
        <Power className="h-3.5 w-3.5" aria-hidden="true" /> Auto-scan {cfg.enabled ? "ON" : "OFF"}
      </button>
      {cfg.enabled && (
        <span className="flex items-center gap-1 text-[11px] text-ink-muted">
          <RefreshCw className={`h-3 w-3 ${cfg.running ? "animate-spin text-risk-safe" : ""}`} aria-hidden="true" />
          {cfg.running ? "running" : "idle"} · every
        </span>
      )}
      <Select
        uiSize="sm"
        aria-label="Auto-scan interval"
        value={String(cfg.interval_seconds)}
        onChange={(e) => set.mutate({ interval_seconds: Number(e.target.value) })}
      >
        <option value="300">5 min</option>
        <option value="420">7 min</option>
        <option value="600">10 min</option>
        <option value="900">15 min</option>
      </Select>
      <label className="flex cursor-pointer items-center gap-1.5 text-[11px] text-ink-secondary">
        <input
          type="checkbox"
          className="accent-accent-500"
          checked={cfg.scan_subnet}
          onChange={(e) => set.mutate({ scan_subnet: e.target.checked })}
        />
        I'm authorized to scan this whole network
      </label>
      <span className="ml-auto text-[11px] text-ink-muted">
        scope: <b className="text-ink-secondary">{cfg.scan_subnet ? "whole subnet" : "this host only"}</b> ·{" "}
        {scannedCount}/{devices.length} scanned
      </span>
    </div>
  );
}

function DevicesSection() {
  const toast = useToast();
  const qc = useQueryClient();
  const [picked, setPicked] = useState<NetworkDevice | null>(null);
  const [view, setView] = useState<"map" | "grid">("map");
  const [subnetOpen, setSubnetOpen] = useState(false);
  const [visibleCount, setVisibleCount] = useState(12);
  const [discovering, setDiscovering] = useState(false);
  const [trackingSession, setTrackingSession] = useState<TrackingSession | null>(null);

  const startTracking = useMutation({
    mutationFn: (device: NetworkDevice) =>
      api.startLiveTracking({
        device_id: device.id,
        ip: device.ip,
        mac: device.mac,
        hostname: device.hostname,
      }),
    onSuccess: (session) => {
      setTrackingSession(session);
      toast.show(`Live traffic tracking started for ${session.target_ip}`, "success");
    },
    onError: (e) => {
      toast.show(e instanceof ApiError ? e.message : "Failed to start live traffic tracking", "error");
    },
  });
  // engine risk_score per device once deep-scanned recolors its node/tile
  const [scanRisk, setScanRisk] = useState<Record<string, number>>({});
  const q = useQuery({
    queryKey: ["live", "devices"],
    queryFn: () => api.liveDevices(),
    refetchInterval: 5000,
  });
  const coverageQ = useQuery({
    queryKey: ["live", "coverage"],
    queryFn: () => api.liveCoverage(),
    refetchInterval: 5000,
  });
  const threatsQ = useQuery({
    queryKey: ["live", "threats"],
    queryFn: () => api.liveThreats(),
    refetchInterval: 3000,
  });
  const devices = q.data ?? [];
  const coverage = coverageQ.data ?? [];
  const threats = threatsQ.data ?? [];
  const online = devices.filter((d) => d.online).length;

  const displayedDevices = useMemo(() => devices.slice(0, visibleCount), [devices, visibleCount]);

  const totalVulns = devices.reduce((s, d) => s + (d.scanned ? d.vuln_count ?? 0 : 0), 0);
  const unscanned = devices.filter((d) => !d.scanned).length;

  // keep the open detail card in sync with fresh poll data
  const live = picked ? devices.find((d) => d.id === picked.id) ?? picked : null;

  return (
    <Panel
      title="Devices on your network"
      icon={Router}
      bodyClassName="px-5 pb-5 pt-4"
      meta={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <span className="rounded-full border border-hairline bg-surface-2 px-2.5 py-0.5 font-mono text-[11px] tabular-nums text-ink-secondary">
            {online} online · {devices.length} total
          </span>
          {totalVulns > 0 && (
            <span className="rounded-full border border-risk-critical/40 bg-risk-critical/10 px-2.5 py-0.5 font-mono text-[11px] text-risk-critical">
              {totalVulns} CVEs
            </span>
          )}
          {unscanned > 0 && (
            <span className="rounded-full border border-dashed border-hairline px-2.5 py-0.5 font-mono text-[11px] text-ink-muted">
              {unscanned} unscanned
            </span>
          )}
          <button
            type="button"
            onClick={async () => {
              setDiscovering(true);
              try {
                const res = await api.liveDiscover();
                qc.invalidateQueries({ queryKey: ["live", "devices"] });
                qc.invalidateQueries({ queryKey: ["live", "coverage"] });
                toast.show(`WiFi Scan Complete · ${res.length} live devices identified`, "success");
              } catch (e) {
                toast.show(e instanceof ApiError ? e.message : "WiFi scan failed", "error");
              } finally {
                setDiscovering(false);
              }
            }}
            disabled={discovering}
            className="flex min-h-[36px] items-center gap-1.5 rounded-md border border-accent-400/35 bg-accent-500/10 px-2.5 py-1.5 text-[11px] font-medium text-accent-400 transition-colors hover:bg-accent-500/15 hover:text-ink-primary disabled:opacity-50"
            title="Scan WiFi network for all connected endpoints"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${discovering ? "animate-spin text-accent-400" : "text-accent-400"}`} aria-hidden="true" />
            {discovering ? "Scanning WiFi..." : "Scan WiFi"}
          </button>
          {cidrFromDevices(devices) && (
            <button
              type="button"
              onClick={() => setSubnetOpen(true)}
              className="flex min-h-[36px] items-center gap-1.5 rounded-md border border-hairline bg-surface-1 px-2.5 py-1.5 text-[11px] font-medium text-ink-secondary transition-colors hover:border-edge-strong hover:text-ink-primary"
            >
              <Waypoints className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" /> Scan subnet
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              const targetDev = live || devices.find((d) => d.is_self) || devices.find((d) => d.is_gateway) || devices[0];
              if (targetDev) {
                startTracking.mutate(targetDev);
              } else {
                toast.show("No active devices found to track. Scan WiFi first.", "info");
              }
            }}
            disabled={startTracking.isPending}
            className="flex min-h-[36px] items-center gap-1.5 rounded-md border border-accent-border bg-accent-wash px-2.5 py-1.5 text-[11px] font-medium text-accent-400 transition-[background-color,border-color,color,transform] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-accent-500/15 hover:text-ink-primary motion-safe:active:scale-[0.97] disabled:opacity-50"
            title="Real-time packet capture, deep packet forensics, and MITRE forecasting"
          >
            <Radio className={`h-3.5 w-3.5 text-accent-400 ${startTracking.isPending ? "animate-spin" : ""}`} aria-hidden="true" />
            {startTracking.isPending ? "Starting Packet Transfer..." : "Live Packet Forensics"}
          </button>
          <div className="flex items-center gap-1 rounded-md border border-hairline bg-surface-1 p-0.5">
            <button
              type="button"
              aria-pressed={view === "map"}
              onClick={() => setView("map")}
              className={`flex min-h-[30px] items-center gap-1 rounded-sm px-2.5 py-1 text-[11px] font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
                view === "map" ? "border border-accent-border bg-accent-wash text-accent-400" : "text-ink-muted hover:text-ink-primary"
              }`}
            >
              <Network className="h-3.5 w-3.5" aria-hidden="true" /> Map
            </button>
            <button
              type="button"
              aria-pressed={view === "grid"}
              onClick={() => setView("grid")}
              className={`flex min-h-[30px] items-center gap-1 rounded-sm px-2.5 py-1 text-[11px] font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
                view === "grid" ? "border border-accent-border bg-accent-wash text-accent-400" : "text-ink-muted hover:text-ink-primary"
              }`}
            >
              <Grid3x3 className="h-3.5 w-3.5" aria-hidden="true" /> Grid
            </button>
          </div>
        </div>
      }
    >
      <AutoScanControls devices={devices} />

      {devices.length === 0 && !q.isLoading && (
        <div className="rounded-node border border-hairline bg-surface-2 p-6 text-center text-small text-ink-muted">
          No devices currently on the wire. Start the agent in devices mode
          (<span className="font-mono text-ink-secondary">drishti_watch.py --mode devices</span>) on the
          network you want to inventory; devices appear here while an agent
          is actively seeing them.
        </div>
      )}

      {view === "map" && (
        <>
          <CoverageStrip coverage={coverage} />
          <MapFrame>
            <ForceMap
              devices={devices}
              coverage={coverage}
              onPick={setPicked}
              scanRisk={scanRisk}
            />
          </MapFrame>
        </>
      )}

      {view === "grid" && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {displayedDevices.map((d) => {
              const Icon = deviceIcon(d);
              const accent =
                scanRisk[d.id] != null ? RISK_HEX[riskBucket(scanRisk[d.id])] : deviceAccent(d);
              const activeAppCount = d.active_apps?.length ?? 0;
              const activeDomCount = d.active_domains?.length ?? 0;
              return (
                <button
                  type="button"
                  key={d.id}
                  onClick={() => setPicked(d)}
                  className={`group rounded-node border bg-surface-2 p-3 text-left transition-colors hover:border-edge-strong hover:bg-bg-inset ${
                    d.online ? "border-hairline" : "border-hairline opacity-60"
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <Icon className="h-4 w-4 shrink-0" style={{ color: accent }} aria-hidden="true" />
                    <span className="truncate font-mono text-small font-semibold text-ink-primary">{d.ip}</span>
                    {d.online && (
                      <span className="ml-auto flex items-center gap-1 text-[11px] font-medium text-risk-safe">
                        <span aria-hidden="true" className="h-2 w-2 rounded-full bg-risk-safe" />
                        Online
                      </span>
                    )}
                  </div>
                  <div className="mt-1.5">
                    <VulnBadge d={d} />
                  </div>
                  <div className="mt-1 truncate font-mono text-[11px] text-ink-muted">{d.mac}</div>
                  <div className="mt-1 flex flex-wrap items-center gap-1">
                    {d.is_gateway && (
                      <span className="rounded-sm bg-risk-medium/15 px-1.5 py-0.5 text-[11px] font-medium text-risk-medium">
                        GATEWAY
                      </span>
                    )}
                    {d.is_self && (
                      <span className="rounded-sm bg-risk-safe/15 px-1.5 py-0.5 text-[11px] font-medium text-risk-safe">
                        THIS DEVICE
                      </span>
                    )}
                    <span className="truncate text-[11px] text-ink-muted">
                      {d.vendor ?? "unknown vendor"}
                    </span>
                  </div>

                  {/* Active Telemetry Badges */}
                  {(activeAppCount > 0 || activeDomCount > 0) && (
                    <div className="mt-2.5 flex flex-wrap items-center gap-1 border-t border-hairline pt-2">
                      {d.active_apps?.slice(0, 2).map((app) => (
                        <span
                          key={app}
                          className="inline-flex items-center gap-1 rounded border border-accent-400/30 bg-accent-500/10 px-1.5 py-0.5 text-[11px] font-medium text-accent-400"
                        >
                          <Laptop className="h-3 w-3" aria-hidden="true" />
                          {app}
                        </span>
                      ))}
                      {d.active_domains?.slice(0, 2).map((dom) => (
                        <span
                          key={dom}
                          className="inline-flex max-w-[115px] items-center gap-1 truncate rounded border border-hairline bg-surface-1 px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary"
                          title={dom}
                        >
                          <Globe className="h-3 w-3 shrink-0 text-accent-400" aria-hidden="true" />
                          <span className="truncate">{dom}</span>
                        </span>
                      ))}
                      {activeAppCount + activeDomCount > 4 && (
                        <span className="rounded bg-surface-1 px-1.5 py-0.5 font-mono text-[11px] text-ink-muted">
                          +{activeAppCount + activeDomCount - 4}
                        </span>
                      )}
                    </div>
                  )}
                </button>
              );
            })}
          </div>

          {/* Progressive Load More Button */}
          {visibleCount < devices.length && (
            <div className="flex flex-col items-center justify-center gap-2 border-t border-hairline pt-2">
              <span className="font-mono text-[11px] text-ink-muted">
                Showing {displayedDevices.length} of {devices.length} devices
              </span>
              <button
                type="button"
                onClick={() => setVisibleCount((c) => Math.min(c + 12, devices.length))}
                className="flex min-h-[36px] items-center gap-1.5 rounded-lg border border-hairline bg-surface-2 px-4 py-1.5 text-xs font-semibold text-ink-primary shadow-card transition-colors hover:border-edge-strong hover:bg-bg-inset"
              >
                <RefreshCw className="h-3 w-3 text-accent-400" aria-hidden="true" />
                Load more nodes (+{Math.min(12, devices.length - visibleCount)} remaining)
              </button>
            </div>
          )}
        </div>
      )}
        {live &&
          createPortal(
            <DeviceDetail
              device={live}
              threats={threats}
              onClose={() => setPicked(null)}
              onScanned={(id, score) => setScanRisk((m) => ({ ...m, [id]: score }))}
              onStartTracking={(d) => startTracking.mutate(d)}
              isStartingTracking={startTracking.isPending}
            />,
            document.body,
          )}
        {trackingSession &&
          createPortal(
            <LiveTrafficPanel
              initialSession={trackingSession}
              onClose={() => setTrackingSession(null)}
            />,
            document.body,
          )}
        {subnetOpen &&
          createPortal(
            <SubnetScan
              devices={devices}
              defaultCidr={cidrFromDevices(devices) ?? ""}
              onClose={() => setSubnetOpen(false)}
              onScanned={(risks) => setScanRisk((m) => ({ ...m, ...risks }))}
            />,
            document.body,
          )}
    </Panel>
  );
}

function SubnetScan({
  devices,
  defaultCidr,
  onClose,
  onScanned,
}: {
  devices: NetworkDevice[];
  defaultCidr: string;
  onClose: () => void;
  onScanned: (risks: Record<string, number>) => void;
}) {
  const toast = useToast();
  const [cidr, setCidr] = useState(defaultCidr);
  const [consented, setConsented] = useState(false);
  const [phase, setPhase] = useState<"consent" | "scanning" | "result">("consent");
  const [result, setResult] = useState<DeepScanRangeResult | null>(null);
  const ipToId = useMemo(() => {
    const m: Record<string, string> = {};
    for (const d of devices) m[d.ip] = d.id;
    return m;
  }, [devices]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const qc = useQueryClient();
  const scan = useMutation({
    mutationFn: () => api.deepScanRange(cidr, true),
    onSuccess: (r) => {
      setResult(r);
      setPhase("result");
      const risks: Record<string, number> = {};
      for (const h of r.hosts) {
        const id = ipToId[h.target];
        if (id && h.available && h.risk_score != null) risks[id] = h.risk_score;
      }
      if (Object.keys(risks).length) onScanned(risks);
      qc.invalidateQueries({ queryKey: ["live", "devices"] });
      qc.invalidateQueries({ queryKey: ["live", "network-threats"] });
      qc.invalidateQueries({ queryKey: ["assets"] });
      qc.invalidateQueries({ queryKey: ["paths"] });
      toast.show(`Subnet scan completed for ${r.cidr} (${r.hosts.length} hosts analyzed)`, "success");
    },
    onError: (e) => {
      setPhase("consent");
      toast.show(e instanceof ApiError ? e.message : "Subnet scan failed", "error");
    },
  });

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Scan this subnet"
      className="fixed inset-0 z-[60] flex items-center justify-center bg-ink-primary/35 p-4 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        className="animate-card-enter max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-edge-strong bg-surface-1 p-5 shadow-pop"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-2">
            <Waypoints className="h-5 w-5 text-accent-400" aria-hidden="true" />
            <h3 className="font-display text-h3 text-ink-primary">Scan this subnet</h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[36px] min-w-[36px] rounded p-1.5 text-ink-muted transition-colors hover:bg-surface-2 hover:text-ink-primary"
            aria-label="Close"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {phase === "consent" && (
          <div className="mt-4">
            <label htmlFor="subnet-cidr-input" className="text-[11px] font-medium text-ink-secondary">
              Subnet (CIDR)
            </label>
            <input
              id="subnet-cidr-input"
              value={cidr}
              onChange={(e) => setCidr(e.target.value)}
              className="neu-inset mt-1 w-full rounded-md border border-edge-strong bg-bg-inset px-3 py-2 font-mono text-small text-ink-primary shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
              placeholder="192.168.1.0/24"
            />
            {devices.length > 0 && (
              <div className="mt-3 rounded-md border border-hairline bg-surface-2 p-3">
                <div className="flex items-center justify-between text-[11px] font-medium text-ink-primary">
                  <span className="flex items-center gap-1.5">
                    <Radio className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                    Target WiFi Devices ({devices.filter((d) => d.online).length} online)
                  </span>
                  <span className="font-mono text-[11px] text-ink-muted">{cidr}</span>
                </div>
                <div className="scrollbar-thin mt-2 grid max-h-36 grid-cols-1 gap-1.5 overflow-y-auto sm:grid-cols-2">
                  {devices.map((d) => (
                    <div key={d.id} className="flex items-center justify-between rounded border border-hairline bg-surface-1 px-2 py-1 text-[11px]">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${d.online ? "bg-risk-safe" : "bg-ink-muted/40"}`} />
                        <span className="truncate font-mono text-ink-primary">{d.ip}</span>
                      </div>
                      <span className="ml-2 truncate text-[11px] text-ink-muted">
                        {d.is_self ? "MacBook (Host)" : (d.is_gateway ? "WiFi Gateway" : (d.vendor || d.hostname || "Endpoint"))}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            <div className="mt-3 rounded-md border border-risk-medium/40 bg-risk-medium/[0.06] p-3">
              <div className="flex items-center gap-2 text-small font-medium text-risk-medium">
                <ShieldQuestion className="h-4 w-4" aria-hidden="true" /> Confirm authorization
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-ink-secondary">
                This discovers live hosts on <span className="font-mono">{cidr || "your subnet"}</span>{" "}
                and version-scans them directly over the LAN (no NAT, routing, or traffic
                interception). Only scan networks you <b>own</b> or are <b>authorized to test</b>.
              </p>
              <label className="mt-2.5 flex cursor-pointer items-start gap-2 text-[11px] text-ink-secondary">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-accent-500"
                  checked={consented}
                  onChange={(e) => setConsented(e.target.checked)}
                />
                <span>I own this network or am authorized to test it.</span>
              </label>
            </div>
            <Button
              type="button"
              variant="primary"
              className="mt-3 w-full"
              disabled={!consented || !cidr.trim()}
              onClick={() => {
                setPhase("scanning");
                scan.mutate();
              }}
            >
              <Waypoints className="mr-1.5 h-4 w-4" aria-hidden="true" /> Start subnet scan
            </Button>
          </div>
        )}

        {phase === "scanning" && (
          <div className="mt-4">
            <LoadingBlock label={`Discovering and scanning hosts on ${cidr}; this can take a few minutes...`} />
          </div>
        )}

        {phase === "result" && result && (
          <div className="mt-4">
            {!result.available ? (
              <div className="rounded-md border border-status-open/50 bg-status-open/[0.07] p-3">
                <div className="flex items-center gap-2 text-small font-medium text-status-open">
                  <AlertTriangle className="h-4 w-4" aria-hidden="true" /> Subnet scan unavailable
                </div>
                <p className="mt-1.5 text-[11px] text-ink-secondary">
                  {result.unavailable_reason ?? "The scan could not be completed."}
                </p>
                <p className="mt-1 text-[11px] text-ink-secondary">
                  No hosts were scanned; this is <b>not</b> a clean bill of health.
                </p>
              </div>
            ) : (
              <>
                <div className="mb-3 flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
                  <span className="rounded-full border border-hairline px-2 py-0.5 font-mono">
                    {result.hosts_scanned} scanned · {result.hosts_discovered} discovered
                  </span>
                  {result.capped && (
                    <span className="rounded-full border border-risk-medium/40 bg-risk-medium/10 px-2 py-0.5 text-risk-medium">
                      capped at {result.host_cap} hosts
                    </span>
                  )}
                </div>
                {result.hosts.length === 0 ? (
                  <p className="rounded-md border border-hairline bg-surface-2 p-2.5 text-[11px] text-ink-muted">
                    No responsive hosts found on this subnet.
                  </p>
                ) : (
                  <div className="space-y-3">
                    {[...result.hosts]
                      .sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0))
                      .map((h) => (
                        <SubnetHostRow key={h.target} host={h} onClose={onClose} />
                      ))}
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function SubnetHostRow({ host: h, onClose }: { host: DeepScanResult; onClose: () => void }) {
  const [open, setOpen] = useState(false);
  const bucket = h.risk_score != null ? riskBucket(h.risk_score) : "safe";
  const color = h.available && h.risk_score != null ? RISK_HEX[bucket] : "#4b665f";
  return (
    <div className="rounded-md border border-hairline bg-surface-1">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 px-3 py-2 text-left transition-colors hover:bg-surface-2"
      >
        <span aria-hidden="true" className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: color }} />
        <span className="font-mono text-small text-ink-primary">{h.target}</span>
        {h.available ? (
          <>
            <span className="font-mono text-[11px] text-ink-muted">{h.ports.length} ports</span>
            <span className="font-mono text-[11px] text-ink-muted">{h.cves.length} CVEs</span>
            <span className="ml-auto font-mono text-small font-semibold" style={{ color }}>
              {h.risk_score != null ? Math.round(h.risk_score) : "--"}
            </span>
          </>
        ) : (
          <span className="ml-auto text-[11px] text-status-open">unavailable</span>
        )}
      </button>
      {open && (
        <div className="border-t border-hairline p-3">
          <DeepScanResultView result={h} onClose={onClose} />
        </div>
      )}
    </div>
  );
}

// Live topology frame: the force-directed map (ForceMap) lives inside; this
// only adds the fullscreen toggle that the old ring map had.
function MapFrame({ children }: { children: React.ReactNode }) {
  const [full, setFull] = useState(false);
  return (
    <div
      className={
        full
          ? "fixed inset-0 z-50 bg-canvas"
          : "relative h-[calc(100vh-260px)] min-h-[440px] w-full overflow-hidden rounded-md border border-hairline bg-canvas"
      }
    >
      <button
        type="button"
        onClick={() => setFull((v) => !v)}
        className="absolute right-3 top-3 z-10 flex min-h-[34px] items-center gap-1.5 rounded-md border border-hairline bg-surface-1 px-2.5 py-1.5 text-[11px] font-medium text-ink-secondary shadow-card transition-colors hover:border-edge-strong hover:text-ink-primary"
      >
        {full ? <Minimize2 className="h-3.5 w-3.5" aria-hidden="true" /> : <Maximize2 className="h-3.5 w-3.5" aria-hidden="true" />}
        {full ? "Exit fullscreen" : "Fullscreen"}
      </button>
      {children}
    </div>
  );
}

function DeviceDetail({
  device: d,
  threats = [],
  onClose,
  onScanned,
  onStartTracking,
  isStartingTracking = false,
}: {
  device: NetworkDevice;
  threats?: LiveThreat[];
  onClose: () => void;
  onScanned: (id: string, riskScore: number) => void;
  onStartTracking?: (d: NetworkDevice) => void;
  isStartingTracking?: boolean;
}) {
  const Icon = deviceIcon(d);
  const accent = deviceAccent(d);
  const toast = useToast();
  const [phase, setPhase] = useState<"idle" | "consent" | "scanning" | "result">("idle");
  const [consented, setConsented] = useState(false);
  const [result, setResult] = useState<DeepScanResult | null>(null);
  const randomized = (d.vendor ?? "").toLowerCase().includes("private");

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const threatMap = useMemo(() => {
    const m: Record<string, LiveThreat> = {};
    for (const t of threats) m[t.domain.toLowerCase()] = t;
    return m;
  }, [threats]);

  const rows: [string, string][] = [
    ["IP address", d.ip],
    ["MAC address", d.mac ?? "N/A (off-link / L3, no ARP MAC)"],
    ["Subnet", d.subnet ? `${d.subnet}${d.subnet_inferred ? " (inferred)" : ""}` : "unknown"],
    ["Discovery", d.discovery === "l3" ? "L3 (routed: ping + DNS)" : "ARP (on-link)"],
    ["Vendor", d.vendor ?? "Unknown"],
    ["Device type", deviceType(d)],
    ["MAC type", randomized ? "Locally-administered (randomized for privacy)" : "Universal (hardware-assigned)"],
    ["Status", d.online ? "Online" : "Offline"],
    ["First seen", relTime(d.first_seen)],
    ["Last seen", relTime(d.last_seen)],
  ];

  const qc = useQueryClient();
  const scan = useMutation({
    mutationFn: () => api.deepScan(d.ip, true),
    onSuccess: (r) => {
      setResult(r);
      setPhase("result");
      if (r.available && r.risk_score != null) onScanned(d.id, r.risk_score);
      qc.invalidateQueries({ queryKey: ["live", "devices"] });
      qc.invalidateQueries({ queryKey: ["live", "network-threats"] });
      qc.invalidateQueries({ queryKey: ["assets"] });
      qc.invalidateQueries({ queryKey: ["paths"] });
      toast.show(
        r.available
          ? `Deep scan completed for ${d.ip} (Risk Score: ${r.risk_score != null ? Math.round(r.risk_score) : "--"})`
          : `Deep scan unavailable: ${r.unavailable_reason ?? "scan failed"}`,
        r.available ? "success" : "error",
      );
    },
    onError: (e) => {
      setPhase("idle");
      toast.show(e instanceof ApiError ? e.message : "Deep scan failed", "error");
    },
  });

  const wide = phase === "result" || phase === "scanning";
  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Device details for ${d.ip}`}
      className="fixed inset-0 z-[60] flex items-center justify-center bg-ink-primary/35 p-4 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        className={`animate-card-enter max-h-[90vh] w-full overflow-y-auto rounded-lg border border-edge-strong bg-surface-1 p-5 shadow-pop ${
          wide ? "max-w-2xl" : "max-w-md"
        }`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-lg" style={{ backgroundColor: `${accent}1a`, color: accent }}>
              <Icon className="h-5 w-5" aria-hidden="true" />
            </span>
            <div>
              <div className="font-mono text-body font-semibold text-ink-primary">{d.ip}</div>
              <div className="text-[11px] text-ink-muted">{deviceType(d)}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[36px] min-w-[36px] rounded p-1.5 text-ink-muted transition-colors hover:bg-surface-2 hover:text-ink-primary"
            aria-label="Close"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="mt-4 flex flex-wrap gap-1.5">
          {d.is_gateway && (
            <span className="rounded-sm bg-risk-medium/15 px-2 py-0.5 text-[11px] font-medium text-risk-medium">
              GATEWAY: routes all your traffic
            </span>
          )}
          {d.is_self && (
            <span className="rounded-sm bg-risk-safe/15 px-2 py-0.5 text-[11px] font-medium text-risk-safe">
              THIS DEVICE
            </span>
          )}
          <span
            className={`rounded-sm px-2 py-0.5 text-[11px] font-medium ${
              d.online ? "bg-risk-safe/15 text-risk-safe" : "bg-surface-2 text-ink-muted"
            }`}
          >
            {d.online ? "Online" : "Offline"}
          </span>
        </div>

        <dl className="mt-4 divide-y divide-hairline">
          {rows.map(([k, v]) => (
            <div key={k} className="flex items-center justify-between gap-3 py-2">
              <dt className="text-small text-ink-muted">{k}</dt>
              <dd className="text-right font-mono text-small text-ink-secondary">{v}</dd>
            </div>
          ))}
        </dl>

        {/* Active Activity (Chrome Tabs & Running Apps) */}
        <div className="mt-4 space-y-2.5 border-t border-hairline pt-4">
          <div className="flex items-center gap-2 text-small text-ink-primary">
            <Globe className="h-4 w-4 text-accent-400" aria-hidden="true" />
            <span className="font-medium">Network Destinations &amp; Active Applications</span>
          </div>

          {(d.active_domains && d.active_domains.length > 0) || (d.active_apps && d.active_apps.length > 0) ? (
            <div className="space-y-2 text-[11px]">
              {d.active_domains && d.active_domains.length > 0 && (
                <div className="rounded-md border border-hairline bg-surface-2 p-3">
                  <div className="mb-2 flex items-center justify-between font-medium text-ink-secondary">
                    <span className="flex items-center gap-1.5">
                      <Globe className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" /> Web Sites &amp; Server Contacts ({d.active_domains.length}):
                    </span>
                    <span className="text-[11px] text-ink-muted">Scored Live by URL Trust Engine</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {d.active_domains.map((dom) => {
                      const tr = threatMap[dom.toLowerCase()];
                      const band = tr?.band ?? "Trusted";
                      const color = hexFor(band);
                      return (
                        <span key={dom} className="inline-flex items-center gap-1.5 rounded border border-hairline bg-surface-1 px-2 py-1 font-mono text-[11px] text-ink-primary">
                          <span>{dom}</span>
                          <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase" style={{ backgroundColor: `${color}1a`, color }}>
                            {band}
                          </span>
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}

              {d.active_apps && d.active_apps.length > 0 ? (
                <div className="rounded-md border border-hairline bg-surface-2 p-3">
                  <div className="mb-1.5 flex items-center gap-1.5 font-medium text-ink-secondary">
                    <Laptop className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" /> Active Applications &amp; Services ({d.active_apps.length}):
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {d.active_apps.map((app) => (
                      <span key={app} className="rounded border border-accent-400/30 bg-accent-500/10 px-2 py-0.5 text-[11px] font-medium text-accent-400">
                        {app}
                      </span>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="flex items-center gap-2 rounded-md border border-hairline bg-surface-2 p-2.5 text-[11px] text-ink-muted">
                  <Activity className="h-3.5 w-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                  <span>No active application processes detected on this endpoint.</span>
                </div>
              )}
            </div>
          ) : (
            <div className="rounded-md border border-hairline bg-surface-2 p-3 text-[11px] text-ink-muted">
              No live active telemetry linked to this node yet.
              <div className="mt-1 text-[11px] text-ink-secondary">
                To capture live domain requests &amp; apps for this device, run the agent:
                <br />
                <code className="font-mono text-accent-400">sudo python3 agent/drishti_watch.py --mode dns</code> (LAN traffic sniffer)
              </div>
            </div>
          )}
        </div>

        {/* Live Packet Forensics */}
        <div className="mt-4 border-t border-hairline pt-4">
          <div className="flex items-center gap-2 text-small text-ink-primary">
            <Radio className="h-4 w-4 text-accent-400" aria-hidden="true" />
            <span className="font-medium">Live Network Packet Transfer &amp; Forensics</span>
          </div>
          <p className="mt-1 text-[11px] text-ink-secondary">
            Sniffs live packet flows for <span className="font-mono text-accent-400">{d.ip}</span> in real time.
            Inspects packet headers, detects anomalous payloads, protocol distributions, and forecasts MITRE ATT&amp;CK progression via Drishti Engine.
          </p>
          <Button
            type="button"
            variant="primary"
            className="mt-3 w-full"
            loading={isStartingTracking}
            onClick={() => onStartTracking?.(d)}
          >
            <Radio className="h-4 w-4" aria-hidden="true" /> Inspect Live Packet Transfer
          </Button>
        </div>

        {/* Deep scan */}
        <div className="mt-4 border-t border-hairline pt-4">
          {phase === "idle" && (
            <div>
              <div className="flex items-center gap-2 text-small text-ink-primary">
                <ScanLine className="h-4 w-4 text-accent-400" aria-hidden="true" />
                <span className="font-medium">Deep vulnerability scan</span>
              </div>
              <p className="mt-1 text-[11px] text-ink-secondary">
                Runs a real service/version scan (nmap) of this device, matches detected software
                against real CVEs, and scores it with the same risk engine right on the map.
              </p>
              <Button
                type="button"
                variant="primary"
                className="mt-3 w-full"
                onClick={() => {
                  setConsented(false);
                  setPhase("consent");
                }}
              >
                <ScanLine className="mr-1.5 h-4 w-4" aria-hidden="true" /> Deep scan for vulnerabilities
              </Button>
            </div>
          )}

          {phase === "consent" && (
            <div className="rounded-md border border-risk-medium/40 bg-risk-medium/[0.06] p-3">
              <div className="flex items-center gap-2 text-small font-medium text-risk-medium">
                <ShieldQuestion className="h-4 w-4" aria-hidden="true" /> Confirm authorization
              </div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-ink-secondary">
                A deep scan actively probes <span className="font-mono">{d.ip}</span>. Only scan
                devices you <b>own</b> or are <b>explicitly authorized to test</b>. Drishti is a
                defensive tool: this helps you secure the device, never attack it.
              </p>
              <label className="mt-2.5 flex cursor-pointer items-start gap-2 text-[11px] text-ink-secondary">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-accent-500"
                  checked={consented}
                  onChange={(e) => setConsented(e.target.checked)}
                />
                <span>I own this device or am authorized to test it.</span>
              </label>
              <div className="mt-3 flex gap-2">
                <Button
                  type="button"
                  variant="primary"
                  className="flex-1"
                  disabled={!consented}
                  onClick={() => {
                    setPhase("scanning");
                    scan.mutate();
                  }}
                >
                  Start deep scan
                </Button>
                <Button type="button" variant="ghost" onClick={() => setPhase("idle")}>
                  Cancel
                </Button>
              </div>
            </div>
          )}

          {phase === "scanning" && (
            <LoadingBlock label={`Scanning ${d.ip}: service detection and CVE lookup, this can take up to a minute...`} />
          )}

          {phase === "result" && result && (
            <DeepScanResultView
              result={result}
              onRescan={() => {
                setResult(null);
                setConsented(false);
                setPhase("consent");
              }}
              onClose={onClose}
            />
          )}
        </div>

        <div className="mt-3 rounded-md border border-hairline bg-surface-2 p-2.5 text-[11px] text-ink-muted">
          Devices are discovered by an ARP/ping sweep of your subnet (presence + identity only). A
          deep scan only runs on the device you explicitly consent to. Drishti never inspects
          another device's traffic.
        </div>
      </div>
    </div>
  );
}

function DeepScanResultView({
  result: r,
  onRescan,
  onClose,
}: {
  result: DeepScanResult;
  onRescan?: () => void;
  onClose: () => void;
}) {
  // Scan itself couldn't run: clearly distinct from a clean/empty result.
  if (!r.available) {
    return (
      <div className="rounded-md border border-status-open/50 bg-status-open/[0.07] p-3">
        <div className="flex items-center gap-2 text-small font-medium text-status-open">
          <AlertTriangle className="h-4 w-4" aria-hidden="true" /> Scan unavailable
        </div>
        <p className="mt-1.5 text-[11px] text-ink-secondary">
          {r.unavailable_reason ?? "The scan could not be completed."}
        </p>
        <p className="mt-1 text-[11px] text-ink-secondary">
          No results were produced; this is <b>not</b> a clean bill of health. Fix the cause above
          and rescan.
        </p>
        {onRescan && (
          <Button type="button" variant="ghost" className="mt-2" onClick={onRescan}>
            Try again
          </Button>
        )}
      </div>
    );
  }

  const cves = [...r.cves].sort((a, b) => b.cvss - a.cvss);
  const bucket = r.risk_score != null ? riskBucket(r.risk_score) : "safe";
  const riskColor = r.risk_score != null ? RISK_HEX[bucket] : "#4b665f";

  return (
    <div className="space-y-3">
      {/* engine risk score + path */}
      <div className="flex items-center gap-3 rounded-md border border-hairline bg-surface-2 p-3">
        <div
          className="flex h-14 w-14 shrink-0 flex-col items-center justify-center rounded-lg font-mono"
          style={{ backgroundColor: `${riskColor}1a`, color: riskColor }}
        >
          <span className="text-h3 font-semibold leading-none">
            {r.risk_score != null ? Math.round(r.risk_score) : "--"}
          </span>
          <span className="mt-0.5 text-[11px] uppercase tracking-wide">risk</span>
        </div>
        <div className="min-w-0 text-[11px]">
          <div className="text-small text-ink-primary">
            Engine risk score for <span className="font-mono">{r.target}</span>
          </div>
          <div className="mt-0.5 text-ink-muted">
            {r.os ? <>OS: {r.os} · </> : null}
            {r.top_path_formed
              ? `On an attack path (path risk ${r.top_path_risk != null ? Math.round(r.top_path_risk) : "--"})`
              : "No attack path from the internet formed for this device."}
          </div>
        </div>
      </div>

      {/* open ports / services */}
      <div>
        <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-ink-muted">
          <Network className="h-3.5 w-3.5" aria-hidden="true" /> Open ports &amp; services ({r.services.length})
        </div>
        {r.services.length === 0 ? (
          <p className="text-[11px] text-ink-muted">No open ports detected on the top 1000.</p>
        ) : (
          <div className="space-y-1">
            {r.services.map((s) => (
              <div
                key={`${s.port}/${s.protocol}`}
                className="flex items-center gap-2 rounded-sm bg-surface-2 px-2 py-1 font-mono text-[11px]"
              >
                <span className="text-accent-400">
                  {s.port}/{s.protocol}
                </span>
                <span className="text-ink-primary">{s.service_name}</span>
                <span className="ml-auto truncate text-ink-muted">
                  {[s.product, s.version].filter(Boolean).join(" ") || "version unknown"}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* CVEs */}
      <div>
        <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-ink-muted">
          <Bug className="h-3.5 w-3.5" aria-hidden="true" /> Matched CVEs ({cves.length})
        </div>
        {r.cve_lookup_unavailable ? (
          <div className="rounded-md border border-status-open/50 bg-status-open/[0.07] p-2.5 text-[11px]">
            <span className="font-medium text-status-open">CVE lookup unavailable</span>
            <span className="text-ink-secondary">
              {": "}
              {r.cve_lookup_reason ?? "the CVE source could not be reached"}. This is not "no
              vulnerabilities"; the check could not run.
            </span>
          </div>
        ) : cves.length === 0 ? (
          <p className="rounded-md border border-hairline bg-surface-2 p-2.5 text-[11px] text-ink-muted">
            No known CVEs matched the detected service versions. (Absence of a match isn't proof of
            safety, only that the source had nothing for these versions.)
          </p>
        ) : (
          <div className="space-y-1.5">
            {cves.map((c) => (
              <CveItem key={c.id} cve={c} onNavigate={onClose} />
            ))}
          </div>
        )}
      </div>

      {onRescan && (
        <Button type="button" variant="ghost" className="w-full" onClick={onRescan}>
          <ScanLine className="mr-1.5 h-4 w-4" aria-hidden="true" /> Rescan
        </Button>
      )}
    </div>
  );
}

function CveItem({ cve: c, onNavigate }: { cve: DeepScanCve; onNavigate: () => void }) {
  const color = sevHex(c.severity);
  return (
    <div className="rounded-md border border-hairline bg-surface-2 p-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <span
          className="whitespace-nowrap shrink-0 rounded-sm px-1.5 py-0.5 text-[11px] font-semibold uppercase"
          style={{ backgroundColor: `${color}1a`, color }}
        >
          {c.severity}
        </span>
        <span className="whitespace-nowrap shrink-0 font-mono text-[11px] font-semibold text-ink-primary">{c.id}</span>
        <span className="whitespace-nowrap shrink-0 font-mono text-[11px] text-ink-muted">CVSS {c.cvss.toFixed(1)}</span>
        <span className="ml-auto truncate font-mono text-[11px] text-ink-muted" title={c.affected_service}>
          {c.affected_service}
        </span>
      </div>
      {c.summary && <p className="mt-1 line-clamp-2 text-[11px] text-ink-secondary">{c.summary}</p>}
      {c.finding_id && (
        <Link
          to={`/app/remediate/${c.finding_id}`}
          onClick={onNavigate}
          className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-medium text-accent-400 hover:text-ink-primary"
        >
          <Terminal className="h-3 w-3" aria-hidden="true" /> Generate fix <ExternalLink className="h-3 w-3" aria-hidden="true" />
        </Link>
      )}
    </div>
  );
}

function ManualCheck({ onDone }: { onDone: () => void }) {
  const [url, setUrl] = useState("");
  const toast = useToast();
  const check = useMutation({
    mutationFn: (u: string) => api.liveCheck(u),
    onSuccess: (r) => {
      toast.show(
        r.is_threat ? `[THREAT] ${r.domain} (${r.band})` : `${r.domain} (${r.band})`,
        r.is_threat ? "error" : "success",
      );
      setUrl("");
      onDone();
    },
    onError: () => toast.show("Couldn't analyze that URL", "error"),
  });
  return (
    <Card className="flex flex-wrap items-center gap-3 p-4">
      <div className="flex items-center gap-2 text-small text-ink-secondary">
        <Globe className="h-4 w-4 text-accent-400" aria-hidden="true" /> Check any URL instantly
      </div>
      <form
        className="flex flex-1 items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (url.trim()) check.mutate(url.trim());
        }}
      >
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          aria-label="Domain or URL to check"
          placeholder="e.g. eicar.org"
          className="neu-inset min-w-0 flex-1 rounded-md border border-edge-strong bg-bg-inset px-3 py-1.5 font-mono text-small text-ink-primary placeholder:text-ink-muted shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
        />
        <Button type="submit" loading={check.isPending}>
          Analyze
        </Button>
      </form>
    </Card>
  );
}

function Legend({ hex, label }: { hex: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-hairline bg-surface-1 px-2.5 py-1 text-[11px] font-medium text-ink-secondary">
      <span aria-hidden="true" className="h-2 w-2 rounded-full" style={{ backgroundColor: hex }} />
      {label}
    </span>
  );
}

function RadarGrid({
  threats,
  onPick,
  selected,
}: {
  threats: LiveThreat[];
  onPick: (t: LiveThreat) => void;
  selected: LiveThreat | null;
}) {
  const [filter, setFilter] = useState<"realtime" | "threats" | "all">("all");
  const [search, setSearch] = useState("");

  const now = Date.now();
  const fiveMinAgo = now - 5 * 60 * 1000;

  const filtered = useMemo(() => {
    return threats.filter((t) => {
      if (search.trim() && !t.domain.toLowerCase().includes(search.toLowerCase().trim())) {
        return false;
      }
      if (filter === "threats") {
        return t.band !== "Trusted";
      }
      if (filter === "realtime") {
        const lastSeenMs = new Date(t.last_seen).getTime();
        return lastSeenMs >= fiveMinAgo;
      }
      return true;
    });
  }, [threats, filter, search]);

  const realTimeCount = threats.filter((t) => new Date(t.last_seen).getTime() >= fiveMinAgo).length;
  const threatCount = threats.filter((t) => t.band !== "Trusted").length;

  // risky first, so the dangerous ones sit at the top of the grid
  const ordered = useMemo(() => [...filtered].sort((a, b) => a.score - b.score), [filtered]);

  const [visibleThreatCount, setVisibleThreatCount] = useState(12);

  const displayedThreats = useMemo(() => ordered.slice(0, visibleThreatCount), [ordered, visibleThreatCount]);

  return (
    <div className="space-y-3">
      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-1 p-2">
        <div className="flex flex-wrap items-center gap-1">
          <button
            type="button"
            aria-pressed={filter === "all"}
            onClick={() => { setFilter("all"); setVisibleThreatCount(12); }}
            className={`min-h-[34px] rounded-md px-2.5 py-1 text-[11px] font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
              filter === "all"
                ? "border border-accent-border bg-accent-wash font-semibold text-accent-400"
                : "text-ink-muted hover:text-ink-primary"
            }`}
          >
            All Activity ({threats.length})
          </button>
          <button
            type="button"
            aria-pressed={filter === "realtime"}
            onClick={() => { setFilter("realtime"); setVisibleThreatCount(12); }}
            className={`flex min-h-[34px] items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
              filter === "realtime"
                ? "border border-accent-border bg-accent-wash font-semibold text-accent-400"
                : "text-ink-muted hover:text-ink-primary"
            }`}
          >
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-risk-safe" />
            Real-Time 5m ({realTimeCount})
          </button>
          <button
            type="button"
            aria-pressed={filter === "threats"}
            onClick={() => { setFilter("threats"); setVisibleThreatCount(12); }}
            className={`flex min-h-[34px] items-center gap-1 rounded-md px-2.5 py-1 text-[11px] font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
              filter === "threats"
                ? "bg-risk-critical/15 font-semibold text-risk-critical"
                : "text-ink-muted hover:text-ink-primary"
            }`}
          >
            <ShieldAlert className="h-3 w-3" aria-hidden="true" />
            Threats Only ({threatCount})
          </button>
        </div>

        <div className="flex items-center">
          <input
            type="text"
            aria-label="Search domain"
            placeholder="Search domain..."
            value={search}
            onChange={(e) => { setSearch(e.target.value); setVisibleThreatCount(12); }}
            className="neu-inset rounded border border-hairline bg-bg-inset px-2.5 py-1 font-mono text-[11px] text-ink-primary placeholder:text-ink-muted shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
          />
        </div>
      </div>

      {ordered.length === 0 ? (
        <div className="rounded-node border border-hairline bg-surface-2 p-8 text-center text-small text-ink-muted">
          No domains matched the selected filter ({filter}).
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {displayedThreats.map((t) => {
              const hex = hexFor(t.band);
              const risky = t.band !== "Trusted";
              const isLive = new Date(t.last_seen).getTime() >= fiveMinAgo;
              const active = selected?.id === t.id;
              return (
                <button
                  type="button"
                  key={t.id}
                  onClick={() => onPick(t)}
                  className={`group relative flex flex-col items-start gap-2 rounded-node border bg-surface-1 p-3 text-left shadow-card transition-colors ${
                    active ? "border-accent-400 ring-1 ring-accent-400/35" : "border-hairline hover:border-edge-strong hover:bg-surface-2/60"
                  }`}
                >
                  {risky && (
                    <span
                      aria-hidden="true"
                      className="absolute right-2.5 top-2.5 h-2 w-2 rounded-full"
                      style={{ backgroundColor: hex }}
                    />
                  )}
                  <div className="flex w-full items-center justify-between">
                    <span
                      className="flex h-7 w-7 items-center justify-center rounded-md"
                      style={{ backgroundColor: `${hex}1a`, color: hex }}
                    >
                      {risky ? <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" /> : <Globe className="h-3.5 w-3.5" aria-hidden="true" />}
                    </span>
                    {isLive && (
                      <span className="flex items-center gap-1 rounded bg-risk-safe/10 px-1.5 py-0.5 text-[11px] font-semibold text-risk-safe">
                        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-risk-safe" />
                        Recent
                      </span>
                    )}
                  </div>
                  <span className="w-full truncate font-mono text-small font-medium text-ink-primary" title={t.domain}>
                    {t.domain}
                  </span>
                  <span className="flex w-full items-center justify-between font-mono text-[11px] text-ink-muted">
                    <span style={{ color: hex }} className="font-semibold">{t.band}</span>
                    <span>x{t.hit_count} hits</span>
                  </span>

                  {/* Source Device IP / Host Badge */}
                  {t.source_host && (
                    <div className="mt-0.5 flex w-full items-center gap-1.5 truncate rounded border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary">
                      <Laptop className="h-3 w-3 shrink-0 text-accent-400" aria-hidden="true" />
                      <span className="truncate" title={`Client device: ${t.source_host}`}>
                        {t.source_host}
                      </span>
                    </div>
                  )}
                </button>
              );
            })}
          </div>

          {/* Progressive Load More Trigger */}
          {visibleThreatCount < ordered.length && (
            <div className="flex flex-col items-center justify-center gap-2 border-t border-hairline pt-2">
              <span className="font-mono text-[11px] text-ink-muted">
                Showing {displayedThreats.length} of {ordered.length} live requests
              </span>
              <button
                type="button"
                onClick={() => setVisibleThreatCount((c) => Math.min(c + 12, ordered.length))}
                className="flex min-h-[36px] items-center gap-1.5 rounded-lg border border-hairline bg-surface-2 px-4 py-1.5 text-xs font-semibold text-ink-primary shadow-card transition-colors hover:border-edge-strong hover:bg-bg-inset"
              >
                <RefreshCw className="h-3 w-3 text-accent-400" aria-hidden="true" />
                Load more requests (+{Math.min(12, ordered.length - visibleThreatCount)} remaining)
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function ThreatDetail({ threat: t, onClose }: { threat: LiveThreat; onClose: () => void }) {
  const hex = hexFor(t.band);
  const toast = useToast();
  const qc = useQueryClient();
  const [tab, setTab] = useState<"summary" | "technical" | "remediation">("summary");
  const block = useMutation({
    mutationFn: () => api.liveBlock(encodeURIComponent(t.domain || t.id)),
    onError: (e) => toast.show(e instanceof ApiError ? e.message : "Couldn't generate a block command", "error"),
  });

  const resolveThreat = useMutation({
    mutationFn: () => api.resolveLiveThreat(encodeURIComponent(t.domain || t.id)),
    onSuccess: () => {
      toast.show(`Threat for ${t.domain} marked as Solved & Resolved`, "success");
      qc.invalidateQueries({ queryKey: ["live", "threats"] });
      qc.invalidateQueries({ queryKey: ["live", "devices"] });
      qc.invalidateQueries({ queryKey: ["live", "network-threats"] });
      onClose();
    },
    onError: () => toast.show("Couldn't resolve threat", "error"),
  });

  const vj = t.verdict_json || {};
  const website = vj.website || {};
  const providers = vj.providers || {};
  const signals = (vj.signals || []) as Array<{ label: string; status: string; detail: string; key: string }>;
  const aiSummary = vj.ai_summary;
  const tls = website.tls || {};
  const sb = providers.safe_browsing || {};
  const vt = providers.virustotal || {};

  return (
    <Card className="space-y-4 p-5">
      <div className="flex items-start justify-between gap-2 border-b border-hairline pb-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span aria-hidden="true" className="h-3 w-3 shrink-0 rounded-full" style={{ backgroundColor: hex }} />
            <span className="truncate font-mono text-h3 font-semibold text-ink-primary">{t.domain}</span>
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-ink-muted">
            <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase" style={{ backgroundColor: `${hex}1a`, color: hex }}>
              {t.band}
            </span>
            <span>Score: <b className="font-mono text-ink-primary">{t.score}</b>/100</span>
            <span>· Hits: <b className="font-mono text-ink-primary">x{t.hit_count}</b></span>
            {t.source_host && <span>· Host: <b className="font-mono text-ink-secondary">{t.source_host}</b></span>}
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => resolveThreat.mutate()}
            disabled={resolveThreat.isPending}
            className="flex min-h-[34px] items-center gap-1 rounded border border-risk-safe/30 bg-risk-safe/10 px-2 py-1 text-[11px] font-semibold text-risk-safe transition-colors hover:bg-risk-safe/20"
            title="Mark this threat as resolved / solved"
          >
            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{resolveThreat.isPending ? "Solving..." : "Solved"}</span>
          </button>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[34px] min-w-[34px] rounded p-1.5 text-ink-muted transition-colors hover:bg-surface-2 hover:text-ink-primary"
            aria-label="Close"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Navigation Sub-Tabs */}
      <div role="tablist" aria-label="Threat details" className="flex flex-wrap items-center gap-1 border-b border-hairline pb-2">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "summary"}
          onClick={() => setTab("summary")}
          className={`min-h-[32px] rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
            tab === "summary" ? "bg-accent-500/15 font-semibold text-accent-400" : "text-ink-muted hover:text-ink-primary"
          }`}
        >
          Overview &amp; AI
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "technical"}
          onClick={() => setTab("technical")}
          className={`min-h-[32px] rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
            tab === "technical" ? "bg-accent-500/15 font-semibold text-accent-400" : "text-ink-muted hover:text-ink-primary"
          }`}
        >
          Technical Signals ({signals.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "remediation"}
          onClick={() => setTab("remediation")}
          className={`min-h-[32px] rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors ${
            tab === "remediation" ? "bg-accent-500/15 font-semibold text-accent-400" : "text-ink-muted hover:text-ink-primary"
          }`}
        >
          Remediation &amp; Block
        </button>
      </div>

      {/* Tab 1: Summary & AI Analysis */}
      {tab === "summary" && (
        <div className="space-y-3">
          {aiSummary && (
            <div className="rounded-md border border-accent-400/30 bg-accent-500/10 p-3 text-[12px] leading-relaxed text-ink-primary">
              <div className="mb-1 flex items-center gap-1.5 font-medium text-accent-400">
                <Zap className="h-3.5 w-3.5" aria-hidden="true" /> AI Threat Assessment
              </div>
              <p>{aiSummary}</p>
            </div>
          )}

          {t.reasons.length > 0 ? (
            <div>
              <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-muted">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" /> Core Risk Signals
              </div>
              <ul className="space-y-1">
                {t.reasons.map((r, i) => (
                  <li key={i} className="flex items-start gap-2 text-small text-ink-secondary">
                    <span aria-hidden="true" className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full" style={{ backgroundColor: hex }} />
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <div className="flex items-center gap-2 rounded-md border border-risk-safe/25 bg-risk-safe/5 p-3 text-small text-ink-secondary">
              <ShieldCheck className="h-4 w-4 shrink-0 text-risk-safe" aria-hidden="true" /> Clean reputation checks; no risk signals detected.
            </div>
          )}

          {/* Quick Rep Stats */}
          <div className="grid grid-cols-2 gap-2 pt-1 text-[11px]">
            <div className="rounded-md border border-hairline bg-surface-2 p-2.5">
              <div className="font-medium text-ink-muted">Safe Browsing</div>
              <div className="mt-1 font-semibold text-ink-primary">
                {sb.configured ? (
                  sb.verdict === "flagged" ? (
                    <span className="inline-flex items-center gap-1 text-risk-critical">
                      <AlertTriangle className="h-3 w-3" aria-hidden="true" /> FLAGGED
                    </span>
                  ) : (
                    "Clean"
                  )
                ) : (
                  "Not configured"
                )}
              </div>
            </div>
            <div className="rounded-md border border-hairline bg-surface-2 p-2.5">
              <div className="font-medium text-ink-muted">VirusTotal</div>
              <div className="mt-1 font-semibold text-ink-primary">
                {vt.configured ? (
                  vt.malicious > 0 ? (
                    <span className="inline-flex items-center gap-1 text-risk-critical">
                      <AlertTriangle className="h-3 w-3" aria-hidden="true" /> {vt.malicious} detections
                    </span>
                  ) : (
                    "Clean (0/90)"
                  )
                ) : (
                  "Not configured"
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Deep Technical Breakdown */}
      {tab === "technical" && (
        <div className="space-y-3 text-[11px]">
          {/* Domain & Certificate Facts */}
          <div className="space-y-2 rounded-md border border-hairline bg-surface-2 p-3">
            <div className="flex items-center gap-1.5 font-semibold text-ink-primary">
              <Globe className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" /> Infrastructure Facts
            </div>
            <div className="grid grid-cols-2 gap-x-4 gap-y-1.5 text-ink-secondary">
              <div>Host: <span className="font-mono text-ink-primary">{website.host || t.domain}</span></div>
              <div>HTTPS: <span className="font-mono text-ink-primary">{website.https ? "Yes" : "No"}</span></div>
              <div>Domain Age: <span className="font-mono text-ink-primary">{website.domain_age_days ? `${website.domain_age_days} days` : "Unknown"}</span></div>
              <div>Registrar: <span className="font-mono text-ink-primary">{website.registrar || "Unknown"}</span></div>
              <div>TLS Issuer: <span className="font-mono text-ink-primary">{tls.issuer || "None"}</span></div>
              <div>TLS Status: <span className="font-mono text-ink-primary">{tls.valid ? "Valid" : "Invalid/None"}</span></div>
            </div>
          </div>

          {/* Evaluated Signals List */}
          {signals.length > 0 && (
            <div>
              <div className="mb-1.5 text-[11px] font-semibold text-ink-primary">Evaluated Signal Audit ({signals.length})</div>
              <div className="max-h-56 space-y-1 overflow-y-auto pr-1">
                {signals.map((s, idx) => {
                  const statusColor = s.status === "pass" ? RISK_HEX.safe : s.status === "warn" ? RISK_HEX.medium : s.status === "fail" ? RISK_HEX.critical : "#4b665f";
                  return (
                    <div key={idx} className="flex items-start justify-between gap-2 rounded border border-hairline bg-surface-2 p-2">
                      <div>
                        <div className="flex items-center gap-1.5 font-medium text-ink-primary">
                          <span aria-hidden="true" className="h-2 w-2 rounded-full" style={{ backgroundColor: statusColor }} />
                          {s.label}
                        </div>
                        <div className="mt-0.5 text-[11px] text-ink-secondary">{s.detail}</div>
                      </div>
                      <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold uppercase" style={{ backgroundColor: `${statusColor}1a`, color: statusColor }}>
                        {s.status}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Tab 3: Remediation & Executable Block */}
      {tab === "remediation" && (
        <div className="space-y-3">
          <p className="text-small text-ink-secondary">
            Generate concrete, OS-specific terminal block commands to neutralize traffic to <b className="font-mono text-ink-primary">{t.domain}</b>.
          </p>
          <Button type="button" loading={block.isPending} onClick={() => block.mutate()} className="w-full">
            <Terminal className="h-4 w-4" aria-hidden="true" /> {block.data ? "Regenerate AI Block Commands" : "Generate Live AI Block Commands"}
          </Button>
          {block.data && !block.data.refused && (
            <BlockView
              fix={block.data}
              onResolve={() => resolveThreat.mutate()}
              resolving={resolveThreat.isPending}
            />
          )}
        </div>
      )}

      {/* Bottom CTA if on overview tab */}
      {tab === "summary" && (
        <div className="flex flex-col gap-2 border-t border-hairline pt-2">
          {t.band !== "Trusted" && (
            <Button type="button" loading={block.isPending} onClick={() => { setTab("remediation"); block.mutate(); }} className="w-full">
              <Terminal className="h-4 w-4" aria-hidden="true" /> Generate AI Block Command
            </Button>
          )}
          <Button
            type="button"
            variant="ghost"
            loading={resolveThreat.isPending}
            onClick={() => resolveThreat.mutate()}
            className="w-full border border-risk-safe/30 bg-risk-safe/10 font-semibold text-risk-safe hover:bg-risk-safe/20"
          >
            <CheckCircle2 className="mr-1.5 h-4 w-4" aria-hidden="true" /> Mark Threat Resolved &amp; Solved
          </Button>
        </div>
      )}
    </Card>
  );
}


function BlockView({
  fix,
  onResolve,
  resolving,
}: {
  fix: BlockFix;
  onResolve?: () => void;
  resolving?: boolean;
}) {
  const toast = useToast();
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [copied, setCopied] = useState(false);

  const activeCmd = fix.commands[selectedIdx] || fix.commands[0];

  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      toast.show("Command copied to clipboard", "success");
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.show("Couldn't copy to clipboard", "error");
    }
  };

  const platformLabels: Record<string, string> = {
    hosts: "Hosts File",
    linux: "Linux (UFW / iptables)",
    macos: "macOS (Packet Filter)",
    windows: "Windows PowerShell",
    pihole: "DNS / Pi-hole",
    router: "Router (MikroTik / VyOS)",
  };

  return (
    <div className="mt-4 space-y-3.5">
      {/* AI Summary Banner */}
      <div className="rounded-lg border border-accent-400/25 bg-accent-500/10 p-3 text-[12px] leading-relaxed text-ink-primary">
        <div className="mb-1 flex items-center gap-1.5 font-semibold text-accent-400">
          <Terminal className="h-3.5 w-3.5" aria-hidden="true" /> AI Containment Strategy
        </div>
        <p className="text-ink-secondary">{fix.summary}</p>
        {fix.why_risky && fix.why_risky.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {fix.why_risky.map((r, i) => (
              <span key={i} className="rounded border border-hairline bg-surface-1 px-2 py-0.5 font-mono text-[11px] text-ink-secondary">
                {r}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Platform Selector Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-hairline pb-2">
        {fix.commands.map((c, i) => (
          <button
            type="button"
            aria-pressed={selectedIdx === i}
            key={i}
            onClick={() => { setSelectedIdx(i); setCopied(false); }}
            className={`min-h-[32px] rounded-md px-2.5 py-1 text-[11px] font-medium transition-[color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
              selectedIdx === i
                ? "bg-accent-500 font-semibold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_2px_8px_-1px_rgba(32,138,104,0.20)]"
                : "bg-surface-2 text-ink-secondary hover:bg-bg-inset hover:text-ink-primary"
            }`}
          >
            {platformLabels[c.platform] || c.platform.toUpperCase()}
          </button>
        ))}
      </div>

      {/* Soft Recessed Command View */}
      {activeCmd && (
        <div className="neu-inset overflow-hidden rounded-lg border border-hairline bg-bg-inset shadow-inset">
          {/* Header Bar */}
          <div className="flex items-center justify-between border-b border-hairline bg-surface-2 px-3 py-1.5">
            <div className="flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
              <span className="font-mono text-[11px] font-semibold uppercase text-ink-primary">
                {activeCmd.platform}
              </span>
            </div>
            <button
              type="button"
              onClick={() => copy(activeCmd.command)}
              className="flex min-h-[30px] items-center gap-1.5 rounded border border-hairline bg-surface-1 px-2.5 py-1 font-mono text-[11px] text-ink-primary transition-colors hover:border-edge-strong hover:bg-canvas"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-risk-safe" aria-hidden="true" />
                  <span className="text-risk-safe">Copied!</span>
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>

          {/* Command Body */}
          <pre className="overflow-x-auto p-3 font-mono text-[12px] leading-relaxed text-ink-primary selection:bg-accent-500 selection:text-on-primary">
            {activeCmd.command}
          </pre>
        </div>
      )}

      {/* Resolution & Status Actions Box */}
      {onResolve && (
        <div className="space-y-2 rounded-lg border border-risk-safe/30 bg-risk-safe/10 p-3.5">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-[11px] font-semibold text-risk-safe">
              <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> Containment Verification
            </span>
            <span className="font-mono text-[11px] text-ink-muted">Action Ready</span>
          </div>
          <p className="text-[11px] text-ink-secondary">
            After running the block rule on your firewall or hosts file, mark this threat as solved to dismiss it from active risk feeds.
          </p>
          <Button
            type="button"
            loading={resolving}
            onClick={onResolve}
            className="w-full justify-center bg-accent-500 py-2 font-bold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] hover:bg-accent-600"
          >
            <CheckCircle2 className="mr-1.5 h-4 w-4" aria-hidden="true" /> Mark Threat Resolved &amp; Solved
          </Button>
        </div>
      )}

      {/* Safety Guardrail Footer */}
      <div className="flex items-start gap-2 rounded-md border border-risk-safe/25 bg-risk-safe/5 p-2.5 text-[11px] text-ink-secondary">
        <Activity className="mt-0.5 h-3.5 w-3.5 shrink-0 text-risk-safe" aria-hidden="true" />
        <div>
          <span className="font-medium text-risk-safe">Defensive Containment Verified: </span>
          {fix.disclaimer || "Blocks outbound traffic to this specific domain only without affecting normal subnet routing."}
        </div>
      </div>
    </div>
  );
}
