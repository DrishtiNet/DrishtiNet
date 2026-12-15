/**
 * [INPUT]: depends on useQuery/useMutation from @tanstack/react-query, api from @/api/client, Button, formatBytes
 * [OUTPUT]: exports LiveTrafficPanel component for real-time packet transfer inspection, flow metrics, and Drishti Engine forecasting
 * [POS]: live forensic modal overlay in LiveWatchPage and device explorer
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import {
  AlertOctagon,
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Download,
  Globe,
  Network,
  Pause,
  Play,
  Radio,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  StopCircle,
  TrendingUp,
  X,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api } from "../../api/client";
import type { FlaggedPacket, TrackingResults, TrackingSession } from "../../api/types";
import { Button } from "../../components/Button";
import { formatBytes } from "../../lib/format";

type WorkspaceTab = "packets" | "forecast" | "destinations";
type VerdictFilter = "ALL" | "HARMFUL" | "SUSPICIOUS" | "NORMAL";

export function LiveTrafficPanel({
  initialSession,
  onClose,
}: {
  initialSession: TrackingSession;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [stopped, setStopped] = useState(initialSession.status === "STOPPED");
  const [paused, setPaused] = useState(false);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("packets");
  const [packetFilter, setPacketFilter] = useState<VerdictFilter>("ALL");
  const [protocolFilter, setProtocolFilter] = useState<string>("ALL");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedPacketId, setExpandedPacketId] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const q = useQuery<TrackingResults>({
    queryKey: ["live", "tracking", initialSession.tracking_session_id],
    queryFn: () => api.getLiveTrackingResults(initialSession.tracking_session_id),
    refetchInterval: stopped || paused ? false : 1500,
  });

  const stopMut = useMutation({
    mutationFn: () => api.stopLiveTracking(initialSession.tracking_session_id),
    onSuccess: () => {
      setStopped(true);
      qc.invalidateQueries({ queryKey: ["live", "tracking", initialSession.tracking_session_id] });
    },
  });

  const results = q.data;
  const session = results?.session ?? initialSession;
  const metrics = results?.metrics;
  const protocols = results?.protocols;
  const topDests = results?.top_destinations ?? [];
  const behaviour = results?.current_behaviour;
  const evidence = results?.evidence ?? [];
  const modelStatus = results?.model_status;
  const networkVisibility = results?.network_visibility;
  const visibilityReason = results?.visibility_reason;
  const windowCount = results?.window_count ?? 0;
  const forecast = results?.forecast;
  const flaggedPackets: FlaggedPacket[] = results?.flagged_packets ?? [];
  const harmfulCount = results?.harmful_packet_count ?? 0;
  const suspiciousCount = results?.suspicious_packet_count ?? 0;
  const normalCount = results?.normal_packet_count ?? 0;

  const isLive = session.status === "LIVE" && !stopped;
  const isUnavailable = session.status === "UNAVAILABLE" || networkVisibility === "UNAVAILABLE";

  const availableProtocols = useMemo(() => {
    const set = new Set<string>();
    for (const pkt of flaggedPackets) {
      if (pkt.protocol) set.add(pkt.protocol.toUpperCase());
    }
    return ["ALL", ...Array.from(set).sort()];
  }, [flaggedPackets]);

  const filteredPackets = useMemo(() => {
    const needle = searchQuery.trim().toLowerCase();
    return flaggedPackets.filter((pkt) => {
      if (packetFilter !== "ALL" && pkt.verdict !== packetFilter) return false;
      if (protocolFilter !== "ALL" && pkt.protocol.toUpperCase() !== protocolFilter) return false;
      if (!needle) return true;
      return (
        pkt.src_ip.toLowerCase().includes(needle) ||
        pkt.dst_ip.toLowerCase().includes(needle) ||
        String(pkt.src_port).includes(needle) ||
        String(pkt.dst_port).includes(needle) ||
        pkt.threat_type.toLowerCase().includes(needle) ||
        pkt.reason.toLowerCase().includes(needle) ||
        (pkt.mitre_ref ?? "").toLowerCase().includes(needle)
      );
    });
  }, [flaggedPackets, packetFilter, protocolFilter, searchQuery]);

  const protocolSegments = useMemo(() => {
    if (!protocols) return [];
    const items = [
      { key: "TCP", count: protocols.tcp, color: "bg-accent-400", dot: "bg-accent-400" },
      { key: "UDP", count: protocols.udp, color: "bg-[#1d4ed8]", dot: "bg-[#1d4ed8]" },
      { key: "DNS", count: protocols.dns, color: "bg-risk-safe", dot: "bg-risk-safe" },
      { key: "HTTP/S", count: protocols.http_https, color: "bg-risk-medium", dot: "bg-risk-medium" },
      { key: "ICMP", count: protocols.icmp, color: "bg-risk-high", dot: "bg-risk-high" },
      { key: "Other", count: protocols.other, color: "bg-ink-muted", dot: "bg-ink-muted" },
    ].filter((item) => item.count > 0);
    const total = items.reduce((acc, item) => acc + item.count, 0);
    return items.map((item) => ({
      ...item,
      pct: total > 0 ? Math.round((item.count / total) * 100) : 0,
    }));
  }, [protocols]);

  const downloadReport = (format: "json" | "csv" = "json") => {
    const ts = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);

    if (format === "csv") {
      const escapeCSV = (val: unknown): string => {
        if (val === null || val === undefined) return "";
        const str = String(val);
        if (str.includes(",") || str.includes('"') || str.includes("\n") || str.includes("\r")) {
          return `"${str.replace(/"/g, '""')}"`;
        }
        return str;
      };

      const lines: string[] = [];
      lines.push("# === DRISHTI ENGINE LIVE PACKET FORENSICS REPORT ===");
      lines.push(`Report Type,${escapeCSV("DRISHTI_ENGINE_LIVE_TRAFFIC_ANALYSIS")}`);
      lines.push(`Generated At,${escapeCSV(new Date().toISOString())}`);
      lines.push(`Session ID,${escapeCSV(session.tracking_session_id)}`);
      lines.push(`Target IP,${escapeCSV(session.target_ip)}`);
      lines.push(`Target Hostname,${escapeCSV(session.target_hostname || "N/A")}`);
      lines.push(`Target MAC,${escapeCSV(session.target_mac || "N/A")}`);
      lines.push(`Status,${escapeCSV(session.status)}`);
      lines.push(`Capture Source,${escapeCSV(session.capture_source)}`);
      lines.push(`Started At,${escapeCSV(session.started_at)}`);
      lines.push(`Network Visibility,${escapeCSV(networkVisibility || "UNKNOWN")}`);
      if (visibilityReason) {
        lines.push(`Visibility Reason,${escapeCSV(visibilityReason)}`);
      }
      lines.push("");

      lines.push("# === TRAFFIC METRICS ===");
      lines.push("Metric,Value");
      if (metrics) {
        lines.push(`Packet Count,${escapeCSV(metrics.packet_count ?? 0)}`);
        lines.push(`Flow Count,${escapeCSV(metrics.flow_count ?? 0)}`);
        lines.push(`Byte Count,${escapeCSV(metrics.byte_count ?? 0)}`);
        lines.push(`Packets Per Second,${escapeCSV(metrics.packets_per_sec ?? 0)}`);
        lines.push(`Bytes Per Second,${escapeCSV(metrics.bytes_per_sec ?? 0)}`);
        lines.push(`Active Connections,${escapeCSV(metrics.active_connections ?? 0)}`);
      } else {
        lines.push("Status,No live metric data available");
      }
      lines.push(`Temporal Windows,${escapeCSV(windowCount)}`);
      lines.push("");

      lines.push("# === BEHAVIOUR & THREAT VERDICT ===");
      lines.push("Field,Value");
      if (behaviour) {
        lines.push(`Verdict,${escapeCSV(behaviour.verdict)}`);
        lines.push(`Confidence,${escapeCSV(behaviour.confidence ? `${(behaviour.confidence * 100).toFixed(1)}%` : "N/A")}`);
        lines.push(`Attack Category,${escapeCSV(behaviour.attack_category || "None")}`);
        lines.push(`Signals,${escapeCSV((behaviour.signals || []).join("; "))}`);
      }
      if (forecast?.is_available) {
        lines.push(`Forecast Risk Level,${escapeCSV(forecast.composite_risk_level)}`);
        lines.push(`Forecast Risk Score,${escapeCSV(forecast.composite_risk_score)}`);
        if (forecast.mitre_attack) {
          lines.push(`MITRE Technique,${escapeCSV(`${forecast.mitre_attack.technique_id} - ${forecast.mitre_attack.technique}`)}`);
          lines.push(`MITRE Tactic,${escapeCSV(`${forecast.mitre_attack.tactic_id} - ${forecast.mitre_attack.tactic}`)}`);
        }
      }
      lines.push("");

      lines.push("# === TOP DESTINATIONS ===");
      lines.push("Destination IP,Port,Protocol,Packets / Connections,Last Seen");
      if (topDests.length > 0) {
        topDests.forEach((dest) => {
          lines.push([
            escapeCSV(dest.destination_ip),
            escapeCSV(dest.destination_port),
            escapeCSV(dest.protocol),
            escapeCSV(dest.connection_count),
            escapeCSV(dest.last_seen || ""),
          ].join(","));
        });
      } else {
        lines.push("No destination records observed,,,,");
      }
      lines.push("");

      lines.push("# === INSPECTED PACKET LOG ===");
      lines.push("Packet ID,Timestamp,Verdict,Severity,Source IP,Source Port,Dest IP,Dest Port,Protocol,Flags,Length,Threat Type,MITRE Ref,Reason");
      flaggedPackets.forEach((p) => {
        lines.push([
          escapeCSV(p.id),
          escapeCSV(p.timestamp),
          escapeCSV(p.verdict),
          escapeCSV(p.severity),
          escapeCSV(p.src_ip),
          escapeCSV(p.src_port),
          escapeCSV(p.dst_ip),
          escapeCSV(p.dst_port),
          escapeCSV(p.protocol),
          escapeCSV(p.tcp_flags || ""),
          escapeCSV(p.length),
          escapeCSV(p.threat_type),
          escapeCSV(p.mitre_ref || ""),
          escapeCSV(p.reason),
        ].join(","));
      });

      const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `drishti-engine-packets-${session.target_ip}-${ts}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      return;
    }

    const report = {
      report_type: "DRISHTI_ENGINE_LIVE_TRAFFIC_ANALYSIS",
      generated_at: new Date().toISOString(),
      session,
      network_visibility: networkVisibility,
      visibility_reason: visibilityReason,
      metrics,
      protocols,
      top_destinations: topDests,
      current_behaviour: behaviour,
      forecast,
      evidence,
      packet_inspection: {
        harmful_count: harmfulCount,
        suspicious_count: suspiciousCount,
        normal_count: normalCount,
        packets: flaggedPackets,
      },
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `drishti-engine-packets-${session.target_ip}-${ts}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="live-packet-panel-title"
      className="fixed inset-0 z-[70] flex items-center justify-center bg-ink-primary/35 p-2 sm:p-5 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        className="animate-card-enter flex max-h-[92vh] w-full max-w-5xl flex-col overflow-hidden rounded-xl border border-edge-strong bg-surface-1 shadow-pop"
        onClick={(e) => e.stopPropagation()}
      >
        {/* ── Sticky Header ───────────────────────────────────────────────── */}
        <header className="flex flex-col gap-3 border-b border-hairline bg-surface-1 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div
              className={clsx(
                "flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border shadow-card",
                isLive
                  ? "border-accent-border bg-accent-wash text-accent-400"
                  : stopped
                  ? "border-hairline bg-surface-2 text-ink-muted"
                  : "border-[#fde68a] bg-[#fffbeb] text-risk-medium",
              )}
            >
              <Radio className="h-5 w-5" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="live-packet-panel-title"
                  className="font-display text-h3 font-bold tracking-tight text-ink-primary"
                >
                  Live Packet Transfer &amp; Forensics
                </h2>
                <StatusPill isLive={isLive} stopped={stopped} isUnavailable={isUnavailable} paused={paused} />
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-micro text-ink-secondary">
                <span>
                  Target: <strong className="font-semibold text-ink-primary">{session.target_hostname || session.target_ip}</strong>
                </span>
                <span className="font-mono text-accent-400">{session.target_ip}</span>
                {session.target_mac && <span className="font-mono text-ink-muted">{session.target_mac}</span>}
                <span className="text-ink-muted">Source: {session.capture_source}</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {isLive && (
              <button
                type="button"
                onClick={() => setPaused((p) => !p)}
                className="neu-interactive inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-hairline bg-surface-2 px-3 py-1.5 text-micro font-medium text-ink-primary hover:border-edge-strong sm:min-h-[36px]"
                title={paused ? "Resume 1.5s live refresh" : "Pause stream while inspecting packets"}
              >
                {paused ? (
                  <>
                    <Play className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                    Resume
                  </>
                ) : (
                  <>
                    <Pause className="h-3.5 w-3.5 text-ink-secondary" aria-hidden="true" />
                    Pause
                  </>
                )}
              </button>
            )}

            <div className="neu-inset inline-flex items-center rounded-lg p-0.5 text-micro font-medium">
              <span className="hidden items-center gap-1 pl-2.5 pr-1.5 text-ink-muted sm:inline-flex">
                <Download className="h-3 w-3 text-accent-400" aria-hidden="true" /> Export
              </span>
              <button
                type="button"
                onClick={() => downloadReport("json")}
                className="min-h-[36px] rounded-md px-2.5 py-1 text-ink-secondary transition-[background-color,color,transform] duration-[150ms] hover:bg-surface-1 hover:text-ink-primary active:scale-[0.97]"
                title="Download full analysis report as JSON"
              >
                JSON
              </button>
              <button
                type="button"
                onClick={() => downloadReport("csv")}
                className="min-h-[36px] rounded-md px-2.5 py-1 text-accent-400 transition-[background-color,color,transform] duration-[150ms] hover:bg-surface-1 hover:text-ink-primary active:scale-[0.97]"
                title="Download packet inspection table as CSV"
              >
                CSV
              </button>
            </div>

            {isLive && (
              <Button
                type="button"
                variant="danger"
                size="sm"
                className="min-h-[40px] sm:min-h-[36px]"
                onClick={() => stopMut.mutate()}
                disabled={stopMut.isPending}
              >
                <StopCircle className="h-3.5 w-3.5" aria-hidden="true" />
                Stop Capture
              </Button>
            )}

            <button
              type="button"
              onClick={onClose}
              className="flex min-h-[44px] min-w-[44px] items-center justify-center rounded-lg text-ink-muted transition-[background-color,color,transform] duration-[150ms] hover:bg-surface-2 hover:text-ink-primary active:scale-[0.97] sm:min-h-[36px] sm:min-w-[36px]"
              aria-label="Close packet forensics panel"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </header>

        {/* ── Scrollable Body ─────────────────────────────────────────────── */}
        <div className="scrollbar-thin flex-1 space-y-5 overflow-y-auto px-5 py-4">
          {/* Status / Error / Visibility Notices */}
          {q.isError && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#fecdd3] bg-[#fff1f2] p-3 text-small text-risk-critical">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <div>
                  <div className="font-semibold">Telemetry sync error</div>
                  <div className="text-micro text-ink-secondary">
                    Unable to reach the Drishti Engine live capture endpoint. Check that the backend service is running.
                  </div>
                </div>
              </div>
              <Button type="button" variant="ghost" size="sm" onClick={() => q.refetch()}>
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Retry
              </Button>
            </div>
          )}

          {((session.status_message && networkVisibility !== "VISIBLE") ||
            (visibilityReason && networkVisibility !== "VISIBLE")) && (
            <div className="flex items-start gap-2.5 rounded-lg border border-[#fde68a] bg-[#fffbeb] p-3 text-small text-risk-medium">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
              <div>
                <div className="font-semibold">Capture visibility notice ({networkVisibility ?? "LIMITED"})</div>
                <div className="mt-0.5 text-micro text-ink-secondary">
                  {visibilityReason || session.status_message}
                </div>
              </div>
            </div>
          )}

          {/* ── Volumetric Packet Transfer Metrics ────────────────────────── */}
          <section aria-label="Live packet transfer metrics">
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
              <MetricTile label="Total packets" value={(metrics?.packet_count ?? 0).toLocaleString()} />
              <MetricTile label="Active flows" value={(metrics?.flow_count ?? 0).toLocaleString()} />
              <MetricTile label="Data transferred" value={formatBytes(metrics?.byte_count ?? 0)} />
              <MetricTile
                label="Packet rate"
                value={`${metrics?.packets_per_sec ?? 0}/s`}
                tone="accent"
              />
              <MetricTile
                label="Throughput"
                value={`${formatBytes(metrics?.bytes_per_sec ?? 0)}/s`}
                tone="accent"
              />
              <MetricTile label="Connections" value={(metrics?.active_connections ?? 0).toLocaleString()} />
            </div>

            {/* Protocol Proportion Strip */}
            <div className="mt-3 rounded-xl border border-hairline bg-surface-2 px-4 py-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-micro font-semibold text-ink-primary">
                  <Network className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                  <span>Protocol transfer breakdown</span>
                </div>
                <div className="flex items-center gap-2 text-micro text-ink-muted">
                  <Clock className="h-3 w-3" aria-hidden="true" />
                  <span>Started {new Date(session.started_at).toLocaleTimeString()}</span>
                  {networkVisibility && (
                    <span>
                      · Visibility: <strong className="text-ink-primary">{networkVisibility}</strong>
                    </span>
                  )}
                </div>
              </div>

              {protocolSegments.length > 0 ? (
                <>
                  <div className="mt-2.5 flex h-2 w-full overflow-hidden rounded-full bg-bg-inset">
                    {protocolSegments.map((seg) => (
                      <div
                        key={seg.key}
                        className={clsx(seg.color, "h-full transition-[width] duration-300")}
                        style={{ width: `${Math.max(seg.pct, 2)}%` }}
                        title={`${seg.key}: ${seg.count} packets (${seg.pct}%)`}
                      />
                    ))}
                  </div>
                  <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-micro">
                    {protocolSegments.map((seg) => (
                      <div key={seg.key} className="flex items-center gap-1.5 tabular-nums">
                        <span className={clsx("h-2 w-2 rounded-full", seg.dot)} aria-hidden="true" />
                        <span className="font-medium text-ink-primary">{seg.key}</span>
                        <span className="font-mono text-ink-secondary">
                          {seg.count} ({seg.pct}%)
                        </span>
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <p className="mt-2 text-micro text-ink-muted">
                  Waiting for packets on {session.target_ip}. Protocol distribution updates as traffic is observed.
                </p>
              )}
            </div>
          </section>

          {/* ── Workspace Tabs ────────────────────────────────────────────── */}
          <div className="border-b border-hairline">
            <div role="tablist" aria-label="Forensic views" className="-mb-px flex flex-wrap gap-1">
              <TabButton
                active={activeTab === "packets"}
                onClick={() => setActiveTab("packets")}
                label="Packet stream"
                count={flaggedPackets.length}
                alertCount={harmfulCount}
              />
              <TabButton
                active={activeTab === "forecast"}
                onClick={() => setActiveTab("forecast")}
                label="Drishti Engine forecast"
                badge={behaviour?.verdict && behaviour.verdict !== "INSUFFICIENT_DATA" ? behaviour.verdict : undefined}
              />
              <TabButton
                active={activeTab === "destinations"}
                onClick={() => setActiveTab("destinations")}
                label="Peers & evidence"
                count={topDests.length}
              />
            </div>
          </div>

          {/* ── Tab 1: Live Packet Stream & DPI ──────────────────────────── */}
          {activeTab === "packets" && (
            <section aria-label="Live packet inspection stream" className="space-y-3">
              {/* Filter & Search Bar */}
              <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center lg:justify-between">
                {/* Connected Segmented Control for Verdicts */}
                <div
                  role="group"
                  aria-label="Filter packets by verdict"
                  className="neu-inset inline-flex flex-wrap items-center gap-1 rounded-lg p-1 text-micro"
                >
                  {(
                    [
                      { id: "ALL", label: "All", count: flaggedPackets.length },
                      { id: "HARMFUL", label: "Harmful", count: harmfulCount },
                      { id: "SUSPICIOUS", label: "Suspicious", count: suspiciousCount },
                      { id: "NORMAL", label: "Normal", count: normalCount },
                    ] as const
                  ).map((item) => {
                    const selected = packetFilter === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        aria-pressed={selected}
                        onClick={() => setPacketFilter(item.id)}
                        className={clsx(
                          "min-h-[34px] rounded-md px-2.5 py-1 font-medium tabular-nums transition-[background-color,color,box-shadow,transform] duration-[150ms] active:scale-[0.97]",
                          selected
                            ? "bg-surface-1 text-ink-primary shadow-card"
                            : "text-ink-muted hover:text-ink-primary",
                        )}
                      >
                        {item.label}{" "}
                        <span
                          className={clsx(
                            "ml-1 font-mono text-[11px]",
                            item.id === "HARMFUL" && item.count > 0
                              ? "font-semibold text-risk-critical"
                              : item.id === "SUSPICIOUS" && item.count > 0
                              ? "font-semibold text-risk-medium"
                              : "text-ink-muted",
                          )}
                        >
                          {item.count}
                        </span>
                      </button>
                    );
                  })}
                </div>

                {/* Search & Protocol Select */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex-1 sm:w-56 sm:flex-initial">
                    <label htmlFor="packet-search-input" className="sr-only">
                      Search packets by IP, port, or threat type
                    </label>
                    <Search
                      className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-muted"
                      aria-hidden="true"
                    />
                    <input
                      id="packet-search-input"
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Filter IP, port, threat..."
                      className="neu-inset min-h-[38px] w-full rounded-lg border border-hairline pl-8 pr-3 text-micro text-ink-primary placeholder:text-ink-muted focus:border-accent-500 focus:bg-surface-1 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label htmlFor="packet-protocol-select" className="sr-only">
                      Filter by protocol
                    </label>
                    <select
                      id="packet-protocol-select"
                      value={protocolFilter}
                      onChange={(e) => setProtocolFilter(e.target.value)}
                      className="neu-inset min-h-[38px] rounded-lg border border-hairline px-2.5 py-1.5 text-micro font-medium text-ink-primary focus:border-accent-500 focus:bg-surface-1 focus:outline-none"
                    >
                      {availableProtocols.map((proto) => (
                        <option key={proto} value={proto}>
                          {proto === "ALL" ? "All protocols" : proto}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              </div>

              {/* Packet List Container */}
              {q.isLoading && !results ? (
                <div className="flex items-center justify-center gap-2 rounded-xl border border-hairline bg-surface-2 py-10 text-small text-ink-secondary">
                  <RefreshCw className="h-4 w-4 animate-spin text-accent-400" aria-hidden="true" />
                  <span>Initializing packet capture stream for {session.target_ip}...</span>
                </div>
              ) : flaggedPackets.length === 0 ? (
                <div className="rounded-xl border border-hairline bg-surface-2 px-4 py-8 text-center">
                  <p className="text-small font-medium text-ink-primary">No packets captured yet</p>
                  <p className="mt-1 text-micro text-ink-secondary">
                    Packets involving <span className="font-mono">{session.target_ip}</span> will stream here automatically with L3/L4/L7 inspection verdicts.
                  </p>
                </div>
              ) : filteredPackets.length === 0 ? (
                <div className="rounded-xl border border-hairline bg-surface-2 px-4 py-8 text-center">
                  <p className="text-small font-medium text-ink-primary">No packets match current filters</p>
                  <p className="mt-1 text-micro text-ink-secondary">
                    Try clearing the verdict filter, protocol selector, or search text.
                  </p>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="mt-3"
                    onClick={() => {
                      setPacketFilter("ALL");
                      setProtocolFilter("ALL");
                      setSearchQuery("");
                    }}
                  >
                    Clear filters
                  </Button>
                </div>
              ) : (
                <div className="overflow-hidden rounded-xl border border-hairline bg-surface-1">
                  <div className="scrollbar-thin max-h-[26rem] divide-y divide-hairline overflow-y-auto">
                    {filteredPackets.map((pkt) => (
                      <PacketRow
                        key={pkt.id}
                        pkt={pkt}
                        targetIp={session.target_ip}
                        isExpanded={expandedPacketId === pkt.id}
                        onToggle={() => setExpandedPacketId((cur) => (cur === pkt.id ? null : pkt.id))}
                      />
                    ))}
                  </div>
                </div>
              )}
            </section>
          )}

          {/* ── Tab 2: Drishti Engine Behavior & Forecasting ────────────── */}
          {activeTab === "forecast" && (
            <section aria-label="Drishti Engine behavioral analysis and forecast" className="space-y-4">
              {/* Current Behavior + Signals */}
              <div className="rounded-xl border border-hairline bg-surface-2 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
                  <div className="flex items-center gap-2">
                    <Shield className="h-4 w-4 text-accent-400" aria-hidden="true" />
                    <h3 className="font-display text-small font-semibold text-ink-primary">
                      Current traffic behavior
                    </h3>
                  </div>
                  {behaviour && (
                    <VerdictBadge
                      verdict={behaviour.verdict}
                      confidence={behaviour.confidence}
                      category={behaviour.attack_category}
                    />
                  )}
                </div>
                <div className="mt-3">
                  <div className="text-micro font-medium text-ink-muted">Observed traffic signals</div>
                  {behaviour?.signals && behaviour.signals.length > 0 ? (
                    <ul className="mt-2 space-y-1.5 text-micro text-ink-secondary">
                      {behaviour.signals.map((sig, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-accent-400" aria-hidden="true" />
                          <span>{sig}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-1.5 text-micro text-ink-muted">
                      Collecting packet flow baselines before classifying current device behavior.
                    </p>
                  )}
                </div>
              </div>

              {/* Multi-step Trajectory Forecast */}
              <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-3">
                  <div className="flex items-center gap-2">
                    <TrendingUp className="h-4 w-4 text-accent-400" aria-hidden="true" />
                    <h3 className="font-display text-small font-semibold text-ink-primary">
                      Drishti Engine multi-step forecast
                    </h3>
                    <span className="text-micro text-ink-muted">
                      ({windowCount > 0 ? `${windowCount} / 5 observation windows` : "10s window / 5s stride"})
                    </span>
                  </div>
                  {forecast?.is_available && (
                    <span
                      className={clsx(
                        "rounded-md border px-2.5 py-0.5 text-micro font-semibold tabular-nums",
                        forecast.composite_risk_level === "CRITICAL" || forecast.composite_risk_level === "HIGH"
                          ? "border-[#fecdd3] bg-[#fff1f2] text-risk-critical"
                          : forecast.composite_risk_level === "MEDIUM"
                          ? "border-[#fde68a] bg-[#fffbeb] text-risk-medium"
                          : "border-accent-border bg-accent-wash text-risk-safe",
                      )}
                      title={forecast.risk_formula}
                    >
                      {forecast.composite_risk_level} risk ({Math.round(forecast.composite_risk_score)}/100)
                    </span>
                  )}
                </div>

                {forecast?.is_available && forecast.horizon_steps && forecast.horizon_steps.length > 0 ? (
                  <>
                    <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
                      {forecast.horizon_steps.map((step, idx) => (
                        <div key={idx} className="rounded-lg border border-hairline bg-surface-2 p-3">
                          <div className="flex items-center justify-between text-micro">
                            <span className="font-mono font-semibold text-accent-400">{step.step}</span>
                            <span className="text-ink-muted">{step.status_label}</span>
                          </div>
                          <div className="mt-1.5 text-small font-semibold text-ink-primary">
                            {step.state.replace(/_/g, " ")}
                          </div>
                          <div className="mt-2 flex items-center justify-between text-micro tabular-nums">
                            <span className="text-ink-muted">Probability</span>
                            <span className="font-semibold text-ink-primary">
                              {Math.round(step.probability * 100)}%
                            </span>
                          </div>
                          <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-bg-inset">
                            <div
                              className="h-full rounded-full bg-accent-500 transition-[width] duration-300"
                              style={{ width: `${Math.min(100, Math.round(step.probability * 100))}%` }}
                            />
                          </div>
                          {step.contributing_signals?.[0] && (
                            <p className="mt-2 border-t border-hairline pt-1.5 text-[11px] text-ink-secondary">
                              {step.contributing_signals[0]}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>

                    <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div className="rounded-lg border border-hairline bg-surface-2 p-3">
                        <div className="flex items-center justify-between border-b border-hairline pb-1.5 text-micro">
                          <span className="font-semibold text-ink-primary">Forecast contributors</span>
                          {forecast.explainability?.state_transition && (
                            <span className="font-mono text-accent-400">
                              {forecast.explainability.state_transition}
                            </span>
                          )}
                        </div>
                        <ul className="mt-2 space-y-1 text-micro text-ink-secondary">
                          {forecast.explainability?.top_signals.map((sig, idx) => (
                            <li key={idx} className="flex items-start gap-1.5">
                              <span className="text-accent-400">•</span>
                              <span>{sig}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      <div className="rounded-lg border border-hairline bg-surface-2 p-3">
                        <div className="flex items-center justify-between border-b border-hairline pb-1.5 text-micro">
                          <span className="font-semibold text-ink-primary">MITRE ATT&amp;CK mapping</span>
                          {forecast.mitre_attack && (
                            <span className="font-semibold text-risk-critical tabular-nums">
                              {Math.round(forecast.mitre_attack.confidence * 100)}% match
                            </span>
                          )}
                        </div>
                        {forecast.mitre_attack ? (
                          <dl className="mt-2 space-y-1.5 text-micro">
                            <div className="flex items-center justify-between gap-2">
                              <dt className="text-ink-muted">Tactic</dt>
                              <dd className="font-medium text-ink-primary">
                                {forecast.mitre_attack.tactic} ({forecast.mitre_attack.tactic_id})
                              </dd>
                            </div>
                            <div className="flex items-center justify-between gap-2">
                              <dt className="text-ink-muted">Technique</dt>
                              <dd className="font-mono font-semibold text-accent-400">
                                {forecast.mitre_attack.technique} ({forecast.mitre_attack.technique_id})
                              </dd>
                            </div>
                            {forecast.mitre_attack.capec_id && (
                              <div className="flex items-center justify-between gap-2 border-t border-hairline pt-1.5">
                                <dt className="text-ink-muted">CAPEC</dt>
                                <dd className="text-risk-medium">
                                  {forecast.mitre_attack.capec_name} ({forecast.mitre_attack.capec_id})
                                </dd>
                              </div>
                            )}
                          </dl>
                        ) : (
                          <p className="mt-2 text-micro text-ink-muted">
                            Traffic aligns with nominal baseline. No adversarial technique mapped.
                          </p>
                        )}
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="mt-3 rounded-lg border border-hairline bg-surface-2 p-4 text-center">
                    <div className="text-small font-medium text-ink-primary">
                      {forecast?.status || "Collecting temporal history"}
                    </div>
                    <p className="mt-1 text-micro text-ink-muted">
                      Drishti Engine requires at least 2 consecutive 10-second windows to generate multi-step horizon forecasts.
                    </p>
                  </div>
                )}

                {modelStatus && (
                  <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-hairline pt-3 text-micro text-ink-muted">
                    <span className="font-medium text-ink-secondary">Drishti Engine models:</span>
                    <span className="font-mono text-ink-primary">LSTM ({modelStatus.lstm})</span>
                    <span>·</span>
                    <span className="font-mono text-ink-primary">Transformer ({modelStatus.transformer})</span>
                    <span>·</span>
                    <span className="font-mono text-ink-primary">GNN ({modelStatus.gnn})</span>
                    <span>·</span>
                    <span className="font-mono text-ink-primary">Fusion ({modelStatus.fusion})</span>
                  </div>
                )}
              </div>
            </section>
          )}

          {/* ── Tab 3: Destinations & Evidence ───────────────────────────── */}
          {activeTab === "destinations" && (
            <section aria-label="Observed destinations and forensic evidence" className="space-y-4">
              <div className="rounded-xl border border-hairline bg-surface-1 p-4">
                <div className="flex items-center justify-between border-b border-hairline pb-2.5">
                  <div className="flex items-center gap-2">
                    <Globe className="h-4 w-4 text-accent-400" aria-hidden="true" />
                    <h3 className="font-display text-small font-semibold text-ink-primary">
                      Observed remote peers ({topDests.length})
                    </h3>
                  </div>
                  <span className="text-micro text-ink-muted">Isolated to {session.target_ip}</span>
                </div>

                {topDests.length === 0 ? (
                  <p className="py-6 text-center text-micro text-ink-muted">
                    No outbound or inbound peer destinations recorded yet.
                  </p>
                ) : (
                  <div className="mt-2 overflow-x-auto">
                    <table className="w-full text-left text-micro">
                      <thead>
                        <tr className="border-b border-hairline text-ink-muted">
                          <th className="py-2 pr-3 font-medium">Destination IP</th>
                          <th className="py-2 pr-3 font-medium">Port</th>
                          <th className="py-2 pr-3 font-medium">Protocol</th>
                          <th className="py-2 pr-3 font-medium">Packets / Conns</th>
                          <th className="py-2 text-right font-medium">Last seen</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-hairline tabular-nums">
                        {topDests.map((dest, i) => (
                          <tr key={`${dest.destination_ip}:${dest.destination_port}:${i}`} className="hover:bg-surface-2">
                            <td className="py-2 pr-3 font-mono font-medium text-ink-primary">{dest.destination_ip}</td>
                            <td className="py-2 pr-3 font-mono text-accent-400">{dest.destination_port}</td>
                            <td className="py-2 pr-3 text-ink-secondary">{dest.protocol}</td>
                            <td className="py-2 pr-3 font-semibold text-ink-primary">{dest.connection_count}</td>
                            <td className="py-2 text-right text-ink-muted">
                              {dest.last_seen ? new Date(dest.last_seen).toLocaleTimeString() : "No timestamp"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-hairline bg-surface-1 p-4">
                <div className="flex items-center justify-between border-b border-hairline pb-2.5">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="h-4 w-4 text-accent-400" aria-hidden="true" />
                    <h3 className="font-display text-small font-semibold text-ink-primary">
                      Traffic evidence ledger ({evidence.length})
                    </h3>
                  </div>
                </div>
                {evidence.length === 0 ? (
                  <p className="py-6 text-center text-micro text-ink-muted">No evidence records logged yet.</p>
                ) : (
                  <div className="mt-2.5 divide-y divide-hairline">
                    {evidence.map((ev, i) => (
                      <div key={i} className="flex flex-wrap items-center justify-between gap-2 py-2 text-micro">
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] font-medium text-accent-400 border border-hairline">
                            {ev.evidence_type}
                          </span>
                          <span className="font-mono font-medium text-ink-primary">
                            {String(ev.details?.destination_ip ?? "")}:{String(ev.details?.destination_port ?? "")}
                          </span>
                          <span className="text-ink-muted">({String(ev.details?.protocol ?? "")})</span>
                        </div>
                        <div className="flex items-center gap-3 text-ink-muted">
                          <span>Source: <strong className="text-ink-secondary">{ev.source}</strong></span>
                          <span className="font-medium text-risk-safe">{ev.confidence}</span>
                          <span>{new Date(ev.observed_at).toLocaleTimeString()}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </section>
          )}
        </div>

        {/* ── Sticky Footer ───────────────────────────────────────────────── */}
        <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-hairline bg-surface-2 px-5 py-3">
          <div className="text-micro text-ink-secondary">
            {isLive ? (
              paused ? (
                <span className="flex items-center gap-1.5 text-risk-medium font-medium">
                  <Pause className="h-3.5 w-3.5" aria-hidden="true" /> Stream paused for inspection
                </span>
              ) : (
                <span className="flex items-center gap-1.5 text-risk-safe font-medium">
                  <RefreshCw className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" aria-hidden="true" />
                  Live packet aggregation active (1.5s interval)
                </span>
              )
            ) : (
              <span>Capture stopped. Session forensics preserved.</span>
            )}
          </div>
          <Button type="button" variant="ghost" size="sm" onClick={onClose}>
            Close panel
          </Button>
        </footer>
      </div>
    </div>
  );
}

function StatusPill({
  isLive,
  stopped,
  isUnavailable,
  paused,
}: {
  isLive: boolean;
  stopped: boolean;
  isUnavailable: boolean;
  paused: boolean;
}) {
  if (isLive && paused) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#fde68a] bg-[#fffbeb] px-2.5 py-0.5 text-[11px] font-semibold text-risk-medium">
        Paused
      </span>
    );
  }
  if (isLive) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-accent-border bg-accent-wash px-2.5 py-0.5 text-[11px] font-semibold text-risk-safe">
        <span className="h-1.5 w-1.5 rounded-full bg-risk-safe" aria-hidden="true" />
        Live capture
      </span>
    );
  }
  if (stopped) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-hairline bg-surface-2 px-2.5 py-0.5 text-[11px] font-medium text-ink-muted">
        Stopped
      </span>
    );
  }
  if (isUnavailable) {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#fde68a] bg-[#fffbeb] px-2.5 py-0.5 text-[11px] font-semibold text-risk-medium">
        Capture unavailable
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[#fecdd3] bg-[#fff1f2] px-2.5 py-0.5 text-[11px] font-semibold text-risk-critical">
      Error
    </span>
  );
}

function MetricTile({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: string | number;
  tone?: "default" | "accent";
}) {
  return (
    <div className="neu-card rounded-xl px-3.5 py-2.5">
      <div className="text-[11px] font-medium text-ink-muted">{label}</div>
      <div
        className={clsx(
          "mt-1 font-display text-lg font-bold tabular-nums",
          tone === "accent" ? "text-accent-400" : "text-ink-primary",
        )}
      >
        {value}
      </div>
    </div>
  );
}

function TabButton({
  active,
  onClick,
  label,
  count,
  alertCount,
  badge,
}: {
  active: boolean;
  onClick: () => void;
  label: string;
  count?: number;
  alertCount?: number;
  badge?: string;
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={clsx(
        "inline-flex min-h-[40px] items-center gap-2 border-b-2 px-3 py-2 text-small font-medium transition-[color,border-color,transform] duration-[150ms] active:scale-[0.98]",
        active
          ? "border-accent-400 text-ink-primary"
          : "border-transparent text-ink-muted hover:text-ink-primary",
      )}
    >
      <span>{label}</span>
      {typeof count === "number" && (
        <span className="rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-ink-secondary">
          {count}
        </span>
      )}
      {typeof alertCount === "number" && alertCount > 0 && (
        <span className="rounded-md bg-[#fff1f2] px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums text-risk-critical">
          {alertCount} flagged
        </span>
      )}
      {badge && (
        <span className="rounded-md bg-accent-wash px-1.5 py-0.5 text-[11px] font-semibold text-accent-400">
          {badge}
        </span>
      )}
    </button>
  );
}

function PacketRow({
  pkt,
  targetIp,
  isExpanded,
  onToggle,
}: {
  pkt: FlaggedPacket;
  targetIp: string;
  isExpanded: boolean;
  onToggle: () => void;
}) {
  const isHarmful = pkt.verdict === "HARMFUL";
  const isSuspicious = pkt.verdict === "SUSPICIOUS";
  const isOutbound = pkt.src_ip === targetIp;

  return (
    <div
      className={clsx(
        "transition-[background-color] duration-[150ms]",
        isHarmful
          ? "bg-[#fff1f2]/65"
          : isSuspicious
          ? "bg-[#fffbeb]/70"
          : "bg-surface-1",
      )}
    >
      <button
        type="button"
        aria-expanded={isExpanded}
        onClick={onToggle}
        className="flex w-full flex-col gap-2 px-4 py-3 text-left transition-[background-color] duration-[150ms] hover:bg-surface-2/80 sm:flex-row sm:items-center sm:justify-between"
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-[11px] tabular-nums text-ink-muted">
            {new Date(pkt.timestamp).toLocaleTimeString()}
          </span>

          {isHarmful ? (
            <span className="inline-flex items-center gap-1 rounded-md border border-[#fecdd3] bg-[#fff1f2] px-2 py-0.5 text-[11px] font-semibold text-risk-critical">
              <AlertOctagon className="h-3 w-3" aria-hidden="true" />
              Harmful
            </span>
          ) : isSuspicious ? (
            <span className="inline-flex items-center gap-1 rounded-md border border-[#fde68a] bg-[#fffbeb] px-2 py-0.5 text-[11px] font-semibold text-risk-medium">
              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              Suspicious
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 rounded-md border border-accent-border bg-accent-wash px-2 py-0.5 text-[11px] font-semibold text-risk-safe">
              <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
              Normal
            </span>
          )}

          <span className="rounded bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-ink-primary border border-hairline">
            {pkt.protocol}
          </span>

          {pkt.tcp_flags && (
            <span className="rounded bg-bg-inset px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary">
              {pkt.tcp_flags}
            </span>
          )}

          <span
            className="inline-flex items-center gap-1 font-mono text-micro text-ink-primary"
            title={isOutbound ? "Outbound packet" : "Inbound packet"}
          >
            {isOutbound ? (
              <ArrowUpRight className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
            ) : (
              <ArrowDownLeft className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
            )}
            <span className={pkt.src_ip === targetIp ? "font-semibold text-accent-400" : ""}>
              {pkt.src_ip}:{pkt.src_port}
            </span>
            <span className="text-ink-muted">-&gt;</span>
            <span className={pkt.dst_ip === targetIp ? "font-semibold text-accent-400" : ""}>
              {pkt.dst_ip}:{pkt.dst_port}
            </span>
          </span>
        </div>

        <div className="flex items-center justify-between gap-2.5 sm:justify-end">
          <span className="text-micro font-medium text-ink-secondary">{pkt.threat_type}</span>
          {pkt.mitre_ref && (
            <span className="rounded border border-hairline bg-surface-2 px-1.5 py-0.5 font-mono text-[11px] text-ink-secondary">
              {pkt.mitre_ref}
            </span>
          )}
          <span className="font-mono text-[11px] tabular-nums text-ink-muted">
            {pkt.length} B
          </span>
          {isExpanded ? (
            <ChevronUp className="h-4 w-4 text-ink-muted" aria-hidden="true" />
          ) : (
            <ChevronDown className="h-4 w-4 text-ink-muted" aria-hidden="true" />
          )}
        </div>
      </button>

      {isExpanded && (
        <div className="border-t border-hairline bg-surface-2 px-4 py-3 text-micro space-y-2.5">
          <div>
            <div className="font-semibold text-ink-primary">Forensic inspection detail</div>
            <p className="mt-0.5 leading-relaxed text-ink-secondary">{pkt.reason}</p>
          </div>

          {pkt.remediation_hint && (
            <div>
              <div className="font-semibold text-accent-400">Recommended SOC remediation</div>
              <div className="neu-inset mt-1 rounded-lg px-3 py-2 font-mono text-[11px] text-ink-primary">
                {pkt.remediation_hint}
              </div>
            </div>
          )}

          {pkt.payload_preview && (
            <div>
              <div className="font-semibold text-ink-primary">Packet payload preview</div>
              <pre className="neu-inset scrollbar-thin mt-1 max-h-28 overflow-x-auto rounded-lg p-2.5 font-mono text-[11px] text-ink-secondary">
                {pkt.payload_preview}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function VerdictBadge({
  verdict,
  confidence,
  category,
}: {
  verdict: string;
  confidence: number;
  category?: string | null;
}) {
  let cls = "border-accent-border bg-accent-wash text-risk-safe";
  if (verdict === "ANOMALOUS") {
    cls = "border-[#fecdd3] bg-[#fff1f2] text-risk-critical";
  } else if (verdict === "SUSPICIOUS") {
    cls = "border-[#fde68a] bg-[#fffbeb] text-risk-medium";
  } else if (verdict === "INSUFFICIENT_DATA") {
    cls = "border-hairline bg-surface-1 text-ink-muted";
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      {category && (
        <span className="rounded-md border border-[#fecdd3] bg-[#fff1f2] px-2 py-0.5 text-[11px] font-semibold text-risk-critical">
          {category}
        </span>
      )}
      <span className={clsx("rounded-md border px-2.5 py-0.5 text-[11px] font-semibold tabular-nums", cls)}>
        {verdict} ({Math.round(confidence * 100)}%)
      </span>
    </div>
  );
}
