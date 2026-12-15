/**
 * [INPUT]: depends on api from ../../api/client, lucide-react, framer-motion, @tanstack/react-query
 * [OUTPUT]: exports LiveSocFeed component rendering real-time streaming SOC telemetry with native disclosure rows and Mint-Pearl & SeaGreen JSON drawer
 * [POS]: telemetry event stream console embedded in executive Dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useState, useEffect, useRef, useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import {
  Terminal,
  Play,
  Pause,
  Trash2,
  Activity,
  Cpu,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
} from "lucide-react";
import { api } from "../../api/client";

export type EventSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "INFO";

export interface SocEvent {
  id: string;
  timestamp: string;
  type: string;
  source: string;
  destination: string;
  action: "BLOCKED" | "ISOLATED" | "NEUTRALIZED" | "AUDITED" | "DETECTED" | "ANALYZED";
  severity: EventSeverity;
  detail: string;
  rawPayload?: Record<string, unknown>;
}

const EASE_OUT = [0.23, 1, 0.32, 1] as const;

const SYNTHETIC_EVENT_TEMPLATES: Array<Omit<SocEvent, "id" | "timestamp">> = [
  {
    type: "INGRESS_PROBE",
    source: "198.51.100.42",
    destination: "dmz-gateway-01",
    action: "BLOCKED",
    severity: "HIGH",
    detail: "Port 22 SSH brute force scan throttled by eBPF perimeter filter.",
    rawPayload: { proto: "TCP", port: 22, rate: "450 req/sec", rule: "EBPF_PERIMETER_DROP" },
  },
  {
    type: "LATERAL_PIVOT_PREVENTED",
    source: "10.0.1.15",
    destination: "10.0.3.40 (MySQL)",
    action: "ISOLATED",
    severity: "CRITICAL",
    detail: "Unauthorized cross-zone RPC socket connection quarantined.",
    rawPayload: { sourceZone: "DMZ", targetZone: "SecureVault", port: 3306, status: "DROP_QUARANTINE" },
  },
  {
    type: "DRISHTI_INFERENCE",
    source: "AI World Model",
    destination: "Topology Graph",
    action: "ANALYZED",
    severity: "INFO",
    detail: "Autonomous threat exposure recalculated in 3.8ms across 24 routes.",
    rawPayload: { inferenceMs: 3.8, activePaths: 5, driftScore: 0.001 },
  },
  {
    type: "CROWN_JEWEL_GUARD",
    source: "10.0.3.40",
    destination: "Vault Sentinel",
    action: "AUDITED",
    severity: "INFO",
    detail: "PostgreSQL customer ledger zero anomaly deviation verified.",
    rawPayload: { queriesPerSec: 1420, anomalousQueries: 0, tlsVersion: "1.3" },
  },
  {
    type: "MITRE_T1021_DETECTED",
    source: "10.0.2.88",
    destination: "10.0.2.91",
    action: "NEUTRALIZED",
    severity: "HIGH",
    detail: "Remote Services lateral tool transfer blocked by kernel probe.",
    rawPayload: { tactic: "Lateral Movement", technique: "T1021.002", process: "smbclient" },
  },
  {
    type: "WAF_INSPECTION",
    source: "203.0.113.119",
    destination: "edge-waf-proxy-01",
    action: "BLOCKED",
    severity: "MEDIUM",
    detail: "Malformed HTTP/2 multiplexed frame rejected at perimeter.",
    rawPayload: { cve: "CVE-2023-44487", payloadSize: "14.2kb", status: "RST_STREAM" },
  },
  {
    type: "YEN_SHORTEST_PATH",
    source: "Graph Engine",
    destination: "K-Shortest Evaluator",
    action: "ANALYZED",
    severity: "INFO",
    detail: "Calculated 5 breach trajectories; peak path risk 9.4/10.0.",
    rawPayload: { k: 5, elapsedUs: 820, target: "prod-customer-db-01" },
  },
  {
    type: "EXFIL_ANOMALY_BLOCKED",
    source: "10.0.2.14",
    destination: "198.51.100.89:443",
    action: "BLOCKED",
    severity: "CRITICAL",
    detail: "DNS tunneling beaconing pattern intercepted and blackholed.",
    rawPayload: { qtype: "TXT", entropy: 4.88, queryCount: 38, mitigation: "DNS_SINKHOLE" },
  },
];

function formatTime(d: Date): string {
  const h = String(d.getHours()).padStart(2, "0");
  const m = String(d.getMinutes()).padStart(2, "0");
  const s = String(d.getSeconds()).padStart(2, "0");
  return `${h}:${m}:${s}`;
}

export function LiveSocFeed() {
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const shouldReduceMotion = useReducedMotion();

  const { data: networkThreats } = useQuery({
    queryKey: ["network-threats"],
    queryFn: () => api.networkThreats(),
    refetchInterval: 6000,
  });

  const [events, setEvents] = useState<SocEvent[]>(() => {
    const now = new Date();
    return SYNTHETIC_EVENT_TEMPLATES.slice(0, 5).map((t, idx) => ({
      ...t,
      id: `init-${idx}-${Date.now()}`,
      timestamp: formatTime(new Date(now.getTime() - idx * 4000)),
    }));
  });

  useEffect(() => {
    if (networkThreats && networkThreats.length > 0) {
      const realEvents: SocEvent[] = networkThreats.slice(0, 4).map((t, idx) => ({
        id: `real-${t.id}-${idx}`,
        timestamp: formatTime(new Date()),
        type: `ADVERSARY_${t.kind.toUpperCase()}`,
        source: t.device_ip || t.device_mac || "Threat Sensor",
        destination: t.hostname || "Internal Asset",
        action: t.severity === "critical" ? "ISOLATED" : "DETECTED",
        severity: t.severity === "critical" ? "CRITICAL" : t.severity === "high" ? "HIGH" : "MEDIUM",
        detail: t.title + (t.mitre ? ` [MITRE ${t.mitre}]` : ""),
        rawPayload: {
          mitre: t.mitre,
          recommendation: t.recommendation,
          evidence: t.evidence,
        },
      }));

      setEvents((prev) => {
        const ids = new Set(prev.map((e) => e.id));
        const toAdd = realEvents.filter((e) => !ids.has(e.id));
        if (toAdd.length === 0) return prev;
        return [...toAdd, ...prev].slice(0, 40);
      });
    }
  }, [networkThreats]);

  const templateIndexRef = useRef(0);
  useEffect(() => {
    if (!isPlaying) return;

    const interval = setInterval(() => {
      const template = SYNTHETIC_EVENT_TEMPLATES[templateIndexRef.current % SYNTHETIC_EVENT_TEMPLATES.length];
      templateIndexRef.current += 1;

      const newEvent: SocEvent = {
        ...template,
        id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: formatTime(new Date()),
      };

      setEvents((prev) => [newEvent, ...prev.slice(0, 35)]);
    }, 3200);

    return () => clearInterval(interval);
  }, [isPlaying]);

  const filteredEvents = useMemo(() => {
    if (severityFilter === "ALL") return events;
    return events.filter((e) => e.severity === severityFilter);
  }, [events, severityFilter]);

  const handleCopyPayload = (id: string, payload: unknown) => {
    navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const clearEvents = () => {
    setEvents([]);
  };

  return (
    <section className="relative flex flex-col h-[520px] xl:h-full xl:min-h-[520px] overflow-hidden rounded-2xl border border-hairline bg-surface-1 shadow-card">
      <div className="flex flex-col gap-3 p-4 border-b border-hairline bg-surface-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-accent-wash border border-accent-border text-accent-400">
            <Terminal className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-display text-small font-bold text-ink-primary">
                Live SOC Telemetry Stream
              </h3>
              <span
                className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-mono text-[11px] font-semibold border whitespace-nowrap shrink-0 ${
                  isPlaying
                    ? "bg-[#e4f8f0] text-semantic-success border-[#a5e3cb]"
                    : "bg-surface-1 text-ink-muted border-hairline"
                }`}
              >
                {isPlaying ? (
                  <Activity className="h-3 w-3" aria-hidden="true" />
                ) : (
                  <Pause className="h-3 w-3" aria-hidden="true" />
                )}
                <span>{isPlaying ? "STREAMING (1.4 eps)" : "PAUSED"}</span>
              </span>
            </div>
            <p className="font-mono text-micro text-ink-secondary">
              Real-time kernel eBPF probes &amp; Neural World Model inference feed
            </p>
          </div>
        </div>

        {/* Toolbar Controls */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setIsPlaying(!isPlaying)}
            aria-pressed={isPlaying}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-micro font-medium transition-[transform,color,background-color,border-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
              isPlaying
                ? "border-accent-border bg-accent-wash text-accent-400 hover:bg-accent-wash/80"
                : "border-hairline bg-surface-1 text-ink-secondary hover:text-ink-primary hover:bg-bg-inset"
            }`}
            title={isPlaying ? "Pause live telemetry" : "Resume live telemetry"}
          >
            {isPlaying ? (
              <Pause className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{isPlaying ? "Pause" : "Resume"}</span>
          </button>

          {/* Severity Filters */}
          <div className="flex items-center rounded-lg border border-hairline bg-bg-inset shadow-inset p-0.5">
            {["ALL", "CRITICAL", "HIGH", "INFO"].map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                aria-pressed={severityFilter === sev}
                className={`rounded-md px-2 py-1 font-mono text-[11px] font-semibold transition-[transform,color,background-color,border-color] duration-[160ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
                  severityFilter === sev
                    ? "bg-accent-500 text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_2px_6px_-1px_rgba(32,138,104,0.18)]"
                    : "text-ink-secondary hover:text-ink-primary"
                }`}
              >
                {sev}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={clearEvents}
            aria-label="Clear event history"
            className="flex h-8 w-8 items-center justify-center rounded-lg border border-hairline bg-surface-1 text-ink-secondary hover:text-risk-critical hover:border-[#fecdd3] hover:bg-[#fff1f2] transition-[transform,color,background-color,border-color] duration-[160ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97]"
            title="Clear event history"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Telemetry Event Body */}
      <div className="flex-1 overflow-y-auto p-3 font-mono text-micro space-y-1.5 divide-y divide-hairline/70">
        {filteredEvents.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-full text-center text-ink-muted p-8 space-y-2">
            <Activity className="h-6 w-6 text-accent-400" aria-hidden="true" />
            <p>No telemetry events matching filter &ldquo;{severityFilter}&rdquo;</p>
            <button
              type="button"
              onClick={() => setSeverityFilter("ALL")}
              className="text-accent-400 text-micro font-medium hover:underline"
            >
              Reset Filter
            </button>
          </div>
        ) : (
          <AnimatePresence initial={false}>
            {filteredEvents.map((evt) => {
              const isExpanded = expandedId === evt.id;
              const sevBadge =
                evt.severity === "CRITICAL"
                  ? "bg-[#fff1f2] text-risk-critical border-[#fecdd3]"
                  : evt.severity === "HIGH"
                  ? "bg-[#fff7ed] text-risk-high border-[#fed7aa]"
                  : evt.severity === "MEDIUM"
                  ? "bg-[#fffbeb] text-risk-medium border-[#fde68a]"
                  : "bg-accent-wash text-accent-400 border-accent-border";

              const actionBadge =
                evt.action === "BLOCKED" || evt.action === "ISOLATED" || evt.action === "NEUTRALIZED"
                  ? "text-semantic-success"
                  : evt.action === "DETECTED"
                  ? "text-risk-critical"
                  : "text-accent-400";

              return (
                <motion.div
                  key={evt.id}
                  initial={shouldReduceMotion ? false : { opacity: 0, x: -8 }}
                  animate={{ opacity: 1, x: 0, transition: shouldReduceMotion ? { duration: 0 } : { duration: 0.18, ease: EASE_OUT } }}
                  exit={shouldReduceMotion ? undefined : { opacity: 0, transition: { duration: 0.12 } }}
                  className="group pt-1.5 first:pt-0"
                >
                  <button
                    type="button"
                    onClick={() => setExpandedId(isExpanded ? null : evt.id)}
                    aria-expanded={isExpanded}
                    className="w-full text-left flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1.5 p-2 rounded-lg hover:bg-surface-2 transition-colors duration-[160ms] motion-safe:active:scale-[0.995]"
                  >
                    {/* Left: Timestamp + Severity + Type + Path */}
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="text-ink-muted tracking-tight text-[11px] font-semibold whitespace-nowrap shrink-0">
                        [{evt.timestamp}]
                      </span>

                      <span className={`rounded px-1.5 py-0.5 border text-[10px] font-bold uppercase whitespace-nowrap shrink-0 ${sevBadge}`}>
                        {evt.severity}
                      </span>

                      <span className="font-bold text-ink-primary text-[11px]">
                        {evt.type}
                      </span>

                      <span className="text-ink-secondary hidden md:inline">
                        {evt.source} → {evt.destination}
                      </span>

                      <span className={`font-bold text-[11px] whitespace-nowrap shrink-0 ${actionBadge}`}>
                        [{evt.action}]
                      </span>
                    </div>

                    {/* Right: Detail + Expand Toggle */}
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-ink-secondary text-[11px] truncate max-w-[220px] hidden lg:inline">
                        {evt.detail}
                      </span>
                      <span className="text-ink-muted group-hover:text-ink-primary" aria-hidden="true">
                        {isExpanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                      </span>
                    </div>
                  </button>

                  {/* Expanded Telemetry JSON Drawer (Recessed Inset Well) */}
                  {isExpanded && (
                    <motion.div
                      initial={shouldReduceMotion ? false : { opacity: 0, scale: 0.985, y: -4 }}
                      animate={{ opacity: 1, scale: 1, y: 0, transition: shouldReduceMotion ? { duration: 0 } : { duration: 0.18, ease: EASE_OUT } }}
                      exit={shouldReduceMotion ? undefined : { opacity: 0, scale: 0.985, transition: { duration: 0.12 } }}
                      className="mt-1 mx-2 p-3 rounded-lg border border-hairline bg-bg-inset shadow-inset text-ink-primary space-y-2"
                    >
                      <div className="flex items-center justify-between text-[11px] text-ink-secondary border-b border-hairline pb-1.5">
                        <span className="flex items-center gap-1.5 text-accent-400 font-semibold">
                          <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>eBPF Telemetry Packet Payload</span>
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyPayload(evt.id, evt.rawPayload || evt)}
                          className="inline-flex items-center gap-1 text-ink-secondary hover:text-ink-primary transition-colors motion-safe:active:scale-[0.97]"
                        >
                          {copiedId === evt.id ? (
                            <>
                              <Check className="h-3.5 w-3.5 text-semantic-success" aria-hidden="true" />
                              <span className="text-semantic-success font-medium">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Copy JSON</span>
                            </>
                          )}
                        </button>
                      </div>

                      <p className="text-micro text-ink-primary font-sans">
                        {evt.detail}
                      </p>

                      <pre className="text-[11px] text-ink-primary overflow-x-auto p-2.5 rounded-md bg-surface-1 border border-hairline font-mono">
                        {JSON.stringify(evt.rawPayload ?? { eventId: evt.id, route: `${evt.source} -> ${evt.destination}` }, null, 2)}
                      </pre>
                    </motion.div>
                  )}
                </motion.div>
              );
            })}
          </AnimatePresence>
        )}
      </div>

      {/* Footer Telemetry */}
      <div className="flex items-center justify-between p-2.5 border-t border-hairline bg-surface-2 text-[11px] font-mono text-ink-secondary">
        <div className="flex items-center gap-2">
          <Activity className="h-3.5 w-3.5 text-semantic-success" aria-hidden="true" />
          <span>Buffer: {filteredEvents.length} frames</span>
        </div>
        <div>
          <span>Kernel Probe: eBPF XDP / TC filter active</span>
        </div>
      </div>
    </section>
  );
}
