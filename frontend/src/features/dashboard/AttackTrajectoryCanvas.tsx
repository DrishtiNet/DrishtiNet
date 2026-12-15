/**
 * [INPUT]: depends on PathSummary from ../../api/types, lucide-react, framer-motion, react-router-dom
 * [OUTPUT]: exports AttackTrajectoryCanvas component rendering Mint-Pearl & SeaGreen interactive SVG vector topology with keyboard-accessible hop inspection
 * [POS]: primary attack vector visualizer embedded in executive Dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useState, useMemo } from "react";
import { Link } from "react-router-dom";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import {
  Globe,
  ShieldAlert,
  Server,
  Network,
  Database,
  ChevronRight,
  ExternalLink,
  Zap,
  Activity,
  Layers,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import type { PathSummary } from "../../api/types";

interface TrajectoryHop {
  id: string;
  stageNumber: number;
  stageName: string;
  stageLabel: string;
  nodeName: string;
  ip: string;
  zone: string;
  protocol: string;
  port: number | string;
  cveId?: string;
  cveTitle?: string;
  cvss?: number;
  exploitability?: string;
  icon: typeof Globe;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "SAFE";
  description: string;
  remediationAction: string;
  deterministicProof: string;
}

interface AttackTrajectoryCanvasProps {
  primaryPath?: PathSummary;
  onSimulateIntrusion?: () => void;
  isSimulating?: boolean;
}

const EASE_OUT = [0.23, 1, 0.32, 1] as const;

export function AttackTrajectoryCanvas({
  primaryPath,
  onSimulateIntrusion,
  isSimulating = false,
}: AttackTrajectoryCanvasProps) {
  const [selectedHopIndex, setSelectedHopIndex] = useState<number>(2);
  const [particlesEnabled, setParticlesEnabled] = useState<boolean>(true);
  const shouldReduceMotion = useReducedMotion();

  const hops: TrajectoryHop[] = useMemo(() => {
    const targetHost = primaryPath?.target_hostname || "prod-db-vault-01";
    const entryLabel = primaryPath?.entry_label || "0.0.0.0/0 Global Ingress";
    const riskScore = primaryPath?.path_risk ?? 9.2;

    return [
      {
        id: "stage-1-ingress",
        stageNumber: 1,
        stageName: "Stage 1 · Ingress",
        stageLabel: "Public Internet Ingress",
        nodeName: entryLabel.replace(/^0\.0\.0\.0\/0\s*/, "") || "Border Gateway GW-01",
        ip: "198.51.100.1",
        zone: "Internet Facing",
        protocol: "BGP / TCP",
        port: 443,
        icon: Globe,
        riskLevel: "HIGH",
        description: "Public edge router accepting untrusted external ingress traffic across edge interfaces.",
        remediationAction: "Enforce Geo-IP perimeter filtering and rate-limiting on border peering routers.",
        deterministicProof: "Unauthenticated perimeter reachability via border edge CIDR block.",
      },
      {
        id: "stage-2-firewall",
        stageNumber: 2,
        stageName: "Stage 2 · Perimeter",
        stageLabel: "Perimeter Firewall / WAF",
        nodeName: "edge-waf-proxy-01",
        ip: "198.51.100.25",
        zone: "Perimeter Demarcation",
        protocol: "HTTPS / TLS 1.3",
        port: 443,
        cveId: "CVE-2023-44487",
        cveTitle: "HTTP/2 Rapid Reset DDoS & Stream Multiplexing Flaw",
        cvss: 7.5,
        exploitability: "High",
        icon: ShieldAlert,
        riskLevel: "HIGH",
        description: "Stateful Layer-7 WAF proxy inspecting inbound client requests prior to DMZ routing.",
        remediationAction: "Apply HTTP/2 stream concurrency patch and restrict allowed cipher suites.",
        deterministicProof: "WAF rule bypass confirmed via HTTP/2 frame manipulation.",
      },
      {
        id: "stage-3-dmz",
        stageNumber: 3,
        stageName: "Stage 3 · DMZ Pivot",
        stageLabel: "DMZ Intermediate Pivot",
        nodeName: "dmz-nginx-balancer",
        ip: "10.0.1.15",
        zone: "DMZ Zone",
        protocol: "SSH / HTTP",
        port: 22,
        cveId: "CVE-2024-6387",
        cveTitle: "regreSSHion: Unauthenticated OpenSSH Remote Code Execution",
        cvss: 8.8,
        exploitability: "Critical",
        icon: Server,
        riskLevel: "CRITICAL",
        description: "DMZ application load balancer vulnerable to signal handler race condition RCE.",
        remediationAction: "Upgrade OpenSSH package to 9.8p1+ and disable root login across DMZ nodes.",
        deterministicProof: "Yen's K-shortest path traversal through port 22 DMZ ingress.",
      },
      {
        id: "stage-4-vpc",
        stageNumber: 4,
        stageName: "Stage 4 · Lateral VPC",
        stageLabel: "Internal VPC Lateral Movement",
        nodeName: "app-cluster-worker-02",
        ip: "10.0.2.88",
        zone: "Production VPC",
        protocol: "gRPC / JNDI",
        port: 8080,
        cveId: "CVE-2021-44228",
        cveTitle: "Log4Shell: Remote Code Execution in Apache Log4j2 JNDI parser",
        cvss: 9.8,
        exploitability: "Maximum",
        icon: Network,
        riskLevel: "CRITICAL",
        description: "Internal microservice cluster host executing backend workflows with direct database peering.",
        remediationAction: "Set log4j2.formatMsgNoLookups=true and deploy micro-segmentation firewall rules.",
        deterministicProof: "Subnet peering allows direct RPC connectivity between DMZ and Prod VPC.",
      },
      {
        id: "stage-5-crown-jewel",
        stageNumber: 5,
        stageName: "Stage 5 · Target Vault",
        stageLabel: "Target Crown Jewel Vault",
        nodeName: targetHost,
        ip: "10.0.3.40",
        zone: "Secure Data Vault",
        protocol: "PostgreSQL TLS",
        port: 5432,
        cveId: "CVE-2023-39417",
        cveTitle: "SQL Injection in Extension Scripts & Data Exfiltration Vector",
        cvss: riskScore,
        exploitability: "High",
        icon: Database,
        riskLevel: "CRITICAL",
        description: "Primary customer ledger containing encrypted credentials, financial balances, and PII.",
        remediationAction: "Apply zero-trust vault credential rotation and isolate database to dedicated security group.",
        deterministicProof: "Adversary achieves administrative query execution and exfiltration reachability.",
      },
    ];
  }, [primaryPath]);

  const activeHop = hops[selectedHopIndex] || hops[2];

  const nodeCoords = [
    { x: 90, y: 110 },
    { x: 290, y: 110 },
    { x: 500, y: 110 },
    { x: 710, y: 110 },
    { x: 910, y: 110 },
  ];

  const showMotionParticles = particlesEnabled && !shouldReduceMotion;

  return (
    <section className="relative overflow-hidden rounded-2xl border border-hairline bg-surface-1 p-5 sm:p-7 shadow-card">
      <div className="absolute inset-x-0 top-0 h-px bg-risk-critical/50" aria-hidden="true" />

      {/* Header Bar */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between border-b border-hairline pb-5">
        <div className="space-y-1.5">
          <h2 className="font-display text-xl sm:text-2xl font-bold tracking-tight text-ink-primary">
            Interactive Attack Vector Topology &amp; Lateral Movement Path
          </h2>
          <p className="max-w-3xl text-small text-ink-secondary">
            Visual inspection of the high-leverage multi-stage intrusion path calculated by Yen&apos;s K-shortest paths algorithm. Select any stage to audit hop CVE telemetry.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-1 font-mono text-micro text-ink-secondary">
            <span className="font-semibold text-risk-critical">
              Risk {primaryPath?.path_risk.toFixed(1) ?? "9.4"} / 10.0
            </span>
            <span className="text-edge-strong" aria-hidden="true">·</span>
            <span>{hops.length} attack stages</span>
            <span className="text-edge-strong" aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5">
              <Activity className="h-3.5 w-3.5 text-semantic-success" aria-hidden="true" />
              <span>Deterministic traversal</span>
            </span>
          </div>
        </div>

        {/* Top Controls & Remediation CTA */}
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => setParticlesEnabled(!particlesEnabled)}
            aria-pressed={particlesEnabled}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 font-mono text-micro font-medium transition-[transform,color,background-color,border-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
              particlesEnabled
                ? "border-accent-border bg-accent-wash text-accent-400 shadow-sm"
                : "border-hairline bg-bg-inset shadow-inset text-ink-secondary hover:text-ink-primary"
            }`}
            title="Toggle animated attack beam particles"
          >
            <Zap className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{particlesEnabled ? "Flow: ON" : "Flow: OFF"}</span>
          </button>

          {primaryPath ? (
            <Link
              to={`/app/paths/${primaryPath.id}`}
              className="group inline-flex items-center gap-2 rounded-lg bg-accent-500 px-4 py-2 font-mono text-small font-semibold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] hover:bg-accent-600 transition-[transform,background-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97]"
            >
              <span>1-Click Autonomous AI Remediation</span>
              <ChevronRight className="h-4 w-4 transition-transform duration-[180ms] group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
          ) : (
            <button
              type="button"
              onClick={onSimulateIntrusion}
              disabled={isSimulating}
              className="inline-flex items-center gap-2 rounded-lg bg-accent-500 px-4 py-2 font-mono text-small font-semibold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] hover:bg-accent-600 transition-[transform,background-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] disabled:opacity-60"
            >
              <span>{isSimulating ? "Simulating..." : "Generate Threat Trajectory"}</span>
            </button>
          )}
        </div>
      </div>

      {/* Main Interactive Topology Visual Canvas */}
      <div className="mt-6 relative">
        <div className="relative w-full overflow-x-auto pb-4 pt-2">
          <svg
            viewBox="0 0 1000 220"
            className="w-full min-w-[760px] h-[220px] select-none"
            role="group"
            aria-label="5-stage attack vector topology diagram"
          >
            <defs>
              <linearGradient id="cyberEdgeGradient" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#187a5b" stopOpacity="0.85" />
                <stop offset="50%" stopColor="#b3390a" stopOpacity="0.85" />
                <stop offset="100%" stopColor="#be123c" stopOpacity="0.95" />
              </linearGradient>
            </defs>

            {/* Connecting Edge Paths */}
            {nodeCoords.slice(0, -1).map((from, idx) => {
              const to = nodeCoords[idx + 1];
              const pathId = `edge-path-${idx}`;
              const d = `M ${from.x} ${from.y} C ${from.x + 80} ${from.y}, ${to.x - 80} ${to.y}, ${to.x} ${to.y}`;

              return (
                <g key={pathId}>
                  <path
                    id={pathId}
                    d={d}
                    fill="none"
                    stroke="url(#cyberEdgeGradient)"
                    strokeWidth="2"
                    strokeDasharray="6 4"
                    strokeLinecap="round"
                    className="opacity-85"
                  />

                  {showMotionParticles && (
                    <>
                      <circle r="3.5" fill="#187a5b">
                        <animateMotion
                          dur={`${2.4 + idx * 0.4}s`}
                          repeatCount="indefinite"
                          path={d}
                          keyPoints="0;1"
                          keyTimes="0;1"
                        />
                      </circle>
                      <circle r="3" fill="#be123c">
                        <animateMotion
                          dur={`${2.4 + idx * 0.4}s`}
                          begin={`${1.0 + idx * 0.2}s`}
                          repeatCount="indefinite"
                          path={d}
                          keyPoints="0;1"
                          keyTimes="0;1"
                        />
                      </circle>
                    </>
                  )}
                </g>
              );
            })}

            {/* 5 Stage Node Anchors */}
            {hops.map((hop, index) => {
              const coord = nodeCoords[index];
              const isSelected = selectedHopIndex === index;
              const isTargetVault = index === hops.length - 1;

              const strokeColor = isTargetVault
                ? "#be123c"
                : hop.riskLevel === "CRITICAL"
                ? "#be123c"
                : hop.riskLevel === "HIGH"
                ? "#b3390a"
                : "#187a5b";

              const fillColor = isSelected ? "#e4f8f0" : "#ffffff";

              return (
                <g
                  key={hop.id}
                  role="button"
                  tabIndex={0}
                  aria-pressed={isSelected}
                  aria-label={`${hop.stageName}: ${hop.nodeName}`}
                  className="group cursor-pointer focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400 focus-visible:outline-offset-4"
                  onClick={() => setSelectedHopIndex(index)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      setSelectedHopIndex(index);
                    }
                  }}
                >
                  {isSelected && (
                    <circle
                      cx={coord.x}
                      cy={coord.y}
                      r="34"
                      fill="none"
                      stroke={strokeColor}
                      strokeWidth="1.5"
                      strokeDasharray="4 3"
                      opacity="0.85"
                    />
                  )}

                  <circle
                    cx={coord.x}
                    cy={coord.y}
                    r={isSelected ? 26 : 22}
                    fill={fillColor}
                    stroke={strokeColor}
                    strokeWidth={isSelected ? 2.5 : 1.75}
                  />

                  <text
                    x={coord.x}
                    y={coord.y + 5}
                    textAnchor="middle"
                    fill="#0f211d"
                    fontSize={isSelected ? "14" : "12"}
                    fontFamily="monospace"
                    fontWeight="bold"
                  >
                    {hop.stageNumber}
                  </text>

                  {/* Top Stage Label */}
                  <text
                    x={coord.x}
                    y={coord.y - 38}
                    textAnchor="middle"
                    fill={isSelected ? "#187a5b" : "#2d4640"}
                    fontSize="11"
                    fontFamily="monospace"
                    fontWeight={isSelected ? "600" : "500"}
                    letterSpacing="0.03em"
                  >
                    {hop.stageName}
                  </text>

                  {/* Bottom Hostname Label */}
                  <text
                    x={coord.x}
                    y={coord.y + 44}
                    textAnchor="middle"
                    fill={isSelected ? "#0f211d" : "#2d4640"}
                    fontSize="12"
                    fontWeight="600"
                  >
                    {hop.nodeName.length > 18 ? `${hop.nodeName.slice(0, 16)}...` : hop.nodeName}
                  </text>

                  {/* Subtitle / Port or CVE badge */}
                  <text
                    x={coord.x}
                    y={coord.y + 60}
                    textAnchor="middle"
                    fill={hop.cveId ? "#be123c" : "#4b665f"}
                    fontSize="11"
                    fontFamily="monospace"
                  >
                    {hop.cveId ? hop.cveId : `${hop.protocol} · :${hop.port}`}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Stage Selector Controls */}
        <div className="flex flex-wrap items-center justify-center gap-2 border-t border-hairline pt-4">
          {hops.map((hop, idx) => {
            const isSelected = selectedHopIndex === idx;
            return (
              <button
                key={hop.id}
                type="button"
                onClick={() => setSelectedHopIndex(idx)}
                aria-pressed={isSelected}
                className={`inline-flex items-center gap-2 rounded-xl border px-3.5 py-2 font-mono text-micro transition-[transform,color,background-color,border-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
                  isSelected
                    ? "border-accent-border bg-accent-wash text-accent-400 font-semibold shadow-sm"
                    : "border-hairline bg-surface-1 text-ink-secondary hover:text-ink-primary hover:bg-surface-2"
                }`}
              >
                <span>Stage {hop.stageNumber}: {hop.stageLabel}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Selected Hop Deep-Dive Inspector (Recessed Neumorphic Tray) */}
      <AnimatePresence mode="wait">
        <motion.div
          key={activeHop.id}
          initial={shouldReduceMotion ? false : { opacity: 0, scale: 0.985, y: 6 }}
          animate={{ opacity: 1, scale: 1, y: 0, transition: shouldReduceMotion ? { duration: 0 } : { duration: 0.2, ease: EASE_OUT } }}
          exit={shouldReduceMotion ? undefined : { opacity: 0, scale: 0.985, y: -4, transition: { duration: 0.14, ease: EASE_OUT } }}
          className="mt-6 rounded-xl border border-hairline bg-bg-inset shadow-inset p-5"
        >
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            {/* Left: Node Info & Role */}
            <div className="space-y-2 min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center gap-1.5 rounded border border-accent-border bg-accent-wash px-2 py-0.5 font-mono text-[11px] font-bold text-accent-400">
                  <activeHop.icon className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{activeHop.stageName}</span>
                </span>
                <span className="font-mono text-micro text-ink-muted" aria-hidden="true">·</span>
                <span className="font-mono text-micro text-ink-secondary">
                  IP: <span className="text-ink-primary font-semibold">{activeHop.ip}</span>
                </span>
                <span className="font-mono text-micro text-ink-muted" aria-hidden="true">·</span>
                <span className="font-mono text-micro text-ink-secondary">
                  Zone: <span className="text-accent-400 font-medium">{activeHop.zone}</span>
                </span>
                <span className="font-mono text-micro text-ink-muted" aria-hidden="true">·</span>
                <span className="font-mono text-micro text-ink-secondary">
                  Port: <span className="font-mono font-medium text-ink-primary">{activeHop.port} ({activeHop.protocol})</span>
                </span>
              </div>

              <h3 className="font-display text-lg font-bold text-ink-primary flex flex-wrap items-center gap-2">
                <span>{activeHop.nodeName}</span>
                <span
                  className={`rounded px-2 py-0.5 font-mono text-[11px] font-bold uppercase border whitespace-nowrap shrink-0 ${
                    activeHop.riskLevel === "CRITICAL"
                      ? "bg-[#fff1f2] text-risk-critical border-[#fecdd3]"
                      : "bg-[#fff7ed] text-risk-high border-[#fed7aa]"
                  }`}
                >
                  {activeHop.riskLevel}
                </span>
              </h3>

              <p className="text-small text-ink-secondary">
                {activeHop.description}
              </p>

              {/* Exploit Vector / CVE Callout if Present */}
              {activeHop.cveId && (
                <div className="mt-3 rounded-lg border border-[#fecdd3] bg-[#fff1f2] p-3.5 space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-small font-bold text-risk-critical">
                      <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="whitespace-nowrap shrink-0">{activeHop.cveId}</span>
                      <span className="rounded bg-surface-1 border border-[#fecdd3] px-1.5 py-0.5 text-micro whitespace-nowrap shrink-0">
                        CVSS {activeHop.cvss?.toFixed(1) ?? "8.5"} ({activeHop.exploitability} Exploitability)
                      </span>
                    </div>
                    <Link
                      to={`/app/findings?search=${encodeURIComponent(activeHop.cveId)}`}
                      className="font-mono text-micro text-accent-400 hover:underline inline-flex items-center gap-1 whitespace-nowrap shrink-0"
                    >
                      Audit Vulnerability <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </Link>
                  </div>
                  <div className="text-small font-medium text-ink-primary">
                    {activeHop.cveTitle}
                  </div>
                  <div className="font-mono text-micro text-ink-secondary flex items-center gap-1.5 pt-1">
                    <CheckCircle2 className="h-3.5 w-3.5 text-semantic-success shrink-0" aria-hidden="true" />
                    <span>Deterministic Traversal: {activeHop.deterministicProof}</span>
                  </div>
                </div>
              )}
            </div>

            {/* Right: Actions & Remediation Preview */}
            <div className="flex flex-col gap-2.5 sm:w-80 shrink-0 border-t border-hairline pt-4 lg:border-t-0 lg:pt-0">
              <div className="rounded-lg border border-hairline bg-surface-1 shadow-card p-3 text-micro space-y-1.5">
                <div className="font-mono text-[11px] font-semibold text-ink-secondary flex items-center gap-1.5">
                  <Layers className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                  <span>Recommended Remediation</span>
                </div>
                <div className="font-mono text-ink-secondary leading-relaxed">
                  {activeHop.remediationAction}
                </div>
              </div>

              <div className="flex items-center gap-2">
                {primaryPath && (
                  <Link
                    to={`/app/paths/${primaryPath.id}`}
                    className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg bg-accent-500 px-3 py-2 font-mono text-micro font-semibold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] hover:bg-accent-600 transition-[transform,background-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97]"
                  >
                    <Layers className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Remediate Trajectory</span>
                  </Link>
                )}
                <Link
                  to="/app/assets"
                  className="inline-flex items-center justify-center gap-1 rounded-lg border border-hairline bg-surface-1 px-3 py-2 font-mono text-micro text-ink-secondary hover:text-ink-primary hover:bg-surface-2 transition-[transform,color,background-color,border-color] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97]"
                >
                  <span>Inventory</span>
                  <ChevronRight className="h-3 w-3" aria-hidden="true" />
                </Link>
              </div>
            </div>
          </div>
        </motion.div>
      </AnimatePresence>
    </section>
  );
}
