/**
 * [INPUT]: depends on api from ../../api/client, lucide-react, framer-motion, @tanstack/react-query
 * [OUTPUT]: exports MitreHeatmap component rendering responsive 3x2 MITRE ATT&CK enterprise tactical matrix with non-wrapping CVE pills
 * [POS]: adversary tactics matrix widget embedded in executive Dashboard
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import {
  Crosshair,
  ExternalLink,
  ShieldCheck,
  AlertTriangle,
  Info,
  X,
} from "lucide-react";
import { api } from "../../api/client";

interface MitreTechniqueCard {
  id: string;
  name: string;
  tacticId: string;
  tacticName: string;
  isDetected: boolean;
  riskLevel: "CRITICAL" | "HIGH" | "MEDIUM" | "SAFE";
  associatedCve?: string;
  affectedHost?: string;
  detectionRule: string;
  mitigation: string;
  url: string;
}

interface MitreColumn {
  tacticId: string;
  tacticName: string;
  phaseNumber: number;
  description: string;
  techniques: MitreTechniqueCard[];
}

const EASE_OUT = [0.23, 1, 0.32, 1] as const;

export function MitreHeatmap() {
  const [selectedTechnique, setSelectedTechnique] = useState<MitreTechniqueCard | null>(null);
  const shouldReduceMotion = useReducedMotion();

  const { data: killchain } = useQuery({
    queryKey: ["mitre-killchain"],
    queryFn: () => api.mitreKillchain(),
    staleTime: 60000,
  });

  const { data: networkThreats } = useQuery({
    queryKey: ["network-threats"],
    queryFn: () => api.networkThreats(),
    staleTime: 10000,
  });

  const hasSimulatedIntrusion = Boolean(networkThreats && networkThreats.length > 0);

  const columns: MitreColumn[] = [
    {
      tacticId: "TA0001",
      tacticName: "Initial Access",
      phaseNumber: 1,
      description: "Adversary entry vectors into perimeter",
      techniques: [
        {
          id: "T1190",
          name: "Exploit Public-Facing Application",
          tacticId: "TA0001",
          tacticName: "Initial Access",
          isDetected: true,
          riskLevel: "CRITICAL",
          associatedCve: "CVE-2024-6387",
          affectedHost: "dmz-nginx-balancer",
          detectionRule: "Ingress packet inspection on external ports 80/443/22",
          mitigation: "Patch OpenSSH to 9.8p1+; disable root login; rate limit SSH connections",
          url: "https://attack.mitre.org/techniques/T1190/",
        },
        {
          id: "T1133",
          name: "External Remote Services",
          tacticId: "TA0001",
          tacticName: "Initial Access",
          isDetected: false,
          riskLevel: "MEDIUM",
          detectionRule: "Audit VPN and Bastion multi-factor authentication tokens",
          mitigation: "Enforce hardware MFA on all external gateway access points",
          url: "https://attack.mitre.org/techniques/T1133/",
        },
        {
          id: "T1078",
          name: "Valid Accounts (Default Credentials)",
          tacticId: "TA0001",
          tacticName: "Initial Access",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "PAM credential checkout monitoring & anomalous session geo-location",
          mitigation: "Disable default service accounts and rotate credentials automatically",
          url: "https://attack.mitre.org/techniques/T1078/",
        },
      ],
    },
    {
      tacticId: "TA0002",
      tacticName: "Execution",
      phaseNumber: 2,
      description: "Running malicious code on target",
      techniques: [
        {
          id: "T1059",
          name: "Command & Scripting Interpreter",
          tacticId: "TA0002",
          tacticName: "Execution",
          isDetected: true,
          riskLevel: "HIGH",
          associatedCve: "CVE-2021-44228",
          affectedHost: "app-cluster-worker-02",
          detectionRule: "eBPF syscall telemetry: execve monitoring of sh, bash, python",
          mitigation: "Container security context: read-only root filesystems and seccomp profiles",
          url: "https://attack.mitre.org/techniques/T1059/",
        },
        {
          id: "T1203",
          name: "Exploitation for Client Execution",
          tacticId: "TA0002",
          tacticName: "Execution",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "Web client and payload sandbox isolation telemetry",
          mitigation: "Browser isolation and sandboxed ephemeral execution containers",
          url: "https://attack.mitre.org/techniques/T1203/",
        },
        {
          id: "T1053",
          name: "Scheduled Task / Cron",
          tacticId: "TA0002",
          tacticName: "Execution",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "File integrity monitoring of /etc/cron* and systemd timer units",
          mitigation: "Restrict cron modification permissions to root with SELinux enforcement",
          url: "https://attack.mitre.org/techniques/T1053/",
        },
      ],
    },
    {
      tacticId: "TA0003",
      tacticName: "Persistence",
      phaseNumber: 3,
      description: "Maintaining adversarial access",
      techniques: [
        {
          id: "T1543",
          name: "Create / Modify System Process",
          tacticId: "TA0003",
          tacticName: "Persistence",
          isDetected: false,
          riskLevel: "MEDIUM",
          detectionRule: "Kernel daemon registration auditing via auditd / tracepoints",
          mitigation: "Kernel module signing and read-only /lib/systemd/system directory",
          url: "https://attack.mitre.org/techniques/T1543/",
        },
        {
          id: "T1505",
          name: "Server Software Component",
          tacticId: "TA0003",
          tacticName: "Persistence",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "Web server module hash verification against signed release binaries",
          mitigation: "Enforce immutable container deployments across production clusters",
          url: "https://attack.mitre.org/techniques/T1505/",
        },
        {
          id: "T1098",
          name: "Account Manipulation",
          tacticId: "TA0003",
          tacticName: "Persistence",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "IAM permission policy modification and group membership change alarms",
          mitigation: "CloudTrail & IAM policy guardrails preventing role escalation",
          url: "https://attack.mitre.org/techniques/T1098/",
        },
      ],
    },
    {
      tacticId: "TA0004",
      tacticName: "Privilege Escalation",
      phaseNumber: 4,
      description: "Elevating permissions to root/admin",
      techniques: [
        {
          id: "T1068",
          name: "Exploitation for Privilege Escalation",
          tacticId: "TA0004",
          tacticName: "Privilege Escalation",
          isDetected: true,
          riskLevel: "CRITICAL",
          associatedCve: "CVE-2023-44487",
          affectedHost: "edge-waf-proxy-01",
          detectionRule: "Setuid binary execution tracking and kernel capability requests",
          mitigation: "Mount filesystems with nosuid; drop CAP_SYS_ADMIN capabilities",
          url: "https://attack.mitre.org/techniques/T1068/",
        },
        {
          id: "T1548",
          name: "Abuse Elevation Control (Sudo)",
          tacticId: "TA0004",
          tacticName: "Privilege Escalation",
          isDetected: false,
          riskLevel: "MEDIUM",
          detectionRule: "Audit /etc/sudoers changes and failed privilege elevation calls",
          mitigation: "Require re-authentication for sudo commands; remove NOPASSWD entries",
          url: "https://attack.mitre.org/techniques/T1548/",
        },
        {
          id: "T1055",
          name: "Process Injection",
          tacticId: "TA0004",
          tacticName: "Privilege Escalation",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "Ptrace syscall blocking and kernel ptrace_scope=2 enforcement",
          mitigation: "Enable Yama LSM ptrace_scope sysctl restrictions",
          url: "https://attack.mitre.org/techniques/T1055/",
        },
      ],
    },
    {
      tacticId: "TA0008",
      tacticName: "Lateral Movement",
      phaseNumber: 5,
      description: "Traversing internal network zones",
      techniques: [
        {
          id: "T1021",
          name: "Remote Services (SSH / RPC / SMB)",
          tacticId: "TA0008",
          tacticName: "Lateral Movement",
          isDetected: true,
          riskLevel: "CRITICAL",
          associatedCve: "CVE-2021-44228",
          affectedHost: "app-cluster-worker-02 -> prod-customer-db-01",
          detectionRule: "Cross-zone east-west traffic flow inspection and microsegmentation rules",
          mitigation: "Deploy Calico / Cilium eBPF network security policies blocking cross-tier RPC",
          url: "https://attack.mitre.org/techniques/T1021/",
        },
        {
          id: "T1570",
          name: "Lateral Tool Transfer",
          tacticId: "TA0008",
          tacticName: "Lateral Movement",
          isDetected: hasSimulatedIntrusion,
          riskLevel: hasSimulatedIntrusion ? "HIGH" : "MEDIUM",
          detectionRule: "Internal SCP, rsync, and curl artifact transfer monitoring",
          mitigation: "Remove compilation and network transfer binaries from production nodes",
          url: "https://attack.mitre.org/techniques/T1570/",
        },
        {
          id: "T1210",
          name: "Exploitation of Remote Services",
          tacticId: "TA0008",
          tacticName: "Lateral Movement",
          isDetected: false,
          riskLevel: "MEDIUM",
          detectionRule: "East-west TCP handshake anomaly and unmapped internal socket audits",
          mitigation: "Strict subnet isolation between DMZ and Production VPC",
          url: "https://attack.mitre.org/techniques/T1210/",
        },
      ],
    },
    {
      tacticId: "TA0010",
      tacticName: "Exfiltration",
      phaseNumber: 6,
      description: "Stealing sensitive corporate data",
      techniques: [
        {
          id: "T1041",
          name: "Exfiltration Over C2 Channel",
          tacticId: "TA0010",
          tacticName: "Exfiltration",
          isDetected: hasSimulatedIntrusion,
          riskLevel: hasSimulatedIntrusion ? "CRITICAL" : "HIGH",
          associatedCve: "CVE-2023-39417",
          affectedHost: "prod-customer-db-01",
          detectionRule: "High-entropy outbound SSL flows and anomaly byte-volume egress alerts",
          mitigation: "Egress firewall whitelist restricting outbound database connectivity to 0.0.0.0/0",
          url: "https://attack.mitre.org/techniques/T1041/",
        },
        {
          id: "T1048",
          name: "Exfiltration Over Alternative Protocol",
          tacticId: "TA0010",
          tacticName: "Exfiltration",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "DNS TXT record entropy calculation and ICMP packet size tracking",
          mitigation: "Enforce strict DNS query inspection through sovereign recursive resolver",
          url: "https://attack.mitre.org/techniques/T1048/",
        },
        {
          id: "T1567",
          name: "Exfiltration to Cloud Storage",
          tacticId: "TA0010",
          tacticName: "Exfiltration",
          isDetected: false,
          riskLevel: "SAFE",
          detectionRule: "S3, GCS, and Azure Blob API endpoint egress logging",
          mitigation: "VPC Service Controls and IAM condition blocks on external buckets",
          url: "https://attack.mitre.org/techniques/T1567/",
        },
      ],
    },
  ];

  const totalTechniques = columns.reduce((acc, col) => acc + col.techniques.length, 0);
  const detectedCount = columns.reduce(
    (acc, col) => acc + col.techniques.filter((t) => t.isDetected).length,
    0,
  );

  return (
    <section className="relative flex flex-col min-h-[520px] overflow-hidden rounded-2xl border border-hairline bg-surface-1 shadow-card">
      {/* Top Header */}
      <div className="flex flex-col gap-3 p-4 border-b border-hairline bg-surface-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-[#fff1f2] border border-[#fecdd3] text-risk-critical">
            <Crosshair className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-display text-small font-bold text-ink-primary">
                MITRE ATT&amp;CK Tactical Matrix
              </h3>
              <span className="font-mono text-[11px] font-medium text-ink-secondary whitespace-nowrap">
                Enterprise v15.1
              </span>
            </div>
            <p className="font-mono text-micro text-ink-secondary">
              Adversary kill-chain coverage &amp; unmitigated vulnerability mappings
            </p>
          </div>
        </div>

        {/* Matrix Metrics */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <span className="rounded-md border border-hairline bg-surface-1 px-2 py-0.5 text-ink-secondary whitespace-nowrap">
            Coverage: <span className="text-ink-primary font-semibold">6 / 6 Tactics</span>
          </span>
          <span
            className={`rounded-md border px-2 py-0.5 font-semibold whitespace-nowrap ${
              detectedCount > 0
                ? "border-[#fecdd3] bg-[#fff1f2] text-risk-critical"
                : "border-[#a5e3cb] bg-[#e4f8f0] text-semantic-success"
            }`}
          >
            {detectedCount} Active Detected
          </span>
        </div>
      </div>

      {/* Responsive 3x2 Tactical Matrix Grid (zero horizontal squeeze, readable full tactic names) */}
      <div className="flex-1 p-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {columns.map((col) => (
            <div
              key={col.tacticId}
              className="flex flex-col space-y-2.5 rounded-xl border border-hairline bg-bg-inset shadow-inset p-3"
            >
              {/* Tactic Header */}
              <div className="flex items-center justify-between gap-2 border-b border-hairline pb-2">
                <span className="font-sans text-micro font-bold text-ink-primary">
                  {col.tacticName}
                </span>
                <span className="font-mono text-[11px] font-semibold text-accent-400 whitespace-nowrap shrink-0">
                  {col.tacticId}
                </span>
              </div>

              {/* Column Techniques */}
              <div className="flex flex-col space-y-2">
                {col.techniques.map((tech) => {
                  const isSelected = selectedTechnique?.id === tech.id;
                  const isDetected = tech.isDetected;

                  const tileStyle = isSelected
                    ? "border-accent-500 bg-accent-wash ring-1 ring-accent-500 shadow-sm"
                    : isDetected && tech.riskLevel === "CRITICAL"
                    ? "border-[#fecdd3] bg-[#fff1f2] hover:border-[#fda4af]"
                    : isDetected || tech.riskLevel === "HIGH"
                    ? "border-[#fed7aa] bg-[#fff7ed] hover:border-[#fdba74]"
                    : tech.riskLevel === "MEDIUM"
                    ? "border-[#fde68a] bg-[#fffbeb] hover:border-[#fcd34d]"
                    : "border-hairline bg-surface-1 hover:border-accent-border hover:bg-accent-wash/50";

                  return (
                    <button
                      key={tech.id}
                      type="button"
                      onClick={() => setSelectedTechnique(tech)}
                      aria-pressed={isSelected}
                      className={`w-full rounded-lg border p-2.5 text-left relative transition-[transform,color,background-color,border-color,box-shadow] duration-[180ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${tileStyle}`}
                    >
                      <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                        <span className="font-bold text-ink-primary tabular-nums whitespace-nowrap shrink-0">
                          {tech.id}
                        </span>
                        {isDetected && (
                          <span className="rounded bg-surface-1 border border-[#fecdd3] px-1.5 py-0.5 text-[10px] text-risk-critical font-bold uppercase whitespace-nowrap shrink-0">
                            Active
                          </span>
                        )}
                      </div>

                      <div className="font-sans text-micro font-semibold text-ink-primary mt-1 line-clamp-2 leading-snug">
                        {tech.name}
                      </div>

                      {tech.associatedCve ? (
                        <div className="mt-2 inline-flex items-center gap-1 rounded bg-surface-1 border border-[#fecdd3] px-2 py-0.5 font-mono text-[11px] font-bold text-risk-critical whitespace-nowrap shrink-0">
                          <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span className="whitespace-nowrap">{tech.associatedCve}</span>
                        </div>
                      ) : (
                        <div className="mt-2 inline-flex items-center gap-1 rounded bg-surface-1 border border-[#a5e3cb] px-2 py-0.5 font-mono text-[11px] text-semantic-success font-medium whitespace-nowrap shrink-0">
                          <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
                          <span>Guarded</span>
                        </div>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Footer / Technique Inspection Popover Drawer */}
      <AnimatePresence mode="wait">
        {selectedTechnique ? (
          <motion.div
            key={selectedTechnique.id}
            initial={shouldReduceMotion ? false : { opacity: 0, scale: 0.985, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0, transition: shouldReduceMotion ? { duration: 0 } : { duration: 0.2, ease: EASE_OUT } }}
            exit={shouldReduceMotion ? undefined : { opacity: 0, scale: 0.985, y: 6, transition: { duration: 0.14, ease: EASE_OUT } }}
            className="border-t border-hairline bg-surface-2 p-4 relative"
          >
            <button
              type="button"
              onClick={() => setSelectedTechnique(null)}
              aria-label="Close technique details"
              className="absolute top-3 right-3 rounded-md p-1 text-ink-secondary hover:text-ink-primary hover:bg-surface-1 transition-colors motion-safe:active:scale-[0.97]"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>

            <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-3 pr-8">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2 font-mono text-micro">
                  <span className="font-bold text-accent-400 whitespace-nowrap shrink-0">{selectedTechnique.id}</span>
                  <span className="text-ink-muted" aria-hidden="true">·</span>
                  <span className="text-ink-secondary">
                    {selectedTechnique.tacticName} ({selectedTechnique.tacticId})
                  </span>
                  {selectedTechnique.isDetected && (
                    <span className="rounded bg-[#fff1f2] border border-[#fecdd3] px-1.5 py-0.5 font-bold text-risk-critical text-[10px] whitespace-nowrap shrink-0">
                      ACTIVE DETECTION IN TOPOLOGY
                    </span>
                  )}
                  {selectedTechnique.associatedCve && (
                    <span className="rounded bg-surface-1 border border-[#fecdd3] px-1.5 py-0.5 font-bold text-risk-critical text-[10px] whitespace-nowrap shrink-0">
                      {selectedTechnique.associatedCve}
                    </span>
                  )}
                </div>
                <h4 className="font-display text-small font-bold text-ink-primary">
                  {selectedTechnique.name}
                </h4>
                <div className="text-micro text-ink-secondary flex flex-wrap gap-x-4 gap-y-1 pt-1 font-mono">
                  <span>
                    Detection: <span className="text-ink-primary">{selectedTechnique.detectionRule}</span>
                  </span>
                  <span>
                    Mitigation: <span className="text-semantic-success font-medium">{selectedTechnique.mitigation}</span>
                  </span>
                  {selectedTechnique.affectedHost && (
                    <span>
                      Target: <span className="text-risk-critical font-bold">{selectedTechnique.affectedHost}</span>
                    </span>
                  )}
                </div>
              </div>

              <a
                href={selectedTechnique.url}
                target="_blank"
                rel="noreferrer"
                className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-hairline bg-surface-1 px-3 py-1.5 font-mono text-micro text-accent-400 hover:text-ink-primary hover:border-edge-strong transition-[transform,color,background-color,border-color] duration-[180ms] motion-safe:active:scale-[0.97] whitespace-nowrap"
              >
                <span>MITRE ATT&amp;CK Docs</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            </div>
          </motion.div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-2 p-2.5 border-t border-hairline bg-surface-2 text-[11px] font-mono text-ink-secondary">
            <div className="flex items-center gap-1.5">
              <Info className="h-3.5 w-3.5 text-accent-400 shrink-0" aria-hidden="true" />
              <span>Select any technique cell to inspect detection rule &amp; mitigation policy</span>
            </div>
            <div>
              <span>
                Monitored Techniques: {killchain?.length ? `${killchain.length} Engine` : `${totalTechniques} Enterprise`} Vectors
              </span>
            </div>
          </div>
        )}
      </AnimatePresence>
    </section>
  );
}
