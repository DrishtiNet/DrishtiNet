/**
 * [INPUT]: depends on useMutation/useQueryClient from @tanstack/react-query, api from @/api/client, useAuth, useToast, Framer Motion, Lucide icons
 * [OUTPUT]: exports Onboarding with edge deployment setup and a refresh action for a separately provisioned developer sample sandbox
 * [POS]: first-run Mint-Pearl & SeaGreen command center initialization interface for organizations with zero assets
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
// Drishti Executive First-Run Command Center Initialization & Google for Startups Showcase Hub
import { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import {
  ArrowRight,
  Check,
  Cloud,
  Code2,
  Container,
  Copy,
  Cpu,
  DollarSign,
  GitFork,
  Info,
  Layers,
  Lock,
  Radio,
  RefreshCw,
  Rocket,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
  Zap,
} from "lucide-react";
import { api } from "../../api/client";
import { useAuth } from "../../auth";
import { useToast } from "../../store/graphStore";

type DeployTab = "docker" | "k8s" | "python" | "terraform";

const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];

const ARCH_STAGES = [
  {
    num: "Stage 1",
    name: "Edge Telemetry Ingestion",
    tag: "INPUT STAGE",
    selectedClass: "border-accent-border bg-accent-wash shadow-card",
    icon: Radio,
    metric: "10k events/sec · Passive",
    summary: "eBPF Kernel Probes · VPC Flow Logs · K8s CNI",
    details: "Collects socket connection state, open ports, and routing tables via zero-overhead eBPF hooks without exfiltrating customer payload data.",
  },
  {
    num: "Stage 2",
    name: "Drishti Engine Neural Model",
    tag: "PREDICTIVE AI",
    selectedClass: "border-accent-border bg-accent-wash shadow-card",
    icon: Cpu,
    metric: "4ms Inference · GNN Weights",
    summary: "Graph Neural Networks · CVSS 3.1 Prior",
    details: "Neural graph embeddings evaluate lateral hop reachability, credential leak probability, and adversary pivot likelihood across air-gapped subnets.",
  },
  {
    num: "Stage 3",
    name: "Yen's K-Shortest Paths",
    tag: "GRAPH TRAVERSAL",
    selectedClass: "border-[#fde68a] bg-[#fffbeb] shadow-card",
    icon: GitFork,
    metric: "K=25 Ranked Vectors",
    summary: "Loopless Graph Search · Adjacency Matrix",
    details: "Discovers every mathematically viable attacker trajectory from public internet ingress to internal database and payment crown jewels.",
  },
  {
    num: "Stage 4",
    name: "Executive Exposure SOC",
    tag: "DECISION COMMAND",
    selectedClass: "border-[#a5e3cb] bg-[#e4f8f0] shadow-card",
    icon: DollarSign,
    metric: "$4.2M Dollar Quantification",
    summary: "Financial Blast Radius · 1-Click Fix",
    details: "Translates abstract technical vulnerabilities into financial loss exposure and generates 1-click cloud hardening playbooks.",
  },
];

export function Onboarding() {
  const { user } = useAuth();
  const qc = useQueryClient();
  const toast = useToast();

  const [activeTab, setActiveTab] = useState<DeployTab>("docker");
  const [copiedTab, setCopiedTab] = useState<string | null>(null);
  const [activeArchIndex, setActiveArchIndex] = useState(0);
  const [loadStepIndex, setLoadStepIndex] = useState(0);

  const loadSample = useMutation({
    mutationFn: () => api.loadSample(),
    onSuccess: () => {
      qc.invalidateQueries();
      toast.show("Sample data refreshed.", "success");
    },
    onError: () => toast.show("Couldn't refresh sample data. Confirm you're using a provisioned developer sample sandbox and try again.", "error"),
  });

  const agentToken = useMutation({
    mutationFn: () => api.agentToken(),
    onSuccess: () => {
      toast.show("Sovereign Agent Token generated successfully", "success");
    },
    onError: () => toast.show("Failed to generate token. Try again.", "error"),
  });

  useEffect(() => {
    if (!loadSample.isPending) {
      setLoadStepIndex(0);
      return;
    }
    const timer = setInterval(() => {
      setLoadStepIndex((prev) => (prev < 3 ? prev + 1 : prev));
    }, 1200);
    return () => clearInterval(timer);
  }, [loadSample.isPending]);

  const origin = typeof window !== "undefined" ? window.location.origin : "https://soc.drishti.io";
  const tokenValue = agentToken.data?.token || "drishti_live_token_sec_placeholder";
  const orgSlugValue = agentToken.data?.org_slug || user?.org_slug || "acme-retail";

  const getCommand = (tab: DeployTab): string => {
    switch (tab) {
      case "docker":
        return [
          `# 1. Pull and execute sovereign Drishti collector daemon`,
          `docker run -d \\`,
          `  --name drishti-agent \\`,
          `  --restart=always \\`,
          `  --net=host \\`,
          `  -e DRISHTI_SERVER="${origin}" \\`,
          `  -e DRISHTI_TOKEN="${tokenValue}" \\`,
          `  -e DRISHTI_ORG="${orgSlugValue}" \\`,
          `  drishti/agent:latest`,
        ].join("\n");
      case "k8s":
        return [
          `# 1. Add Drishti Sovereign Charts repository`,
          `helm repo add drishti https://charts.drishti.io`,
          `helm repo update`,
          ``,
          `# 2. Deploy Sovereign eBPF Telemetry DaemonSet across cluster nodes`,
          `helm install drishti-agent drishti/drishti-agent \\`,
          `  --namespace drishti-system --create-namespace \\`,
          `  --set server="${origin}" \\`,
          `  --set token="${tokenValue}" \\`,
          `  --set orgSlug="${orgSlugValue}" \\`,
          `  --set ebpf.enabled=true \\`,
          `  --set telemetry.passiveOnly=true`,
        ].join("\n");
      case "python":
        return [
          `# 1. Download sovereign standalone single-file agent`,
          `curl -sSL ${origin}/agent.py -o drishti_agent.py`,
          ``,
          `# 2. Execute passive telemetry sensor`,
          `python3 drishti_agent.py \\`,
          `  --server "${origin}" \\`,
          `  --token "${tokenValue}" \\`,
          `  --org-slug "${orgSlugValue}" \\`,
          `  --continuous`,
        ].join("\n");
      case "terraform":
        return [
          `# Drishti Sovereign Multi-Cloud Telemetry Module`,
          `module "drishti_telemetry" {`,
          `  source  = "drishti/aws-exposure-sensor/aws"`,
          `  version = "~> 2.4.0"`,
          ``,
          `  drishti_server     = "${origin}"`,
          `  agent_token        = "${tokenValue}"`,
          `  org_slug           = "${orgSlugValue}"`,
          `  enable_vpc_flow    = true`,
          `  enable_cloudtrail  = true`,
          `  enable_guardduty   = true`,
          `  passive_inspection = true`,
          `}`,
        ].join("\n");
    }
  };

  const copyToClipboard = async (tab: DeployTab) => {
    try {
      await navigator.clipboard.writeText(getCommand(tab));
      setCopiedTab(tab);
      toast.show(`${tab.toUpperCase()} configuration copied to clipboard`, "success");
      setTimeout(() => setCopiedTab(null), 2000);
    } catch {
      toast.show("Could not access clipboard", "error");
    }
  };

  const LOADING_STEPS = [
    "Ingesting 10-node hybrid multi-cloud retail topology...",
    "Compiling network adjacency matrix & perimeter firewall rules...",
    "Running Yen's K-Shortest Paths loopless attack traversal...",
    "Inferring Drishti Engine Neural World Model breach risk ($4.2M)...",
  ];

  return (
    <MotionConfig reducedMotion="user">
      <div className="relative min-h-screen bg-canvas pb-24 text-ink-primary">
        <div className="relative z-10 mx-auto max-w-7xl space-y-12 px-4 pt-8 sm:px-6 lg:px-8">
          {/* 1. Executive Showcase Header */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0, transition: { duration: 0.22, ease: EASE_OUT } }}
            className="mx-auto max-w-4xl space-y-5 text-center"
          >
            <h1 className="font-display text-3xl font-extrabold leading-tight tracking-tight text-ink-primary sm:text-4xl lg:text-5xl">
              Drishti Autonomous Threat Exposure Command Center
            </h1>

            <p className="mx-auto max-w-[65ch] text-base leading-relaxed text-ink-secondary sm:text-lg">
              Set up your exposure model or refresh data in a developer sample sandbox.
            </p>

            {/* Operational Status Ticker */}
            <div className="flex flex-wrap items-center justify-center gap-2.5 pt-2">
              <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-1 px-3 py-1.5 font-mono text-xs text-ink-secondary shadow-card">
                <span className="text-ink-muted">ORG:</span>
                <span className="font-semibold text-ink-primary">{user?.org_name || "Acme Retail Enterprise"}</span>
              </div>
              <div className="flex items-center gap-2 rounded-lg border border-[#fde68a] bg-[#fffbeb] px-3 py-1.5 font-mono text-xs text-[#92400e] shadow-card">
                <span>STATE:</span>
                <span className="font-semibold">0 ASSETS REGISTERED</span>
              </div>
              <div className="flex items-center gap-2 rounded-lg border border-accent-border bg-accent-wash px-3 py-1.5 font-mono text-xs text-accent-400 shadow-card">
                <span>DEFCON:</span>
                <span className="font-semibold">5 · STANDBY INITIALIZATION</span>
              </div>
              <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-1 px-3 py-1.5 font-mono text-xs text-ink-secondary shadow-card">
                <Cpu className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                <span className="font-semibold text-ink-primary">Drishti Engine v3.4 Active</span>
              </div>
            </div>
          </motion.div>

          {/* 2. Two Setup Options */}
          <div className="grid grid-cols-1 items-start gap-8 lg:grid-cols-2">
            {/* Option A: Developer Sample Sandbox */}
            <motion.div
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0, transition: { duration: 0.22, delay: 0.04, ease: EASE_OUT } }}
              className="group relative flex flex-col rounded-2xl border border-hairline bg-surface-1 p-6 shadow-card transition-[border-color] duration-200 [transition-timing-function:var(--ease-out)] hover:border-edge-strong sm:p-8"
            >
              <div className="flex items-center gap-4">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-accent-border bg-accent-wash text-accent-400 shadow-card">
                  <Rocket className="h-6 w-6" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="font-display text-xl font-bold text-ink-primary">
                    Developer Sample Sandbox
                  </h2>
                  <p className="mt-0.5 font-mono text-xs text-ink-muted">
                    Multi-cloud retail topology
                  </p>
                </div>
              </div>

              <p className="mt-4 max-w-[65ch] text-sm leading-relaxed text-ink-secondary">
                Refresh sample data in a separately provisioned developer sample sandbox.
              </p>

              {/* Feature Items */}
              <div className="mt-5 grid grid-cols-1 gap-2 text-xs sm:grid-cols-2">
                <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-2 px-3 py-2 text-ink-secondary">
                  <Server className="h-3.5 w-3.5 shrink-0 text-accent-400" aria-hidden="true" />
                  <span>10 Hybrid Cloud Assets</span>
                </div>
                <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-2 px-3 py-2 text-ink-secondary">
                  <GitFork className="h-3.5 w-3.5 shrink-0 text-accent-400" aria-hidden="true" />
                  <span>25+ Yen&apos;s K-Shortest Paths</span>
                </div>
                <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-2 px-3 py-2 text-ink-secondary">
                  <Shield className="h-3.5 w-3.5 shrink-0 text-[#92400e]" aria-hidden="true" />
                  <span>Log4Shell &amp; Spring4Shell CVEs</span>
                </div>
                <div className="flex items-center gap-2 rounded-lg border border-hairline bg-surface-2 px-3 py-2 text-ink-secondary">
                  <DollarSign className="h-3.5 w-3.5 shrink-0 text-[#156d49]" aria-hidden="true" />
                  <span>$4.2M Dollar Exposure Blast</span>
                </div>
              </div>

              {/* Sample Refresh Action & Progress */}
              <div className="mt-8 border-t border-hairline pt-4">
                {loadSample.isPending ? (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between font-mono text-xs text-accent-400">
                      <span className="flex items-center gap-2">
                        <RefreshCw className="h-3.5 w-3.5 animate-spin text-accent-400 motion-reduce:animate-none" aria-hidden="true" />
                        REFRESHING SAMPLE DATA
                      </span>
                      <span>STAGE {loadStepIndex + 1} / 4</span>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-bg-inset shadow-inset">
                      <motion.div
                        className="h-full bg-accent-500"
                        initial={{ width: "15%" }}
                        animate={{ width: `${(loadStepIndex + 1) * 25}%` }}
                        transition={{ duration: 0.25, ease: EASE_OUT }}
                      />
                    </div>
                    <p className="font-mono text-xs text-ink-muted">
                      &gt; {LOADING_STEPS[loadStepIndex]}
                    </p>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => loadSample.mutate()}
                    disabled={loadSample.isPending}
                    className="group/btn relative flex min-h-[48px] w-full items-center justify-center gap-3 rounded-xl bg-accent-500 px-6 py-3.5 font-display text-sm font-bold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] transition-[transform,background-color,box-shadow] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:bg-accent-600 motion-safe:active:scale-[0.97] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <Rocket className="h-5 w-5 shrink-0" aria-hidden="true" />
                    <span>Refresh sample data</span>
                    <ArrowRight className="h-4 w-4 shrink-0 transition-transform duration-[160ms] [transition-timing-function:var(--ease-out)] group-hover/btn:translate-x-0.5 motion-reduce:transition-none" aria-hidden="true" />
                  </button>
                )}
              </div>
            </motion.div>

            {/* Option B: Deploy Sovereign Edge Agent */}
            <motion.div
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0, transition: { duration: 0.22, delay: 0.08, ease: EASE_OUT } }}
              className="group relative flex flex-col rounded-2xl border border-hairline bg-surface-1 p-6 shadow-card transition-[border-color] duration-200 [transition-timing-function:var(--ease-out)] hover:border-edge-strong sm:p-8"
            >
              <div className="flex items-center gap-4">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-[#a5e3cb] bg-[#e4f8f0] text-[#187a5b] shadow-card">
                  <Terminal className="h-6 w-6" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="font-display text-xl font-bold text-ink-primary">
                    Deploy Sovereign Edge Agent
                  </h2>
                  <p className="mt-0.5 font-mono text-xs text-ink-muted">
                    Sovereign Air-Gapped · eBPF Kernel Probes · Zero Payload Exfiltration
                  </p>
                </div>
              </div>

              <p className="mt-4 max-w-[65ch] text-sm leading-relaxed text-ink-secondary">
                Run the single-file sovereign collector or container daemon inside your VPC, Kubernetes cluster, or on-prem datacenter.
                Streams passive asset metadata, subnet connections, and open ports with zero customer payload egress.
              </p>

              {/* Token Generation State */}
              {!agentToken.data ? (
                <div className="mt-6 space-y-3 rounded-xl border border-hairline bg-surface-2 p-4 shadow-inset">
                  <div className="flex items-center justify-between gap-2">
                    <div className="font-mono text-xs font-medium text-ink-secondary">AUTHENTICATION ENCLAVE</div>
                    <div className="flex items-center gap-1 font-mono text-[11px] font-semibold text-[#92400e]">
                      <Lock className="h-3 w-3" aria-hidden="true" /> TOKEN REQUIRED
                    </div>
                  </div>
                  <p className="text-xs text-ink-secondary">
                    Click below to generate a cryptographically bound sovereign edge token for organization{" "}
                    <span className="font-semibold text-ink-primary">{user?.org_name || "your organization"}</span>.
                  </p>
                  <button
                    type="button"
                    onClick={() => agentToken.mutate()}
                    disabled={agentToken.isPending}
                    className="flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg border border-accent-border bg-accent-wash px-4 py-2.5 font-mono text-xs font-semibold text-accent-400 shadow-card transition-[transform,background-color,border-color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-accent-500 motion-safe:active:scale-[0.97] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {agentToken.isPending ? (
                      <>
                        <RefreshCw className="h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />
                        <span>Generating Cryptographic Token...</span>
                      </>
                    ) : (
                      <>
                        <KeyIcon />
                        <span>Generate Sovereign Agent Token</span>
                      </>
                    )}
                  </button>
                </div>
              ) : (
                <div className="mt-5 space-y-4">
                  <div
                    role="tablist"
                    aria-label="Deployment method"
                    className="scrollbar-thin flex items-center gap-1.5 overflow-x-auto border-b border-hairline pb-2"
                  >
                    {(
                      [
                        { id: "docker", label: "Docker", icon: Container },
                        { id: "k8s", label: "Kubernetes Helm", icon: Layers },
                        { id: "python", label: "Python CLI", icon: Code2 },
                        { id: "terraform", label: "Terraform / AWS", icon: Cloud },
                      ] as const
                    ).map((t) => {
                      const Icon = t.icon;
                      const isActive = activeTab === t.id;
                      return (
                        <button
                          key={t.id}
                          type="button"
                          role="tab"
                          aria-selected={isActive}
                          onClick={() => setActiveTab(t.id)}
                          className={`inline-flex min-h-[44px] shrink-0 items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-xs transition-[transform,background-color,border-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.97] sm:min-h-0 ${
                            isActive
                              ? "border-accent-border bg-accent-wash font-semibold text-accent-400 shadow-card"
                              : "border-transparent text-ink-secondary hover:bg-surface-2 hover:text-ink-primary"
                          }`}
                        >
                          <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>{t.label}</span>
                        </button>
                      );
                    })}
                  </div>

                  {/* Recessed Mint-Pearl Code Well */}
                  <div className="relative overflow-hidden rounded-xl border border-hairline bg-bg-inset shadow-inset">
                    <div className="flex items-center justify-between gap-2 border-b border-hairline bg-surface-2 px-4 py-2">
                      <div className="flex items-center gap-2">
                        <Terminal className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
                        <span className="font-mono text-[11px] font-medium uppercase text-ink-secondary">
                          {activeTab} deployment manifest
                        </span>
                      </div>

                      <button
                        type="button"
                        onClick={() => copyToClipboard(activeTab)}
                        className="inline-flex min-h-[44px] items-center gap-1.5 rounded-md border border-hairline bg-surface-1 px-2.5 py-1 font-mono text-xs text-ink-secondary shadow-card transition-[transform,border-color,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-accent-border hover:text-accent-400 motion-safe:active:scale-[0.97] sm:min-h-0"
                      >
                        {copiedTab === activeTab ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-[#156d49]" aria-hidden="true" />
                            <span className="text-[#156d49]">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Copy</span>
                          </>
                        )}
                      </button>
                    </div>

                    <pre className="scrollbar-thin max-h-56 overflow-x-auto bg-bg-inset p-4 font-mono text-xs leading-relaxed text-ink-primary">
                      <code>{getCommand(activeTab)}</code>
                    </pre>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-surface-2 px-3 py-2 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="h-2 w-2 rounded-full bg-[#156d49]" aria-hidden="true" />
                      <span className="font-mono text-ink-secondary">
                        Awaiting initial edge snapshot on <span className="font-semibold text-ink-primary">/api/agent/snapshot</span>
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => agentToken.mutate()}
                      className="min-h-[44px] font-mono text-[11px] font-medium text-accent-400 underline transition-[transform,color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:text-ink-primary motion-safe:active:scale-[0.97] sm:min-h-0"
                    >
                      Regenerate
                    </button>
                  </div>
                </div>
              )}

              <div className="mt-auto flex items-start gap-2 pt-6 text-xs text-ink-muted">
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
                <span>
                  Telemetry operates outbound-only over TLS 1.3. No customer data or SQL payloads leave your boundary.
                </span>
              </div>
            </motion.div>
          </div>

          {/* 3. Interactive Architecture Preview */}
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0, transition: { duration: 0.22, delay: 0.12, ease: EASE_OUT } }}
            className="space-y-6 rounded-2xl border border-hairline bg-surface-1 p-6 shadow-card sm:p-8"
          >
            <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
              <div>
                <h2 className="font-display text-xl font-bold text-ink-primary">
                  Real-Time Autonomous Threat Traversal Flow
                </h2>
                <p className="mt-1 font-mono text-xs text-ink-muted">
                  Drishti Autonomous Pipeline Architecture
                </p>
              </div>
              <p className="max-w-md text-sm text-ink-secondary sm:text-right">
                Explore how raw multi-cloud telemetry is transformed into actionable breach forecasting and financial exposure quantification.
              </p>
            </div>

            <div className="relative grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
              {ARCH_STAGES.map((stage, idx) => {
                const Icon = stage.icon;
                const isSelected = activeArchIndex === idx;
                return (
                  <button
                    key={stage.num}
                    type="button"
                    onClick={() => setActiveArchIndex(idx)}
                    aria-pressed={isSelected}
                    className={`group/card relative flex flex-col justify-between rounded-xl border p-5 text-left transition-[transform,background-color,border-color,box-shadow] duration-[160ms] [transition-timing-function:var(--ease-out)] motion-safe:active:scale-[0.98] ${
                      isSelected
                        ? stage.selectedClass
                        : "border-hairline bg-surface-2 hover:border-edge-strong hover:bg-surface-1 hover:shadow-card"
                    }`}
                  >
                    <div className="w-full space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-bold uppercase tracking-wider text-ink-muted">
                          {stage.num}
                        </span>
                        <span className="whitespace-nowrap shrink-0 rounded border border-hairline bg-surface-1 px-2 py-0.5 font-mono text-[10px] font-medium text-ink-secondary">
                          {stage.tag}
                        </span>
                      </div>

                      <div className="flex items-center gap-3">
                        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-accent-border bg-accent-wash text-accent-400">
                          <Icon className="h-5 w-5" aria-hidden="true" />
                        </div>
                        <div className="font-display text-sm font-bold leading-snug text-ink-primary">
                          {stage.name}
                        </div>
                      </div>

                      <p className="line-clamp-2 text-xs text-ink-secondary">
                        {stage.summary}
                      </p>
                    </div>

                    <div className="mt-4 flex w-full items-center justify-between border-t border-hairline pt-3 font-mono text-xs">
                      <span className="font-semibold text-accent-400">{stage.metric}</span>
                      <span className="text-[11px] text-ink-muted group-hover/card:text-ink-primary">
                        {isSelected ? "Active" : "Inspect"}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            <AnimatePresence mode="wait">
              <motion.div
                key={activeArchIndex}
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0, transition: { duration: 0.18, ease: EASE_OUT } }}
                exit={{ opacity: 0, y: -4, transition: { duration: 0.12, ease: EASE_OUT } }}
                className="flex flex-col items-start justify-between gap-4 rounded-xl border border-hairline bg-bg-inset p-4 shadow-inset sm:flex-row sm:items-center sm:p-5"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-bold uppercase text-accent-400">
                      {ARCH_STAGES[activeArchIndex].num} Specification:
                    </span>
                    <span className="text-sm font-semibold text-ink-primary">
                      {ARCH_STAGES[activeArchIndex].name}
                    </span>
                  </div>
                  <p className="max-w-3xl text-xs leading-relaxed text-ink-secondary">
                    {ARCH_STAGES[activeArchIndex].details}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2 rounded-lg border border-accent-border bg-accent-wash px-3 py-1.5 font-mono text-xs font-medium text-accent-400">
                  <Zap className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{ARCH_STAGES[activeArchIndex].metric}</span>
                </div>
              </motion.div>
            </AnimatePresence>
          </motion.div>

          {/* 4. Enterprise Assurance Footer */}
          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-hairline pt-4 text-xs text-ink-muted">
            <div className="flex flex-wrap items-center gap-4 sm:gap-6">
              <span className="flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
                Google for Startups Cloud Security Showcase Edition
              </span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span className="hidden sm:inline">MITRE ATT&amp;CK Enterprise Matrix v14</span>
              <span className="hidden sm:inline" aria-hidden="true">·</span>
              <span className="hidden sm:inline">CVSS 3.1 &amp; CISA KEV Scoring</span>
            </div>
            <div className="font-mono text-[11px] text-ink-muted">
              Drishti Defense Kernel v3.4 · Air-Gapped Ready
            </div>
          </div>
        </div>
      </div>
    </MotionConfig>
  );
}

function KeyIcon() {
  return (
    <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
      <path
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth={2}
        d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z"
      />
    </svg>
  );
}
