/**
 * [INPUT]: depends on @tanstack/react-query, react-router-dom, api/client, Button, SeverityBadge, primitives
 * [OUTPUT]: exports RemediationConsole component generating and inspecting defensive Ansible, shell, and cloud patches
 * [POS]: primary view for /app/remediate/:findingId route
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronRight,
  Copy,
  Cpu,
  FileCode,
  Info,
  Layers,
  RotateCw,
  Server,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../../api/client";
import type { Finding, Remediation } from "../../api/types";
import { Button } from "../../components/Button";
import { SeverityBadge } from "../../components/SeverityBadge";
import { Card, ErrorState, LoadingBlock } from "../../components/primitives";
import { useToast } from "../../store/graphStore";

const KINDS: { key: string; label: string; icon: typeof Terminal; desc: string }[] = [
  { key: "ansible", label: "Ansible Playbook", icon: Layers, desc: "Automated multi-node YAML playbook" },
  { key: "shell", label: "Shell Hardening", icon: Terminal, desc: "Direct Bash script with rollback logic" },
  { key: "cloud_cli", label: "Cloud Security Group", icon: Server, desc: "AWS CLI / VPC ingress firewall rule" },
];

export function RemediationConsole() {
  const { findingId } = useParams<{ findingId: string }>();
  const qc = useQueryClient();
  const toast = useToast();
  const [kind, setKind] = useState("shell");

  // load the finding context via the findings list (filtered client-side)
  const findingQ = useQuery({
    queryKey: ["finding", findingId],
    queryFn: async () => {
      const all = await api.findings();
      return all.find((f) => f.id === findingId) ?? null;
    },
  });

  const gen = useMutation({
    mutationFn: (regenerate: boolean) => api.remediate(findingId!, kind, regenerate),
    onError: () => toast.show("Fix generation failed, please retry", "error"),
    onSuccess: (r) => {
      if (!r.refused) toast.show("Defensive fix generated successfully", "success");
    },
  });

  const setStatus = useMutation({
    mutationFn: (status: string) => api.patchFinding(findingId!, status),
    onSuccess: (_d, status) => {
      qc.invalidateQueries();
      toast.show(status === "resolved" ? "Finding marked as resolved" : "Finding marked as remediating", "success");
    },
    onError: () => toast.show("Couldn't update finding status", "error"),
  });

  if (findingQ.isLoading) return <div className="p-10"><LoadingBlock label="Loading finding intelligence..." /></div>;
  if (findingQ.isError || !findingQ.data)
    return (
      <div className="p-10">
        <ErrorState message="Finding not found." onRetry={() => findingQ.refetch()} />
      </div>
    );
  const f = findingQ.data;
  const remediation = gen.data;

  return (
    <div className="w-full space-y-6 px-4 py-6 sm:px-6 lg:px-10">
      {/* Top Breadcrumb & Status Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <Link
          to="/app/findings"
          className="inline-flex min-h-[38px] items-center gap-2 rounded-lg border border-hairline bg-surface-1 px-3.5 py-1.5 text-xs font-semibold text-ink-primary transition-colors hover:border-edge-strong hover:bg-surface-2"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" /> Back to Findings Intelligence
        </Link>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 rounded-md border border-risk-safe/35 bg-risk-safe/10 px-3 py-1 font-mono text-xs font-semibold text-risk-safe">
            <span className="h-2 w-2 rounded-full bg-risk-safe" aria-hidden="true" />
            <span>DEFENSIVE REMEDIATION ENGINE: ONLINE</span>
          </div>
        </div>
      </div>

      {/* Main Studio Title & Target Overview Strip */}
      <div className="rounded-2xl border border-hairline bg-surface-1 p-6 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="font-display text-2xl font-extrabold tracking-tight text-ink-primary lg:text-3xl">
              Remediation &amp; Defense Studio
            </h1>
            <p className="mt-1 text-small text-ink-secondary">
              Synthesizing production-grade defensive playbooks grounded in observed host telemetry.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Button
              type="button"
              loading={gen.isPending}
              onClick={() => gen.mutate(!!remediation)}
              className="px-5 py-2.5 text-sm font-bold"
            >
              {remediation ? <RotateCw className="h-4 w-4" aria-hidden="true" /> : <Terminal className="h-4 w-4" aria-hidden="true" />}
              {remediation ? "Regenerate Patch" : "Synthesize Defensive Fix"}
            </Button>
          </div>
        </div>
      </div>

      {/* Full Width 3-Column Responsive Grid */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-[360px_1fr_360px]">
        <FindingContext finding={f} />

        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            {KINDS.map((k) => {
              const Icon = k.icon;
              const active = kind === k.key;
              return (
                <button
                  key={k.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setKind(k.key)}
                  className={`flex flex-col items-start justify-between rounded-xl border p-3.5 text-left shadow-card transition-[border-color,background-color,transform] duration-150 motion-safe:active:scale-[0.97] ${
                    active
                      ? "border-accent-border bg-accent-wash ring-1 ring-accent-400/25"
                      : "border-hairline bg-surface-1 hover:border-edge-strong hover:bg-surface-2"
                  }`}
                >
                  <div className="flex items-center gap-2 text-xs font-bold">
                    <div className={`flex h-6 w-6 items-center justify-center rounded-lg ${active ? "bg-accent-500 text-on-primary" : "bg-surface-2 text-ink-muted"}`}>
                      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                    </div>
                    <span className={active ? "font-bold text-accent-400" : "text-ink-primary"}>{k.label}</span>
                  </div>
                  <span className="mt-2 text-[11px] leading-tight text-ink-muted">{k.desc}</span>
                </button>
              );
            })}
          </div>

          {gen.isPending && (
            <Card className="border border-hairline bg-surface-1 p-12 text-center">
              <LoadingBlock label="Synthesizing defensive containment patch..." />
            </Card>
          )}

          {remediation?.refused && (
            <Card className="flex items-start gap-3 border border-risk-medium/40 bg-risk-medium/10 p-5">
              <Info className="mt-0.5 h-5 w-5 shrink-0 text-risk-medium" aria-hidden="true" />
              <div className="text-xs leading-relaxed text-ink-secondary">
                <div className="mb-0.5 font-bold text-risk-medium">Defensive Guardrail Enforced</div>
                Drishti generates defensive containment fixes only.
                {remediation.reason && (
                  <span className="mt-1 block text-ink-muted">{remediation.reason}</span>
                )}
              </div>
            </Card>
          )}

          {remediation && !remediation.refused && (
            <TerminalCenterView remediation={remediation} />
          )}

          {!remediation && !gen.isPending && (
            <Card className="border border-hairline bg-surface-1 p-12 text-center">
              <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-hairline bg-surface-2 text-accent-400">
                <Terminal className="h-7 w-7" aria-hidden="true" />
              </div>
              <h2 className="font-display text-lg font-bold text-ink-primary">Ready to Generate Patch</h2>
              <p className="mx-auto mt-2 max-w-lg text-xs leading-relaxed text-ink-secondary">
                Click below to synthesize a verified, production-grade <b>{KINDS.find((k) => k.key === kind)?.label}</b> tailored to isolate and remediate this exposure.
              </p>
              <div className="mt-6">
                <button
                  type="button"
                  onClick={() => gen.mutate(false)}
                  className="inline-flex min-h-[44px] items-center gap-2 rounded-xl bg-accent-500 px-6 py-3 text-sm font-bold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] transition-[background-color,transform] duration-150 hover:bg-accent-600 motion-safe:active:scale-[0.97]"
                >
                  <Terminal className="h-4 w-4" aria-hidden="true" /> Synthesize {KINDS.find((k) => k.key === kind)?.label}
                </button>
              </div>
            </Card>
          )}
        </div>

        <ExecutionSidebar
          remediation={remediation}
          onResolve={() => setStatus.mutate("resolved")}
          onRemediating={() => setStatus.mutate("remediating")}
          resolving={setStatus.isPending}
        />
      </div>
    </div>
  );
}

function FindingContext({ finding: f }: { finding: Finding }) {
  return (
    <div className="space-y-4">
      <Card className="space-y-4 border border-hairline bg-surface-1 p-5">
        <div>
          <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-ink-muted">
            Target Finding Specification
          </span>
          <h2 className="mt-1.5 text-sm font-bold leading-snug text-ink-primary">
            {f.title}
          </h2>
          <div className="mt-2.5 flex items-center gap-2">
            <SeverityBadge severity={f.severity} score={f.cvss} />
            <span className="font-mono text-xs font-bold text-ink-secondary">CVSS {f.cvss}</span>
          </div>
        </div>

        <div className="space-y-2.5 border-b border-t border-hairline py-3.5">
          <DefRow label="CVE Identifier" value={f.cve_id ?? "N/A (Architecture / ACL Flaw)"} mono />
          <DefRow label="Target Host" value={f.asset_hostname ?? f.asset_ip} mono />
          <DefRow label="Host IP Address" value={f.asset_ip} mono />
          <DefRow label="Exposed Port" value={f.service_port ? String(f.service_port) : "All Ingress / Egress Ports"} mono />
          <DefRow label="Finding Status" value={f.status.toUpperCase()} mono />
        </div>

        {f.description && (
          <div className="space-y-1 rounded-xl border border-hairline bg-surface-2 p-3.5 text-xs leading-relaxed text-ink-secondary">
            <span className="block text-[11px] font-bold uppercase tracking-wider text-ink-muted">
              Exposure Vector &amp; Threat Chain
            </span>
            <p>{f.description}</p>
          </div>
        )}
      </Card>

      <Card className="space-y-2 border border-risk-safe/30 bg-risk-safe/10 p-4">
        <div className="flex items-center gap-2 text-xs font-bold text-risk-safe">
          <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          <span>Output Safety Guardrails</span>
        </div>
        <p className="text-[11px] leading-relaxed text-ink-secondary">
          Zero offensive exploit markers permitted. Playbooks enforce non-destructive containment and reversible configurations.
        </p>
      </Card>
    </div>
  );
}

function DefRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-2 text-xs">
      <span className="font-medium text-ink-muted">{label}</span>
      <span className={`font-semibold text-ink-primary ${mono ? "whitespace-nowrap shrink-0 font-mono" : ""}`}>
        {value}
      </span>
    </div>
  );
}

function TerminalCenterView({ remediation }: { remediation: Remediation }) {
  const [copied, setCopied] = useState(false);
  const toast = useToast();

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(remediation.script);
      setCopied(true);
      toast.show("Playbook copied to clipboard", "success");
      setTimeout(() => setCopied(false), 2000);
    } catch {
      toast.show("Failed to copy code", "error");
    }
  };

  return (
    <div className="space-y-4">
      {/* Executive Summary Card */}
      <Card className="border border-hairline bg-surface-1 p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="max-w-xl">
            <h2 className="font-display text-base font-bold text-ink-primary lg:text-lg">{remediation.title}</h2>
            <p className="mt-1.5 text-xs leading-relaxed text-ink-secondary">{remediation.summary}</p>
            {remediation.model && (
              <div className="mt-3 inline-flex items-center gap-1.5 rounded-md border border-hairline bg-surface-2 px-3 py-1 font-mono text-[11px] text-ink-muted">
                <Cpu className="h-3 w-3 text-accent-400" aria-hidden="true" />
                Verified Model: <span className="font-bold text-ink-primary">{remediation.model}</span>
              </div>
            )}
          </div>
          {remediation.estimated_risk_reduction != null && (
            <div className="min-w-[120px] rounded-xl border border-risk-safe/35 bg-risk-safe/10 p-3.5 text-center">
              <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-risk-safe">
                Risk Reduction
              </div>
              <div className="mt-0.5 font-mono text-xl font-extrabold text-risk-safe">
                -{remediation.estimated_risk_reduction}%
              </div>
            </div>
          )}
        </div>
      </Card>

      {/* Code Window in soft recessed inset */}
      <div className="overflow-hidden rounded-2xl border border-hairline bg-bg-inset shadow-inset">
        <div className="flex items-center justify-between border-b border-hairline bg-surface-2 px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Terminal className="h-3.5 w-3.5 text-accent-400" aria-hidden="true" />
            <span className="font-mono text-xs font-bold text-ink-primary">
              {remediation.kind === "ansible" ? "remediate_exposure.yml" : remediation.kind === "shell" ? "harden_host.sh" : "cloud_policy.sh"}
            </span>
          </div>
          <button
            type="button"
            onClick={handleCopy}
            className="flex min-h-[34px] items-center gap-1.5 rounded-lg border border-hairline bg-surface-1 px-3 py-1 font-mono text-xs font-bold text-ink-primary shadow-card transition-[border-color,transform] duration-150 hover:border-edge-strong motion-safe:active:scale-[0.97]"
          >
            {copied ? (
              <>
                <Check className="h-3.5 w-3.5 text-risk-safe" aria-hidden="true" />
                <span className="text-risk-safe">Copied!</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Copy Code</span>
              </>
            )}
          </button>
        </div>

        <pre className="max-h-[460px] overflow-x-auto p-4 font-mono text-[12px] leading-relaxed text-ink-primary selection:bg-accent-500 selection:text-on-primary">
          {remediation.script}
        </pre>
      </div>

      {/* Proof of Grounding Accordion */}
      {remediation.context && <AIInputInspector context={remediation.context} />}
    </div>
  );
}

function ExecutionSidebar({
  remediation,
  onResolve,
  onRemediating,
  resolving,
}: {
  remediation?: Remediation | null;
  onResolve: () => void;
  onRemediating: () => void;
  resolving: boolean;
}) {
  return (
    <div className="space-y-4">
      <Card className="space-y-4 border border-hairline bg-surface-1 p-5">
        <div className="flex items-center justify-between border-b border-hairline pb-2">
          <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-ink-muted">
            Execution Runbook
          </span>
          <span className="rounded bg-surface-2 px-2 py-0.5 font-mono text-[11px] font-bold text-ink-muted">
            {remediation?.steps?.length || 0} Steps
          </span>
        </div>

        {remediation?.steps && remediation.steps.length > 0 ? (
          <div className="space-y-2.5">
            {remediation.steps.map((s, i) => (
              <div key={i} className="flex items-start gap-3 rounded-xl border border-hairline bg-surface-2 p-3 text-xs text-ink-secondary">
                <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md border border-hairline bg-surface-1 font-mono text-[11px] font-bold text-accent-400">
                  {i + 1}
                </span>
                <span className="pt-0.5 leading-relaxed">{s}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="p-6 text-center text-xs text-ink-muted">
            Synthesize a fix to generate automated step-by-step validation guidance.
          </div>
        )}

        {remediation?.requires_restart && (
          <div className="flex items-center gap-2 rounded-xl border border-risk-medium/30 bg-risk-medium/10 p-3 text-xs font-semibold text-risk-medium">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>Requires a daemon/service restart</span>
          </div>
        )}
      </Card>

      <Card className="space-y-3 border border-hairline bg-surface-1 p-5">
        <span className="block font-mono text-[11px] font-bold uppercase tracking-wider text-ink-muted">
          Workflow Status Actions
        </span>

        <Button
          type="button"
          loading={resolving}
          onClick={onResolve}
          className="w-full justify-center bg-accent-500 py-2.5 font-bold text-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.45),0_4px_12px_-2px_rgba(32,138,104,0.22)] hover:bg-accent-600"
        >
          <CheckCircle2 className="h-4 w-4" aria-hidden="true" /> Mark Finding Resolved
        </Button>

        <Button
          type="button"
          variant="ghost"
          onClick={onRemediating}
          className="w-full justify-center py-2.5"
        >
          Mark in Remediating State
        </Button>
      </Card>
    </div>
  );
}

function AIInputInspector({ context }: { context: Record<string, unknown> }) {
  const [open, setOpen] = useState(false);
  return (
    <Card className="overflow-hidden border border-hairline bg-surface-1 p-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between px-4 py-3 text-xs font-semibold text-ink-secondary transition-colors hover:bg-surface-2"
      >
        <div className="flex items-center gap-2">
          <ChevronRight className={`h-4 w-4 text-ink-muted transition-transform ${open ? "rotate-90" : ""}`} aria-hidden="true" />
          <span className="font-mono text-[11px] font-bold uppercase tracking-wider text-ink-muted">
            Grounding Audit
          </span>
          <span className="text-ink-muted">Exact telemetry payload passed to LLM</span>
        </div>
        <FileCode className="h-3.5 w-3.5 text-ink-muted" aria-hidden="true" />
      </button>
      {open && (
        <pre className="max-h-72 overflow-auto border-t border-hairline bg-bg-inset p-4 font-mono text-[11px] leading-relaxed text-ink-primary">
          {JSON.stringify(context, null, 2)}
        </pre>
      )}
    </Card>
  );
}
