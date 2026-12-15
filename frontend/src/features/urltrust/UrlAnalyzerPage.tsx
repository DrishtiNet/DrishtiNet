/**
 * [INPUT]: depends on @tanstack/react-query, api/client, Button, Card, EmptyState, RISK_TEXT
 * [OUTPUT]: exports UrlAnalyzerPage component for live domain reputation, TLS, and signal inspection
 * [POS]: primary view for /app/url-analyzer route
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import clsx from "clsx";
import {
  AlertTriangle,
  CheckCircle2,
  FileText,
  Globe,
  HelpCircle,
  Lock,
  MinusCircle,
  Search,
  ShieldCheck,
  Unlink,
  WifiOff,
  XCircle,
} from "lucide-react";
import { useState } from "react";
import { api, ApiError } from "../../api/client";
import type {
  SignalStatus,
  TrustBand,
  UrlAnalysisResult,
  UrlSignal,
} from "../../api/types";
import { Button } from "../../components/Button";
import { Card, EmptyState, LoadingBlock } from "../../components/primitives";
import { RISK_TEXT, type RiskToken } from "../../lib/format";

/** Band -> risk-ramp token (Trusted = sage, Caution = amber, High Risk = crimson). */
const BAND_TOKEN: Record<TrustBand, RiskToken> = {
  Trusted: "safe",
  Caution: "medium",
  "High Risk": "critical",
};
const BAND_RING: Record<TrustBand, string> = {
  Trusted: "border-risk-safe/45 bg-risk-safe/[0.08]",
  Caution: "border-risk-medium/45 bg-risk-medium/[0.08]",
  "High Risk": "border-risk-critical/45 bg-risk-critical/[0.08]",
};

/** Each status gets a distinct look. Unavailable states (unknown / not_configured
 * / unreachable) are muted and never rendered as passing green. */
const STATUS_UI: Record<
  SignalStatus,
  { icon: typeof CheckCircle2; tint: string; label: string; counted: boolean }
> = {
  pass: { icon: CheckCircle2, tint: "text-risk-safe", label: "Pass", counted: true },
  warn: { icon: AlertTriangle, tint: "text-risk-medium", label: "Caution", counted: true },
  fail: { icon: XCircle, tint: "text-risk-critical", label: "Fail", counted: true },
  unknown: { icon: HelpCircle, tint: "text-ink-muted", label: "Unknown", counted: false },
  not_configured: { icon: MinusCircle, tint: "text-ink-muted", label: "Not configured", counted: false },
  unreachable: { icon: WifiOff, tint: "text-ink-muted", label: "Unreachable", counted: false },
};

export function UrlAnalyzerPage() {
  const [url, setUrl] = useState("");
  const qc = useQueryClient();

  const analyze = useMutation({
    mutationFn: (u: string) => api.analyzeUrl(u),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["url-history"] }),
  });

  const history = useQuery({ queryKey: ["url-history"], queryFn: () => api.urlHistory() });

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (url.trim()) analyze.mutate(url.trim());
  };

  const result = analyze.data;
  const err = analyze.error as ApiError | null;

  return (
    <div className="mx-auto max-w-4xl p-4 sm:p-6">
      <header className="mb-5">
        <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
          Is this site safe to trust?
        </h1>
        <p className="mt-1.5 max-w-2xl text-small text-ink-secondary">
          Paste a link. Drishti inspects its structure, live connection, certificate, domain age, and
          (if configured) threat-intel feeds, then shows a transparent verdict built only from signals
          it could actually evaluate.
        </p>
      </header>

      <form onSubmit={submit} className="mb-6 flex flex-col gap-2 sm:flex-row">
        <div className="relative flex-1">
          <Globe className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-muted" aria-hidden="true" />
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="example.com or https://site.com/login"
            aria-label="URL to analyze"
            className="neu-inset min-h-[44px] w-full rounded-md border border-edge-strong bg-bg-inset py-2.5 pl-9 pr-3 font-mono text-small text-ink-primary placeholder:text-ink-muted shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400/70"
          />
        </div>
        <Button type="submit" loading={analyze.isPending} disabled={!url.trim()} className="min-h-[44px]">
          <Search className="h-4 w-4" aria-hidden="true" /> Analyze
        </Button>
      </form>

      {analyze.isPending && (
        <Card className="mb-6 p-4">
          <LoadingBlock label="Inspecting domain reputation, TLS certificate, and connection..." />
        </Card>
      )}

      {err && (
        <Card className="mb-6 border-risk-critical/40 p-4">
          <div className="flex items-center gap-2 text-small text-risk-critical">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{err.message || "Couldn't analyze that URL."}</span>
          </div>
        </Card>
      )}

      {!result && !analyze.isPending && !err && (
        <EmptyState
          title="No analysis yet"
          hint="Enter a URL above to get a trust verdict, the real signals behind it, and website details."
        />
      )}

      {result && <ResultView result={result} />}

      {history.data && history.data.length > 0 && (
        <div className="mt-8">
          <h2 className="mb-2 text-small font-semibold uppercase tracking-[0.02em] text-ink-muted">Recent analyses</h2>
          <Card className="divide-y divide-hairline">
            {history.data.map((h) => (
              <div key={h.id} className="flex items-center justify-between gap-3 px-4 py-2.5">
                <span className="min-w-0 truncate font-mono text-small text-ink-secondary">{h.url}</span>
                <span className={clsx("shrink-0 text-small font-medium tabular-nums", RISK_TEXT[BAND_TOKEN[h.band]])}>
                  {h.band} · {h.score.toFixed(0)}
                </span>
              </div>
            ))}
          </Card>
        </div>
      )}
    </div>
  );
}

function ResultView({ result }: { result: UrlAnalysisResult }) {
  const token = BAND_TOKEN[result.band];
  return (
    <div className="space-y-6">
      {/* Verdict */}
      <Card enter className={clsx("border p-5", BAND_RING[result.band])}>
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <ShieldCheck className={clsx("h-6 w-6 shrink-0", RISK_TEXT[token])} aria-hidden="true" />
              <span className={clsx("font-display text-h1", RISK_TEXT[token])}>{result.band}</span>
            </div>
            <div className="mt-1 truncate font-mono text-small text-ink-secondary">
              evaluated {result.evaluated_count} signals · {result.website?.host ?? result.url}
            </div>
          </div>
          <div className="text-right">
            <div className={clsx("font-display text-display leading-none tabular-nums", RISK_TEXT[token])}>
              {result.score.toFixed(0)}
              <span className="text-h3 text-ink-muted">/100</span>
            </div>
            <div className="mt-1 text-[11px] font-medium uppercase tracking-[0.02em] text-ink-muted">trust score</div>
          </div>
        </div>
      </Card>

      {/* AI summary */}
      {result.ai_summary && (
        <Card className="p-4">
          <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-[0.02em] text-accent-400">
            <FileText className="h-3.5 w-3.5" aria-hidden="true" /> Plain-language summary
          </div>
          <p className="text-small leading-relaxed text-ink-secondary">{result.ai_summary}</p>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <WebsitePanel result={result} />
        <ReputationPanel result={result} />
      </div>

      <SignalsPanel signals={result.signals} />

      <p className="text-[11px] text-ink-muted">{result.disclaimer}</p>
    </div>
  );
}

function Row({ label, value, mono = true }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-3 py-1.5">
      <span className="shrink-0 text-small text-ink-muted">{label}</span>
      <span className={clsx("min-w-0 text-right text-small text-ink-secondary", mono && "font-mono")}>{value}</span>
    </div>
  );
}

function WebsitePanel({ result }: { result: UrlAnalysisResult }) {
  const w = result.website;
  if (!w) return null;
  return (
    <Card className="p-4">
      <div className="mb-2 text-small font-semibold text-ink-primary">Website details</div>
      <div className="divide-y divide-hairline">
        <Row
          label="Connection"
          value={
            <span className={clsx("inline-flex items-center gap-1", w.https ? "text-risk-safe" : "text-risk-medium")}>
              <Lock className="h-3 w-3" aria-hidden="true" /> {w.scheme.toUpperCase()}
            </span>
          }
        />
        <Row
          label="TLS certificate"
          value={
            w.tls.valid == null
              ? "--"
              : w.tls.valid
                ? `Valid · ${w.tls.issuer ?? "issuer unknown"}`
                : "Invalid / expired"
          }
        />
        {w.tls.expires && <Row label="Certificate expires" value={w.tls.expires} />}
        <Row
          label="Domain age"
          value={w.domain_age_days == null ? "Unknown" : `${w.domain_age_days.toLocaleString()} days`}
        />
        <Row label="Registrar" value={w.registrar ?? "Unknown"} mono={!!w.registrar} />
        <Row label="HTTP status" value={w.http_status ?? "--"} />
        <Row
          label="Final URL"
          value={
            <span className="inline-flex max-w-full items-center gap-1" title={w.redirects_offsite ? "Redirects off-site" : undefined}>
              {w.redirects_offsite && <Unlink className="h-3 w-3 shrink-0 text-risk-medium" aria-label="Redirects off-site" />}
              <span className="max-w-[220px] truncate">{result.final_url ?? result.url}</span>
            </span>
          }
        />
        {w.redirect_chain.length > 1 && (
          <Row label="Redirects" value={`${w.redirect_chain.length - 1} hop(s)`} />
        )}
      </div>
    </Card>
  );
}

function ReputationPanel({ result }: { result: UrlAnalysisResult }) {
  const providers = result.providers;
  if (!providers) return null;
  const sb = providers.safe_browsing ?? { configured: false };
  const vt = providers.virustotal ?? { configured: false };
  return (
    <Card className="p-4">
      <div className="mb-2 text-small font-semibold text-ink-primary">Threat-intel reputation</div>
      <div className="space-y-3">
        <ProviderRow
          name="Google Safe Browsing"
          configured={Boolean(sb.configured)}
          state={
            !sb.configured
              ? { kind: "unconfigured" }
              : sb.error
                ? { kind: "error", text: sb.error }
                : sb.verdict === "flagged"
                  ? { kind: "bad", text: `Flagged: ${(sb.threats ?? []).join(", ") || "threat"}` }
                  : { kind: "good", text: "No threats found" }
          }
        />
        <ProviderRow
          name="VirusTotal"
          configured={Boolean(vt.configured)}
          state={
            !vt.configured
              ? { kind: "unconfigured" }
              : vt.error
                ? { kind: "error", text: vt.error }
                : (vt.malicious ?? 0) > 0
                  ? { kind: "bad", text: `${vt.malicious} vendors flag malicious` }
                  : (vt.suspicious ?? 0) > 0
                    ? { kind: "warn", text: `${vt.suspicious} vendors suspicious` }
                    : { kind: "good", text: `Clean (${vt.harmless ?? 0} harmless)` }
          }
        />
      </div>
    </Card>
  );
}

type ProviderState =
  | { kind: "unconfigured" }
  | { kind: "good"; text: string }
  | { kind: "warn"; text: string }
  | { kind: "bad"; text: string }
  | { kind: "error"; text: string };

function ProviderRow({ name, state }: { name: string; configured: boolean; state: ProviderState }) {
  const tint =
    state.kind === "good"
      ? "text-risk-safe"
      : state.kind === "warn"
        ? "text-risk-medium"
        : state.kind === "bad"
          ? "text-risk-critical"
          : "text-ink-muted";
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className="text-small text-ink-secondary">{name}</span>
      {state.kind === "unconfigured" ? (
        <span className="rounded-sm border border-dashed border-hairline px-2 py-0.5 text-[11px] text-ink-muted">
          Not configured: add a key to enable
        </span>
      ) : (
        <span className={clsx("text-small font-medium", tint)}>{state.text}</span>
      )}
    </div>
  );
}

function SignalsPanel({ signals }: { signals?: UrlSignal[] }) {
  const safeSignals = signals ?? [];
  if (safeSignals.length === 0) return null;
  const counted = safeSignals.filter((s) => s.counted).length;
  return (
    <Card className="p-4">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="text-small font-semibold text-ink-primary">Signals</div>
        <div className="text-[11px] text-ink-muted">
          {counted} of {safeSignals.length} counted toward the score
        </div>
      </div>
      <ul className="space-y-1.5">
        {safeSignals.map((s) => {
          const ui = STATUS_UI[s.status];
          const Icon = ui.icon;
          return (
            <li
              key={s.key}
              className={clsx(
                "flex items-start gap-2.5 rounded-sm px-2.5 py-2",
                ui.counted ? "bg-surface-2" : "border border-dashed border-hairline bg-surface-1",
              )}
            >
              <Icon className={clsx("mt-0.5 h-4 w-4 shrink-0", ui.tint)} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-small font-medium text-ink-primary">{s.label}</span>
                  <span className={clsx("text-[11px] font-semibold uppercase tracking-[0.02em]", ui.tint)}>{ui.label}</span>
                  {!ui.counted && (
                    <span className="text-[11px] text-ink-muted">· not counted</span>
                  )}
                </div>
                <div className="text-[12px] text-ink-secondary">{s.detail}</div>
              </div>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
