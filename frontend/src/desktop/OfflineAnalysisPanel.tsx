/**
 * [INPUT]: Uses explicit URL or configuration text and the current engine generation.
 * [OUTPUT]: Presents independent URL and configuration forms with scoped progress, errors, observations and empty findings.
 * [POS]: Keeps input in the current view and sends it only through fixed native commands.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Button } from "../components/Button";
import { Panel } from "../components/ui/console";

type UrlAnalysis = {
  scheme: string;
  canonical_host: string;
  port: number | null;
  ip_version: number | null;
  has_unicode_labels: boolean;
  has_punycode_labels: boolean;
  has_userinfo: boolean;
  reputation: "unavailable";
  destination_reachability: "unavailable";
};

type ConfigurationAnalysis = {
  findings: { code: string; status: "passed" | "finding" | "unknown"; evidence: string; remediation_hint: string | null }[];
};

type AnalysisResult =
  | { status: "pending" }
  | { status: "error"; message: string }
  | { status: "url"; report: UrlAnalysis }
  | { status: "configuration"; report: ConfigurationAnalysis };

const inputClass = "w-full rounded-lg border border-hairline bg-surface-1 px-3 py-2 text-body-sm text-ink-primary";
const findingLabels = { passed: "Declared protection", finding: "Review needed", unknown: "Unknown" };

export function OfflineAnalysisPanel({ generation }: { generation: number }) {
  return (
    <div key={generation} className="grid items-start gap-4 [grid-template-columns:repeat(auto-fit,minmax(min(100%,24rem),1fr))]">
      <AnalysisForm kind="url" generation={generation} />
      <AnalysisForm kind="configuration" generation={generation} />
    </div>
  );
}

function AnalysisForm({ kind, generation }: { kind: "url" | "configuration"; generation: number }) {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<AnalysisResult>();
  const mounted = useRef(false);
  const request = useRef<symbol | null>(null);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; request.current = null; };
  }, []);

  const isUrl = kind === "url";
  const title = isUrl ? "URL Trust" : "Configuration snapshot";
  const pending = result?.status === "pending";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (request.current || !input.trim()) return;
    const active = Symbol();
    request.current = active;
    setResult({ status: "pending" });
    try {
      const response: AnalysisResult = isUrl
        ? { status: "url", report: await invoke<UrlAnalysis>("desktop_analyze_url", { generation, url: input }) }
        : { status: "configuration", report: await invoke<ConfigurationAnalysis>("desktop_analyze_configuration", { generation, snapshot: input }) };
      if (mounted.current && request.current === active) setResult(response);
    } catch (failure) {
      if (mounted.current && request.current === active) setResult({ status: "error", message: failure !== "invalid_analysis_input"
        ? "Local analysis is unavailable. Try again when the workspace is ready."
        : isUrl ? "Enter a valid HTTP or HTTPS URL." : "Enter a valid version 1 JSON snapshot of up to 4 KiB." });
    } finally {
      if (request.current === active) request.current = null;
    }
  }

  return (
    <Panel title={title} className="min-w-0" bodyClassName="space-y-4 p-4 sm:p-5">
      <form onSubmit={(event) => void submit(event)} className="space-y-3">
        <p id={`${kind}-analysis-help`} className="text-body-sm text-ink-secondary">
          {isUrl ? "Review the URL locally without contacting its destination." : "Paste version 1 JSON with declared update, disk encryption or firewall settings. Omitted settings remain unknown."}
        </p>
        <label className="block space-y-1 text-body-sm text-ink-primary">
          <span>{isUrl ? "URL to review" : "Configuration JSON"}</span>
          {isUrl
            ? <input type="text" inputMode="url" autoComplete="off" spellCheck={false} aria-describedby={`${kind}-analysis-help`} value={input} maxLength={4096} disabled={pending} className={inputClass} onChange={(event) => { setInput(event.target.value); setResult(undefined); }} />
            : <textarea rows={4} autoComplete="off" spellCheck={false} aria-describedby={`${kind}-analysis-help`} value={input} maxLength={4096} disabled={pending} className={`${inputClass} font-mono`} placeholder={'{"version":1,"update_policy":"automatic","disk_encryption_enabled":true,"firewall_enabled":false}'} onChange={(event) => { setInput(event.target.value); setResult(undefined); }} />}
        </label>
        <Button type="submit" disabled={pending || !input.trim()}>{isUrl ? "Analyze URL" : "Analyze snapshot"}</Button>
      </form>
      {pending && <p role="status" className="text-body-sm text-ink-secondary">Analyzing locally…</p>}
      {result?.status === "error" && <p role="alert" className="text-body-sm text-ink-primary">{result.message}</p>}
      {result?.status === "url" && <UrlResult report={result.report} />}
      {result?.status === "configuration" && (result.report.findings.length === 0 ? (
        <p role="status" className="text-body-sm text-ink-secondary">This snapshot returned no configuration findings.</p>
      ) : (
        <ul aria-label="Declared configuration findings" className="space-y-3 text-body-sm text-ink-secondary">
          {result.report.findings.map((finding) => (
            <li key={finding.code} className="rounded-lg border border-hairline p-3">
              <p className="font-semibold text-ink-primary">{findingLabels[finding.status]}</p>
              <p>{finding.evidence}</p>
              {finding.remediation_hint && <p>{finding.remediation_hint}</p>}
            </li>
          ))}
        </ul>
      ))}
    </Panel>
  );
}

function UrlResult({ report }: { report: UrlAnalysis }) {
  return (
    <dl aria-label="URL observations" className="grid gap-3 rounded-lg border border-hairline bg-bg-inset p-3 text-body-sm text-ink-secondary [grid-template-columns:repeat(auto-fit,minmax(min(100%,10rem),1fr))] [&_dt]:font-medium [&_dt]:text-ink-primary">
      <div><dt className="text-ink-primary">Host</dt><dd className="break-all font-mono">{report.canonical_host}</dd></div>
      <div><dt className="text-ink-primary">Scheme</dt><dd>{report.scheme.toUpperCase()}</dd></div>
      {report.port !== null && <div><dt>Port</dt><dd>{report.port}</dd></div>}
      {report.ip_version !== null && <div><dt>IP address</dt><dd>IPv{report.ip_version}</dd></div>}
      {report.has_unicode_labels && <div><dt>Unicode labels</dt><dd>Present in submitted host</dd></div>}
      {report.has_punycode_labels && <div><dt>Punycode labels</dt><dd>Present in submitted host</dd></div>}
      {report.has_userinfo && <div><dt>User information</dt><dd>Present and withheld from the result</dd></div>}
      <div><dt>Reputation and destination reachability</dt><dd>Unavailable offline</dd></div>
    </dl>
  );
}
