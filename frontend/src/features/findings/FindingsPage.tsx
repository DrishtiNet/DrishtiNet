/**
 * [INPUT]: depends on @tanstack/react-query, react-router-dom, lucide-react, api/client, components
 * [OUTPUT]: exports enterprise FindingsPage with CVE search, severity filters, and direct AI remediation links
 * [POS]: vulnerability management page under /app/findings
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Search, Wrench } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../../api/client";
import type { Finding } from "../../api/types";
import { SeverityBadge } from "../../components/SeverityBadge";
import { Card, EmptyState, ErrorState, Select, Skeleton } from "../../components/primitives";
import { useToast } from "../../store/graphStore";

const STATUS_TINT: Record<string, string> = {
  open: "text-status-open bg-status-open/10 border-status-open/30",
  remediating: "text-status-remediating bg-status-remediating/10 border-status-remediating/30",
  resolved: "text-semantic-success bg-semantic-success/10 border-semantic-success/30",
  accepted: "text-ink-muted bg-bg-inset border-hairline",
};

export function FindingsPage() {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const qc = useQueryClient();
  const toast = useToast();

  const query = new URLSearchParams();
  if (severity) query.set("severity", severity);
  if (status) query.set("status", status);
  const qs = query.toString() ? `?${query}` : "";

  const q = useQuery({
    queryKey: ["findings", severity, status],
    queryFn: () => api.findings(qs),
  });

  const setStatusMut = useMutation({
    mutationFn: ({ id, s }: { id: string; s: string }) => api.patchFinding(id, s),
    onSuccess: (_d, v) => {
      qc.invalidateQueries();
      toast.show(`Finding updated to ${v.s}`, v.s === "resolved" ? "success" : "info");
    },
    onError: () => toast.show("Failed to update status, please retry", "error"),
  });

  const allFindings = q.data ?? [];

  const counts = allFindings.reduce(
    (acc, f) => {
      if (f.severity === "critical") acc.critical++;
      if (f.severity === "high") acc.high++;
      if (f.status === "open") acc.open++;
      if (f.status === "resolved") acc.resolved++;
      return acc;
    },
    { critical: 0, high: 0, open: 0, resolved: 0 },
  );

  const filtered = useMemo(() => {
    if (!search.trim()) return allFindings;
    const term = search.toLowerCase();
    return allFindings.filter(
      (f) =>
        (f.title && f.title.toLowerCase().includes(term)) ||
        (f.cve_id && f.cve_id.toLowerCase().includes(term)) ||
        (f.asset_hostname && f.asset_hostname.toLowerCase().includes(term)) ||
        (f.asset_ip && f.asset_ip.includes(term)),
    );
  }, [allFindings, search]);

  return (
    <div className="console-atmos min-h-screen">
      <div className="mx-auto w-full max-w-[1600px] space-y-6 p-4 sm:p-6 lg:p-8 xl:px-12">
        {/* Header */}
        <header className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
              Vulnerabilities &amp; CVEs
            </h1>
            <p className="mt-1.5 max-w-xl text-small text-ink-secondary">
              Discovered vulnerabilities mapped to assets, ranked by exploitability and breach route reachability.
            </p>
          </div>
        </header>

        {/* KPI Stat Cards */}
        {allFindings.length > 0 && (
          <div className="grid grid-cols-2 gap-4 sm:grid-cols-4">
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-ink-muted">Total Findings</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-ink-primary">{allFindings.length}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Across all inventoried hosts</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-risk-critical">Critical RCE / Exploits</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-risk-critical">{counts.critical}</div>
              <span className="mt-1 block font-mono text-[11px] text-risk-critical">Immediate attention required</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-status-open">Open Exposure</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-status-open">{counts.open}</div>
              <span className="mt-1 block font-mono text-[11px] text-ink-secondary">Unpatched security flaws</span>
            </div>
            <div className="rounded-xl border border-hairline bg-surface-1 p-4 shadow-card">
              <span className="font-mono text-[11px] uppercase tracking-wider text-semantic-success">Mitigated / Resolved</span>
              <div className="mt-2 font-display text-2xl font-bold tabular-nums text-semantic-success">{counts.resolved}</div>
              <span className="mt-1 block font-mono text-[11px] text-semantic-success">Remediated via AI playbooks</span>
            </div>
          </div>
        )}

        {/* Filter and Search Bar */}
        <div className="flex flex-col gap-3 rounded-xl border border-hairline bg-surface-1 p-3 shadow-card sm:flex-row sm:items-center sm:justify-between">
          <div className="relative max-w-md flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-ink-muted" aria-hidden="true" />
            <input
              type="text"
              aria-label="Search CVE ID, vulnerability title, or host"
              placeholder="Search CVE ID, vulnerability title, or host..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="neu-inset w-full rounded-lg border border-hairline bg-bg-inset py-1.5 pl-9 pr-4 text-small text-ink-primary placeholder:text-ink-muted shadow-inset transition-[background-color,border-color,box-shadow] duration-150 focus:border-accent-500 focus:bg-surface-1 focus:shadow-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <Select
              uiSize="sm"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              aria-label="Filter by severity"
              className="font-mono text-small"
            >
              <option value="">All Severity</option>
              {["critical", "high", "medium", "low"].map((o) => (
                <option key={o} value={o}>
                  {o.toUpperCase()}
                </option>
              ))}
            </Select>

            <Select
              uiSize="sm"
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              aria-label="Filter by status"
              className="font-mono text-small"
            >
              <option value="">All Statuses</option>
              {["open", "remediating", "resolved", "accepted"].map((o) => (
                <option key={o} value={o}>
                  {o.toUpperCase()}
                </option>
              ))}
            </Select>

            {(severity || status || search) && (
              <button
                type="button"
                onClick={() => {
                  setSeverity("");
                  setStatus("");
                  setSearch("");
                }}
                className="min-h-[34px] px-2 font-mono text-micro font-medium text-accent-400 hover:text-ink-primary hover:underline"
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {/* Findings Table */}
        {q.isLoading && <Skeleton className="h-80" />}
        {q.isError && <ErrorState message="Couldn't load vulnerabilities." onRetry={() => q.refetch()} />}
        {filtered.length === 0 && !q.isLoading && !q.isError && (
          <EmptyState title="No matching vulnerabilities" hint="Try adjusting your filters or search keywords." />
        )}

        {filtered.length > 0 && (
          <Card className="overflow-hidden border border-hairline shadow-card">
            <div className="overflow-x-auto">
              <table className="w-full text-small">
                <thead className="border-b border-hairline bg-surface-2 text-left font-mono text-[11px] uppercase tracking-[0.05em] text-ink-muted">
                  <tr>
                    <th className="px-2 py-3 font-semibold 2xl:px-3.5">Vulnerability Title</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">CVE Identifier</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Affected Asset</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Severity Rating</th>
                    <th className="whitespace-nowrap px-2 py-3 font-semibold 2xl:px-3.5">Workflow Status</th>
                    <th className="whitespace-nowrap px-2 py-3 text-right font-semibold 2xl:px-3.5">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline">
                  {filtered.map((f: Finding) => (
                    <tr key={f.id} className="transition-colors hover:bg-surface-2">
                      <td className="max-w-[180px] px-2 py-3 2xl:max-w-[260px] 2xl:px-3.5">
                        <div className="truncate font-semibold text-ink-primary" title={f.title}>{f.title}</div>
                        {f.description && (
                          <div className="mt-0.5 truncate text-[11px] text-ink-secondary" title={f.description}>
                            {f.description}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 font-mono text-small 2xl:px-3.5">
                        {f.cve_id ? (
                          <a
                            href={`https://nvd.nist.gov/vuln/detail/${f.cve_id}`}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap font-semibold text-accent-400 hover:text-ink-primary hover:underline"
                          >
                            {f.cve_id} <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                          </a>
                        ) : (
                          <span className="text-ink-muted">Config / Misconfig</span>
                        )}
                      </td>
                      <td className="max-w-[125px] truncate px-2 py-3 font-mono 2xl:max-w-[160px] 2xl:px-3.5">
                        <Link
                          to={`/app/assets/${f.asset_id}`}
                          className="font-medium text-ink-primary transition-colors hover:text-accent-400"
                          title={f.asset_hostname ?? f.asset_ip}
                        >
                          {f.asset_hostname ?? f.asset_ip}
                        </Link>
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 2xl:px-3.5">
                        <SeverityBadge severity={f.severity} score={f.cvss} />
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 2xl:px-3.5">
                        <select
                          value={f.status}
                          onChange={(e) => setStatusMut.mutate({ id: f.id, s: e.target.value })}
                          aria-label={`Update status for ${f.title}`}
                          className={`rounded-md border px-2 py-1 font-mono text-[11px] font-medium uppercase transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent-400 focus-visible:ring-offset-1 ${
                            STATUS_TINT[f.status] || "border-hairline bg-surface-2 text-ink-muted"
                          }`}
                        >
                          <option value="open">OPEN</option>
                          <option value="remediating">REMEDIATING</option>
                          <option value="resolved">RESOLVED</option>
                          <option value="accepted">ACCEPTED</option>
                        </select>
                      </td>
                      <td className="whitespace-nowrap px-2 py-3 text-right 2xl:px-3.5">
                        <Link
                          to={`/app/remediate/${f.id}`}
                          className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border border-accent-border bg-accent-wash px-2.5 py-1.5 font-mono text-micro font-semibold text-accent-400 transition-[color,background-color,border-color,transform] duration-150 hover:border-accent-500 hover:bg-accent-500 hover:text-on-primary motion-safe:active:scale-[0.97] 2xl:px-3"
                        >
                          <Wrench className="h-3 w-3 shrink-0" aria-hidden="true" /> AI Playbook
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
