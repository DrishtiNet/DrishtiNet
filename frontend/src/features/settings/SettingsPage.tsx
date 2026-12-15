/**
 * [INPUT]: depends on @tanstack/react-query, lucide-react, auth, api/client, components
 * [OUTPUT]: exports enterprise SettingsPage with security credentials, agent tokens, and webhook config
 * [POS]: workspace settings page under /app/settings
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useMutation, useQuery } from "@tanstack/react-query";
import { Bot, Check, Copy, Lock, Terminal, User } from "lucide-react";
import { useState, type FormEvent } from "react";
import { ApiError, api } from "../../api/client";
import { useAuth } from "../../auth";
import { Button } from "../../components/Button";
import { Card } from "../../components/primitives";
import { useToast } from "../../store/graphStore";
import { Field } from "../auth/AuthLayout";

export function SettingsPage() {
  const { user, refreshMe } = useAuth();
  const toast = useToast();
  const orgQ = useQuery({ queryKey: ["org"], queryFn: () => api.org() });

  const [name, setName] = useState(user?.name ?? "");
  const [pw, setPw] = useState({ current: "", next: "", confirm: "" });
  const [pwError, setPwError] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);
  const [issuedToken, setIssuedToken] = useState<string | null>(null);
  const [tokenError, setTokenError] = useState<string | null>(null);

  const saveName = useMutation({
    mutationFn: () => api.patchMe({ name: name.trim() }),
    onSuccess: async () => {
      await refreshMe();
      toast.show("Profile updated successfully", "success");
    },
    onError: () => toast.show("Failed to update profile", "error"),
  });

  const changePw = useMutation({
    mutationFn: () => api.patchMe({ current_password: pw.current, new_password: pw.next }),
    onSuccess: () => {
      setPw({ current: "", next: "", confirm: "" });
      toast.show("Password changed successfully", "success");
    },
    onError: (err) =>
      setPwError(
        err instanceof ApiError && err.status === 401
          ? "Current password is incorrect."
          : "Couldn't update password, please retry.",
      ),
  });

  const submitName = (e: FormEvent) => {
    e.preventDefault();
    if (name.trim()) saveName.mutate();
  };

  const submitPw = (e: FormEvent) => {
    e.preventDefault();
    setPwError(null);
    if (pw.next.length < 8) {
      setPwError("New password must be at least 8 characters.");
      return;
    }
    if (pw.next !== pw.confirm) {
      setPwError("New passwords do not match.");
      return;
    }
    changePw.mutate();
  };

  const copyToken = async () => {
    setTokenError(null);
    try {
      const issued = await api.agentToken();
      await navigator.clipboard.writeText(issued.token);
      setIssuedToken(issued.token);
      setCopiedToken(true);
      setTimeout(() => setCopiedToken(false), 2000);
      toast.show("Agent deployment token copied", "info");
    } catch {
      setTokenError("Couldn't copy token to clipboard");
      toast.show("Couldn't copy token to clipboard", "error");
    }
  };

  return (
    <div className="console-atmos min-h-screen">
      <div className="mx-auto w-full max-w-[1200px] space-y-6 p-4 sm:p-6 lg:p-8 xl:px-12">
        <header>
          <h1 className="font-display text-display font-semibold tracking-tight text-ink-primary">
            Workspace &amp; Security Settings
          </h1>
          <p className="mt-1.5 max-w-xl text-small text-ink-secondary">
            Manage your SOC analyst identity, enterprise credentials, agent telemetry tokens, and autonomous notification triggers.
          </p>
        </header>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          {/* Identity & Org Card */}
          <Card className="space-y-5 border border-hairline p-6 shadow-card">
            <div className="flex items-center gap-2.5 border-b border-hairline pb-4">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-500/10 text-accent-400">
                <User className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="font-display text-h3 text-ink-primary">Analyst Profile</h2>
                <p className="text-micro text-ink-muted">Account details and organization membership</p>
              </div>
            </div>

            <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-small sm:grid-cols-2">
              <div className="min-w-0">
                <dt className="font-mono text-micro uppercase text-ink-muted">Authenticated Email</dt>
                <dd className="mt-0.5 truncate font-mono text-small font-semibold text-ink-primary">{user?.email}</dd>
              </div>
              <div>
                <dt className="font-mono text-micro uppercase text-ink-muted">Access Role</dt>
                <dd className="mt-0.5 text-small font-semibold uppercase tracking-wide text-ink-primary">
                  {user?.role || "Administrator"}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <dt className="font-mono text-micro uppercase text-ink-muted">Organization</dt>
                <dd className="mt-0.5 text-small text-ink-secondary">
                  <span className="font-semibold text-ink-primary">{user?.org_name}</span>
                  {orgQ.data && (
                    <span className="font-mono text-[11px] text-ink-muted">
                      {" "}
                      · {orgQ.data.asset_count} hosts inventoried · {orgQ.data.member_count} member
                      {orgQ.data.member_count === 1 ? "" : "s"}
                    </span>
                  )}
                </dd>
              </div>
            </dl>

            <form onSubmit={submitName} className="flex flex-col gap-3 border-t border-hairline pt-4 sm:flex-row sm:items-end">
              <div className="flex-1">
                <Field label="Display Name" value={name} onChange={(e) => setName(e.target.value)} />
              </div>
              <div className="sm:pb-4">
                <Button type="submit" loading={saveName.isPending} disabled={!name.trim() || name === user?.name} className="min-h-[44px]">
                  Update
                </Button>
              </div>
            </form>
          </Card>

          {/* Password Security Card */}
          <Card className="space-y-5 border border-hairline p-6 shadow-card">
            <div className="flex items-center gap-2.5 border-b border-hairline pb-4">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-500/10 text-accent-400">
                <Lock className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="font-display text-h3 text-ink-primary">Access Credentials</h2>
                <p className="text-micro text-ink-muted">Update your secure analyst password</p>
              </div>
            </div>

            <form onSubmit={submitPw} className="space-y-3" noValidate>
              <Field
                label="Current Password"
                type="password"
                autoComplete="current-password"
                value={pw.current}
                onChange={(e) => setPw((s) => ({ ...s, current: e.target.value }))}
              />
              <Field
                label="New Password"
                type="password"
                autoComplete="new-password"
                value={pw.next}
                onChange={(e) => setPw((s) => ({ ...s, next: e.target.value }))}
              />
              <Field
                label="Confirm New Password"
                type="password"
                autoComplete="new-password"
                value={pw.confirm}
                onChange={(e) => setPw((s) => ({ ...s, confirm: e.target.value }))}
              />

              {pwError && (
                <div className="rounded-lg border border-risk-critical/30 bg-risk-critical/10 p-2.5 text-small text-risk-critical">
                  {pwError}
                </div>
              )}

              <div className="pt-2">
                <Button type="submit" loading={changePw.isPending} disabled={!pw.current || !pw.next} className="min-h-[44px]">
                  Save Password
                </Button>
              </div>
            </form>
          </Card>

          {/* Telemetry Agent Deployment Token */}
          <Card className="space-y-4 border border-hairline p-6 shadow-card">
            <div className="flex items-center gap-2.5 border-b border-hairline pb-4">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-500/10 text-accent-400">
                <Terminal className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="font-display text-h3 text-ink-primary">Endpoint Telemetry Agent</h2>
                <p className="text-micro text-ink-muted">Bearer token for Drishti passive network daemon</p>
              </div>
            </div>

            <p className="text-small text-ink-secondary">
              Deploy our passive eBPF / pcap sniffer on your gateway or server nodes. Run the sensor binary with this authentication token:
            </p>

            <div className="neu-inset flex items-center gap-2 rounded-lg border border-hairline bg-bg-inset p-3 font-mono text-[12px] text-ink-primary shadow-inset">
              <span className="flex-1 truncate">{issuedToken ?? "Issue a token to copy"}</span>
              <button
                type="button"
                aria-label="Copy agent deployment token"
                onClick={copyToken}
                className="inline-flex min-h-[34px] shrink-0 items-center gap-1 rounded border border-hairline bg-surface-1 px-2.5 py-1 text-micro font-medium text-ink-primary shadow-card transition-[border-color,background-color,transform] duration-150 hover:border-edge-strong hover:bg-surface-2 motion-safe:active:scale-[0.97]"
              >
                {copiedToken ? <Check className="h-3 w-3 text-semantic-success" aria-hidden="true" /> : <Copy className="h-3 w-3" aria-hidden="true" />}
                {copiedToken ? "Copied" : "Copy"}
              </button>
            </div>
            {tokenError && (
              <div className="rounded-lg border border-risk-critical/30 bg-risk-critical/10 p-2.5 text-small text-risk-critical">
                {tokenError}
              </div>
            )}
            <div className="font-mono text-micro text-ink-muted">
              Header: <code className="text-accent-400">X-Drishti-Agent-Token: &lt;token&gt;</code>
            </div>
          </Card>

          {/* Autonomous Alerting Hub */}
          <Card className="space-y-4 border border-hairline p-6 shadow-card">
            <div className="flex items-center gap-2.5 border-b border-hairline pb-4">
              <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-500/10 text-accent-400">
                <Bot className="h-4 w-4" aria-hidden="true" />
              </div>
              <div>
                <h2 className="font-display text-h3 text-ink-primary">Threat Broadcast &amp; Alerting</h2>
                <p className="text-micro text-ink-muted">Telegram &amp; Webhook real-time escalation</p>
              </div>
            </div>

            <p className="text-small text-ink-secondary">
              Drishti escalates forecasted attack trajectories with risk score &gt;= 0.70 to your configured security operations channel.
            </p>

            <div className="space-y-2 rounded-lg border border-hairline bg-surface-2 p-3 text-small">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-micro text-ink-muted">TELEGRAM ESCALATION BOT</span>
                <span className="rounded bg-semantic-success/15 px-2 py-0.5 font-mono text-[11px] font-bold text-semantic-success">
                  ACTIVE
                </span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-micro text-ink-muted">INGESTION MODE</span>
                <span className="whitespace-nowrap shrink-0 rounded border border-accent-border bg-accent-wash px-2 py-0.5 font-mono text-[11px] font-bold text-accent-400">
                  LOCAL SOC TELEMETRY
                </span>
              </div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
