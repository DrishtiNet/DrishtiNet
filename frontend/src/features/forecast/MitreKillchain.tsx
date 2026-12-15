/**
 * [INPUT]: depends on api from ../../api/client, MitreKillChainItem from ./types
 * [OUTPUT]: exports MitreKillchain component rendering horizontal ATT&CK flow in Mint-Pearl & SeaGreen theme
 * [POS]: child component of ForecastPage, visualizes MITRE tactic mapping and highlights predicted tactic
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
/** DrishtiNet: MITRE ATT&CK kill chain navigator.
 *
 *  Shows all 14 tactics as a horizontal flow, highlighting the currently
 *  predicted tactic for the analyst.
 */
import { useEffect, useState } from "react";
import type { MitreKillChainItem } from "./types";
import { api } from "../../api/client";

const KILL_CHAIN_ORDER = [
  "TA0043", "TA0042", "TA0001", "TA0002", "TA0003",
  "TA0004", "TA0005", "TA0006", "TA0007", "TA0008",
  "TA0009", "TA0011", "TA0010", "TA0040",
];

const RISK_COLORS: Record<string, string> = {
  Low: "text-risk-safe border-[#a5e3cb] bg-[#e4f8f0]",
  Medium: "text-risk-medium border-[#fde68a] bg-[#fffbeb]",
  High: "text-risk-high border-[#fed7aa] bg-[#fff7ed]",
  Critical: "text-risk-critical border-[#fecdd3] bg-[#fff1f2]",
  Maximum: "text-risk-critical border-[#fecdd3] bg-[#fff1f2]",
};

export function MitreKillchain({ predicted }: { predicted?: string }) {
  const [chain, setChain] = useState<MitreKillChainItem[]>([]);
  const [status, setStatus] = useState<"loading" | "ready" | "error">("loading");

  useEffect(() => {
    let active = true;
    api
      .mitreKillchain()
      .then((items) => {
        if (!active) return;
        setChain(Array.isArray(items) ? items : []);
        setStatus("ready");
      })
      .catch(() => {
        if (!active) return;
        setStatus("error");
      });
    return () => {
      active = false;
    };
  }, []);

  const sorted = [...chain].sort((a, b) => {
    const ia = KILL_CHAIN_ORDER.indexOf(a.tactic_id);
    const ib = KILL_CHAIN_ORDER.indexOf(b.tactic_id);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });

  return (
    <div className="space-y-2.5">
      <p className="font-mono text-micro font-medium text-ink-secondary">
        MITRE ATT&amp;CK Enterprise: 14 Tactics
      </p>

      {status === "loading" && (
        <p className="font-mono text-micro text-ink-muted">Loading kill-chain tactics...</p>
      )}

      {status === "error" && (
        <p className="font-mono text-micro text-ink-muted">Kill-chain tactic feed unavailable.</p>
      )}

      {status === "ready" && sorted.length === 0 && (
        <p className="font-mono text-micro text-ink-muted">No MITRE tactics reported.</p>
      )}

      {sorted.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {sorted.map((t) => {
            const isPredicted = t.tactic_id === predicted || Boolean(predicted && t.tactic_id.includes(predicted.replace("TA", "")));
            const riskClass = RISK_COLORS[t.risk] || RISK_COLORS["Low"];
            return (
              <a
                key={t.tactic_id}
                href={t.technique ? `https://attack.mitre.org/techniques/${t.technique}/` : `https://attack.mitre.org/tactics/${t.tactic_id}/`}
                target="_blank"
                rel="noreferrer"
                title={`${t.name} (${t.risk})`}
                className={`inline-flex items-center gap-1.5 rounded-sm border px-2 py-1 font-mono text-[11px] whitespace-nowrap transition-[transform,color,background-color,border-color] duration-[160ms] ease-[cubic-bezier(0.23,1,0.32,1)] motion-safe:active:scale-[0.97] ${
                  isPredicted
                    ? `${riskClass} ring-1 ring-accent-500/40 font-semibold`
                    : "border-hairline bg-surface-1 text-ink-secondary hover:border-edge-strong hover:text-ink-primary"
                }`}
              >
                <span className="tabular-nums">{t.tactic_id}</span>
                <span className="hidden sm:inline">{t.name}</span>
              </a>
            );
          })}
        </div>
      )}
    </div>
  );
}
