/**
 * [INPUT]: depends on PathDetail from ../../api/types, buildBreachFrames/containmentPlan from ./breachSim, Button, RISK_HEX/money
 * [OUTPUT]: exports BreachSimulation modal component replaying a computed attack trajectory and containment cut
 * [POS]: interactive kill-chain simulation dialog invoked from PathDetailPanel
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import {
  ChevronRight,
  Crosshair,
  Globe,
  Pause,
  Play,
  RotateCcw,
  Shield,
  ShieldCheck,
  Skull,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { PathDetail } from "../../api/types";
import { Button } from "../../components/Button";
import { money, RISK_HEX } from "../../lib/format";
import { buildBreachFrames, containmentPlan, type BreachFrame } from "./breachSim";

const TICK_MS = 1600;

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);
  useEffect(() => {
    const m = window.matchMedia("(prefers-reduced-motion: reduce)");
    setReduced(m.matches);
    const on = () => setReduced(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  return reduced;
}

const TACTIC_HEX: Record<BreachFrame["tactic"], string> = {
  "Initial Access": RISK_HEX.high,
  "Privilege Escalation": RISK_HEX.critical,
  "Lateral Movement": RISK_HEX.medium,
  Exfiltration: RISK_HEX.critical,
  Impact: RISK_HEX.critical,
};

export function BreachSimulation({
  path,
  onClose,
  onBreakPath,
}: {
  path: PathDetail;
  onClose: () => void;
  onBreakPath: () => void;
}) {
  const frames = useMemo(() => buildBreachFrames(path), [path]);
  const plan = useMemo(() => containmentPlan(path), [path]);
  const reduced = usePrefersReducedMotion();

  // cursor = how many frames have been revealed (0..frames.length)
  const [cursor, setCursor] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [contained, setContained] = useState(false);

  // when contained, the attacker is stopped AT the fixed hop: reveal up to it
  const stopAt = contained && plan ? plan.fixStepIndex : frames.length - 1;
  const maxCursor = stopAt + 1;
  const done = cursor >= maxCursor;

  const logRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  // start: reduced-motion users get the whole story at once
  useEffect(() => {
    if (reduced) {
      setCursor(maxCursor);
      setPlaying(false);
    } else {
      setCursor(0);
      setPlaying(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [contained, reduced]);

  // playback tick
  useEffect(() => {
    if (!playing || reduced) return;
    if (cursor >= maxCursor) {
      setPlaying(false);
      return;
    }
    const t = window.setTimeout(() => setCursor((c) => c + 1), cursor === 0 ? 350 : TICK_MS);
    return () => window.clearTimeout(t);
  }, [playing, cursor, maxCursor, reduced]);

  // keep the console scrolled to the newest line
  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight, behavior: reduced ? "auto" : "smooth" });
  }, [cursor, reduced]);

  const revealed = frames.slice(0, cursor);
  const active = cursor > 0 ? frames[Math.min(cursor - 1, frames.length - 1)] : null;

  const replay = () => {
    setCursor(0);
    setPlaying(!reduced);
  };

  return createPortal(
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Breach simulation replay"
      className="fixed inset-0 z-[60] flex items-center justify-center bg-ink-primary/35 p-4 backdrop-blur-[2px]"
      onClick={onClose}
    >
      <div
        className="animate-card-enter flex max-h-[90vh] w-full max-w-3xl flex-col overflow-hidden rounded-xl border border-edge-strong bg-surface-1 shadow-pop"
        onClick={(e) => e.stopPropagation()}
      >
        {/* header */}
        <div className="flex items-start justify-between border-b border-hairline px-5 py-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1 rounded-full border border-risk-critical/40 bg-risk-critical/10 px-2 py-0.5 font-mono text-[11px] uppercase tracking-wide text-risk-critical">
                <Crosshair className="h-3 w-3" aria-hidden="true" /> Breach Simulation
              </span>
              <span className="rounded-full border border-hairline bg-surface-2 px-2 py-0.5 font-mono text-[11px] uppercase tracking-wide text-ink-muted">
                Safe replay · no exploit run
              </span>
            </div>
            <h2 className="mt-2 font-display text-h3 text-ink-primary">
              {path.entry_label} -&gt; {path.target_hostname}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[36px] min-w-[36px] rounded-md p-1.5 text-ink-muted transition-colors hover:bg-surface-2 hover:text-ink-primary"
            aria-label="Close simulation"
          >
            <X className="h-5 w-5" aria-hidden="true" />
          </button>
        </div>

        {/* kill-chain rail */}
        <div className="border-b border-hairline bg-surface-2 px-5 py-4">
          <div className="flex items-center gap-1 overflow-x-auto pb-1">
            <ChainNode icon={<Globe className="h-4 w-4" aria-hidden="true" />} label="INTERNET" state="root" />
            {frames.map((f, i) => {
              const reachedIdx = cursor - 1;
              const isFixed = contained && plan && i === plan.fixStepIndex;
              const reached = i <= reachedIdx && !(isFixed && contained);
              const isActive = i === reachedIdx && !done;
              const state: ChainState = isFixed
                ? "blocked"
                : reached
                  ? "breached"
                  : "pending";
              return (
                <div key={f.stepIndex} className="flex items-center gap-1">
                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-ink-muted" aria-hidden="true" />
                  <ChainNode
                    icon={
                      i === frames.length - 1 ? (
                        <Skull className="h-4 w-4" aria-hidden="true" />
                      ) : (
                        <span className="font-mono text-[11px] font-semibold">{i + 1}</span>
                      )
                    }
                    label={f.hostname}
                    state={state}
                    active={isActive}
                  />
                </div>
              );
            })}
          </div>
        </div>

        {/* console + status */}
        <div className="grid flex-1 grid-cols-1 gap-0 overflow-hidden md:grid-cols-[1fr_220px]">
          <div
            ref={logRef}
            className="max-h-[38vh] overflow-y-auto bg-bg-inset px-5 py-4 font-mono text-[12px] leading-relaxed text-ink-primary"
          >
            {revealed.length === 0 && (
              <div className="text-ink-muted">Arming simulation...</div>
            )}
            {revealed.map((f, i) => {
              const isBlocked = contained && plan && f.stepIndex === plan.fixStepIndex;
              return (
                <div key={f.stepIndex} className="mb-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-ink-muted">
                      [T+{String(Math.round((i * TICK_MS) / 1000)).padStart(2, "0")}s]
                    </span>
                    <span
                      className="rounded-sm px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide"
                      style={{ color: TACTIC_HEX[f.tactic], backgroundColor: `${TACTIC_HEX[f.tactic]}18` }}
                    >
                      {f.tactic}
                    </span>
                    <span className="text-[11px] text-ink-muted">
                      {f.techniqueId} · {f.techniqueName}
                    </span>
                  </div>
                  {isBlocked ? (
                    <div className="mt-1 flex items-start gap-1.5 font-medium text-risk-safe">
                      <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>
                        BLOCKED at {f.hostname}. Fix applied: attacker stranded, chain severed
                        before {path.target_hostname}.
                      </span>
                    </div>
                  ) : (
                    <div className="mt-1 text-ink-primary">{f.narration}</div>
                  )}
                  <div className="mt-0.5 flex items-start gap-1.5 text-[11px] text-accent-400">
                    <Shield className="mt-0.5 h-3 w-3 shrink-0" aria-hidden="true" />
                    <span>{f.detection}</span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* side status */}
          <div className="border-t border-hairline bg-surface-1 p-4 md:border-l md:border-t-0">
            <div className="text-[11px] font-medium uppercase tracking-wide text-ink-muted">
              {contained ? "Severity after fix" : "Accrued Path Severity"}
            </div>
            <div
              className="mt-1 font-display text-h2 tabular-nums"
              style={{ color: contained ? RISK_HEX.safe : RISK_HEX.critical }}
            >
              {contained ? "0.0 (Neutralized)" : money(path.impact_usd)}
            </div>
            {!contained && (
              <div className="mt-1 text-[11px] text-ink-muted">
                Traversal route to {path.target_hostname || "crown jewel"}
              </div>
            )}
            {active && !done && (
              <div className="mt-3 rounded-md border border-hairline bg-surface-2 p-2.5 text-[11px]">
                <div className="text-ink-muted">Now at</div>
                <div className="font-mono font-medium text-ink-primary">{active.hostname}</div>
                {active.cve && (
                  <div className="mt-0.5 whitespace-nowrap shrink-0 font-mono text-[11px] text-ink-secondary">{active.cve}</div>
                )}
              </div>
            )}
            {done && contained && (
              <div className="mt-3 flex items-center gap-1.5 rounded-md border border-risk-safe/35 bg-risk-safe/10 p-2 text-[11px] font-medium text-risk-safe">
                <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" /> Attack contained
              </div>
            )}
            {done && !contained && (
              <div className="mt-3 flex items-center gap-1.5 rounded-md border border-risk-critical/35 bg-risk-critical/10 p-2 text-[11px] font-medium text-risk-critical">
                <Skull className="h-3.5 w-3.5" aria-hidden="true" /> Crown jewel breached
              </div>
            )}
          </div>
        </div>

        {/* controls */}
        <div className="flex flex-wrap items-center gap-2 border-t border-hairline bg-surface-1 px-5 py-3">
          {!reduced && (
            <Button type="button" variant="ghost" size="sm" onClick={() => setPlaying((p) => !p)} disabled={done}>
              {playing ? <Pause className="h-4 w-4" aria-hidden="true" /> : <Play className="h-4 w-4" aria-hidden="true" />}
              {playing ? "Pause" : "Play"}
            </Button>
          )}
          <Button type="button" variant="ghost" size="sm" onClick={replay}>
            <RotateCcw className="h-4 w-4" aria-hidden="true" /> Replay
          </Button>
          <div className="flex-1" />
          {!contained ? (
            <Button
              type="button"
              size="sm"
              onClick={() => setContained(true)}
              disabled={!plan}
              title={plan ? `Sever the ${plan.fixHostname} hop` : "No severable hop"}
            >
              <ShieldCheck className="h-4 w-4" aria-hidden="true" /> Contain this path
            </Button>
          ) : (
            <Button type="button" size="sm" onClick={onBreakPath}>
              <ShieldCheck className="h-4 w-4" aria-hidden="true" /> Mark fix resolved
            </Button>
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}

type ChainState = "root" | "pending" | "breached" | "blocked";

function ChainNode({
  icon,
  label,
  state,
  active,
}: {
  icon: React.ReactNode;
  label: string;
  state: ChainState;
  active?: boolean;
}) {
  const color =
    state === "root"
      ? "#4b665f"
      : state === "breached"
        ? RISK_HEX.critical
        : state === "blocked"
          ? RISK_HEX.safe
          : "#bfd1ca";
  const filled = state === "breached" || state === "blocked";
  return (
    <div className="flex w-[76px] shrink-0 flex-col items-center gap-1">
      <div
        className={`flex h-9 w-9 items-center justify-center rounded-full border-2 transition-colors duration-200 ${
          active ? "ring-2 ring-accent-400 ring-offset-2 ring-offset-surface-2" : ""
        }`}
        style={{
          borderColor: color,
          color: filled ? "#ffffff" : state === "pending" ? "#4b665f" : color,
          backgroundColor: filled ? color : "#ffffff",
        }}
      >
        {state === "blocked" ? <ShieldCheck className="h-4 w-4" aria-hidden="true" /> : icon}
      </div>
      <span className="w-full truncate text-center font-mono text-[11px] text-ink-secondary" title={label}>
        {label}
      </span>
    </div>
  );
}
