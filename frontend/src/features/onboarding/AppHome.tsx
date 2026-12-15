/**
 * [INPUT]: depends on useQuery from @tanstack/react-query, api from @/api/client, Onboarding and Dashboard components
 * [OUTPUT]: exports AppHome component rendering initial onboarding hub or executive dashboard
 * [POS]: root routing gate for /app workspace, checks organization asset count to direct flow
 * [PROTOCOL]: Update this header on change, then check GEMINI.md
 */
import { useQuery } from "@tanstack/react-query";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { Loader2, RefreshCw, ShieldAlert } from "lucide-react";
import { api } from "../../api/client";
import { Dashboard } from "../dashboard/Dashboard";
import { Onboarding } from "./Onboarding";

const EASE_OUT: [number, number, number, number] = [0.23, 1, 0.32, 1];

/** /app index: brand-new empty orgs get onboarding; orgs with assets get the
 * dashboard. The gate reads real org counts; nothing is simulated. */
export function AppHome() {
  const orgQ = useQuery({ queryKey: ["org"], queryFn: () => api.org() });

  if (orgQ.isLoading) {
    return (
      <MotionConfig reducedMotion="user">
        <div className="flex min-h-[80vh] flex-col items-center justify-center p-6 sm:p-8">
          <motion.div
            initial={{ opacity: 0, scale: 0.96 }}
            animate={{ opacity: 1, scale: 1, transition: { duration: 0.2, ease: EASE_OUT } }}
            className="relative flex w-full max-w-md flex-col items-center rounded-2xl border border-hairline bg-surface-1 p-6 text-center shadow-card sm:p-8"
          >
            <div className="relative mb-5 flex h-14 w-14 items-center justify-center rounded-full border border-accent-border bg-accent-wash shadow-card">
              <Loader2 className="h-6 w-6 animate-spin text-accent-400 motion-reduce:animate-none" aria-hidden="true" />
            </div>

            <h2 className="font-display text-lg font-semibold text-ink-primary">
              Drishti Threat Command Center
            </h2>
            <p className="mt-2 max-w-[42ch] text-sm text-ink-secondary">
              Synchronizing organization topology, security context, and Drishti Engine telemetry fabric...
            </p>

            <div className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg border border-hairline bg-bg-inset px-3 py-2 font-mono text-xs text-ink-secondary shadow-inset">
              <span className="h-1.5 w-1.5 rounded-full bg-accent-500" aria-hidden="true" />
              <span>CONNECT: /api/org · TELEMETRY NOMINAL</span>
            </div>
          </motion.div>
        </div>
      </MotionConfig>
    );
  }

  if (orgQ.isError || !orgQ.data) {
    return (
      <MotionConfig reducedMotion="user">
        <div className="flex min-h-[80vh] flex-col items-center justify-center p-6 sm:p-8">
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
            className="flex max-w-md flex-col items-center rounded-2xl border border-[#fecdd3] bg-surface-1 p-6 text-center shadow-card sm:p-8"
          >
            <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-xl border border-[#fecdd3] bg-[#fff1f2] shadow-card">
              <ShieldAlert className="h-7 w-7 text-[#be123c]" aria-hidden="true" />
            </div>
            <h2 className="font-display text-lg font-semibold text-ink-primary">
              Organization Synchronization Interrupted
            </h2>
            <p className="mt-2 max-w-[44ch] text-sm text-ink-secondary">
              Unable to communicate with the telemetry orchestrator. Ensure your session is valid and the backend service is running.
            </p>
            <button
              type="button"
              onClick={() => orgQ.refetch()}
              className="mt-6 inline-flex min-h-[44px] items-center gap-2 rounded-lg border border-hairline bg-surface-1 px-4 py-2 text-sm font-medium text-ink-primary shadow-card transition-[transform,background-color,border-color] duration-[160ms] [transition-timing-function:var(--ease-out)] hover:border-accent-border hover:bg-surface-2 motion-safe:active:scale-[0.97]"
            >
              <RefreshCw className="h-4 w-4 text-accent-400" aria-hidden="true" />
              Retry Workspace Sync
            </button>
          </motion.div>
        </div>
      </MotionConfig>
    );
  }

  return (
    <MotionConfig reducedMotion="user">
      <AnimatePresence mode="wait">
        {orgQ.data.asset_count === 0 ? (
          <motion.div
            key="onboarding"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
            exit={{ opacity: 0, y: -4, transition: { duration: 0.14, ease: EASE_OUT } }}
          >
            <Onboarding />
          </motion.div>
        ) : (
          <motion.div
            key="dashboard"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0, transition: { duration: 0.2, ease: EASE_OUT } }}
            exit={{ opacity: 0, y: -4, transition: { duration: 0.14, ease: EASE_OUT } }}
          >
            <Dashboard />
          </motion.div>
        )}
      </AnimatePresence>
    </MotionConfig>
  );
}
