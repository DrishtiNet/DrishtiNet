/**
 * [INPUT]: Reads supervisor snapshots through desktopClient and polls with React effects.
 * [OUTPUT]: Exports useRuntimeStatus with the engine phase, generation, and ready replacement signal.
 * [POS]: Keeps desktop views synchronized with supervisor restarts and IPC availability.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useState } from "react";
import { isDesktopRuntime, readRuntimeStatus, type RuntimeStatus } from "./desktopClient";

type RuntimeSnapshot = (RuntimeStatus | {
  phase: "starting" | "unavailable" | "browser";
  generation: null;
}) & { restarted: boolean };

const STATUS_INTERVAL_MS = 500;

export function useRuntimeStatus(): RuntimeSnapshot {
  const [status, setStatus] = useState<RuntimeSnapshot>(() => ({
    phase: isDesktopRuntime() ? "starting" : "browser",
    generation: null,
    restarted: false,
  }));

  useEffect(() => {
    if (!isDesktopRuntime()) return;

    let active = true;
    let timer: number | undefined;

    const refresh = async () => {
      const snapshot = await readRuntimeStatus().catch(() => ({
        phase: "unavailable" as const,
        generation: null,
      }));
      if (!active) return;

      setStatus((current) =>
        current.phase === snapshot.phase && current.generation === snapshot.generation
          ? current
          : {
              ...snapshot,
              restarted: snapshot.phase === "ready" && snapshot.generation >= 2,
            },
      );
      timer = window.setTimeout(refresh, STATUS_INTERVAL_MS);
    };

    void refresh();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, []);

  return status;
}
