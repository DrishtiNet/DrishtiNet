/**
 * [INPUT]: Reads a HostUxClient for session reachability, reconnect, and queued revoke.
 * [OUTPUT]: Exports HostReachabilityPanel. Unreachable and reconnect scores stay stale.
 * [POS]: DN-U03 host-loss surface. Persistent background monitoring is blocked.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import {
  parseHostState,
  parseReconnectResult,
  parseRevokeReceipt,
  type HostCondition,
  type HostUxClient,
  type HostViewState,
  type RevokeIntentReceipt,
} from "./contracts";

const HOST_STATUS: Record<HostCondition, string> = {
  reachable: "The host is reachable for this session only.",
  sleep: "The host is asleep. Monitoring for this session has stopped.",
  quit: "The host has quit. Monitoring for this session has stopped.",
  network_loss: "The network connection was lost. The host is unreachable.",
  reconnect: "The host reconnected to this session. Scores from before the loss are stale.",
};

export function HostReachabilityPanel({ client }: { client: HostUxClient }) {
  const [host, setHost] = useState<HostViewState | null>(null);
  const [ready, setReady] = useState(false);
  const [revokeReceipt, setRevokeReceipt] = useState<RevokeIntentReceipt | null>(null);
  const [awaiting, setAwaiting] = useState<"reconnect" | "revoke" | null>(null);
  const [alert, setAlert] = useState<string | null>(null);
  const request = useRef(0);
  const awaitingRef = useRef<"reconnect" | "revoke" | null>(null);

  useEffect(() => {
    const id = ++request.current;
    let active = true;
    void client.readHost().then(
      (value) => {
        if (!active || request.current !== id) return;
        setHost(parseHostState(value));
        setReady(true);
      },
      () => {
        if (!active || request.current !== id) return;
        setHost(null);
        setReady(true);
        setAlert("The host state could not be read.");
      },
    );
    return () => { active = false; };
  }, [client]);

  async function reconnect() {
    if (awaitingRef.current) return;
    const id = ++request.current;
    awaitingRef.current = "reconnect";
    setAwaiting("reconnect");
    setAlert(null);
    try {
      const next = parseReconnectResult(await client.reconnect());
      if (request.current !== id) return;
      setHost(next);
    } catch {
      if (request.current !== id) return;
      setAlert("The host action was not committed.");
    } finally {
      if (request.current === id) {
        awaitingRef.current = null;
        setAwaiting(null);
      }
    }
  }

  async function queueRevoke() {
    if (awaitingRef.current) return;
    const id = ++request.current;
    awaitingRef.current = "revoke";
    setAwaiting("revoke");
    setAlert(null);
    try {
      const receipt = parseRevokeReceipt(await client.queueRevoke());
      if (request.current !== id) return;
      if (!receipt) {
        setAlert("The revoke intent was not queued.");
        return;
      }
      setRevokeReceipt(receipt);
    } catch {
      if (request.current !== id) return;
      setAlert("The revoke intent was not queued.");
    } finally {
      if (request.current === id) {
        awaitingRef.current = null;
        setAwaiting(null);
      }
    }
  }

  const disconnected = ready && (host === null || host.condition !== "reachable");
  const condition = host
    ? HOST_STATUS[host.condition]
    : ready
      ? "The host state could not be read."
      : "Loading the host state.";
  const waiting = awaiting === "reconnect" ? " Waiting for the committed host state." : "";

  return (
    <section
      aria-label="Host reachability"
      className="space-y-3 rounded-xl border border-hairline bg-surface-1 p-4 text-body-sm text-ink-secondary"
      data-renderer-state={JSON.stringify({ host, revokeReceipt })}
    >
      <h2 className="font-display text-h3 font-semibold text-ink-primary">Host reachability</h2>
      <p role="status">{condition}{waiting}</p>
      <p>Monitoring is limited to the current session.</p>
      <p>Off-LAN continuous alerts are not provided.</p>
      <p>Persistent background support is BLOCKED until qualified.</p>
      {host?.observedScore && host.scoreMarked === "stale" && (
        <p>Score {host.observedScore} is stale and is not current.</p>
      )}
      {host?.condition === "reachable" && host.scoreMarked === "current" && host.observedScore && (
        <p>Current session score {host.observedScore}.</p>
      )}
      {revokeReceipt && (
        <p>Revoke intent queued. <code>{revokeReceipt.intentId}</code></p>
      )}
      {alert && <p role="alert">{alert}</p>}
      {disconnected && (
        <div className="flex flex-wrap items-end gap-2">
          <Button type="button" size="sm" disabled={awaiting !== null} loading={awaiting === "reconnect"} onClick={() => void reconnect()}>
            Reconnect
          </Button>
          <Button type="button" size="sm" variant="danger" disabled={awaiting !== null} loading={awaiting === "revoke"} onClick={() => void queueRevoke()}>
            Revoke device
          </Button>
        </div>
      )}
    </section>
  );
}
