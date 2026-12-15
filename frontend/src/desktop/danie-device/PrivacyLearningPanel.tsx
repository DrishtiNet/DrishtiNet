/**
 * [INPUT]: Reads a PrivacyUxClient. Training starts off until a persisted client outcome says otherwise.
 * [OUTPUT]: Exports PrivacyLearningPanel with confirm, denial, and rollback results.
 * [POS]: DN-U02 privacy and learning surface. It stores only the allowlisted privacy view.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import {
  applyRollback,
  DEFAULT_PRIVACY,
  parsePrivacyState,
  type AlertDeliveryCode,
  type MissingDataCode,
  type PrivacyUxClient,
  type PrivacyViewState,
  type RetentionCode,
  type SourceCode,
} from "./contracts";

function retentionCopy(retention: RetentionCode): string {
  return retention === "spool"
    ? "Retention follows the committed spool policy."
    : "Retention is limited to the current session.";
}

function alertCopy(delivery: AlertDeliveryCode): string {
  return delivery === "notified"
    ? "Alert delivery for this session is notified. Notified delivery stays in this session and is not an off-LAN continuous alert."
    : "Alert delivery for this session is inbox-only. Inbox-only delivery is not an off-LAN continuous alert.";
}

function sourceCopy(source: SourceCode): string {
  return source === "session-counters"
    ? "Source is session counters on this host."
    : "No device source is selected.";
}

function missingCopy(missing: MissingDataCode): string {
  return missing === "payloads-excluded"
    ? "Packet payloads are not stored."
    : "Training samples are not collected while training is off.";
}

export function PrivacyLearningPanel({ client }: { client: PrivacyUxClient }) {
  const [view, setView] = useState<PrivacyViewState>(DEFAULT_PRIVACY);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [awaiting, setAwaiting] = useState<"training" | "rollback" | null>(null);
  const [denied, setDenied] = useState(false);
  const [alert, setAlert] = useState<string | null>(null);
  const request = useRef(0);
  const awaitingRef = useRef<"training" | "rollback" | null>(null);

  useEffect(() => {
    const id = ++request.current;
    let active = true;
    void client.readPrivacy().then(
      (value) => {
        if (!active || request.current !== id) return;
        setView(parsePrivacyState(value));
        setDenied(false);
      },
      () => {
        if (!active || request.current !== id) return;
        setView(DEFAULT_PRIVACY);
        setDenied(false);
        setAlert("The privacy state could not be read. Training stays off.");
      },
    );
    return () => { active = false; };
  }, [client]);

  async function confirm() {
    if (awaitingRef.current) return;
    const id = ++request.current;
    awaitingRef.current = "training";
    setAwaiting("training");
    setAlert(null);
    try {
      const next = parsePrivacyState(await client.confirmTraining());
      if (request.current !== id) return;
      setView(next);
      setDenied(!next.trainingEnabled);
      setConfirmOpen(false);
    } catch {
      if (request.current !== id) return;
      setDenied(true);
      setAlert("Training was not enabled.");
    } finally {
      if (request.current === id) {
        awaitingRef.current = null;
        setAwaiting(null);
      }
    }
  }

  async function rollBack() {
    if (awaitingRef.current) return;
    const id = ++request.current;
    awaitingRef.current = "rollback";
    setAwaiting("rollback");
    setAlert(null);
    try {
      const payload = await client.rollback();
      if (request.current !== id) return;
      setView((current) => applyRollback(current, payload));
    } catch {
      if (request.current !== id) return;
      setAlert("The rollback was not committed.");
    } finally {
      if (request.current === id) {
        awaitingRef.current = null;
        setAwaiting(null);
      }
    }
  }

  const trainingText = view.trainingEnabled
    ? "Training is on for the persisted outcome."
    : denied
      ? "Training remains off. The client did not persist an enabled outcome."
      : "Training is off.";
  const waiting = awaiting === "training"
    ? " Waiting for the persisted training outcome."
    : awaiting === "rollback"
      ? " Waiting for the persisted bundle."
      : "";

  return (
    <section
      aria-label="Privacy and learning"
      className="space-y-3 rounded-xl border border-hairline bg-surface-1 p-4 text-body-sm text-ink-secondary"
      data-renderer-state={JSON.stringify(view)}
    >
      <h2 className="font-display text-h3 font-semibold text-ink-primary">Privacy and learning</h2>
      <p role="status">{trainingText}{waiting}</p>
      <p>{view.activeBundleId ? `Active bundle ${view.activeBundleId}.` : "No active bundle is committed."}</p>
      <p>{retentionCopy(view.retention)}</p>
      <p>{alertCopy(view.alertDelivery)}</p>
      <p>{sourceCopy(view.source)}</p>
      <p>{missingCopy(view.missingData)}</p>
      {alert && <p role="alert">{alert}</p>}
      <div className="flex flex-wrap items-end gap-2">
        {!view.trainingEnabled && (
          <Button type="button" size="sm" disabled={awaiting !== null} onClick={() => setConfirmOpen(true)}>
            Enable training
          </Button>
        )}
        {confirmOpen && !view.trainingEnabled && (
          <>
            <Button
              type="button"
              size="sm"
              disabled={awaiting !== null}
              loading={awaiting === "training"}
              onClick={() => void confirm()}
            >
              Confirm training
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={awaiting !== null} onClick={() => setConfirmOpen(false)}>
              Keep training off
            </Button>
          </>
        )}
        <Button
          type="button"
          size="sm"
          variant="ghost"
          disabled={awaiting !== null}
          loading={awaiting === "rollback"}
          onClick={() => void rollBack()}
        >
          Roll back learning bundle
        </Button>
      </div>
    </section>
  );
}
