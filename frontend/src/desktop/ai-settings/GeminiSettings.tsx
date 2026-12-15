/**
 * [INPUT]: Uses the typed external provider IPC clients and shared console controls.
 * [OUTPUT]: Groups provider authorization, Keychain credentials and model actions with operation-specific progress and errors.
 * [POS]: Reads native status during provider work and displays text for the current settings and model.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { useEffect, useRef, useState } from "react";
import { Button } from "../../components/Button";
import { ErrorState, LoadingBlock, Select } from "../../components/primitives";
import {
  externalAIProviderNames,
  externalAISettingsClients,
  type ExternalAIGeneration,
  type ExternalAIProvider,
  type ExternalAIStatus,
} from "./geminiSettingsClient";

const STATUS_INTERVAL_MS = 250;

function createProviderLabels(provider: ExternalAIProvider) {
  const name = externalAIProviderNames[provider];
  const credentialAuthority = provider === "gemini" ? "Google" : provider === "anthropic" ? "Anthropic" : name;
  const cleanupPending = `${provider}_keychain_cleanup_pending`;

  return {
    name,
    cleanupPending,
    phaseLabels: {
      off: `${name} is off.`,
      configured: `${name} is configured.`,
      checking: `Checking the ${name} connection…`,
      connected: `Connected to ${name}.`,
      generating: `Generating text with ${name}…`,
      unavailable: `The ${name} connection is unavailable.`,
    },
    actionErrors: {
      configure: `${name} settings could not be saved.`,
      setCredential: `The ${name} API key could not be saved.`,
      removeCredential: `The ${name} API key could not be removed.`,
      check: `The ${name} connection could not be checked.`,
      select: `The ${name} model could not be selected.`,
      generate: `${name} text generation failed.`,
      cancel: `${name} generation could not be cancelled.`,
    },
    reasonLabels: new Map([
      ["custom_invalid_endpoint", "Use a public HTTPS base URL with a hostname and a valid API path."],
      ["custom_endpoint_required", "Enable the custom provider and enter a base URL."],
      ["custom_address_rejected", "The endpoint did not resolve to an approved public address."],
      [`${provider}_workspace_unavailable`, "Wait for the local workspace to become ready and retry."],
      [`${provider}_authentication_failed`, `${credentialAuthority} rejected the API key. Check or replace it.`],
      [`${provider}_credential_missing`, `Add a ${name} API key and retry.`],
      [cleanupPending, `Keychain cleanup is pending for an inactive ${name} key.`],
      [`${provider}_profile_durability_uncertain`, "The key change could not be confirmed on disk. Retry in AI Settings."],
      [`${provider}_audit_unavailable`, `${name} is blocked because the local audit record could not be saved.`],
      [`${provider}_audit_outcome_unavailable`, `The ${name} request outcome could not be saved. Check local storage before retrying.`],
      [`${provider}_rate_limited`, `The ${name} request limit was reached. Wait before trying again.`],
      [`${provider}_blocked`, `${name} withheld the response.`],
      [`${provider}_refused`, `${name} withheld the response.`],
      [`${provider}_invalid_input`, "Enter hardening, monitoring, incident response, or a public CVE identifier."],
      [`${provider}_timeout`, `${name} did not respond in time.`],
      ["provider_keychain_locked", "Unlock the macOS Keychain and retry."],
      ["provider_keychain_access_denied", `The macOS Keychain denied access to the ${name} key.`],
    ]),
    tokenLabels: [
      ["prompt_token_count", provider === "anthropic" ? "uncached input" : "input"],
      ["candidates_token_count", "output"],
      ["thoughts_token_count", provider === "gemini" || provider === "anthropic" ? "thinking" : "reasoning"],
      ["total_token_count", "total"],
    ] as const,
  };
}

const providerLabels = {
  gemini: createProviderLabels("gemini"),
  openai: createProviderLabels("openai"),
  anthropic: createProviderLabels("anthropic"),
  groq: createProviderLabels("groq"),
  nvidia: createProviderLabels("nvidia"),
  custom: createProviderLabels("custom"),
};

type Action = keyof ReturnType<typeof createProviderLabels>["actionErrors"];

function isWorking(status: ExternalAIStatus | null) {
  return status?.phase === "checking" || status?.phase === "generating";
}

function matchesSelection(status: ExternalAIStatus, model: string) {
  return status.enabled && status.credential_present && status.selected_model === model
    && status.models.some((item) => item.name === model);
}

export function GeminiSettings() {
  return <ExternalProviderSettings provider="gemini" />;
}

export function ExternalProviderSettings({ provider }: { provider: ExternalAIProvider }) {
  const { name, phaseLabels, actionErrors, reasonLabels, cleanupPending, tokenLabels } = providerLabels[provider];
  const client = externalAISettingsClients[provider];
  const [status, setStatus] = useState<ExternalAIStatus | null>(null);
  const [loadFailed, setLoadFailed] = useState(false);
  const [loadError, setLoadError] = useState<string>();
  const [attempt, setAttempt] = useState(0);
  const [action, setAction] = useState<Action | null>(null);
  const [feedback, setFeedback] = useState<{ text: string; error: boolean } | null>(null);
  const [output, setOutput] = useState<ExternalAIGeneration | null>(null);
  const mounted = useRef(false);
  const pendingAction = useRef<Action | null>(null);
  const statusVersion = useRef(0);
  const generationModel = useRef<string | null>(null);

  useEffect(() => {
    let active = true;
    mounted.current = true;
    void client.readStatus().then((next) => {
      if (active) setStatus(next);
    }, (reason) => {
      if (!active) return;
      setLoadError(typeof reason === "string" ? reasonLabels.get(reason) : undefined);
      setLoadFailed(true);
    });
    return () => {
      active = false;
      mounted.current = false;
      statusVersion.current += 1;
    };
  }, [attempt, client, reasonLabels]);

  const watchStatus = action === "generate" || action === "check" || (action === null && isWorking(status));

  useEffect(() => {
    if (!watchStatus) return;
    let active = true;
    let timer: number | undefined;

    async function refresh() {
      if (pendingAction.current !== action) return;
      const version = statusVersion.current;
      const next = await client.readStatus().catch(() => null);
      if (!active || version !== statusVersion.current) return;
      if (next) {
        if (generationModel.current && !matchesSelection(next, generationModel.current)) {
          generationModel.current = null;
        }
        setStatus(next);
      } else if (!action) {
        setStatus(null);
        setLoadFailed(true);
      }
      if (action || isWorking(next)) timer = window.setTimeout(refresh, STATUS_INTERVAL_MS);
    }

    void refresh();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [action, client, watchStatus]);

  function beginAction(next: Action, disabling = false) {
    if (pendingAction.current && !disabling && !(next === "cancel" && pendingAction.current === "generate")) return null;
    pendingAction.current = next;
    generationModel.current = null;
    setAction(next);
    setFeedback(null);
    setOutput(null);
    return ++statusVersion.current;
  }

  function isCurrent(version: number) {
    return mounted.current && statusVersion.current === version;
  }

  function finishAction(version: number, next: ExternalAIStatus | null) {
    if (!isCurrent(version)) return;
    statusVersion.current += 1;
    pendingAction.current = null;
    generationModel.current = null;
    setStatus(next);
    setLoadFailed(next === null);
    setAction(null);
  }

  async function recoverAction(version: number, failedAction: Action, reason: unknown) {
    if (!isCurrent(version)) return;
    const next = await client.readStatus().catch(() => null);
    if (!isCurrent(version)) return;
    setFeedback(reason === "cancelled" || reason === `${provider}_cancelled`
      ? { text: `The ${name} action was cancelled.`, error: false }
      : { text: (typeof reason === "string" ? reasonLabels.get(reason) : undefined) ?? actionErrors[failedAction], error: true });
    finishAction(version, next);
  }

  async function runStatusAction(nextAction: Exclude<Action, "generate" | "cancel">, request: () => Promise<ExternalAIStatus>, disabling = false) {
    const version = beginAction(nextAction, disabling);
    if (version === null) return;
    try {
      finishAction(version, await request());
    } catch (reason) {
      await recoverAction(version, nextAction, reason);
    }
  }

  async function generate(model: string) {
    const version = beginAction("generate");
    if (version === null) return;
    generationModel.current = model;
    try {
      const result = await client.generate();
      if (!isCurrent(version)) return;
      const next = await client.readStatus();
      if (!isCurrent(version)) return;
      if (generationModel.current === model && result.model === model
        && next.phase === "connected" && matchesSelection(next, model)) {
        setOutput(result);
      } else {
        setFeedback({ text: `${name} returned text for a model or settings that are no longer current.`, error: true });
      }
      finishAction(version, next);
    } catch (reason) {
      await recoverAction(version, "generate", reason);
    }
  }

  async function cancel(requestId: string) {
    const version = beginAction("cancel");
    if (version === null) return;
    try {
      await client.cancel(requestId);
      if (!isCurrent(version)) return;
      const next = await client.readStatus();
      if (!isCurrent(version)) return;
      setFeedback({ text: `${name} generation was cancelled.`, error: false });
      finishAction(version, next);
    } catch (reason) {
      await recoverAction(version, "cancel", reason);
    }
  }

  const actionLabels: Partial<Record<Action, string>> = {
    configure: `Updating ${name} settings…`,
    setCredential: "Waiting for native key entry…",
    removeCredential: "Waiting for native key removal…",
    check: phaseLabels.checking,
    select: "Selecting the model…",
    cancel: "Cancelling generation…",
  };
  const phaseLabel = status && (action === "generate" && status.phase === "connected" ? `Waiting for the ${name} native dialog…`
    : (action && actionLabels[action]) || phaseLabels[status.phase]);
  const busy = Boolean(action) || isWorking(status);
  const connected = status?.enabled && status.credential_present && status.phase === "connected";
  const selected = status?.models.find((model) => model.name === status.selected_model);
  const requestId = status?.phase === "generating" ? status.request_id : null;
  const needsCleanup = status?.reason === cleanupPending;
  const reportedTokens = tokenLabels.flatMap(([field, label]) => {
    const count = output?.usage?.[field];
    return count == null ? [] : [`${count.toLocaleString()} ${label} tokens`];
  });

  return (
    <section aria-label={`${name} settings`}>
      <div className="provider-pane-header">
        <h2>{name}</h2>
        <p className="provider-note">
          Connection checks and requests require native approval. API keys stay in macOS Keychain.
        </p>
        {status && <p role="status" className="provider-native-state" data-phase={status.phase}>{phaseLabel}</p>}
        {feedback ? (
          <p role={feedback.error ? "alert" : "status"} className="provider-note">{feedback.text}</p>
        ) : status?.reason && (
          <p role="alert" className="provider-note">{reasonLabels.get(status.reason) ?? `The ${name} operation did not complete.`}</p>
        )}
      </div>
      {!status ? (
        loadFailed ? <div role="alert" className="provider-settings-section">
          <ErrorState message={loadError ?? `${name} settings are unavailable.`} onRetry={() => {
            setLoadFailed(false);
            setLoadError(undefined);
            setFeedback(null);
            setAttempt((current) => current + 1);
          }} />
        </div> : <div role="status" className="provider-settings-section"><LoadingBlock label={`Reading ${name} status…`} /></div>
      ) : (
        <>
          <div className="provider-access-grid">
            <section aria-label="Provider connection" className="provider-settings-section">
              <h3>Connection</h3>
              <label className="provider-checkbox">
                <input type="checkbox" checked={status.enabled}
                  disabled={busy && !(status.enabled && (action === "check" || action === "generate" || isWorking(status)))}
                  onChange={(event) => {
                    const enabled = event.currentTarget.checked;
                    void runStatusAction("configure", () => client.configure(enabled), !enabled);
                  }} />
                Enable {name}
              </label>
              {provider === "custom" && (
                <p className="provider-note">
                  {status.endpoint ? `Endpoint ${status.endpoint}` : "Enabling opens native entry for your public HTTPS base URL."}
                </p>
              )}
              <div className="provider-actions">
                <Button type="button" size="sm" variant={status.enabled && status.credential_present && !connected ? "primary" : "ghost"}
                  disabled={busy || !status.enabled || !status.credential_present}
                  onClick={() => void runStatusAction("check", client.check)}>Check connection</Button>
              </div>
            </section>
            <section aria-label="Provider credentials" className="provider-settings-section">
              <h3>API key</h3>
              <p className="provider-note">{status.credential_present ? `Your ${name} API key is stored.` : `Add your ${name} API key to connect.`}</p>
              <div className="provider-actions">
                <Button type="button" size="sm" variant={status.credential_present ? "ghost" : "primary"} disabled={busy || !status.enabled}
                  onClick={() => void runStatusAction("setCredential", client.setCredential)}>
                  {status.credential_present ? "Replace API key" : "Add API key"}
                </Button>
                <Button type="button" size="sm" variant="ghost"
                  disabled={busy || (!status.credential_present && !needsCleanup)}
                  onClick={() => void runStatusAction("removeCredential", client.removeCredential)}>
                  {needsCleanup && !status.credential_present ? "Finish key removal" : "Remove API key"}
                </Button>
              </div>
            </section>
          </div>

          {(connected || requestId) && <section aria-label="Provider request" className="provider-settings-section">
            <h3>Advisory request</h3>
            {connected && (status.models.length ? (
              <label className="provider-field">
                {name} model
                <Select className="w-full min-w-0 text-ink-primary" disabled={busy} value={selected?.name ?? ""} onChange={(event) => {
                  const modelName = event.currentTarget.value;
                  if (status.models.some((model) => model.name === modelName)) {
                    void runStatusAction("select", () => client.selectModel(modelName));
                  }
                }}>
                  <option value="" disabled>{`Select a ${name} model`}</option>
                  {status.models.map((model) => <option key={model.name} value={model.name}>{model.name}</option>)}
                </Select>
              </label>
            ) : <p role="status" className="provider-note">No {name} models are available for this connection.</p>)}
            {connected && status.catalog_truncated && (
              <p className="provider-note">{provider === "gemini"
                ? "Showing compatible Gemini models from the first catalog page."
                : `Showing a partial list of compatible ${name} models.`}</p>
            )}
            {connected && selected && <>
              <p className="provider-note">
                {provider !== "gemini"
                  ? `DrishtiNet caps responses at ${selected.output_token_limit.toLocaleString()} output tokens.`
                  : `Model limits are ${selected.input_token_limit.toLocaleString()} input tokens and ${selected.output_token_limit.toLocaleString()} output tokens.`}
              </p>
              <p className="provider-note">Choose a defensive topic or enter a public CVE ID, then review the exact request.</p>
              <div className="provider-actions">
                <Button type="button" size="sm" disabled={busy}
                  onClick={() => void generate(selected.name)}>Compose and review</Button>
              </div>
            </>}
            {requestId && (
              <div className="provider-actions">
                <Button type="button" size="sm" variant="ghost" loading={action === "cancel"}
                  onClick={() => void cancel(requestId)}>Cancel generation</Button>
              </div>
            )}
            {output && connected && output.model === selected?.name && (
              <section aria-label="Generated text" className="provider-output">
                <h4>Generated text</h4>
                <p>{output.text}</p>
                {reportedTokens.length > 0 && <p className="provider-note">{name} reported {reportedTokens.join(", ")}.</p>}
              </section>
            )}
          </section>}
        </>
      )}
    </section>
  );
}
