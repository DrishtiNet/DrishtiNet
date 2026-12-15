/**
 * [INPUT]: Uses the typed Ollama IPC client, the external provider pane, shared console components, and local UI preferences.
 * [OUTPUT]: Groups provider selection, local connection settings, installed models and approved generation feedback.
 * [POS]: Restores the last pane and saved loopback form defaults. Native code owns provider state, authorization, and cancellation.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { ChevronRight, Cloud, Cpu } from "lucide-react";
import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Button } from "../../components/Button";
import { ErrorState, LoadingBlock, Select } from "../../components/primitives";
import { ExternalProviderSettings } from "./GeminiSettings";
import { externalAIProviderNames, type ExternalAIProvider } from "./geminiSettingsClient";
import {
  cancelOllamaGeneration,
  checkOllama,
  configureOllama,
  generateOllamaText,
  readOllamaStatus,
  selectOllamaModel,
  type OllamaConfiguration,
  type OllamaModelIdentity,
  type OllamaStatus,
} from "./aiSettingsClient";
import "./provider-settings.css";

const STATUS_INTERVAL_MS = 250;
const providerPaneKey = "drishtinet.desktop.aiSettings.pane";
const ollamaEndpointKey = "drishtinet.desktop.aiSettings.ollamaEndpoint";

const phaseLabels = {
  off: "Local Ollama is off.",
  configured: "Local Ollama is configured for this launch.",
  checking: "Checking the local Ollama connection…",
  connected: "Connected to the local Ollama session.",
  generating: "Generating local text…",
  unavailable: "The local Ollama session is unavailable.",
};

const reasonLabels = new Map([
  ["invalid_endpoint", "Use 127.0.0.1 or ::1 and a port from 1 to 65535."],
  ["endpoint_occupied", "Another service is using this port. Choose a free port and save it."],
  ["runtime_unavailable", "The installed Ollama runtime is unavailable."],
  ["containment_unavailable", "An isolated Ollama session could not be started."],
  ["model_missing", "The selected model is unavailable. Check the connection and choose an installed model."],
  ["model_changed", "The selected model changed. Check the connection and select it again."],
  ["invalid_model", "Choose an installed model from the current catalog."],
  ["cancelled", "The Ollama operation was cancelled."],
  ["transport_unavailable", "The local Ollama connection failed. Check the connection and try again."],
  ["deadline_exceeded", "Ollama did not respond in time."],
  ["unsupported_version", "The local Ollama version did not match the supported API format."],
  ["incompatible_model", "Choose a local GGUF text model with a context window of at least 2,048 tokens."],
  ["resource_limited", "There is not enough available memory for this model."],
  ["invalid_prompt", "Enter a prompt of up to 1,024 UTF-8 bytes."],
  ["invalid_output", "The model response did not match the expected text format."],
  ["response_too_large", "The local Ollama response exceeded the size limit."],
  ["provider_busy", "Finish the current native action before starting another operation."],
  ["rate_limited", "Wait before starting another Ollama operation."],
]);

const actionErrors = {
  save: "Ollama settings could not be saved.",
  check: "The local Ollama connection could not be checked.",
  select: "The installed model could not be selected.",
  generate: "Local text generation failed.",
};

type Action = keyof typeof actionErrors;
type ProviderPane = "ollama" | ExternalAIProvider;
type OllamaEndpoint = Pick<OllamaConfiguration, "host" | "port">;
type Draft = Omit<OllamaConfiguration, "port"> & { port: string };
type Output = { status: OllamaConfiguration; model: OllamaModelIdentity; text: string };

function readProviderPane(): ProviderPane {
  try {
    const pane = localStorage.getItem(providerPaneKey);
    if (pane && Object.prototype.hasOwnProperty.call(externalAIProviderNames, pane)) {
      return pane as ExternalAIProvider;
    }
  } catch {
    // The pane remains usable when preference storage is unavailable.
  }
  return "ollama";
}

function isOllamaEndpoint(value: unknown): value is OllamaEndpoint {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2) return false;
  const { host, port } = value as Partial<OllamaEndpoint>;
  return (host === "127.0.0.1" || host === "::1")
    && typeof port === "number" && Number.isInteger(port) && port >= 1 && port <= 65535;
}

function readOllamaEndpoint(): OllamaEndpoint | null {
  try {
    const saved = localStorage.getItem(ollamaEndpointKey);
    if (!saved || saved.length > 128) return null;
    const endpoint: unknown = JSON.parse(saved);
    return isOllamaEndpoint(endpoint) ? endpoint : null;
  } catch {
    return null;
  }
}

function savePreference(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Native actions and current form edits work without preference storage.
  }
}

function toDraft({ enabled, host, port }: OllamaConfiguration): Draft {
  return { enabled, host, port: String(port) };
}

function sameConfiguration(first: OllamaConfiguration, second: OllamaConfiguration) {
  return first.enabled === second.enabled && first.host === second.host && first.port === second.port;
}

function modelKey(model: OllamaModelIdentity | null) {
  return model ? JSON.stringify([model.name, model.digest]) : "";
}

function reasonLabel(reason: unknown, fallback: string) {
  return (typeof reason === "string" ? reasonLabels.get(reason) : undefined) ?? fallback;
}

export function AISettingsPanel({ readStatus = readOllamaStatus }: { readStatus?: typeof readOllamaStatus }) {
  const [provider, setProvider] = useState(readProviderPane);
  const paneId = useId();

  function selectPane(pane: ProviderPane) {
    setProvider(pane);
    savePreference(providerPaneKey, pane);
  }

  return (
    <div className="provider-workspace">
      <div className="provider-workspace-layout">
        <aside className="provider-directory" aria-label="AI providers">
          <div role="group" aria-label="On this device" className="provider-directory-group">
            <p><Cpu size={15} aria-hidden="true" />On this device</p>
            <button type="button" aria-pressed={provider === "ollama"} aria-controls={paneId}
              onClick={() => selectPane("ollama")}>
              Local Ollama<ChevronRight size={14} aria-hidden="true" />
            </button>
          </div>
          <div role="group" aria-label="External providers" className="provider-directory-group">
            <p><Cloud size={15} aria-hidden="true" />External providers</p>
            <div className="provider-directory-options">
              {(Object.entries(externalAIProviderNames) as [ExternalAIProvider, string][]).map(([id, label]) => (
                <button key={id} type="button" aria-pressed={provider === id} aria-controls={paneId} onClick={() => selectPane(id)}>
                  {label}<ChevronRight size={14} aria-hidden="true" />
                </button>
              ))}
            </div>
          </div>
        </aside>
        <div id={paneId} className="provider-pane">
          {provider === "ollama"
            ? <OllamaSettings readStatus={readStatus} />
            : <ExternalProviderSettings key={provider} provider={provider} />}
        </div>
      </div>
    </div>
  );
}

function OllamaSettings({ readStatus }: { readStatus: typeof readOllamaStatus }) {
  const [status, setStatus] = useState<OllamaStatus | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [loadFailed, setLoadFailed] = useState(false);
  const [action, setAction] = useState<Action | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const [feedback, setFeedback] = useState<{ text: string; error: boolean } | null>(null);
  const [prompt, setPrompt] = useState("");
  const [output, setOutput] = useState<Output | null>(null);
  const mounted = useRef(false);
  const pendingAction = useRef<Action | null>(null);
  const cancelPending = useRef(false);
  const cancelRequested = useRef(false);
  const statusVersion = useRef(0);
  const endpointHint = useId();

  useEffect(() => {
    let active = true;
    mounted.current = true;
    void readStatus().then((next) => {
      if (!active) return;
      setStatus(next);
      const savedEndpoint = next.enabled ? null : readOllamaEndpoint();
      setDraft(toDraft(savedEndpoint ? { ...next, ...savedEndpoint } : next));
    }, () => {
      if (active) setLoadFailed(true);
    });
    return () => {
      active = false;
      mounted.current = false;
    };
  }, [readStatus, attempt]);

  const watchStatus = action === "generate" || (!action && (
    status?.phase === "generating" || status?.phase === "checking"
  ));

  useEffect(() => {
    if (!watchStatus) return;
    let active = true;
    let timer: number | undefined;

    async function refresh() {
      const version = statusVersion.current;
      const next = await readStatus().catch(() => null);
      if (!active) return;
      if (next && version === statusVersion.current) {
        setStatus(next);
        setOutput((current) => current && sameConfiguration(current.status, next)
          && modelKey(current.model) === modelKey(next.selected_model) ? current : null);
      }
      timer = window.setTimeout(refresh, STATUS_INTERVAL_MS);
    }

    void refresh();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [readStatus, watchStatus]);

  function beginAction(next: Action) {
    if (pendingAction.current || cancelPending.current) return false;
    pendingAction.current = next;
    statusVersion.current += 1;
    setAction(next);
    setFeedback(null);
    setOutput(null);
    return true;
  }

  function finishAction(next: OllamaStatus | null) {
    if (!mounted.current) return;
    statusVersion.current += 1;
    if (next) setStatus(next);
    pendingAction.current = null;
    setAction(null);
  }

  async function runStatusAction(nextAction: Exclude<Action, "generate">, request: () => Promise<OllamaStatus>) {
    if (!beginAction(nextAction)) return;
    let next: OllamaStatus | null = null;
    try {
      next = await request();
      if (mounted.current && nextAction === "save") {
        const endpoint = { host: next.host, port: next.port };
        if (isOllamaEndpoint(endpoint)) savePreference(ollamaEndpointKey, JSON.stringify(endpoint));
        setDraft(toDraft(next));
      }
    } catch (reason) {
      if (!mounted.current) return;
      next = await readStatus().catch(() => null);
      if (mounted.current) {
        const fallback = reasonLabel(next?.reason, actionErrors[nextAction]);
        setFeedback({ text: reasonLabel(reason, fallback), error: true });
      }
    } finally {
      finishAction(next);
    }
  }

  async function generate(configuration: OllamaConfiguration, model: OllamaModelIdentity) {
    if (!beginAction("generate")) return;
    cancelRequested.current = false;
    let next: OllamaStatus | null = null;
    try {
      const result = await generateOllamaText(prompt);
      if (!mounted.current) return;
      next = await readStatus();
      if (!mounted.current || cancelRequested.current) return;
      if (sameConfiguration(configuration, next) && modelKey(model) === modelKey(next.selected_model)
        && result.model === model.name && result.digest === model.digest) {
        setOutput({ status: configuration, model, text: result.text });
      } else {
        setFeedback({ text: "The Ollama settings or selected model changed. Generate again with the current settings.", error: true });
      }
    } catch (reason) {
      if (!mounted.current) return;
      next = await readStatus().catch(() => null);
      if (mounted.current && !cancelRequested.current) {
        const fallback = reasonLabel(next?.reason, actionErrors.generate);
        setFeedback({ text: reasonLabel(reason, fallback), error: true });
      }
    } finally {
      finishAction(next);
    }
  }

  async function cancel(requestId: string) {
    if (cancelPending.current) return;
    cancelPending.current = true;
    cancelRequested.current = true;
    setCancelling(true);
    setFeedback(null);
    try {
      await cancelOllamaGeneration(requestId);
      if (mounted.current) setFeedback({ text: "Generation was cancelled.", error: false });
    } catch (reason) {
      if (mounted.current) setFeedback({ text: reasonLabel(reason, "Generation could not be cancelled."), error: true });
    } finally {
      cancelPending.current = false;
      if (mounted.current) setCancelling(false);
    }
  }

  function editDraft(change: Partial<Draft>) {
    setDraft((current) => current && { ...current, ...change });
    setFeedback(null);
    setOutput(null);
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft) return;
    const port = Number(draft.port);
    if (!/^[0-9]+$/.test(draft.port) || port < 1 || port > 65535) {
      setFeedback({ text: reasonLabel("invalid_endpoint", actionErrors.save), error: true });
      return;
    }
    void runStatusAction("save", () => configureOllama({ enabled: draft.enabled, host: draft.host, port }));
  }

  const dirty = Boolean(status && draft && (
    status.enabled !== draft.enabled || status.host !== draft.host || String(status.port) !== draft.port
  ));
  const busy = Boolean(action || cancelling || status?.phase === "checking" || status?.phase === "generating");
  const connected = status?.enabled && (status.phase === "connected" || status.phase === "generating");
  const selectedKey = modelKey(status?.selected_model ?? null);
  const selectedModel = status?.models.find((model) => modelKey(model) === selectedKey);
  const requestId = status?.phase === "generating" ? status.request_id : null;

  return (
    <section aria-label="Local Ollama settings">
      <div className="provider-pane-header">
        <h2>Local Ollama</h2>
        <p>Runs on this device over loopback. Checking the connection asks for permission to start an isolated session.</p>
        {status && (
          <p role="status" className="provider-native-state" data-phase={status.phase}>
            {action === "save" ? "Saving local settings…" : action === "select" ? "Selecting the installed model…"
              : action === "check" ? phaseLabels.checking : action === "generate" ? phaseLabels.generating : phaseLabels[status.phase]}
            {status.phase === "generating" && <> {status.received_bytes.toLocaleString()} bytes received.</>}
          </p>
        )}
        {feedback ? (
          <p role={feedback.error ? "alert" : "status"} className="provider-note">{feedback.text}</p>
        ) : status?.reason && (
          <p role="alert" className="provider-note">{reasonLabel(status.reason, "The local Ollama operation did not complete.")}</p>
        )}
      </div>
      {!status && (loadFailed ? (
        <div role="alert" className="provider-settings-section">
          <ErrorState message="AI provider status is unavailable." onRetry={() => {
            setLoadFailed(false);
            setAttempt((current) => current + 1);
          }} />
        </div>
      ) : <div role="status" className="provider-settings-section"><LoadingBlock label="Reading AI provider status…" /></div>)}
      {status && draft && (
        <>
          <div className="provider-settings-section">
            <h3>Local connection</h3>
            <form onSubmit={save}>
              <fieldset disabled={busy} aria-label="Local connection" className="provider-fields">
                <label className="provider-checkbox">
                  <input type="checkbox" checked={draft.enabled}
                    onChange={(event) => editDraft({ enabled: event.currentTarget.checked })} />
                  Enable local Ollama
                </label>
                <div className="provider-connection-fields">
                  <label className="provider-field">
                    Host
                    <input className="provider-text-input" value={draft.host} required aria-describedby={endpointHint}
                      autoComplete="off" spellCheck={false} onChange={(event) => editDraft({ host: event.currentTarget.value })} />
                  </label>
                  <label className="provider-field">
                    Port
                    <input className="provider-text-input" value={draft.port} required inputMode="numeric"
                      onChange={(event) => editDraft({ port: event.currentTarget.value })} />
                  </label>
                </div>
                <p id={endpointHint} className="provider-note">Use 127.0.0.1 or ::1 for the host.</p>
                <div className="provider-actions">
                  <Button type="submit" size="sm" variant={dirty ? "primary" : "ghost"} disabled={!dirty}>Save settings</Button>
                  <Button type="button" size="sm" variant={!dirty && status.enabled && !connected ? "primary" : "ghost"} disabled={dirty || !status.enabled}
                    onClick={() => void runStatusAction("check", checkOllama)}>Check connection</Button>
                </div>
              </fieldset>
            </form>
          </div>

          {(connected || requestId) && <section aria-label="Local text generation" className="provider-settings-section">
            <h3>Local text generation</h3>
            {connected && (status.models.length ? (
              <label className="provider-field">
                Installed model
                <Select className="w-full min-w-0 text-ink-primary" disabled={dirty || busy} value={selectedModel ? selectedKey : ""}
                  onChange={(event) => {
                    const key = event.currentTarget.value;
                    const model = status.models.find((item) => modelKey(item) === key);
                    if (model) void runStatusAction("select", () => selectOllamaModel(model));
                  }}>
                  <option value="" disabled>Select an installed model</option>
                  {status.models.map((model) => (
                    <option key={modelKey(model)} value={modelKey(model)}>{model.name}</option>
                  ))}
                </Select>
              </label>
            ) : <p role="status" className="provider-note">No installed models are available for this session.</p>)}

            {connected && selectedModel && (
              <form className="provider-fields" onSubmit={(event) => {
                event.preventDefault();
                if (!dirty && !busy && prompt.trim()) void generate(status, selectedModel);
              }}>
                <label className="provider-field">
                  Prompt
                  <textarea className="provider-text-input" rows={3} value={prompt} disabled={dirty || busy}
                    onChange={(event) => setPrompt(event.currentTarget.value)} />
                </label>
                <div className="provider-actions">
                  <Button type="submit" size="sm" disabled={dirty || busy || !prompt.trim()}>Generate text</Button>
                </div>
              </form>
            )}
            {requestId && (
              <div className="provider-actions">
                <Button type="button" size="sm" variant="ghost" loading={cancelling}
                  onClick={() => void cancel(requestId)}>Cancel generation</Button>
              </div>
            )}
            {output && !dirty && sameConfiguration(output.status, status) && modelKey(output.model) === selectedKey && (
              <section aria-label="Generated text" className="provider-output">
                <h4>Generated text</h4>
                <p>{output.text}</p>
              </section>
            )}
          </section>}
        </>
      )}
    </section>
  );
}
