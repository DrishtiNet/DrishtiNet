/**
 * [INPUT]: Uses Tauri core IPC for external provider settings and generation commands.
 * [OUTPUT]: Exports typed provider clients with fixed commands and shared response validation, plus the Gemini API.
 * [POS]: Connects the external provider pane to the native brokers that collect API keys and prompts.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export const externalAIProviderNames = {
  gemini: "Gemini",
  openai: "OpenAI",
  anthropic: "Claude",
  groq: "Groq",
  nvidia: "NVIDIA NIM",
  custom: "Custom compatible",
} as const;
export type ExternalAIProvider = keyof typeof externalAIProviderNames;

const commands = {
  gemini: {
    status: "ai_gemini_status",
    configure: "ai_gemini_configure",
    setCredential: "ai_gemini_set_credential",
    removeCredential: "ai_gemini_remove_credential",
    check: "ai_gemini_check",
    selectModel: "ai_gemini_select_model",
    generate: "ai_gemini_generate",
    cancel: "ai_gemini_cancel",
  },
  openai: {
    status: "ai_openai_status",
    configure: "ai_openai_configure",
    setCredential: "ai_openai_set_credential",
    removeCredential: "ai_openai_remove_credential",
    check: "ai_openai_check",
    selectModel: "ai_openai_select_model",
    generate: "ai_openai_generate",
    cancel: "ai_openai_cancel",
  },

  anthropic: {
    status: "ai_anthropic_status",
    configure: "ai_anthropic_configure",
    setCredential: "ai_anthropic_set_credential",
    removeCredential: "ai_anthropic_remove_credential",
    check: "ai_anthropic_check",
    selectModel: "ai_anthropic_select_model",
    generate: "ai_anthropic_generate",
    cancel: "ai_anthropic_cancel",
  },
  groq: {
    status: "ai_groq_status",
    configure: "ai_groq_configure",
    setCredential: "ai_groq_set_credential",
    removeCredential: "ai_groq_remove_credential",
    check: "ai_groq_check",
    selectModel: "ai_groq_select_model",
    generate: "ai_groq_generate",
    cancel: "ai_groq_cancel",
  },
  nvidia: {
    status: "ai_nvidia_status",
    configure: "ai_nvidia_configure",
    setCredential: "ai_nvidia_set_credential",
    removeCredential: "ai_nvidia_remove_credential",
    check: "ai_nvidia_check",
    selectModel: "ai_nvidia_select_model",
    generate: "ai_nvidia_generate",
    cancel: "ai_nvidia_cancel",
  },
  custom: {
    status: "ai_custom_status",
    configure: "ai_custom_configure",
    setCredential: "ai_custom_set_credential",
    removeCredential: "ai_custom_remove_credential",
    check: "ai_custom_check",
    selectModel: "ai_custom_select_model",
    generate: "ai_custom_generate",
    cancel: "ai_custom_cancel",
  },
} as const;

const phases = ["off", "configured", "checking", "connected", "generating", "unavailable"] as const;

export type ExternalAIModel = {
  name: string;
  input_token_limit: number;
  output_token_limit: number;
};

export type ExternalAIStatus = {
  enabled: boolean;
  credential_present: boolean;
  phase: typeof phases[number];
  models: ExternalAIModel[];
  catalog_truncated?: boolean;
  selected_model: string | null;
  request_id: string | null;
  reason: string | null;
  endpoint?: string | null;
};

const usageFields = ["prompt_token_count", "candidates_token_count", "thoughts_token_count", "total_token_count"] as const;

export type ExternalAITokenUsage = Partial<Record<typeof usageFields[number], number | null>>;

export type ExternalAIGeneration = { text: string; model: string; usage?: ExternalAITokenUsage };

export type GeminiModel = ExternalAIModel;
export type GeminiStatus = ExternalAIStatus;
export type GeminiTokenUsage = ExternalAITokenUsage;
export type GeminiGeneration = ExternalAIGeneration;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isTokenLimit(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isTokenUsage(value: unknown): value is ExternalAITokenUsage {
  return isRecord(value) && usageFields.every((field) => value[field] == null || isTokenLimit(value[field]));
}

function isModel(value: unknown): value is ExternalAIModel {
  return isRecord(value) && isText(value.name)
    && isTokenLimit(value.input_token_limit) && isTokenLimit(value.output_token_limit);
}

function isStatus(value: unknown): value is ExternalAIStatus {
  return isRecord(value) && typeof value.enabled === "boolean" && typeof value.credential_present === "boolean"
    && phases.some((phase) => phase === value.phase) && Array.isArray(value.models) && value.models.every(isModel)
    && (value.catalog_truncated === undefined || typeof value.catalog_truncated === "boolean")
    && (value.selected_model === null || isText(value.selected_model))
    && (value.request_id === null || isText(value.request_id))
    && (value.endpoint === undefined || value.endpoint === null || isText(value.endpoint))
    && (value.reason === null || typeof value.reason === "string");
}

function createProviderClient(provider: ExternalAIProvider) {
  const command = commands[provider];
  const name = externalAIProviderNames[provider];

  async function invokeStatus(commandName: string, ...args: [args?: { enabled: boolean } | { model: string }]) {
    const status = await invoke<unknown>(commandName, ...args);
    if (!isStatus(status)) throw new Error(`Invalid ${name} status response.`);
    return status;
  }

  return {
    readStatus: () => invokeStatus(command.status),
    configure: (enabled: boolean) => invokeStatus(command.configure, { enabled }),
    setCredential: () => invokeStatus(command.setCredential),
    removeCredential: () => invokeStatus(command.removeCredential),
    check: () => invokeStatus(command.check),
    selectModel: (model: string) => invokeStatus(command.selectModel, { model }),
    async generate(): Promise<ExternalAIGeneration> {
      const result = await invoke<unknown>(command.generate);
      if (!isRecord(result) || !isText(result.text) || !isText(result.model)) {
        throw new Error(`Invalid ${name} generation response.`);
      }
      if (result.usage != null && !isTokenUsage(result.usage)) {
        throw new Error(`Invalid ${name} token usage.`);
      }
      return { text: result.text, model: result.model, ...(result.usage && { usage: result.usage }) };
    },
    async cancel(requestId: string): Promise<void> {
      await invoke(command.cancel, { requestId });
    },
  };
}

export const externalAISettingsClients = {
  gemini: createProviderClient("gemini"),
  openai: createProviderClient("openai"),
  anthropic: createProviderClient("anthropic"),
  groq: createProviderClient("groq"),
  nvidia: createProviderClient("nvidia"),
  custom: createProviderClient("custom"),
};

export const {
  readStatus: readGeminiStatus,
  configure: configureGemini,
  setCredential: setGeminiCredential,
  removeCredential: removeGeminiCredential,
  check: checkGemini,
  selectModel: selectGeminiModel,
  generate: generateGeminiText,
  cancel: cancelGeminiGeneration,
} = externalAISettingsClients.gemini;
