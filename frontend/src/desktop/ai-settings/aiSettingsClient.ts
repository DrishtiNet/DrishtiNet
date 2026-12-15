/**
 * [INPUT]: Uses Tauri core IPC for the local Ollama commands.
 * [OUTPUT]: Exports the native configuration, status, model, and generation contracts.
 * [POS]: Connects AI Settings to the native provider broker independently of the workspace.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";

export type OllamaConfiguration = {
  enabled: boolean;
  host: string;
  port: number;
};

export type OllamaModelIdentity = {
  name: string;
  digest: string;
};

export type OllamaStatus = OllamaConfiguration & {
  phase: "off" | "configured" | "checking" | "connected" | "generating" | "unavailable";
  models: (OllamaModelIdentity & { size_bytes: number })[];
  selected_model: OllamaModelIdentity | null;
  request_id: string | null;
  received_bytes: number;
  reason: string | null;
};

export type OllamaGeneration = {
  text: string;
  model: string;
  digest: string;
};

export function readOllamaStatus(): Promise<OllamaStatus> {
  return invoke("ai_ollama_status");
}

export function configureOllama({ enabled, host, port }: OllamaConfiguration): Promise<OllamaStatus> {
  return invoke("ai_ollama_configure", { enabled, host, port });
}

export function checkOllama(): Promise<OllamaStatus> {
  return invoke("ai_ollama_check");
}

export function selectOllamaModel({ name, digest }: OllamaModelIdentity): Promise<OllamaStatus> {
  return invoke("ai_ollama_select_model", { name, digest });
}

export function generateOllamaText(prompt: string): Promise<OllamaGeneration> {
  return invoke("ai_ollama_generate", { prompt });
}

export function cancelOllamaGeneration(requestId: string): Promise<void> {
  return invoke("ai_ollama_cancel", { requestId });
}
