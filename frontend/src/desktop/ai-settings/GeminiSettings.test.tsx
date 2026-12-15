/**
 * [INPUT]: Uses AISettingsPanel, test-local UI preferences, Testing Library, and synthetic native IPC responses.
 * [OUTPUT]: Covers pane restoration, external provider command arguments, connection and generation controls, and stale or unavailable results.
 * [POS]: Exercises the renderer and IPC boundary without provider access or native dialogs.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AISettingsPanel } from "./AISettingsPanel";
import type { ExternalAIStatus, GeminiGeneration, GeminiStatus } from "./geminiSettingsClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => {
  vi.mocked(invoke).mockReset();
  localStorage.clear();
});

const ollamaOff = {
  enabled: false, host: "127.0.0.1", port: 11434, phase: "off", models: [],
  selected_model: null, request_id: null, received_bytes: 0, reason: null,
};

const off: GeminiStatus = {
  enabled: false, credential_present: false, phase: "off", models: [],
  selected_model: null, request_id: null, reason: null,
};
const model = { name: "models/gemini-fixture", input_token_limit: 2048, output_token_limit: 512 };
const otherModel = { ...model, name: "models/gemini-fixture-preview" };
const configured: GeminiStatus = { ...off, enabled: true, phase: "configured" };
const withKey: GeminiStatus = { ...configured, credential_present: true };
const connected: GeminiStatus = { ...withKey, phase: "connected", models: [model, otherModel] };
const selected: GeminiStatus = { ...connected, selected_model: model.name };
const generated: GeminiGeneration = { text: "<img src=x onerror=alert(1)>", model: model.name };

function openGemini() {
  render(<AISettingsPanel />);
  fireEvent.click(screen.getByRole("button", { name: "Gemini" }));
}

it("restores the chosen hosted pane using only its native status read", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_openai_status") return off;
    throw new Error("Unexpected fixture command");
  });

  const first = render(<AISettingsPanel />);
  expect(await screen.findByText("Local Ollama is off.")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "OpenAI" }));
  expect(await screen.findByText("OpenAI is off.")).toBeVisible();
  expect(localStorage.getItem("drishtinet.desktop.aiSettings.pane")).toBe("openai");
  first.unmount();
  vi.mocked(invoke).mockClear();

  render(<AISettingsPanel />);
  expect(await screen.findByText("OpenAI is off.")).toBeVisible();
  expect(screen.getByRole("button", { name: "OpenAI" })).toHaveAttribute("aria-pressed", "true");
  expect(screen.getByRole("button", { name: "Check connection" })).toBeDisabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_openai_status"]]);
});

it("groups the seven provider choices and exposes only the selected provider status", async () => {
  let finish!: (status: GeminiStatus) => void;
  const pending = new Promise<GeminiStatus>((resolve) => { finish = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_gemini_status") return pending;
    throw new Error("Unexpected fixture command");
  });
  render(<AISettingsPanel />);
  const directory = within(screen.getByRole("complementary", { name: "AI providers" }));
  const onDevice = within(directory.getByRole("group", { name: "On this device" }));
  const external = within(directory.getByRole("group", { name: "External providers" }));
  expect(onDevice.getByRole("button", { name: "Local Ollama" })).toHaveAttribute("aria-pressed", "true");
  expect(external.getAllByRole("button").map((button) => button.textContent)).toEqual([
    "Gemini", "OpenAI", "Claude", "Groq", "NVIDIA NIM", "Custom compatible",
  ]);
  const gemini = external.getByRole("button", { name: "Gemini" });
  fireEvent.click(gemini);
  const pane = screen.getByRole("region", { name: "Gemini settings" });
  expect(pane.parentElement?.id).toBe(gemini.getAttribute("aria-controls"));
  expect(gemini).toHaveAttribute("aria-pressed", "true");
  expect(within(pane).queryByRole("button", { name: "Check connection" })).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"], ["ai_gemini_status"]]);
  await act(async () => { finish(off); });
  expect(within(pane).getByRole("button", { name: "Check connection" })).toBeDisabled();
});

it("keeps Ollama as the default and sends only explicit Gemini actions with fixed arguments", async () => {
  let status = off;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return ollamaOff;
      case "ai_gemini_status": return status;
      case "ai_gemini_configure": return status = configured;
      case "ai_gemini_set_credential": return status = withKey;
      case "ai_gemini_remove_credential": return status = configured;
      case "ai_gemini_check": return status = connected;
      case "ai_gemini_select_model": return status = selected;
      case "ai_gemini_generate": return { ...generated, usage: { prompt_token_count: 13, thoughts_token_count: 0, total_token_count: 34 } };
      default: throw new Error("Unexpected fixture command");
    }
  });

  render(<AISettingsPanel />);
  expect(await screen.findByText("Local Ollama is off.")).toBeVisible();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"]]);
  fireEvent.click(screen.getByRole("button", { name: "Gemini" }));
  const pane = within(await screen.findByRole("region", { name: "Gemini settings" }));
  expect(pane.getByText("Gemini is off.")).toBeVisible();
  expect(pane.getByRole("button", { name: "Check connection" })).toBeDisabled();

  fireEvent.click(pane.getByRole("checkbox", { name: "Enable Gemini" }));
  expect(await pane.findByText("Gemini is configured.")).toBeVisible();
  fireEvent.click(pane.getByRole("button", { name: "Add API key" }));
  const replace = await pane.findByRole("button", { name: "Replace API key" });
  await act(async () => { fireEvent.click(replace); });
  expect(pane.queryByRole("textbox")).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["ai_ollama_status"], ["ai_gemini_status"], ["ai_gemini_configure", { enabled: true }],
    ["ai_gemini_set_credential"], ["ai_gemini_set_credential"],
  ]);

  fireEvent.click(pane.getByRole("button", { name: "Check connection" }));
  const picker = await pane.findByRole("combobox", { name: "Gemini model" });
  expect(picker).toHaveValue("");
  fireEvent.change(picker, { target: { value: model.name } });
  const compose = await pane.findByRole("button", { name: "Compose and review" });
  expect(pane.getByText("Choose a defensive topic or enter a public CVE ID, then review the exact request.")).toBeVisible();
  expect(pane.queryByRole("textbox")).not.toBeInTheDocument();
  fireEvent.click(compose);
  const result = await pane.findByRole("region", { name: "Generated text" });
  expect(result).toHaveTextContent(generated.text);
  expect(result).toHaveTextContent("Gemini reported 13 input tokens, 0 thinking tokens, 34 total tokens.");
  expect(within(result).queryByRole("img")).not.toBeInTheDocument();

  fireEvent.click(pane.getByRole("button", { name: "Remove API key" }));
  expect(await pane.findByRole("button", { name: "Add API key" })).toBeEnabled();
  expect(result).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.filter(([command]) => command !== "ai_gemini_status")).toEqual([
    ["ai_ollama_status"], ["ai_gemini_configure", { enabled: true }],
    ["ai_gemini_set_credential"], ["ai_gemini_set_credential"], ["ai_gemini_check"],
    ["ai_gemini_select_model", { model: model.name }], ["ai_gemini_generate"], ["ai_gemini_remove_credential"],
  ]);
});

it("polls local status for the native request and ignores a result delivered after cancellation and disabling", async () => {
  let status = selected;
  let resolveGeneration!: (value: GeminiGeneration) => void;
  const generation = new Promise<GeminiGeneration>((resolve) => { resolveGeneration = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return ollamaOff;
      case "ai_gemini_status": return status;
      case "ai_gemini_generate": return generation;
      case "ai_gemini_cancel": status = selected; return;
      case "ai_gemini_configure": return status = { ...off, credential_present: true };
      default: throw new Error("Unexpected fixture command");
    }
  });

  openGemini();
  fireEvent.click(await screen.findByRole("button", { name: "Compose and review" }));
  expect(screen.queryByRole("button", { name: "Cancel generation" })).not.toBeInTheDocument();
  status = { ...selected, phase: "generating", request_id: "gemini-request-42" };
  fireEvent.click(await screen.findByRole("button", { name: "Cancel generation" }));
  expect(await screen.findByText("Gemini generation was cancelled.")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("ai_gemini_cancel", { requestId: "gemini-request-42" });
  fireEvent.click(screen.getByRole("checkbox", { name: "Enable Gemini" }));
  expect(await screen.findByText("Gemini is off.")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("ai_gemini_configure", { enabled: false });

  vi.mocked(invoke).mockClear();
  await act(async () => resolveGeneration(generated));
  expect(invoke).not.toHaveBeenCalled();
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
});

it.each([
  { result: { ...generated, text: { html: generated.text } }, currentModel: model.name },
  { result: { ...generated, usage: { total_token_count: -1 } }, currentModel: model.name },
  { result: { ...generated, model: otherModel.name }, currentModel: model.name },
  { result: generated, currentModel: otherModel.name },
])("rejects malformed or stale text results", async ({ result, currentModel }) => {
  let status = selected;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return ollamaOff;
      case "ai_gemini_status": return status;
      case "ai_gemini_generate":
        status = { ...selected, selected_model: currentModel };
        return result;
      default: throw new Error("Unexpected fixture command");
    }
  });

  openGemini();
  fireEvent.click(await screen.findByRole("button", { name: "Compose and review" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(/Gemini/);
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
});

it("shows a safe fallback for unavailable Gemini IPC and retries only status", async () => {
  const privateError = "No native command. Private transport details.";
  let available = false;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_gemini_status" && available) return off;
    throw privateError;
  });

  openGemini();
  expect(await screen.findByRole("alert")).toHaveTextContent("Gemini settings are unavailable.");
  expect(screen.queryByText(privateError)).not.toBeInTheDocument();
  available = true;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  expect(await screen.findByText("Gemini is off.")).toBeVisible();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"], ["ai_gemini_status"], ["ai_gemini_status"]]);
});

it("lets the user retry local key cleanup after disconnection", async () => {
  let status: GeminiStatus = { ...off, reason: "gemini_keychain_cleanup_pending" };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_gemini_status") return status;
    if (command === "ai_gemini_remove_credential") return status = off;
    throw new Error("Unexpected fixture command");
  });

  openGemini();
  fireEvent.click(await screen.findByRole("button", { name: "Finish key removal" }));
  expect(await screen.findByRole("button", { name: "Remove API key" })).toBeDisabled();
  expect(invoke).toHaveBeenCalledWith("ai_gemini_remove_credential");
});

it("stops Gemini status polling and drops late generation when the pane closes", async () => {
  let resolveGeneration!: (value: GeminiGeneration) => void;
  const generation = new Promise<GeminiGeneration>((resolve) => { resolveGeneration = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_gemini_status") return selected;
    if (command === "ai_gemini_generate") return generation;
    throw new Error("Unexpected fixture command");
  });

  openGemini();
  fireEvent.click(await screen.findByRole("button", { name: "Compose and review" }));
  fireEvent.click(screen.getByRole("button", { name: "Local Ollama" }));
  vi.mocked(invoke).mockClear();
  await act(async () => resolveGeneration(generated));
  expect(invoke).not.toHaveBeenCalled();
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
});

const openAIModel = { ...model, name: "gpt-fixture" };
const openAIConnected: ExternalAIStatus = { ...connected, models: [openAIModel] };
const openAISelected: ExternalAIStatus = { ...openAIConnected, selected_model: openAIModel.name };
const openAIGenerated = { ...generated, model: openAIModel.name };

function openOpenAI() {
  render(<AISettingsPanel />);
  fireEvent.click(screen.getByRole("button", { name: "OpenAI" }));
}

it("uses fixed OpenAI commands for native credentials, connection, model selection, and compose", async () => {
  let status = off;
  let removalAttempts = 0;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return ollamaOff;
      case "ai_openai_status": return status;
      case "ai_openai_configure": return status = status.enabled ? { ...status, enabled: false, phase: "off" } : configured;
      case "ai_openai_set_credential": return status = withKey;
      case "ai_openai_remove_credential":
        removalAttempts += 1;
        if (removalAttempts === 1) throw "cancelled";
        if (removalAttempts === 2) return status = { ...configured, reason: "openai_keychain_cleanup_pending" };
        return status = off;
      case "ai_openai_check": return status = openAIConnected;
      case "ai_openai_select_model": return status = openAISelected;
      case "ai_openai_generate": return {
        ...openAIGenerated,
        usage: { prompt_token_count: 13, candidates_token_count: 21, thoughts_token_count: 0 },
      };
      default: throw new Error("Unexpected fixture command");
    }
  });

  openOpenAI();
  const pane = within(await screen.findByRole("region", { name: "OpenAI settings" }));
  expect(pane.getByText("OpenAI is off.")).toBeVisible();
  expect(pane.getByRole("button", { name: "Add API key" })).toBeDisabled();
  expect(pane.getByRole("button", { name: "Check connection" })).toBeDisabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"], ["ai_openai_status"]]);

  const enabled = pane.getByRole("checkbox", { name: "Enable OpenAI" });
  fireEvent.click(enabled);
  expect(await pane.findByText("OpenAI is configured.")).toBeVisible();
  fireEvent.click(pane.getByRole("button", { name: "Add API key" }));
  const replace = await pane.findByRole("button", { name: "Replace API key" });
  await act(async () => { fireEvent.click(replace); });
  fireEvent.click(pane.getByRole("button", { name: "Check connection" }));
  const picker = await pane.findByRole("combobox", { name: "OpenAI model" });
  expect(picker).toHaveValue("");
  fireEvent.change(picker, { target: { value: openAIModel.name } });
  const compose = await pane.findByRole("button", { name: "Compose and review" });
  expect(pane.queryByRole("textbox")).not.toBeInTheDocument();
  fireEvent.click(compose);
  const result = await pane.findByRole("region", { name: "Generated text" });
  expect(result).toHaveTextContent(openAIGenerated.text);
  expect(result).toHaveTextContent("OpenAI reported 13 input tokens, 21 output tokens, 0 reasoning tokens.");
  expect(within(result).queryByRole("img")).not.toBeInTheDocument();

  fireEvent.click(pane.getByRole("button", { name: "Remove API key" }));
  expect(await pane.findByText("The OpenAI action was cancelled.")).toBeVisible();
  expect(pane.getByText("Your OpenAI API key is stored.")).toBeVisible();
  fireEvent.click(pane.getByRole("button", { name: "Remove API key" }));
  expect(await pane.findByText("Keychain cleanup is pending for an inactive OpenAI key.")).toBeVisible();
  fireEvent.click(enabled);
  expect(await pane.findByText("OpenAI is off.")).toBeVisible();
  fireEvent.click(pane.getByRole("button", { name: "Finish key removal" }));
  expect(await pane.findByRole("button", { name: "Remove API key" })).toBeDisabled();
  expect(pane.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
  expect(vi.mocked(invoke).mock.calls.filter(([command]) => command !== "ai_openai_status")).toEqual([
    ["ai_ollama_status"], ["ai_openai_configure", { enabled: true }],
    ["ai_openai_set_credential"], ["ai_openai_set_credential"], ["ai_openai_check"],
    ["ai_openai_select_model", { model: openAIModel.name }], ["ai_openai_generate"],
    ["ai_openai_remove_credential"], ["ai_openai_remove_credential"],
    ["ai_openai_configure", { enabled: false }], ["ai_openai_remove_credential"],
  ]);
});

it.each(["cancel", "switch provider"])("drops late OpenAI generation after %s", async (action) => {
  let status = openAISelected;
  let resolveGeneration!: (value: typeof openAIGenerated) => void;
  const generation = new Promise<typeof openAIGenerated>((resolve) => { resolveGeneration = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return ollamaOff;
      case "ai_gemini_status": return off;
      case "ai_openai_status": return status;
      case "ai_openai_generate":
        status = { ...openAISelected, phase: "generating", request_id: "openai-request-42" };
        return generation;
      case "ai_openai_cancel": status = openAISelected; return;
      default: throw new Error("Unexpected fixture command");
    }
  });

  openOpenAI();
  fireEvent.click(await screen.findByRole("button", { name: "Compose and review" }));
  if (action === "cancel") {
    fireEvent.click(await screen.findByRole("button", { name: "Cancel generation" }));
    expect(await screen.findByText("OpenAI generation was cancelled.")).toBeVisible();
    expect(invoke).toHaveBeenCalledWith("ai_openai_cancel", { requestId: "openai-request-42" });
  } else {
    fireEvent.click(screen.getByRole("button", { name: "Gemini" }));
    expect(await screen.findByText("Gemini is off.")).toBeVisible();
  }

  vi.mocked(invoke).mockClear();
  await act(async () => resolveGeneration(openAIGenerated));
  expect(invoke).not.toHaveBeenCalled();
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
});

it("shows safe OpenAI labels for native errors and unrecognized status reasons", async () => {
  const privateError = "Private native transport details with a credential";
  const status: ExternalAIStatus = { ...withKey, phase: "unavailable", reason: privateError };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_openai_status") return status;
    throw privateError;
  });

  openOpenAI();
  expect(await screen.findByRole("alert")).toHaveTextContent("The OpenAI operation did not complete.");
  fireEvent.click(screen.getByRole("button", { name: "Check connection" }));
  expect(await screen.findByText("The OpenAI connection could not be checked.")).toBeVisible();
  expect(screen.queryByText(privateError)).not.toBeInTheDocument();
});

it("uses the Claude command family and identifies uncached usage", async () => {
  const claudeModel = { ...model, name: "claude-haiku-5-5" };
  const claudeStatus: ExternalAIStatus = {
    ...selected, models: [claudeModel], selected_model: claudeModel.name,
  };
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return ollamaOff;
      case "ai_anthropic_status": return claudeStatus;
      case "ai_anthropic_generate": return {
        ...generated, model: claudeModel.name, usage: { prompt_token_count: 13, candidates_token_count: 21 },
      };
      default: throw new Error("Unexpected fixture command");
    }
  });
  render(<AISettingsPanel />);
  fireEvent.click(screen.getByRole("button", { name: "Claude" }));
  const pane = within(await screen.findByRole("region", { name: "Claude settings" }));
  fireEvent.click(await pane.findByRole("button", { name: "Compose and review" }));
  const result = within(await pane.findByRole("region", { name: "Generated text" }));
  expect(result.getByText(/13 uncached input/)).toBeVisible();
  expect(result.queryByText(/total/)).not.toBeInTheDocument();
  const calls = vi.mocked(invoke).mock.calls;
  expect(calls.every((call) => call.length === 1)).toBe(true);
  expect([...new Set(calls.map(([command]) => command))]).toEqual([
    "ai_ollama_status", "ai_anthropic_status", "ai_anthropic_generate",
  ]);
  expect(calls.filter(([command]) => command === "ai_anthropic_generate")).toHaveLength(1);
});

it.each([
  ["groq", "Groq", "openai/gpt-oss-20b"],
  ["nvidia", "NVIDIA NIM", "nvidia/nemotron-3.5-lightning-30b-a3b"],
])("uses the fixed %s command family for approved text generation", async (id, label, modelId) => {
  const admitted = { ...model, name: modelId };
  const available: ExternalAIStatus = { ...selected, models: [admitted], selected_model: modelId };
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === `ai_${id}_status`) return available;
    if (command === `ai_${id}_generate`) return {
      ...generated, model: modelId, usage: { prompt_token_count: 13, candidates_token_count: 21 },
    };
    throw new Error("Unexpected fixture command");
  });
  render(<AISettingsPanel />);
  fireEvent.click(screen.getByRole("button", { name: label }));
  const pane = within(await screen.findByRole("region", { name: `${label} settings` }));
  expect(invoke).not.toHaveBeenCalledWith(`ai_${id}_generate`);
  fireEvent.click(await pane.findByRole("button", { name: "Compose and review" }));
  const result = within(await pane.findByRole("region", { name: "Generated text" }));
  expect(result.getByText(/13 input/)).toBeVisible();
  expect(vi.mocked(invoke).mock.calls.filter(([command]) => command.endsWith("_generate")))
    .toEqual([[`ai_${id}_generate`]]);
});

it("collects the custom endpoint through native configuration", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return ollamaOff;
    if (command === "ai_custom_status") return off;
    if (command === "ai_custom_configure") return { ...configured, endpoint: "https://api.example:8443/v1" };
    throw new Error("Unexpected fixture command");
  });
  render(<AISettingsPanel />);
  fireEvent.click(screen.getByRole("button", { name: "Custom compatible" }));
  fireEvent.click(await screen.findByRole("checkbox", { name: "Enable Custom compatible" }));
  expect(await screen.findByText("Endpoint https://api.example:8443/v1")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("ai_custom_configure", { enabled: true });
  expect(invoke).not.toHaveBeenCalledWith("ai_custom_check");
});
