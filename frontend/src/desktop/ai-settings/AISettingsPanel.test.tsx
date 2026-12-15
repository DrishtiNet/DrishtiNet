/**
 * [INPUT]: Uses AISettingsPanel, test-local UI preferences, Testing Library, and synthetic Ollama IPC responses.
 * [OUTPUT]: Checks preference restoration, explicit native actions, exact model identity, progress, cancellation, safe errors, and stale results.
 * [POS]: Exercises the desktop settings workflow without a workspace or an Ollama runtime.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
import { invoke } from "@tauri-apps/api/core";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AISettingsPanel } from "./AISettingsPanel";
import type { OllamaGeneration, OllamaStatus } from "./aiSettingsClient";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => {
  vi.mocked(invoke).mockReset();
  localStorage.clear();
});

const providerPaneKey = "drishtinet.desktop.aiSettings.pane";
const ollamaEndpointKey = "drishtinet.desktop.aiSettings.ollamaEndpoint";

const off: OllamaStatus = {
  enabled: false,
  host: "127.0.0.1",
  port: 11434,
  phase: "off",
  models: [],
  selected_model: null,
  request_id: null,
  received_bytes: 0,
  reason: null,
};

const model = { name: "fixture:latest", digest: "a".repeat(64), size_bytes: 512 };
const secondModel = { name: "fixture:other", digest: "b".repeat(64), size_bytes: 1024 };
const configured: OllamaStatus = { ...off, enabled: true, host: "::1", port: 11435, phase: "configured" };
const connected: OllamaStatus = { ...configured, phase: "connected", models: [model, secondModel] };
const selected: OllamaStatus = { ...connected, selected_model: { name: model.name, digest: model.digest } };
const generated: OllamaGeneration = {
  text: "<img src=x onerror=alert(1)>",
  model: model.name,
  digest: model.digest,
};

it("starts off and uses only explicit actions to save, connect, select and generate", async () => {
  let status = off;
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return status;
      case "ai_ollama_configure":
        status = configured;
        return status;
      case "ai_ollama_check":
        status = connected;
        return status;
      case "ai_ollama_select_model":
        status = selected;
        return status;
      case "ai_ollama_generate": return generated;
      default: throw new Error("Unexpected fixture command");
    }
  });
  render(<AISettingsPanel />);

  expect(await screen.findByText("Local Ollama is off.")).toBeVisible();
  expect(screen.getByRole("button", { name: "Local Ollama" })).toHaveAttribute("aria-pressed", "true");
  const enabled = screen.getByRole("checkbox", { name: "Enable local Ollama" });
  const check = screen.getByRole("button", { name: "Check connection" });
  expect(enabled).not.toBeChecked();
  expect(check).toBeDisabled();
  fireEvent.click(enabled);
  fireEvent.change(screen.getByRole("textbox", { name: "Host" }), { target: { value: "::1" } });
  fireEvent.change(screen.getByRole("textbox", { name: "Port" }), { target: { value: "11435" } });
  expect(check).toBeDisabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"]]);

  fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
  expect(await screen.findByText("Local Ollama is configured for this launch.")).toBeVisible();
  expect(vi.mocked(invoke).mock.calls).toEqual([
    ["ai_ollama_status"],
    ["ai_ollama_configure", { enabled: true, host: "::1", port: 11435 }],
  ]);
  expect(JSON.parse(localStorage.getItem(ollamaEndpointKey) ?? "null")).toEqual({ host: "::1", port: 11435 });
  expect(check).toBeEnabled();
  fireEvent.click(check);
  const picker = await screen.findByRole("combobox", { name: "Installed model" });
  expect(invoke).toHaveBeenCalledWith("ai_ollama_check");
  expect(picker).toHaveValue("");

  const option = within(picker).getByRole("option", { name: model.name }) as HTMLOptionElement;
  fireEvent.change(picker, { target: { value: option.value } });
  const prompt = await screen.findByRole("textbox", { name: "Prompt" });
  expect(invoke).toHaveBeenCalledWith("ai_ollama_select_model", { name: model.name, digest: model.digest });
  fireEvent.change(prompt, { target: { value: "A local prompt" } });
  expect(invoke).not.toHaveBeenCalledWith("ai_ollama_generate", expect.anything());
  fireEvent.click(screen.getByRole("button", { name: "Generate text" }));

  const result = await screen.findByRole("region", { name: "Generated text" });
  expect(result).toHaveTextContent(generated.text);
  expect(within(result).queryByRole("img")).not.toBeInTheDocument();
  expect(invoke).toHaveBeenCalledWith("ai_ollama_generate", { prompt: "A local prompt" });

  fireEvent.change(screen.getByRole("textbox", { name: "Port" }), { target: { value: "11436" } });
  expect(result).not.toBeInTheDocument();
});

it("remembers a successfully saved loopback endpoint as an off-state form default", async () => {
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return off;
    if (command === "ai_ollama_configure") return { ...off, host: "::1", port: 11436 };
    throw new Error("Unexpected fixture command");
  });
  const first = render(<AISettingsPanel />);
  fireEvent.change(await screen.findByRole("textbox", { name: "Host" }), { target: { value: "::1" } });
  fireEvent.change(screen.getByRole("textbox", { name: "Port" }), { target: { value: "11436" } });
  expect(localStorage.getItem(ollamaEndpointKey)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
  await waitFor(() => expect(localStorage.getItem(ollamaEndpointKey)).toBe('{"host":"::1","port":11436}'));
  first.unmount();
  vi.mocked(invoke).mockClear();

  render(<AISettingsPanel />);
  expect(await screen.findByRole("textbox", { name: "Host" })).toHaveValue("::1");
  expect(screen.getByRole("textbox", { name: "Port" })).toHaveValue("11436");
  expect(screen.getByRole("checkbox", { name: "Enable local Ollama" })).not.toBeChecked();
  expect(screen.getByRole("button", { name: "Check connection" })).toBeDisabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"]]);
});

it("uses the current native endpoint instead of a saved preference while Ollama is enabled", async () => {
  localStorage.setItem(ollamaEndpointKey, '{"host":"127.0.0.1","port":65535}');
  vi.mocked(invoke).mockResolvedValue(configured);
  render(<AISettingsPanel />);
  expect(await screen.findByRole("textbox", { name: "Host" })).toHaveValue(configured.host);
  expect(screen.getByRole("textbox", { name: "Port" })).toHaveValue(String(configured.port));
  expect(screen.getByRole("checkbox", { name: "Enable local Ollama" })).toBeChecked();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"]]);
});

it.each([
  "{",
  '{"host":"example.invalid","port":11436}',
  '{"host":"::1","port":65536}',
  '{"host":"::1","port":11436,"enabled":true}',
])("ignores an invalid saved endpoint %s and an inherited pane name", async (savedEndpoint) => {
  localStorage.setItem(providerPaneKey, "constructor");
  localStorage.setItem(ollamaEndpointKey, savedEndpoint);
  vi.mocked(invoke).mockResolvedValue(off);
  render(<AISettingsPanel />);
  expect(await screen.findByRole("textbox", { name: "Host" })).toHaveValue(off.host);
  expect(screen.getByRole("textbox", { name: "Port" })).toHaveValue(String(off.port));
  expect(screen.getByRole("checkbox", { name: "Enable local Ollama" })).not.toBeChecked();
  expect(screen.getByRole("button", { name: "Save settings" })).toBeDisabled();
  expect(vi.mocked(invoke).mock.calls).toEqual([["ai_ollama_status"]]);
});

it("does not replace a saved endpoint after native configuration is rejected", async () => {
  const saved = '{"host":"::1","port":11436}';
  localStorage.setItem(ollamaEndpointKey, saved);
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return off;
    throw "invalid_endpoint";
  });
  render(<AISettingsPanel />);
  fireEvent.change(await screen.findByRole("textbox", { name: "Host" }), { target: { value: "example.invalid" } });
  fireEvent.click(screen.getByRole("button", { name: "Save settings" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Use 127.0.0.1 or ::1");
  expect(localStorage.getItem(ollamaEndpointKey)).toBe(saved);
});

it("reads progress and cancels the exact native request while discarding a late result", async () => {
  let status = selected;
  let resolveGeneration!: (value: OllamaGeneration) => void;
  const result = new Promise<OllamaGeneration>((resolve) => { resolveGeneration = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    switch (command) {
      case "ai_ollama_status": return status;
      case "ai_ollama_generate":
        status = { ...selected, phase: "generating", request_id: "native-request-42", received_bytes: 128 };
        return result;
      case "ai_ollama_cancel":
        status = selected;
        return;
      default: throw new Error("Unexpected fixture command");
    }
  });

  render(<AISettingsPanel />);
  fireEvent.change(await screen.findByRole("textbox", { name: "Prompt" }), { target: { value: "A local prompt" } });
  fireEvent.click(screen.getByRole("button", { name: "Generate text" }));
  expect(await screen.findByText(/128 bytes received/)).toBeVisible();
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Cancel generation" }));
  expect(await screen.findByText("Generation was cancelled.")).toBeVisible();
  expect(invoke).toHaveBeenCalledWith("ai_ollama_cancel", { requestId: "native-request-42" });

  await act(async () => resolveGeneration(generated));
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
});

it.each([
  ["invalid_endpoint", "Use 127.0.0.1 or ::1 and a port from 1 to 65535."],
  ["endpoint_occupied", "Another service is using this port. Choose a free port and save it."],
  ["runtime_unavailable", "The installed Ollama runtime is unavailable."],
  ["model_changed", "The selected model changed. Check the connection and select it again."],
  ["cancelled", "The Ollama operation was cancelled."],
  ["transport_unavailable", "The local Ollama connection failed. Check the connection and try again."],
  ["Untrusted native text <img src=x>", "The local Ollama operation did not complete."],
])("shows a safe label for unavailable reason %s", async (reason, label) => {
  vi.mocked(invoke).mockResolvedValue({ ...configured, phase: "unavailable", reason });
  render(<AISettingsPanel />);
  expect(await screen.findByRole("alert")).toHaveTextContent(label);
  expect(screen.queryByRole("button", { name: "Generate text" })).not.toBeInTheDocument();
});

it("keeps raw native errors out of the panel", async () => {
  const error = "Native transport error with private details";
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return configured;
    throw error;
  });

  render(<AISettingsPanel />);
  expect(await screen.findByText("Local Ollama is configured for this launch.")).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Check connection" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The local Ollama connection could not be checked.");
  expect(screen.queryByText(error)).not.toBeInTheDocument();
});

it("discards a generation result when native status reports another model", async () => {
  let status = selected;
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return status;
    if (command === "ai_ollama_generate") {
      status = { ...selected, selected_model: { name: secondModel.name, digest: secondModel.digest } };
      return generated;
    }
    throw new Error("Unexpected fixture command");
  });

  render(<AISettingsPanel />);
  fireEvent.change(await screen.findByRole("textbox", { name: "Prompt" }), { target: { value: "A local prompt" } });
  fireEvent.click(screen.getByRole("button", { name: "Generate text" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The Ollama settings or selected model changed.");
  expect(screen.queryByRole("region", { name: "Generated text" })).not.toBeInTheDocument();
});

it("stops status reads when a pending generation settles after unmount", async () => {
  let resolveGeneration!: (value: OllamaGeneration) => void;
  const result = new Promise<OllamaGeneration>((resolve) => { resolveGeneration = resolve; });
  vi.mocked(invoke).mockImplementation(async (command) => {
    if (command === "ai_ollama_status") return selected;
    if (command === "ai_ollama_generate") return result;
    throw new Error("Unexpected fixture command");
  });

  const { unmount } = render(<AISettingsPanel />);
  fireEvent.change(await screen.findByRole("textbox", { name: "Prompt" }), { target: { value: "A local prompt" } });
  fireEvent.click(screen.getByRole("button", { name: "Generate text" }));
  unmount();
  vi.mocked(invoke).mockClear();
  await act(async () => resolveGeneration(generated));
  expect(invoke).not.toHaveBeenCalled();
});
