# frontend/src/desktop/ai-settings/

> L2 | Parent: [Desktop module](../AGENTS.md)

`AISettingsPanel.tsx` groups on-device and external providers in one directory. It restores the last pane and saved numeric loopback defaults before the user chooses an action. Native status controls enablement and overrides defaults while active. The user approves the isolated Ollama connection, selects an exact installed model, and generates or cancels text.

`aiSettingsClient.ts` defines the six fixed Ollama IPC commands and their response contracts. Native code owns configuration, authorization, provider requests and cancellation.

`AISettingsPanel.test.tsx` verifies bounded endpoint preferences, default-off configuration, native precedence, connection, model identity, generation, progress, cancellation and safe error labels with synthetic IPC.

`GeminiSettings.tsx` shares the hosted and custom-compatible pane. The pane separates the native connection, credential and advisory request sections. Native dialogs collect keys and defensive topics or public CVE IDs. Generation remains cancellable.

`geminiSettingsClient.ts` maps each provider to eight fixed IPC calls and validates status, plain-text results and optional provider token counts.

`GeminiSettings.test.tsx` exercises status-only pane restoration, the provider controls, fixed IPC and rejection of stale results with synthetic responses.

`provider-settings.css` uses desktop tokens for the provider directory, selected pane, native statuses and responsive connection controls.

[PROTOCOL]: Update this header on change, then check AGENTS.md
