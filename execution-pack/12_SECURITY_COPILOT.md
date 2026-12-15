# 12 | Contextual Security Copilot

**IDs:** C01–C05. **Depends on:** evidence contracts from 07 and 10 and provider contracts from 11. Baseline offers deterministic selected-evidence explanations and generic optional AI forms. Keep deterministic explanations usable without AI.

## Execute

- **C01 Context contract:** explicit selection of scoped assets, findings, graph paths, forecast output and Twin preview. Bind immutable evidence identifiers, snapshot/version, provenance, time and limitations. Reject stale/cross-workspace references. Use bounded minimized context; do not ingest arbitrary files or secrets into a prompt.
- **C02 Local reasoning:** expose deterministic explanations first, then optional local-model contextual assistance only within the qualified local boundary and resource budget. Distinguish direct observations, computed findings, model-generated suggestions and unknowns. Preserve honest fallback when no local runtime is available.
- **C03 Untrusted inputs:** defend against instructions embedded in telemetry, advisory text, imports and provider output. No tool execution, hidden network requests, arbitrary shell/filesystem access or privilege escalation. Validate referenced evidence and unsupported claims; do not invent findings or confidence.
- **C04 User experience:** implement contextual explain/compare/report-draft actions on actual evidence; show source links/IDs, freshness, caveats, local vs external mode, cancellation, safe failure and provider-independent result. Persist only permitted history with explicit policy and scope.
- **C05 External boundary:** existing BYOK is for reviewed generic defensive input/public CVE IDs. Keep sensitive evidence local. Do not expand to external customer context without an approved revised security contract, exact native disclosure review and consent. Test default-off, prompt injection, unsupported references, stale context, cancellation and scope isolation.

## Acceptance

- Deterministic evidence assistance is available without an AI key; contextual model results are traceable to selected real evidence and visibly labeled.
- Missing providers/evidence produce a truthful fallback, not fabricated output.
- No unauthorized data disclosure or model-controlled actions. External scope expansion remains explicitly gated.
- Native user-facing workflow and required verification levels recorded separately.

**Handoff:** 13_SAFE_REMEDIATION.md. Model-backed qualification may be blocked while local deterministic workflows and proposal validation continue.
