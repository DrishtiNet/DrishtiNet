# 11 | Complete and qualify existing AI providers

**IDs:** AI01–AI06. **Depends on:** 01 and 02 runtime boundary. All seven initial macOS integrations exist at baseline: Ollama, Gemini, OpenAI, Anthropic, Groq, NVIDIA NIM and public HTTPS custom compatible. Do not reimplement these from scratch. Inspect `byok_provider.rs`, `byok_commands.rs`, shared broker/HTTPS, native credential/profile/audit and AI Settings, and provider-specific official current contracts.

## Execute

- **AI01 Shared correctness:** verify default-off behavior, provider switching, credential revision/rotation/deletion, one-use exact-request approval, workspace/generation/session binding, rate limits, cancellation, TLS peer/hostname verification, destination restrictions, custom public HTTPS and secret exclusion. Preserve no renderer-readable keys; maintain separate OS credential scopes and private audit. Do not broaden external evidence sharing.
- **AI02 Model compatibility:** reconcile catalog pagination/truncation, model allowlists and capability checks against verified provider contracts. Expand supported models only with documented compatibility and bounded response validation. Unknown models remain unavailable; do not treat a listed model as proven usable. Preserve user-owned credentials.
- **AI03 Generation quality:** implement supported streaming and structured output incrementally with bounded frame/response limits, deadlines, cancellation and stale generation rejection. Validate final output; display partial text only when clearly labeled untrusted and not treated as an approved recommendation. Do not advertise a capability unsupported by an adapter. Improve non-secret settings persistence without auto-enabling network traffic.
- **AI04 Ollama:** reuse isolated owned runtime and exact digest selection. Inspect available authorized signed runtime/model; verify real local inference, runner containment, resource fit, cancellation and shutdown when possible. Numeric loopback alone does not establish offline operation. Never install or download model weights or loosen containment without approval.
- **AI05 Live BYOK qualification:** for each provider, separately authorized credentials and reviewed minimal generic request, signed/native credential behavior, actual response, cancellation, usage/error handling and no unauthorized traffic. Do not read or send secrets outside granted scope, issue paid calls without authorization, or fabricate a live pass. Preserve native approval before sending.
- **AI06 Product UX and tests:** unify provider display and actual capability states; test approval invalidation, malformed streaming, redirects/peer substitution, custom endpoint rejection, no traffic on open/restore, provider failure, credential interruption and local-core independence. Use owned synthetic transports for fixture verification.

## Acceptance

- Existing provider workflows preserved, applicable capability gaps resolved or recorded as unsupported with evidence; no fake health or unverified model support.
- Any live-qualified provider has exact native credential, transport, inference and failure evidence; fixtures are not live qualification.
- External input remains generic reviewed/redacted under the existing contract; no automatic customer evidence upload or silent cloud fallback.
- Core app works with every provider disabled. Missing real runtime/key/signing is a blocker for qualification only, not a reason to stop product development.

**Handoff:** 12_SECURITY_COPILOT.md. Do not spend all execution cycles on provider expansion; advance independent core intelligence when live qualification is blocked.
