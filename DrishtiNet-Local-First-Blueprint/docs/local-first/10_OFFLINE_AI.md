# 10 / Offline AI and intelligence supply chain

## Two separate capabilities

Bundled predictive ML supplies core local inference. Graph, detection, inventory, import and reports run independently of generation. Generation starts disabled and deterministic summaries remain available. Optional local generation uses an explicitly selected installed Ollama model under verified daemon containment. Qualify the exact runtime, model, hardware, license, and cancellation behavior before enablement. Model acquisition uses separate approval and requires separate qualification. [Predictive ML](09_ML_ENGINE.md) · [Local provider](../../../docs/OLLAMA_INTEGRATION.md)

The local assistant receives bounded, typed evidence with request-local references. The broker and engine validate each reference and result before display. Apply time, size and concurrency limits, and keep cancellation and provider memory independent of core readiness. Give the provider no tools, workspace access or action authority. Evidence-scoped remediation stays local and can lead only to a deterministic preview and manual review. A separately release-gated external BYOK mode accepts only native-entered, redacted generic task input after the user approves the exact destination and request. [Provider architecture](../../../docs/AI_PROVIDER_ARCHITECTURE.md) · [BYOK policy](../../../docs/BYOK_SECURITY.md) · [Remediation proposals](../../../docs/AI_REMEDIATION_ENGINE.md)

## Offline vulnerability intelligence

Preserve NVD/OSV/CISA KEV normalizers and correlators, adapt their inputs to local versioned snapshots. Package a licensed minimal snapshot or allow manual trusted signed pack import. Record source, retrieval date, schema, publication date, checksum, license, coverage and freshness. Validate pack size, signature, normalized version/range semantics, duplicate entries and path safety. Import to staging, build indexes, test consistency, atomically activate, retain previous valid version. Do not silently replace current data on failed import. Never fabricate version match when software version absent. CVSS and known-exploited indicators have different meanings; label them accurately.

Offline URL analysis can use local syntax, heuristics and approved snapshots with explicit limitations. Keep live checks and external reputation, Telegram and legacy provider integrations outside the default desktop release. The native broker never substitutes an external provider for a local result.

## Artifact workflow

Publisher builds signed manifest and immutable pack on development/release machines, not customer devices. Include pack ID, semver, minimum app/schema version, target compatibility, hashes, sizes, license notices and provenance. User selects local artifact through native dialog. Verify against pinned trusted public key and enforce anti-rollback policy (authorized rollback only to verified compatible artifact). Never execute scripts or load arbitrary pickle. No auto-install of remote DuckDB/Python packages. Optional online acquisition downloads only static artifact data from allowlisted publisher sources after user approval; no customer network evidence in requests. Manual offline import is always viable.

## Acceptance

Disconnect networking and run inventory, forecast and report workflows with providers disabled or unavailable. Test stale or missing snapshots, unknown software versions, rejected pack imports, interrupted import, rollback and offline URL states. Qualify local generation separately under observed daemon off-host denial, including startup. Use synthetic evidence and adapters to confirm bounded validation, cancellation and the absence of tool or action authority. Document local model fit and limitations before offering opt-in. [Release tests](19_TESTING_RELEASE_GATES.md)
