# 19 / Test strategy and release gates

Do not claim verification before tests run. Use deterministic synthetic fixtures, licensed benchmark samples and isolated explicitly owned labs. No real external probing or third-party networks for QA. Each ticket records source commit, target OS, dependency versions, exact commands, actual outputs, known gaps and artifacts. Failing cases must fail CI; fix `backend/test_all.py` exit behavior, not assert less. Existing test runner may depend on a live dev server; use dedicated integration fixture setup and add pytest-style isolated tests where appropriate.

| Suite | Required scenarios |
|---|---|
| Python unit | Risk/impact math, graph path bounds, exact asset match, benign probability, no-data/OOD, label/schema, retention, policy checks |
| Python integration | Fresh and upgraded DB, authenticated local API, ownership isolation, malformed/oversize streaming, no side-effect GET, jobs/dedup/cancel, model missing |
| Rust unit | Lifecycle state machine, handshake generation, fixed command mapping, path grants, policy, cancellation, bounded queues |
| Frontend | Existing tests, typecheck, build, desktop/dev transport parity, empty/stale/unsupported UI, workspace switch, progress and accessibility |
| IPC contract | Golden TS/Rust/Python schema, version mismatch, unknown operation, forged payload, wrong scope, stale generation, pagination |
| Native E2E | Install/launch without dev tools, offline create workspace/import/capture, actual graph and report, backup/restore, quit, no orphan |
| Security negative | Unauthorized local HTTP, remote origin/CORS, injection, traversal/symlink, secrets/logs, signed pack tamper, malicious model/file, forbidden egress |
| Reliability | Crash before/after ACK, restart, disk full, migration failure, queue overflow, permission revoke, sleep/resume, interrupted update |
| ML evaluation | Dataset rights/provenance, leakage prevention, calibrated thresholds, baseline/ablation, actual served artifact metrics, GNN/temporal distinction |
| Performance | Fixture A/B/C, p95 latency and memory/CPU/disk, overload and responsiveness, real supported hardware |

## Offline proof

Run clean-machine release in disconnected/blocked Internet environment. Launch, create workspace, import fixture, capture only authorized local traffic where applicable, inspect assets, graph, forecast, export, backup and quit. Observe process tree/listening sockets and outbound network activity for connected-but-offline-policy run as well; mock tests alone cannot prove no egress. No remote DNS, telemetry, fonts, model download, external provider or auto-update call. Assert loopback binds only and broker auth; optional LAN listener absent by default. Explicitly test no Internet with stale/missing intelligence. Preserve redacted evidence and scope of observation; do not claim absolute zero leakage from tests alone.

## Release gates

Qualify optional generation separately from core offline proof. Use disabled and unavailable providers during core checks. For local Ollama, require observed daemon containment, an installed model, measured resource fit, cancellation and validated output. For BYOK, qualify the exact advertised adapter, model, target and secret store. Use synthetic transport fixtures for denial, approval, egress, cancellation and credential redaction. Packaged evidence binds each enabled feature to the signed candidate. [Provider acceptance](../../../docs/AI_PROVIDER_ARCHITECTURE.md#acceptance) · [Local action criteria](../../../docs/SAFE_ACTION_EXECUTION.md#fixture-criteria)

| Gate | Blocking conditions |
|---|---|
| G0 baseline | Current source and findings rechecked, test commands recorded; failures documented, no false claims |
| G1 correctness/security | P0 bugs resolved or affected feature disabled; no benign remediation, wrong-scope match, unauth local API or demo credentials |
| G2 desktop | Native shell and packaged engine work on clean primary target, no required developer tools, lifecycle/handshake/IPC tests pass |
| G3 data/monitoring | Consent and revocation, durable ingest, local storage/retention, honest coverage and restart proof |
| G4 intelligence | Actual served artifact validated; claims limited to evidence; unavailable/experimental features clearly marked; offline intel provenance |
| G5 distribution | License/IP review, signed installer and manifest, SBOM, migration/restore/update/uninstall verified, supported opening of the verified recovered workspace and matching spool on a compatible bundle, and zero unresolved high or critical issues |
| G6 private beta | Gates G1-G5 for actual advertised features, measured capacity, pilot agreement and support/recovery instructions |

Fail a gate if required evidence missing; label `blocked` for missing SDK, hardware, signing identity or model rights. Do not skip because a dashboard renders. Test matrix per OS and actual released artifact hash. Maintain known issue/risk register with owner and severity; unverified advanced features must be disabled or explicitly experimental (not a bypass for safety/security). Public commercial launch requires separate founder approval and legal/security review, not an automatic consequence of Codex changes.
