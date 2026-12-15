# 00 / Repository audit and local-first migration baseline

**Snapshot:** `0672e0c308d796a67c8dd9543e880a3fd306d906` on `main`, commit dated 2026-11-26. [Pinned tree](https://github.com/soumyachk101/DrishtiNet/tree/0672e0c308d796a67c8dd9543e880a3fd306d906). Findings are static observations, not confirmed runtime exploits or test failures. All links below refer to this inspected snapshot. Recheck before remediation.

## Preserve and evolve

| Area | Existing implementation | Migration intent |
|---|---|---|
| Console | `frontend/src/ProtectedApp.tsx`, feature routes, typed `api/client.ts`, ReactFlow, live and forecast pages | Preserve routes and design language; split oversized components and add trustworthy states |
| API | `backend/app/main.py` registers 18 routers; SQLAlchemy, Pydantic | Packaged local engine, private authenticated loopback and versioned IPC |
| Identity | `app/models/org.py`, `app/core/deps.py`, `app/api/auth.py` | Keep existing organization IDs as local workspace identifiers; replace mandatory analyst login with local OS session trust and native broker |
| Inventory | `app/models/asset.py`, `app/services/ingest.py`, `app/services/vuln_intel/` | Workspace-scoped identities and evidence-backed inventory |
| Endpoint | `agent/drishti_watch.py`, `app/models/endpoint.py`, `app/services/endpoint_telemetry.py` | Visible local collector first; optional paired LAN helper only after security gate |
| Live tracking | `app/services/traffic/`, `app/api/tracking.py` | Persist durable state to local store; bounded worker threads/tasks |
| Graph | `risk_engine.py`, `attack_paths.py`, `engine_loader.py`, `impact.py` in `app/services/` | Keep bounded Yen enumeration; introduce graph versions and simulation |
| ML | `backend/ml/` training, inference and artifacts; `backend/ml_engine/` rollout API model | Unify contracts and validate actual served model |
| Infra | `docker-compose.yml`, backend/frontend Dockerfiles, local SQLite and PostgreSQL configuration | Keep developer-only compose if useful; release runs with local SQLite and bundled engine, no containers |

## Findings register

| ID | Severity | Static evidence | Required resolution |
|---|---|---|---|
| F01 | P0 | [`app/api/ingest.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/api/ingest.py) annotates an `Agent` dependency but uses `rate_limit_ingest` which returns an `Organization` via user auth in [`core/deps.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/core/deps.py). The body-limit helper has a middleware-shaped signature but is used as a route dependency. | Prove behavior in tests; use verified machine identity, workspace scope and a real bounded streaming request-body mechanism. |
| F02 | P0 | [`api/org.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/api/org.py) uses `get_current_org` for reset, load-sample and agent-token rotation without visible explicit role checks. `load_sample_network` resets existing inventory. | Admin-only destructive operations with explicit confirmation and audit; sample data in a separate sandbox. Audit all routes. |
| F03 | P0 | [`agent/drishti_watch.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/agent/drishti_watch.py) uses analyst login and may continue without a token; hostname-derived identity and macOS shell/AppleScript collection. [`LoginPage.tsx`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/frontend/src/features/auth/LoginPage.tsx) embeds demo login. | Remove production demo login and fail closed; per-install device identity; explicit consent; no browser/app surveillance by default. |
| F04 | P0 | [`ml_engine/engine.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/ml_engine/engine.py) sends no graph tensors to [`ensemble.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/ml_engine/models/ensemble.py); GNN branch becomes zero. Top predicted-class confidence is used as risk, even for NORMAL. | Calibrated threat probability and explicit modality coverage; no benign-triggered mitigation. Validate GNN behavior with graph perturbation tests. |
| F05 | P0 | [`api/forecast.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/api/forecast.py) uses substring host matching, falls back to unrelated assets/paths, sums path impacts and generates recommendations from confidence. Benchmark GET routes persist jobs and may create remediation records. Unknown benchmark falls back to benign. | Exact scoped matching; no invented match; deduplicated exposure; explicit POST for side effects, read-only GET. Unknown scenario error. |
| F06 | P0 | Same forecast route reads the entire file into memory and writes temporary capture files without visible cleanup. | Bounded streaming, validation, isolation, timeouts and deletion in all outcomes; protect uploaded captures as sensitive. |
| F07 | P0 | [`docker-compose.yml`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/docker-compose.yml) exposes DB/Redis, uses development defaults and does not set `VITE_API_PROXY` to `api:8000`. [`vite.config.ts`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/frontend/vite.config.ts) defaults to loopback, which is container-local. | Keep Docker only as an optional legacy development tool; no release DB/cache ports, no remote API base, no development defaults. Verify native installer launch and remove network services from the release profile. [`config.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/config.py) already has some production guards; retain them. |
| F08 | P1 | [`endpoint_telemetry.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/services/endpoint_telemetry.py) keeps telemetry/findings in process dictionaries; [`session_manager.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/services/traffic/session_manager.py) has process-local active sessions. | Persist authoritative data in SQLite with bounded caches; test restart and single-owner concurrency. Audit `db.get(NetworkDevice, ...)` fallback for workspace scope. |
| F09 | P1 | [`shap_explainer.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/ml_engine/explainability/shap_explainer.py) computes mean absolute gradients, not Deep SHAP; primary step only. | Rename accurately; validate attribution stability; return unavailable on failure rather than zero importance. |
| F10 | P1 | `backend/ml/artifacts/training_metadata.json` (27-feature classification), `forecaster_metadata.json` (3-step) and active `ml_engine` (32-state 5-step) are distinct contracts. README metrics are not substantiated by the reviewed active-model artifacts. | Versioned preprocessing, evaluation, provenance and serving contracts; no unsupported claims. |
| F11 | P1 | [`app/main.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/app/main.py) uses `create_all` and catches bootstrap exceptions; `db_init.py` contains column reconciliation helpers. No Alembic migration directory was visible in the tree. Health checks DB reachability only. | Version-controlled migrations; fail readiness on schema mismatch; separate liveness and dependency readiness. |
| F12 | P1 | [`backend/test_all.py`](https://github.com/soumyachk101/DrishtiNet/blob/0672e0c308d796a67c8dd9543e880a3fd306d906/backend/test_all.py) reports endpoint outcomes but does not exit nonzero for individual failed checks. No GitHub Actions workflow in inspected tree. | Assert failures, isolated tests, clean CI pipeline and release evidence. |
| F13 | P1 | `app/services/ai/client.py`, external URL/CVE sources, Telegram and related configuration allow network egress. | Central local egress policy; external providers excluded from release path; optional explicit signed intelligence/artifact operations only. |
| F14 | P1 | Asset model has overlapping `dollar_value`/`business_value`, `internet_facing`/`is_internet_exposed`, and `kind`/`asset_type` fields. | Audit all consumers, canonicalize with additive migration and verify parity; no silent loss. |
| F15 | P2 | `LiveWatchPage.tsx` is ~102 KB and `LiveTrafficPanel.tsx` ~58 KB. | Preserve behavior while splitting data hooks, rendering components and tests. |

## Initial verification matrix (do not mark passing until run)

- Reproduce legacy dev startup; then fresh native install, offline onboarding, local broker authentication, readiness, and renderer-to-engine IPC.
- Verify local producer authentication, invalid/revoked identity rejection and workspace isolation; verify legacy machine ingest only if retained for developer use.
- Benign, malicious, empty, malformed and oversized forecast input; unknown scenarios; correct no-match behavior.
- Sidecar restart, tracking continuity, durable ingestion and graph recompute determinism.
- Existing frontend unit tests, type check and production build. Correct backend test runner exit status. Record commands, actual output, dependency versions and OS.

Do not copy published demo credentials into new documents, fixtures or production images. Rotate any actual deployed credentials affected by prior public commits. Audit model and dataset redistribution rights and contributor/IP ownership before external pilots.

## Additional local-first checks (proposed, not yet observed in a native build)

| ID | Risk | Required proof |
|---|---|---|
| LF01 | Release inherits Vite dev URLs, public API bind or permissive CORS | No packaged renderer connection to network origins; loopback only; denied unauthenticated local requests |
| LF02 | OS-specific collector calls are advertised on unsupported platforms | Capability probe and visible degraded mode; no fake device traffic |
| LF03 | Development startup triggers automatic Telegram or external intel activity | Packet/connection evidence that clean install, idle, capture and offline inference cause no vendor egress |
| LF04 | Native runtime owns data inconsistently on upgrade | Single-writer lock, versioned backup/migration, interrupted upgrade recovery |
| LF05 | Native distribution bundles unverifiable model or Python binaries | Pinned manifest, per-target artifact checks, license inventory, clean-machine execution |
| LF06 | Sidecar or elevated helper survives exit unexpectedly | Lifecycle/permission tests; user opt-in for any persistent helper, no orphan or silent autostart |

Treat LF findings as required investigation, not as existing bugs. Recheck actual main commit, current routes, dependencies and test outcomes before marking any finding closed. Record source paths and reproductions in the status tracker.
