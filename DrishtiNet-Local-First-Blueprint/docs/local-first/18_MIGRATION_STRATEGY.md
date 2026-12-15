# 18 / Incremental migration from existing DrishtiNet

## Principle

Do not start a new repo from scratch or convert all Python to Rust. Preserve existing React design and verified intelligence modules. Existing source baseline 0672e0c is not a mandate; inspect current working tree and any ongoing user changes. Keep old behavior under explicit developer profile while introducing desktop-release profile. Every destructive or contract-changing migration needs a tested backup/rollback path. Do not import actual customer data into tests.

| Stage | Existing paths | Intended change |
|---|---|---|
| A: baseline | `backend/test_all.py`, frontend tests, configs, README | Reproduce current checks; correct failure exits; inventory routes and dependency/licensing gaps |
| B: correctness | `core/deps.py`, `api/ingest.py`, `api/org.py`, `api/forecast.py`, `ml_engine/` | Fix auth/type/limit mismatch, unsafe demo/reset, benign risk, exact graph matches, no side-effect GET, bounded upload |
| C: local runtime | `app/main.py`, `config.py`, `db.py`, `db_init.py`, models | Explicit desktop profile before imports, migrations, local workspace bootstrap, egress denial, no default demo or external services |
| D: desktop bridge | `frontend/src/api/client.ts`, `auth.tsx`, `App.tsx`, `ProtectedApp.tsx` | Add typed desktop transport, native shell, workspace provider, remove release known credentials |
| E: native packaging | proposed `frontend/src-tauri/`, `packaging/`, `scripts/` | Sidecar supervisor and clean-machine runtime; preserve web dev command |
| F: collection/durability | `agent/`, `services/endpoint_telemetry.py`, `services/traffic/`, tracking routes | Consentful local collector, persistent queue/session and capability-aware UI |
| G: intelligence | `ml/`, `ml_engine/`, `risk_engine.py`, `attack_paths.py`, `impact.py`, intel services | Unified validated model, offline snapshots, versioned graph, read-only simulation |
| H: production release | all above | Hardening, native tests, backup/update/distribution, controlled pilots |

## Data migration

Inventory legacy SQLite schema and data semantics; no assumption every historical row conforms to current models. Baseline schema migration from known versions with Alembic or explicit version-controlled migration runner, not implicit `create_all` or opportunistic ALTER as sole upgrade strategy. Fresh schema and upgrade paths tested. Before changing existing data, inspect version, make consistent backup, validate free space, stage, migrate transactionally when possible, verify FK integrity and counts, record audit. Interrupted migration recovery preserves old copy. No blind stamping or dropping unknown columns.

Import legacy workspace only via explicit user file selection. Copy consistent backup into staging, never mutate source file; handle database encrypted/locked/unsupported errors. Map legacy org IDs to local workspace IDs; separate demo and observed evidence, resolve duplicate addresses and overlapping asset fields with explicit precedence; unknown remains unknown. Remove invalid known demo credentials from imported desktop identity, revoke old tokens, do not reuse old remote session. Report import summary and conflicts, require user approval before switch. Legacy PostgreSQL migration not initial release obligation; if requested, build explicit offline export/import format rather than require server for desktop.

## Compatibility and deletion

Keep legacy HTTP development transport until verified parity. Add route adapters before deleting old APIs. Keep legacy provider egress, Telegram, live URL probes and unsafe scanning disabled in the desktop release. Migrate optional generation through the separately qualified native broker. Preserve default offline behavior and keep legacy credentials and development grants outside the desktop trust boundary. Remove unused runtime dependencies after proof. Retain public code history and respect contributor rights. Reconcile root/nested agent instructions; do not overwrite README or discard prior docs without permission. Record each decision, alternatives, migration/rollback and observed behavior. [Provider architecture](../../../docs/AI_PROVIDER_ARCHITECTURE.md)

## Acceptance

Existing tests baseline recorded, user changes preserved, old dev workflow either still works or documented accepted change. Fresh desktop workspace and fixture import pass; upgrades from supported legacy DB snapshots preserve asset/finding/path counts and semantics, no source mutation. Simulate interrupted migration, wrong schema, duplicate IDs, failed readiness and rollback. Release artifact contains only local runtime paths. Migration complete only when actual install and offline workflows pass, not when new directories exist.
