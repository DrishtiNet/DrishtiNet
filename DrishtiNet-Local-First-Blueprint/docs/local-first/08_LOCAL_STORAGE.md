# 08 / Local persistence, encryption and retention

## Storage architecture

Use SQLite via existing SQLAlchemy models for authoritative operational state. Separate workspace DB files or a single explicitly scoped DB is a design decision; prefer one DB per workspace for initial single-user app, maintaining org IDs for compatibility. Registry stores random workspace ID and display name, not secret or raw evidence. Only sidecar owns DB writes; Rust and UI request typed operations. Serialize migrations and ensure foreign keys on every connection; WAL on local filesystem only, busy timeout, short transactions, bounded readers/checkpoint. Never place active DB in network or sync folder. Use SQLite backup API or validated consistent snapshot, not copy just main file while WAL active. Choose durability settings against power-loss tests and document acknowledged data guarantees.

Suggested schema additions (names provisional): `workspace_meta`, `schema_migrations`, `producer`, `device_identity`, `address_observation`, `capture_policy`, `telemetry_batch`, `flow_window`, `job`, `job_checkpoint`, `graph_snapshot`, `graph_edge_evidence`, `forecast_result`, `artifact_manifest`, `local_audit_event`, `retention_policy`. Existing asset, connection, finding, path and forecast tables retained through additive migration. Index by workspace, time, device and status as relevant; enforce uniqueness and foreign key ownership. Audit overlapping `dollar_value`/`business_value`, `kind`/`asset_type`, `internet_facing` flags; migrate canonical values with explicit precedence and parity tests, not blanket overwrite. Normalize UTC time, numeric ranges and nullable unknown values. Data deletion must cascade or explicitly invalidate dependent summaries.

Directory layout via OS application data API (illustrative):

```text
<private-app-data>/
  registry.sqlite
  workspaces/<uuid>/
    state.sqlite[,-wal,-shm]
    spool/
    imports/             # private transient files
    analytics/           # optional rebuildable DuckDB/Parquet
    diagnostics/         # redacted, rotated
  artifacts/<version>/   # verified immutable model/intel packs
  backups/              # user-controlled encrypted archives
  settings.json         # non-secret preferences only
```

Use restrictive filesystem ACLs; reject symlinks, path traversal and workspace directories escaping root. Do not write into application bundle or source folder. Keychain secrets separate from DB. No plaintext secrets or user passwords in settings. Do not copy old DB without explicit import. Separate demo workspace path and purge policy.

## Analytics phase gate

Start with SQLite indexed aggregate tables. Introduce DuckDB/Parquet only when measured analytics need exceeds budgets; one in-process writer owner; never have Rust and Python both write DuckDB. Use immutable partitions and transactional manifest/watermark, atomic staging/rename; crash reconciliation deletes orphan staging safely. Derived analytics can rebuild from retained source. Disable auto-install/load of extensions and remote filesystem access in release; bundle any required extension verified. If sensitive analytic files cannot meet at-rest policy, stay with SQLite. See [SQLite WAL](https://www.sqlite.org/wal.html) and [DuckDB concurrency](https://duckdb.org/docs/stable/connect/concurrency).

## Proposed retention defaults (user-visible)

| Data | Default proposal |
|---|---|
| Raw packet payload | Never collect |
| Metadata event detail | 7 days |
| Flow/window summaries | 30 days |
| Findings, graph snapshots, forecasts | 90 days; pinned records by explicit choice |
| Redacted application logs | 7 days / 20 MiB cap |
| Temporary import files | Delete on job completion/failure/cancel; startup cleanup of abandoned files |
| Backups | User-selected retention; no auto-upload |

Initial workspace quota 2 GiB, warn at 80%, pause at 95% or OS free-space floor; show sizes and options. Purge by documented policy only, not ad hoc. Preserve durable audit of deletion action without deleted contents. Distinguish backup/export copies outside app control. Secure erasure of physical media cannot be guaranteed.

## Encryption acceptance

Document what is encrypted and where. OS private directories and full-disk encryption are baseline recommendations, not application-level DB encryption. If DB encryption is required by release policy, validate chosen SQLCipher-compatible driver, migration, WAL, temp and key rotation on every supported target; otherwise explicitly label residual risk and restrict sensitive persisted fields. Encrypt backups with reviewed authenticated encryption and password KDF or OS-protected key as appropriate; include recovery method and key-loss warning. Never silently downgrade. Verify clean migration, corrupt DB, wrong key, backup integrity, deletion, bounded growth, no runtime network download and concurrent read/write behavior.
