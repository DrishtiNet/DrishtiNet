# DrishtiNet / Local-First Production Blueprint v2.0

**Engineering handoff for Codex and human maintainers** | 27 November 2026

> **Historical archive.** The kickoff order below and the `not_started` entries in the archived status template record the original engineering handoff.
>
> For current tracking, see the repository’s [Implementation status](../docs/IMPLEMENTATION_STATUS.md), [Production plan](../docs/PRODUCTION_PLAN.md), and [Feature parity matrix](../docs/FEATURE_PARITY_MATRIX.md).

Build a self-contained, installable desktop cyber exposure and predictive defense application. Preserve the existing DrishtiNet React interface, Python intelligence engines, graph algorithms and model artifacts. Replace server-oriented deployment assumptions with local ownership, a native desktop shell, a packaged local engine and explicit user consent.

This is the replacement for the earlier `docs/scale/` blueprint. Do not implement the older cloud-oriented roadmap alongside this one. This pack is a specification, not implemented code, a security certification or an independently verified benchmark. Static source baseline: [`0672e0c`](https://github.com/soumyachk101/DrishtiNet/tree/0672e0c308d796a67c8dd9543e880a3fd306d906), 26 November 2026. Re-audit the actual working tree before changes.

## Non-negotiable product boundary

- No remotely hosted application backend, central customer account, mandatory Internet connection, remote telemetry processing or required cloud database.
- The packaged FastAPI engine is a **local implementation detail**, not a hosted API. Customers do not need Python, Node, Docker or database servers installed separately.
- Local intelligence and offline import work without vendor services. Network access for optional signed artifacts and fresh intelligence is explicit, purpose-specific and disabled by default. Monitoring authorized LAN devices is distinct from Internet egress.
- Monitoring is visible, consent-based and read-only. No automatic firewall changes or arbitrary remote commands. No default browser history, payload, credentials or personal activity collection.
- Existing UI and validated algorithms stay; changes are incremental and reversible. Do not treat all existing demos or ML claims as production functionality.

## Installation of this documentation

Extract the archive, copy `docs/local-first/` into your existing repository, and merge the supplied root `AGENTS.md` with existing instructions. **Do not replace the repository's README.md** with this pack's README. If `docs/scale/` is present, mark it superseded or move it outside Codex's active scope; preserve history. Do not delete uncommitted changes. No GitHub changes have been made by the author of this pack.

## Reading order

| Specification | Purpose |
|---|---|
| `00_REPOSITORY_AUDIT.md` | Existing findings, local-first implications, baseline |
| `01_PRD.md` | Product scope, personas, UX acceptance |
| `02_TRD_ARCHITECTURE.md` | Technical architecture and decisions |
| `03_PRIVACY_THREAT_MODEL.md` | Security boundaries, local identity and privacy |
| `04_DESKTOP_ARCHITECTURE.md` | Tauri/Rust shell and frontend transport |
| `05_SIDECAR_LIFECYCLE.md` | Packaged Python engine lifecycle |
| `06_NATIVE_MONITOR.md` | Consent, collectors, permissions, optional LAN |
| `07_TELEMETRY_PIPELINE.md` | Local events, backpressure, persistence |
| `08_LOCAL_STORAGE.md` | SQLite, optional DuckDB/Parquet, encryption |
| `09_ML_ENGINE.md` | Model correctness, provenance and evaluation |
| `10_OFFLINE_AI.md` | On-device AI, offline CVE intelligence |
| `11_CYBER_DIGITAL_TWIN.md` | Evidence-backed graph and simulation |
| `12_IPC_API_CONTRACTS.md` | Versioned Rust/engine contracts |
| `13_DESKTOP_UX.md` | UI, onboarding, diagnostics, local reports |
| `14_CROSS_PLATFORM.md` | OS capability and support matrix |
| `15_PACKAGING_DISTRIBUTION.md` | Installers, reproducibility and signed releases |
| `16_PERFORMANCE_BUDGET.md` | Device-scale targets, measurement and limits |
| `17_CRASH_RECOVERY.md` | Shutdown, durability, backup and restore |
| `18_MIGRATION_STRATEGY.md` | Incremental conversion and migration safety |
| `19_TESTING_RELEASE_GATES.md` | Tests, offline proof, security and pilot gates |
| `20_ROADMAP.md` | Dependency-ordered implementation tickets |
| `21_CODEX_KICKOFF.md` | Primary execution prompt |
| `22_RELEASE_COMPLIANCE.md` | Commercial distribution/IP and privacy checklist |
| `IMPLEMENTATION_STATUS.md` | Evidence tracker template |

Start at L00 in the roadmap. Recommended first engineering target is macOS Apple Silicon, selected as a practical initial target rather than an agreed product constraint. Windows x64 follows; Linux support depends on tested distribution/permissions. Confirm target with maintainer before platform-specific implementation. Do not claim cross-platform compatibility from source compilation alone.

Proposed numeric targets are initial engineering budgets, not measurements. The status tracker must distinguish not implemented, implemented, tested, and released. Validate on real reference machines before marketing claims.
