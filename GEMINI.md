# DrishtiNet — Autonomous Threat Forecasting & Exposure Management Platform
Tauri 2 + Rust + React + Tailwind CSS + Python + FastAPI + SQLite + PyTorch + NetworkX + SQLAlchemy

<directory>
.github/workflows/ - Hosted source verification, dependency audits, and native installer build checks. [Module map](.github/workflows/AGENTS.md).
agent/ - Local SOC sensor and live telemetry ingestion agent
backend/ - FastAPI entry point in app/main.py, legacy models in ml/, capture forecasting in ml_engine/, regression suites in tests/, and [CSV fixtures](backend/test_data/README.md) in test_data/.
frontend/ - React 18, Vite, Tailwind CSS SOC analyst console and local desktop workspace
frontend/src/desktop/ - Local onboarding, consent, history, diagnostics, offline intelligence, and stored-evidence simulations via typed IPC. [Module map](frontend/src/desktop/AGENTS.md).
frontend/src-tauri/ - Native workspace and recovery selection, authenticated Python sidecar, consent-based interface monitor, and isolated telemetry spools. [Module map](frontend/src-tauri/AGENTS.md).
packaging/engine/ - Native engine packaging for Apple Silicon and Windows x64, and the Apple Silicon launcher. [Module map](packaging/engine/AGENTS.md).
scripts/sidecar/ - Native bundle staging. [Module map](scripts/sidecar/AGENTS.md).
scripts/installer/ - Apple Silicon app and DMG builder and Windows x64 tester installer builder. [Module map](scripts/installer/AGENTS.md).
scripts/qualification/ - Local native profiling and redacted qualification records. [Module map](scripts/qualification/AGENTS.md).
scripts/release/ - Signed installer preparation, offline release verification, and bundle inventory. [Module map](scripts/release/AGENTS.md).
scripts/pilot/ - Offline pilot readiness, device scope, and feedback validation. [Module map](scripts/pilot/AGENTS.md).
backend/app/local_runtime/ - Desktop SQLite workspace, engine authentication, telemetry retention, encrypted recovery, signed advisory packs, and stored-evidence intelligence. [Module map](backend/app/local_runtime/AGENTS.md).
backend/app/schemas/ - Typed API contracts, including forecast and topology shared by browser and desktop. [Module map](backend/app/schemas/AGENTS.md).
docs/ - [Master guide and tester handoff](docs/MASTER.md), runtime decisions and verification evidence. [Module map](docs/AGENTS.md).
</directory>

<config>
docker-compose.yml - Full stack deployment orchestrator
renovate.json - Dependency update groups and review rules
INSTALL.md - Setup and installation guide
</config>

[PROTOCOL]: Update this header on change, then check GEMINI.md
