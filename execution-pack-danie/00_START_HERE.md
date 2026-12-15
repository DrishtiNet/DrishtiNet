# DrishtiNet — DANIE / ECRND engineering extension

**V9 research and product execution pack | 30 November 2026**

Reviewed baseline: [`81daee5995203e759061bb87062ca795675e2e5a`](https://github.com/soumyachk101/DrishtiNet/commit/81daee5995203e759061bb87062ca795675e2e5a) (16:16:58 UTC / 21:46:58 IST). The local working tree is authoritative and may already be ahead. This pack is additive to V8 `execution-pack/`; do not replace it, restart completed work, or introduce a second implementation tracker.

## Mission

Implement the DrishtiNet Adaptive Network Intelligence Engine (DANIE, working name), using Evidence-Constrained Recursive Network Dynamics (ECRND, working research hypothesis). An operator enrolls a device via secure QR code or pairing code, explicitly grants monitoring on that device and host, and thereafter authorized observation, behavioural learning, abnormality detection and local notifications run automatically within the approved lifecycle. Revocation stops collection. The core works without an LLM or developer-hosted backend.

This is a new research model of network behaviour, not a replacement for TCP/IP, not a claim of new mathematical science, and not AGI. The initial differentiator to test is evidence-aware, device-specific, continuously evaluated network intelligence. Existing math and learning methods are baselines, not proprietary discoveries. The owner wants a working product, not just a paper or a dashboard.

## Install the pack

Extract the ZIP into the root of the **existing local DrishtiNet checkout** so the folder is `execution-pack-danie/`. Keep `execution-pack/` and `docs/` intact. No new repository, remote push, credential request or installer publication is implied.

```text
DrishtiNet/
  AGENTS.md
  backend/
  frontend/
  website/
  docs/IMPLEMENTATION_STATUS.md
  execution-pack/                  # existing V8
  execution-pack-danie/            # this additive pack
    00_START_HERE.md
    00_RUN_LOOP.md
    manifest.json
    ...
```

## One instruction to Claude Code or Codex

> Read `execution-pack-danie/00_RUN_LOOP.md`, `00_ENGINEERING_CONTRACT.md` and `manifest.json`. Reconcile with the existing V8 pack and current checkout. Implement every actionable requirement continuously, verify actual behaviour, update `docs/IMPLEMENTATION_STATUS.md`, and continue through the final completion gate. Do not repeat completed work or ask routine questions. Preserve security and privacy. Stop only when all achievable requirements are verified or a real execution limit prevents further progress. Never count external blockers as completion. Begin now.

All paths above refer to this pack except explicitly root-relative paths. Read the agent's existing local instructions first. The primary launch target is two authorized Apple Silicon Macs on a controlled LAN; Windows and mobile are capability-gated expansions, not presumed support. First develop the new intelligence core on reproducible replay; then wire it to real consented sources and native pairing. Do not wait for an entire experimental architecture to be perfect before shipping a small tested vertical slice.

## Read once, then execute

| File | Purpose |
|---|---|
| `00_ENGINEERING_CONTRACT.md` | Binding constraints and completion semantics |
| `00_RUN_LOOP.md` | Execution order, checkpoint, dependency and blocker handling |
| `01_REPOSITORY_AUDIT.md` | Pinned source evidence, reuse and gaps |
| `02_PRODUCT_REQUIREMENTS.md` | Product journeys, scope and acceptance |
| `03_SYSTEM_ARCHITECTURE_TRD.md` | Technical architecture, module ownership and lifecycle |
| `04_ECRND_MATHEMATICS.md` | Exact initial model, proposed research extensions, mathematical tests |
| `05_DATA_AND_PROTOCOL_CONTRACTS.md` | Versioned evidence, enrollment, transport, storage and alert contracts |
| `06_THREAT_MODEL_AND_PRIVACY.md` | Security/privacy/permission invariants |
| `07_RESEARCH_AND_EVALUATION.md` | Literature, hypotheses, baseline comparisons, promotion gates |
| `08_PLATFORM_AND_DEPLOYMENT.md` | Source coverage and platform-specific qualification |
| `T01`–`T12` | Sequential implementation phases with requirement-level acceptance |
| `manifest.json` | Machine-readable requirements, dependencies and canonical tracker |

The included manifest contains objectives/dependencies only; it does not claim any new task passed. `docs/IMPLEMENTATION_STATUS.md` remains the state authority. If the repo has progressed, verify and map completed requirements before changing files. Keep all old V8 requirements; link overlaps instead of duplicating work or scores.
