# DrishtiNet | Execution pack V8

**Source baseline:** `b153340c5a1c7d9e88e5ef2c3c6c07f37b08a3ed` (29 November 2026)

**Purpose:** complete the existing product through small, testable vertical slices, without another sprawling master prompt. This pack is an execution aid, not a replacement for the repository's authoritative requirements or implementation evidence. All instructions are in English for a coding agent.

## Setup

1. Extract the ZIP into the local DrishtiNet repository root so that `execution-pack/00_RUN_LOOP.md` exists beside the root `AGENTS.md`.
2. Open that existing repository in Codex or Claude Code. Do not clone or reset the project.
3. Send this instruction once:

   > Read `execution-pack/00_RUN_LOOP.md` and `execution-pack/00_ENGINEERING_CONTRACT.md`. Start from the current local checkout, execute the numbered files in dependency order, and keep looping through all unblocked requirements until the completion gate is satisfied. Do not ask routine questions. Preserve authorization gates and record externally blocked qualification. Make actual code changes and verify them.

4. If the agent reaches a hard session or context limit, open a new session in the same folder and send:

   > Resume `execution-pack/00_RUN_LOOP.md` from the latest checkpoint in `docs/IMPLEMENTATION_STATUS.md`. Do not repeat completed work. Continue all unblocked tasks.

For manually controlled loops, provide the contract and one numbered file at a time, in order. The agent must complete all independently achievable acceptance cases for that file, write its checkpoint, then report the next file. In automatic loop mode it must open that next file itself rather than wait for another prompt.

## Execution order

| File | Outcome | Dependency |
|---|---|---|
| `01_BASELINE.md` | Reconcile latest source, risk register and acceptance baseline | None |
| `02_PACKAGED_RUNTIME.md` | Fresh internal package, schema v7+, migration and recovery smoke | 01 |
| `03_DEVICE_OBSERVATIONS.md` | Authorized durable passive device evidence | 01, 02 storage contract |
| `04_LIVE_FLOW_MONITORING.md` | Real bounded, consented flow metadata | 03 observation contract |
| `05_ENDPOINT_PAIRING.md` | Authenticated local enrollment and revocation | 03 identity contract |
| `06_FLEET_INTELLIGENCE.md` | Per-device history and fleet coverage | 03–05 |
| `07_ANALYST_FEATURE_PARITY.md` | Remaining native analyst workflows and capture history | 02; relevant evidence inputs |
| `08_GRAPH_CONDITIONED_ML.md` | Real cutoff-aligned graph inference with honest fallback | 03, 06, 07 evidence contracts |
| `09_MODEL_EVALUATION.md` | Reproducible held-out evaluation and promotion gates | 08 |
| `10_DIGITAL_TWIN_AND_INTEL.md` | Evidence-grounded twin, signed intel and defensive previews | 03, 07, 08 contracts |
| `11_PROVIDER_COMPLETION.md` | Harden seven existing providers, broaden supported capabilities | 01, 02 |
| `12_SECURITY_COPILOT.md` | Contextual local evidence assistance | 07, 10, 11 contracts |
| `13_SAFE_REMEDIATION.md` | Validated proposals, durable review, narrowly scoped qualified action | 10, 12 |
| `14_DESKTOP_UX_AND_WEBSITE.md` | Polish actual product workflows, truthful public website | Relevant completed feature slices |
| `15_WINDOWS_PARITY.md` | Windows x64 native tester and staged parity | 02; relevant feature contracts |
| `16_RELEASE_QUALIFICATION.md` | Candidate-bound macOS/Windows, signing and pilot readiness | Relevant feature acceptance |
| `17_FINAL_COMPLETION_GATE.md` | Full coverage audit and loop back to unresolved work | All files assessed |

The dependency column describes required contracts, not a reason to block the entire queue on unavailable hardware or signing. Independent sub-tasks may proceed. Never use fixtures as evidence of native qualification.

## Meaning of 100%

- **Implementation coverage:** all approved, applicable source requirements meet implementation acceptance criteria.
- **Verification coverage:** all required acceptance evidence exists at the specified verification level.
- **Release readiness:** candidate-specific qualification and applicable approval gates pass.

These are separate outcomes. Blocked items stay in the denominator and cannot be counted as complete. Do not declare 100% simply because the agent ran out of work in its current environment. Do not invent evidence, run indefinitely without progress, or bypass permissions.

The pack adds no subscription, billing, payment, mandatory cloud infrastructure, or license enforcement work. It does not grant authority to publish, spend money, capture unrelated traffic, access secrets, or redistribute assets.
