# Autonomous execution controller

Read `00_ENGINEERING_CONTRACT.md`, `01_REPOSITORY_AUDIT.md`, `02_PRODUCT_REQUIREMENTS.md`, `03_SYSTEM_ARCHITECTURE_TRD.md`, `04_ECRND_MATHEMATICS.md`, `05_DATA_AND_PROTOCOL_CONTRACTS.md`, `06_THREAT_MODEL_AND_PRIVACY.md`, `07_RESEARCH_AND_EVALUATION.md` and `08_PLATFORM_AND_DEPLOYMENT.md`. Load `manifest.json`. Follow existing root and directory instructions. The manifest lists requirements and prerequisites, not commands to execute blindly.

## Initial reconciliation

1. Record `git status --short`, current revision, uncommitted changes and working environment. Do not change Git history. Identify whether work has progressed beyond the reviewed baseline.
2. Read `docs/IMPLEMENTATION_STATUS.md`, `docs/FEATURE_PARITY_MATRIX.md`, `docs/PRODUCTION_PLAN.md`, relevant `docs/L*`, and V8 `execution-pack/manifest.json`. Match actual implementation/evidence to both packs. Preserve old V8 IDs (e.g., M03, P02, P03, ML02, E03). Link `DN-*` requirements to them rather than pretending they are independent duplicated work.
3. Establish only the relevant regression baseline and new feature gates. Do not reset previous phases. Existing source that satisfies a criterion can be marked verified only against current reproducible evidence.

## Scheduler algorithm (normative, not an unattended shell script)

```text
repeat:
    read canonical checkpoint and current tree
    reconcile evidence and dependency status
    choose highest-priority unmet requirement with satisfied prerequisites
    if partial implementation is possible but external qualification is blocked:
        implement and verify the independent portion
        record the exact unresolved prerequisite and mark that criterion BLOCKED
    else if requirement is actionable:
        implement the smallest real vertical slice
        run relevant regression + acceptance tests
        resolve failures and record evidence and limitations
    else:
        proceed to independent requirement, or final gate if none remain
    write canonical checkpoint transactionally / review diff
    continue; do not return a milestone-only response
until final gate passes OR every remaining criterion is genuinely blocked OR hard session limit
```

Dependencies in the manifest are minimum logical dependencies, not a mandate to delay all later work for an unavailable native test. A fixture/mock prerequisite may enable pure implementation; never promote it into native evidence. Integration criteria depending on live verification must remain blocked. Use task files for explicit partial-scope acceptance and qualification. Work across nonconflicting requirements only if the agent can coordinate writes. Avoid repeatedly attempting an unchanged external blocker.

## Main ordering

T01 current baseline → T02 offline ECRND core → T03 versioned evidence pipeline → T04 QR/code onboarding → T05 authenticated counter delivery → T06 remote flow telemetry → T07 automatic detection and alerts → T08 graph/forecast → T09 candidate adaptation → T10 desktop/companion UX and platform expansion → T11 independent validation and candidate qualification → T12 final gate. Once the counter-only slice works, wire T07 alerting even if richer flows or graph inputs remain blocked. Continue the original V8 unblocked backlog in parallel only where changes do not conflict.

## Canonical checkpoint template

Append or update a concise section `DANIE / ECRND — DN-*` inside `docs/IMPLEMENTATION_STATUS.md`. Do not create a competing tracker. Link evidence rather than pasting thousands of logs or private telemetry.

```text
Revision + dirty state:
Requirement ID(s), linked V8 IDs:
Acceptance criterion / verification state:
Changes and paths:
Commands, actual exit status, environment, candidate digest (if applicable):
Observed result, evidence reference, fixture vs native scope:
Security/compatibility/retention review:
Remaining acceptance / blocker / owner-only prerequisite:
Next actionable ID and exact command/path:
```

The final gate must enumerate completed, remaining, blocked, excluded-by-explicit-scope and unqualified platform requirements, with reasons and evidence. Existing unqualified platforms must remain labeled. Do not silently delete tasks or make a subjective percentage the acceptance gate. A final report is not permission to stop if there is independent work left.

Resume instruction: `Resume execution-pack-danie/00_RUN_LOOP.md from docs/IMPLEMENTATION_STATUS.md; verify the latest checkpoint and continue all actionable DN and V8 requirements without repeating completed work.`
