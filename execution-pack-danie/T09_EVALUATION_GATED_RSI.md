# T09 — Build bounded self-improvement and rollback

This phase implements RSI-inspired controlled candidate adaptation, not AGI or arbitrary self-modifying code. Read math section 7 and evaluation protocol. Use explicit training authorization, independent validation and manual promotion. Do not autonomously retrain from unreviewed customer observations.

## Requirements and acceptance criteria

### DN-R01 — Approved reference and feedback governance
**Depends on:** DN-E05, DN-A03.

Implement explicit local selection of approved reference data/legitimate event feedback, provenance, eligibility and training retention. No learning from a mere lack of alert. Quarantine suspicious/partial/stale/unreviewed windows and cap per-source influence. Separate train/calibration/validation/final test data and label availability.

**Acceptance:** Consent denial means zero training; poisoned, revoked or unauthorized input excluded, source limits enforceable, redacted manifest/digest and data deletion behavior recorded.

### DN-R02 — Drift monitor and candidate search
**Depends on:** DN-R01.

Monitor distribution/error change separately from security alerts (fixed-window comparison or established drift method where justified). Define fixed approved algorithm/search space (reference/window/scale parameters, EWMA or model weights) and compute budget. Isolate trainer from live worker/writer, cancellable; candidate artifact immutable, no model-generated code execution or policy edits.

**Acceptance:** Reproducible candidate from approved inputs, bounded CPU/memory/time, cancel/failed candidate leaves active state unchanged. Legitimate shift and poisoning fixtures, drift not automatic authorization.

### DN-R03 — Independent gate and shadow evaluation
**Depends on:** DN-R02, DN-E04.

Create evaluation manifest with predeclared quality/resource/coverage/security criteria and compatible active baseline. Compare same eligible cohorts, include abstentions, false alert rate and drift. Shadow candidate only; no live production alerts from unqualified version. Seal final test. No promotion if missing labels/sample size or undefined metric.

**Acceptance:** Golden gate accepts only all defined criteria; regression/contamination/over-budget/low coverage/insufficient data rejects. Exact candidate digest bound to report; no optimizer changes gate or sees final test repeatedly.

### DN-R04 — Atomic manual promotion and rollback
**Depends on:** DN-R03, DN-D02.

Trusted native review of exact artifact/config digest, training/calibration provenance, comparison and limitations. Explicit approval triggers atomic active pointer swap at window boundary under current scope; retain prior compatible version and audit. Revalidate digest and schema before load. Cancel/retire and restore on failed admission. No untrusted pickle/eval.

**Acceptance:** Crash around promotion, stale report, tampered artifact, cancellation, concurrent decision, incompatible rollback, restart and operator rollback fixtures. Active pointer and decision versions coherent, no retroactive rewrite of alerts or security scope.

### DN-R05 — Controlled recurring improvement lifecycle
**Depends on:** DN-R04.

Allow user opt-in scheduling only for candidate evaluation using approved datasets and bounded resources; default off. Candidate promotion stays human-approved. Schedule not active on mere pair or app launch. Record cycle history, reference change, data retention, drift and active/frozen comparator. Disable and cancel without breaking live detector.

**Acceptance:** Two complete reproducible candidate cycles on disposable approved data, failed and successful gate/approval paths and rollback; no new privileges/network calls, no active mutation from rejected candidate. Native workflow qualification separate.

## Verification and evidence

Test poisoning/shift, immutable active bundle, cutoff leakage, shadow isolation, rejected candidate and restore. Use independently split approved datasets for empirical improvement; if missing, fixture mechanics only and promotion blocked. Do not use final test repeatedly as acceptance oracle. Report improvement and harm honestly.

## Handoff

T10 UX exposes model health/review and capability matrix. T11 evaluates independent scientific claims. Continue unrelated V8 tasks when approved datasets unavailable.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
