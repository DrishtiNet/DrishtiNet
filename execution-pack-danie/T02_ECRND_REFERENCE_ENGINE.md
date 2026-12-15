# T02 — Implement the mathematical engine before live integration

Read `04_ECRND_MATHEMATICS.md` and `07_RESEARCH_AND_EVALUATION.md` closely. First implement the inspectable counter-only D profile as a pure, replayable model. Name proposed code according to current package conventions (e.g. `backend/ml_engine/adaptive_network/`). Do not modify packet acquisition or existing served checkpoint to invent a new model.

## Requirements and acceptance criteria

### DN-E01 — Versioned feature representation
**Depends on:** DN-B01.

Define immutable input types, schema/profile identifiers, units, numeric bounds, exact cutoff and availability semantics. Implement measured counter transforms and masks from math section 2. Preserve source-specific differences; do not fill missing values with legacy defaults. Add canonical feature order and stable serialization. Document schema fingerprint and compatibility.

**Acceptance:** Golden vectors for valid four-count interval, zero measured traffic, varying interval duration, wrong source, overflow, bad timestamps, incomplete windows, duplicate fields and nonfinite rejection. No score when mandatory data is missing.

### DN-E02 — Causal robust per-device behavioural memory
**Depends on:** DN-E01.

Implement bounded reference buffer, context/source isolation, positive scale floors, median/MAD and warm-up state. Keep reference immutable during scoring. Train from explicit reference manifest; never update baseline as a side effect of observing unreviewed or suspicious traffic. Bound reference storage and report sample count/age.

**Acceptance:** Deterministic median/MAD results including constant baseline, one-sample/underfilled buffer, outlier and saturation, finite bounded scores, endpoint isolation, source revision changes and no duplicate/late updates.

### DN-E03 — Interpretable anomaly score and abstention
**Depends on:** DN-E02.

Implement D and eligibility from math. Store feature contributions and signed deviations. Separate score from confidence, coverage and incident severity. Implement fixture-only threshold policy and K-of-N consecutive eligibility, gap reset, hysteresis; keep calibration state and unqualified/shadow status explicit.

**Acceptance:** Reference math fixtures A/B pass; normal identical window has D=0, larger fixed-baseline deviations nondecrease bounded component; gap/partial/stale data abstains. No fake threat probability. Golden expected decisions for persistence and clear thresholds.

### DN-E04 — Offline replay and baseline comparator
**Depends on:** DN-E03.

Build a deterministic replay CLI/library using committed evidence projection fixtures and explicit source profile, cutoff, reference, thresholds and output version. Include static/global robust comparator. Replay predicts then scores before any allowed state update. Produce machine-readable decisions and redacted summary with coverage, not only charts.

**Acceptance:** Owned synthetic sequence with controlled benign change, gaps, duplicate records and different devices produces reproducible decisions across rerun/restart; input manifest/hash and model/config digest recorded. No live traffic, real detection accuracy or promotion claim.

### DN-E05 — Initial model artifact and compatibility contract
**Depends on:** DN-E03.

Implement safe non-executable reference/model bundle format, immutable version/digest, schema, reference counts, training/calibration provenance and bounded loading. Leave `drishtinet-baseline-cpu`/WorldModelEngine behavior unchanged. Fail unavailable for corrupt/missing/incompatible bundles.

**Acceptance:** Altered bytes, unsupported schema, oversize and nonfinite parameters denied; existing forecast regression passes. Reference scorer runs on CPU with AI providers disabled.

## Verification and evidence

Run dedicated pure Python tests in fresh interpreters with deterministic seeds, property/boundary cases and replay golden output. Record exact CLI invocation, fixture digest, decision counts and coverage; do not label synthetic events as independently validated attacks. Benchmark tiny replay as development measurement only, not production performance. The mathematical core should be demonstrably usable before native pairing integration.

## Handoff

T03 binds engine inputs to committed real evidence. T08/T09 expand model only after stable reference profile; do not wait for GNN or RSI to begin the paired-device slice.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
