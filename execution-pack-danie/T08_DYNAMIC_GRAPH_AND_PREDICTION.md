# T08 — Develop richer time-aligned network behaviour models

Read math sections 4–6 and existing `cutoff_graph_input.py`, `production_forecast.py`, ensemble and evidence graph. Link V8 ML02 and Digital Twin requirements. New graph/predictive components are optional research profiles until independent qualification.

## Requirements and acceptance criteria

### DN-G01 — Causal device relationship graph
**Depends on:** DN-D01, DN-F04.

Build timestamped observed relation events from authenticated flows with cutoff/availability. Scope nodes to stable owned endpoint/asset evidence; unknown remote categories not silently merged. Reuse cutoff graph input bounds, deterministic ordering, masks and rejection counts. Preserve observed vs inferred and stored checkpoint save-time distinction.

**Acceptance:** Future/unavailable/foreign/stale/ambiguous edges excluded; capped graph reports coverage and unknowns; reproducible snapshots and no inferred zero graph for missing source.

### DN-G02 — Graph novelty component
**Depends on:** DN-G01, DN-E02.

Implement bounded frozen category vocabulary + smoothed reference frequencies, normalized novelty score and explicit graph eligibility from math. Do not infer DNS/app content from encrypted traffic. Keep separate graph profile and calibration; report top evidence, unknown categories and missing coverage.

**Acceptance:** Math fixtures C pass, new category vs reference, empty/no graph abstention, capped dictionary, no foreign state, no future leakage; bounded finite output.

### DN-G03 — Causal predictive residual
**Depends on:** DN-E04.

Implement persistence then EWMA predictor with prior contiguous window, masked error and fitted residual scale. Train/test split causal and exact duration/horizon. Compare next-window observed behaviour prediction, not attack time. Test explicit gap/reset/late values. Optional temporal neural predictor only with evaluated artifact contract.

**Acceptance:** Golden prediction/residual tests including gap abstention; baseline metrics produced on approved replay with exact target and denominators. No use of target window in its own prediction.

### DN-G04 — Fusion profiles and independent calibration
**Depends on:** DN-G02, DN-G03, DN-A02.

Add D+P and D+P+G profiles with fixed weights, independently calibrated thresholds, separate source/mask eligibility. If graph missing use specifically qualified fallback or abstain. Compare with D-only. Keep current temporal CPU forecast semantics unchanged until independently qualified graph-conditioned artifact available. Link existing evaluation CLI rather than duplicate.

**Acceptance:** Bounded fusion, score/coverage/missingness tests; incompatible profile cannot reuse threshold; independent validation and calibration manifests. New profiles remain shadow or experimental until gate passes.

### DN-G05 — Digital Twin evidence integration
**Depends on:** DN-G01, DN-A03.

Surface time-aligned observed relations and anomaly evidence in existing Evidence/Digital Twin views without replacing stored graph contract. Preserve read-only counterfactuals; no simulated prevention guarantee. Label graph time, source, coverage, inference and history. Link incident to immutable scoped evidence.

**Acceptance:** Real committed data displayed with provenance, absent or incomplete evidence explicitly unavailable, old stored checkpoints remain valid, no live system changes.

## Verification and evidence

Run cutoff_graph_input, graph/forecast, artifact, evidence graph, counterfactual and new profile tests. Verify compatibility of actual existing checkpoint before any graph-serving change. Report prediction errors and coverage only on authorized compatible datasets; synthetic graph examples are mechanics tests.

## Handoff

T09 candidate adaptation may proceed with D-only or D+P even if graph flow collection is blocked. No need to force GNN into first release.

Update the canonical checkpoint and immediately continue all independent work. Mark unavailable native prerequisites precisely; never convert fixture results into native qualification.
