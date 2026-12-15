# 11 / Evidence graph, risk and counterfactual defense

## Core idea

Transform existing NetworkX-based graph (`risk_engine.py`, `attack_paths.py`, `engine_loader.py`, `impact.py`) into a versioned representation of known assets, services, vulnerabilities, reachability and observation confidence. The digital twin is an incomplete evidence model, not a perfect copy of a network or proof of exploitability. Keep bounded Yen path enumeration and current risk engine until test evidence supports replacement.

## Graph semantics

| Node/edge | Evidence and fields |
|---|---|
| Asset/device | stable workspace ID, observed addresses with time/segment, owner, criticality, source and last seen |
| Service | asset ID, protocol/port, product/version, observation time, confidence |
| Vulnerability | public advisory ID, version evidence, match status, source date, exploitability context |
| Zone/critical business asset | admin-declared zone, criticality, valuation assumptions |
| Observed communication | source/destination, port/protocol, flow aggregation window, vantage point |
| Inferred reachability | inferred rule, source evidence, confidence and limitations |
| Policy/segmentation | explicit authorized input; proposed changes separate from observed state |

Canonicalize duplicate legacy fields after auditing consumers. Do not equate a flow with permission to exploit, vulnerability presence with exploit success, or a missing edge with isolation. Address reuse/NAT and overlapping private IPs require segment/time evidence. Exact IP normalization via validated parser, hostname canonicalization, and stable device identity; if ambiguous, return unresolved candidates, never arbitrarily choose a gateway. Preserve provenance for each graph edge and asset finding. Dedup observations; invalidate on policy, inventory or advisory updates. Version snapshots with workspace, time cutoff, input event IDs or digest, algorithm and risk model versions. Maintain TTL/freshness and coverage. Never infer cross-workspace edges.

## Path ranking and financial exposure

Use bounded per-target candidates, maximum hops and global top-K. Retain deterministic tie-breaking and time budget. If truncated, expose coverage/truncation metadata. Distinguish heuristic path score from calibrated probability. Per-hop likelihood products assume conditional independence/appropriate estimates; document limitation and use uncertainty ranges or heuristic labels when uncalibrated. CVSS is severity, not breach probability. Recompute risk with versioned asset value, exploitability, reachability and criticality; explain inputs and missing data.

For a validated expected-loss model, estimate `P(loss scenario) x impact`, with time horizon, currency, source, assumptions and uncertainty. Existing `impact.py` dedupes paths per target by max value; use explicit dedup or scenario aggregation rather than summing correlated paths. Forecast correlation must not invent a match or multiply incomparable confidences. If values missing, display relative exposure only. No precise financial guarantee. Track base loss vs target loss overlap; report sensitivity to input assumptions and missing critical assets.

## Counterfactual simulation (read-only MVP)

Inputs: authorized workspace, immutable baseline graph snapshot ID, ordered typed actions, optional model config/version. Actions allowed for MVP: mark a specified CVE as patched on a specific asset in simulation; remove or restrict a modeled reachability edge; adjust declared criticality/valuation assumption. Reject arbitrary shell or raw configuration execution. Validate target membership, stale snapshot, bounds, conflicting actions and permissions.

Engine copies or overlays baseline, applies deterministic typed changes, recomputes graph and path risk, and returns baseline/after/delta: reachable crown jewels, ranked path count/score, exposure estimate, affected assets, assumptions, unknowns and truncation. Keep baseline unchanged. Record actor, inputs and output version, with status `queued/running/succeeded/failed/cancelled/interrupted`. Compare the same snapshot and model; flag if inputs are stale or incomparable. A simulation may reveal increased risk and must show it honestly. Do not claim reduction if visibility or evidence is insufficient.

Example (illustrative only): an analyst simulates patching a confirmed finding on an owned app server. A path disappears under modeled assumptions, but a second path remains through another observed service. UI displays before/after paths, residual risk and assumptions. No live patch or firewall change is executed.

## Recommendation workflow

Prioritize evidence-backed findings by criticality, exposure and confidence. Proposed mitigation contains target, rationale, evidence, prerequisites, possible impact, validation method and rollback plan. User may export an inert human-readable recommendation. Existing Ansible generation must be treated as a draft, disabled for any automatic execution, sanitized and limited to reviewed templates. Never generate a target from an unrelated fallback or block source and destination indiscriminately. A later live-change feature requires separate design, approval, scoped credentials, dry-run, recovery and security review; out of MVP.

## Acceptance criteria

- Same snapshot and config yield deterministic path ordering; bounded large-graph behavior measured.
- Unknown/ambiguous host returns no confirmed asset/path; identical private IPs across workspaces isolated.
- Observed vs inferred edges, stale inputs and missing visibility displayed accurately.
- Multiple paths to same asset do not multiply its loss without justified scenario model.
- Simulation leaves database graph/network unchanged; rollback is simply discard overlay. Invalid, foreign and stale targets rejected; increased or unchanged risk rendered correctly.

## Local-first boundary

Persist versioned graph snapshots in the local workspace and rebuild after restart from authorized observations and offline intelligence. Snapshot graph from the chosen observation cutoff; never use future data in a prediction. UI displays coverage and unknown edges rather than inventing network paths. Retain the deterministic NetworkX engine and evaluate alternatives only on measured scale. Simulations are local immutable scenario diffs, never live changes or commands. No public service, remote graph database, or automatic data submission is needed. Benchmark graph rebuild and simulation against the reference fixtures in 16_PERFORMANCE_BUDGET.md; cancel long jobs and show stale snapshot age. Export only user-selected, redacted reports.
