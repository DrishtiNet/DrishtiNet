# ECRND mathematical specification (research proposal, v0.1)

**Working hypothesis:** A device-specific, evidence-constrained dynamic model with explicit coverage, bounded prediction residuals and controlled adaptation can improve actionable anomaly detection relative to suitable baselines. This is not established novelty, AGI, or a proved new mathematical theory. Implement the interpretable replayable reference first; evaluate before introducing complexity.

## 1. Time, identity, evidence and causal ordering

Let device $i$ be a stable enrolled endpoint UUID (or an explicitly identified host/local source). A key revision authenticates the source, not a new device identity. Never identify a device by IP alone. At observed interval $I_t=[a_t,b_t)$, duration $\Delta_t=(b_t-a_t)/1000$ seconds, define evidence $e_{i,t}=(i,s_t,I_t,u_t,m_t,q_t,p_t)$ where $s_t$ is source/contract, $u_t$ is measured values, $m_t$ is an availability mask, $q_t$ is a coverage descriptor and $p_t$ is provenance (workspace, credential revision, sequence, observation ID, acquisition/availability time, scope, consent revision). Availability timestamp $v_t$ is the earliest time the data was committed and eligible. All feature/history construction for a prediction cutoff $c$ requires both $b_t\le c$ and $v_t\le c$. Model prediction for window $t$ must use a snapshot committed before its cutoff; a late label cannot affect that earlier prediction. Half-open intervals prevent double attribution; duplicates and contradictory windows must not update state twice. Clock uncertainty, overlap, resets and out-of-order delivery are explicit.

Coverage is not a scalar attack probability. Keep duration, known loss/drop/gap flags, truncation, scope, timestamp quality, field availability and support profile. For v0.1 require complete, validated intervals for model-based alerts; partial or unavailable evidence produces abstention and separate coverage status. Later evaluate partial-data detectors with explicit masks, separate calibration and per-component eligibility. A complete zero is a real zero; a gap is missing.

## 2. Source-specific feature contracts

Create `danie-counter-v1` for signed measured RX/TX packet and byte counts; `danie-flow-v1` for separately consented directional TCP/UDP metadata. Do not feed either into `drishtinet-temporal-v1` unless a mapping and artifact are separately validated. Freeze feature order, units, transforms, availability conditions, context, normalization, bounds and contract hash. Never substitute invented TTL, entropy, flags, retransmission or DNS values to satisfy a neural input.

For counters $b_{rx},b_{tx},n_{rx},n_{tx}$ and valid positive duration:

$$ x=(\log(1+b_{rx}/\Delta),\log(1+b_{tx}/\Delta),\log(1+n_{rx}/\Delta),\log(1+n_{tx}/\Delta),\log(1+b_{tx})-\log(1+b_{rx})). $$

Use fixed numerical units (bytes/s and packets/s; log1p natural log). The last term is a stabilized log byte-count ratio for one window; document its dependency on count scale. Derived mean packet size is optional only when count is positive. Negative values, overflow, zero duration, wrong source, and nonfinite results reject; physically implausible combinations flag validation uncertainty rather than silently repair. Store integers exactly, use stable float conversion and deterministic quantization for evidence digest where needed. Never infer flow cardinality from interface totals.

Flow profile may add observed unique remote endpoints, new destinations relative to a bounded *prior* reference, counts per protocol, port distribution, direction, captured/observed frame-byte semantics and inter-window changes. Count only admitted tuples; if tuple cap or kernel loss makes diversity incomplete, mask diversity-related features or abstain. Use pseudonymized peer keys/IDs in learned summaries when possible; store addresses only if consented and necessary to evidence. Exclude telemetry control-channel traffic only if explicit source rule and measured limitation; do not misrepresent it as full traffic. Flow and counter sources can overlap; never sum overlapping sources as independent evidence. Keep per-source identity and coverage.

## 3. Device memory and robust baseline

For device $i$ and compatible context/profile $k$ (source, interface/scope revision, optional time-of-day/day context after sufficient data), let $H_{i,k,j}$ be a bounded chronological buffer of trusted, complete, previously admitted reference values for feature $j$. Use causal reference data only. Initial reference implementation is bounded median/MAD; choose configurable dev defaults `min_reference=120`, `max_reference=2048` complete nonoverlapping windows, `z_cap=12`, per-feature positive scale floor $\epsilon_j$ in transformed units. These are implementation defaults for fixtures/shadow mode, **not validated thresholds or a guarantee that 10 minutes suffice**. Evaluate warm-up length, context sample counts and rates; if insufficient, show warming/unknown, use separate labeled generic rules only. Train memory only from explicitly approved reference data or authorized verified benign/legitimate observations; do not silently trust all unflagged windows.

$$\mu_j=\mathrm{median}(H_j),\quad \sigma_j=\max(1.4826\,\mathrm{median}(|H_j-\mu_j|),\epsilon_j).$$
$$z_{i,t,j}=\min(z_{cap},|x_{i,t,j}-\mu_j|/\sigma_j),\quad d_j=1-\exp(-z_j).$$

For an observed/eligible mask $m_j\in\{0,1\}$ and nonnegative fixed feature weights $w_j$:

$$D_{i,t}=\frac{\sum_j w_j m_j d_j}{\sum_j w_jm_j}.$$

If denominator is zero, required features are missing, reference is immature, source incompatible, or coverage invalid, abstain. Do not treat an omitted component as zero or compare scores across differently calibrated source/mask signatures. Use same nonnegative normalized weights for a given model version, initially uniform unless evidence supports other weights. Explain top contributions and direction from signed residual; contribution is not causal attribution. Counter baseline is deterministic, inspectable, stable under constant values because of positive floor.

## 4. Predictive residual (separate from attack prediction)

Use a causal persistence baseline $\hat x_{t|t-1}=x_{t-1}$, then EWMA or context-median predictor with coefficients learned/tuned from training data. A valid prior contiguous window and same schema are required. No prediction across a gap/reset unless evaluated. Robust error scale $s_j$ estimated from past training residuals, positive floor:

$$r_{j,t}=\min(z_{cap},|x_{t,j}-\hat x_{t|t-1,j}|/\max(s_j,\epsilon_j)),\quad P_{i,t}=\mathrm{weightedMean}_{eligible}(1-e^{-r_{j,t}}).$$

The forecast predicts **future measured network behaviour**, not guaranteed future cyberattack. Preserve explicit horizon in seconds/windows and label availability. Existing WorldModelEngine uses five untimed model steps; keep it separate until a time-aligned feature contract and evaluated artifact exist. Later train a lightweight recurrent/temporal model to predict next 5s (or another declared) window using masks, elapsed time and prior state. Record model input/output and loss (masked Huber or quantile loss on measured eligible targets). Do not relabel default values as measured. Compare with persistence and robust baseline first.

## 5. Dynamic graph novelty (optional qualified component)

Let $G_c=(V_c,E_c)$ be the directed graph of authenticated/scoped device relationships with observation end and availability time at or before cutoff $c$. Distinguish enrolled endpoint, unknown remote address, gateway-attributed endpoint, inferred relation and declared policy. Do not promote address coincidence to identity. Reuse `cutoff_graph_input.py` ownership, ordering, timestamps, masks, bounds and reject counts. Current stored topology checkpoint save time is not observation time. New graph evidence needs actual times and source identity.

For an eligible observed destination/category $u$ for device $i$ let $n_i(u)$ count reference-window events under a bounded category vocabulary (including an `other` bucket). Use a fixed frozen vocabulary/definition, additive smoothing $\lambda>0$:

$$p_i(u)=\frac{n_i(u)+\lambda}{\sum_v n_i(v)+\lambda |\mathcal U|},\quad g_i(u)=1-\exp(-[-\log p_i(u)]/\kappa),\quad \kappa>0.$$

Compute a bounded weighted mean over observed eligible communication categories for $G_{i,t}$, with caps and separate calibration. This is a novelty score, **not** an attack probability; a novel CDN destination may be normal. Empty complete window has no observed relationships: graph component unavailable, not a fabricated graph. Graph/temporal learning extension can use message passing over cutoff-aligned observations and masked node features; compare classical novelty and graph-conditioned learning before promoting. Do not score foreign workspace nodes or future edges. Measure unknown-identity and graph coverage. Novelty scores are specific to the vocabulary, smoothing, source and reference version.

## 6. Fusion, uncertainty and threshold policy

Use score vector $s=(D,P,G)$ plus *separate* verified threat-indicator evidence (provenance, match type, freshness). Do not fold unverified threat reputation into behavioural probability. Let eligible component set $J$ define a model profile. For nonnegative weights $\alpha_j$ with positive sum:

$$ A_{i,t}^{(J)}=\frac{\sum_{j\in J}\alpha_j s_{i,t,j}}{\sum_{j\in J}\alpha_j}. $$

Initial production-candidate profile uses $J=\{D\}$; predictive/graph extensions are shadow or explicitly promoted profiles with independent threshold calibration. All components bounded [0,1]; fusion bounded by convexity. Do not renormalize away missing required features at runtime and silently apply the same threshold. Use a separately evaluated fallback profile or abstain. Coverage/eligibility is a separate gate $\mathcal E$; never multiply anomaly score by coverage to make missing data look safe.

For each eligible device/context/source/model profile, estimate reference score distribution on a separate chronological calibration cohort (not fit data or final test). Choose threshold $\tau$ by a preregistered quantile/operating point targeting an alert budget. If sample size insufficient or reference degenerate, stay shadow/abstain or use documented conservative threshold in lab only. Quantile estimates do **not** guarantee false-alert rates under dependent nonstationary traffic. If exploring conformal methods, state assumptions and evaluate actual coverage and dependence; do not reinterpret prediction-set coverage as attack probability. Freeze threshold policy for a promoted version.

Define $a_t=\mathbf1[\mathcal E_t \land A_t\ge\tau]$. Require $K$ of the last $N$ **consecutive eligible** windows (e.g., 2 of 3 for fixture policy) and reset on gaps/invalid profile; add hysteresis $\tau_{clear}<\tau$ for incident resolution and cooldown only for notifications, not evidence. Record every eligible decision and any suppressed notification. Verified strong indicators may have a separately validated deterministic policy; don't silently bypass coverage. Security alert severity from observed magnitude, persistence and corroboration, not percentages of attack likelihood. Loss of monitoring creates a different coverage alert. User can review individual contributions and the baseline comparison.

## 7. Bounded adaptive learning (RSI-inspired, not AGI)

Let active immutable bundle $\Theta_k=(f_k,\mu_k,\sigma_k,w_k,\tau_k,\text{schema},\text{policy},\text{digest})$. New candidate $\Theta'_{k+1}=\mathcal A(\Theta_k,D_{train}^{(k)},\mathcal H)$ uses a fixed approved algorithm/search space $\mathcal H$, explicit user-approved data and resource budget. No code generation/execution by model; no policy/permission changes. A candidate is evaluated on separate validation and calibration periods with no future leakage, then shadowed. Human reviews an immutable candidate digest and a comparison report; promotion gate requires predeclared quality/resource/safety conditions. If no pass or approval, keep $\Theta_k$. Final test set remains sealed until final reporting, not reused as tuning oracle.

$$ \Theta_{k+1}=\begin{cases}\Theta'_{k+1}&\text{if independent gate AND explicit approval pass}\\\Theta_k&\text{otherwise.}\end{cases} $$

On promotion, atomically switch active model pointer and store previous compatible bundle. Score at a window boundary; bind all decisions to model version, preserve old incident history. Rollback on drift/regression/resource failure or operator request restores compatible bundle; checkpoint and report whether learning history is compatible. Suspicious, ambiguous, unreviewed, stale, partial and revoked observations are excluded from training by default. Feedback is data with provenance, not unquestioned truth. Limit adaptation rate, per-source influence and retained data; compare to frozen reference, record drift separately. Drift alone cannot authorize adaptation.

## 8. Required tests and invariants

- 0 <= D,P,G,A <= 1 for finite eligible input; no score when required denominator or evidence absent. Constant reference MAD=0 remains finite. Single large deviation yields nondecreasing component score under fixed baseline (up to cap). Empty observed counter window is scored only if valid; missing window abstains.
- Identical committed evidence, reference/model digest, source profile and cutoff yields deterministic result (within documented numeric tolerance). Duplicate/reordered/uncommitted/late evidence cannot train twice or leak into past prediction. Model state and cursor recovery reproduce decisions.
- Fixture A: 120 constant benign complete windows, identical next window -> D=0; increase TX bytes/packets -> positive TX feature contributions. Fixture policy triggers incident only after 2 of 3 eligible above-threshold windows. Test no-data gap resets. Fixture reference does not establish real thresholds.
- Fixture B: same values under different endpoint identity, stale key, source/mask mismatch, unknown timestamp or partial capture -> reject or abstain; never silently merge baselines. Directionality matters. Counter-only evidence cannot create graph features.
- Fixture C: new category increases novelty under fixed vocabulary; unavailable graph selects separately qualified fallback or abstains. Edges available after cutoff excluded. Test truncated graph coverage and unknown nodes.
- Fixture D: legitimate shift and simulated poisoning attempts -> drift flagged, candidate isolated, active reference unchanged until consent+validation+approval. Failed candidate cannot move active pointer. Crash before/after promotion/retry preserves coherent bundle. No permissions change.
- Verify chronological split, transform fit on training only, masked metrics, threshold profiles, confidence interval method and fair comparison. Report coverage and false-alert rate together; cannot improve apparent performance by silently abstaining on attacks.

See `07_RESEARCH_AND_EVALUATION.md` for competing methods and evidence required for a research claim. These formulas are a starting algorithm combining established statistical ideas; prove or refute a narrowly stated novel contribution rather than claiming new mathematics by naming it.
