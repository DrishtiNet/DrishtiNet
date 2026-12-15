# backend/ml_engine/danie_graph/

> L2 | Parent: [ml_engine](../GEMINI.md)

Pure stdlib mechanics for the optional DANIE graph profile. These modules do not load the temporal CPU forecast, do not write workspace state, and do not estimate attack probability.

`common.py` checks bounded ids, UTC timestamps, and finite numbers, and hashes canonical JSON snapshots.

`causal.py` builds a directed relation snapshot. Observation end and availability must be at or before cutoff. Foreign workspaces, stale generations, checkpoint save times, counter totals, and IP-only enrolled identities are excluded. Unknown remotes stay `unknown_remote`. The snapshot caps nodes at 256 and edges at 512 and returns an unavailable graph when the flow source is missing.

`novelty.py` scores a frozen vocabulary of at most 64 categories, including `other`, with smoothing λ = 1 and κ = 1. Reference counts exclude the scored window, future events, foreign devices, and counter evidence. Contradictory observation IDs stay excluded across repeated records. An empty complete window abstains.

`prediction.py` uses persistence, x̂ₜ = xₜ₋₁, for a contiguous prior window with the same schema. Gaps, late priors, and schema changes abstain. A frozen prospective predictor can reuse the residual score and per-feature contributions after matching target provenance. Baseline means use the eligible-window count as their denominator.

`fusion.py` averages the components named by a profile. Profile D is the only production candidate. Profiles that include P or G stay shadow, and a threshold manifest cannot move between profiles. A missing component abstains. Promotion is refused when the cohort has fewer than 30 samples or is marked fit-data.

`cutoff_graph_input.py` remains the owned-asset feature projector. This package does not synthesize feature rows for it, because unknown remotes and counter-only input are outside that projector's contract.

[PROTOCOL]: Update this header on change, then check AGENTS.md
