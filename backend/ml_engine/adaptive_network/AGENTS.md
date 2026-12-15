# backend/ml_engine/adaptive_network/

> L3 | Parent: [ml_engine](../GEMINI.md)

Offline, deterministic counter baseline for the D profile in `04_ECRND_MATHEMATICS.md`. This package does not acquire packets, open a model checkpoint, or call an AI provider. `ml_engine/engine.py` and the served forecast path stay unchanged.

`contract.py` freezes `danie-counter-v1`. The feature order is RX byte rate, TX byte rate, RX packet rate, TX packet rate, then `log1p(tx_bytes) - log1p(rx_bytes)`. Rates are per second. Logs are natural. The ratio uses absolute byte counts, so it changes with count scale even when the byte ratio and the duration stay the same. The contract digest is SHA-256 of the canonical contract document.

Per-feature scale floor `epsilon` is `1e-6` in transformed units. The MAD scale is the constant `1.4826` written in the math note, not a longer expansion. `z_cap` is 12. Reference defaults are `min_reference=120` and `max_reference=2048` complete non-overlapping windows. Those defaults are for fixtures and shadow mode, not a claim that 10 minutes of traffic is enough.

`features.py` accepts one measured counter window. A complete zero is a real zero vector. A gap, partial capture, unusable clock, incomplete mask, or bytes-without-packets combination does not become a score and is not repaired. Negative counts, values above `2^63-1`, nonfinite JSON, duplicate keys, wrong source, and `start >= end` are rejections.

`memory.py` keeps a separate bounded buffer per endpoint, source contract, credential revision, and scope revision. `snapshot` does not admit. Duplicate evidence IDs and evidence that arrives after a sealed cutoff do not update the buffer. Training admits only explicitly approved eligible windows.

`score.py` computes median/MAD `D` with uniform weights. `sigma` is `max(1.4826 * MAD, epsilon)`, so a constant baseline stays finite. The decision status is one of `warming`, `normal_score`, `anomaly_candidate`, `abstain`, or `unavailable`. Score, coverage, confidence, and severity are separate fields. Confidence and severity stay null. There is no threat probability. The fixture rule is unqualified: 2 of the last 3 consecutive eligible windows at or above `0.5`, clear only below `0.25`, and a gap or ineligible window clears the run without clearing an open incident by itself. Counter evidence has no graph component.

`bundle.py` writes a canonical JSON bundle no larger than 1 MiB. The SHA-256 digest covers the body with the digest field empty, and the file must already be canonical. Altered bytes, an unknown schema, a nonfinite parameter, or a qualified policy are rejected. `score_with_bundle` rebuilds reference memory from those integers.

`replay.py` is the CLI entry `python -m ml_engine.adaptive_network.replay`. The built-in manifest is synthetic. Its report records the manifest SHA-256, the bundle digest, coverage, and a static pooled median/MAD comparator. Re-running it produces the same bytes. It does not claim detection accuracy.

Tests: `cd backend && .venv/bin/python -B -m unittest tests.test_danie_ecrnd -q`

[PROTOCOL]: Update this header on change, then check AGENTS.md
