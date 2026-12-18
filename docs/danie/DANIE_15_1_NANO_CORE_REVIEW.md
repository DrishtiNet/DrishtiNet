# N02 portable Nano scoring boundary

> **Architecture review pending. Implementation blocked.** [N02 #20](https://github.com/DrishtiNet/DrishtiNet/issues/20) requires review before a standalone crate. [N01 #17](https://github.com/DrishtiNet/DrishtiNet/issues/17) remains open. No acceptance criterion closes here.

<!--
[INPUT]: N01 admission rules, Rust v1 codecs and the schema-22 Python D scorer.
[OUTPUT]: Proposed scoring inputs, queue limits, allocation budgets and approval evidence.
[POS]: Architecture decision request between N01 and N02. The implementation record owns qualification.
[PROTOCOL]: Update this header on change, then check AGENTS.md
-->

## Decision requested

Approve only a pure **built-in counter D** evaluation over one admitted observation, one immutable reference snapshot and one predecessor cursor. Return a decision and proposed next cursor. Keep a bounded, single-owner queue around that function. No driver, platform API, clock read, randomness, network, filesystem, database, learning or enforcement belongs in the portable core.

The design uses schema 22 at [organization main](https://github.com/DrishtiNet/DrishtiNet/commit/b920184a7b0d102c067b38b499c82ff0223b513f) and the N01 proposal linked below. See the [schema-22 crosswalk](DANIE_15_1_REPORT_CROSSWALK.md) and [claim limits](RESEARCH_AND_CLAIMS.md).

### Ownership

| Owner | Boundary |
| --- | --- |
| Native caller | Enforce [N01](https://github.com/DrishtiNet/DrishtiNet/blob/7e06964c17db283006c3a2d8d8ec5873f74a9b89/docs/danie/DANIE_15_1_NANO_CONTRACT.md) before observation and again before use. Bind mode, tenant if applicable, workspace, endpoint, credential, grant, policy, generation, session, interface and class. Keep local use account-free. Keep signing, proof checks, exact-byte replay, expiry and withdrawal here. |
| [Counter codec](../../frontend/src-tauri/danie-counter/src/lib.rs) | Reuse `MeasuredCounts`, `decide_send` and `parse_v1_report`. The 1,024-byte JSON frame carries no coverage mask or reference. Parsing checks signature shape. The caller verifies the actual signature and challenge. Never add fields or parse the wire again in the scorer. |
| [Flow codec](../../frontend/src-tauri/danie-flow/src/envelope.rs) and [source](../../frontend/src-tauri/danie-flow/src/source.rs) | Keep flow separate. Use `decode` for authenticated fixture admission. Parsing alone omits MAC and scope checks. Fixture keys grant no authority. Without permission examine zero frames. Preserve `retired`, or use `counter_only` solely with independent counter approval. |
| [Flow profile](../../frontend/src-tauri/danie-flow/src/profile.rs) | Complete coverage permits ten features. Partial exposes only admitted tuples, packets and observed bytes. Unavailable masks all ten. Neither advances prior remotes. Never sum flow and counter totals. Exclude address sets, growing replay maps and remote history from N02. |
| [Immediate](../../backend/app/local_runtime/danie_runtime/counter_scoring.py) and [deferred](../../backend/app/local_runtime/danie_runtime/deferred_counter_scoring.py) scoring | Both use `_score` and [`evaluate`](../../backend/ml_engine/adaptive_network/score.py). Keep Python as the semantic reference. The runtime owns model selection, snapshot validation, publication, incidents and receipts. A Nano result cannot replace a committed decision. |

Leave [G novelty](../../backend/app/local_runtime/danie_runtime/flow_shadow.py), [P residuals](../../backend/ml_engine/danie_graph/prediction.py) and [fusion](../../backend/ml_engine/danie_graph/fusion.py) in their shadow paths. Even complete flow features cannot establish certified alignment or a G reference. Reject unsupported profiles or custom bundles without falling back to built-in D.

## Deterministic call

1. Supply an opaque scoped evidence handle, sequence, half-open interval, availability and cutoff in UTC milliseconds. Require `1..2^63−1` for stream sequences and `0 ≤ start < end ≤ available ≤ 2^53−1`. Default cutoff to availability. Reject out-of-range cutoffs. Abstain if the target is unavailable at cutoff. Keep counts in `0..2^63−1` as integers until transformation. Check conversions, subtraction, offsets, sums and sequence increments. Never wrap or clamp evidence.
2. Map by field name into [feature order](../../backend/ml_engine/adaptive_network/features.py). Supply clock quality, coverage, up to eight distinct ordered contract reasons and four availability bits. Require known clock, complete observation, no reasons and all bits. A complete measured zero qualifies. Unknown clock, missing fields indicated by the mask, partial coverage or bytes without packets in either direction cause abstention. Denial, absent measurement or inseparable control traffic produces no frame. Record a gap outside the wire. Never manufacture counts.
3. Supply [approved references](../../backend/app/local_runtime/danie_runtime/reference.py) for the same endpoint, source contract, credential and scope revision under current authority. Preserve the built-in approval gate of warming or normal with stored `score_milli < 500`, matching fixture policy and no incident. Replay approved documents in sequence and evidence-ID order through [reference memory](../../backend/ml_engine/adaptive_network/memory.py). Exclude duplicates, overlap, late rows and the target. Retain the latest 2,048 by start, end and evidence ID, then select rows with end and availability through cutoff. Supply only those transformed rows. Never truncate the input documents before replay or admit the target while scoring.
4. Pin the [contract digest](../../backend/ml_engine/adaptive_network/contract.py), storage policy `lab-counter-retention-v2`, fixture policy, memory configuration, model digest and revision, ordered reference document digest, visible evidence IDs, count, span and cutoff. Reuse `deferred_scoring_digests` for configuration and document provenance. Distinguish those digests from the timed scorer's visible-ID proof. The caller binds this immutable context, target digest and prior decision ID to the call. Recheck before accepting the result. Discard stale results.
5. Follow the [coordinator](../../backend/app/local_runtime/danie_runtime/coordinator.py) for cursor continuity. Carry recent votes only from sequence minus one ending exactly at target start under the same authorization, credential and model. A gap resets votes and preserves the scoped open bit. Never import a cursor across bindings.

### Arithmetic and result

Use binary64 in contract order. Divide duration in milliseconds by 1,000. Apply natural `log1p` to RX bytes, TX bytes, RX packets and TX packets per second. The fifth feature is `log1p(tx_bytes) − log1p(rx_bytes)` on absolute counts. For each column take its median and median absolute deviation, averaging the middle pair for even samples. Compute

    sigma = max(1.4826 × MAD, 1e−6)
    z = min(12, abs(x − median) / sigma)
    D = sum(1 − exp(−z)) / 5

Below 120 eligible references return `warming`. Undefined arithmetic or a zero denominator yields `abstain`. Reject malformed snapshots before evaluation. Preserve `unavailable` for structural evaluation failures. Every unscored result carries a null score and a reason. Reset votes on warming or ineligibility. A sealed late observation abstains without advancing the cursor.

Use the unrounded score for `fixture-k-of-n-v1`. Open only after a full three eligible windows with at least two scores ≥ 0.5. While open, clear only below 0.25. Return `normal_score` or `anomaly_candidate`, the policy transition, cursor, coverage, reasons, contributions and provenance handle. Keep severity and confidence null. For parity compare the coordinator's six-decimal score and ties-to-even `round(D × 1000)` separately. D measures laboratory deviation. It supplies no attack probability.

## Queue and interruption

Propose one input slot and one result slot sharing **one outstanding permit** per active counter scope. A single worker moves the permit through empty, ready, evaluating, result and empty. Pin one snapshot until release. No secondary backlog, flow queue or offline retry store. Consume locally and discard immediately. Until privacy review permits any buffering, restrict this design to synthetic fixtures.

- Reserve before reading or assigning a sequence. If busy, refuse the newest offer, preserve the occupied slot, count one capacity refusal and flag a gap before the next observation. Never overwrite an unconsumed result. If an already numbered event is lost, fence the stream until N01 reconciliation. Never skip a sequence.
- Track attempted, admitted, refused-full, rejected, consumed, discarded and occupied per scope. Require `attempted = admitted + refused-full + rejected` and `admitted = consumed + discarded + occupied`. Count a consumed abstention once. Record high-water occupancy, gap count, arithmetic failures and discard reasons separately. Saturate diagnostic counters at `u64::MAX`, latch loss of exact accounting and stop admission. Arithmetic failure never yields a scored value.
- Keep source loss distinct. Flow permits 1–64 locals, 0–256 tuples and 1–60,000 ms. The source skips excess new identities or overflowing tuple additions and marks partial with the corresponding reason. Reject excess tuples on receive. Reject overflowing profile sums. Preserve partial reason bits. Never rewrite authenticated bytes to signal local congestion.
- On revocation or expiry fence, cancel, invalidate and purge pending data immediately. On restart start empty and disarmed. Report interruption as unknown coverage. Volatile counts do not survive. Restore no grant, votes, reference or sequence from this queue. Require verified authority and external replay state or fresh enrollment after loss. Only a new authorized stream starts at one.
- N01 permits an identical last committed retry after reauthorization to return its existing receipt without rescoring. Reject changed bytes, older sequences, gaps and wrap. Only the external durable transaction can acknowledge a commit. A transient result issues no receipt. Leave persistence and reconnect to N05–N09.

## Proposed allocation limits

Assume one worker, one context, built-in defaults and one caller-provided fixed heap arena. Use 8-byte alignment, fixed tags, borrowed context and no per-event allocation. Include the borrowed numeric snapshot once in the working budget. These are design ceilings pending layout and allocator evidence.

| Region | Derivation | Bytes |
| --- | --- | ---: |
| Input | Seven `u64` fields in `MeasuredCounts` (56), availability and cutoff (16), evidence handle (32), ordered reasons (8), flags and padding (16) | 128 |
| Visible snapshot | 2,048 rows × five binary64 values × 8 | 81,920 |
| Scratch | One 2,048-element binary64 column. Sort in place, then reuse for absolute deviations | 16,384 |
| Result | Five contributions × (eight binary64 fields + 8 for tags and padding), plus 152 for scalar decision, cursor and handles | 512 |
| Control | Reserve 512 for fixed configuration and provenance digests, 256 for queue and cursor state, 256 for accounting | 1,024 |
| **Peak requested heap** | **One arena including all five regions. Zero additional requests during scoring** | **99,968** |

Keep large arrays off the stack. Propose **16 KiB incremental stack per worker** as a separate ceiling assuming at most 16 active frames averaging 1 KiB, including math and sort. Require bounded call depth and measure the deepest path. Do not infer stack use from source layout.

Outside the arena, budget the adapter separately. One counter and one flow receive buffer would reserve 1,024 + 65,536 = 66,560 bytes. In v1 the largest IPv6 layout is 107 header bytes including length, 64 × 17 address bytes, 256 × 72 tuple bytes and 32 tag bytes, or 19,659 bytes. Each tuple uses four tag bytes, two ports, four 64-bit fields and two IPv6 addresses. The parser still faces the full frame cap. Wire lengths exclude decoded vectors, strings, clones, authentication scratch and allocator overhead. Account separately for reference preparation, identity and approval records, snapshot replacement, OS services and concurrent instances. No unbounded caller cache can count as a bounded endpoint.

**Total native process RSS remains unknown.** Apply the proposed heap and stack ceilings independently on macOS arm64, Windows x64, Linux x64 and each mobile target under review. Set a separate native resident-memory budget per target with Q03 before qualification. Record unmeasured targets as blocked. Neither the report's M2 target nor this arithmetic establishes a 4 MiB process limit.

## Evidence plan after approval

Freeze authorized synthetic [N01 cases](https://github.com/DrishtiNet/DrishtiNet/blob/7e06964c17db283006c3a2d8d8ec5873f74a9b89/docs/danie/DANIE_15_1_NANO_FIXTURES.json), exact bytes, scope aliases, logical timestamps, snapshot digests, initial cursor and a serial schedule of offers, drains, withdrawals and restarts. Compare with Python at each step. Repeat from clean state and across targets. Compare ordered decision fields, numeric projections, reasons, cursor, occupancy and loss counters. Hash canonical fixture output without host timing or allocation samples. Record the first divergence.

| Case | Required outcome |
| --- | --- |
| Complete zero target after 119 then 120 approved zero rows | Warming then D = 0. No implicit reference update. |
| Votes at 0.5, 0.5, 0.25 then below 0.25 in a policy fixture | Open on the third, clear on the fourth. Insert a gap before the third to prevent opening. |
| Duplicate JSON key, 1,025 bytes, count 2^63, reversed interval, bad proof | Reject before queue admission. No sequence, cursor or receipt change. |
| Flow length mismatch, bad tag, 257 tuples, complete with loss bits or unavailable with a tuple | Reject. A valid partial window with loss exposes volume only. |
| Hold first result, offer twice, drain once | Two full refusals, one consumption, high-water one, no overwritten evidence. |
| Interrupt each occupied state, replay a committed retry, change one byte, withdraw during evaluation | No stale output, duplicate effect or inherited permission. Reject substitution. |

1. Pin source SHA, lockfile and fixture hashes, Python and Rust versions, target triple, release flags, allocator, executable hash, OS build, physical hardware and permissions. Record exact commands, workloads, repetitions, raw output, failures and limitations in the [implementation record](../IMPLEMENTATION_STATUS.md).
2. In a dedicated harness count allocation, reallocation, free, failure, live requested bytes and peak by owner. Include initialization and teardown. Exercise cold start, steady state, maximum references, malformed input, saturation and restart. Inject allocation failure. Require fail-closed behavior, no leaks and no hidden hot-path allocation. Check actual sizes, alignment and capacity on each target.
3. Measure worker stack high-water against an idle harness using target instrumentation. Record reserved and committed stack separately. In a separate native run collect idle, steady and peak process residency with OS counters. Record units, sampling period and peak method. Label Windows working set and mobile footprint by their native definitions. Keep absolute peaks and raw traces. Never substitute an idle delta for total RSS.

## Reference checks on 2026-12-18

From `backend/`, run `.venv/bin/python -B -m unittest discover -s tests -p "$module.py" -q` separately for each module. At the baseline above, `test_danie_ecrnd` passed 17 tests and `test_danie_deferred_counter_scoring` passed 9. A combined interpreter had loaded Torch before the import isolation tests and failed two assertions. The separate runs match the repository CI procedure.

The five proposed regions sum to 99,968 bytes. This checks the arithmetic only. The existing Python tests supply no Rust allocation, parity or device measurements.

## Open decisions before implementation

- **Algorithm owner** must approve the D-only subset, snapshot supplier and cursor mapping. Supply pinned Python vectors including odd and even medians, counts above 2^53, threshold neighbors and rounding ties. Resolve portable `log1p` and `exp` behavior, operation order and acceptable intermediate error. Require identical decisions and published projections. No independent approximation or retuned threshold.
- **Privacy and N01 owners** must decide whether the permit, transformed rows, votes, digests and derived result require separate retention grants. Specify custody, age, purge and approved reference provisioning across sessions. Without approval keep derived history disabled. Expose only decision code, class and time in local status. Keep addresses, keys, identifiers and evidence out of diagnostics.
- **Architecture and platform owners** must accept the one-permit loss policy, review layout arithmetic and bound caller memory, approve per-target measurement plans and name the RSS budget owners. Record the decision against the exact revision in #20. Keep N01 and its C01 dependency visible. Require implementation parity, negative cases and physical resource evidence separately before qualification.

[PROTOCOL]: Update this header on change, then check AGENTS.md
