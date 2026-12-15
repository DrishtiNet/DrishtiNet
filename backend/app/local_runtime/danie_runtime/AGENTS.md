# backend/app/local_runtime/danie_runtime/

> L2 | Parent: [Local runtime](../AGENTS.md)

`coordinator.py` verifies the shared signed counter transcript under a version-bound challenge. It provides evidence, predecessor and decision operations to both admission paths. Alert votes carry over from a contiguous signed predecessor under the same grant, credential and served model. A laboratory incident derives its identity from the opening counter evidence and is scoped to the verified credential revision.

`counter_scoring.py` snapshots the bounded built-in reference rows or verified custom artifact for signed v1. Its scorer builds memory and evaluates D outside SQLite transactions. Publication rechecks the current lease, model lineage, exact reference or custom artifact and qualifying seal, and predecessor. It commits the counter, replay checkpoint, evidence, D-profile decision, incident and outbox before acknowledging. Compatibility calls without a broker clock retain transactional scoring.

`deferred_counter_admission.py` commits a v2 counter, exact signed frame digest and pending D job under one grant. Receipt reads require a fresh challenge of the same version, authorization and enrolled credential.

`deferred_counter_queue.py` fixes one receipt protocol per grant. It bounds pending jobs, selects one ordered head per credential and verifies exact scoped admission and terminal receipts. Retained evidence owns the lifetime of its queue record.

`deferred_counter_scoring.py` copies pinned built-in D inputs before unlocked scoring. It rechecks active authority, model lineage, reference digest, configuration and predecessor before publishing D and its receipt in one transaction. A stale input records typed unavailability.

`deferred_counter_worker.py` wakes on committed v2 evidence and processes ordered credential heads outside the capture admission queue. It retries transient storage failures and stops before the writer lease retires.

`counter_coverage.py` records a separate inbox health warning from a positive gap between adjacent signed counters in the same grant. The warning cites retained evidence and preserves later human review. It exposes no security score or OS notification.

`authorization.py` binds two recorded approvals to the active credential and writer generation. It creates and retires monitoring periods and issues version-bound challenges for the frozen counter transcript. Clocked intake rolls a signing challenge early enough for its proof exchange. One predecessor remains eligible for exact retry until its original deadline under the same lease. Renewed leases rotate report nonces.

`monitoring_renewal.py` validates scope-bound, signed renewal bindings. It replaces a live lease atomically and fences report admission to the current lease generation. Receipt replay requires the same proof.

`counter_broker.py` verifies bounded signed frames from the private Rust broker. It selects the atomic v1 or durable deferred v2 publisher by the current challenge version.

`counter_admission.py` bounds authenticated counter submissions by endpoint, serializes admitted commits in arrival order and retains the active writer slot through cancellation.

`peer_permission.py` verifies one endpoint-signed counter and local-retention permission proof after native host approval. The proof binds the enrolled key, workspace, runtime and writer generations, and current authorization period if present. Retirement clears both approvals. Flow, export and learning are separate permissions.

`reference.py` approves eligible retained counters up to an exact committed sequence in the current period. The recorded D policy excludes at-threshold or higher scores from approval and retained reference counts. The scorer copies the original ordered reference documents up to the workspace evidence quota and rebuilds the configured memory window. Prospective reads also require a post-commit approval observation and the exact device, credential, source session, grant and policy.

`counter_cadence.py` selects future counter slots on the broker clock. An authenticated offset interval must cover the entire observation before the broker uses it as a reference or matches it to a target.

`counter_clock.py` verifies a nonce-bound P-256 timing proof at each counter boundary. Consecutive compatible observations certify the signed interval for one native collection session.

`prospective.py` records certified timing, freezes approved reference and persistence predictions before the named target, and matches eligible targets once. Shadow reads require an observed commit before publishing a retained residual.

`fusion_shadow.py` reads D and P scores for the exact same certified counter. The original request remains compatible.

`fusion_aligned.py` serves cutoff-scoped v2 profiles. It requires a complete, certified five-second flow window whose guaranteed duration encloses the counter target’s full uncertainty interval.


`flow_grants.py` verifies host and endpoint consent for TCP and UDP metadata and retention. Source scope and challenges bind the live flow period, source session and writer generation.

`flow_clock.py` verifies one-use clock samples on the active flow grant. The post-window signature covers the exact metadata digest. A recent preceding anchor must be from the same native collection.

`endpoint_flow.py` commits signed metadata, the replay checkpoint and any timing certificate in one transaction. A subsequent observation records when the broker saw the commit.

`flow_reads.py` reads retained flow history and builds a bounded cutoff-visible graph from committed flow links. The Twin read checks certified bounds and post-commit witnesses when present and includes the exact grant and credential provenance. A trailing capture gap marks coverage partial and retains the older observed edges. Remote addresses remain unknown identities.

`flow_shadow.py` reads one cutoff-visible window and earlier complete observations from the active endpoint flow grant. It returns uncalibrated G novelty with evidence IDs, bounds, and abstention reasons. The v2 fusion reader requires numerical bounds and post-commit witnesses for both target and references without changing workspace state.

`flows.py` refuses attribution of local interface observations to enrolled peers. The local history store retains the original window, session and coverage.

`intelligence.py` reports graphs from authenticated cutoff-visible endpoint flow. Counter, local flow and imported evidence supply no edges. Endpoint expiry atomically purges evidence and scoped derived records. A repeated expiry repairs derived records left by older tombstones. The D profile remains laboratory-only.

`reads.py` reports the first retained counter only when evidence links to the active authorization period.

`counter_history.py` pages retained authenticated counter aggregates in descending evidence order. It pins the workspace and live lease, joins the original approval and exposes gaps between retained observations without exposing signed frames.

`fleet.py` joins active counter and flow authority to the latest separately admitted evidence in one bounded workspace snapshot. It excludes registrations, stale observations, and expired leases from recent complete coverage.

`review.py` gives the v1 inbox an ascending keyset cursor. V2 adds a generation-bound insertion watermark and a complete count of eligible retained rows at each read. Evidence joins the exact counter authorization and workspace. Native review binds its receipt to the installation, incident and action.

`notifications.py` leases one outbox row at a time and fences platform receipts by generation, expiry and claim token. Acceptance schedules bounded reconciliation. Delivery requires platform evidence. A scoped navigation read resolves a notification to its incident.

`training.py` scopes native training consent to an exact approved cutoff. It builds one cancellable candidate from cutoff-visible certified counters with committed scores below the alert threshold. Evaluation matches the manifest and candidate digests from a separate native approval. Revalidation excludes previously admitted high-deviation evidence before build, evaluation or activation.

`model_activation.py` claims independent laboratory holdout evidence before scoring canonical D-profile artifacts outside the writer transaction. The candidate, baseline and built-in approval witnesses must predate validation. The final lease verifies the causal baseline, exact manifest and claim before sealing a terminal outcome. An interrupted claim grants no activation and an exact terminal retry reads the same seal. Rollback retires training approvals and restores the recorded predecessor.

`evaluation_schedule.py` binds two to four independent cohorts to an exact candidate and baseline for one live consent. It schedules one use of each cohort and records the plan digest and cycle in durable evaluation claims. A replacement runtime starts disarmed.

`evaluation_schedule_routes.py` verifies the exact reviewed plan, candidate, baseline and expiry on the private model route. It returns only redacted status and requires the exact schedule ID for stop.

`evaluation_schedule_worker.py` opens a short-lived writer connection for a due cycle and waits outside SQLite between cycles. Shutdown cancels and drains active evaluation before lease retirement.

`errors.py` carries stable runtime failure codes to the private broker.

`routes.py` admits private broker requests using the bound workspace and generation. It serves versioned peer status, independent counter and flow admission, native reference approval, notifications, incident review and laboratory model approval offers. The macOS deferred route supports an exact history selector. Recovery requires a new authorization.

`__init__.py` exports the coordinator, bounded observation projection and scoped inbox operations.

RustCrypto `spake2` performs native short-code confirmation. The eight-digit code does not authorize monitoring.

[PROTOCOL]: Update this header on change, then check AGENTS.md
