# L21 pilot capacity and limitations agreement

Complete this agreement for one final signed and notarized installer SHA-256. Use the capacity evidence and qualified workflows for that exact digest and target. Keep partner identity, device and interface identifiers, scope approvals, and signatures in the restricted consent record. Use opaque references in this agreement. [Pilot approval](L21_VALIDATED_CLAIMS.md#pilot-approval) · [Design-partner consent](L21_DESIGN_PARTNER_CONSENT.md)

For every required field without evidence, enter `blocked` with the specific missing evidence and its owner. A blank or blocked required field prevents pilot start. In the workflow table, enter `excluded` for workflows outside the proposed scope. Support only workflows with passing evidence and private scope approval.

## Candidate and approved target

| Required field | Entry |
| --- | --- |
| Signed installer filename and version, expected and observed full SHA-256 | |
| Authenticated signed manifest and L20 gate evidence references | |
| Approved Mac model and Apple Silicon chip, RAM, SSD and minimum free space | |
| Approved macOS version and build for each target | |
| Private scope approval and consent record reference | |

## Measured workload profile

Use the L19 physical reference profile with Apple Silicon, 8 GiB RAM, SSD, CPU inference, and the optional LLM disabled. Record exact hardware, macOS build, free space, power mode, background load, and network policy. Use the L19 budget table for targets and the handoff matrix for acceptance. Keep configured limits, measured results, and agreed partner bounds distinct. [L19 candidate evidence](L19_QUALIFICATION.md#bind-the-evidence-to-the-candidate) · [L19 capacity fixtures and budgets](L19_QUALIFICATION.md#capacity-fixtures-and-budgets) · [L19 handoff matrix](L19_QUALIFICATION.md#handoff-matrix)

| Required measurement | Observed result and comparison with applicable L19 budget | Redacted evidence reference or blocked reason and owner |
| --- | --- | --- |
| Exact physical Mac and run profile, fixture versions and hashes, UTC windows | | |
| A sustained baseline and sustained B synthetic ingestion. Record endpoint count, topology size, event rate and duration, offered, committed, queued and dropped counts, durable ACK, and UI freshness | | |
| C import boundary and overload burst. Record accepted and rejected inputs, queue and temporary storage peaks, visible gaps and degradation, cancellation, and recovery | | |
| Cold and warm launch and readiness, query, graph rebuild and applicable forecast timing, and graceful quit. Include applicable sample counts, p50/p95 and maximum | | |
| Idle and active CPU, whole-process-tree memory, disk growth and retention projection, package size, and matched paused and active battery measurements | | |
| Configured and observed limits for import, query, graph and paths, queue and spool, workspace and free space, forecast and simulation admission, deadlines, and time to exit | | |

## Partner workload bounds

Set the per-device and pilot-wide bounds within the measured workload and observation windows. Use A to bound sustained local monitoring. Use B for synthetic ingestion evidence and C for short overload and import boundary evidence. [Supported capacity](L21_VALIDATED_CLAIMS.md#supported-capacity)

| Required bound | Agreed limit | Evidence reference or blocked reason and owner |
| --- | --- | --- |
| Total devices, simultaneous devices, monitored endpoints and interfaces per device | | |
| Sustained and peak event rates, durations, and concurrent imports or analytics | | |
| Import size and frequency, inventory assets and edges, and query or graph result size | | |
| Retention, workspace quota, free-space floor, and temporary, export and backup storage | | |
| Pilot support capacity and private escalation route reference | | |

## Workflows and coverage

Record each proposed workflow separately with its exact scope, redacted evidence reference, and applicable limitations. Candidate workflows include offline local workspace, native import, consented monitoring and history, graph and conditional exposure, experimental forecast, keyed advisory lookup, read-only preview and simulation, export, and backup and restore. [Pilot claims and evidence](L21_VALIDATED_CLAIMS.md)

| Proposed workflow and scoped use | Passing evidence reference, `excluded`, or blocked reason and owner | Applicable limitations and observed coverage gaps |
| --- | --- | --- |
| | | |

- Monitoring counts bytes and packets on one consented macOS interface. Coverage is limited to observed intervals. Report missing samples as gaps and distinguish them from sampled zero. Interface counters provide no per-endpoint, per-flow, payload, or LAN-wide visibility.
- Graph and financial projections depend on stored connections and available valuations. Record truncation, unpriced targets, and the loss assumption. Forecast scores are experimental and uncalibrated. Advisory coverage depends on the installed pack and verified version evidence. Pack import requires a qualified keyed digest. Simulations are read-only previews. Recovery is limited to the evidenced restore point and requires the original key for encrypted backups.

## Stop thresholds

Set a limit and observation window for each applicable threshold, with a redacted evidence reference. Record `excluded` for thresholds tied solely to excluded workflows. Pause the affected workflow on a breach, preserve permitted evidence, and escalate through the private route. Resume within the authorized scope after the stop condition clears and evidence confirms recovery. Obtain fresh consent for a new monitoring session.

| Threshold to agree | Limit, observation window, and evidence reference or blocked reason and owner |
| --- | --- |
| Input rate, burst duration, workload size, and concurrent work | |
| Queue and spool depth, dropped or rejected input, and maximum visible coverage gap | |
| CPU, memory, disk growth, free-space floor, and applicable battery threshold | |
| Durable ACK, UI freshness or responsiveness, and cancellation or recovery time | |

Stop immediately on a candidate digest mismatch, withdrawn or expired permission, a security or data integrity failure, an unexpected off-host attempt, or an unexplained coverage gap. Record the stop and disposition in the private pilot record. A new digest, device, or workflow requires fresh written authorization. [L19 acceptance](L19_QUALIFICATION.md#handoff-matrix) · [Consent and withdrawal](L21_DESIGN_PARTNER_CONSENT.md#withdrawal)
