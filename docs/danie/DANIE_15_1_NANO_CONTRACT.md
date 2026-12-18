# DANIE Nano endpoint capability and trust contract

[N01 #17](https://github.com/DrishtiNet/DrishtiNet/issues/17) proposes a standalone native endpoint that observes one approved interface on an authorized device. This is a design for review. It adds no runtime, privileged service, kernel hook, network admission or automatic enforcement. The [F01 crosswalk](DANIE_15_1_REPORT_CROSSWALK.md) places N01 after F01 and C01. **Qualification remains blocked on C01.**

## Existing boundaries at schema 22

| Source | What it provides | Limit on reuse |
| --- | --- | --- |
| [Legacy Python collector](../../agent/drishti_watch.py) | `drishti_watch.py` signs in at `/api/auth/login` with environment credentials. It posts LAN inventory from the ARP table and local host to `/api/live/devices`. Optional Scapy observation posts DNS names to `/api/live/check`. Reporting uses a bearer token and stops on 401 or 403. | No Nano identity, consent or control channel. Never import these credentials, start the collector or fall back to its routes. |
| [Counter codec](../../frontend/src-tauri/danie-counter/src/lib.rs) | Encodes and parses v1 aggregate JSON. The caller supplies signature hex. `decide_send` suppresses a frame when the source denies access or lacks a measurement. | Parsing checks shape and ranges. [Native signing](../../frontend/src-tauri/src/endpoint_counter_wire.rs) and [peer verification](../../backend/app/local_runtime/endpoint_counter_contract.py) are separate. |
| [Flow codec](../../frontend/src-tauri/danie-flow/src/envelope.rs) | `danie-flow-v1` authenticates a length-prefixed `DNFL` frame with HMAC-SHA256 using a caller-supplied 32-byte secret. Admission checks key ID, workspace and generation. | This fixture key conveys no enrollment or control authority. The [native peer path](../../frontend/src-tauri/src/endpoint_flow_wire.rs) has distinct permission, clock and report proofs. |
| [Flow source](../../frontend/src-tauri/danie-flow/src/source.rs) | Aggregates fixture headers. A retired or unapproved adapter examines zero frames. Native BPF qualification is `BLOCKED`. | No live capture or platform qualification follows from fixture output. |

## Proposed identity and authority

Start unbound with every capability off. The native endpoint owns the approval record and asks the OS for the minimum access needed. The receiver independently checks its own registry. Treat renderer input, network addresses, restored state and claims inside an event as untrusted.

| Rule | Required decision |
| --- | --- |
| `N01-LOCAL` | The device owner selects an account-free local workspace and controls its records. Use a fresh opaque endpoint UUID and installation credential scoped to that workspace. Allow only local processing and explicitly approved local retention. Reject remote control, upload and enterprise credentials. Local use requires no tenant or connection. |
| `N01-ENTERPRISE` | Require an explicit mode change, device owner approval and an authorized tenant operator. Verify the invitation, host root, pin, address, protocol, fresh proof of key possession and human confirmation before binding a distinct identity to one tenant, workspace and receiver. The tenant custodian controls accepted copies under the displayed retention terms. Pairing alone grants no collection or transfer. |
| `N01-IDENTITY` | Resolve the active endpoint, key ID and fingerprint from the installation and mode binding. Reject unknown, pending, retired or mismatched credentials. Never derive identity from a hostname, MAC, IP, serial number or browser account. Keep keys in native custody. Never share an identity, queue, grant or replay state across modes or tenants. |
| `N01-ROTATE` | Fence work during rotation. Require proof from both keys over the same fresh scoped challenge and a matching commit receipt. Retire the old credential and all its grants. On loss, compromise, reinstall, restore without current state or change of owner or tenant, retire the binding and require fresh enrollment with a new identity. No restored approval survives. |

### Grants

**`N01-GRANT`** requires an affirmative native decision for each operation. Show the owner the purpose, data fields, source, destination, custodian, limits, end time and withdrawal path before approval. Record a unique grant ID, approver, mode, tenant if applicable, workspace, endpoint, credential, policy revision, writer generation, source session, interface, approved local address set for flow, capability, recipient, start and expiry. Bind retention limits to each storage decision. Keep this record outside the event payload.

| Capability | Exact authority |
| --- | --- |
| `counter` | Read aggregate packet and byte deltas on the named interface. |
| `flow` | Read narrow directional TCP/UDP metadata on that interface for the approved local addresses. |
| `retain` | Store one named evidence class at one named location, including any offline queue. Require separate approval per location. |
| `transfer` | Send one named evidence class to the enrolled enterprise receiver. Require matching tenant authorization and receiver retention terms before dispatch. |

**`N01-SCOPE`** requires the intersection of current OS permission, owner grants and applicable tenant policy. Recheck before reading, sealing, storing, sending, retrying and committing. Match every applicable binding exactly. Reject missing, ambiguous, broader or stale authority. A counter grant cannot authorize flow. Storage cannot authorize upload. A narrower policy takes effect immediately. Expansion, renewal or a changed interface, address set, mode, generation or recipient requires fresh approval. Never migrate queued data to a replacement grant.

**`N01-EXPIRY`** uses UTC milliseconds and half-open validity `start_ms <= now_ms < expires_ms`. Require the entire observation window within the grant and complete it before authorization lapses. Use the earliest credential, grant, session or policy deadline. Cap elapsed operation time with a monotonic deadline. Reject future starts, expired authority, clock rollback or unavailable trustworthy time. Disconnect, restart and retry cannot extend a deadline.

## Proposed event admission v1

Use the existing codec layouts unchanged. Bind the negotiated version, event class, sender and receiver roles, enrollment, grants, generation, session and exact event bytes to the authenticated exchange. Resolve absent scope fields from that verified context. Never append grant fields to a frozen v1 frame. Local processing uses the same scope checks against native state. A parsed event alone cannot establish authority.

| Rule | Accept only when all conditions hold |
| --- | --- |
| `N01-FRAME` | Read one bounded frame. Check declared and actual sizes before allocating variable fields. Reject empty, truncated, oversized, trailing, duplicate, unknown or wrong-type input and unsupported versions. Never retry a failed parse as another format. |
| `N01-COUNTER` | At most **1024 bytes** of JSON. Require exactly `version=1`, `evidence=aggregate_counters`, lowercase `endpoint_id` UUID in codec form, `sequence` in 1…2⁶³−1, `0 <= interval_start_ms < interval_end_ms <= 2^53-1`, `rx_packets`, `tx_packets`, `rx_bytes`, `tx_bytes` each in 0…2⁶³−1 and `signature` in lowercase hex for 8–72 bytes. Verify the actual signature against the active key and challenge. Exclude transport control traffic. The counter codec checks time order without a 60-second duration cap. |
| `N01-FLOW` | At most **65536 bytes** including the four-byte total length and 32-byte tag. Require `DNFL`, version 1, source kind 1, matching nonzero workspace, endpoint and key IDs, positive policy revision, generation and interface index, sequence, coverage and reasons. Require 1–64 approved local addresses and 0–256 tuples, each list unique and in codec order. Require `0 < end_ms - start_ms <= 60000` (60 seconds). Validate the tag and scope. |
| `N01-TUPLE` | Require same-family unicast IP addresses and ports, TCP or UDP, exactly one local end, outbound for a local source and inbound for a local destination. Require positive packet count and observed captured-byte sum and `start_ms <= first_ms <= last_ms < end_ms`. Reject duplicate tuple identities. |
| `N01-COVERAGE` | Complete requires zero reason bits. Partial requires at least one codec reason. Unavailable requires zero reasons and zero tuples. Preserve loss, truncation, unsupported input and overflow as partial coverage. A source drops excess distinct tuples and marks overflow. Reject a received 257th tuple. Never interpret missing evidence as measured zero. |
| `N01-MINIMIZE` | Admit only the fields above and required protocol metadata. Exclude payloads, raw packets, DNS names, LAN inventory, process details, user names and secrets. Keep addresses and ports out of counters, diagnostics and rejection logs. Expose only the decision code, evidence class and time for local status. |

**`N01-SEQUENCE`** starts each authorized event stream at 1. Scope it to the binding, grant, generation, session and class. Accept only the next sequence through 2⁶³−1. The flow wire format carries unsigned 64-bit values. Apply the narrower stream limit before [SQLite intake](../../backend/app/local_runtime/danie_flows/intake.py).

Commit the event, sequence and receipt atomically before acknowledging durable storage. For a lost receipt, after all authority checks, return only the existing receipt for identical bytes at the last committed sequence. Never insert or count them twice. Reject changed bytes at the same sequence, older values, gaps and wraparound. A sender holds one in-flight event per stream and releases it only on a matching durable receipt or mandatory discard. A transient local view produces no durable receipt.

## Proposed enterprise control v1

**`N01-CONTROL`** permits only a receiver-to-endpoint `revoke` for one active grant or `ack` for one outstanding event. A revoke retires that grant and dependent operations. An acknowledgment names the event class, sequence and exact frame digest and confirms durable commit. Reject every other operation, including grant creation, start, renewal, policy expansion, shell commands, isolation and firewall changes. Local withdrawal never requires a remote message.

**`N01-BOUND`** limits one control record to **1024 bytes** including its length and authentication data. This is a proposed independent limit. Require one exact record with version 1, operation, sender role and ID, receiver endpoint ID, tenant, workspace, credential ID, grant ID, policy revision, generation, session ID, control sequence, issue and expiry times and authentication proof. Only `ack` carries the three event selectors. Use registered opaque IDs, positive integer revisions, generations and sequences, and integer UTC milliseconds. Reject missing, extra, repeated or trailing fields, nested commands and batches. Apply the frame checks before dispatch.

**`N01-AUTH`** requires a confidential authenticated channel to the enrolled peer and proof covering the complete record and negotiated context under the authorized control role. Reject a wrong direction, event credential used as control authority, failed proof, unapproved profile or downgrade. An authenticated sender cannot override local policy. The exact encoding, proof format and fit within the bound require C01 review. No custom primitive or fallback is authorized.

**`N01-REPLAY`** requires `issued_ms <= now_ms < expires_ms` and a positive lifetime of at most 60000 ms. Require current scope and an increasing control sequence strictly above the durable high-water mark for this binding, generation, session and direction, initially zero. Commit the mark and effect together. Reject duplicates, stale sessions, rollback, wraparound and mismatched receipts without changing state. Never apply the event retry exception to a control. To repeat a receipt, issue a fresh control for the same committed bytes.

## Retention, withdrawal and interruption

| Rule | Required transition |
| --- | --- |
| `N01-RETENTION` | Default to transient processing and discard the window after use. Each custodian must enforce approved positive age, byte and record caps. Reject storage with any cap absent. Expire each copy at the earliest of window end plus approved age, storage grant expiry and policy cutoff. Purge on expiry and before access after restart. Retry and receipt never restart age. Stop writes at capacity after purging expired records. Report a gap. |
| `N01-REVOKE` | On withdrawal, expiry or binding retirement, fence the affected source immediately, cancel pending sends and retries, discard uncommitted windows and purge affected endpoint queues. Retire dependent grants. Purge retained copies when their storage authority ends. Keep only the minimum revocation and sequence state needed to reject stale authority until the binding can no longer be used. An independent grant remains scoped to its original purpose. |
| `N01-OFFLINE` | Local grants continue within their limits. Without a current verifiable enterprise authorization, suspend enterprise collection and delivery. Queue only with explicit offline retention authority, remaining capacity and approved protected storage. Otherwise discard pending evidence. On reconnect authenticate again, reconcile revocations first, then recheck scope, time and sequence before any retry. Never backfill expired intervals or relabel old evidence. |
| `N01-DEGRADED` | If flow permission is absent, examine zero flow frames. Report `counter_only` only with independent valid counter authority, otherwise `unavailable`. A retired source stays `retired`. Missing measurements or inseparable control traffic produce no counter frame. If key custody, time, policy, replay state or required storage is untrustworthy, stop the affected operation and show the reason. Require fresh authority after state loss. |

The enterprise receiver enforces revocation at intake even while the endpoint is unreachable. An offline endpoint cannot know of a remote withdrawal until it reconnects. Its existing authorization still expires locally. Local withdrawal blocks dispatch immediately. It cannot recall an accepted copy. The named tenant custodian must enforce its storage deadline and process deletion requests. Never report remote deletion without confirmation.

## Threat model and fixture decisions

| Threat across a boundary | Required defense and remaining exposure |
| --- | --- |
| A renderer, legacy client or tenant requests broader access. | Native approval and independent receiver scope checks prevent inherited grants. A compromised authorized process or local administrator can still see plaintext in use. |
| A relay substitutes a host, changes a message, replays a receipt or strips a required profile. | Check the enrolled peer, authenticated roles, exact bytes, freshness and durable sequence before effects. An attacker can still interrupt delivery. |
| A former peer restores a queue or reuses a retired key. | Reconcile current authority before replay. Deny uncertain state. A valid signature alone cannot prove that the observation is truthful. |
| A sender floods frames or uses metadata to track a device. | Bound parsing, queue capacity and retention. Separate identities by scope. Approved flow addresses and timing still expose communication patterns to the custodian. |

The [companion fixtures](DANIE_15_1_NANO_FIXTURES.json) describe synthetic decisions. Use the stable `N01-*` rule IDs above independently of issue numbers, report aliases and codec error strings. Start each case with explicit authority and state. Accept only if every applicable rule passes. For rejection, isolate one failed rule and assert no unauthorized read, publication, receipt or sequence advance. For withdrawal and degradation, assert the required stop and discard effects. These cases supply no runtime or hardware evidence.

## Open dependencies

[C01 #8](https://github.com/DrishtiNet/DrishtiNet/issues/8) tracks candidate suites and existing key custody. [F05 #3](https://github.com/DrishtiNet/DrishtiNet/issues/3) tracks the outstanding pairing dependency. Keep the production protocol blocked pending reviewed library pins, licenses and platform support, authenticated transcript and downgrade rules, key custody, rotation and recovery, hardware evidence where required, independent review and positive and negative interoperability evidence. No PQC deployment, FIPS validation, Secure Enclave or TPM guarantee follows from this design.

[N05](https://github.com/DrishtiNet/DrishtiNet/issues/16) and [N06](https://github.com/DrishtiNet/DrishtiNet/issues/21) own protected offline records and integrity. [N07](https://github.com/DrishtiNet/DrishtiNet/issues/25) and [N09](https://github.com/DrishtiNet/DrishtiNet/issues/23) own extended retention and synchronization. Keep offline persistence disabled until those requirements are met. The [implementation record](../IMPLEMENTATION_STATUS.md) remains authoritative for qualification.

[PROTOCOL]: Update this header on change, then check AGENTS.md
