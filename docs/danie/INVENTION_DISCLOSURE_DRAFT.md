# Scoped observation availability and renewal

Technical disclosure draft for internal review · 2026-12-03

## Problem

Authenticated endpoint data can reach a workstation after the observation interval, be retried after an uncertain commit, or outlive the approval under which it was collected. Matching only timestamps and endpoint identifiers cannot determine whether evidence was eligible for a past decision. Network address matches by themselves also leave device identity ambiguous.

## Implemented mechanism

An independently consented counter or flow source binds its workspace, organization, installation, endpoint, enrolled credential, runtime and writer generations, policy, interface and addresses to a stable authorization. The endpoint signs a fresh broker offer for a bounded lease. A transaction checks the current authority and replaces the old lease. The proof digest and receipt support retry within the still-current lease. Report challenges identify that lease. The store checks its validity and links the accepted source observation to one evidence record.

Timing witnesses carry bounded uncertainty and post-commit availability. A prospective slot freezes a compatible prior vector and approval lineage before the target. A retrospective projection admits only evidence visible by its explicit cutoff. For a mixed component evaluation the guaranteed flow interval must contain the entire counter clock envelope. Its result retains separate evidence and consent identifiers for the two sources. A stored topology checkpoint preserves its own saved time.

An advisory incident derives its identity from the counter evidence that opened it. The alert decision key includes the verified credential revision, so credential rotation can restart the source sequence while the earlier incident and outbox remain addressable. The writer commits the opening evidence, decision and outbox together. [Counter admission and migration contract](../DANIE_BACKEND_API.md#post-desktopv1daniecounters)

The built-in counter calculation uses the model lineage, ordered reference documents and predecessor from one bounded read snapshot. Publication compares those inputs against the write transaction and checks the current grant, writer token and time limits. Changed inputs require a fresh bounded snapshot. The receipt names the evidence after the evidence and decision commit together. [Transaction boundary](../../backend/app/local_runtime/danie_runtime/counter_scoring.py)

A separately selected deferred protocol pins nonrenewing consent to its active grant. It commits the counter evidence and a bounded pending job before acknowledging the exact frame. The worker publishes D only after checking the current consent deadline, pinned inputs and predecessor. A historical read binds the original frame digest to the same active authorization. A missing receipt permits a fresh sample only after the old challenge ends and the durable sequence remains below its requested sequence. The laboratory fixture verifies this mechanism with synthetic inputs. [Deferred admission and receipt contract](../DANIE_BACKEND_API.md#deferred-d-on-a-macos-counter-listener)

```mermaid
sequenceDiagram
    participant Operator
    participant Broker as Native broker
    participant Endpoint
    participant Store as Private engine and leased workspace
    Operator->>Broker: Approve enrolled source and lease limits
    Broker->>Store: Request offer within the current authorization
    Store-->>Broker: Exact scope, previous lease, nonce and expiry
    Broker->>Endpoint: Offer over pinned transport
    Endpoint-->>Broker: Signed proof for the approved scope
    Broker->>Store: Commit proof
    Store-->>Broker: Durable current lease receipt
    Endpoint->>Broker: Lease-bound signed observation
    Broker->>Store: Validate scope and link evidence to receipt
    Store-->>Broker: Scoped evidence ID and availability
```

## Review scope

| Technical element to review | Evidence in the local source |
| --- | --- |
| Stable authorization with source-specific lease proofs, exact replay and old lease fencing | [Renewal implementation](../../backend/app/local_runtime/danie_runtime/monitoring_renewal.py) · [Schema and triggers](../../backend/app/local_runtime/danie_renewal_schema.py) |
| Prospective issuance and retrospective inclusion bound to evidence visibility | [Certification and admission contracts](../DANIE_BACKEND_API.md#post-desktopv1danieprediction) |
| Dual-source interval containment, score abstention and provenance | [Fusion projection](../../frontend/src-tauri/src/danie_fusion.rs) · [Twin projection](../../backend/app/local_runtime/danie_twin/observed.py) |
| Implementation and build milestones | Merged PR #12 at `6a5c90f088b82e0f5995e6179b3aa69457913ad1`, merged PR #15 baseline `5fbd9cf0101fd525325aa4b7b689d9be7606594e`, and tenth isolated executable tree `8f8b800ec9c6fd4db0a791f09cf7f005cbde2c8a`. [Verification tracker](../IMPLEMENTATION_STATUS.md#active-engineering-goal-after-pr-15) |

Alternatives to compare include source-local receipt logs versus one writer, record timestamps versus durable availability witnesses, short fixed reapproval versus renewable scoped authority, and model-local abstention versus a shared eligibility contract. Compare the combinations in the table against dated technical disclosures. NIST work covers separation of device and user authorization. SPAKE2 and TLS exporter channel binding supply established underlying techniques. TESSERACT addresses evaluation time and population bias in a different security task. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) · [RFC 9382](https://www.rfc-editor.org/rfc/rfc9382) · [RFC 9266](https://www.rfc-editor.org/rfc/rfc9266) · [TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury)

## Records to establish before external review

| Record | State |
| --- | --- |
| Contributors and their specific technical contributions | Pending verification against dated commits, notes and prototypes. |
| Conception, first working embodiment and disclosure dates | This draft records the candidate and draft date. Earlier dates require repository and operator records. |
| Ownership, assignment and third-party dependencies | Pending authorized review of agreements and applicable licenses. |
| Prior-art coverage and candidate claim scope | Pending professional review of dated references, claim elements and disclosures. |
| Filing and distribution authorization | Internal draft only. |

The experiments document behavior in controlled fixtures. Independent dataset and installed-device evidence remain pending. Novelty, inventorship and patentability await professional review.
