# DANIE Gatekeeper deployment and trust boundaries

[G01 #29](https://github.com/DrishtiNet/DrishtiNet/issues/29) proposes an optional enterprise service for one explicitly authorized network attachment at a time. **Design only. Independent threat review and qualification are BLOCKED.** This document adds no service, endpoint permission, policy engine or network change.

## Existing boundaries

The [F01 crosswalk](DANIE_15_1_REPORT_CROSSWALK.md) separates four profiles. The [application selector](../../backend/app/main.py) chooses between the two existing FastAPI profiles.

| Profile | Authority today | G01 boundary |
| --- | --- | --- |
| [Account-free desktop](../MASTER.md) | The native broker uses private IPv4 loopback, a [per-launch credential and generation](../../backend/app/local_runtime/broker_session.py) and a [local SQLite principal](../../backend/app/local_runtime/identity.py). | Keep startup, workspace reads, consented monitoring, recovery and offline use independent of enterprise enrollment, accounts, connectivity and admission. Never expose the engine to the LAN or send workspace history to Gatekeeper. |
| Legacy browser | [User and machine dependencies](../../backend/app/core/deps.py) authenticate separate credentials. [Network views](../../backend/app/api/net.py) read stored topology under the user's organization. | A browser role, agent token, organization ID or stored VLAN grants no device, gateway or issuer authority. Neither profile serves as a fallback for the other or for Gatekeeper. |

The [Nano contract](https://github.com/DrishtiNet/DrishtiNet/blob/7e06964c17db283006c3a2d8d8ec5873f74a9b89/docs/danie/DANIE_15_1_NANO_CONTRACT.md) is proposed in [PR #52](https://github.com/DrishtiNet/DrishtiNet/pull/52). Local pairing, installation, a monitoring grant, joining a network or importing a workspace never opts a device into either enterprise service.

## Deployment prerequisites

**`G01-DEPLOY`** starts disabled. Require written authority from the network owner for the tenant, site, network, segments, gateways, protected resources, address families, permitted decisions and operating period. Name the enrollment operator, policy issuer, admission reviewer, audit custodian and recovery contact. Require all of the following before considering managed admission.

- The owner provisions a separate Gatekeeper and an existing managed access controller. The controller can attest the live attachment, constrain access to the approved resources, expire an authorization locally and restore the owner's baseline. Provide independent operator access and a documented recovery procedure.
- Provision role-specific trust anchors through an independently authenticated administrative channel. Require protected key custody, trustworthy time, durable replay and revocation state, bounded intake, protected audit storage and an authenticated path for withdrawal.
- Record the owner's baseline for unapproved or expired access and the fallback for controller failure. Require evidence of coverage for every path to the protected resources. Restrict integration work to simulation or an explicitly authorized isolated test network.

Home, guest, public and third-party networks without this authority are out of scope. Exclude passive-only visibility, unmanaged routers, shared credentials, ambiguous attachments and unaccounted paths through bridges, tunnels or other interfaces. Never discover and commandeer an access point, intercept traffic, install endpoint firewall rules or change routes. Outside scope, leave connectivity to its owner.

## Who can authorize what

| Rule and principal | Required binding | Authority limit |
| --- | --- | --- |
| `G01-DEVICE` · device owner and tenant enrollment operator | Both confirm a scoped invitation, independently provisioned receiver identity and pin, and fresh proof of possession of a distinct enterprise device key. Register one opaque device ID, key fingerprint, tenant, workspace and receiver under N01. | The device can submit only approved evidence for itself. Its signature cannot attest the access network or issue policy. |
| `G01-GATEWAY` · network owner | Separately register each gateway ID and key for the exact tenant, site, network, segments and controller. Authenticate the gateway, controller and Gatekeeper as distinct roles, even when co-located. | A gateway proves its role on a named network. It cannot enroll devices, sign policy, substitute a failover peer or grant itself access. |
| `G01-ISSUER` · tenant policy authority | The owner delegates a distinct signing key a finite scope, lifetime and set of dispositions. Verify the delegation and signed policy against the pinned authority and current revocations. | Only this issuer can publish policy within the delegation. Reject self-delegation, unknown roles, conflicting policies, rollback and a changed digest at the same revision. |
| `G01-DECISION` · Gatekeeper and named human reviewer | Gatekeeper evaluates the verified inputs. A currently authorized reviewer must explicitly approve the exact proposed disposition, scope, evidence digest and deadline. Bind the approval to a single fresh request. | Only the owner's designated controller can consume the resulting decision for that attachment. Recheck authority at consumption. Require a separate operator action for any network effect. |

**`G01-SCOPE`** derives tenant and workspace from the authenticated enrollment registry before lookup. Intersect owner delegation, current policy, device grants and authenticated attachment. Require exact agreement on every shared field. Partition keys, policy revisions, evidence, queues, quotas, replay marks, decisions and audit access by tenant. Reject cross-tenant references before disclosing record existence. Never use a caller's tenant selector as authority.

Bind each policy to issuer, tenant, workspace, policy ID, increasing revision, digest, effective interval, eligible devices, gateways, networks, segments, family coverage, resource and service allowlist, evidence requirements, freshness limits, reviewers, permitted dispositions and maximum decision lifetime. Resolve membership to exact IDs at evaluation. Missing scope grants nothing. Persist the latest accepted revision per issuer and policy across restart.

## Consent and attachment

1. **`G01-CONSENT`** requires a separate affirmative native choice to participate in admission. Show the device owner the network, purpose, recipient, evidence classes, decision consequences, audit terms, expiry and withdrawal path. Record the approver, grant ID, scope, key, policy revision and interval. Decline leaves enterprise participation off. Enrollment alone permits no observation.
2. Apply `N01-GRANT` and `N01-SCOPE` separately for counter, flow, retention at each location and transfer. Require OS permission and both parties' current authority. Recheck before collection, dispatch, retry, intake and use. Require fresh approval for renewal, expansion or a changed binding. Keep Nano control limited to `ack` and `revoke`. Never encode admission or isolation as a Nano command.
3. **`G01-NETWORK`** requires mutual authentication and fresh proof of key possession over the same challenge and session context. Match the registered gateway's proof to the controller's authenticated record of the device key, attachment ID, network, segment, interface, address bindings, boot generation and session. Bind both proofs to the tenant, Gatekeeper audience, protocol and validity interval. Reject relayed proof from a different attachment. SSID, BSSID, MAC, ARP, neighbor discovery, IP, DNS and apparent gateway reachability are hints only. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) describes the limits of location-based trust.
4. **`G01-FAMILY`** requires the controller to account separately for IPv4 and IPv6 in both directions. Bind each enabled family to its approved addresses, prefixes, routes and equivalent resource restrictions. For a single-family scope require verified exclusion of the other family on every protected path. Missing observations cannot prove exclusion. Treat unbound temporary IPv6 addresses, alternate routes and unknown tunnel coverage as incomplete. Re-evaluate after address, interface, gateway, session or network change. Never infer dual-stack coverage from an IPv4 success.

## Decision and failure semantics

**`G01-POSTURE`** treats authenticated evidence as an observation. Preserve provenance, observation interval, age and coverage per required source. Missing, partial, stale or unverifiable evidence yields unknown posture. A score, forecast, absence duration or clean-looking history can inform review only. No score grants, blocks or isolates a device.

Evaluate in order. Stop at the first failed prerequisite. These outcomes describe Gatekeeper authority only.

| Outcome | Condition and effect |
| --- | --- |
| `OUT_OF_SCOPE` | Deployment or explicit enrollment absent. Do no enterprise processing or network work. |
| `REJECT` | Invalid identity, proof, scope, grant, policy, revocation status known to be revoked, or replay. Discard the request. Issue no decision. |
| `DEGRADED` | Cannot establish current authority, time, durable state, network coverage or audit availability. Issue no new decision. Apply only the continuity rule below. |
| `REVIEW` | Authenticated request with insufficient posture, a policy requiring review, or missing human approval. Show the reason to the authorized reviewer. No access change. |
| `AUTHORIZED` | All checks pass, policy permits the requested disposition and the reviewer explicitly approves it. Commit a scoped, expiring decision and audit receipt before release. |

For `AUTHORIZED`, bind the decision ID and proof to the entire request, attachment, controller audience, policy revision and digest, grant IDs, reviewer approval, evidence digest, disposition, resources, families, issue time and expiry. An `admit` covers only the listed services. An `isolate` requires a separately approved, reversible restriction with a recovery path in the isolated environment. Neither outcome executes itself. The controller must reject wrong audiences, stale approvals and duplicate consumption using durable single-use state. Record actual effect and recovery separately. A decision receipt proves no change to traffic.

**`G01-CONTINUITY`** requires trusted UTC milliseconds with `start_ms <= now_ms < expires_ms` and a monotonic elapsed-time cap. Use the earliest credential, delegation, policy, consent, evidence freshness, revocation freshness, attachment, approval and decision deadline. Default offline allowance is zero.

- If the issuer or Gatekeeper becomes unreachable, grant no new access, renewal, handoff or broader scope. Only an already consumed `admit` on the same live attachment can continue when explicitly preauthorized. The controller must still verify every binding locally. Stop at the earlier of the original deadline and the first loss of contact plus the signed offline allowance. Repeated failures cannot reset that timer.
- Known revocation, loss of trusted time or state, reboot, changed attachment or lost coverage ends continuity immediately. The controller falls back to its pre-existing owner policy. Gatekeeper cannot prescribe a universal allow, disconnect or quarantine. If the controller is unreachable, report actual access as unknown and escalate to the recovery contact.
- On return, authenticate afresh, reconcile revocations and policy revisions first, then re-evaluate with current consent, attachment and evidence. Never replay an old approval. Follow `N01-OFFLINE` independently for evidence. A network lease gives no collection, queue or upload permission. Local desktop grants remain independent.

## Withdrawal and custody

**`G01-REVOKE`** lets the owner withdraw locally while offline. Stop affected collection, queued delivery and participation immediately. Apply `N01-REVOKE` to pending data and dependent grants. The tenant can revoke a device, gateway, issuer, reviewer, policy or grant independently. At each informed component, fence dependent decisions, reject retries, invalidate cached authority and notify the controller through the authenticated revocation path. Record acknowledgments separately. An unreachable component can miss a withdrawal until reconciliation or expiry. Never claim immediate remote removal.

Fence rotation until the replacement key and binding are independently verified. Retire old keys, decisions and grants. Require fresh enrollment after compromise, ownership or tenant change, or loss of current state. A restored copy cannot restore authority. Retain minimal revocation and replay markers until all affected credentials and decisions can no longer be accepted.

**`G01-AUDIT`** requires a named tenant custodian and separately approved positive age, byte and record limits before activation. Protect append-only records against disclosure, tampering and rollback. Restrict reads and exports to authorized tenant auditors and record those accesses. Record enrollment, consent, revisions, decisions and reasons, approvals, consumption, outages, withdrawal, recovery and deletion confirmations. Use time, opaque scoped IDs, revision, digest, coverage status, deadlines and outcome. Exclude keys, tokens, raw evidence, addresses and packet contents.

Purge each copy, including exports and backups, at the earliest of creation plus approved age, audit authority expiry and policy cutoff. Never refresh age on retry or restore. Purge expired records before reads or writes. At capacity or on integrity failure, stop new authorizations, surface the gap and preserve withdrawal and expiry. Bound unauthenticated failure counts without retaining attacker-supplied identifiers. Audit terms confer no right to retain Nano evidence. Confirm remote deletion only on a custodian receipt.

## Threat model for independent review

| Boundary and attacker | Required defense | Residual exposure |
| --- | --- | --- |
| Untrusted renderer, browser admin or another tenant presents a valid foreign ID | Enforce `G01-SCOPE` and separate enrollment and decision roles at each lookup. | A compromised authorized reviewer can misuse delegated scope. |
| Rogue access point or relay copies network hints or forwards a valid exchange | Require `G01-NETWORK` and independent controller attachment evidence. | A compromised controller can misreport reachability. Stop relying on that deployment. |
| Enrolled device fabricates observations or suppresses IPv6 evidence | Require `G01-POSTURE` and controller-side `G01-FAMILY` checks. | A valid key cannot establish sensor truth or detect every alternate path. |
| Former operator replays a decision, restores state or substitutes an issuer | Bind roles, revisions, deadlines and one-time consumption. Reconcile before reuse. | Compromised trust anchors require out-of-band retirement and re-enrollment. |
| Partition or reconnect flood delays revocation or fills the audit store | Bound per-tenant and per-device intake. Reserve control capacity separately from bulk evidence. Apply `G01-CONTINUITY`. | Availability can fail. An offline grant can outlive an unseen withdrawal within its bound. |
| Custodian correlates device activity across records | Limit fields, access and lifetime under `G01-AUDIT`. | Timing and scoped IDs still reveal activity to approved readers. |

## Deterministic policy examples

These are synthetic expectations, with no execution results. Reset each case to the same valid deployment. Tenant `T1`, workspace `W1`, device `D1`, gateway `G1` and controller `C1` authenticate attachment `A1` on network `N1`, segment `S1`, boot `B1`. Issuer `I1` signs policy `P1` revision 7 for `admit` to service `R1` only. Both families are required and covered. Required evidence is complete. All grants, proofs, revocation records and audit storage are current. Reviewer `H1` approves fresh request `Q1`. Evaluate at UTC millisecond offset 1000. The earliest deadline is 5000. Signed offline allowance is 1000 ms. Only the stated input changes.

| Case | Change | Expected result and controlling rule |
| --- | --- | --- |
| `G01-EX-01` | None | `AUTHORIZED` for `R1` only until 5000 exclusive. No automatic effect. `G01-DECISION` |
| `G01-EX-02` | Local desktop only | `OUT_OF_SCOPE`. No enterprise request. Local workspace remains usable. `G01-DEPLOY` |
| `G01-EX-03` | Substitute a browser token for device proof | `REJECT`. `G01-DEVICE` |
| `G01-EX-04` | Present a matching SSID with an unregistered gateway key | `REJECT`. `G01-GATEWAY` |
| `G01-EX-05` | Gateway signs policy in place of `I1` | `REJECT`. `G01-ISSUER` |
| `G01-EX-06` | Request tenant `T2` with the same device ID | `REJECT`. `G01-SCOPE` |
| `G01-EX-07` | Controller attests attachment `A2` for proof bound to `A1` | `REJECT`. `G01-NETWORK` |
| `G01-EX-08` | IPv6 reachability unknown | `DEGRADED`. No IPv4-only grant. `G01-FAMILY` |
| `G01-EX-09` | Required counter interval missing despite low risk score | `REVIEW`. Posture unknown. `G01-POSTURE` |
| `G01-EX-10` | No reviewer approval | `REVIEW`. `G01-DECISION` |
| `G01-EX-11` | Replay an already consumed decision | `REJECT`. No second effect. `G01-DECISION` |
| `G01-EX-12` | Issuer unreachable before first decision | `DEGRADED`. No new grant. `G01-CONTINUITY` |
| `G01-EX-13` | Controller already consumed the admit. First loss at 2000 | `DEGRADED`. Same access continues at 2999. Baseline resumes at 3000. `G01-CONTINUITY` |
| `G01-EX-14` | As EX-13 with withdrawal received at 2500 | End continuity at 2500. `REJECT` reuse. `G01-REVOKE` |
| `G01-EX-15` | Audit store full after expiry purge | `DEGRADED`. No decision issued. Withdrawal remains available. `G01-AUDIT` |

## Workstream boundaries and open evidence

| Workstream | Dependency or handoff |
| --- | --- |
| [#1](https://github.com/DrishtiNet/DrishtiNet/issues/1) `[P0][DANIE-15.1 F01] Reconcile DANIE v14/v15 architecture with schema-22 main` | Profile and dependency inventory only. |
| [#8](https://github.com/DrishtiNet/DrishtiNet/issues/8) `[P0][DANIE-15.1 C01] Inventory cryptographic trust boundaries and select reviewed PQC suites` | Open. Proof formats, suites, custody, rotation and downgrade protection require review. |
| [#17](https://github.com/DrishtiNet/DrishtiNet/issues/17) `[P0][DANIE-15.1 N01] Define Nano endpoint capability and trust contracts` | Proposed device, grant and evidence boundary. |
| [#30](https://github.com/DrishtiNet/DrishtiNet/issues/30) `[P1][DANIE-15.1 G02] Implement reconnect state machine and duration-aware posture` | Owns reconnect timing, generation changes and posture transitions. |
| [#31](https://github.com/DrishtiNet/DrishtiNet/issues/31) `[P1][DANIE-15.1 G03] Implement four-layer admission policy in isolated managed test environment` | Owns evaluation, isolated integration, override, recovery and latency evidence. |
| [#33](https://github.com/DrishtiNet/DrishtiNet/issues/33) `[P1][DANIE-15.1 G04] Implement bounded Gatekeeper intake and fair reconnect scheduling` | Owns queue bounds, control priority, fairness and overload evidence. |

Keep G01 open pending independent review of the trust model and network prerequisites. Record reviewer, date, exact revision, assumptions, findings and unresolved risks. For future qualification, record the authorized topology, candidate SHA, commands, raw positive and negative outcomes keyed by case ID, and limitations in the [implementation record](../IMPLEMENTATION_STATUS.md). No deployment approval, cryptographic qualification or observed network behavior follows from these examples.

[PROTOCOL]: Update this header on change, then check AGENTS.md
