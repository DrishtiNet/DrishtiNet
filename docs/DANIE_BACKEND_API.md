# DANIE backend API

The schema-14 stabilization record covers both packaged endpoint roundtrips, private loopback checks, and receipt recovery. Physical BPF capture and the installed two-Mac journey require separate qualification. [Verification record](IMPLEMENTATION_STATUS.md#stabilization-after-pr-8)

Private broker routes under `/desktop/v1/danie`. The Rust sidecar authenticates them. They are not LAN endpoints. Recovered and paired rollback workspaces require fresh authorization before collection.

Laboratory D scores use the fixture thresholds 0.5 and 0.25. Those are not a calibrated production operating point. Responses set `calibration_claim` to `lab_only` and `confirmed_attack` to false. Profile D is the laboratory candidate. Profiles that include P or G stay shadow. This document does not state a detection rate.

## POST /desktop/v1/danie/runtime

Request: `{}`

```json
{"generation": 1, "retired": false, "calibration_claim": "lab_only", "confirmed_attack": false}
```

## POST /desktop/v1/danie/pairing

Request: `{}`

```json
{
  "invitation_file": "drishti-pair-v1",
  "qr_codec": "danie-qr-v1",
  "qr_grants_capture": false,
  "short_code": "spake2_native",
  "short_code_is_credential": false,
  "short_code_grants_capture": false,
  "manual_code": "long_hex_only"
}
```

The private route describes the native pairing capabilities. macOS `pairing_host_qr(generation, interfaceId, address)` shows the one-use QR invitation and its separately displayed eight-digit code in two native sheets. After the host closes the code sheet, `pairing_join_qr(generation)` imports an operator-selected PNG and collects the code in a native secure text field. Compare the full displayed host fingerprint through a trusted channel. The only IPC result is the existing Boolean action result. Use `pairing_status` for enrollment state and the committed receipt. The invitation-file commands retain their existing arguments.

The `DRISHTINET-PAIR-QR1:` optical envelope carries unpadded base64url of a big-endian 16-bit `danie-qr-v1` length, the codec payload, and the public root DER. Import accepts one QR in a bounded PNG. The decoder verifies the root digest and expiry, and enrollment checks the exact TLS leaf pin. The host confirms the endpoint fingerprint before the registry commit.

**Show invitation text** presents that exact envelope in a native sheet through `pairing_host_text(generation, interfaceId, address)`. Share the full text and verify the full fingerprint with the intended operator over a trusted channel. The eight-digit code is displayed separately. **Enter invitation text** opens a native secure field through `pairing_join_text(generation)`. It accepts at most 1,300 UTF-8 bytes and uses the same root digest, expiry, fingerprint review, pinned TLS and PAKE checks as the QR path. Invitation text and the code stay outside renderer IPC. The route's `manual_code` property describes the standalone hexadecimal codec. The native text field accepts the full envelope above.

QR and text connections use a versioned SPAKE2 preface on pinned TLS 1.3. Both parties confirm role-specific keys bound to the TLS exporter, invitation ID and host generation before the original enrollment exchange. The joining endpoint signs only a challenge for that verified host generation. The host allows one attempt per invite and bounds confirmation to six seconds. After a rejection, the host must create a fresh invitation. The code provides no monitoring scope. The file path can enroll without a camera or short code. [RustCrypto SPAKE2 API](https://docs.rs/spake2/0.4.0/spake2/)

macOS `pairing_join_camera({generation})` asks for separate native consent, checks the app entitlement, and requests macOS camera permission when needed. It reads QR metadata for one scan of up to 30 seconds. The camera bridge passes only bounded invitation text to the existing native decoder. It stops before fingerprint review and the eight-digit prompt. Installed-camera qualification remains open. Use the native Cancel button to dismiss a system sheet. `pairing_cancel` invalidates the pending dialog result and cancels the active scan or enrollment worker. For PNG transfer, share only the QR crop with the intended endpoint operator, transmit the code separately, and dispose of the image after transfer. [Apple camera authorization](https://developer.apple.com/documentation/bundleresources/requesting-authorization-for-media-capture-on-macos) · [Tauri app configuration](https://v2.tauri.app/distribute/macos-application-bundle/)

First-time enrollment with an eight-digit code alone is unavailable. LAN discovery supplies no independently authenticated host identity. The code confirms possession in the PAKE exchange after TLS pin verification. A short-code-only workflow requires an independent host trust anchor and a reviewed discovery protocol that preserves host, invitation and generation binding. Use authenticated invitation text, a file, a QR image or camera import to supply the host trust anchor and verify the displayed fingerprint before enrollment.

The native `pairing_status` command reports the active invitation’s `expires_at_ms` as Unix milliseconds. After a host commit, `committed_endpoint_id` names the peer in that Mac’s registry. A joining Mac reports confirmation with a null local registry ID. Terminal phases clear the expiry. Older native replies can omit both fields.

## POST /desktop/v1/danie/monitoring

### Read one peer

Send only the public endpoint UUID. The authenticated broker supplies the runtime generation. Devices calls the primary macOS command `danie_peer_monitoring` through `readPeerMonitoring(generation, endpointId)`.

```json
{"endpoint_id": "09264fc2-79ff-4622-bb63-2c3d0d6bbcd5"}
```

A successful read returns one snapshot of the enrolled peer's current grant and counter history.

```json
{
  "endpoint_id": "09264fc2-79ff-4622-bb63-2c3d0d6bbcd5",
  "runtime_generation": 1,
  "grant_recorded": true,
  "state": "warming",
  "host_authorized": true,
  "endpoint_authorized": true,
  "os_permission": "granted",
  "source_state": "counter_only",
  "interval_state": "unlinked",
  "first_interval": null
}
```

`grant_recorded` reports whether a monitoring row exists for this workspace, endpoint and runtime generation. An active peer with no row returns `enrolled_not_authorized`, both approvals false and both permission and source `unknown`. Registry revocation takes precedence over any stored grant and returns `device_revoked`, both approvals false and permission and source `unknown`. Source and permission otherwise come from the recorded grant. The read uses a read-only SQLite snapshot and performs no authorization, collection or evidence writes.

- `empty` means the current peer credential has no committed counter checkpoint in this organization.
- V1 returns `unlinked` for a credential checkpoint and leaves `first_interval` null. The existing renderer uses this shape.
- V2 takes `{"endpoint_id":"<uuid>","version":2}`. The macOS command takes the optional argument `version: 2`.
- V2 adds the active `authorization_id`. The broker returns null when the current credential has no active period. The native command omits the field in that case.
- V2 returns `linked` when retained evidence is joined to that exact active period. The first interval contains `sequence`, `start_ms`, `end_ms`, `available_at_ms` and `evidence_id`. A checkpoint alone leaves the interval null.
- An unknown peer returns 404. Recovery returns 403. A stale broker generation returns 409. Lease replacement or storage failure returns 503.

### Fleet coverage

The primary Mac calls `danie_fleet_coverage(generation)` with the exact private selector `{"operation":"fleet_coverage"}`. The broker reads up to 256 enrolled devices and reports counter and flow coverage separately. Current evidence must match the peer credential, active authorization and writer generation, and be visible at the snapshot cutoff. Enrollment, missing approval, expiry, revocation, and absent, partial or stale observations have separate states. Native transport status reflects the matching local worker at read time and does not change the persisted coverage counts.

Choose **Open device record** on a Fleet row to open the matching Devices record. The handoff checks the generation, endpoint ID, fingerprint and revocation state in the ready registry. It opens and focuses the row on its registry page. After a scope change, refresh the registry and Fleet coverage to read the current record.

### Retained endpoint counters

On the primary Mac, `danie_peer_counter_history(generation, endpointId, before)` reads four retained authenticated counter intervals at most. The private selector is `{"operation":"counter_history","endpoint_id":"<uuid>","before":null}`. A continuation passes the positive evidence cursor as a broker integer. Renderer IPC carries the cursor, sequence and four counters as exact decimal strings.

Each page pins a workspace read with the current lease and a broker UTC cutoff. Admission links the evidence to its exact endpoint, original credential, collection, authorization and policy. Historical rows remain readable after revocation while retention preserves them. A page reports continuity against the next older retained interval. An authorization change and an absent older interval have separate states from a gap. The read exposes aggregate byte and packet counts and retains signed envelopes, keys and addresses outside the response.

### Authorization and counter intake

Workspace revision 13 stores a new authorization period after both trusted events and verified source permission. The period records both event times, the workspace and organization, enrolled endpoint, credential fingerprint and runtime and writer generations. The fingerprint is the immutable counter credential revision. Pause, permission loss, credential change and engine replacement retire the period. Resume after pause issues a distinct period. Engine replacement requires fresh approvals even when the public generation number is reused.

The previous action request returns `403 native_monitoring_approval_required`. The native command `danie_peer_approve_host(generation, endpointId)` requires confirmation of the selected endpoint and credential in a macOS sheet. The broker rechecks the exact fingerprint and records only the host approval. Cancellation writes no approval. The endpoint needs a separate native source and local retention approval. The backend issues a short-lived server-owned counter challenge. It binds the signed v1 nonce to the active period and collection session. A submitter supplies the signed frame in that trusted context. The signed v1 path computes D outside the SQLite transaction. Before publishing, the writer rechecks authorization, enrolled key, model version, reference inputs and predecessor. A custom bundle must still match its verified bytes and have a qualifying seal. The counter, evidence link, decision, cursor and any incident and outbox commit together. Exact retries within that context return the committed decision. Migration leaves schema-12 evidence links absent.

## POST /desktop/v1/danie/counters

The authenticated Rust broker requests a challenge with `{"operation":"challenge","endpoint_id":"<uuid>"}`. The lease and current grant determine scope, generation, credential and committed sequence. The result carries the existing P-256 signing context and short-lived session ID.

Submit the unchanged signed v1 JSON frame as canonical base64 in `{"operation":"submit","session_id":"<uuid>","frame":"<base64>"}`. The 1 KiB signed-frame limit applies before parsing. The response carries the committed sequence and evidence ID, current authorization and session IDs, generation and duplicate status. Expired, retired and unauthorized sessions cannot commit. The route accepts requests only from the local Rust broker. The separate macOS peer listener relays the signed v1 frames to this route.

A laboratory D opening derives its incident ID from the exact opening counter evidence. After D clears its scoring state, a later opening commits a distinct incident and keeps the prior incident available for review. Revision 20 also scopes alert decisions by verified credential, so a rotated key can reach the same signed sequence. Migration carries the earlier credential forward only when the alert joins its exact retained counter decision. An exact frame retry returns the original counter receipt.

Persistence votes carry over only when the previous retained signed interval ends at the new interval's start in the same authorization, credential and served model. A gap or grant replacement clears pending votes. An open incident remains open while coverage is missing. A later observed normal result can clear the detector state. Regular signing challenge rotation continues the same grant.

A positive gap between two retained signed counter intervals under the same grant creates one inbox health warning. Its first and last references point to retained signed observations after observed gaps. A later gap updates the same record and preserves human review. Its scope covers endpoint-clock interval boundaries. The system records no gap cause, inferred downtime, security score or OS delivery.

## POST /desktop/v1/danie/peer-permission

The native host broker requests a challenge with `{"operation":"challenge","endpoint_id":"<uuid>"}`. The challenge binds the workspace, organization, installation, endpoint, enrolled fingerprint, runtime and writer generations, nonce, expiry, and counter and local retention scope. The endpoint signs that exact context after its local approval and Darwin interface check. Submit `{"operation":"submit","session_id":"<uuid>","signature":"<lowercase hex DER>"}`. The workspace writer validates the signature and active credential before opening an authorization period. A native stop retires the scoped period with `{"operation":"retire","endpoint_id":"<uuid>","authorization_id":"<uuid>","fingerprint":"<hex>","reason":"disconnected"}`. The broker also accepts `permission_revoked` and `source_unavailable`. A signature is the enrolled endpoint's report of its granted scope.

## POST /desktop/v1/danie/reference

`danie_reference_approve({generation,endpointId,authorizationId,throughSequence})` asks the host operator to approve eligible retained counters for that endpoint's laboratory D reference. The command checks the active linked period before and after the native confirmation. Cancellation returns null. The private route accepts `{"endpoint_id":"<uuid>","authorization_id":"<uuid>","through_sequence":1}` and returns those selectors with `runtime_generation` and `admitted`. The writer requires that exact cutoff to name a committed counter in the active period. Only eligible retained warming or normal windows from that period enter the reference. Repeating an approval admits zero duplicates. This operation does not authorize artifact training, export or promotion.

A scored counter enters reference memory only when its committed policy and rounded score establish a value strictly below the alert threshold. An early high deviation is ineligible even if it has yet to open an incident. Warming is still available to bootstrap reference memory. Training requires a certified scored counter. Historical approval rows and receipts are retained. Revalidation marks a training manifest stale if its membership included an ineligible input.

### Prospective counter timing

Schema 15 records a broker-generated approval UUID for each approved counter. Its evidence link identifies the workspace, endpoint, credential, source session, grant and policy. The writer samples UTC at admission and records a conservative upper bound for the approval commit from its first UTC and monotonic reading after SQLite returns. A clock disagreement or interruption leaves the approval ineligible for prospective reads. An explicit fresh approval can establish provenance for an eligible legacy or unwitnessed sample. Its cutoff starts with the fresh approval. Evidence expiry removes the corresponding approval.

The internal prospective reference read uses a pinned SQLite snapshot and the active grant. It includes only complete observations whose latest possible end, broker availability and observed approval commit are at or before issuance. Issuance must precede the earliest possible target start. The monotonic comparison also fences approvals from later in the same grant. Evidence intake records broker arrival in `available_at_ms`. The post-commit approval observation supplies a conservative bound for reference visibility because the evidence transaction has already committed. Legacy D decisions and G shadow reads retain their own cutoff semantics.

`danie-counter-cadence-v1` names 2-second slots on the broker UTC grid. Issuance skips the current slot and its immediate successor. Matching requires both signed endpoint boundaries, after projection through the authenticated session's bounded offset interval, to fit within 250 ms of the named slot's edges. Offset intervals must be at most 100 ms wide. The target expires 4 seconds after its nominal end. A clock jump, missed slot, counter reset, ambiguous clock or reconnect creates a gap. The collector starts on the endpoint UTC grid and uses monotonic deadlines. Clocks must be close enough for both projected edges to fit; wider skew abstains. The five-step legacy forecast contract remains separate.

Schema 16 adds an optional `clock_challenge` on the private counters route. The P-256 timing transcript binds a fresh broker nonce, enrollment scope, the active grant, the short-lived counter challenge session, generations, broker UTC issuance, and measured endpoint UTC and elapsed monotonic time. A randomly generated collection session in the proof survives counter challenge rollover and changes on native reconnect. The broker estimates an offset interval using its send and receipt clocks, checks continuity between two proofs, and stores their digests alongside certified evidence. A missing or unbounded clock leaves a v1 counter usable by laboratory D.

When a clocked request arrives within the final 500 ms of a signing challenge, the broker rotates that challenge if the active lease allows a later expiry. The previous session can recover an exact receipt before its original deadline while the same grant and lease remain current. A switched or expired lease rejects both sessions.

P uses persistence, a frozen MAD scale from 3–12 eligible explicitly approved counter windows, and separate provenance. It stages the forecast in SQLite and only evaluates after observing the issuance commit before the earliest possible target start. A scored target must match both boundaries and a continuous certified counter sequence. The forecast consumes neither a target already seen at issue time nor a different collection session. Retention removes forecasts that depend on deleted evidence.

### macOS peer counter transport

After enrollment, call `danie_peer_approve_host(generation, endpointId)`. On the host, `endpoint_telemetry_listen(generation, endpointId, interfaceId, address)` opens a single consented listener on the selected private LAN address and exports a non-secret, expiring `.drishti-monitor` descriptor through a native picker. On the endpoint, `endpoint_telemetry_connect(generation, interfaceId)` imports that descriptor and obtains separate native collection and retention approval. The descriptor must match the exact live or saved enrollment and active key. The collector starts after the backend commits its signed source permission. `endpoint_telemetry_status(generation)` reads the native lifecycle phase. `endpoint_telemetry_stop(generation)` retires the session. After engine replacement, a saved enrollment can verify the host for a new grant with fresh native consent. Pending rotation blocks a new connection.

The native host checks descriptor expiry again after reading a permission proof, challenge request or counter frame. An expired descriptor cannot submit a counter that was still in transit. Counter and flow workers also anchor the remaining lifetime to a monotonic deadline. A wall clock rollback cannot extend a running worker's consent. An explicit stop retires the selected live grant. Status and stop accept the exact role, source and, for a host worker, peer credential. An ambiguous legacy selector is rejected.

The transport takes one counter interval at a time and retries the exact signed bytes when a commit response is lost. A precise evidence receipt acknowledges the commit. Source failure and counter discontinuity preserve gaps. Interface counters can include traffic from the telemetry control connection. Authenticated flow, evidence export, and model training require separate authority.

Authenticated private counter submissions admit at most one in-flight request per resolved endpoint and four overall. One worker dispatches requests in arrival order. A request rejected at capacity or after waiting 250 ms receives HTTP 429. The broker records arrival for the signed clock proof and rechecks live authorization and expiry at dispatch. A private HTTP disconnect observed while waiting cancels the queued submission. A request that disconnects after dispatch releases its slot when the active transaction finishes, so the endpoint can retry its exact signed frame under existing receipt and lease rules.

A committed counter and its D decision keep their receipt if secondary prospective forecast storage or stored-data validation fails. The runtime generation and writer scope checks still apply. A staged residual with no commit witness stays unavailable in both standalone shadow and fusion reads. An exact signed retry can witness the retained residual and return the original counter evidence without inserting another observation.

The built-in D scorer on the private signed route copies its ordered reference documents, model lineage and predecessor in a bounded read transaction. It scores after releasing that transaction. The publication transaction rechecks the still-current grant, writer lease, fresh challenge and monitoring lease deadlines, exact reference documents, model revision and predecessor. It commits the report and decision together before returning the v1 receipt. Input changes permit one fresh snapshot and then return bounded admission backpressure. The scorer rebuilds the configured memory window from retained eligible approvals within the workspace evidence quota. An active custom model uses the transactional evaluator. The v1 native collector still waits for this receipt, and the existing FIFO admission bound remains in force.

### Deferred D on a macOS counter listener

The host can explicitly select **Defer D scoring for this counter listener** before native confirmation. Both native roles review the fixed counter scope and expiry. The option uses descriptor v6 and pinned `drishtinet-counters/2` TLS. It requires nonrenewing consent and the built-in laboratory D model. Existing v1 and renewable v4 descriptors retain their atomic receipts. Flow has its own protocol and remains eligible for independent renewal.

The authenticated macOS broker sends `clock_challenge`, `submit` and `receipt` to `/desktop/v1/danie/counters-deferred`. The existing P-256 counter signature format stays intact. The challenge and persisted grant bind counter receipt protocol v2. The evidence acknowledgment is durable after the counter interval, replay checkpoint, evidence and pending D job commit. It carries the authorization ID, signing session, sequence, SHA-256 of the exact signed frame, evidence ID and duplicate flag.

The source can advance after a durable evidence acknowledgment. If the acknowledgment is lost, it keeps the original frame and checks its exact receipt under a live challenge for the same authorization and credential. A miss returns a null receipt. The broker permits resampling only after the original challenge ends and the durable checkpoint remains below the signed sequence in a leased transaction. An exact retained receipt carries `pending`, `decided` with its decision ID and completion time, or `unavailable` with its reason and completion time. A newly proven unresolved submission advances the reconnect deadline once. Already acknowledged and unrelated receipts leave it unchanged. The broker pins the host's native consent deadline to the grant and caps challenges and D publication at that deadline. Revoked authority, pause and runtime replacement also fence collection.

Schema 22 keeps up to eight pending jobs per endpoint and 32 per workspace. Saturation rejects the report without advancing its committed sequence. A separate worker reads the lowest pending sequence per credential and scores outside SQLite transactions. It rechecks authority, model lineage, ordered references, configuration and predecessor before publishing the D decision, inbox effects and terminal receipt. A stale input records typed unavailability with the evidence retained. Prospective shadow processing remains conditional on certified timing and a current grant.

### Native monitoring lease renewal

Renewal is off by default. Counter v4 and flow v5 descriptors carry an approval ID, proposed lease duration and absolute deadline. Operators approve separate source scopes. The host reviews the selected address and enrolled credential. The endpoint reviews its monitored interface, address set and local retention. Existing descriptors use the original permission and report exchanges.

Native exchange requests a fresh offer from the corresponding counter permission or flow route. The enrolled endpoint signs the source, prior authorization and lease, principal, credential, interface and addresses, retention policy, approval ID, runtime and writer generations, nonce, new lease ID, and exact expiry. A single transaction replaces the lease and stores the proof digest. An exact proof retry can recover its still-current receipt. The broker maps signed report challenges to one lease and rejects stale challenges, expired leases and missing lease IDs for renewable grants. Restart, recovery, key rotation and source stop end authority.

## Graph status

A graph result keeps `empty`, `unavailable`, `partial`, and `stale` distinct.

- `empty`: the flow source is present and no eligible relation remains (`no_eligible_relations` or `empty_complete_window`). `complete` is false.
- `unavailable`: the flow source is missing (`missing_source`). A missing source is not an empty complete graph. The twin projection also reports incomplete evidence as `unavailable`.
- `partial`: endpoint capture recorded loss, a sequence interval gap, or a bounded graph cutoff.
- `available`: verified endpoint relations are visible at the cutoff. The endpoint node uses its enrolled identity. Remote nodes remain unknown address aliases.
- `stale`: a relation from another generation is rejected as `stale_generation`.

## Prediction profiles

`D` is the laboratory candidate. `P` and `G` stay shadow, including `D+P`, `D+G`, and `D+P+G`. A shadow threshold is not the D threshold.

## POST /desktop/v1/danie/peer-flow

The private Rust broker opens a flow grant after a separate native host approval for TCP and UDP metadata collection and local retention. `approve_host` takes the enrolled `endpoint_id` and exact `fingerprint`. The response identifies the workspace, organization, installation, credential, runtime and writer generations, `authorization_id`, challenge `session_id`, and the stable capture `source_session_id`. It also carries an expiring nonce. `permission_challenge` takes the endpoint and issues the same scoped challenge. The grant expires after 30 minutes. Challenges last up to 30 seconds.

`permission_submit` takes the challenge ID, DER ECDSA-P256/SHA-256 `signature` as lowercase hex, `interface_index`, and up to 64 canonical local addresses. It signs the ASCII domain `DrishtiNet/endpoint-flow-permission/v1` and a NUL, followed by the binary UUIDs of installation, workspace, organization, endpoint, challenge and authorization. Then it signs the fingerprint, nonce, runtime generation, writer generation, issue and expiry times as four big-endian u64 values, a flow and retention byte `0x06`, the source-session UUID, a big-endian u32 interface and a u8 address count. Each sorted ASCII address follows a u8 byte length.

`challenge` takes the endpoint and returns `next_sequence` and nullable `last_end_ms` with the scoped nonce. `submit` takes that challenge ID, signature and canonical base64 of the exact native window JSON bytes. The report signs the domain `DrishtiNet/endpoint-flow-report/v1` and a NUL, the same six UUIDs, the source-session UUID, fingerprint, nonce, big-endian generation and time fields, the big-endian u64 sequence, and SHA-256 of the decoded window bytes. The window contains up to 256 directional tuples. It preserves source scope, observation time and capture gaps. Receipt loss permits retry using the exact signed bytes within the same live challenge and grant.

The broker verifies the proof, source scope and current credential before committing linked evidence and returning `sequence`, `evidence_id` and `duplicated` with the scoped receipt. `retire` takes the endpoint, authorization and fingerprint plus a reason. It fences writes without deleting evidence. `history` takes the endpoint, `limit` from 1 to 4, and nullable `before`. It returns retained scoped records and a nullable `next_before`. Environmental capture qualification remains separate.

After a flow connection drops, the host and endpoint each keep their original 16-second monotonic reconnect deadline through TLS, broker interactions and any resumed capture. The first exact durable receipt that advances the local sequence clears that deadline. A matching duplicate can supply that first receipt after loss. An already admitted broker write can finish after the transport deadline. Its retained evidence stays in the original grant, and a late reply cannot restart capture.

On macOS, the expanded device calls `danie_peer_flow_history(generation, endpointId, before)` with a nullable decimal cursor. The native broker validates the current workspace and reads up to four windows. Each record keeps its captured runtime generation, writer generation, credential, authorization, policy, and availability time. The renderer labels observations from previous credentials. This command reads only the enrolled endpoint’s signed flow history.

## POST /desktop/v1/danie/flow

An exact endpoint, capture session and sequence returns that committed flow evidence ID and coverage when the signed flow link exists. The same selector for a committed local interface window returns `flow_source_unavailable`. Local history retains its original interface and scope. Endpoint graphs exclude local captures, counter totals and offline imports.

## POST /desktop/v1/danie/graph

```json
{"endpoint_id": "<uuid>", "cutoff_ms": 1800000000000}
```

The result distinguishes `empty`, `unavailable`, `partial`, `unknown`, and `stale`. A cutoff more than two nominal flow windows (10 seconds) after the newest observation end returns `partial` with reason `recent_capture_gap`. The graph preserves edges from the visible history and reports incomplete coverage. The count of observed partial windows excludes missing time.

The expanded device calls `danie_peer_flow_graph(generation, endpointId, cutoffMs)` to read an explicit UTC cutoff or a saved window's availability time. Native code exposes only bounded observed directional edges with a matching evidence ID, an enrolled endpoint and an unknown remote address alias. Each edge includes its observation end and availability time. The renderer shows the actual snapshot cutoff and restricts each rendered edge page to 25 rows.

The primary Mac also calls `danie_peer_flow_twin(generation, endpointId, cutoffMs, checkpointId?)`. The private graph selector is `{"operation":"twin_snapshot","endpoint_id":"<uuid>","cutoff_ms":1800000000000,"checkpoint_id":null}`. Version 1 includes a snapshot digest and bounded observed evidence with credential, grants, collection, coverage, commit time and available clock bounds. An optional stored topology checkpoint needs an exact digest and a saved time at or before the requested cutoff. It remains a separate source with its own provenance.

Devices can explicitly select a stored source asset with the same checkpoint digest and cutoff. The native command then supplies `checkpointAssetId` and the private request supplies `checkpoint_asset_id`. The digested `inferred_reachability` section resolves up to 50 shortest stored paths sorted by target. Each path names two to seven assets and one to six exact directed stored connections. A complete empty result represents no reachable target in that checkpoint. Partial results disclose bounded coverage. A missing source, an unavailable checkpoint or a stored graph unsuitable for path computation returns an explicit unavailable reason. The projection has unknown observation time and leaves observed flow and existing checkpoint records separate. [Twin backend](../backend/app/local_runtime/danie_twin/observed.py)

Rereading a prior cutoff after endpoint retention uses the currently retained evidence. Tombstoned flow rows and their edges disappear. The separately saved topology remains available under its checkpoint digest. If that checkpoint is absent from the workspace, inferred paths return unavailable. The response digest reflects the content read at each request. [Retention fixture](../backend/tests/test_danie_twin_observed.py)

## POST /desktop/v1/danie/prediction

The private `{"operation":"counter_shadow","endpoint_id":"<uuid>"}` selector returns up to four retained P records. States are `pending_target`, `eligible_shadow`, `expired`, and `abstain`. An empty result reports `no_eligible_forecast`. The installed macOS command `desktop_counter_shadow` validates the returned device, states, bounds and digests and projects the selected peer's scores. Scores remain uncalibrated and generate no incidents.

`fusion_shadow` accepts an endpoint ID, exact `evidence_id`, and profile. An explicit broker UTC `cutoff_ms` selects `danie-fusion-shadow-v2`. Profiles D, P, D+P, D+G and D+P+G select certified counter evidence. G selects a certified flow evidence ID. Existing requests without a cutoff retain the v1 exact-counter contract.

D+G and D+P+G use the `danie-certified-flow-envelope-v1` contract. Every possible broker-time realization of the complete two-second counter interval must fit inside the portion guaranteed to be covered by the complete five-second flow interval. Each clock bound may be at most 100 ms wide. The full flow window supplies graph categories. Each component keeps its own interval and authorization. The response exposes both outer bounds, the flow's guaranteed interval, clock proof digests, the native collection and grant identifiers, and component eligibility. A G reference must share the flow grant and native collection and be visible before the earliest possible flow target start.

A stored post-commit observation controls cutoff visibility for the counter decision, residual, and clock-certified flow. P also exposes its separate issuance witness and approved reference lineage. It must precede the earliest possible counter target start. Shadow fusion uses equal weights and applies no decision threshold. The read writes no incidents or reference data.

The primary Mac's `danie_fusion_shadow` command requires the exact current enrolled credential, selected evidence ID, profile and cutoff. Devices displays resolved evidence, component bounds, coverage, lineage, and the reason for an abstention alongside the profile. Peer or runtime replacement clears old results.

Request: `{}`

The primary Mac’s `desktop_prediction_status(generation)` returns the schema, active profile, runtime profile, graph mode, laboratory flag, GNN flag and checkpoint state. The current engine serves D with `gnn_active: false`. P and G run in shadow profiles. The laboratory activation contract is below. Production training and promotion require independent qualification.

The private broker also accepts `{"operation":"graph_shadow","endpoint_id":"<uuid>","cutoff_ms":1800000000000}`. `danie-g-shadow-v1` scores the newest retained cutoff-visible complete window in the current authorized flow grant. It uses the preceding five-minute slice of earlier windows with availability at or before the target start. Each eligible window contributes at most one count for each direction and transport category. The scorer needs three nonempty reference windows and considers at most eight. Reference gaps and caps are reported separately from the target’s five-second coverage. Late priors are excluded without requiring the immediate predecessor to have committed by target start.

The response names the target and reference evidence, authorization, credential and generations. Partial source coverage inside the selected reference, excessive graph size and insufficient reference cause abstention. The score is uncalibrated and the read makes no changes to evidence, incident state or model policy.

### Governed training

The macOS Devices panel calls the native `danie_training` command for an enrolled credential. The native sheet shows the exact endpoint, fingerprint and UTC cutoff. Consent lasts 15 minutes and remains bound to the current counter authorization, runtime and writer generation. Read, withdraw, prepare manifest, build, cancel and evaluate are separate fixed operations on the private model route.

A manifest freezes up to 256 counters from one current grant and requires at least 120 eligible rows. Each row must have complete signed timing, a normal D decision and a retained, cutoff-visible reference approval. The manifest binds each projection, approval, decision, policy and model digest. Retention removes the corresponding candidate bytes and invalidates the manifest. One cancellable build at a time constructs canonical reference memory and measures drift across the ordered manifest. The build revalidates the exact inputs, then checks the three-second monotonic limit, live consent and cancellation through the final status read. A failed check rolls back publication. Drift changes no permissions.

The evaluator uses an independently provisioned chronological cohort. The native evaluation confirmation names the endpoint, manifest SHA-256 and candidate SHA-256. The private `training_evaluate` request carries `endpoint_id`, `consent_id`, `manifest_id` and `candidate_digest` and rechecks them before scoring. The candidate build and exact baseline inputs must predate validation. Each retained built-in reference requires a pre-validation post-commit approval witness. A durable one-use claim spends the holdout before the evaluator scores outside the SQLite writer transaction. The three-second monotonic scoring budget and the exact baseline, manifest, consent and lease fence final publication. An interrupted claim confers no activation authority. A saved claim survives a backup made after it commits. Cross-copy holdout custody requires independent review, including recovery from an earlier backup. The packaged product has no provisioned independent cohort. Accepted candidates still require separate native activation. Rollback retires current training consent and restores the compatible predecessor. Previous decisions retain their recorded model digest.

### Candidate evaluation schedule

`danie_evaluation_schedule(generation, endpointId, action, scheduleId?)` supports `status`, `arm` and `stop`. The ordinary desktop has no provisioned cohort pool and returns no offer. A trusted local laboratory harness can provision a frozen pool of two to four disjoint authorized cohorts for one exact consent, manifest and candidate. Native opt-in displays the candidate, manifest, baseline and custodian-plan digests, cycle count, cadence and expiry. Rust revalidates the offer after confirmation. The private broker verifies the exact selection and only starts a cycle while the consent, scope and baseline remain current. The worker measures cadence against broker UTC. One cycle runs at a time. Each claim records the exact schedule ID, plan digest and ordinal. A stop must match the current schedule ID. Engine restart clears the active schedule. Durable spent claims and outcomes remain in the workspace. Cycle outcome has no activation authority.

## POST /desktop/v1/danie/retention

```json
{"endpoint_id": "<uuid>"}
```

Expiry writes evidence tombstones and removes the corresponding derived behaviour and ECRND rows in one leased transaction. A later expiry also repairs scoped derived rows attached to older tombstones. Replay, rollback, and revocation state remain.

## POST /desktop/v1/danie/incidents

```json
{"limit": 20, "before": null}
```

The existing macOS `danie_list_incidents(generation, limit)` keeps its ascending UUID response with `runtime_generation`, `incidents` and `has_more`. The v1 private route's legacy `before` field now advances from the last returned UUID in that ascending order.

For a stable snapshot, call `danie_list_incidents({generation,limit,version:2,cursor?})`. The private request is `{"version":2,"limit":20,"cursor":null}` on the first page. The cursor carries `after`, `snapshot_rowid` and `runtime_generation`. The next request sends that cursor unchanged. The v2 read filters the workspace and captured row watermark, orders by descending UUID, and returns `next` and `count:{value,complete:true}`. The bound is 1 through 100 rows. Rows inserted after the watermark are deferred to a new read.

## POST /desktop/v1/danie/incident

The primary Mac’s `danie_incident_detail(generation, incidentId)` sends only `incident_id` through the authenticated broker. It returns the selected incident and endpoint IDs, status, calibration claim, first evidence reference, policy revision, model profile, nullable outbox state and delivery flag. Only an outbox state of `delivered` yields a true delivery flag. A missing outbox record remains distinct from denied permission or an unknown outcome. The native reply is bound to the ready generation. Review requires a separate trusted actor and approval workflow.

The native command `danie_incident_evidence(generation, incidentId, evidenceRef)` resolves the saved first or last reference under the incident's workspace and endpoint. It returns a redacted observation summary or a null observation when no verified evidence survives. Unrelated selectors fail.

With a retained counter reference, the incident view can read Twin flow context for the same endpoint at that counter's recorded availability time. This introduces no new graph authority. Each returned edge retains its own signed flow evidence and cutoff provenance.

Fleet's **Inspect flow evidence** uses that same Twin read at the pinned Fleet cutoff. The renderer requires the original flow evidence ID, credential, grant, source session, policy, interval and generation. It shows only matching directional records and the clock witness if present. An unavailable exact record leaves the detail empty. A refresh, another selection or generation change retires the outstanding read.

## POST /desktop/v1/danie/review

`danie_incident_review(generation, incidentId, action, feedbackId?)` accepts acknowledge, dismiss, legitimate, or resolve. A new action requires confirmation in a native sheet naming the incident and device. The native broker sends the exact action and an opaque feedback ID to the authenticated loopback route. SQLite binds the actor to the workstation installation and commits the review. An uncertain result returns the feedback ID. Passing it to the command only reads the matching receipt. Feedback remains advisory and is never applied to the model by this operation.

Defensive advisory previews use `/desktop/v1/advisory/review` for a separate local decision on one preview. Saving revalidates the pending offer against current evidence. Repeating a committed proposal ID and decision in the same workspace returns the immutable receipt after restart or evidence changes. A different decision for the same ID returns a conflict.

## POST /desktop/v1/danie/notifications

The native dispatcher claims at most one outbox entry per request. The broker creates generation-bound claim tokens. A receipt must match the scoped notification and current claim token. The durable dispatch row distinguishes `claimed`, `reconciling`, `accepted`, `delivered`, `denied`, `unavailable` and `unknown`.

`danie_notification_permission(request)` reads macOS notification settings and requests permission when the caller explicitly asks and settings are undetermined. The bundled application submits a fixed DrishtiNet advisory notice. A successful UserNotifications callback records OS acceptance. Reconciliation checks the stable identifier in pending and delivered platform lists and never resubmits an uncertain notice. A missing platform record stays unknown. The inbox retains the incident and supports independent human acknowledgment. On app readiness or window focus, call `danie_notification_open({generation})` to consume a saved OS click for the active scope. The native pending slot expires 300 seconds after it receives the click. The command requires the same live slot before and after the scoped broker lookup. It returns null for an expired or superseded click, or the generation and resolved notification and incident IDs. Use the existing incident-detail command to navigate. Installed-app submission, delivery and clicks still need macOS qualification.

## POST /desktop/v1/danie/model

Use `danie_model_status({generation})` to read the currently served `active_digest`, `artifact_loaded`, `model_revision`, `runtime_generation` and `calibration_claim`. An ordinary workspace serves the baseline D implementation with `artifact_loaded:false`.

`danie_model_change({generation,action:"activate",candidateDigest})` or `danie_model_change({generation,action:"rollback"})` requests approval for the exact sealed model action. The native sheet identifies the current and target SHA-256 digests. The commit rechecks the approval, generation, evaluation and predecessor. It either returns a committed receipt or an uncertain approval ID. To reconcile that ID, pass the same action and candidate with `approvalId`. Reconciliation reads the receipt for the current workspace and installation. Committed receipts persist with the model write and remain readable after an engine restart or approval expiry. The receipt carries the answering engine's `runtime_generation` and the historical `committed_runtime_generation`. Refresh model status to read the artifact currently served. The scorer uses the loaded immutable reference and records its digest in decisions. Rollback selects the prior integrity-checked artifact.

Model changes require an independent laboratory cohort provisioned by the evaluator outside IPC. An ordinary app startup does not provision one. The broker rejects caller-supplied outcomes and keeps real-world promotion disabled.

## Endpoint credential rotation

On the host, call `endpoint_rotation_listen({generation, endpointId, interfaceId, address})`. The native sheet confirms one endpoint and exact LAN interface. Share the saved `.drishti-rotate` descriptor with the enrolled device. It carries public pins and scope and expires after three minutes. The host command waits until the transition commits, the operator cancels, or the listener closes.

On the endpoint, call `endpoint_rotation_connect({generation})` and select the descriptor through the native picker. The descriptor must match the enrolled host IP, root digest, leaf pin and endpoint UUID. After a committed enrollment, the endpoint Keychain stores these public identifiers with the active fingerprint under the installation scope. A restart can use that anchor for rotation with fresh native confirmation. The host verifies both P-256 signatures before asking the operator to approve the old and replacement fingerprints. Call `endpoint_rotation_cancel({generation})` to retire a live native rotation operation. Cancelled or expired listeners leave no monitoring permission.

A confirmed transition returns `scope` with `installation_id`, `workspace_id`, `organization_id`, and `endpoint_id`, plus `runtime_generation`, `current_fingerprint`, `replacement_fingerprint`, and `rotated_at_ms`. The generation in this receipt identifies the host broker. A command can return null on cancellation or expiry. After an uncertain response, open a fresh listener for the same device and reconnect. The durable transition can be read using the same old and staged fingerprints while the replacement remains active. Recovery of a local interruption uses one Keychain anchor for the selected host. Pairing on the replacement key requires fresh monitoring approval.

The macOS host uses the authenticated private `POST /desktop/v1/endpoint-peers/rotation` route. It issues a one-minute v1 proof challenge bound to the workspace, endpoint, broker generation and both credentials. The SQLite transaction replaces the registry binding and retires the old authorization period together. Renderer requests send public selectors and cannot invoke the private route or assert native approval.

## Endpoint revocation

The macOS Devices panel calls `pairing_revoke_peer({generation, endpointId, fingerprint})` for the selected record. Native code checks the current registry binding before showing the confirmation. The authenticated private `POST /desktop/v1/endpoint-peers/revoke` request contains `endpoint_id` and `fingerprint`. The SQLite writer compares the fingerprint with the live binding before saving revocation. A different credential returns `endpoint_peer_credential_changed` with HTTP 412. The native broker tells Devices to refresh the registry. The committed receipt returns the exact selectors and `revoked_at_ms`. Exact retries return the first revocation time, and native retirement stops workers for that credential.

[PROTOCOL]: Update this header on change, then check AGENTS.md
