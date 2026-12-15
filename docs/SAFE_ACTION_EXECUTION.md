<!--
[INPUT]: Uses L07 broker authentication, L10 monitor scope, native monitor and backup confirmations, L12 recovery, and the L18 advisory boundary.
[OUTPUT]: Specifies a typed action registry, one-use approval, bounded execution, verification, local audit, and recovery.
[POS]: Defines the boundary between local defensive actions and advisory review.
[PROTOCOL]: Update this header on change, then check AGENTS.md
-->

# Allowlisted local action execution

The macOS desktop broker supports one separately approved action that pauses DrishtiNet's own monitoring session. L18 simulations and recommendations remain read-only. Their snapshot IDs and targets carry advisory provenance and no action authority. Host, network and endpoint changes remain advisory-only. [Authenticated broker boundary](L07_BROKER_BOUNDARY.md#authenticated-readiness-and-renderer-status) · [Native monitor scope](L10_NATIVE_MONITOR.md#monitoring-scope) · [L18 simulation](L18_COUNTERFACTUAL_SIMULATION.md#simulation-and-manual-review)

## Registry and proposal

The broker uses a compiled, versioned registry. Each action ID and revision maps to exactly one parameter schema, scope and snapshot type, capability check, precondition, preview template, native approval label, handler, verifier, deadline, and recovery rule. Dispatch uses fixed typed operations in the local main window. Reject unknown IDs, revisions, fields, and payload types before proposing an action. Registry changes ship with the app. No runtime extension or fallback handler exists.

*IPC, internal API and data contracts* requires a pinned or checked schema for the typed boundary. Use shared schema fixtures to verify agreement across TypeScript, Rust and Python where the action or audit crosses those boundaries. Use an explicit mutation for each write and keep GET operations read-only.

| Action | Parameters and eligibility | Effect |
| --- | --- | --- |
| `pause_own_monitor` v1 | Empty object `{}`. The native monitor capability must be supported, and a running session must belong to the active workspace and current engine generation. The broker derives the scope and target from native state. | Stop new sampling for the selected DrishtiNet session through the existing pause lifecycle. Retain committed observations and allow pending telemetry to drain through normal delivery and acknowledgement. Monitoring coverage stops until the user starts a fresh session. |

The renderer requests a preview with the action ID, revision, and typed parameters. It submits only the opaque proposal ID to request native confirmation. The ID identifies a preview and conveys no authority. The broker alone derives the following immutable proposal fields.

- **Action** contains the registered ID, revision, and normalized parameters.
- **Scope** contains the typed local principal ID, active workspace ID, app launch instance, originating main window instance, and ready engine generation. Each identifier comes from native state or the authenticated engine lease.
- **Monitor snapshot** contains the running phase, monitor epoch, journal session ID, and active interface ID. The broker compares these fields by equality. Counter updates, delivery acknowledgements, and unrelated graph changes leave this snapshot valid.

Render the preview once with bounded plain text and broker-owned wording. Show the workspace, active interface scope, the pause and resulting coverage gap, pending data delivery, and the fresh consent required to start again. Return a display copy to the renderer and use the frozen version in the native dialog. Execution uses the typed proposal fields. A changed scope or monitor snapshot, window closure, or 60 seconds of monotonic time from proposal creation makes the proposal stale.

## Approval and admission

1. Reserve one broker slot from proposal creation through the terminal audit attempt and cleanup. Reject overlapping proposals as busy. Only the originating main window can request confirmation, and only the first request can move the proposal into confirmation. Recheck scope, snapshot, capability, and expiry before taking the shared native dialog guard. Show the frozen preview in a window-parented dialog with **Cancel** as the default. Follow monitor consent and archive recovery by accepting only the exact named custom result, **Pause monitoring**, from that proposal's native callback. Cancel, dismissal, callback loss, timeout, and any other button result revoke the proposal. Ignore renderer-supplied decisions and late or duplicate native callbacks. Keep the shared dialog guard while a timed-out dialog is still open. [Native monitor confirmation](../frontend/src-tauri/src/monitor_consent.rs), [Native backup confirmation](../frontend/src-tauri/src/backup_operations.rs).
2. Consume the proposal on the first matching positive callback. Recheck scope, snapshot, capability, and expiry. Insert one durable admission through the scoped workspace writer, unique by workspace and attempt ID. Start the effect only after the broker receives confirmation of that insert. A duplicate insert or uncertain commit result gives no permission to invoke the handler. Reconcile an uncertain commit by attempt ID. Keep approval authority in native memory. The durable admission is an audit record. Every fresh attempt requires a new proposal and native approval.
3. Immediately before the pause transition, check the execution deadline and serialize the final scope, capability, snapshot, and expiry checks with the transition. Fence the transition against retirement of the approved engine generation. A change before that point ends the attempt without an effect. Keep the existing pause, revoke, and shutdown controls available. A competing stop before the transition makes the approval stale. Revoke, engine loss, or shutdown after the transition can supersede verification. Gate new monitor starts from effect entry through verification and cleanup so a replacement worker cannot overlap a retiring worker.

## Execution, verification, and recovery

The separate audited pause invalidates the old epoch and detaches its worker and journal before cleanup. It uses a five-second monotonic execution budget from the accepted native callback, including the admission write, and a two-second verification budget from handler completion. The native cleanup retains ownership if verification times out. The ordinary `monitor_pause` remains the immediate safety control. [Audited lifecycle](../frontend/src-tauri/src/desktop_monitor_pause.rs) · [Approval and receipt broker](../frontend/src-tauri/src/desktop_monitor_pause_action.rs)

Window closure or caller disconnect before the transition cancels the effect. After the transition, the native broker owns cleanup even if the caller disconnects. A timeout before the transition forbids a later effect. A timeout after the transition starts yields interruption if the broker lacks a reliable handler result. Retain the slot until in-flight work quiesces and ignore late results for retired attempts. No timeout, disconnect, or retry runs the handler again.

Verify independently from native state in the admitted workspace and generation. Require the paused phase at the expected successor epoch, no active sampling session, and proof that the worker for the approved epoch exited. Confirm the native tray state and the pause record for the approved journal session. A durably queued pause record satisfies the close check while delivery is pending. A journal coverage gap must remain visible. Later delivery of already collected intervals is consistent with a verified pause. Commit the verified result within the verification budget before reporting success. [L11 durable telemetry](L11_DURABLE_TELEMETRY.md).

| Outcome | Meaning |
| --- | --- |
| `rejected` | Admission or the final precondition failed before the effect. Record a reason such as denied, stale, busy, duplicate, unsupported, cancelled, deadline expired, or audit unavailable where a scoped audit record is possible. |
| `action_failed` | The handler reported a known failure. Record the failed step and the known effect state, including partial completion. |
| `verification_failed` | The handler reported completion and the independent check found a mismatch or could not establish the outcome within its budget. Report the observed state and reason. |
| `interrupted` | Execution ended without a reliable handler result. Keep effect state unknown unless durable evidence establishes it. |
| `verified` | The scoped postcondition was observed and the terminal audit record was committed. |

The feasible rollback from a pause is a user-initiated start through normal native consent, with a new epoch, session, and baseline. Preserve the coverage gap. Never resume sampling automatically after an error, timeout, restart, or restored backup. On launch or engine retirement, discard outstanding proposals and approvals for the retired generation. Before admitting new broker effects for the workspace, reconcile unfinished durable admissions as interrupted without dispatching a handler. Report evidence of the original effect when available and otherwise record it as unknown. A stopped monitor after restart alone does not establish that the approved pause ran. Use L11 replay and L12 recovery to reconcile local telemetry. Treat restored audit records as history and use L12's separately confirmed recovery-copy workflow. [L11 durable telemetry](L11_DURABLE_TELEMETRY.md), [L12 storage and recovery](L12_STORAGE_RECOVERY.md).

The renderer can check the exact audit attempt after an uncertain response. That command reads the committed outcome or records an unfinished attempt as interrupted. A missing record after a lost admission response stays uncertain until the engine has quiesced the request. The active-generation broker releases the unresolved attempt only after it establishes a terminal record. Startup reconciles remaining admitted attempts before accepting new effects. Installed tray, confirmation and fresh resume acceptance require the exact packaged app. [Private audit route](../backend/app/local_runtime/monitor_pause_routes.py) · [Restart and lost-response tests](../backend/tests/test_monitor_pause_routes.py)

The native broker retains the latest known outcome for its exact proposal and ready engine after it releases the action slot. If confirmation or a receipt-check reply is lost, checking that proposal returns the same outcome without dispatching an action or changing audit storage. A newer terminal outcome replaces the in-memory replay entry. Durable audit history remains in the workspace and a replacement engine cannot read the previous in-memory result. [Native receipt replay](../frontend/src-tauri/src/desktop_monitor_pause_action.rs)

## Local audit

Use the existing private workspace storage and SQLite writer. Record a bounded attempt ID, action and revision, typed parameters, scoped workspace and local principal IDs, generation, monitor epoch and journal session ID, UTC timestamps, native approval decision, execution and verification outcomes, and recovery disposition. Store bounded reason codes. Keep pre-admission rejections for recognized proposals when storage permits. Exclude dialog text, interface names and IDs, addresses, raw payloads, paths, and secrets. Apply L12 storage pressure limits, keep unfinished admissions through recovery, and expire terminal records in bounded batches after 30 days. Audit stays local.

Startup reconciliation and new audited admissions each expire up to 64 terminal attempts in the current installation and workspace. Expiry runs in the same transaction as the triggering operation. Reconciliation gives an interrupted admission its own terminal timestamp.

If the terminal audit commit fails or its outcome is uncertain after the effect, show the observed state with an audit-unavailable error. Block further broker effects for the workspace until the writer can read back the terminal commit or reconcile the durable admission by attempt ID. Existing safety stops still work while audit storage is unavailable.

## Fixture criteria

Use disposable workspaces, synthetic monitor and journal fixtures, and controlled clocks and failure points.

| Case | Expected evidence |
| --- | --- |
| Valid pause | One native approval produces one effect and one durable attempt. Verify worker exit, paused state, visible tray status, and preserved observations. Admit no new samples for the old epoch. Explicit restart opens fresh consent. |
| Confirmation denial | Inject cancel, dismissal, callback loss, generic OK, and an unexpected custom label. Observe no handler call or monitor transition. Replay the ID and deliver a late positive callback. Both are inert. |
| Stale approval | Change the principal, workspace, originating window, engine generation, monitor snapshot, or expiry before confirmation and between the named approval and effect. Reject the attempt and preserve any replacement session. Reject foreign IDs and attempts to replace frozen parameters. As a control, update counters and deliver pending telemetry within the same session. The frozen preview and approval scope still match. |
| Duplicate admission | Submit overlapping proposals and issue duplicate confirmation requests and positive callbacks for the same ID. Observe at most one durable admission and one effect. Simulate a committed admission whose acknowledgement is lost and verify zero handler calls and reconciliation by attempt ID. Race tray pause, revoke, and monitor start against the approved transition. Verify independent stops work and replacement workers wait for cleanup. |
| Interruption and outcomes | Inject a known handler failure, a successful handler with a mismatched postcondition, a stuck worker, and engine loss before and after the transition. Distinguish action failure, verification failure, and interruption. A delayed waiter cannot start a retired attempt or free its slot while work continues. |
| Recovery and storage | Interrupt before admission, after durable admission, and after the effect before terminal commit. Inject unavailable audit storage at both commits. Restart and verify that incomplete admissions become interrupted, queued telemetry replays idempotently, and broker effects and sampling stay off until their own fresh approvals. Recover into a separate copy and verify archived attempts confer no approval. |
| Unsupported inputs and platform | On a target without native monitor support, return unsupported before confirmation and leave monitor state intact. Submit an unknown action, additional parameters, and an L18 scenario as an action. Reject each without dispatch. Observe no shell, privileged operation, or external network activity. |
