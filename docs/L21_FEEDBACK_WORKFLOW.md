# L21 manual feedback and triage

The design partner starts each case voluntarily. Prepare feedback locally with DrishtiNet in offline mode. The app performs no automatic upload. Use the private pilot agreement to confirm feedback scope and retention. [Partner consent and manual sharing](L21_DESIGN_PARTNER_CONSENT.md#local-retention-and-manual-sharing) · [Offline proof](L19_OFFLINE_PROOF.md#redacted-evidence-and-disposition)

## Prepare and review locally

1. Assign an opaque case ID. Record the candidate version and build or approved artifact digest, OS version and architecture, affected workflow, starting state, and short reproduction steps. Record what the partner expected, what they observed, how often it occurs, and what it prevents. Include a broad UTC time window or a redacted error code only if it helps correlate the issue. Describe inputs by type or use an approved synthetic fixture reference.
2. Keep existing original evidence unmodified in approved, access-restricted local storage. Index it privately by case ID, exact observation time, candidate digest, and local location. Use copies for redaction, keep the local index and paths private, and apply the agreed retention and deletion terms to originals and copies. Gather additional evidence only within the authorized device and workflow scope.
3. Record the displayed engine phase and any diagnostics read failure separately from the JSON preview. Copy only relevant runtime profile, egress, schema, storage size and limit, retention, or recorded session status. Use coarse recency or the displayed absence of an interval. Keep exact interval timestamps and full exports local. Record the app version and approved candidate digest from the handoff. [Workspace diagnostics](L13_NATIVE_WORKSPACE.md#l13-checklist), [HTML report export](L09_INTERNAL_INSTALLER.md#clean-machine-evidence).
4. Review the exact draft before each transfer. Keep partner names, contact details, device and workspace identifiers, hostnames, IP and MAC addresses, personal or internal paths, raw captures, credentials, workspace files, and exports out of the shared record by default. Treat hashed identifiers as sensitive. Check free text for values copied from errors or reports. Keep the explicit approval and the identity of the approver in the private consent record. Approve the exact redacted contents, purpose, recipient, private channel, and recipient retention and deletion terms. Repeat the review for every evidence follow-up and retest summary.

## Validate feedback metadata locally

Use the same case-sensitive UUIDv4 pilot and device aliases in the private scope and feedback records. Use separate aliases for the case and evidence. From the repository root, run `python3 -B -m scripts.pilot.pilot_feedback_scope /path/to/private-scope.json < feedback.json`. Exit `0` prints normalized metadata. Exit `2` provides a fixed rejection code. The command checks the submitted scope record. The owner confirms that authorization is current and approves any transfer.

| Feedback workflow | Required device permission |
| --- | --- |
| `fixture_import` | `fixture_import` for an approved offline fixture |
| `monitoring` | `local_capture` and native session consent |
| `evidence_graph` | `graph_review` |
| `report_export` | `report_export` |
| `backup_restore` | `backup_restore` |

For workflows outside this table, use the private case record and verify the written authorization with the scope owner. `workflow_scope_unmapped` leaves the structured record unapproved. A generic `import` entry requires that review even when the device permits `fixture_import`.

## Handoff and severity

The partner manually hands off the approved text to `[Triage owner]` via `[Agreed private handoff channel]`. If approval, recipient, or channel is pending, keep the draft local. `[Triage owner]` records receipt, severity and its rationale, the assigned `[Response owner]`, and the next action in the restricted shared record. Use the pilot's agreed support capacity and escalation route.

| Severity | Criteria and triage action |
| --- | --- |
| Critical | Suspected unauthorized collection or disclosure, or unrecoverable workspace loss. Stop the affected workflow and escalate promptly to `[Pilot escalation owner]` through `[Agreed private escalation channel]`. |
| High | An authorized core workflow is blocked without a viable workaround, or workspace integrity or recovery is at risk. Pause the affected workflow if continuing risks data and escalate to `[Pilot escalation owner]`. |
| Medium | An authorized workflow is degraded with a safe workaround, or the issue has limited operational impact. Record the workaround and prioritize follow-up. |
| Low | A cosmetic issue, documentation gap, or suggestion with no material workflow impact. Record the disposition for review. |

Unresolved high or critical security issues block external beta. [Candidate security criteria](L19_QUALIFICATION.md#handoff-matrix) · [L20 gate decision](L20_DISTRIBUTION.md#gate-decision-and-evidence-retention)

## Response, retest, and closure

- `[Response owner]` records the UTC response date, confirmed impact, decision, workaround or candidate fix reference, and next action. Request only the missing redacted facts needed to proceed.
- `[Retest owner]` retests the original steps within the authorized scope on the identified candidate. Obtain fresh written authorization for a new candidate digest, device, or workflow. Record the candidate version and build or artifact digest, UTC test window, expected and observed behavior, and outcome (`Pass`, `Fail`, `Blocked`, or `Pending`). Keep original evidence and exact timestamps local. Share only the reviewed redacted result. A failed, blocked, or unattempted retest keeps a fix case open.
- `[Triage owner]` records closure date, reason, and confirmation from `[Partner reviewer]`. A fixed case needs a passing retest. A duplicate or another agreed disposition needs a recorded reason and any outstanding action. On withdrawal or pilot expiry, stop affected sharing and apply the agreed deletion terms to local and transferred copies. Record the permitted disposition in the restricted record. [Partner withdrawal terms](L21_DESIGN_PARTNER_CONSENT.md#withdrawal).

## Shared case record template

| Field | Initial entry |
| --- | --- |
| Case ID and review reference | `[Opaque case ID]` · `[Opaque approval reference]` |
| Approved report metadata | Pending |
| Handoff and receipt | `[Agreed private handoff channel]` · Pending |
| Severity, rationale, and next action | `[Triage owner]` · Pending |
| Response and decision | `[Response owner]` · Pending |
| Retest and redacted result | `[Retest owner]` · Pending |
| Closure and confirmation | `[Triage owner]` · `[Partner reviewer]` · Pending |
