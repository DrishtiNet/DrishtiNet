# L21 design-partner authorization and consent

Complete this template in a private approval record before the pilot. Keep names, contact details, device identifiers, signatures, and approval records in restricted storage outside the repository, product telemetry, and device enrollment. Use opaque references in any shared copy. Blank fields grant no permission.

## Device and workflow authorization

| Field | Entry |
| --- | --- |
| Signed candidate version and artifact name | |
| Candidate artifact SHA-256 | |
| Signing identity and signed manifest reference | |
| Pilot start and end dates | |
| Agreed device limit, support capacity, and known limitations | |
| Private withdrawal contact or channel | |
| Partner representative signature and date for pilot scope and retention terms | |

Repeat the row for each device. The device owner or a representative with documented authority for that device and its use signs and dates the authorization. Record only the named workflows and interfaces that the authorizer permits. A new candidate digest, device, or workflow requires fresh written authorization.

| Private device reference | Authorized operator reference | Approved workflows and interfaces | Authorizer and basis of authority | Signature and date |
| --- | --- | --- | --- | --- |
| | | | | |

## Consent for one native monitoring session

Written authorization defines the pilot scope. Monitoring starts off. Within that scope, the authorized operator chooses an interface and selects **Start Monitoring** in the native prompt to consent to that session. The prompt previews bytes received, bytes sent, packets received, and packets sent. The counts cover all traffic the OS counts on the selected interface during that session. Active discovery requires separate scoped consent. **Cancel** leaves sampling off. A new session, interface switch, engine restart, or app relaunch requires fresh consent. **Pause monitoring** stops sampling and leaves the final totals visible. **Revoke consent** ends the session grant and clears its live baseline and totals. [Native monitor](L10_NATIVE_MONITOR.md)

## Local retention and manual sharing

Agree on retention for each category the candidate persists locally, including any approved monitoring intervals, pending spool records, derived records, caches, diagnostics, exports, and backups. Use OS-user-private storage and separate private directories and permissions for different OS users. During onboarding, review what the candidate collects and the supported inspection, export, and deletion procedures. Record who deletes each category, when, and how local and separately stored copies are removed. Keep secure-erasure claims out of pilot materials for SSDs and third-party backup media. Revocation stops sampling. Apply the deletion terms to previously retained records. [Local storage and retention](L12_STORAGE_RECOVERY.md#retention-and-storage-pressure) · [Owner-approved cleanup](L20_UNINSTALL.md)

| Data category and private storage location | Retention period or expiry date | Deletion owner and method, including copies |
| --- | --- | --- |
| | | |

The pilot uses offline mode with no automatic upload. Sharing feedback or evidence is optional. Before each manual transfer, the partner reviews the exact contents, removes sensitive identifiers and unrelated data, and approves the redacted material, purpose, recipient, channel, and recipient retention. [Manual feedback workflow](L21_FEEDBACK_WORKFLOW.md#prepare-and-review-locally) · [Offline proof](L19_OFFLINE_PROOF.md#redacted-evidence-and-disposition)

| Redacted material reference and purpose | Recipient and transfer channel | Recipient retention and deletion terms | Partner approval and date |
| --- | --- | --- | --- |
| | | | |

## Withdrawal

An operator can revoke session consent in the app at any time. Through the private contact above, the device authorizer can withdraw device or workflow permission and the partner can end participation. On withdrawal or pilot expiry, stop the affected monitoring and workflows, stop sharing affected data, and apply the agreed deletion terms. Use the approved sharing terms to request deletion of copies already transferred.
