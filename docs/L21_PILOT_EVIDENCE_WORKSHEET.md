# L21 pilot exercise evidence worksheet

**Exercise results pending.** Use one worksheet per final signed macOS Apple Silicon installer SHA-256. Record the approved candidate and pilot scope before use. A changed installer digest requires a new worksheet, candidate-specific qualification, and fresh written authorization. [L21 pilot runbook](L21_PILOT_RUNBOOK.md) · [L21 beta gate](L21_BETA_GATE.md)

| Candidate and scope | Entry |
| --- | --- |
| Release version and signed DMG filename | |
| Full installer SHA-256 | |
| Pilot dates | |
| G6 decision and written pilot scope references | |
| Candidate-specific L19 native E2E and offline proof references | |

Enter the approved workflow for each exercise and use an opaque alias for the authorized device. Keep device mappings, identities, signed authorizations, support details, logs, raw traffic, and workspace data in their approved local or restricted locations. Use only opaque references to the restricted evidence. Keep outcomes pending until observed. Record any blocker or scope exclusion with its basis in the restricted record. [Design-partner consent](L21_DESIGN_PARTNER_CONSENT.md) · [L19 native E2E](L19_NATIVE_E2E.md) · [L19 offline proof](L19_OFFLINE_PROOF.md)

| Exercise | Device alias | Approved workflow | Expected outcome | Observed outcome | Opaque evidence reference |
| --- | --- | --- | --- | --- | --- |
| Offline first use | | | The verified DMG installs and launches offline. The bundled engine is ready, a private workspace opens without an account or download, and the approved local fixture produces the expected visible result with any applicable limits. Monitoring starts off. [Pilot runbook](L21_PILOT_RUNBOOK.md#3-enroll-and-complete-first-offline-use) | Pending | |
| Local monitoring, where authorized | | | Sampling stays off until the operator explicitly grants native consent for the authorized interface and session. Pause stops sampling, revocation ends the grant, and a new session, interface switch, engine restart, or app relaunch requires fresh consent. [Native session consent](L21_DESIGN_PARTNER_CONSENT.md#consent-for-one-native-monitoring-session) | Pending | |
| Support escalation | | | The agreed private channel routes the issue to the assigned owner. The restricted support record captures the candidate, affected scope, severity, and disposition or open action. [Pilot runbook](L21_PILOT_RUNBOOK.md#4-support-the-pilot-and-enforce-stop-conditions) · [Support guide](L21_SUPPORT_GUIDE.md) | Pending | |
| Optional manual feedback | | | Automatic upload stays disabled. Any manual transfer follows the partner’s approval of the exact redacted contents, purpose, recipient, channel, and retention. [Manual sharing](L21_DESIGN_PARTNER_CONSENT.md#local-retention-and-manual-sharing) | Pending | |
| Owner-requested stop | | | Affected enrollment and workflows end, affected monitoring grants are revoked, and further sharing of affected data stops. The restricted record captures the stop scope and any retention or deletion actions still open. [Pilot runbook](L21_PILOT_RUNBOOK.md#4-support-the-pilot-and-enforce-stop-conditions) · [Withdrawal](L21_DESIGN_PARTNER_CONSENT.md#withdrawal) | Pending | |
