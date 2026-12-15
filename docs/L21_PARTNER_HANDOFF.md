# DrishtiNet design-partner handoff

**Draft for approval.** Begin the private pilot only after the release team approves evidence for the exact installer and the partner gives written consent for the scope and retention terms. Keep device identifiers, signatures, and approval records in the private consent record. [Design-partner consent](L21_DESIGN_PARTNER_CONSENT.md)

DrishtiNet gives your team a private desktop workspace to review stored inventory and network evidence offline, without an account. Use only the workflows listed in your pilot scope.

## Pilot scope

| Item | Agreed details |
| --- | --- |
| Signed candidate | [Version and installer filename] · [Full installer SHA-256] |
| Approved hardware and OS | [Apple Silicon Mac model and hardware configuration] · [macOS version and build] |
| Allowed devices and workflows | [Private device references, authorized workflows, and approved interfaces] |
| Agreed capacity | [Device limit, measured workload limits, and support capacity] |
| Pilot dates | [Start and end dates] |
| Known limitations | [Candidate-specific limits and unavailable features from approved release notes] |

Monitoring counts bytes and packets on one approved interface. Forecasts are experimental and have uncalibrated scores and unverified time horizons. Use forecasts for human review. [Release notes](L20_RELEASE_NOTES.md)

## Local consent and manual sharing

Monitoring starts off. If monitoring is in scope, choose an approved interface and review the native prompt. Select **Start Monitoring** to allow the app to count all bytes and packets the Mac reports for that interface during the session. Select **Cancel** to leave monitoring off. **Revoke consent** ends the session. Starting another session, switching interfaces, restarting the engine, or reopening the app requires fresh consent. Previously saved records follow the agreed retention and deletion terms. [Monitoring consent](L21_DESIGN_PARTNER_CONSENT.md#consent-for-one-native-monitoring-session)

Workspace data stays on your Mac and the app sends nothing automatically. Sharing feedback or evidence is optional. Before each transfer, review the exact material, remove sensitive details, and approve what to share, why, with whom, through which private channel, and how long they can keep it. Send only the approved material yourself. [Local retention and manual sharing](L21_DESIGN_PARTNER_CONSENT.md#local-retention-and-manual-sharing)

## Support and feedback

Use [Approved private support contact and channel] during [Support hours and time zone]. Use that channel to report problems or withdraw from the pilot. Send optional feedback at [Agreed check-in dates and final feedback date]. [Private support guide](L21_SUPPORT_GUIDE.md#private-support)

## Offline install and updates

Use the approved signed installer from local media. Verify it against the signed manifest and the full SHA-256 above before opening it. Follow the offline procedure for installation, updates, and rollback. A different installer digest requires fresh written consent before you use it in the pilot. [Verify the release offline](L20_OFFLINE_UPDATE.md#verify-the-release-offline) · [Prepare and install](L20_OFFLINE_UPDATE.md#prepare-and-install) · [Roll back](L20_OFFLINE_UPDATE.md#roll-back)
