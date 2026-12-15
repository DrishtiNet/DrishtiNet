# L21 release handoff for the private pilot

L20/G5 remains blocked. The current release keychain has no usable approved Developer ID Application identity. Pilot release approval requires that identity, Apple’s accepted notarization and validated staple for the final DMG, independently authenticated manifest verification, approved use and redistribution rights for the exact candidate, and completed L19 qualification for those bytes. Applicable L16 provisioning and the remaining L20/G5 evidence are also required. [L20 distribution gate](L20_DISTRIBUTION.md) · [L19 qualification](L19_QUALIFICATION.md).

## Record the final candidate

1. Follow the signed artifact procedure in L20. After signing, accepted notarization and stapling, record the final DMG filename, exact byte count, and full SHA-256. Include the release version, source commit, supported Apple Silicon and macOS targets, workspace schema, Team ID and bundle ID. Retain the Developer ID approval and signature evidence, notarization submission ID, ticket validation and clean-target Gatekeeper result. [L20 signed artifact procedure](L20_DISTRIBUTION.md#prepare-the-signed-artifact-set).
2. Use `release_artifacts.py verify` from the L20 offline update procedure. Obtain the Ed25519 public root and expected release inputs through the independently authenticated channel. Retain the exact manifest and detached signature, approved publisher and key ID, trust provisioning reference, verifier output and exit status. Record the authenticated DMG filename, byte count and SHA-256 alongside the matching local observations before mounting. Retain the verified SBOM and release notes references. Use `assess_macos_app.sh` from the same procedure and retain its output separately from Apple’s notarization and ticket evidence. [L20 offline verification](L20_OFFLINE_UPDATE.md#verify-the-release-offline).
3. Attach the completed L19 matrix and its evidence IDs for `capacity_a`, `capacity_b`, `capacity_c`, `offline`, `recovery`, `native_e2e`, and `security`. Include the reference hardware and run IDs, measured capacity and limits, and the issue register with zero unresolved high or critical findings. Confirm the L19 installer SHA-256 matches the final stapled DMG. Attach the dated rights decision covering the exact shipped versions or digests and the L20/G5 disposition for the supported targets. [L19 handoff matrix](L19_QUALIFICATION.md#handoff-matrix) · [L20 decision and evidence retention](L20_DISTRIBUTION.md#gate-decision-and-evidence-retention).

Keep the evidence in approved release storage indexed by release version, target and final installer SHA-256. Record reviewer, owner, date and run ID where applicable. Use redacted evidence references in the pilot record.

## Fill the L21 gate

Put the same full 64-character hexadecimal digest in the top-level `candidate_sha256` and `l20_release.candidate_sha256`. Use one opaque ID in `l20_release.evidence_ref` that resolves to the restricted evidence record above. Record that same candidate and evidence in the beta gate’s **Signed release and prior gates** row. The L21 gate checks the fields and digest match. The reviewer resolves the evidence ID and confirms the release disposition. [L21 readiness template](../scripts/pilot/examples/readiness.pending.json) · [L21 beta gate](L21_BETA_GATE.md#private-pilot-closeout).

| Record field | Entry |
| --- | --- |
| Final DMG filename, byte count and SHA-256 | |
| Manifest verification output and trust provisioning reference | |
| Developer ID signature, notarization and staple evidence references | |
| L19 qualification and issue register references | |
| Rights decision and L20/G5 approval references | |
| `l20_release.evidence_ref` | |
| `l20_release.status` | `pending` |

- Use `pending` while signature evidence or a rights decision is awaited. Use `blocked` when a required prerequisite is unavailable, such as a missing Developer ID identity or missing approved trust root. Record the gap and owner in the release record.
- Record `fail` in the L20 disposition and `blocked` in `l20_release` when evidence rejects the candidate, such as an invalid signature, a digest mismatch, rejected notarization or a denied redistribution decision. Record the rejection reason, evidence reference and owner. Stop the handoff.
- Use `approved` in `l20_release` only after a documented L20/G5 `pass` for the exact digest and target. The pilot still requires its own written authorization and review. [L20 gate decision](L20_DISTRIBUTION.md#gate-decision-and-evidence-retention) · [L21 candidate and scope](L21_BETA_GATE.md#candidate-and-scope).

Any change to the final DMG bytes creates a new candidate, even when the release version stays the same. Retain the old record for audit. Open a new L21 record, clear all approval references, and reset every gate to `pending`. Regenerate and authenticate the manifest for the new bytes, obtain L19 qualification and L20/G5 approval tied to the new digest, and secure fresh written pilot authorization before use. If the manifest or a companion artifact changes while the DMG stays identical, clear the L20 approval and its evidence reference until the revised release set is authenticated, verified and approved. [L20 artifact and evidence chain](L20_DISTRIBUTION.md#artifact-and-evidence-chain) · [L21 candidate and scope](L21_BETA_GATE.md#candidate-and-scope).
