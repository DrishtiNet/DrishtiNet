# L21 private beta closeout and public-launch decision

**G6 private pilot review is `blocked` pending L20 approval. The founder’s public-launch decision is `pending`.** Use this template for each signed macOS Apple Silicon candidate. [G6 readiness criteria](#private-pilot-review-readiness-g6) · [Implementation status](IMPLEMENTATION_STATUS.md#l21-private-beta-preparation)

## Candidate and scope

Record the release version, source commit, final signed installer filename and full SHA-256, signed manifest and signing identity references, supported hardware and macOS build matrix, and pilot dates. Record the closeout owner and keep a dated record of any scope changes. All fields await evidence. Index every result and both decisions by the final installer SHA-256. A changed installer digest opens a new record and requires candidate-specific qualification and fresh written authorization. New devices or workflows require fresh written authorization before use. [Signed-release gate](L20_DISTRIBUTION.md) · [Design-partner consent](L21_DESIGN_PARTNER_CONSENT.md)

Keep consent, device mappings, incident details and approvals in restricted storage. Use opaque references in the shared record. Feedback is optional and shared manually after the partner approves the exact redacted material, recipient, purpose, channel and retention. Keep raw telemetry, workspace files and full diagnostics local. [Design-partner consent](L21_DESIGN_PARTNER_CONSENT.md) · [Private support guide](L21_SUPPORT_GUIDE.md)

## Private pilot closeout

Before pilot activity, record the signed release evidence, authorized scope, agreed limits and support and recovery arrangements. At closeout, complete the remaining rows with observed results. For each row record the evidence reference, owner, observation dates, and any unresolved gaps. Mark capacity `unmeasured` and other unfinished work `incomplete` until there is evidence. Record any scope exclusion and its review basis. A zero count or an incident-free result requires a documented review window and source.

| Record | Evidence to retain | State |
| --- | --- | --- |
| Signed release and prior gates | G1–G5 results for the exact candidate, supported targets and advertised features. Reference the L19 qualification, L20/G5 disposition, signed manifest verification, installer digest, signature and notarization verification, SBOM, release notes, and legal and security evidence. Record any incomplete gate. [L19 qualification](L19_QUALIFICATION.md) · [L20 distribution](L20_DISTRIBUTION.md) | `pending` |
| Authorized scope and consent | Reference the signed partner agreement and per-device authorization, including permitted workflows and interfaces, authorized operators, pilot dates, retention and withdrawal terms. Record actual participation by opaque device reference. Record the observed native session consent and any revocation, withdrawal, expiry or deletion action within scope. [Design-partner consent](L21_DESIGN_PARTNER_CONSENT.md) | `pending` |
| Capacity and claims | Record measured capacity by candidate, hardware, macOS build, workload and duration, with observed limits and degraded behavior. Record the agreed device, workload and support limits against those measurements. List each proposed claim with its evidence, applicable scope and limitations. Mark unmeasured capacity explicitly. Exclude unsupported claims and record how unverified features are disabled or labeled experimental under the release gates. [L19 qualification](L19_QUALIFICATION.md) · [Release notes](L20_RELEASE_NOTES.md) | `pending` |
| Support and feedback | Reference the support guide, private support channel, coverage hours, issue owner and escalation path. Record each issue’s date, scoped impact, severity, owner, state and resolution or open action. Reference optional, partner-approved redacted feedback and record gaps in coverage or feedback. Record offline operation and evidence of no automatic upload. [Support guide](L21_SUPPORT_GUIDE.md) · [Offline proof](L19_OFFLINE_PROOF.md) | `pending` |
| Stops and rollbacks | Record the trigger and time, affected device and workflow references, stop action, data impact, and recovery outcome. For rollback record both installer digests, the backup or restore reference, verified recovery and any unresolved loss or gap. Record consent or authorization required before resuming. Include withdrawal, expiry and agreed data disposition where applicable. [Recovery](L19_RECOVERY.md) · [Offline update and rollback](L20_OFFLINE_UPDATE.md) | `pending` |
| Closeout disposition | Record whether to close, hold, stop, roll back, or propose another scoped pilot. Record the basis, open risks, owner and next action for each outstanding item. Record retention or deletion completion and any outstanding actions for approved shared copies. | `pending` |

## Private pilot review readiness (G6)

Before enrollment, give all six candidate fields in the readiness template the exact final installer SHA-256. Set each gate's status and reference its reviewed evidence. From the repository root, run `python3 -B scripts/pilot/pilot_readiness.py < readiness.json`. Exit `0` means eligible for human review, `1` means blocked, and `2` means the command or JSON input is invalid. The reviewer verifies the referenced evidence and records the decision. Run `python3 -B scripts/pilot/pilot_scope.py < scope.json` to validate the private device scope and get redacted counts. [Readiness template](../scripts/pilot/examples/readiness.pending.json) · [Release handoff](L21_RELEASE_HANDOFF.md)

| Decision field | Entry |
| --- | --- |
| Review outcome | `pending` |
| Candidate SHA-256 and closeout reference | Pending |
| Reviewer, decision date and rationale | Pending |
| Disposition, open items and owners | Pending |

Record `pass` before enrollment when the G1–G5 results, measured capacity, signed scope, and support and recovery instructions support the proposed pilot. Keep a risk and issue register with severity, owner, and disposition for each entry. Record observed exercise outcomes separately at closeout. [L20 gate decision](L20_DISTRIBUTION.md#gate-decision-and-evidence-retention) · [Evidence worksheet](L21_PILOT_EVIDENCE_WORKSHEET.md)

For G1, resolve P0 findings or disable affected features. Verify that benign results trigger no remediation, matches stay within scope, the local API requires authentication, and the candidate excludes demo credentials and unverified legacy routes. For G2–G4, retain clean-target desktop, lifecycle and IPC evidence, consent and revocation, durable ingest, retention and restart evidence, and validation of the served model and offline intelligence provenance where applicable. Disable unverified advanced features or label them experimental after applicable safety and security criteria pass. Qualify any proposed optional generation separately and include disabled and unavailable provider states in core offline qualification. [Runtime inventory](L04_RUNTIME_INVENTORY.md) · [L19 handoff matrix](L19_QUALIFICATION.md#handoff-matrix) · [Provider acceptance](AI_PROVIDER_ARCHITECTURE.md#acceptance)

## Founder’s public-launch decision

| Decision field | Entry |
| --- | --- |
| Public-launch outcome | `pending` |
| Candidate SHA-256, proposed public scope, release notes and claims | Pending |
| G6 review reference and legal and security review decisions | Pending |
| Founder’s explicit dated decision reference and rationale | Pending |
| Conditions, outstanding actions and owners | Pending |

Record `pass` only after the founder explicitly approves public launch for the identified signed candidate and public scope, with the G6 record, pilot closeout, and completed legal and security reviews attached. Record a hold as `blocked` when a prerequisite prevents a decision and `fail` when the founder declines launch.

For either record, use `pending` while evidence or review is outstanding, `blocked` when a named prerequisite is unavailable, and `fail` when the evidence violates an acceptance criterion or a required item is missing at decision time. Record the specific gap and owner for every `blocked` or `fail` outcome.
