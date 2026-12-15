# 16 | Candidate-bound qualification and private beta

**IDs:** Q01–Q07. **Depends on:** relevant feature acceptance and platform scope. Read L19–L21, release tooling, rights inventory, pilot and support procedures. This file prepares release evidence; it grants no authority to sign, approve legal rights, upload or distribute.

## Execute

- **Q01 Candidate freeze:** identify exact source, locked build dependencies, generated runtime/renderer, model/advisory artifact identities and candidate digest. Produce standalone internal artifacts via documented authorized builders. Include only necessary runtime assets and approved dependencies. Generate SBOM, checksums, notices and provenance; reconcile redistribution rights including new tooling/design assets.
- **Q02 Native clean-target journey:** use authorized clean Apple Silicon and Windows x64 targets as applicable. Verify offline installation and first launch, account-free core, actual UI permissions, imports, monitoring, persistence, native credential behavior, provider-independent operation, shutdown, recovery and uninstall/retained-data policy. Exact target OS/architecture and candidate digest required. Do not apply historical artifact results to a new candidate.
- **Q03 Performance:** measure startup, idle/active CPU and memory, throughput/ACK latency, UI freshness, DB growth, forecast and recovery, AI cancellation/latency when authorized, installer size. Compare against documented L19 budgets; investigate measured regressions. Do not invent results.
- **Q04 Security:** review IPC capability, native grants, sidecar auth, egress, SSRF, credential isolation, untrusted parsers, workspace boundaries, resource limits, prompt injection and dependency integrity. Test denial and failure cases with controlled fixtures. Resolve actionable critical/high findings before any release claim.
- **Q05 Signed distribution:** prepare required candidate-specific metadata, signature/notarization/stapling checks, independently approved trust roots, signed manifests, update verification and exact compatible prior-bundle rollback. No fabricated signing identity or legal approval; no bypass of Gatekeeper/OS protections. Actual signing/publishing requires separate authorization.
- **Q06 Pilot:** prepare L21 readiness record, supported workflows/limitations, written design-partner scope/consent, redacted feedback process, retention and support/rollback instructions. Never enroll customers or send data without authorization. Website download inventory remains gated.
- **Q07 Gate decision:** reconcile G0–G6 and L20/L21 against actual evidence. Mark blocked release conditions (signing, rights, approved pack/model/data, clean hardware, pilot consent, etc.) individually; never call the product commercial-ready while required gates fail.

## Acceptance

- Internal candidate is traceable to exact artifact identity and measured tests; all unqualified workflows explicitly listed.
- Clean-machine, signing, provider, redistribution and prior-bundle claims have independent candidate-specific evidence or remain blocked.
- Pilot readiness criteria and manual approvals are documented; no unauthorized public release.
- Public website cannot expose unapproved installers. Core still requires no developer-hosted backend.

**Handoff:** 17_FINAL_COMPLETION_GATE.md.
