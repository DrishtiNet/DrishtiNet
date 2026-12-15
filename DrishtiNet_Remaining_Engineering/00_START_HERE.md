# DrishtiNet — Remaining Engineering Execution Files

**Review date:** 2 December 2026  
**Repository:** https://github.com/soumyachk101/DrishtiNet  
**Reviewed merged PR:** [9](https://github.com/soumyachk101/DrishtiNet/pull/9)  
**Latest main verified when preparing these files:** `93f78b231b1fd9f4eec4e1c89113da6e23dc9b06`  
**Workspace schema:** 14

This is an external collection of **18 standalone coding-agent execution prompts**, not another repository execution pack. It is designed to continue the existing V8/V9 contracts, not replace them. Each workstream contains its own baseline, scope, implementation steps, acceptance gates, security requirements, verification commands and handoff instructions. The numbering is a suggested dependency order, not a promise that each item corresponds to a single actual PR. Do not merge an unverified combined change set.

## How to use

1. Extract the ZIP. Start with `01_CAUSAL_EVIDENCE_FOUNDATION.md` and give the **entire file** to Codex in the DrishtiNet repository. The agent must fetch the current baseline, preserve your changes, and reconcile actual progress.
2. Use 02 only when 01's temporal contracts are established; use 03 after 02. Use 04 for governed adaptation, never as unrestricted self-modification. Native monitoring (05) and discovery (06) can run in parallel on separate branches/worktrees with shared contract coordination. Run the physical qualification lane (15) as soon as the correct installable candidate and hardware exist; repeat for final candidate.
3. After each workstream, verify the isolated candidate, inspect the report, then manually authorize commit/PR/merge if desired. Use Claude Code for an independent security review if useful. Start the next file from the latest merged source, skipping already satisfied requirements. Do not treat a blocked hardware or independent-data gate as completed.
4. Use the remaining functional, research, security, platform and distribution prompts as their prerequisites become available. Finish with 18 to reconcile all original acceptance criteria. The source of truth stays `docs/IMPLEMENTATION_STATUS.md` and the original V8/V9 manifests.

## Verified starting point (source inspection and repository-recorded results)

PR #9 restores strict ES2021 renderer compilation and repairs `RuntimePolicyTest.test_desktop_is_isolated_and_loopback_only`. Schema 14 includes signed endpoint flow evidence, independent source consent and durable model receipts. Authenticated flow history and cutoff graph are exposed on macOS. The G shadow read is bounded direction/protocol category novelty, not an active GNN. D is laboratory-only; runtime P and fusion remain open. Saved enrollment host pins do not restore monitoring permission after restart; a fresh session and approval are required. Automatic renewal and code-only discovery remain open.

Recorded PR #9 results: 640 Python tests in 74 isolated modules; 444 renderer tests; 390 native Rust tests; 22 standalone crate tests; renderer lint/build, layout checks, ARM64 build, Windows x64 cross-check, frozen sidecar and both packaged two-process transport tests passed. Flow test uses synthetic capture; counters use measured Darwin loopback. Tested executable source tree `ca63b72b0bcab74a635ce2fb96391bf8af45dad6`; PR-reported published tree `d935ab8ae2fcb901ac469d26b9cee07a596da260` differs only in the canonical verification entry. These are recorded results, not tests independently run while authoring this ZIP.

## File order

| File | Purpose | Priority |
|---|---|---|
| [01_CAUSAL_EVIDENCE_FOUNDATION.md](01_CAUSAL_EVIDENCE_FOUNDATION.md) | Causal temporal evidence and reference approval foundation | P0 |
| [02_PREDICTIVE_RESIDUAL_RUNTIME.md](02_PREDICTIVE_RESIDUAL_RUNTIME.md) | Runtime P-profile and prospective forecast lifecycle | P0 |
| [03_DPG_FUSION.md](03_DPG_FUSION.md) | Time-aligned D/P/G fusion and shadow decision profiles | P0 |
| [04_GOVERNED_ADAPTATION_RSI.md](04_GOVERNED_ADAPTATION_RSI.md) | Governed candidate training, evaluation, activation and rollback | P1 |
| [05_AUTHORIZED_MONITORING_RENEWAL.md](05_AUTHORIZED_MONITORING_RENEWAL.md) | Continuous consented monitoring and session renewal | P0 |
| [06_SECURE_CODE_ONLY_DISCOVERY.md](06_SECURE_CODE_ONLY_DISCOVERY.md) | Secure manual-code discovery and onboarding completion | P0 |
| [07_FLEET_ANALYST_AND_DEVICE_UX.md](07_FLEET_ANALYST_AND_DEVICE_UX.md) | Device/fleet and analyst functional parity audit | P1 |
| [08_CYBER_DIGITAL_TWIN.md](08_CYBER_DIGITAL_TWIN.md) | Production evidence-grounded Cyber Digital Twin | P1 |
| [09_SECURITY_COPILOT_AND_PROVIDERS.md](09_SECURITY_COPILOT_AND_PROVIDERS.md) | Optional workspace-evidence Copilot and provider qualification | P1 |
| [10_SAFE_DEFENSIVE_REVIEW.md](10_SAFE_DEFENSIVE_REVIEW.md) | Safe defensive remediation and human review completion | P1 |
| [11_SCIENTIFIC_EVALUATION.md](11_SCIENTIFIC_EVALUATION.md) | Independent scientific evaluation and calibration | P1 |
| [12_PERFORMANCE_AND_STRESS.md](12_PERFORMANCE_AND_STRESS.md) | System performance and bounded-resource qualification | P1 |
| [13_SECURITY_FAILURE_AUDIT.md](13_SECURITY_FAILURE_AUDIT.md) | Independent security, privacy and failure regression audit | P0 |
| [14_PLATFORM_PARITY.md](14_PLATFORM_PARITY.md) | Windows, Linux and mobile/gateway capability qualification | P2 |
| [15_PHYSICAL_TWO_MAC_QUALIFICATION.md](15_PHYSICAL_TWO_MAC_QUALIFICATION.md) | Installed two-Mac, real BPF and OS notification qualification | P0 / external |
| [16_RELEASE_PACKAGING_AND_DISTRIBUTION.md](16_RELEASE_PACKAGING_AND_DISTRIBUTION.md) | Distribution, SBOM, signing and commercial readiness | P0 for release |
| [17_RESEARCH_PAPER_AND_INVENTION_DISCLOSURE.md](17_RESEARCH_PAPER_AND_INVENTION_DISCLOSURE.md) | Research manuscript and invention-disclosure preparation | P1 / parallel documentation |
| [18_FINAL_COMPLETION_GATE.md](18_FINAL_COMPLETION_GATE.md) | Final dependency-closed acceptance and continuation audit | P0 |


## Dependency lanes

```text
01 temporal evidence -> 02 prospective P -> 03 fusion -> 04 governed adaptation
05 consent renewal + 06 manual-code discovery (independent of intelligence)
07 functional UX/analyst integration -> 08 Twin -> 09 Copilot -> 10 defensive review
11 research evaluation + 12 performance + 13 security audit (iterate as features mature)
14 platform qualification + 15 physical two-Mac qualification (external prerequisites)
16 distribution -> 18 final completion gate
17 manuscript and invention disclosure (parallel; actual claims depend on 11)
```

Prioritize P0 renewal/discovery and physical tests alongside intelligence if resources are available. Optional AI, platform expansion and documentation do not block core offline macOS development; they remain subject to the original scope and qualification gates. Files 07, 10 and 14 include V8 backlog reconciliation rather than asserting every legacy feature is absent. No billing, mandatory cloud, UI redesign, rebranding or unrestricted RSI is in scope. No autonomous remote publication or actual network changes are authorized.

## Source basis

- [PR #9](https://github.com/soumyachk101/DrishtiNet/pull/9) and [merged source](https://github.com/soumyachk101/DrishtiNet/commit/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06).
- [Canonical implementation checkpoint](https://github.com/soumyachk101/DrishtiNet/blob/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06/docs/IMPLEMENTATION_STATUS.md#stabilization-after-pr-8).
- [V9 DANIE manifest](https://github.com/soumyachk101/DrishtiNet/blob/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06/execution-pack-danie/manifest.json) and [V8 manifest](https://github.com/soumyachk101/DrishtiNet/blob/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06/execution-pack/manifest.json).
- [Feature parity matrix](https://github.com/soumyachk101/DrishtiNet/blob/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06/docs/FEATURE_PARITY_MATRIX.md), [backend API](https://github.com/soumyachk101/DrishtiNet/blob/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06/docs/DANIE_BACKEND_API.md), [research claim limits](https://github.com/soumyachk101/DrishtiNet/blob/93f78b231b1fd9f4eec4e1c89113da6e23dc9b06/docs/danie/RESEARCH_AND_CLAIMS.md).

The original contracts determine exact requirement completion. Some paths are discovery starting points; inspect the actual repository and newer commits. The zip contains prompts and guidance only, not changed product code or test artifacts. The proposed additional migration is conditional on storage need. Physical BPF/camera/notification and two-Mac runs, native Windows, independent observations, complete SBOM and signed/notarized distribution still need their own evidence. Patent disclosure is preparation only, not a patentability opinion or filing.
