# 17 | Final completion gate and next loop

**IDs:** Z01–Z05. **Depends on:** every numbered file assessed. This is not a permission to stop after the first pass. Apply `00_RUN_LOOP.md`.

## Execute

- **Z01 Coverage audit:** reconcile the stable requirement IDs in files 01–16 and every applicable legacy/product acceptance case in the authoritative parity matrix and production plan. Check actual implementation, tests, supported platforms and exact required verification levels. Add discovered missing requirements rather than dropping them. Distinguish source completion, verification completion and release gate completion; blocked requirements remain visible and unverified.
- **Z02 Regression audit:** rerun relevant current full available suites, builds and fresh packaged smoke after integration. Inspect actual user workflows and failure states. Confirm all seven provider paths, offline core, actual monitoring/flow/capture scope, endpoint/fleet, ML evidence, Twin, Copilot, remediation, storage/recovery, desktop UX, website and platform gates against evidence. No mock data as production proof.
- **Z03 Release audit:** reconcile L19–L21/G0–G6 with exact candidate identities, signing/trust/rights, approved data, native provider/installer evidence and pilot approvals. Do not publish or claim availability without required authorization.
- **Z04 Close actionable gaps:** for each unmet criterion, locate its file and requirement ID. Fix source defects, add missing workflow/test, verify and return to this gate. If a prerequisite is genuinely missing, record exact blocker, strongest verified state and retest condition. Continue all other work. Do not endlessly retry unchanged external blockers.
- **Z05 Checkpoint:** record the final evidence ledger in `docs/IMPLEMENTATION_STATUS.md`, parity and production plan. Report actual changed files, tests and exact results, strongest verification per requirement, remaining blockers and next actionable work/resume trigger. Preserve historical evidence.

## Stop decision

Only declare **100% verified completion** if all applicable requirements and acceptance evidence are satisfied, including required qualification. Source implementation completeness does not imply native or release completeness. Do not use line count, subjective percentages or passing fixture count as the denominator. Do not silently exclude blocked requirements.

If independently actionable requirements remain, immediately return to the earliest dependency-ready numbered file and continue. Do not ask the owner what to do next.

If every remaining requirement genuinely depends on unavailable external prerequisites, document a no-actionable-work checkpoint and the precise trigger to resume. If a hard execution limit interrupts the run, checkpoint the exact next action. Never falsely declare completion or circumvent permission gates.

**Handoff:** loop to the next unresolved executable requirement; only close the run when the stop conditions in `00_RUN_LOOP.md` are met.
