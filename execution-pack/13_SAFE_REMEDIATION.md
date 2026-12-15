# 13 | Evidence-bound safe remediation

**IDs:** RM01–RM06. **Depends on:** 10 Twin/evidence and 12 Copilot context contract. Read `docs/AI_REMEDIATION_ENGINE.md`, `docs/SAFE_ACTION_EXECUTION.md`, `ai_proposal_review.py`, `advisory_review_service.py` and native review/monitor lifecycle. Baseline schema v6 stores Reviewed/Dismissed decisions for eligible deterministic previews; preserve that behavior.

## Execute

- **RM01 Proposal contract:** define bounded typed advisory proposals with finding/evidence IDs, immutable snapshot, affected assets, proposed change, rationale, expected benefit, risks, preconditions, permissions, verification, rollback and uncertainty. Treat model output as untrusted data; validate independently before saving or presenting it as eligible.
- **RM02 Deterministic review:** reject malformed, unsupported, stale, cross-scope or conflicting proposals. Bind review to current evidence, policy and preview; preserve idempotent review/dismissal and audit history. Review must not alter findings or controls. Do not automatically reinterpret a model suggestion as an executable command.
- **RM03 Simulation and UX:** connect eligible proposals to bounded read-only defensive previews and a review screen with evidence, assumptions, change impact, uncertainty and manual next actions. Keep unsupported changes advisory-only.
- **RM04 Qualified narrow action:** qualify the application's own monitoring pause operation first, with explicit separate native approval, current scope/epoch, worker exit verification, bounded wait, durable audit and fresh consent for restart. No LLM-directed terminal access. Any additional executable action requires an independently approved typed allowlist and operation-specific qualification/rollback; otherwise defer it.
- **RM05 Durable storage:** version and migrate any new proposal records safely, apply scope/retention, verify recovery compatibility, preserve original evidence and avoid secret-bearing exports.
- **RM06 Verification:** test invalid/stale evidence, approval denial/expiry, duplicate retries, interrupted action, worker exit failure, restart consent and audit failure. Use disposable fixtures and authorized native monitor only; do not change actual network/security controls without explicit authorization.

## Acceptance

- Eligible proposals can be validated, reviewed, dismissed and audited without modifying external systems; model-generated proposals are independently validated.
- Only qualified allowlisted action paths can execute after explicit native approval, with verified effect and failure behavior.
- Unsupported actions remain advisory-only. No arbitrary shell, autonomous blocking or unauthorized configuration changes.
- Actual native action qualification and fixture evidence are recorded separately.

**Handoff:** 14_DESKTOP_UX_AND_WEBSITE.md. Keep any external action approval gate open and continue unrelated tasks.
