# Autonomous execution loop

**Operator:** the owner is busy. Do not ask routine questions or stop for routine approval, a completed file, a passing test suite, an intermediate build, or a progress report. Make safe, reversible decisions from the current project instructions and evidence.

Read `00_ENGINEERING_CONTRACT.md` and `00_START_HERE.md` in this directory. Use the current local project as the authority. The numbered execution files describe remaining work as of the reviewed baseline; skip already verified acceptance cases after checking current evidence. Do not rewrite completed features.

## Loop algorithm (instructions for the coding agent)

1. Locate the current checkout and the active `docs/IMPLEMENTATION_STATUS.md`. Read the latest checkpoint. Initialize a V8 checkpoint only if none exists. Use `manifest.json` and the numbered files as the execution queue.
2. Reconcile acceptance cases with current code; do not infer completion from filenames or test count. For each requirement, mark source and required verification separately. A blocked qualification may coexist with verified source work.
3. Select the lowest-numbered actionable requirement whose implementation dependencies are met. If a prerequisite is unavailable, separate achievable sub-tasks from the unavailable qualification. Work on independent requirements instead of waiting.
4. Inspect relevant code and contracts; implement a bounded vertical slice; test actual behavior; fix regressions; update authoritative records. Retain rollback strategy. Verify untrusted inputs, permission denial, cancellation, lifecycle and recovery as applicable.
5. Continue within the current file while there is achievable work. After all its cases are verified to the required level or genuinely externally blocked, move to the next file automatically. Never stop just because a phase or milestone finished.
6. After all files have been assessed, execute `17_FINAL_COMPLETION_GATE.md`. Re-scan for missed requirements, regressions and newly unblocked prerequisites. Return to the exact numbered file/requirement for each actionable finding. Repeat until the completion gate passes or no executable requirement remains in the present authorized environment.

## Blocker discipline

A blocker is not a failed test, routine design choice, large scope, or uncertainty that can be resolved by inspecting source. Diagnose those and continue. A genuine blocker is a named missing prerequisite such as authorized credentials, supported local model, native target hardware, required approval, trusted dataset, signing identity or inaccessible tool.

For each blocker, record what is missing, the exact affected acceptance case, strongest verification achieved, what independent work was completed, and how to retest after the prerequisite changes. Do not repeatedly retry an unchanged external blocker. Reassess on new evidence or session resumption. If a tool denies an action, do not circumvent the denial. Defer actions requiring the owner's authorization and proceed elsewhere.

## Stop policy

Continue until **100% of the applicable requirements are implemented and verified at their required level**, including final acceptance, or until all remaining work is genuinely externally blocked or a hard tool/session/environment limit prevents further progress. Do not shrink the scope, count blocked items as verified, or claim 100% because no tasks are executable locally.

Never terminate an otherwise productive run to ask a routine question. Do not spin in an infinite retry loop: when a full pass yields no actionable work, record the precise blockers and resume triggers. If execution is forced to end, persist the checkpoint before ending whenever possible.

## Resume protocol

On each new session:

- Read the latest V8 checkpoint and the current working tree.
- Verify that the next action remains appropriate. Do not revert or restart completed work.
- Reassess changed prerequisites; continue from the first actionable requirement.
- Keep the owner free of routine interruptions.

If reporting is unavoidable, report the strongest verified result, unresolved acceptance cases, blockers, current checkout state and exact next action. Do not send a report in place of continuing when further work is possible.

**Begin immediately with 01_BASELINE.md (or the verified resume point).**
