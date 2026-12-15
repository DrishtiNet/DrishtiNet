# backend/app/local_runtime/danie_alerts/

> L2 | Parent: [Local runtime](../AGENTS.md)

`orchestration.py` keeps an enrolled endpoint out of collection until both host approval and endpoint approval are granted. That pair starts one session id. Denial or cancel returns to enrolled and not monitoring. Pause, unavailable, revoke, and retire stop intake. Pause, unavailable, revoke, and retire mark later scores stale. A cold boot does not resume collection. Native C05 and F05 evidence is not available. DN-A06 stays blocked.

`policy.py` consumes a supplied D-only score or an abstain. It does not compute the math engine. The fixture rule opens one security incident after 2 of the last 3 consecutive eligible windows are at or above tau. A gap, an invalid profile, or a stale window clears that buffer. Tau clear is lower than tau and resolves an open incident. Insufficient evidence and coverage loss are health warnings. A legitimate shift is not a security anomaly. The lab tau is not a production calibration claim. Shadow profiles record a would-alert without opening an incident. Calibrated profiles abstain when no calibration cohort is supplied. Decisions carry no host control actions.

`inbox.py` stores incidents, decisions, feedback, and the notification outbox. Schema 12 includes those tables in the workspace. The outbox row is inserted in the same transaction as a new incident. An outbox insert is not delivery. `record_platform_outcome` stores `delivered` only when the caller reports that platform result. Permission denied or unavailable keeps the inbox row. Delivery attempts are idempotent, stop after 3, and allow one security notification per device per 60 seconds. Feedback stays `applied_to_model = 0`. Export omits evidence payloads and keys.

`explanation.py` orders stored contributions and reports baseline, coverage, and source kind. It keeps anomaly, verified threat indicator, and human-confirmed incident distinct. Counts come from the stored rows.

`pipeline.py` admits a window through orchestration before the policy or the inbox can record a security incident.

The runtime calls `persist_alert_decision` inside its counter transaction. The verified credential revision distinguishes alerts that share an endpoint and counter sequence after rotation. The same transaction writes the advisory incident and outbox. Standalone inbox decisions use the unscoped key.

[PROTOCOL]: Update this header on change, then check AGENTS.md
