# backend/app/local_runtime/danie_evidence/

> L2 | Parent: [Local runtime](../AGENTS.md)

Disposable SQLite projection for committed counter intervals and live-flow windows. The schema id is `danie-evidence-v1`. `apply_danie_tables(connection)` creates that projection on a caller-owned connection and is for tests and other explicit disposable databases only.

Workspace revision 12 applies `DANIE_EVIDENCE_STATEMENTS` and the seed rows. `apply_danie_tables` still creates a disposable database and does not set `PRAGMA user_version`. Paired recovery and ordinary recovery accept a schema only through `CURRENT_SCHEMA_VERSION`. A newer revision is rejected. Opening a recovered workspace does not attach the DANIE runtime, so monitoring authorization from the previous generation is not resumed.

`endpoint_counter_v1` keeps the four stored counters and the half-open millisecond interval. It preserves the committed replay digest and does not add addresses or flow tuples. `available_at_ms` is not a column on the v11 interval row, so a fixture must supply the commit clock; an omitted clock stays unknown and fails the cutoff. A record is visible at a cutoff only when both `interval_end_ms` and `available_at_ms` are known and less than or equal to that cutoff.

`native_local_flow_v1` reuses v10 window validation and the canonical window digest. Stored rows keep numeric totals, coverage, and the approved interface index. Tuple addresses are not retained. `endpoint_flow_v1` is projected by the signed flow broker. The generic fixture projection rejects this source. Revision 14 retains scoped directional tuples through a separate grant link. Imported captures are marked historical. Gateway claims without trusted source, segment, time, and identity stay unresolved and store no measurement.

Detection commits the feature window, decision, and per-device cursor in one transaction after inference. Every mutation requires the active writer-lease token. Unavailable coverage and source loss store status `unavailable` and a null score. The reference score is a bounded fixture index, not a probability or a safety claim. `normal_score` means no anomaly under this model.

Retention and scoped deletion write tombstones and leave `danie_security_replay` in place. Runtime expiry writes evidence tombstones and deletes scoped derived samples and decisions in the same leased transaction. Export uses an explicit field whitelist. `read_derived_features` returns `derived_features_unavailable` for `schema_version < 12` and does not execute SQL on that path.

Runtime counter evidence records its verified collection session. Revision 13 links the evidence to the exact authorization period in the workspace.

[PROTOCOL]: Update this header on change, then check AGENTS.md
