# ml_engine/danie_adaptation/

> L2 | Parent: [ml_engine map](../GEMINI.md)

`canonical.py` encodes sorted JSON and rejects nonfinite values.

`governance.py` admits explicitly authorized windows. Denied consent stores nothing. Poisoned, revoked, partial, stale, over-cap, and deleted rows stay out. The manifest digest covers evidence ids, not values.

`drift.py` flags a median shift and can build an unpromoted median/MAD candidate. A drift flag does not change the active pointer. The search stops when cancelled or when the window cap is exceeded.

`gate.py` accepts a candidate only when the digest matches and every pair among training, validation, calibration, and test is disjoint. Validation needs at least 30 ids. The fixture path still takes caller alert counts and rejects negatives. `evaluate_sealed` counts alerts from labeled rows and does not take those counts as arguments. The same test-id set can be scored once. A different digest for that set is rejected as a retune. Acceptance is not promotion. `promote_controlled` reruns the sealed evaluator and does not take an approval flag.

`promotion.py` stores immutable bundle bytes in disposable SQLite. The bundle insert commits before the pointer swap. Approval is a separate boolean. Rollback restores the previous compatible bundle and does not rewrite decision rows.

This package does not open sockets, rewrite source, or change security policy. A native operator workflow is not qualified here.

[PROTOCOL]: Update this header on change, then check AGENTS.md
