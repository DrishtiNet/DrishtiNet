# scripts/qualification/

> L2 | Parent: [Project map](../../GEMINI.md)

`profile_native.py` samples a selected app and its direct engine child and emits redacted process observations.

`summarize_profile.py` validates local sample records and reports aggregate process measurements.

`qualification_record.py` checks candidate-bound qualification records for evidence and unresolved release blockers.

`verify-live-flow-evidence.py` validates a redacted M02/M05/M06 BPF evidence record from stdin against the expected candidate ID, artifact SHA-256, target OS and architecture. Its module docstring defines the four required outcomes, evidence references and exit statuses.

`verify-v10-candidate.py` checks the builder app and internal DMG against their inventories. It evaluates readiness, installed launch and reopen against the externally supplied build schema. Its historical default remains schema 10. With `--installed-lifecycle`, it also checks isolated import, export, recovery and shutdown evidence and requires an explicit schema.

`verify-endpoint-pairing-evidence.py` validates eight redacted P05 cases against the exact installer digest and distinct Mac aliases supplied by the reviewer.

`verify-windows-installer-evidence.py` hashes the supplied NSIS candidate and checks redacted W02/W06 install, launch, reopen and uninstall evidence against its workspace schema. It binds the builder's offline WebView2 handoff to the same installer digest.

`measure-danie-renewal.py` measures renewal admission, exact acknowledgment replay, and fleet read latency in disposable workspaces. It records the source identity and sample distribution without device data.

`measure-danie-fleet.py` measures synchronized signed counter and flow admission for one or four synthetic peers. It verifies exact Fleet attribution and records per-source timings while replaying all bounded history pages against the signed receipts. It measures SQLite writer contention, atomic rejection at the evidence row limit, and recovery without stale authorization.

`measure-danie-counter-ingress.py` drives the private broker over real loopback HTTP with one or four synthetic signed peers. It measures exact durable receipts, capped same-peer and queued backpressure during a held writer, explicit disconnect before dispatch, and recovery with no extra commits.

`measure-danie-deferred-counter.py` drives four synthetic signed peers over authenticated numeric loopback. It parks D scoring, measures durable v2 evidence acknowledgment and queue saturation, then verifies terminal decisions and exact retry. Its output binds the source and reports only aggregate measurements.

`measure-danie-prospective.py` measures signed counter intake and concurrent aligned shadow reads across one or four peers in one disposable workspace. It verifies forecast and projection limits, exact retained references and continuity links, and abstention after forecast eviction.

`measure-danie-training.py` measures governed training at the 256-input limit and the laboratory gate at 256 validation and 256 holdout rows. It records real CPU, wall time, process peak RSS and storage growth in disposable signed counter workspaces. It verifies artifact integrity, exact durable retries and an unchanged served model.

`measure-danie-outbox.py` measures signed counter commits that open incidents, durable notification claims, synthetic acceptance receipts and scoped navigation reads for four disposable peers. It has no operating-system notification submission.

`danie_manifest.py` validates a local DANIE qualification manifest. Manifest-only mode exits 2 with `blocked_empirical`. Explicit evaluation uses a pinned plan and computes offline diagnostics. Holdout preflight checks a separately pinned review and returns redacted structural evidence without scoring.

[PROTOCOL]: Update this header on change, then check AGENTS.md
