# backend/app/local_runtime/danie_counter_intake/

> L2 | Parent: [Local runtime](../AGENTS.md)

Post-enrollment counter intake. Enrollment is a separate record and does not submit frames. LAN bindings carry the approved address, endpoint UUID, generation, and key fingerprint. They have no sidecar token or sidecar port.

`authorization.py` is the pure session gate. It refuses an unapproved session, a foreign workspace, revocation, a stale generation, an expired pin, an expired challenge, and a wrong key fingerprint. `CounterListener.close` retires the session generation, and later submit fails closed. Deadline, malformed frames, and the contract's 1,024-byte cap are checked here. Signature checks call `verify_endpoint_counter_report` with the enrolled key. The gate passes its sequence watermark into that verifier.

`collector.py` is the collector interface. `FixtureCollector` returns four counts and one interval. A denied, revoked, missing, or unavailable source raises `CounterSourceError`, and `deliver` returns no frame. Transport control-channel bytes are `excluded` from the four counts. When the source cannot separate them, the disclosure is `unavailable` and nothing is sent.

`journal.py` is a narrow SQLite receipt journal. `commit_endpoint_counter_report` needs the leased workspace schema (`organizations`, `workspace_meta`, endpoint peers, and storage policy), so the journal keeps its own file and does not open that stack. A frame is stored only after `verify_endpoint_counter_report` accepts it (`last_sequence=0`, the same cryptographic call admission uses). One row is stored per SHA-256 of the frame bytes. Identical bytes return the same receipt. Conflicting bytes for a sequence, a replayed nonce, and a retired key are refused. Unknown and disconnect receipts do not insert a second row. History is keyed by endpoint UUID. An observed address is metadata, and two UUIDs that share it stay separate. A window with no row is a `CoverageGap` and carries no counts.

`loopback.py` is an in-process stand-in for two parties on a caller-supplied schema-12 connection. It enrolls an active key, admits one frame through `CounterListener`, and commits the verifier-accepted interval with the leased counter store. Identical bytes return the stored sequence. The endpoint UUID and active key are the identity. A later source address stays that endpoint, and a second UUID at the same address stays separate. Revocation rejects the next sequence. It does not open a socket or a BPF device.

`golden_counter_transcript.json` is the existing v1 wire frame. Its signature bytes are unchanged.

DN-C05, the native two-device counter journey, is BLOCKED. No second device is available. Fixture results do not qualify that journey. This package does not open a TLS socket.

[PROTOCOL]: Update this header on change, then check AGENTS.md
