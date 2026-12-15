# backend/app/local_runtime/paired_rollback/

> L2 | Parent: [Local runtime](../AGENTS.md)

`__init__.py` exports the capture sealer and preflight API at the package root.

`preflight.py` seals a V1 manifest by default or V2 with a verified pack snapshot from an authenticated archive, bounded spool capture, and caller-verified installer and pack identities. Preflight compares the same evidence and checks replay against committed receipts. The native caller holds capture exclusion.

`manifest.py` decodes authenticated metadata and validates scope, archive, SQLite, installer, spool, and pack fields. V2 additionally requires the source pack revision high-water mark, or null for absence.

`manifest_crypto.py` seals and authenticates exact manifest bytes with a key derived from the backup key.

`pack_evidence.py` checks the writer lease for the workspace, verifies the locked L16 pack snapshot against caller-approved prior-bundle roots, and returns exact active and prior envelope identities and the high-water mark from their pointer. The role-only interface projects the same snapshot.

`pack_restore.py` authenticates retained envelopes with the shared pack verifier and restores V2 pack roles and revision history into the leased pending target before replay.

`command.py` accepts private macOS capture protocol 2 and 3 headers with `version`, `set_id`, `scope`, `installer`, `schema_version`, `packs`, and `pack_roots`. Protocol 2 writes a V1 manifest. Protocol 3 includes authenticated revision history in a V2 manifest. The native parent provides up to 16 L16 key IDs mapped to 64-character lowercase hex Ed25519 public keys. Inspection returns the authenticated scope, installer, schema, packs and sealed digest for a UUID. Replay accepts the approved digest, target root, identities, roots and exact retained envelope bytes. Replay V1 returns `OK\n`. Replay V2 adds `cdhash` and returns a length-prefixed activation ticket. V1 capture headers omit `pack_roots` and remain supported for capture fixtures and reverification. Reverification requires EOF after the V1 header and returns `OK\n` or `ERROR\n`.

`capture.py` validates the stopped workspace against the verified prior schema. Under the same writer lease, V2 capture verifies both pack roles and their absence against the approved snapshot before archive export or the stopped-spool request. The lease stays held through set publication. Backend callers can select manifest_version=2 with pack_roots to bind the pointer high-water mark. Native capture keeps the V1 manifest default.

`publication.py` passes optional leased pack evidence to the manifest sealer and uses macOS exclusive rename to publish `rollback-sets/<set-id>/{archive.dnbackup,manifest.sealed,spool/}`. Under the source writer lease, `_inspect_published_rollback_set` authenticates the selected UUID's sealed manifest and returns its typed claims and envelope SHA-256 for consent. Inspection only reads. Publication and full verification reclaim interrupted stages. Full verification checks the snapshot and spool against the manifest and caller-supplied trust evidence and holds the snapshot open through replay.

`replay_admission.py` validates queued session transitions in the same read transaction as receipt verification.

`recovery_binding.py` binds a verified rollback set to a private target under its writer lease and records acknowledged replay completion.

`recovery_target.py` copies the verified backup point and publishes its pending binding with the target under `paired-recoveries/<set-id>/`. It resolves the same target under its writer lease on retry and yields that lease to the native caller.

`recovery_replay.py` accepts fresh native authorization through its caller. `_replay_published_rollback_set` reopens the UUID under the pinned source lease and compares the sealed manifest digest and derived absolute target path to the approved values before staging. The worker verifies the leased target binding, restores signed V2 packs from supplied envelopes or checks the existing pack store, and replays the authenticated spool into a private SQLite copy. It proves each receipt before publishing the database and recording completion. A retry returns the same completed target. The optional completion callback runs with the target writer lease held.

`release_command.py` accepts the native parent's V1 release paths and independent approval over a bounded pipe. It delegates to the L20 verifier and returns the exact installer fingerprint and signed workspace schema. V2 adds the selected DMG basename and returns its fingerprint, architecture, code hash and algorithm.

`snapshot.py` decrypts the archive in private staging and validates the exact SQLite bytes and principal.

`startup_activation.py` signs the completed binding, release and CDHash, root and SQLite identities, and replayed SQLite digest with the backup key. Paired engine startup verifies the ticket before opening the target. The leased opener checks the complete binding, target and database identities, SQLite integrity, exact schema and principal. Trial startup also checks the signed SQLite digest. Active reopen permits in-place database commits.

[PROTOCOL]: Update this header on change, then check AGENTS.md
