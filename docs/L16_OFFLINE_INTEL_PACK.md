# L16 offline intelligence pack qualification

Use the release candidate on an owned Apple Silicon Mac with disposable workspaces and synthetic advisory and inventory fixtures. Block external networking at the OS boundary and keep authenticated local loopback available. Record the candidate digest, source commit, app and engine versions, macOS build, isolation method, and each fixture's pack ID, revision, schema, key ID, and digests where applicable. For each case, record the starting state, actual result, and redacted evidence reference. The release lead supplies the exact build and command wording. [Ticket and release gate status](IMPLEMENTATION_STATUS.md#ticket-status), [Offline proof](L19_OFFLINE_PROOF.md#native-journey).

## Approved sources and trust roots

Build this v1 pack from approved local NVD CVE 2.0 snapshots and optional CISA Known Exploited Vulnerabilities (KEV) metadata with reviewed redistribution terms. The source helper `normalize_intel_pack` accepts local NVD and KEV bytes plus the pack ID, integer revision, and UTC creation and expiry. It emits unsigned payload bytes for the release publisher to review and sign. OSV normalization remains open. Record source and schema version, publication and retrieval dates, SHA-256, license, coverage, and freshness in the release provenance record. The signed payload carries each source ID and snapshot SHA-256. A KEV flag records known exploitation in the source. A missing flag leaves exploitation status unknown. Where advisory evidence includes CVSS, label it as severity. Keep that severity distinct from KEV status and local applicability. [Normalizer](../backend/app/local_runtime/intel_pack_normalize.py) · [Pack provenance and redistribution inventory](L20_REDISTRIBUTION_INVENTORY.md#separately-signed-offline-pack-inputs).

Release engineering provisions trusted Ed25519 public roots and their key IDs through the authenticated application release channel, independently of pack files. Signing private keys stay in the protected release environment. A pack's `key_id` selects a pre-provisioned root from the application's local trust set. Root changes follow the trusted release channel. Import, active reads, rollback, and advisory matching use local files, roots, and workspace evidence. They require no online key lookup, advisory refresh, or external fallback. Shipping or advertising offline intelligence requires approved roots, publisher-signed qualification packs, and approved provenance and redistribution rights for the exact snapshots and packs. A release without provisioning requires separately approved scope and evidence that pack capability reports unavailable. [Distribution prerequisites](L20_DISTRIBUTION.md#qualification-prerequisites-and-outcomes), [Offline release verification](L20_OFFLINE_UPDATE.md#verify-the-release-offline).

For a keyed candidate, set `DRISHTI_INTEL_TRUST_FILE` at the PyInstaller build step to the release-approved `intel_trust_roots.json` and `DRISHTI_INTEL_TRUST_SHA256` to its approved lowercase SHA-256. The file is a JSON object mapping 1–16 unique key IDs to 64-character lowercase hex Ed25519 public keys and fits within 4 KiB. The freezer copies the validated bytes into the package. The default unkeyed build leaves both variables unset and displays trust unavailable. Keep fixture keys in backend test code. [Build recipe](../packaging/engine/drishtinet_engine.spec).

## V1 detached-content signature envelope

The UTF-8 JSON envelope carries exactly `envelope_version` (integer `1`), `key_id`, `payload_b64`, and `signature_b64`. The payload and the detached 64-byte Ed25519 signature occupy separate fields encoded as canonical standard Base64. Verification uses the exact decoded payload bytes prefixed with `DrishtiNet intel pack v1` and a single NUL byte. Those bytes are authenticated before parsing the payload. Record the SHA-256 of the decoded payload for provenance and the SHA-256 of the complete envelope for stored identity. The verifier caps the envelope at 16 MiB and the decoded payload at 12 MiB. The payload has its own `schema_version`, also integer `1` for this release. [Envelope verifier](../backend/app/local_runtime/intel_pack_signature.py), [Payload contract](../backend/app/local_runtime/intel_pack_contract.py).

## Staging, lineage, and rollback

Select the local pack through the native import entry point. Authenticate the envelope and validate the supported schema, metadata bounds, uniqueness, and exact versions in private workspace staging. Treat the pack as data and keep its destination under app-controlled workspace paths. Publish the immutable envelope before atomically switching the active pointer. A rejected or interrupted import before the pointer switch leaves the existing active and prior packs available. Successful activation retains the formerly active pack as the single rollback target. Reverify stored content against its recorded identity and the local trust roots when reading the active pack or restoring the prior one. [Pack store](../backend/app/local_runtime/intel_pack_store.py), [L12 storage and recovery](L12_STORAGE_RECOVERY.md).

The first activation establishes the workspace's `pack_id` lineage. Later imports must use the same `pack_id` and a revision above the highest successfully activated revision. Reimporting the exact active envelope is idempotent. A different envelope at the same revision, an older revision, and a different lineage are rejected. Explicit rollback restores the verified compatible prior pack, consumes that rollback entry, and preserves the revision high-water mark. After rollback, importing the superseded revision again is rejected. A subsequent update must advance beyond that high-water mark. [Pack store](../backend/app/local_runtime/intel_pack_store.py).

A verified prior pack remains available for rollback if the active envelope fails verification. A higher revision can also repair that state. The store keeps the last verified prior when it can. After durable publication, it removes obsolete app-owned pack files and abandoned pack stages from its private directory. The selected source media stays outside that directory.

## Freshness and match limits

Use the local UTC clock and the verified pack's creation and expiry timestamps. Report `fresh` from creation until expiry and `stale` at or after expiry, including after rollback. Report `missing` when no pack is installed and `unavailable` when active metadata fails verification or its timestamps cannot establish freshness. Reject unsupported envelope and payload schema versions at import. Keep freshness and the software match state visible independently. [Status projection](../backend/app/local_runtime/intel_pack_status.py).

An exact match requires evidence linking the canonical product to a verified installed version and an advisory listing that literal version. Report `version_unknown` for a relevant advisory when installed-version evidence is missing or unverified, or when the advisory supplies no usable exact versions. `no_exact_match` describes the coverage of the selected snapshot. The pack provides advisory evidence and makes no product-level safety guarantee. [Exact-version matcher](../backend/app/local_runtime/intel_pack_match.py).

The desktop **Offline intelligence** view provides a manual `vendor:product` catalog lookup. Installed-version provenance is unavailable from the current inventory schema, so the catalog shows relevant results as version unknown and creates no asset associations. Use synthetic matcher fixtures for the exact-version controls. The SQLite archive and pack content are separate. Preserve signed source packs alongside workspace recovery material.

## Q05 source regression evidence

On Linux x86_64 (Python 3.12.16, cryptography 50.0.0, Pydantic 2.13.4), the
source files at `35d64841b881f4c5aa08b7d3b4ee65a565dbe363` plus
[`test_intel_pack_service.py`](../backend/tests/test_intel_pack_service.py)
gave the following result from `backend/`:

```text
$ PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tests python -m unittest test_intel_pack_service test_intel_trust_roots test_software_advisory_projection
.....................
----------------------------------------------------------------------
Ran 21 tests in 0.122s

OK
```

The four new tests use a temporary writer lease, the L16 fixture publisher
and a controlled clock. After reopening the workspace, a removed key ID or
changed envelope digest made the active pack unavailable. Rejected updates
preserved rollback and its revision floor. At the exact expiry instant a
digest-bound package match became historical, while manual catalog lookup
remained `version_unknown`.

These are source checks, not installed qualification. Q05 remains **blocked**
on approved publisher roots and packs, installed offline observation, and
authorized provider and credential checks. The checklist below is unchanged.

### Build-host follow-up on 2026-12-18

The [#51 fixtures](https://github.com/DrishtiNet/DrishtiNet/commit/f4758225f41ee5a4f01b552e99aafd4fd12aaa44) ran against the schema-22 Python sources at `b920184a7b0d102c067b38b499c82ff0223b513f`. From `backend/`, run `APP_ENV=development .venv/bin/python -B -m unittest discover -s tests -p "$module.py" -q` in a fresh process per module. The pack service passed four tests, trust roots eight and software advisory projection nine.

The Apple Silicon desktop test binary built with the [#47 native dependencies](https://github.com/DrishtiNet/DrishtiNet/commit/5f626d62642e774b3aa7110fec5c7708940ecff4) had SHA-256 `77a09cca36a3dad9d7512ea211229f1e32d96d55f16b47c65bbf13af56720709`. Running `"$testbin" ai_provider_ byok_ gemini_https:: --test-threads=1` passed 26 tests. These cover off-by-default settings, exact approval and expiry, stale cancellation, redaction and connection refusal. They used fixtures. The installed credential store and live provider accounts remain unqualified.

## Testing-team checklist

| Case | Procedure and expected behavior | Outcome |
| --- | --- | --- |
| Valid import | With a release-approved root, import a fresh v1 envelope signed by its publisher. Confirm identity, freshness, and advisory count. Compare source hashes with the signed payload in the publisher record. Reopen the workspace. Exercise exact and missing version controls separately through the synthetic matcher fixtures. | Pending |
| Tampered content | In separate copies, change the payload bytes while retaining the original signature, and change the detached signature while retaining the original payload. Confirm both fail verification before activation. | Pending |
| Unsigned and unknown-key rejection | Submit an unsigned payload, then a well-formed envelope correctly signed by a fixture key absent from the local roots. Confirm both are rejected and no root is added. | Pending |
| Stale metadata | Activate a fixture with a known UTC expiry. Observe it before expiry, at expiry, and afterward using a controlled local clock. Confirm the same revision transitions from fresh to stale without a refresh or a change in provenance. | Pending |
| Unknown schema | Submit a correctly signed v1 envelope containing an unsupported payload schema. Separately submit an unsupported envelope version. Confirm rejection and preservation of the active and prior pack identities. | Pending |
| Unknown installed version | Use a known product listed in the fixture with missing or unverified installed-version evidence. Confirm the relevant advisory reports `version_unknown` and produces no exact match. | Pending |
| Preserved prior pack | Activate revisions A and B from one lineage. Reject a candidate and exercise an interrupted import before the pointer switch in a separate run. Reopen the workspace after each attempt. Confirm B remains active, A remains available for rollback, and both identities and digests are preserved. | Pending |
| Lineage | With B active, retry the identical envelope and confirm the state is unchanged. Submit a different envelope at B's revision, an older revision, and a different pack ID. Confirm rejection and preservation of the active and prior identities. | Pending |
| Rollback | With B active and A retained, explicitly roll back to A and reopen the workspace. Confirm A's verified identity and current freshness, and that no second rollback is available. Confirm a regular reimport of B is rejected and a same-lineage revision above B can activate. In a separate disposable workspace, confirm a missing or modified prior envelope leaves the active pack unchanged. | Pending |
| Offline operation | With external traffic blocked and local roots already provisioned, launch with no pack, import from local media, reopen and read findings, observe staleness, and roll back. Include an unknown-key attempt. Record observed connection attempts and confirm no external DNS, key lookup, advisory lookup, or pack download is attempted. | Pending |
