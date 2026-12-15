# DANIE report identifiers at schema 22

[F01 #1](https://github.com/DrishtiNet/DrishtiNet/issues/1) continues [the original inventory](https://github.com/soumyachk101/DrishtiNet/issues/55). The reports cite `522c9f98` (schema 12). The [migration list](../../backend/app/local_runtime/migrations.py) at `a26e47f1cf644cd07709e4c865d7619ac3986253` ends in the v22 deferred counter queue. Report versions are not SQLite revisions. The v14+ Post-Quantum Cryptography Master Report (pp. 1–4, 8–10) and the v15 Drishti-Nano Master Architecture Report (pp. 1–3, 21–23) were checked against this crosswalk. These pages identify requirements, not verified results.

The [implementation record](../IMPLEMENTATION_STATUS.md) remains authoritative for verification and release status. Neither a workstream nor a test name is proof of qualification.

## Product boundaries

| Profile | Data and authority | Limit on migration |
| --- | --- | --- |
| Account-free desktop | The workspace owner controls local SQLite data. The [native broker](../MASTER.md) mediates renderer requests to the private engine. Monitoring requires separate consent. | Keep local use independent of hosted accounts. [WorkspaceTest](../../backend/tests/test_l05_workspace.py) covers import into a separate copy, not transfer of permissions. |
| Legacy browser console | The server scopes authenticated requests to an organization. [Application selection](../../backend/app/main.py) and [RuntimePolicyTest](../../backend/tests/test_l04_runtime.py) separate this profile from the desktop. | Browser credentials grant no desktop commands. Do not route desktop requests through the legacy service on failure. |
| Managed Nano endpoint (proposed) | [N01 #17](https://github.com/DrishtiNet/DrishtiNet/issues/17) must identify the custodian of retained records and specify opt-in collection, retention and revocation per device. | Existing pairing is not enrollment in managed collection. No inherited grant or implicit upload. |
| Enterprise Gatekeeper (proposed) | [G01 #29](https://github.com/DrishtiNet/DrishtiNet/issues/29) must bind gateway and device identity to an authorized tenant and its admission policy. | No authority over unmanaged networks. Offline desktop use must not depend on admission or imply permission to enforce policy. |

## Post-quantum migration planes

Use the numbered matrix in the v14+ Post-Quantum Cryptography Master Report, §2, pp. 3–4. Figure 1 on p. 2 groups the subjects differently. All six upgrades are **proposed**. The links identify existing boundaries, not implementations of the upgrades.

| Plane | Report subject | What to compare in schema 22 |
| --- | --- | --- |
| P1 | Evidence exports and SQLite snapshots | [Backup and recovery](../L12_STORAGE_RECOVERY.md) distinguishes encrypted exports from live SQLite. |
| P2 | Sensor and peer telemetry | [CounterLoopbackTests](../../backend/tests/test_danie_counter_loopback.py) covers counter receipt and retry, not hybrid transport. |
| P3 | QR and short-code pairing | [pairing_host_qr and pairing_host_text](../../frontend/src-tauri/src/desktop_pairing.rs) are the host entry points. |
| P4 | Copy-on-write vault and flight recorder | The [desktop spool](../L11_DURABLE_TELEMETRY.md) records pending observations, not vault snapshots. |
| P5 | Triple-lock control, leases and failover | [record_approval](../../backend/app/local_runtime/danie_runtime/authorization.py) records consent, not network control authority. |
| P6 | Enclave quorum and FAIR exposure | The [evidence graph](../L17_EVIDENCE_GRAPH.md) describes scoped paths, not router quorum or post-quantum qualification. |

## Drishti-Nano requirements

The v15 Master Architecture Report, pp. 2–3, lists modifications, not ten shipped modules. M1 is editorial. M2–M10 are **proposed**. The right column gives review destinations, not proof of delivery.

| ID | Requirement | Review destination |
| --- | --- | --- |
| M1 | English technical text | Report only |
| M2 | Sub-4 MB endpoint memory budget | [N02 #20](https://github.com/DrishtiNet/DrishtiNet/issues/20), [Q03 #36](https://github.com/DrishtiNet/DrishtiNet/issues/36) |
| M3 | Offline record format, synchronization and expiry | [N05 #16](https://github.com/DrishtiNet/DrishtiNet/issues/16), [N09 #23](https://github.com/DrishtiNet/DrishtiNet/issues/23) |
| M4 | Offline encryption and tamper evidence | [N05 #16](https://github.com/DrishtiNet/DrishtiNet/issues/16), [N06 #21](https://github.com/DrishtiNet/DrishtiNet/issues/21) |
| M5 | Apple desktop and mobile hardware signals | [N03 #19](https://github.com/DrishtiNet/DrishtiNet/issues/19), [N13 #26](https://github.com/DrishtiNet/DrishtiNet/issues/26) |
| M6 | Retention during extended absence | [N07 #25](https://github.com/DrishtiNet/DrishtiNet/issues/25), [Q03 #36](https://github.com/DrishtiNet/DrishtiNet/issues/36) |
| M7 | Concurrent fleet reconnect | [G04 #33](https://github.com/DrishtiNet/DrishtiNet/issues/33), [Q03 #36](https://github.com/DrishtiNet/DrishtiNet/issues/36) |
| M8 | Desktop and mobile performance parity | [N10 #22](https://github.com/DrishtiNet/DrishtiNet/issues/22), [N11 #28](https://github.com/DrishtiNet/DrishtiNet/issues/28), [N12 #27](https://github.com/DrishtiNet/DrishtiNet/issues/27), [N13 #26](https://github.com/DrishtiNet/DrishtiNet/issues/26), [Q03 #36](https://github.com/DrishtiNet/DrishtiNet/issues/36) |
| M9 | Home and office transitions | [G02 #30](https://github.com/DrishtiNet/DrishtiNet/issues/30) |
| M10 | Organization-controlled vault and reserved capacity | [N08 #24](https://github.com/DrishtiNet/DrishtiNet/issues/24) |

## Versioned failure-mode aliases

This table is the canonical registry for the two reports. Use the stable topic key in new records and retain the versioned alias when citing a report. Never resolve a bare `FM01` or reuse a key for a different failure. The v14+ table (§4.2, pp. 8–10) and v15 table (§12, pp. 21–23) align by number only. Implementation and failure rates for **all 24 topics are UNKNOWN**. Nearby tests below do not establish equivalence.

| v14+ alias | Stable topic key | v15 alias | Stable topic key |
| --- | --- | --- | --- |
| v14+:FM01 | OUT-OF-BAND-LIFELINE | v15:FM01 | LOG-RATCHET-INTEGRITY |
| v14+:FM02 | ROUTER-KEY-QUORUM | v15:FM02 | DRIFT-FALSE-ALARMS |
| v14+:FM03 | STATELESS-TARPIT | v15:FM03 | QUARANTINE-REVERSAL |
| v14+:FM04 | RAM-FIRST-CLONES | v15:FM04 | BRIDGED-VM-CONNECTIVITY |
| v14+:FM05 | MONOTONIC-CLOCK-ARBITRATION | v15:FM05 | CROSS-VLAN-CONTAINMENT |
| v14+:FM06 | PEER-BROADCAST-INTEGRITY | v15:FM06 | TCP-FLOOD-TARPIT |
| v14+:FM07 | PRE-TUNNEL-OBSERVATION | v15:FM07 | CLONES-AND-RING-BUFFER |
| v14+:FM08 | VM-SNAPSHOT-QUIESCENCE | v15:FM08 | BATCHED-WAL-CRASH-RECOVERY |
| v14+:FM09 | BACKUP-WIFI-AUTHENTICITY | v15:FM09 | ROUTER-FLEET-FAILOVER |
| v14+:FM10 | PARQUET-WAL-REPAIR | v15:FM10 | LEARNING-STABILITY |
| v14+:FM11 | REJOIN-HOLD-QUEUE | v15:FM11 | KERNEL-TAMPER-EVIDENCE |
| v14+:FM12 | STREAM-JOIN-IDENTITY | v15:FM12 | SCHEMA-12-AUDIT-COMPATIBILITY |

Examples of what the existing evidence does **not** establish:

- **REJOIN-HOLD-QUEUE:** [DeferredCounterQueueTests](../../backend/tests/test_danie_deferred_counter_queue.py) covers a pending counter across reopen and rollback at capacity. It does not test managed network re-entry.
- **SCHEMA-12-AUDIT-COMPATIBILITY:** [WorkspaceMigrationTest](../../backend/tests/test_l05_migrations.py) covers fresh databases, revision 21 to 22 and rejection of unknown history. Those cases do not prove audit compatibility with the reports' snapshot.

## Claim limits

| Source and claim | Evidence still required |
| --- | --- |
| v14+ P1–P6 and v15 pp. 2–3: cryptographic guarantees or FIPS compliance | No approval or certification inferred. [C01 #8](https://github.com/DrishtiNet/DrishtiNet/issues/8) inventories suites; [C09 #12](https://github.com/DrishtiNet/DrishtiNet/issues/12) and [Q06 #38](https://github.com/DrishtiNet/DrishtiNet/issues/38) require qualification and independent review. Regulatory claims need separate evidence for the named standard and scope. |
| v14+ §4.2 and v15 §12: zero regressions; v15 FM12: schema-12 compatibility | Unsupported. The reports use different failure definitions. Compare versioned cases on pinned builds and exercise a real schema-12 fixture before claiming continuity. |
| v15 M2, M6–M8: memory, retention, reconnect and platform parity | Targets only. [Q03 #36](https://github.com/DrishtiNet/DrishtiNet/issues/36) needs workload, build, OS, physical hardware and raw results. Core allocation is not process RSS. |
| Schema 22 and v15: real-world detection or prediction rates | [Synthetic fixtures](RESEARCH_AND_CLAIMS.md) do not supply independent labels. [Q02 #35](https://github.com/DrishtiNet/DrishtiNet/issues/35) requires a held-out evaluation. |
| Both reports: novelty or patent status | Unknown. [Q08 #42](https://github.com/DrishtiNet/DrishtiNet/issues/42) requires provenance, author and IP review before disclosure. |

## Qualification dependencies

Read each row as “the work on the left requires the evidence on the right for qualification.” Diagnosis can start earlier. F02 was completed in the original repository, not imported as a new issue. Check its evidence against the current build rather than inheriting a pass.

Use workstream IDs, not issue-number ranges. The [original Q09](https://github.com/soumyachk101/DrishtiNet/issues/97) includes every Nano workstream. Stopping at organization issue #26 would omit N11 and N12.

| Workstream | Prerequisites |
| --- | --- |
| [F01 #1](https://github.com/DrishtiNet/DrishtiNet/issues/1), [F02 (original #56)](https://github.com/soumyachk101/DrishtiNet/issues/56), [F04 #5](https://github.com/DrishtiNet/DrishtiNet/issues/5), [F05 #3](https://github.com/DrishtiNet/DrishtiNet/issues/3) | None |
| [F03 #4](https://github.com/DrishtiNet/DrishtiNet/issues/4) | F02 |
| [F06 #2](https://github.com/DrishtiNet/DrishtiNet/issues/2) | F04, F02 |
| [F07 #6](https://github.com/DrishtiNet/DrishtiNet/issues/6) | F02, F04, F05 |
| [C01 #8](https://github.com/DrishtiNet/DrishtiNet/issues/8) | F01, F05 |
| [C02 #9](https://github.com/DrishtiNet/DrishtiNet/issues/9), [N01 #17](https://github.com/DrishtiNet/DrishtiNet/issues/17) | F01, C01 |
| [C03 #7](https://github.com/DrishtiNet/DrishtiNet/issues/7), [C04 #10](https://github.com/DrishtiNet/DrishtiNet/issues/10), [C05 #13](https://github.com/DrishtiNet/DrishtiNet/issues/13), [C06 #11](https://github.com/DrishtiNet/DrishtiNet/issues/11) | C01, C02 |
| [C07 #14](https://github.com/DrishtiNet/DrishtiNet/issues/14) | F01, C01, C05, C06 |
| [C08 #15](https://github.com/DrishtiNet/DrishtiNet/issues/15) | C02, C04 |
| [C09 #12](https://github.com/DrishtiNet/DrishtiNet/issues/12) | C03, C04, C05, C06 |
| [N02 #20](https://github.com/DrishtiNet/DrishtiNet/issues/20) | N01 |
| [N03 #19](https://github.com/DrishtiNet/DrishtiNet/issues/19), [N10 #22](https://github.com/DrishtiNet/DrishtiNet/issues/22), [N12 #27](https://github.com/DrishtiNet/DrishtiNet/issues/27), [N13 #26](https://github.com/DrishtiNet/DrishtiNet/issues/26) | N01, N02 |
| [N04 #18](https://github.com/DrishtiNet/DrishtiNet/issues/18) | N02, N03 |
| [N05 #16](https://github.com/DrishtiNet/DrishtiNet/issues/16) | N01, N02, C03 |
| [N06 #21](https://github.com/DrishtiNet/DrishtiNet/issues/21) | N05, C06 |
| [N07 #25](https://github.com/DrishtiNet/DrishtiNet/issues/25) | N05, N06 |
| [N08 #24](https://github.com/DrishtiNet/DrishtiNet/issues/24) | N05, N06, C03, C06 |
| [N09 #23](https://github.com/DrishtiNet/DrishtiNet/issues/23) | N05, N06, N07 |
| [N11 #28](https://github.com/DrishtiNet/DrishtiNet/issues/28) | N01, N02, F06 |
| [G01 #29](https://github.com/DrishtiNet/DrishtiNet/issues/29) | F01, N01, C01 |
| [G02 #30](https://github.com/DrishtiNet/DrishtiNet/issues/30) | G01, N04, N06 |
| [G03 #31](https://github.com/DrishtiNet/DrishtiNet/issues/31) | G01, G02, C06, N09 |
| [G04 #33](https://github.com/DrishtiNet/DrishtiNet/issues/33) | G01, N09 |
| [G05 #32](https://github.com/DrishtiNet/DrishtiNet/issues/32) | N04, N07, N08, N09, G02, G03 |
| [Q01 #34](https://github.com/DrishtiNet/DrishtiNet/issues/34) | F07 |
| [Q02 #35](https://github.com/DrishtiNet/DrishtiNet/issues/35) | N04, N07, C09 |
| [Q03 #36](https://github.com/DrishtiNet/DrishtiNet/issues/36) | N02, N03, N05, N07, G03, G04 |
| [Q04 #39](https://github.com/DrishtiNet/DrishtiNet/issues/39) | F02, F04, F05, F06, F07 |
| [Q05 #40](https://github.com/DrishtiNet/DrishtiNet/issues/40) | F01 |
| [Q06 #38](https://github.com/DrishtiNet/DrishtiNet/issues/38) | C09, N06, N08, G03, G04 |
| [Q07 #37](https://github.com/DrishtiNet/DrishtiNet/issues/37) | F07, Q01, Q04, Q05, Q06 |
| [Q08 #42](https://github.com/DrishtiNet/DrishtiNet/issues/42) | F01, C09, Q02, Q03, Q06 |
| [Q09 #41](https://github.com/DrishtiNet/DrishtiNet/issues/41) | F01–F07, C01–C09, N01–N13, G01–G05, Q01–Q08 (check applicability) |

**Inventory check.** The source baseline is `a26e47f1cf644cd07709e4c865d7619ac3986253`. A documentation review of `50e83cd62857704639f3fc859d18760833de60e8` matched all 42 imported issue dependency lists plus historical F02 to the table: 43 workstreams, 149 edges, no cycles. All 15 relative links resolved. The review checked all six plane labels, ten requirements and 24 versioned aliases against the cited report tables. From the repository root, `grep -Ec '^\| v14\+:FM[0-9]{2} \|' docs/danie/DANIE_15_1_REPORT_CROSSWALK.md` returns 12 paired rows. No runtime tests were run for this document. This review is not maintainer sign-off.
