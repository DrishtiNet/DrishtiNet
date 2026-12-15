# DANIE report identifiers at schema 22

[Issue #55](https://github.com/soumyachk101/DrishtiNet/issues/55) tracks two design reports. Both cite `522c9f98` (schema 12) on page 1. At `d3273bdbb0213549929182d19c5b717187d3d0bb`, the [migration list](../../backend/app/local_runtime/migrations.py) ends in the v22 deferred counter queue. [WorkspaceMigrationTest](../../backend/tests/test_l05_migrations.py) covers new databases and revision 21 to 22, not the reports' compatibility claims.

This addendum fills the report-label gaps in [draft #98](https://github.com/soumyachk101/DrishtiNet/pull/98). It does not certify a design, reproduce a benchmark or change the [implementation record](../IMPLEMENTATION_STATUS.md).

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
| M2 | Sub-4 MB endpoint memory budget | #72, #91 |
| M3 | Offline record format, synchronization and expiry | #75, #79 |
| M4 | Offline encryption and tamper evidence | #75, #76 |
| M5 | Apple desktop and mobile hardware signals | #73, #83 |
| M6 | Retention during extended absence | #77, #91 |
| M7 | Concurrent fleet reconnect | #87, #91 |
| M8 | Desktop and mobile performance parity | #80–#83, #91 |
| M9 | Home and office transitions | #85 |
| M10 | Organization-controlled vault and reserved capacity | #78 |

## Versioned failure-mode aliases

Use the report version with every alias. The v14+ table (§4.2, pp. 8–10) and the v15 continuity table (§12, pp. 21–23) reuse numbers for different subjects. Rows align by number only. Each key below names a report topic; its implementation and failure-rate claims are **unverified**. A matching topic does not establish equivalent tests or guarantees.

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

**Document check.** Compared the numbered source tables with six planes, ten modifications and two sets of twelve aliases. From the repository root, `grep -Ec '^\| v14\+:FM[0-9]{2} \|' docs/danie/DANIE_15_1_REPORT_CROSSWALK.md` returns 12 paired rows. No runtime tests were run for this inventory. Review of the mappings and dependency graph is still pending.
