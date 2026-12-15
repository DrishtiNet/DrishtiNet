# backend/app/local_runtime/danie_twin/

> L2 | Parent: [Local runtime](../AGENTS.md)

`projection.py` displays committed evidence ids and provenance for a caller-supplied graph state. Incomplete or truncated graphs are explicitly unavailable. Inferred evidence can support only inferred edges. Stored checkpoints that have no observation time stay valid and carry `observation_time=unknown`. Save time remains a separate field. Uncommitted ids are omitted.

`observed.py` binds the live writer lease and enrolled endpoint to one read transaction. It returns observed directional edges with flow timing and grant provenance. An explicitly selected asset adds inferred paths from the separately verified checkpoint at the same cutoff. The path records carry exact directed stored connections. Stored topology observation time remains unknown.

The projection is read-only. It does not change firewall rules, routes, or processes, and it does not claim that a simulation prevents an event.

[PROTOCOL]: Update this header on change, then check AGENTS.md
