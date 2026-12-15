# scripts/pilot/

> L2 | Parent: [Project map](../../GEMINI.md)

`pilot_gate.py` evaluates five evidence-backed approvals for the same installer digest.

`pilot_readiness.py` reads one readiness record from stdin and prints the decision and reason codes.

`pilot_scope.py` validates private device authorizations and prints workflow counts without identifiers.

`feedback_record.py` validates redacted feedback metadata and normalizes UUIDv4 aliases and the digest.

`pilot_feedback_scope.py` binds feedback to the candidate, pilot, device, and authorized workflow in a scope file. Invoke it by path or as `scripts.pilot.pilot_feedback_scope`.

`examples/readiness.pending.json` provides a blank, digest-bound approval template.

[PROTOCOL]: Update this header on change, then check AGENTS.md
