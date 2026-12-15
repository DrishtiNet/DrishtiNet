# backend/app/core/

> L2 | Parent: [Project map](../../../GEMINI.md)

`deps.py` authenticates legacy users and machines, derives workspace scope, and limits request bodies and rates.

`egress.py` checks named network capabilities against the active runtime profile. Only development settings grant capabilities.

`errors.py` maps domain failures to structured API responses.

`security.py` hashes credentials and issues or verifies legacy session tokens.

[PROTOCOL]: Update this header on change, then check AGENTS.md
