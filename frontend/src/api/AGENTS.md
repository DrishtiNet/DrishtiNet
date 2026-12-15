# frontend/src/api/

> L2 | Parent: [Project map](../../../GEMINI.md)

`client.ts` sends authenticated REST requests and refreshes the session. Forecast uploads submit a selected capture. Benchmark endpoints return read-only previews.

`types.ts` mirrors backend response contracts for the React console. Forecast types distinguish class confidence, threat score, workspace correlation, and optional model provenance and input coverage.

`client.test.ts` verifies session refresh and route selection with mocked HTTP responses, including preview errors.

[PROTOCOL]: Update this header on change, then check AGENTS.md
