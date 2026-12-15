# 12 / IPC, internal API and data contracts

Contracts are proposed, not implemented. Keep existing public developer routes while adapting verified operations to desktop. Generate/share typed schemas from pinned Pydantic/OpenAPI definitions or checked JSON schema; contract tests verify Rust/TS/Python compatibility. No generic HTTP or shell invoke. Broker controls active workspace, request ID, engine generation, protocol version, timeout and session authorization. IDs supplied by renderer are treated as untrusted and looked up under workspace scope. Mutations use explicit commands, not GET routes with side effects.

## Proposed native commands

| Command | Input | Output / constraints |
|---|---|---|
| `runtime_status` | none | engine generation, readiness, capabilities, safe error |
| `workspace_list` / `workspace_create` / `workspace_open` | typed name or ID | local registry; switch drains jobs and capture |
| `capture_preview` / `capture_start` / `capture_stop` | reviewed policy / grant | accepted revision, actual collector state |
| `inventory_list` | bounded filter, cursor | paginated evidence-backed assets |
| `graph_snapshot` | snapshot ID or latest | version, cutoff, coverage, bounded page |
| `forecast_start` | import handle or selected evidence ID | job ID, queued; no silent sample fallback |
| `simulation_start` | snapshot ID + typed allowed defensive diff | read-only scenario job |
| `job_status` / `job_cancel` | job ID | status, phase, progress when measurable |
| `report_export` | snapshot ID + native destination grant + redaction | local artifact result |
| `artifact_import` | native file grant | validated signed model/intel pack job |
| `backup_create` / `backup_restore` | native grant, confirmation | local job; restore requires stopped capture |
| `privacy_settings` / `retention_update` | validated fields | policy revision, audit |
| `workspace_delete` | explicit confirmation and ID | scoped destructive action, no arbitrary path |

The planned provider ABI uses a separate typed Rust broker interface for local status, setup, check and discovery, selection, advisory and cancellation. Requests carry only broker-issued IDs and typed task selectors. The broker derives session authority and owns provider traffic. Native settings collect and preview credentials and external task fields. See the [provider operations and response contracts](../../../docs/AI_PROVIDER_ARCHITECTURE.md#typed-broker-and-adapter-contracts).

Grant native files by explicit picker; broker retains canonical path or OS handle and grants short-lived operation-scoped token. Recheck path/symlink/size on use; never send arbitrary filesystem paths or capability tokens to unrelated UI. Stream large capture files with bounded size (initial 100 MiB for offline imports, configurable after validation) via broker-owned channel/temporary private path; internal JSON body max 4 MiB; event batches smaller per 07. Never read entire capture into memory. Validate content format, row/packet count and parser time; cleanup success, failure, cancellation and abandoned import. No archive expansion without limits and path validation. No real network scans for testing.

## Envelope and errors

```json
{
  "protocol_version": 1,
  "request_id": "random-id",
  "engine_generation": 3,
  "operation": "forecast_start",
  "payload": {"evidence_id": "opaque-id"}
}
```

Workspace scope added by trusted broker; do not accept arbitrary org_id. Success returns typed `result`, `request_id`, `engine_generation`; failure returns `error.code`, safe `message`, `retryable`, optional field errors and request ID. Codes: `NOT_READY`, `INVALID_INPUT`, `FORBIDDEN`, `NOT_FOUND`, `STALE_GENERATION`, `POLICY_DENIED`, `UNSUPPORTED`, `RESOURCE_LIMIT`, `MODEL_UNAVAILABLE`, `DATA_INSUFFICIENT`, `DISK_FULL`, `CONFLICT`, `INTERNAL`. Map legacy error envelopes consistently; no stack trace or paths in renderer. Rate/size limits enforced on both broker and engine. No arbitrary external URLs.

Jobs: `queued -> running -> succeeded | failed | cancelled | interrupted`. Durable input references and result commit; cancel cooperative; idempotency key per workspace + operation; no duplicate persistence/remediation on retries. Restart marks incomplete work interrupted or resumes only explicitly replay-safe jobs. Progress includes phase, optional completed/total, event sequence and generation; never invent percentages. Snapshot pages have opaque cursor and max count (initial 200). Events carry topic, generation, sequence, snapshot version and bounded delta; UI discards stale events and requests fresh snapshot on gaps.

## Evidence contracts

Asset: stable ID, source, observed addresses, last seen, confidence/coverage, criticality, optional business value/currency. Finding: source record, vulnerability/intel version, match method, affected asset, status, observed time, uncertainty. Graph: node/edge IDs, edge evidence and timestamps, observed/inferred distinction, snapshot cutoff, algorithm version. Forecast: model/schema/hash, horizon unit, per-step distribution, calibrated risk if validated, coverage and abstention reason; no fabricated timeline. Simulation: snapshot ID, explicit change assumptions, baseline/scenario scores, delta and limitations. All raw untrusted strings rendered as text; never execute.

Acceptance: golden schema fixtures, version negotiation, invalid generation, oversized bodies, wrong workspace, unsupported operation, idempotency, cancel, stale cursor and malformed import. Verify every retained legacy endpoint has a matching policy and no unverified endpoint is exposed in release.
