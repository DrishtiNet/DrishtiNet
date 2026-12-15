# frontend/src-tauri/danie-counter/

> Standalone crate. Parent: [Repository map](../../../GEMINI.md)

This crate is not a member of the desktop package and has no dependencies. It encodes and parses one v1 aggregate counter frame: `version`, `evidence` (`aggregate_counters`), `endpoint_id`, `sequence`, `interval_start_ms`, `interval_end_ms`, `rx_packets`, `tx_packets`, `rx_bytes`, `tx_bytes`, and lowercase signature hex. The frame cap is 1,024 bytes.

P-256 signing is omitted so the crate can stay on `std`. Tests inject signature hex. Signature verification stays in `endpoint_counter_contract.py`. The golden vector is `backend/app/local_runtime/danie_counter_intake/golden_counter_transcript.json`, and its signature bytes are the published wire bytes.

A denied, revoked, missing, or unavailable source produces no frame. Transport control-channel bytes are disclosed as `excluded` or `unavailable` and are not fields in the four counts.

[PROTOCOL]: Update this header on change, then check AGENTS.md
