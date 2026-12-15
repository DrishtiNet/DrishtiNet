# frontend/src-tauri/danie-flow/

> Standalone fixture crate. Parent: [native shell](../AGENTS.md). This directory is not a workspace member and is not linked from the desktop package.

`danie-flow` encodes `danie-flow-v1` directional TCP and UDP metadata. The frame has no payload field. `observed_bytes` is the admitted captured-length sum. The Python package `backend/app/local_runtime/danie_flows/` uses the same golden frame.

A false flow permission returns `counter_only` or `unavailable` and does not read frames. There is no promiscuous mode. `bpf_qualification()` returns `BLOCKED`. Live capture remains `src/live_flow_source.rs`.

```
cargo test --offline --manifest-path frontend/src-tauri/danie-flow/Cargo.toml
```

[PROTOCOL]: Update this header on change, then check AGENTS.md
