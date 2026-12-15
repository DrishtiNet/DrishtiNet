# frontend/src-tauri/src/windows/

> L2 | Parent: [Native shell map](../../AGENTS.md)

- `mod.rs` exposes the two Windows x64 adapters within the native shell crate.
- `instance.rs` holds the per-user mutex and forwards duplicate launches to the primary window through a local activation pipe.
- `child.rs` contains the sidecar process tree in a kill-on-close job and limits handle inheritance to its startup and shutdown channels.

[PROTOCOL]: Update this header on change, then check AGENTS.md
