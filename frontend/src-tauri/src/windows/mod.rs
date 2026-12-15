//! [INPUT]: Uses the Windows child process and single-instance adapters.
//! [OUTPUT]: Exposes both adapters within the native shell crate.
//! [POS]: Groups the Windows x64 adapters used by main and the sidecar supervisor.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

pub(super) mod child;
pub(super) mod instance;
