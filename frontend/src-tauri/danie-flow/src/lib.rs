//! [INPUT]: Fixture metadata for one consented endpoint flow window.
//! [OUTPUT]: A signed danie-flow-v1 frame, a pure source result, and a masked feature profile.
//! [POS]: Standalone std-only crate. It is not a member of the desktop package. SQLite intake lives in the Python package.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#![forbid(unsafe_code)]

mod envelope;
mod profile;
mod sha256;
mod source;

pub use envelope::*;
pub use profile::*;
pub use source::*;
