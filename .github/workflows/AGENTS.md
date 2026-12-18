# .github/workflows/

> L2 | Parent: [Project map](../../GEMINI.md)

[`core-verification.yml`](core-verification.yml) runs backend regressions in fresh Python interpreters and tests each standalone wire crate against its Cargo lockfile. Each renderer and website job seeds a fresh npm cache from a copy of its manifests in a separate temporary directory. It verifies the applicable lockfile archives before the checkout’s first install, which runs offline. Both installs include optional packages and skip dependency lifecycle scripts. Separate jobs report npm, Cargo, and Python dependency findings. The GitHub-hosted Ubuntu jobs run on pull requests, pushes to `main`, and manual dispatch with read-only repository access.

[`native.yml`](native.yml) verifies a Windows x64 installer for relevant changes and builds an internal Apple Silicon DMG after explicit ad hoc signing authorization. It runs native Rust tests and checks the candidate digest before producing a dependency inventory and short-retention verification records. The Windows job compares the builder's source receipt with the workflow revision and uploads only the four named receipts. The macOS inventory uses the verified private freezer evidence. Physical-device and installed-app qualification use the procedures in the [desktop guide](../../docs/MASTER.md).

[PROTOCOL]: Update this header on change, then check AGENTS.md
