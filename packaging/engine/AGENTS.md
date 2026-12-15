# packaging/engine/

> L2 | Parent: [Project map](../../GEMINI.md)

- `drishtinet_engine.spec` freezes the desktop engine for native macOS ARM64 and Windows x64. It pairs the checkpoint and sample. For keyed builds, it validates the optional SHA-256-pinned advisory public-root file and bundles a private copy of the validated bytes. The macOS bundle includes the L20 verifier modules. The native parent supplies the independently provisioned release root path at run time.
- `requirements-build.txt` declares the direct dependencies for the Python build environment.
- `sidecar_launcher.rs` replaces itself with the engine at its fixed path in the macOS bundle and admits fixed startup and maintenance modes, including legacy export import and private macOS rollback capture, manifest inspection, reverification, replay, paired startup, and installer identity verification over inherited pipes.

The fixed launcher accepts L12 backup export and recovery modes and the broker-selected recovered workspace startup mode. The frozen Python bundle includes the authenticated archive codec and its native cryptography dependency.

[PROTOCOL]: Update this header on change, then check AGENTS.md
