# DANIE 15.1 · SPAKE2 dependency review

**Reviewed:** 2026-12-18 · **Status:** Technical review complete; maintainer decision pending.

**Scope:** [F05 #3](https://github.com/DrishtiNet/DrishtiNet/issues/3), dependency input to [C01 #8](https://github.com/DrishtiNet/DrishtiNet/issues/8). This review does not approve the prerelease, close either issue, or qualify a release.

| Revision | Exact commit |
| --- | --- |
| Reviewed `main` | [`47f37f7c691cc4b7c753e7a2c1075a7b43c6f284`](https://github.com/DrishtiNet/DrishtiNet/commit/47f37f7c691cc4b7c753e7a2c1075a7b43c6f284) |
| [PR #47](https://github.com/DrishtiNet/DrishtiNet/pull/47) candidate | [`3ff996547382c1759a1b545da2879558a4ca7cdc`](https://github.com/DrishtiNet/DrishtiNet/commit/3ff996547382c1759a1b545da2879558a4ca7cdc) |
| Hosted Windows integration test merge | [`ce2a35dff3adc7053a12cfe3f8d37f508a28e0a5`](https://github.com/DrishtiNet/DrishtiNet/commit/ce2a35dff3adc7053a12cfe3f8d37f508a28e0a5) |

## Dependency findings

- [Current main RustSec](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50312098550/job/155194622086) found one vulnerability, `curve25519-dalek 4.1.3` ([RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620)), and six allowed warnings. [Candidate RustSec](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50303526078/job/155163303121) found zero vulnerabilities and three remaining warnings (`chrono`, `proc-macro-error`, `glib`). Both used `cargo +1.95.0 audit --file frontend/src-tauri/Cargo.lock`. No advisory suppression or compiler-policy change.
- [Stable SPAKE2 0.4.0](https://docs.rs/crate/spake2/0.4.0) requires dalek `^4`; no newer stable SPAKE2 was listed on the review date. The [published 0.5.0 prerelease](https://docs.rs/crate/spake2/0.5.0-pre.0) is pinned exactly with `getrandom`; its compatible range resolves stable dalek 5.1.0. No stable drop-in fix was verified. A forced incompatible override or another PAKE is not a drop-in substitution.
- Independently read all 11 new/version-changed archives from the official crates.io registry. For each, the streamed archive SHA-256 matched both the registry version response and the candidate lockfile; no archive was installed or executed. All 11 were unyanked; their declared licenses are permissive and their highest declared minimum Rust is 1.87 (`ctutils`), below the pinned native 1.95.0 toolchain. Changing the RNG/cryptography and Serde lock entries still requires refreshed release inventory and notices before distribution.

| Dependency | Registry and lockfile SHA-256 | Published source |
| --- | --- | --- |
| [`spake2 0.5.0-pre.0`](https://crates.io/crates/spake2/0.5.0-pre.0), MIT OR Apache-2.0 | `7d5601a88f45d069ad786f75c4fb13e7f127b0aadda913fb2cd65948d3c9a561` | [RustCrypto prerelease commit](https://github.com/RustCrypto/PAKEs/commit/092e3294243e14560835ce735dabdb746f37f026) |
| [`curve25519-dalek 5.1.0`](https://crates.io/crates/curve25519-dalek/5.1.0), BSD-3-Clause | `94c1aa5a9b7626ed65ac0cf5ea9d4f1547af89017fbac20bd4de40022fff516f` | [Dalek release commit](https://github.com/dalek-cryptography/curve25519-dalek/commit/d0d2dd7863decd4db8e05d7c575c16cdca94b83b) |

The other nine verified pins were `cmov 0.5.4`, `ctutils 0.4.9`, `fiat-crypto 0.3.0`, `hkdf 0.13.0`, `hmac 0.13.0`, `rand_core 0.10.1`, and `serde`, `serde_core`, `serde_derive` 1.0.230. The candidate and Windows test merge have identical native manifest and lock Git blobs (`e231117a3f37e791b85d6aae02c9ec866d7ef21d` and `87c807e1afaea8503d61c73824c14581b1862d57`).

## Compatibility evidence and limits

- Exact main and candidate have identical application source blobs for PAKE and its wire encoding, enrollment and QR, TLS pin/identity checks, peer key rotation and durable revocation, replay-sensitive counter/flow admission, provider Keychain, and backup credentials. The stable x64 compiler check still enforces the same predicate. Current main's native manifest, lock and build script were unchanged from the PR merge base; the branch was nevertheless 37 main commits behind.
- Independent static comparison of checksum-matched SPAKE2 0.4.0 and 0.5.0-pre.0 archives found unchanged `finish`, Ed25519 encoding/decoding and transcript hashes, unchanged known-answer assertions and five unchanged upstream integration test bodies. Frame construction changes only in spelling/formatting. The RNG adapter changes from `OsRng` to `UnwrapErr(SysRng)`; both use OS randomness and panic rather than fall back on entropy acquisition failure. [getrandom 0.4.3](https://docs.rs/getrandom/0.4.3/getrandom/#supported-targets) documents macOS and Windows 10+ support. Static comparison is not an independent cryptographic audit or a live mixed-version test.
- [Hosted Windows x64 integration](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50303575310/job/155163477326) compiled the pinned crates and passed **27/27** with `cargo test --offline --locked --release --target x86_64-pc-windows-msvc --features custom-protocol -- --test-threads=1`, including PAKE unit cases for confirmation, wrong code, truncated frame, expiry, lockout and no capture grant. The Windows build is primary-only; this does not show live endpoint pairing or clean-device installation.
- [Candidate Core checks](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50303526078) passed all three standalone Rust protocol suites. The [hosted Apple Silicon job](https://github.com/DrishtiNet/DrishtiNet/actions/runs/50303575310/job/155163479808) was skipped. PR #47 reports local macOS build, 497 regular tests and seven packaged-engine loopback tests, plus 128 mixed-version comparisons; these are author-reported synthetic results, not independently rerun for this review.
- The [upstream README](https://docs.rs/crate/spake2/0.5.0-pre.0#-security-warning) says the crate has not had independent third-party security and correctness review. The [docs.rs build failure](https://docs.rs/crate/spake2/0.5.0-pre.0/builds/2848236) is confined to a removed rustdoc feature under `cfg(docsrs)`; it does not contradict the native build evidence.

## Remaining decision

Refresh the locked RustSec and standalone checks plus Windows x64 and Apple Silicon native results on an integration based on current main. Make the synthetic old/new peer comparisons reusable, record the maintainer's explicit prerelease risk decision, and do not infer clean-device, release or C01 external cryptographic review from these results. Until those gates are met, keep #3 and #8 open.
