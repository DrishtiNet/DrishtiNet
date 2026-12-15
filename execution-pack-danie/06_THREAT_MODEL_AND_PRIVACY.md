# Threat model, privacy and security acceptance

## Assumptions and trust zones

The operator owns or is explicitly authorized to monitor the selected devices/network. Local OS integrity and legitimate platform permissions are assumed for source fidelity. An enrolled endpoint may still be compromised and lie about its measurements; signatures establish identity/integrity, not truth. Model and analytics are fallible. No claim against an attacker controlling the host kernel or unlocked credentials. Bound all network-facing and imported input. Treat model output, device labels, DNS/addresses and optional LLM text as untrusted content.

| Threat | Required control / acceptance |
|---|---|
| Pairing MITM / stolen code / replay | Preserve pinned host identity and native fingerprint review, one-use expiry, proof-of-possession, commit-gated acceptance, rate limit, secret redaction, malformed QR rejection. Wrong pin, expired or replayed secret, wrong challenge/key, stale generation cannot enroll. |
| Unauthorized capture | No capture merely by QR; explicit native consent and OS permissions, exact approved interface/address, scope recheck, visible status, no promiscuous arbitrary LAN, pause/revoke and lifecycle cleanup. Verify no capture when permission denied or source unavailable. |
| Credential theft and rotation | Platform secure store, no renderer/log/export/private keys, dual-key rotation proof and active/staged key checks, atomic commit and old-key retirement, reauthorization for recovery. No fallback plaintext. |
| Remote intake forgery | Dedicated listener, TLS 1.3 and current authenticated peer key/proof, exact scope and challenge, bounded frame and parser, no privileged sidecar exposure, replay/sequence/digest fences and durable ACK. |
| Compromised peer | Label source trust, compare independent evidence only where authorized, cap influence/resources, do not infer signed data as fact of all observed traffic. Quarantine suspicious training input; per-source limits, revocation. |
| Data poisoning / drift | Fixed active reference, candidate-only adaptation, review legitimate shifts, provenance, holdout separation, shadow validation, immutable promotion criteria, model rollback. No autonomous policy changes. |
| Coverage manipulation | Kernel loss/truncation/clock/queue gaps distinct from measured zero. Abstain and alert on coverage loss separately; never lower a high anomaly to “safe” because coverage dropped. |
| Resource exhaustion | Exact caps on connections, challenges, frames, flows, rows, windows, candidates, history, memory, CPU, deadlines; test malformed and oversized input, bounded retries, fairness and cleanup. |
| Cross-workspace/restore replay | Current principal, lease, generation, endpoint/key/policy binding on intake/read/write; cancel on retirement. No restored grants or new writes in read-only recovery. Verify foreign records and old peer credentials rejected. |
| Credential/metadata leakage | Default no external calls, no payload retention, native-only invitation/credentials, redacted logs/reports/lock-screen notifications, user retention/deletion, separate training approval. No raw telemetry to optional providers. |
| Alert spam / forged decisions | Compute from committed evidence, deterministic versioned policy, durable dedup, cooldown and delivery outbox; no renderer-forged scores. Escaped text, no attacker URLs/actions, evidence details only in local UI. |
| Unsafe remediation | Advisory-only alerts; no automated firewall, process, network, OS or model-permission changes. Existing typed human-approved qualified actions remain separate. |
| Supply chain / artifact compromise | Pinned dependencies and model digests, verify safe loading, no untrusted pickle/eval/generated executable training, immutable manifest/rollback, reproducible candidate and rights/installer gate. |

## Consent, lifecycle and network policy

Enrollment, host intake, endpoint source collection, persistent storage, background operation, optional process/DNS metadata, local training and external sharing are distinct permissions. Ask once for exactly the approved session where possible; do not repeatedly ask for normal window processing. Do not convert the existing fresh-launch consent into silent persistent monitoring. Both sides present revoke/pause and actual status. Local revocation stops local work immediately; host rejects revoked peer even when endpoint is offline. Disconnected endpoint buffer policy is explicit and bounded; if no approved independent local detector, do not claim alerts while host unreachable. Host listener not a relay or arbitrary proxy; bind exact LAN scope, no public interface, no NAT traversal, no automatic port-forwarding or hosted service. Never embed secret or private telemetry in QR logs, clipboard history, diagnostics or notification lock screen.

## Security test matrix

Use owned isolated test hosts and synthetic fixtures. Negative controls: expired invite, malformed QR/code, wrong pin, proof mismatch, cancellation before/after durable commit, uncertain receipt, stale workspace, key rotation, revoked endpoint reconnect, consent denied, permission lost, network interruption, duplicated frame, sequence conflict, oversized and malformed metadata, clock skew, kernel drop, late data, storage full, crash around decision commit, stale model result, contaminated training, malformed model and failed promotion. Test unchanged live network configuration and no external traffic with OS-enforced external deny. Do not scan third-party networks, inject malicious real traffic or run exploit code. Verify actual native permission and two-device behavior separately from fixtures.

Security gate: no high/critical unresolved defect in supported path; known limitations clearly documented; independent qualified native evidence for any advertised capture/transport/notification/credential feature. Never remove guardrails to achieve a test pass.
