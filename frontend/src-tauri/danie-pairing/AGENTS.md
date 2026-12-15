# frontend/src-tauri/danie-pairing/

> Standalone codec crate linked by the desktop package. Parent: [native shell](../AGENTS.md).

`danie-pairing` is the in-memory `danie-qr-v1` codec for DN-P02 and DN-P03. It transfers the same invitation binding the file bundle carries: numeric host, port, invitation id, 32-byte secret, expiry, root digest, and leaf SPKI digest. It does not enroll a peer, open a socket, scan a camera, or present a dialog.

A successful decode does not grant packet access, start monitoring, or commit enrollment. The macOS parent presents a native QR sheet and imports operator-selected PNG images. Active camera access remains pending. The existing `.drishti-pair` v1 file invitation (`endpoint_invitation_bundle.rs`) remains the fallback and is unchanged. One-use admission, TLS pinning, proof, native confirmation, and commit stay on that enrollment path.

## Status

- DN-P02: The native shell uses the codec for the QR sheet and PNG transfer. Installed-app and camera qualification remain pending.
- DN-P03: The native shell uses a separate eight-digit SPAKE2 confirmation on the pinned QR connection. This crate retains the long-form codec.

## Wire format

Big-endian `danie-qr-v1`. The magic already contains a `0x01` byte, and the next byte is the schema version, so a valid payload begins `DNQR\x01\x01`.

| Field | Width |
| --- | --- |
| magic `DNQR\x01` | 5 |
| version `1` | 1 |
| address tag `4` (IPv4) or `6` (IPv6) | 1 |
| address | 4 or 16 |
| port | u16 |
| invitation id | 16 |
| secret | 32 |
| expiry unix milliseconds | u64 |
| `root_der_sha256` | 32 |
| `leaf_spki_sha256` | 32 |
| SHA-256 over every preceding byte | 32 |

IPv4 payloads are 165 bytes. IPv6 payloads are 177 bytes. Anything over 512 bytes is rejected before it is parsed. The length after the address tag must match that tag exactly: a short buffer is a partial scan, and extra bytes are a duplicate or trailing field.

Rejected inputs: wrong magic, wrong version, truncated buffer, unknown address tag, trailing or duplicated bytes, bad checksum, expiry at or before the caller-supplied `now`, a clock before the Unix epoch, port 0, IPv6 scope id, IPv6 flow label, unspecified addresses, IPv4 multicast, IPv4 all-ones broadcast, and IPv6 multicast. An IPv4-mapped IPv6 address is accepted only when the embedded IPv4 address itself is unicast. Mapped addresses are not listener admission; the native listener still applies its own mapped-address rule.

Scope id and flow label are rejected because this format cannot carry them. Encoding them as a bare address would describe a different endpoint.

The checksum detects truncation and accidental bit flips. It is not a MAC. Replacing the payload and rebuilding the checksum is the same class of substitution as replacing the invitation file. This crate does not add a signature.

## Manual code

`QrPayload::manual_code` is the lowercase hexadecimal of the entire payload, including the checksum. An IPv4 code is 330 hex characters. An IPv6 code is 354. Uppercase hex is rejected. This is the long form. The 32-byte secret is not shortened.

Only the long-form code belongs to this crate. The native shell uses a separate eight-digit code to confirm its pinned QR connection.

`ManualAttemptLimiter::decode_manual_code` is the only manual-entry API. It allows 5 failed decodes of an exact-length frame for one invitation id, then locks that id. The fifth failure is returned as that failure and arms the lock. The next manual decode for that id returns `Locked` and does not release the secret, even when the code and root are otherwise valid. A successful decode does not clear the failure count and does not weaken later native confirmation.

The id used for the counter is the id field of an exact-length frame, including a frame whose checksum is wrong. Truncated, oversized, odd-length, and non-hex input does not increment a counter. The table holds at most 64 invitation ids and does not evict a lock; a new id when the table is full fails closed. The limiter is an in-memory value. It is not a network rate limit and it is not one-use enrollment.

`decode_qr_payload` does not consult the limiter. A future native text field must call the limiter. It must not hex-decode the typed code and pass the bytes to `decode_qr_payload`.

## Root pin

Both decode paths take the caller's root DER bytes. The codec hashes those bytes with SHA-256 and compares that digest, in a fixed 32-byte XOR, with the embedded `root_der_sha256` before the secret is moved into the returned value. A mismatch returns `WrongRoot`. The decoded secret copy is wiped. Root DER longer than 16 KiB is rejected and is not hashed.

`Debug` and `Display` for `QrPayload`, `ManualCode`, and `DecodedQrInvitation` are the fixed text `[redacted]`. `QrCodecError` is a data-free enum, so a secret cannot be attached to an error. Callers must not log `as_bytes()`, `manual_code().as_str()`, or `secret()`.

Secret-bearing buffers are overwritten with zeros through volatile stores, then a compiler fence. That is not the `zeroize` crate. Register spills and copies the caller still holds are outside this wipe.

## Build

From this directory:

```
cargo test --offline
```

The crate links only `std`. If a build asks for crates.io, a dependency was added and the no-deps rule was broken.

[PROTOCOL]: Update this header on change, then check AGENTS.md
