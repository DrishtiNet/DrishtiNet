//! [INPUT]: Numeric socket address, invitation id, 32-byte secret, expiry, root digest, leaf SPKI digest, caller clock, and caller-supplied root DER.
//! [OUTPUT]: danie-qr-v1 bytes, a long lowercase-hex manual code, and a root-checked invitation view. Debug, Display, and errors omit secrets.
//! [POS]: Standalone DN-P02 and DN-P03 fixture codec. It does not enroll, scan a camera, or show a native dialog. QR transfer does not grant packet access.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

/// `danie-qr-v1` magic. The trailing `0x01` is part of the magic; the next byte is the schema version.
pub const QR_MAGIC: &[u8] = b"DNQR\x01";
pub const QR_VERSION: u8 = 1;
pub const ADDRESS_TAG_IPV4: u8 = 4;
pub const ADDRESS_TAG_IPV6: u8 = 6;
pub const SECRET_LEN: usize = 32;
pub const MAX_QR_BYTES: usize = 512;
pub const MAX_ROOT_DER_BYTES: usize = 16 * 1024;
pub const MAX_FAILED_MANUAL_DECODES: u8 = 5;
pub const MAX_TRACKED_INVITATIONS: usize = 64;

const DIGEST_LEN: usize = 32;
const INVITATION_ID_LEN: usize = 16;

/// Data-free decode and encode failures. Variants carry no payload, so a secret cannot appear in an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrCodecError {
    InvalidMagic,
    InvalidVersion,
    Truncated,
    TooLarge,
    BadChecksum,
    Expired,
    InvalidAddress,
    InvalidLength,
    InvalidField,
    WrongRoot,
    InvalidManualCode,
    Locked,
    InvalidExpiry,
    TooManyInvitations,
}

impl fmt::Display for QrCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            QrCodecError::InvalidMagic => "invitation QR magic rejected",
            QrCodecError::InvalidVersion => "invitation QR version rejected",
            QrCodecError::Truncated => "invitation QR truncated",
            QrCodecError::TooLarge => "invitation QR exceeds 512 bytes",
            QrCodecError::BadChecksum => "invitation QR checksum rejected",
            QrCodecError::Expired => "invitation QR expired",
            QrCodecError::InvalidAddress => "invitation QR endpoint rejected",
            QrCodecError::InvalidLength => "invitation QR length rejected",
            QrCodecError::InvalidField => "invitation QR field rejected",
            QrCodecError::WrongRoot => "invitation QR root pin rejected",
            QrCodecError::InvalidManualCode => "manual pairing code rejected",
            QrCodecError::Locked => "manual pairing attempts locked",
            QrCodecError::InvalidExpiry => "invitation QR expiry rejected",
            QrCodecError::TooManyInvitations => "manual pairing attempt table full",
        })
    }
}

impl std::error::Error for QrCodecError {}

/// Overwrites `bytes` with zeros. Volatile stores plus a compiler fence keep the wipe from being
/// deleted as a dead store. This is not the `zeroize` crate and does not clear every register spill.
#[inline(never)]
fn wipe(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` points at an initialized mutable byte inside `bytes`.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
fn wipe_u32(words: &mut [u32]) {
    for word in words {
        // SAFETY: `word` points at an initialized mutable `u32` inside `words`.
        unsafe {
            std::ptr::write_volatile(word, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

struct WipedBuf(Vec<u8>);

impl Drop for WipedBuf {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

struct SecretBytes(Box<[u8; SECRET_LEN]>);

impl SecretBytes {
    fn copy_from(bytes: &[u8]) -> Result<Self, QrCodecError> {
        let source: &[u8; SECRET_LEN] =
            bytes.try_into().map_err(|_| QrCodecError::InvalidLength)?;
        let mut stored = Box::new([0u8; SECRET_LEN]);
        stored.copy_from_slice(source);
        Ok(Self(stored))
    }

    fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        wipe(&mut self.0[..]);
    }
}

/// Encoded `danie-qr-v1` payload. The bytes include the invitation secret.
pub struct QrPayload {
    bytes: WipedBuf,
}

impl QrPayload {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes.0
    }

    /// Lowercase hexadecimal of the entire payload, including the checksum.
    ///
    /// This is the long manual form. It is not a 6-digit code. Short codes and PAKE are not implemented.
    pub fn manual_code(&self) -> ManualCode {
        ManualCode(hex_encode(self.as_bytes()))
    }
}

impl fmt::Debug for QrPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QrPayload([redacted])")
    }
}

impl fmt::Display for QrPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QrPayload([redacted])")
    }
}

/// Long-form manual code. `Debug` and `Display` are redacted; `as_str` is the typed code.
pub struct ManualCode(Vec<u8>);

impl ManualCode {
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl Drop for ManualCode {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl fmt::Debug for ManualCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManualCode([redacted])")
    }
}

impl fmt::Display for ManualCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManualCode([redacted])")
    }
}

/// Invitation view returned only after the caller-supplied root DER matches the embedded digest.
///
/// Holding this value does not enroll a peer and does not grant packet access.
pub struct DecodedQrInvitation {
    pub endpoint: SocketAddr,
    pub invitation_id: [u8; INVITATION_ID_LEN],
    secret: SecretBytes,
    pub expires_at_unix_ms: u64,
    pub root_der_sha256: [u8; DIGEST_LEN],
    pub leaf_spki_sha256: [u8; DIGEST_LEN],
}

impl DecodedQrInvitation {
    pub fn secret(&self) -> &[u8; SECRET_LEN] {
        self.secret.as_bytes()
    }
}

impl fmt::Debug for DecodedQrInvitation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DecodedQrInvitation([redacted])")
    }
}

impl fmt::Display for DecodedQrInvitation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DecodedQrInvitation([redacted])")
    }
}

struct AuthenticatedQr {
    endpoint: SocketAddr,
    invitation_id: [u8; INVITATION_ID_LEN],
    secret: SecretBytes,
    expires_at_unix_ms: u64,
    root_der_sha256: [u8; DIGEST_LEN],
    leaf_spki_sha256: [u8; DIGEST_LEN],
}

struct FrameLayout {
    address_len: usize,
    total: usize,
}

fn frame_len(address_len: usize) -> usize {
    QR_MAGIC.len()
        + 2
        + address_len
        + 2
        + INVITATION_ID_LEN
        + SECRET_LEN
        + 8
        + DIGEST_LEN
        + DIGEST_LEN
        + DIGEST_LEN
}

fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let Some(bits) = (data.len() as u64).checked_mul(8) else {
        return [0u8; DIGEST_LEN];
    };
    let mut hash: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = WipedBuf(Vec::with_capacity(data.len() + 72));
    message.0.extend_from_slice(data);
    message.0.push(0x80);
    while message.0.len() % 64 != 56 {
        message.0.push(0);
    }
    message.0.extend_from_slice(&bits.to_be_bytes());
    if message.0.len() % 64 != 0 {
        return [0u8; DIGEST_LEN];
    }

    let mut offset = 0;
    while offset + 64 <= message.0.len() {
        let mut schedule = [0u32; 64];
        for index in 0..16 {
            let start = offset + index * 4;
            schedule[index] = u32::from_be_bytes([
                message.0[start],
                message.0[start + 1],
                message.0[start + 2],
                message.0[start + 3],
            ]);
        }
        for index in 16..64 {
            let earlier = schedule[index - 15];
            let later = schedule[index - 2];
            let small = earlier.rotate_right(7) ^ earlier.rotate_right(18) ^ (earlier >> 3);
            let large = later.rotate_right(17) ^ later.rotate_right(19) ^ (later >> 10);
            schedule[index] = schedule[index - 16]
                .wrapping_add(small)
                .wrapping_add(schedule[index - 7])
                .wrapping_add(large);
        }
        let mut working = hash;
        for index in 0..64 {
            let sigma1 = working[4].rotate_right(6)
                ^ working[4].rotate_right(11)
                ^ working[4].rotate_right(25);
            let choose = (working[4] & working[5]) ^ (!working[4] & working[6]);
            let temp1 = working[7]
                .wrapping_add(sigma1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(schedule[index]);
            let sigma0 = working[0].rotate_right(2)
                ^ working[0].rotate_right(13)
                ^ working[0].rotate_right(22);
            let majority =
                (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
            let temp2 = sigma0.wrapping_add(majority);
            working[7] = working[6];
            working[6] = working[5];
            working[5] = working[4];
            working[4] = working[3].wrapping_add(temp1);
            working[3] = working[2];
            working[2] = working[1];
            working[1] = working[0];
            working[0] = temp1.wrapping_add(temp2);
        }
        for index in 0..8 {
            hash[index] = hash[index].wrapping_add(working[index]);
        }
        wipe_u32(&mut schedule);
        wipe_u32(&mut working);
        offset += 64;
    }

    let mut digest = [0u8; DIGEST_LEN];
    for index in 0..8 {
        digest[index * 4..index * 4 + 4].copy_from_slice(&hash[index].to_be_bytes());
    }
    wipe_u32(&mut hash);
    digest
}

fn ct_eq32(left: &[u8; DIGEST_LEN], right: &[u8; DIGEST_LEN]) -> bool {
    let mut diff = 0u8;
    let mut index = 0;
    while index < DIGEST_LEN {
        diff |= left[index] ^ right[index];
        index += 1;
    }
    diff == 0
}

fn ipv4_allowed(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

fn address_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ipv4_allowed(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(mapped) => ipv4_allowed(mapped),
            None => !ip.is_unspecified() && !ip.is_multicast(),
        },
    }
}

fn endpoint_allowed(endpoint: SocketAddr) -> bool {
    if endpoint.port() == 0 {
        return false;
    }
    if let SocketAddr::V6(address) = endpoint {
        // Scope and flow labels cannot travel in this payload. Dropping them would describe a different endpoint.
        if address.scope_id() != 0 || address.flowinfo() != 0 {
            return false;
        }
    }
    address_allowed(endpoint.ip())
}

fn unix_ms(now: SystemTime) -> Result<u64, QrCodecError> {
    let since_epoch = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| QrCodecError::InvalidExpiry)?;
    u64::try_from(since_epoch.as_millis()).map_err(|_| QrCodecError::InvalidExpiry)
}

fn layout(payload: &[u8]) -> Result<FrameLayout, QrCodecError> {
    if payload.len() > MAX_QR_BYTES {
        return Err(QrCodecError::TooLarge);
    }
    if payload.len() < QR_MAGIC.len() {
        return Err(QrCodecError::Truncated);
    }
    if &payload[..QR_MAGIC.len()] != QR_MAGIC {
        return Err(QrCodecError::InvalidMagic);
    }
    let version_index = QR_MAGIC.len();
    if payload.len() <= version_index {
        return Err(QrCodecError::Truncated);
    }
    if payload[version_index] != QR_VERSION {
        return Err(QrCodecError::InvalidVersion);
    }
    let tag_index = version_index + 1;
    if payload.len() <= tag_index {
        return Err(QrCodecError::Truncated);
    }
    let address_len = match payload[tag_index] {
        ADDRESS_TAG_IPV4 => 4,
        ADDRESS_TAG_IPV6 => 16,
        _ => return Err(QrCodecError::InvalidField),
    };
    let total = frame_len(address_len);
    if payload.len() < total {
        return Err(QrCodecError::Truncated);
    }
    if payload.len() > total {
        return Err(QrCodecError::InvalidField);
    }
    Ok(FrameLayout { address_len, total })
}

fn framed_invitation_id(payload: &[u8]) -> Option<[u8; INVITATION_ID_LEN]> {
    let layout = layout(payload).ok()?;
    let offset = QR_MAGIC.len() + 2 + layout.address_len + 2;
    let bytes = payload.get(offset..offset + INVITATION_ID_LEN)?;
    let mut invitation_id = [0u8; INVITATION_ID_LEN];
    invitation_id.copy_from_slice(bytes);
    Some(invitation_id)
}

fn read_array<const N: usize>(payload: &[u8], offset: usize) -> Result<[u8; N], QrCodecError> {
    let bytes = payload
        .get(offset..offset + N)
        .ok_or(QrCodecError::InvalidLength)?;
    let mut array = [0u8; N];
    array.copy_from_slice(bytes);
    Ok(array)
}

fn socket_from(address: &[u8], port: u16) -> Result<SocketAddr, QrCodecError> {
    match address {
        [a, b, c, d] => Ok(SocketAddr::from((Ipv4Addr::new(*a, *b, *c, *d), port))),
        octets if octets.len() == 16 => {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(octets);
            Ok(SocketAddr::from((Ipv6Addr::from(raw), port)))
        }
        _ => Err(QrCodecError::InvalidLength),
    }
}

fn authenticate(payload: &[u8]) -> Result<AuthenticatedQr, QrCodecError> {
    let layout = layout(payload)?;
    let body_len = layout
        .total
        .checked_sub(DIGEST_LEN)
        .ok_or(QrCodecError::InvalidLength)?;
    let body = payload.get(..body_len).ok_or(QrCodecError::Truncated)?;
    let checksum = read_array::<DIGEST_LEN>(payload, body_len)?;
    let actual = sha256(body);
    if !ct_eq32(&actual, &checksum) {
        return Err(QrCodecError::BadChecksum);
    }

    let mut offset = QR_MAGIC.len() + 2;
    let address = payload
        .get(offset..offset + layout.address_len)
        .ok_or(QrCodecError::InvalidLength)?;
    offset += layout.address_len;
    let port = u16::from_be_bytes(read_array::<2>(payload, offset)?);
    offset += 2;
    let invitation_id = read_array::<INVITATION_ID_LEN>(payload, offset)?;
    offset += INVITATION_ID_LEN;
    let secret = SecretBytes::copy_from(
        payload
            .get(offset..offset + SECRET_LEN)
            .ok_or(QrCodecError::InvalidLength)?,
    )?;
    offset += SECRET_LEN;
    let expires_at_unix_ms = u64::from_be_bytes(read_array::<8>(payload, offset)?);
    offset += 8;
    let root_der_sha256 = read_array::<DIGEST_LEN>(payload, offset)?;
    offset += DIGEST_LEN;
    let leaf_spki_sha256 = read_array::<DIGEST_LEN>(payload, offset)?;
    offset += DIGEST_LEN;
    if offset != body_len {
        return Err(QrCodecError::InvalidLength);
    }
    Ok(AuthenticatedQr {
        endpoint: socket_from(address, port)?,
        invitation_id,
        secret,
        expires_at_unix_ms,
        root_der_sha256,
        leaf_spki_sha256,
    })
}

fn validate_endpoint_and_expiry(
    frame: &AuthenticatedQr,
    now: SystemTime,
) -> Result<(), QrCodecError> {
    if !endpoint_allowed(frame.endpoint) {
        return Err(QrCodecError::InvalidAddress);
    }
    let now_ms = unix_ms(now)?;
    if frame.expires_at_unix_ms <= now_ms {
        return Err(QrCodecError::Expired);
    }
    Ok(())
}

fn release_if_root_matches(
    frame: AuthenticatedQr,
    root_der: &[u8],
) -> Result<DecodedQrInvitation, QrCodecError> {
    if root_der.len() > MAX_ROOT_DER_BYTES {
        return Err(QrCodecError::InvalidLength);
    }
    let digest = sha256(root_der);
    // Compare before the secret moves into the returned invitation. A mismatch drops `frame` and wipes the copy.
    if !ct_eq32(&digest, &frame.root_der_sha256) {
        return Err(QrCodecError::WrongRoot);
    }
    let AuthenticatedQr {
        endpoint,
        invitation_id,
        secret,
        expires_at_unix_ms,
        root_der_sha256,
        leaf_spki_sha256,
    } = frame;
    Ok(DecodedQrInvitation {
        endpoint,
        invitation_id,
        secret,
        expires_at_unix_ms,
        root_der_sha256,
        leaf_spki_sha256,
    })
}

fn decode_authenticated(
    payload: &[u8],
    root_der: &[u8],
    now: SystemTime,
) -> Result<DecodedQrInvitation, QrCodecError> {
    let frame = authenticate(payload)?;
    validate_endpoint_and_expiry(&frame, now)?;
    release_if_root_matches(frame, root_der)
}

/// Encodes one `danie-qr-v1` payload.
///
/// The checksum covers every preceding byte. It is a transfer check, not a MAC.
/// QR bytes do not grant packet access.
pub fn encode_qr_payload(
    endpoint: SocketAddr,
    invitation_id: &[u8; INVITATION_ID_LEN],
    secret: &[u8; SECRET_LEN],
    expires_at_unix_ms: u64,
    root_der_sha256: &[u8; DIGEST_LEN],
    leaf_spki_sha256: &[u8; DIGEST_LEN],
    now: SystemTime,
) -> Result<QrPayload, QrCodecError> {
    if !endpoint_allowed(endpoint) {
        return Err(QrCodecError::InvalidAddress);
    }
    let now_ms = unix_ms(now)?;
    if expires_at_unix_ms <= now_ms {
        return Err(QrCodecError::Expired);
    }
    let address_len = match endpoint.ip() {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 16,
    };
    let total = frame_len(address_len);
    if total > MAX_QR_BYTES {
        return Err(QrCodecError::TooLarge);
    }

    let mut body = WipedBuf(Vec::with_capacity(total));
    body.0.extend_from_slice(QR_MAGIC);
    body.0.push(QR_VERSION);
    match endpoint.ip() {
        IpAddr::V4(ip) => {
            body.0.push(ADDRESS_TAG_IPV4);
            body.0.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            body.0.push(ADDRESS_TAG_IPV6);
            body.0.extend_from_slice(&ip.octets());
        }
    }
    body.0.extend_from_slice(&endpoint.port().to_be_bytes());
    body.0.extend_from_slice(invitation_id);
    body.0.extend_from_slice(secret);
    body.0.extend_from_slice(&expires_at_unix_ms.to_be_bytes());
    body.0.extend_from_slice(root_der_sha256);
    body.0.extend_from_slice(leaf_spki_sha256);
    if body.0.len() != total - DIGEST_LEN {
        return Err(QrCodecError::InvalidLength);
    }
    let digest = sha256(&body.0);
    body.0.extend_from_slice(&digest);
    if body.0.len() != total {
        return Err(QrCodecError::InvalidLength);
    }
    Ok(QrPayload { bytes: body })
}

/// Decodes a `danie-qr-v1` payload.
///
/// The caller passes the host root DER. Its SHA-256 is compared in constant time with the embedded
/// digest before the secret is returned. A mismatch returns [`QrCodecError::WrongRoot`] and does not
/// release the secret.
///
/// Native camera scan and native dialog proof are NOT done here. Native UX remains pending for the
/// parent. This function does not enroll a peer and does not grant packet access.
pub fn decode_qr_payload(
    payload: &[u8],
    root_der: &[u8],
    now: SystemTime,
) -> Result<DecodedQrInvitation, QrCodecError> {
    // Native camera scan and native dialog proof are NOT done here.
    // Native UX remains pending for the parent.
    decode_authenticated(payload, root_der, now)
}

struct ManualAttempt {
    invitation_id: [u8; INVITATION_ID_LEN],
    failures: u8,
}

/// Counts failed manual-code decodes. A successful decode does not clear failures and does not enroll.
pub struct ManualAttemptLimiter {
    entries: Vec<ManualAttempt>,
}

impl Default for ManualAttemptLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl ManualAttemptLimiter {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn is_locked(&self, invitation_id: &[u8; INVITATION_ID_LEN]) -> bool {
        self.entries.iter().any(|entry| {
            entry.invitation_id == *invitation_id && entry.failures >= MAX_FAILED_MANUAL_DECODES
        })
    }

    /// Decodes a long lowercase-hex manual code.
    ///
    /// At most five failed exact-frame decodes are recorded for one invitation id. The next decode
    /// for that id returns [`QrCodecError::Locked`] and does not release the secret. Success does
    /// not reset the counter.
    ///
    /// Native camera scan and native dialog proof are NOT done here. Native UX remains pending for
    /// the parent. This does not commit enrollment and does not grant packet access.
    pub fn decode_manual_code(
        &mut self,
        manual_code: &str,
        root_der: &[u8],
        now: SystemTime,
    ) -> Result<DecodedQrInvitation, QrCodecError> {
        // Native camera scan and native dialog proof are NOT done here.
        // Native UX remains pending for the parent. Success does not enroll.
        let bytes = hex_decode(manual_code)?;
        if let Some(invitation_id) = framed_invitation_id(&bytes.0) {
            if self.is_locked(&invitation_id) {
                return Err(QrCodecError::Locked);
            }
        }
        match decode_authenticated(&bytes.0, root_der, now) {
            Ok(decoded) => Ok(decoded),
            Err(error) => {
                if let Some(invitation_id) = framed_invitation_id(&bytes.0) {
                    self.note_failure(invitation_id)?;
                }
                Err(error)
            }
        }
    }

    fn note_failure(&mut self, invitation_id: [u8; INVITATION_ID_LEN]) -> Result<(), QrCodecError> {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.invitation_id == invitation_id)
        {
            entry.failures = entry.failures.saturating_add(1);
            return Ok(());
        }
        if self.entries.len() >= MAX_TRACKED_INVITATIONS {
            return Err(QrCodecError::TooManyInvitations);
        }
        self.entries.push(ManualAttempt {
            invitation_id,
            failures: 1,
        });
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize]);
        out.push(HEX[(byte & 0x0f) as usize]);
    }
    out
}

fn hex_nibble(byte: u8) -> Result<u8, QrCodecError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(QrCodecError::InvalidManualCode),
    }
}

fn hex_decode(code: &str) -> Result<WipedBuf, QrCodecError> {
    if code.len() > MAX_QR_BYTES * 2 {
        return Err(QrCodecError::TooLarge);
    }
    if code.is_empty() || code.len() % 2 != 0 {
        return Err(QrCodecError::InvalidManualCode);
    }
    let mut out = WipedBuf(Vec::with_capacity(code.len() / 2));
    let bytes = code.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let high = hex_nibble(bytes[index])?;
        let low = hex_nibble(bytes[index + 1])?;
        out.0.push((high << 4) | low);
        index += 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV6;
    use std::time::Duration;

    const SECRET: [u8; SECRET_LEN] = *b"synthetic invitation secret 0001";
    const ROOT: &[u8] = b"\x30\x03\x02\x01\x01";
    const LEAF: [u8; 32] = [0x55; 32];
    const ID: [u8; 16] = [0x11; 16];

    fn sample_now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }

    fn future(now: SystemTime) -> u64 {
        super::unix_ms(now).unwrap() + 300_000
    }

    fn hex_string(bytes: &[u8]) -> String {
        String::from_utf8(super::hex_encode(bytes)).unwrap()
    }

    fn assert_no_secret(text: &str) {
        assert!(!text.contains("synthetic"));
        assert!(!text.contains(&hex_string(&SECRET)));
    }

    fn encode_sample(
        endpoint: &str,
        invitation_id: [u8; 16],
        expiry: u64,
        now: SystemTime,
    ) -> QrPayload {
        encode_qr_payload(
            endpoint.parse().unwrap(),
            &invitation_id,
            &SECRET,
            expiry,
            &super::sha256(ROOT),
            &LEAF,
            now,
        )
        .unwrap()
    }

    fn resign(raw: &mut [u8]) {
        let body_len = raw.len() - DIGEST_LEN;
        let digest = super::sha256(&raw[..body_len]);
        raw[body_len..].copy_from_slice(&digest);
    }

    #[test]
    fn sha256_matches_fips_vectors() {
        let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let multi = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1";
        assert_eq!(hex_string(&super::sha256(b"")), empty);
        assert_eq!(hex_string(&super::sha256(b"abc")), abc);
        assert_eq!(
            hex_string(&super::sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            multi
        );
    }

    #[test]
    fn valid_roundtrip() {
        let now = sample_now();
        let expiry = future(now);
        let payload = encode_sample("192.0.2.10:42100", ID, expiry, now);
        let bytes = payload.as_bytes();
        assert_eq!(bytes.len(), 165);
        assert_eq!(&bytes[..7], b"DNQR\x01\x01\x04");
        assert_eq!(&bytes[7..11], &[192, 0, 2, 10]);
        assert_eq!(&bytes[11..13], &42100u16.to_be_bytes());
        assert_eq!(&bytes[13..29], &ID);
        assert_eq!(&bytes[29..61], &SECRET);
        let (body, sum) = bytes.split_at(bytes.len() - 32);
        assert_eq!(super::sha256(body), <[u8; 32]>::try_from(sum).unwrap());

        let decoded = decode_qr_payload(bytes, ROOT, now).unwrap();
        assert_eq!(decoded.endpoint, "192.0.2.10:42100".parse().unwrap());
        assert_eq!(decoded.invitation_id, ID);
        assert_eq!(decoded.secret(), &SECRET);
        assert_eq!(decoded.expires_at_unix_ms, expiry);
        assert_eq!(decoded.root_der_sha256, super::sha256(ROOT));
        assert_eq!(decoded.leaf_spki_sha256, LEAF);

        let code = payload.manual_code();
        assert_eq!(code.as_str().len(), 330);
        assert!(code
            .as_str()
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(code.as_str(), hex_string(bytes));
        let mut limiter = ManualAttemptLimiter::new();
        assert_eq!(
            limiter
                .decode_manual_code(&code.as_str().to_ascii_uppercase(), ROOT, now)
                .unwrap_err(),
            QrCodecError::InvalidManualCode
        );
        assert_eq!(
            limiter.decode_manual_code("abc", ROOT, now).unwrap_err(),
            QrCodecError::InvalidManualCode
        );
        let manual = limiter
            .decode_manual_code(code.as_str(), ROOT, now)
            .unwrap();
        assert_eq!(manual.secret(), &SECRET);
        assert_eq!(manual.leaf_spki_sha256, LEAF);
    }

    #[test]
    fn ipv6() {
        let now = sample_now();
        let expiry = future(now);
        let payload = encode_sample("[2001:db8::5]:64433", ID, expiry, now);
        let bytes = payload.as_bytes();
        assert_eq!(bytes.len(), 177);
        assert_eq!(bytes[6], ADDRESS_TAG_IPV6);
        assert_eq!(
            &bytes[7..23],
            &Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5).octets()
        );
        assert_eq!(&bytes[23..25], &64433u16.to_be_bytes());
        let decoded = decode_qr_payload(bytes, ROOT, now).unwrap();
        assert_eq!(decoded.endpoint, "[2001:db8::5]:64433".parse().unwrap());
        assert_eq!(decoded.secret(), &SECRET);
        assert_eq!(decoded.invitation_id, ID);
        let code = payload.manual_code();
        assert_eq!(code.as_str().len(), 354);
        let mut limiter = ManualAttemptLimiter::new();
        let manual = limiter
            .decode_manual_code(code.as_str(), ROOT, now)
            .unwrap();
        assert_eq!(manual.endpoint, decoded.endpoint);
        assert_eq!(manual.secret(), &SECRET);
        assert_eq!(manual.root_der_sha256, super::sha256(ROOT));
    }

    #[test]
    fn expiry() {
        let now = sample_now();
        let expiry = super::unix_ms(now).unwrap() + 1;
        let payload = encode_sample("192.0.2.10:42100", ID, expiry, now);
        assert_eq!(
            decode_qr_payload(payload.as_bytes(), ROOT, now)
                .unwrap()
                .secret(),
            &SECRET
        );
        let at_expiry = UNIX_EPOCH + Duration::from_millis(expiry);
        assert_eq!(
            decode_qr_payload(payload.as_bytes(), ROOT, at_expiry).unwrap_err(),
            QrCodecError::Expired
        );
        let after = UNIX_EPOCH + Duration::from_millis(expiry + 1);
        assert_eq!(
            decode_qr_payload(payload.as_bytes(), ROOT, after).unwrap_err(),
            QrCodecError::Expired
        );
        assert_eq!(
            encode_qr_payload(
                "192.0.2.10:42100".parse().unwrap(),
                &ID,
                &SECRET,
                expiry,
                &super::sha256(ROOT),
                &LEAF,
                at_expiry,
            )
            .unwrap_err(),
            QrCodecError::Expired
        );
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(
            encode_qr_payload(
                "192.0.2.10:42100".parse().unwrap(),
                &ID,
                &SECRET,
                expiry,
                &super::sha256(ROOT),
                &LEAF,
                before_epoch,
            )
            .unwrap_err(),
            QrCodecError::InvalidExpiry
        );
    }

    #[test]
    fn wrong_root() {
        let now = sample_now();
        let expiry = future(now);
        let payload = encode_sample("192.0.2.10:42100", ID, expiry, now);
        let mut other = ROOT.to_vec();
        other[0] ^= 0x01;
        for root in [other.as_slice(), b"".as_slice(), b"not the root".as_slice()] {
            let error = decode_qr_payload(payload.as_bytes(), root, now).unwrap_err();
            assert_eq!(error, QrCodecError::WrongRoot);
            assert_no_secret(&error.to_string());
            assert_no_secret(&format!("{error:?}"));
        }
        let huge = vec![0x30u8; MAX_ROOT_DER_BYTES + 1];
        assert_eq!(
            decode_qr_payload(payload.as_bytes(), &huge, now).unwrap_err(),
            QrCodecError::InvalidLength
        );

        let mut tampered = payload.as_bytes().to_vec();
        tampered[69] ^= 0x01;
        resign(&mut tampered);
        let error = decode_qr_payload(&tampered, ROOT, now).unwrap_err();
        assert_eq!(error, QrCodecError::WrongRoot);
        assert_no_secret(&error.to_string());

        let still = decode_qr_payload(payload.as_bytes(), ROOT, now).unwrap();
        assert_eq!(still.secret(), &SECRET);
    }

    #[test]
    fn flipped_bit() {
        let now = sample_now();
        let payload = encode_sample("192.0.2.10:42100", ID, future(now), now);
        let mut raw = payload.as_bytes().to_vec();
        raw[40] ^= 0x01;
        let error = decode_qr_payload(&raw, ROOT, now).unwrap_err();
        assert_eq!(error, QrCodecError::BadChecksum);
        assert_no_secret(&error.to_string());
        assert_no_secret(&format!("{error:?}"));
    }

    #[test]
    fn truncated() {
        let now = sample_now();
        let payload = encode_sample("192.0.2.10:42100", ID, future(now), now);
        let bytes = payload.as_bytes();
        for end in 0..bytes.len() {
            assert!(decode_qr_payload(&bytes[..end], ROOT, now).is_err());
        }
        let mut trail = bytes.to_vec();
        trail.push(0xff);
        assert_eq!(
            decode_qr_payload(&trail, ROOT, now).unwrap_err(),
            QrCodecError::InvalidField
        );
        let mut duplicate = bytes.to_vec();
        duplicate.extend_from_slice(bytes);
        assert!(duplicate.len() <= MAX_QR_BYTES);
        assert_eq!(
            decode_qr_payload(&duplicate, ROOT, now).unwrap_err(),
            QrCodecError::InvalidField
        );
        let mut unknown_tag = bytes.to_vec();
        unknown_tag[6] = 0x09;
        assert_eq!(
            decode_qr_payload(&unknown_tag, ROOT, now).unwrap_err(),
            QrCodecError::InvalidField
        );

        let code = payload.manual_code();
        let short = &code.as_str()[..8];
        let mut limiter = ManualAttemptLimiter::new();
        for _ in 0..5 {
            assert!(limiter.decode_manual_code(short, ROOT, now).is_err());
        }
        assert!(!limiter.is_locked(&ID));
        assert_eq!(
            limiter
                .decode_manual_code(code.as_str(), ROOT, now)
                .unwrap()
                .secret(),
            &SECRET
        );
    }

    #[test]
    fn bad_version() {
        let now = sample_now();
        let payload = encode_sample("192.0.2.10:42100", ID, future(now), now);
        for version in [0u8, 2] {
            let mut raw = payload.as_bytes().to_vec();
            raw[5] = version;
            assert_eq!(
                decode_qr_payload(&raw, ROOT, now).unwrap_err(),
                QrCodecError::InvalidVersion
            );
        }
        let mut magic = payload.as_bytes().to_vec();
        magic[0] ^= 0x01;
        assert_eq!(
            decode_qr_payload(&magic, ROOT, now).unwrap_err(),
            QrCodecError::InvalidMagic
        );
    }

    #[test]
    fn oversize() {
        let now = sample_now();
        let payload = encode_sample("192.0.2.10:42100", ID, future(now), now);
        assert_eq!(
            decode_qr_payload(&[0u8; 513], ROOT, now).unwrap_err(),
            QrCodecError::TooLarge
        );
        assert_eq!(
            decode_qr_payload(&[0u8; 512], ROOT, now).unwrap_err(),
            QrCodecError::InvalidMagic
        );
        let mut extended = payload.as_bytes().to_vec();
        extended.resize(600, 0x11);
        assert_eq!(
            decode_qr_payload(&extended, ROOT, now).unwrap_err(),
            QrCodecError::TooLarge
        );
        let mut limiter = ManualAttemptLimiter::new();
        let huge = "ab".repeat(513);
        assert_eq!(
            limiter.decode_manual_code(&huge, ROOT, now).unwrap_err(),
            QrCodecError::TooLarge
        );
    }

    #[test]
    fn attempt_lockout() {
        let now = sample_now();
        let expiry = future(now);
        let payload = encode_sample("192.0.2.10:42100", ID, expiry, now);
        let code = payload.manual_code();
        let mut limiter = ManualAttemptLimiter::new();
        let wrong = b"not the root";
        for _ in 0..4 {
            let error = limiter
                .decode_manual_code(code.as_str(), wrong, now)
                .unwrap_err();
            assert_eq!(error, QrCodecError::WrongRoot);
            assert_no_secret(&error.to_string());
        }
        // Success must not clear the four failures and must not enroll.
        let decoded = limiter
            .decode_manual_code(code.as_str(), ROOT, now)
            .unwrap();
        assert_eq!(decoded.secret(), &SECRET);
        assert!(!limiter.is_locked(&ID));
        let fifth = limiter
            .decode_manual_code(code.as_str(), wrong, now)
            .unwrap_err();
        assert_eq!(fifth, QrCodecError::WrongRoot);
        assert!(limiter.is_locked(&ID));
        let locked = limiter
            .decode_manual_code(code.as_str(), ROOT, now)
            .unwrap_err();
        assert_eq!(locked, QrCodecError::Locked);
        assert_no_secret(&locked.to_string());
        assert_no_secret(&format!("{locked:?}"));

        // The byte path is not the manual attempt counter. It still does not enroll.
        assert_eq!(
            decode_qr_payload(payload.as_bytes(), ROOT, now)
                .unwrap()
                .secret(),
            &SECRET
        );

        let other_id = [0x22; 16];
        let other = encode_sample("192.0.2.10:42100", other_id, expiry, now);
        let other_code = other.manual_code();
        let other_decoded = limiter
            .decode_manual_code(other_code.as_str(), ROOT, now)
            .unwrap();
        assert_eq!(other_decoded.invitation_id, other_id);
        assert_eq!(other_decoded.secret(), &SECRET);

        let mut checksums = ManualAttemptLimiter::new();
        let mut raw = payload.as_bytes().to_vec();
        raw[40] ^= 0x01;
        let bad = hex_string(&raw);
        for _ in 0..5 {
            assert_eq!(
                checksums.decode_manual_code(&bad, ROOT, now).unwrap_err(),
                QrCodecError::BadChecksum
            );
        }
        assert_eq!(
            checksums
                .decode_manual_code(code.as_str(), ROOT, now)
                .unwrap_err(),
            QrCodecError::Locked
        );
    }

    #[test]
    fn debug_redacts_secret() {
        let now = sample_now();
        let payload = encode_sample("192.0.2.10:42100", ID, future(now), now);
        let decoded = decode_qr_payload(payload.as_bytes(), ROOT, now).unwrap();
        let code = payload.manual_code();
        let wrong = decode_qr_payload(payload.as_bytes(), b"x", now).unwrap_err();
        assert_eq!(format!("{payload:?}"), "QrPayload([redacted])");
        assert_eq!(format!("{payload}"), "QrPayload([redacted])");
        assert_eq!(format!("{decoded:?}"), "DecodedQrInvitation([redacted])");
        assert_eq!(format!("{decoded}"), "DecodedQrInvitation([redacted])");
        assert_eq!(format!("{code:?}"), "ManualCode([redacted])");
        assert_eq!(format!("{code}"), "ManualCode([redacted])");
        let secret_hex = hex_string(&SECRET);
        assert!(code.as_str().contains(&secret_hex));
        assert!(!format!("{code:?}").contains(&secret_hex));
        assert!(!format!("{payload:?}").contains("synthetic"));
        assert!(!format!("{decoded:?}").contains("synthetic"));
        let rendered = format!(
            "{payload:?} {payload} {decoded:?} {decoded} {code:?} {code} {wrong:?} {wrong}"
        );
        assert_no_secret(&rendered);
    }

    #[test]
    fn non_unicast() {
        let now = sample_now();
        let expiry = future(now);
        for endpoint in [
            "0.0.0.0:42100",
            "255.255.255.255:42100",
            "224.0.0.1:42100",
            "[::]:42100",
            "[ff02::1]:42100",
            "[::ffff:255.255.255.255]:42100",
            "[::ffff:224.0.0.1]:42100",
            "192.0.2.10:0",
        ] {
            let error = encode_qr_payload(
                endpoint.parse().unwrap(),
                &ID,
                &SECRET,
                expiry,
                &super::sha256(ROOT),
                &LEAF,
                now,
            )
            .unwrap_err();
            assert_eq!(error, QrCodecError::InvalidAddress);
        }
        let scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 42100, 0, 3));
        assert_eq!(
            encode_qr_payload(
                scoped,
                &ID,
                &SECRET,
                expiry,
                &super::sha256(ROOT),
                &LEAF,
                now
            )
            .unwrap_err(),
            QrCodecError::InvalidAddress
        );
        let flow = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8::5".parse().unwrap(),
            42100,
            1,
            0,
        ));
        assert_eq!(
            encode_qr_payload(flow, &ID, &SECRET, expiry, &super::sha256(ROOT), &LEAF, now)
                .unwrap_err(),
            QrCodecError::InvalidAddress
        );

        let payload = encode_sample("192.0.2.10:42100", ID, expiry, now);
        let mut raw = payload.as_bytes().to_vec();
        raw[7..11].copy_from_slice(&[0, 0, 0, 0]);
        resign(&mut raw);
        assert_eq!(
            decode_qr_payload(&raw, ROOT, now).unwrap_err(),
            QrCodecError::InvalidAddress
        );

        let local = encode_sample("[fe80::1]:42100", ID, expiry, now);
        let decoded = decode_qr_payload(local.as_bytes(), ROOT, now).unwrap();
        assert_eq!(decoded.endpoint, "[fe80::1]:42100".parse().unwrap());
        let mapped = encode_sample("[::ffff:192.0.2.10]:42100", ID, expiry, now);
        let mapped_decoded = decode_qr_payload(mapped.as_bytes(), ROOT, now).unwrap();
        assert_eq!(
            mapped_decoded.endpoint,
            "[::ffff:192.0.2.10]:42100".parse().unwrap()
        );
    }
}
