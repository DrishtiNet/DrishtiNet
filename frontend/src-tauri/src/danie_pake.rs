//! [INPUT]: An eight-digit short code from the OS RNG, a 16-byte invitation id, a generation, and the caller clock.
//! [OUTPUT]: Eight-digit codes and SPAKE2 shared keys for local fixtures and the pinned-TLS confirmation adapter.
//! [POS]: Holds short-code material in memory and separates host and endpoint SPAKE2 roles.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::fmt;

use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
#[path = "danie_pake_wire.rs"]
pub(crate) mod wire;

/// A confirmed short code does not authorize packet capture.
pub const GRANTS_CAPTURE: bool = false;

const PASSWORD_DIGITS: usize = 8;
const MAX_FAILURES: u8 = 5;
const HOST_ROLE: &[u8] = b"host";
const ENDPOINT_ROLE: &[u8] = b"endpoint";
/// Largest byte that maps evenly onto ten digits. 250..255 are discarded.
const UNBIASED_DIGIT_LIMIT: u8 = 250;

const _: () = assert!(!GRANTS_CAPTURE);

/// Result of one short-code confirmation. Variants carry no password and no SPAKE2 message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Confirmed,
    Rejected,
    Locked,
    Expired,
}

impl fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Outcome::Confirmed => "pairing confirmation matched",
            Outcome::Rejected => "pairing confirmation rejected",
            Outcome::Locked => "pairing confirmation locked",
            Outcome::Expired => "pairing confirmation expired",
        })
    }
}

/// Failure while drawing the short code. The value carries no code material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShortCodeError {
    RandomnessUnavailable,
}

impl fmt::Display for ShortCodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("short code randomness unavailable")
    }
}

impl std::error::Error for ShortCodeError {}

/// Eight numeric digits drawn from the OS RNG.
///
/// This is not a truncation of an invitation secret and it is not written to a device credential.
pub(crate) struct ShortCode {
    digits: Zeroizing<[u8; PASSWORD_DIGITS]>,
}

impl fmt::Debug for ShortCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShortCode([redacted])")
    }
}

impl fmt::Display for ShortCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ShortCode([redacted])")
    }
}

impl ShortCode {
    pub(crate) fn generate() -> Result<Self, ShortCodeError> {
        let mut digits = Zeroizing::new([0u8; PASSWORD_DIGITS]);
        for slot in digits.iter_mut() {
            *slot = b'0' + random_digit()?;
        }
        Ok(Self { digits })
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.digits[..]
    }

    pub(crate) fn parse(digits: &[u8]) -> Option<Self> {
        let digits: &[u8; PASSWORD_DIGITS] = digits.try_into().ok()?;
        digits.iter().all(u8::is_ascii_digit).then(|| Self {
            digits: Zeroizing::new(*digits),
        })
    }

    #[cfg(test)]
    fn from_ascii(digits: &[u8; PASSWORD_DIGITS]) -> Self {
        Self::parse(digits).unwrap()
    }
}

fn random_digit() -> Result<u8, ShortCodeError> {
    loop {
        let mut byte = Zeroizing::new([0u8; 1]);
        getrandom::fill(&mut byte[..]).map_err(|_| ShortCodeError::RandomnessUnavailable)?;
        if byte[0] < UNBIASED_DIGIT_LIMIT {
            return Ok(byte[0] % 10);
        }
    }
}

struct Attempt {
    invitation_id: [u8; 16],
    failures: u8,
}

/// Failed confirmations for invitation ids. The fifth rejection locks that id.
pub(crate) struct AttemptLock {
    entries: Vec<Attempt>,
}

impl AttemptLock {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub(crate) fn is_locked(&self, invitation_id: &[u8; 16]) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.invitation_id == *invitation_id && entry.failures >= MAX_FAILURES)
    }

    fn record_failure(&mut self, invitation_id: [u8; 16]) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.invitation_id == invitation_id)
        {
            entry.failures = entry.failures.saturating_add(1);
            return;
        }
        self.entries.push(Attempt {
            invitation_id,
            failures: 1,
        });
    }
}

enum Role {
    Host,
    Endpoint,
}

struct Party {
    state: Spake2<Ed25519Group>,
}

struct Message(Zeroizing<Vec<u8>>);

impl fmt::Debug for Message {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Message([redacted])")
    }
}

impl Message {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

struct ConfirmationCode(Zeroizing<Vec<u8>>);

impl fmt::Debug for ConfirmationCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfirmationCode([redacted])")
    }
}

impl ConfirmationCode {
    /// Constant-time comparison of the two `Spake2::finish` confirmation codes.
    fn matches(&self, other: &Self) -> bool {
        confirmation_codes_match(&self.0, &other.0)
    }
}

impl Party {
    fn start(
        role: Role,
        password: &ShortCode,
        invitation_id: &[u8; 16],
        generation: u64,
    ) -> (Self, Message) {
        Self::start_scoped(role, password, invitation_id, generation, &[])
    }

    fn start_scoped(
        role: Role,
        password: &ShortCode,
        invitation_id: &[u8; 16],
        generation: u64,
        binding: &[u8],
    ) -> (Self, Message) {
        let pw = Password::new(password.as_bytes());
        let mut id_host = identity(invitation_id, generation, HOST_ROLE);
        let mut id_endpoint = identity(invitation_id, generation, ENDPOINT_ROLE);
        id_host.extend_from_slice(binding);
        id_endpoint.extend_from_slice(binding);
        let id_a = Identity::new(&id_host);
        let id_b = Identity::new(&id_endpoint);
        let (state, message) = match role {
            Role::Host => Spake2::<Ed25519Group>::start_a(&pw, &id_a, &id_b),
            Role::Endpoint => Spake2::<Ed25519Group>::start_b(&pw, &id_a, &id_b),
        };
        (Self { state }, Message(Zeroizing::new(message)))
    }

    fn finish(self, inbound: &[u8]) -> Option<ConfirmationCode> {
        match self.state.finish(inbound) {
            Ok(code) => Some(ConfirmationCode(Zeroizing::new(code))),
            Err(_) => None,
        }
    }
}

fn identity(invitation_id: &[u8; 16], generation: u64, role: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(invitation_id.len() + 8 + role.len());
    bytes.extend_from_slice(invitation_id);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(role);
    bytes
}

/// Compare SPAKE2 confirmation codes without returning at the first differing byte.
fn confirmation_codes_match(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

/// Run both roles on one invitation.
///
/// `now_ms >= expires_at_ms` returns [`Outcome::Expired`] and does not run SPAKE2.
/// Five rejected attempts lock `invitation_id`. A later matching password stays locked.
/// The password bytes are passed unchanged to the SPAKE2 crate.
pub(crate) fn confirm(
    invitation_id: &[u8; 16],
    generation: u64,
    host_password: &ShortCode,
    endpoint_password: &ShortCode,
    now_ms: u64,
    expires_at_ms: u64,
    attempts: &mut AttemptLock,
) -> Outcome {
    confirm_with_messages(
        invitation_id,
        generation,
        host_password,
        endpoint_password,
        now_ms,
        expires_at_ms,
        attempts,
        None,
    )
}

fn confirm_with_messages(
    invitation_id: &[u8; 16],
    generation: u64,
    host_password: &ShortCode,
    endpoint_password: &ShortCode,
    now_ms: u64,
    expires_at_ms: u64,
    attempts: &mut AttemptLock,
    inbound: Option<(&[u8], &[u8])>,
) -> Outcome {
    if now_ms >= expires_at_ms {
        return Outcome::Expired;
    }
    if attempts.is_locked(invitation_id) {
        return Outcome::Locked;
    }

    let (host, host_message) = Party::start(Role::Host, host_password, invitation_id, generation);
    let (endpoint, endpoint_message) =
        Party::start(Role::Endpoint, endpoint_password, invitation_id, generation);
    let (host_inbound, endpoint_inbound) =
        inbound.unwrap_or((endpoint_message.as_bytes(), host_message.as_bytes()));
    let host_code = host.finish(host_inbound);
    let endpoint_code = endpoint.finish(endpoint_inbound);
    let matched = match (&host_code, &endpoint_code) {
        (Some(left), Some(right)) => left.matches(right),
        _ => false,
    };
    drop(host_message);
    drop(endpoint_message);
    drop(host_code);
    drop(endpoint_code);

    if matched {
        Outcome::Confirmed
    } else {
        attempts.record_failure(*invitation_id);
        Outcome::Rejected
    }
}

#[cfg(test)]
mod tests {
    use super::{confirm, confirm_with_messages, AttemptLock, Outcome, ShortCode, GRANTS_CAPTURE};

    #[test]
    fn matching_parties_confirm() {
        let invitation_id = [0xA5; 16];
        let mut attempts = AttemptLock::new();
        let code = ShortCode::generate().expect("short code randomness unavailable");
        assert_eq!(code.as_bytes().len(), 8);
        assert!(code.as_bytes().iter().all(|byte| byte.is_ascii_digit()));
        let status = confirm(&invitation_id, 11, &code, &code, 100, 200, &mut attempts);
        assert_eq!(status, Outcome::Confirmed);
        assert!(!attempts.is_locked(&invitation_id));
    }

    #[test]
    fn wrong_password_is_rejected() {
        let invitation_id = [0x19; 16];
        let mut attempts = AttemptLock::new();
        let host = ShortCode::from_ascii(b"11111111");
        let endpoint = ShortCode::from_ascii(b"22222222");
        let status = confirm(&invitation_id, 2, &host, &endpoint, 10, 30, &mut attempts);
        assert_eq!(status, Outcome::Rejected);
        assert!(!attempts.is_locked(&invitation_id));
        let rendered = format!("{status:?} {status} {host:?} {host} {endpoint:?} {endpoint}");
        assert!(!rendered.contains("11111111"));
        assert!(!rendered.contains("22222222"));
    }

    #[test]
    fn fifth_failure_locks() {
        let invitation_id = [0x44; 16];
        let mut attempts = AttemptLock::new();
        let password = ShortCode::from_ascii(b"13579246");
        let wrong = ShortCode::from_ascii(b"24680135");
        for _ in 0..4 {
            assert_eq!(
                confirm(&invitation_id, 9, &password, &wrong, 1, 2, &mut attempts),
                Outcome::Rejected
            );
            assert!(!attempts.is_locked(&invitation_id));
        }
        assert_eq!(
            confirm(&invitation_id, 9, &password, &wrong, 1, 2, &mut attempts),
            Outcome::Rejected
        );
        assert!(attempts.is_locked(&invitation_id));
        assert_eq!(
            confirm(&invitation_id, 9, &password, &password, 1, 2, &mut attempts),
            Outcome::Locked
        );

        let other_id = [0x45; 16];
        assert!(!attempts.is_locked(&other_id));
        assert_eq!(
            confirm(&other_id, 9, &password, &password, 1, 2, &mut attempts),
            Outcome::Confirmed
        );
    }

    #[test]
    fn expired_code_does_not_confirm() {
        let invitation_id = [0x07; 16];
        let mut attempts = AttemptLock::new();
        let code = ShortCode::from_ascii(b"90817263");
        assert_eq!(
            confirm(&invitation_id, 4, &code, &code, 5_000, 5_000, &mut attempts),
            Outcome::Expired
        );
        assert_eq!(
            confirm(&invitation_id, 4, &code, &code, 5_001, 5_000, &mut attempts),
            Outcome::Expired
        );
        assert!(!attempts.is_locked(&invitation_id));
        assert_eq!(
            confirm(&invitation_id, 4, &code, &code, 4_999, 5_000, &mut attempts),
            Outcome::Confirmed
        );
    }

    #[test]
    fn truncated_message_is_rejected() {
        let invitation_id = [0x63; 16];
        let mut attempts = AttemptLock::new();
        let code = ShortCode::from_ascii(b"31415926");
        let inbound = b"truncated";
        let status = confirm_with_messages(
            &invitation_id,
            6,
            &code,
            &code,
            1,
            9,
            &mut attempts,
            Some((inbound, inbound)),
        );
        assert_eq!(status, Outcome::Rejected);
        let rendered = format!("{status:?} {status} {code:?}");
        assert!(!rendered.contains("31415926"));
        assert!(!rendered.contains("truncated"));
    }

    #[test]
    fn confirmation_does_not_grant_capture() {
        assert!(!GRANTS_CAPTURE);
    }
}
