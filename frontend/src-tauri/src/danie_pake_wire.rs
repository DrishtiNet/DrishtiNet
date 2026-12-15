//! [INPUT]: Uses one short code, the invitation ID, the host generation and the pinned TLS connection exporter.
//! [OUTPUT]: Confirms SPAKE2 keys for both roles and returns the verified host generation to the joining endpoint.
//! [POS]: Adds a versioned preface only to QR invitations. The existing enrollment frames follow unchanged.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    io::{self, Read, Write},
    num::NonZeroU64,
};

use ring::{hkdf, hmac};
use zeroize::Zeroizing;

use super::{Party, Role, ShortCode};

pub(crate) const EXPORT_LABEL: &[u8] = b"EXPORTER-DrishtiNet-Pairing-PAKE-v1";
const HELLO: &[u8; 8] = b"DNPAKE\x01\0";
const POINT_BYTES: usize = 33;
const TAG_BYTES: usize = 32;

type Binding = [u8; 32];
type Point = [u8; POINT_BYTES];
type Tag = [u8; TAG_BYTES];

pub(crate) fn confirm_host(
    stream: &mut (impl Read + Write),
    code: &ShortCode,
    invitation: &[u8; 16],
    generation: u64,
    binding: &Binding,
) -> io::Result<()> {
    let (host, point) = Party::start_scoped(Role::Host, code, invitation, generation, binding);
    let host_point: &Point = point.as_bytes().try_into().map_err(|_| rejected())?;
    stream.write_all(HELLO)?;
    stream.write_all(&generation.to_be_bytes())?;
    stream.write_all(host_point)?;
    stream.flush()?;

    let peer_point: Point = read(stream)?;
    let peer_tag: Tag = read(stream)?;
    let shared = host.finish(&peer_point).ok_or_else(rejected)?;
    let transcript = transcript(binding, host_point, &peer_point);
    let peer_key = confirmation_key(&shared.0, binding, b"endpoint")?;
    hmac::verify(&peer_key, &transcript, &peer_tag).map_err(|_| rejected())?;
    let host_key = confirmation_key(&shared.0, binding, b"host")?;
    stream.write_all(hmac::sign(&host_key, &transcript).as_ref())?;
    stream.flush()
}

pub(crate) fn confirm_endpoint(
    stream: &mut (impl Read + Write),
    code: &ShortCode,
    invitation: &[u8; 16],
    binding: &Binding,
) -> io::Result<NonZeroU64> {
    if &read::<8>(stream)? != HELLO {
        return Err(rejected());
    }
    let generation = NonZeroU64::new(u64::from_be_bytes(read(stream)?)).ok_or_else(rejected)?;
    let host_point: Point = read(stream)?;
    let (peer, point) = Party::start_scoped(Role::Endpoint, code, invitation, generation.get(), binding);
    let peer_point: &Point = point.as_bytes().try_into().map_err(|_| rejected())?;
    let shared = peer.finish(&host_point).ok_or_else(rejected)?;
    let transcript = transcript(binding, &host_point, peer_point);
    let peer_key = confirmation_key(&shared.0, binding, b"endpoint")?;
    stream.write_all(peer_point)?;
    stream.write_all(hmac::sign(&peer_key, &transcript).as_ref())?;
    stream.flush()?;

    let host_tag: Tag = read(stream)?;
    let host_key = confirmation_key(&shared.0, binding, b"host")?;
    hmac::verify(&host_key, &transcript, &host_tag).map_err(|_| rejected())?;
    Ok(generation)
}

fn transcript(binding: &Binding, host: &Point, endpoint: &Point) -> [u8; 98] {
    let mut transcript = [0; 98];
    transcript[..32].copy_from_slice(binding);
    transcript[32..65].copy_from_slice(host);
    transcript[65..].copy_from_slice(endpoint);
    transcript
}

fn confirmation_key(secret: &[u8], binding: &Binding, role: &[u8]) -> io::Result<hmac::Key> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, binding).extract(secret);
    let context = [HELLO.as_slice(), b"ConfirmationKeys", role];
    let mut key = Zeroizing::new([0; TAG_BYTES]);
    prk.expand(&context, hkdf::HKDF_SHA256)
        .map_err(|_| rejected())?
        .fill(&mut key[..])
        .map_err(|_| rejected())?;
    Ok(hmac::Key::new(hmac::HMAC_SHA256, &key[..]))
}

fn read<const N: usize>(stream: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn rejected() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[cfg(test)]
mod tests {
    use std::{os::unix::net::UnixStream, thread, time::Duration};

    use super::*;

    fn connect(code: &[u8; 8], binding: Binding, invitation: [u8; 16]) -> (bool, Option<u64>) {
        let (mut host, mut endpoint) = UnixStream::pair().unwrap();
        for stream in [&host, &endpoint] {
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
        }
        let worker = thread::spawn(move || {
            confirm_host(
                &mut host,
                &ShortCode::parse(b"01234567").unwrap(),
                &[7; 16],
                19,
                &[8; 32],
            )
            .is_ok()
        });
        let peer = confirm_endpoint(
            &mut endpoint,
            &ShortCode::parse(code).unwrap(),
            &invitation,
            &binding,
        )
        .ok()
        .map(NonZeroU64::get);
        (worker.join().unwrap(), peer)
    }

    #[test]
    fn verifies_both_roles_and_rejects_wrong_inputs() {
        assert_eq!(connect(b"01234567", [8; 32], [7; 16]), (true, Some(19)));
        assert_eq!(connect(b"01234568", [8; 32], [7; 16]), (false, None));
        assert_eq!(connect(b"01234567", [9; 32], [7; 16]), (false, None));
        assert_eq!(connect(b"01234567", [8; 32], [9; 16]), (false, None));
        assert!(ShortCode::parse(b"0123456X").is_none());
        assert!(ShortCode::parse(b"1234567").is_none());
    }
}
