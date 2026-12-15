//! [INPUT]: Uses Darwin's public IPv4 routing sysctl and a caller-authorized interface index.
//! [OUTPUT]: Provides scoped neighbor snapshots and typed acquisition errors.
//! [POS]: Supplies passive kernel cache observations to the native monitor.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#![cfg(target_os = "macos")]

use std::{
    collections::BTreeSet,
    fmt, io,
    mem::{offset_of, size_of},
    net::Ipv4Addr,
    ptr,
};

const MAX_DUMP_BYTES: usize = 256 * 1024;
const MAX_OBSERVATIONS: usize = 256;
const ROUTE_ALIGNMENT: usize = size_of::<u32>();
const ROUTE_HEADER_LEN: usize = size_of::<libc::rt_msghdr>();
const ADDRESS_SLOTS: usize = libc::RTAX_MAX as usize;
const LINK_DATA_OFFSET: usize = offset_of!(libc::sockaddr_dl, sdl_data);
const REQUIRED_FLAGS: i32 = libc::RTF_HOST | libc::RTF_LLINFO;
const EXCLUDED_FLAGS: i32 = libc::RTF_GATEWAY
    | libc::RTF_REJECT
    | libc::RTF_BLACKHOLE
    | libc::RTF_LOCAL
    | libc::RTF_BROADCAST
    | libc::RTF_MULTICAST
    | libc::RTF_PROXY;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NeighborScope {
    Ipv4NeighborCache { interface_index: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub(crate) struct NeighborObservation {
    pub(crate) ipv4: Ipv4Addr,
    pub(crate) link_address: [u8; 6],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct NeighborSnapshot {
    pub(crate) scope: NeighborScope,
    pub(crate) observations: Vec<NeighborObservation>,
    pub(crate) truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NeighborUnavailable {
    InvalidInterfaceIndex,
    Unsupported,
    PermissionDenied,
    DumpLimitExceeded,
    MalformedSnapshot,
    Unavailable,
}

impl fmt::Display for NeighborUnavailable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidInterfaceIndex => "Invalid neighbor cache interface index",
            Self::Unsupported => "IPv4 neighbor cache access is unsupported",
            Self::PermissionDenied => "IPv4 neighbor cache access was denied",
            Self::DumpLimitExceeded => "IPv4 neighbor cache snapshot exceeded the byte limit",
            Self::MalformedSnapshot => "IPv4 neighbor cache snapshot is malformed",
            Self::Unavailable => "IPv4 neighbor cache is unavailable",
        })
    }
}

impl std::error::Error for NeighborUnavailable {}

/// Read one snapshot after the caller authorizes and validates the current interface.
/// Coverage includes cached unicast IPv4 pairs with six-byte link addresses visible to this process.
pub(crate) fn read_neighbors(
    interface_index: u32,
) -> Result<NeighborSnapshot, NeighborUnavailable> {
    let index =
        u16::try_from(interface_index).map_err(|_| NeighborUnavailable::InvalidInterfaceIndex)?;
    if index == 0 {
        return Err(NeighborUnavailable::InvalidInterfaceIndex);
    }

    // NET_RT_FLAGS selects IPv4 link-layer routes across interfaces.
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_FLAGS,
        libc::RTF_LLINFO,
    ];
    let mut dump = vec![0u8; MAX_DUMP_BYTES];
    let mut length = dump.len();
    // SAFETY: The MIB and output buffer are valid for the supplied lengths. The new-value pointer is null.
    let outcome = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            dump.as_mut_ptr().cast(),
            &mut length,
            ptr::null_mut(),
            0,
        )
    };
    if outcome < 0 {
        return Err(match io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOMEM) => NeighborUnavailable::DumpLimitExceeded,
            Some(libc::EACCES | libc::EPERM) => NeighborUnavailable::PermissionDenied,
            Some(libc::ENOENT | libc::ENOTSUP | libc::ENOSYS) => NeighborUnavailable::Unsupported,
            _ => NeighborUnavailable::Unavailable,
        });
    }
    let bytes = dump
        .get(..length)
        .ok_or(NeighborUnavailable::DumpLimitExceeded)?;
    parse_snapshot(bytes, index)
}

fn parse_snapshot(mut dump: &[u8], index: u16) -> Result<NeighborSnapshot, NeighborUnavailable> {
    if dump.len() > MAX_DUMP_BYTES {
        return Err(NeighborUnavailable::DumpLimitExceeded);
    }

    let mut observations = BTreeSet::new();
    let mut truncated = false;
    while !dump.is_empty() {
        let length = u16::from_ne_bytes(field(dump, offset_of!(libc::rt_msghdr, rtm_msglen))?);
        let length = usize::from(length);
        if length < ROUTE_HEADER_LEN || length % ROUTE_ALIGNMENT != 0 {
            return Err(NeighborUnavailable::MalformedSnapshot);
        }
        let record = dump
            .get(..length)
            .ok_or(NeighborUnavailable::MalformedSnapshot)?;
        dump = &dump[length..];

        if let Some(observation) = parse_record(record, index)? {
            if observations.len() < MAX_OBSERVATIONS {
                observations.insert(observation);
            } else if !observations.contains(&observation) {
                truncated = true;
            }
        }
    }

    Ok(NeighborSnapshot {
        scope: NeighborScope::Ipv4NeighborCache {
            interface_index: u32::from(index),
        },
        observations: observations.into_iter().collect(),
        truncated,
    })
}

fn parse_record(
    record: &[u8],
    index: u16,
) -> Result<Option<NeighborObservation>, NeighborUnavailable> {
    if record[offset_of!(libc::rt_msghdr, rtm_version)] != libc::RTM_VERSION as u8
        || record[offset_of!(libc::rt_msghdr, rtm_type)] != libc::RTM_GET as u8
        || i32::from_ne_bytes(field(record, offset_of!(libc::rt_msghdr, rtm_errno))?) != 0
    {
        return Err(NeighborUnavailable::MalformedSnapshot);
    }

    let route_index = u16::from_ne_bytes(field(record, offset_of!(libc::rt_msghdr, rtm_index))?);
    let flags = i32::from_ne_bytes(field(record, offset_of!(libc::rt_msghdr, rtm_flags))?);
    if route_index != index
        || flags & REQUIRED_FLAGS != REQUIRED_FLAGS
        || flags & EXCLUDED_FLAGS != 0
    {
        return Ok(None);
    }

    let mask = i32::from_ne_bytes(field(record, offset_of!(libc::rt_msghdr, rtm_addrs))?);
    let addresses = route_addresses(&record[ROUTE_HEADER_LEN..], mask)?;
    let (Some(dst), Some(link)) = addresses else {
        return Ok(None);
    };
    if dst[1] != libc::AF_INET as u8 || link[1] != libc::AF_LINK as u8 {
        return Ok(None);
    }
    if dst.len() != size_of::<libc::sockaddr_in>() || link.len() < LINK_DATA_OFFSET {
        return Err(NeighborUnavailable::MalformedSnapshot);
    }

    let ipv4 = Ipv4Addr::from(field::<4>(dst, offset_of!(libc::sockaddr_in, sin_addr))?);
    if ipv4.is_unspecified() || ipv4.is_loopback() || ipv4.is_multicast() || ipv4.is_broadcast() {
        return Ok(None);
    }

    let link_index = u16::from_ne_bytes(field(link, offset_of!(libc::sockaddr_dl, sdl_index))?);
    let start = LINK_DATA_OFFSET + usize::from(link[offset_of!(libc::sockaddr_dl, sdl_nlen)]);
    let end = start + usize::from(link[offset_of!(libc::sockaddr_dl, sdl_alen)]);
    let selector_len = usize::from(link[offset_of!(libc::sockaddr_dl, sdl_slen)]);
    if end + selector_len > link.len() {
        return Err(NeighborUnavailable::MalformedSnapshot);
    }
    let Ok(link_address) = <[u8; 6]>::try_from(&link[start..end]) else {
        return Ok(None);
    };
    if link_index != index || link_address == [0; 6] || link_address[0] & 1 != 0 {
        return Ok(None);
    }

    Ok(Some(NeighborObservation { ipv4, link_address }))
}

type NeighborAddresses<'a> = (Option<&'a [u8]>, Option<&'a [u8]>);

fn route_addresses(
    mut bytes: &[u8],
    mask: i32,
) -> Result<NeighborAddresses<'_>, NeighborUnavailable> {
    if mask >> ADDRESS_SLOTS != 0 {
        return Err(NeighborUnavailable::MalformedSnapshot);
    }

    let mut destination = None;
    let mut gateway = None;
    for slot in 0..ADDRESS_SLOTS {
        let bit = 1 << slot;
        if mask & bit == 0 {
            continue;
        }
        let length = usize::from(
            *bytes
                .first()
                .ok_or(NeighborUnavailable::MalformedSnapshot)?,
        );
        // XNU's ROUNDUP32 reserves four bytes even for a zero-length route mask.
        let padded_length = length.max(1).next_multiple_of(ROUTE_ALIGNMENT);
        let padded = bytes
            .get(..padded_length)
            .ok_or(NeighborUnavailable::MalformedSnapshot)?;
        if length < 2 && bit & (libc::RTA_NETMASK | libc::RTA_GENMASK) == 0 {
            return Err(NeighborUnavailable::MalformedSnapshot);
        }
        match bit {
            libc::RTA_DST => destination = Some(&padded[..length]),
            libc::RTA_GATEWAY => gateway = Some(&padded[..length]),
            _ => {}
        }
        bytes = &bytes[padded_length..];
    }

    if !bytes.is_empty() {
        return Err(NeighborUnavailable::MalformedSnapshot);
    }
    Ok((destination, gateway))
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N], NeighborUnavailable> {
    bytes
        .get(offset..offset + N)
        .and_then(|field| field.try_into().ok())
        .ok_or(NeighborUnavailable::MalformedSnapshot)
}

#[cfg(test)]
#[path = "monitor_neighbors_tests.rs"]
mod tests;
