//! [INPUT]: Takes an approved native session scope, Ethernet interface name, and local addresses. Uses Darwin interface state and system libpcap.
//! [OUTPUT]: Provides bounded nonblocking batches of LiveFlowSample metadata and source coverage.
//! [POS]: Owns one filtered capture handle and lends frame prefixes to the shared Ethernet header decoder.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    io,
    mem::offset_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr::{self, NonNull},
    slice,
};

use crate::{
    capture_flow_metadata::ethernet_flow,
    live_flow_window::{
        is_unicast, LiveFlowSample, LiveFlowScope, LiveFlowSourceEvidence, MAX_LOCAL_ADDRESSES,
    },
};

const MAX_FRAMES_PER_READ: usize = 128;
const SNAPSHOT_BYTES: u32 = 192;
const CAPTURE_BUFFER_BYTES: libc::c_int = 64 * 1024;
const BUFFER_TIMEOUT_MS: libc::c_int = 20;
const LINK_ADDRESS_BYTES: usize = 6;
const IFT_ETHER: u8 = 0x06; // macOS SDK net/if_types.h
const REQUIRED_FLAGS: libc::c_uint = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_uint;
const LOOPBACK_FLAG: libc::c_uint = libc::IFF_LOOPBACK as libc::c_uint;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveFlowSourceError {
    InvalidScope,
    StaleScope,
    InterfaceChanged,
    UnsupportedInterface,
    UnsupportedLinkType,
    PermissionDenied,
    FilterUnavailable,
    Unavailable,
}

pub(crate) struct LiveFlowRead {
    pub(crate) samples: Vec<LiveFlowSample>,
    pub(crate) evidence: LiveFlowSourceEvidence,
    /// The caller must drain again or account for a potential gap before closing the window.
    pub(crate) read_limit_reached: bool,
}

pub(crate) struct MacosLiveFlowSource {
    scope: LiveFlowScope,
    interface_name: CString,
    interface: InterfaceSnapshot,
    approved_addresses: BTreeSet<IpAddr>,
    handle: Option<PcapHandle>,
    drops: DropCounts,
}

#[derive(Clone)]
pub(crate) struct LiveFlowInterface {
    name: CString,
    snapshot: InterfaceSnapshot,
}

impl LiveFlowInterface {
    /// Resolve the full interface scope for native review without opening a capture device.
    pub(crate) fn for_review(
        scope: LiveFlowScope,
        name: &str,
    ) -> Result<Self, LiveFlowSourceError> {
        let name = CString::new(name).map_err(|_| LiveFlowSourceError::InvalidScope)?;
        let snapshot = interface_snapshot(&name)?;
        validate_approval(
            scope,
            name.to_str()
                .map_err(|_| LiveFlowSourceError::InvalidScope)?,
            &snapshot.addresses,
        )?;
        validate_interface(scope, &snapshot.addresses, &snapshot)?;
        Ok(Self { name, snapshot })
    }

    pub(crate) fn addresses(&self) -> &BTreeSet<IpAddr> {
        &self.snapshot.addresses
    }
}

impl MacosLiveFlowSource {
    /// The native caller supplies the current approval and owns its lifetime.
    pub(crate) fn open(
        scope: LiveFlowScope,
        interface: LiveFlowInterface,
    ) -> Result<Self, LiveFlowSourceError> {
        let LiveFlowInterface { name, snapshot } = interface;
        validate_interface(scope, &snapshot.addresses, &snapshot)?;
        require_same_interface(&name, &snapshot)?;
        let handle = PcapHandle::open(&name, &snapshot.addresses)?;
        require_same_interface(&name, &snapshot)?;
        Ok(Self {
            scope,
            interface_name: name,
            approved_addresses: snapshot.addresses.clone(),
            interface: snapshot,
            handle: Some(handle),
            drops: DropCounts::default(),
        })
    }

    /// Serialize with native retirement and recheck the active scope before publishing.
    /// A terminal error retires the handle and represents missing source evidence.
    pub(crate) fn read(
        &mut self,
        current_scope: Option<LiveFlowScope>,
    ) -> Result<LiveFlowRead, LiveFlowSourceError> {
        let result = self.read_active(current_scope);
        if result.is_err() {
            self.retire();
        }
        result
    }

    pub(crate) fn retire(&mut self) {
        self.handle = None;
    }

    fn read_active(
        &mut self,
        current_scope: Option<LiveFlowScope>,
    ) -> Result<LiveFlowRead, LiveFlowSourceError> {
        if current_scope != Some(self.scope) {
            return Err(LiveFlowSourceError::StaleScope);
        }
        let handle = self
            .handle
            .as_mut()
            .ok_or(LiveFlowSourceError::Unavailable)?;
        require_same_interface(&self.interface_name, &self.interface)?;
        let batch = collect_batch(|| handle.next(self.scope, &self.approved_addresses))?;
        let drops = handle.drop_counts()?;
        require_same_interface(&self.interface_name, &self.interface)?;
        Ok(batch.finish(self.drops.update(drops)))
    }
}

fn validate_approval(
    scope: LiveFlowScope,
    name: &str,
    addresses: &BTreeSet<IpAddr>,
) -> Result<(), LiveFlowSourceError> {
    if scope.engine_generation == 0
        || scope.interface_index == 0
        || name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || addresses.is_empty()
        || addresses.len() > MAX_LOCAL_ADDRESSES
        || !addresses.iter().copied().all(is_unicast)
    {
        return Err(LiveFlowSourceError::InvalidScope);
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InterfaceSnapshot {
    index: u32,
    flags: libc::c_uint,
    link_type: u8,
    link_address: [u8; LINK_ADDRESS_BYTES],
    addresses: BTreeSet<IpAddr>,
}

/// Read current addresses of a selected active Ethernet interface without opening BPF.
pub(crate) fn pairing_interface_addresses(interface_id: &str) -> Option<BTreeSet<IpAddr>> {
    let (index, name) = interface_id.split_once(':')?;
    let index = index.parse::<u32>().ok()?;
    if index == 0 || name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return None;
    }
    let interface = interface_snapshot(&CString::new(name).ok()?).ok()?;
    (interface.index == index && interface.flags == REQUIRED_FLAGS && interface.link_type == IFT_ETHER)
        .then_some(interface.addresses)
}

fn require_same_interface(
    name: &CStr,
    approved_interface: &InterfaceSnapshot,
) -> Result<(), LiveFlowSourceError> {
    if &interface_snapshot(name)? != approved_interface {
        return Err(LiveFlowSourceError::InterfaceChanged);
    }
    Ok(())
}

fn validate_interface(
    scope: LiveFlowScope,
    approved: &BTreeSet<IpAddr>,
    interface: &InterfaceSnapshot,
) -> Result<(), LiveFlowSourceError> {
    if interface.index != scope.interface_index || !approved.is_subset(&interface.addresses) {
        return Err(LiveFlowSourceError::InvalidScope);
    }
    if interface.link_type != IFT_ETHER || interface.flags != REQUIRED_FLAGS {
        return Err(LiveFlowSourceError::UnsupportedInterface);
    }
    Ok(())
}

struct InterfaceList(*mut libc::ifaddrs);

impl Drop for InterfaceList {
    fn drop(&mut self) {
        // SAFETY: getifaddrs owns the matched allocation until this list is dropped.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

fn interface_snapshot(name: &CStr) -> Result<InterfaceSnapshot, LiveFlowSourceError> {
    let mut list = ptr::null_mut();
    // SAFETY: list is writable storage for the head returned by getifaddrs.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(os_error(
            io::Error::last_os_error().raw_os_error(),
            LiveFlowSourceError::Unavailable,
        ));
    }
    let list = InterfaceList(list);
    let mut current = list.0;
    let mut link = None;
    let mut addresses = BTreeSet::new();
    // SAFETY: The entries, names, and socket addresses remain live until list is dropped.
    while let Some(entry) = unsafe { current.as_ref() } {
        current = entry.ifa_next;
        if entry.ifa_name.is_null()
            || entry.ifa_addr.is_null()
            || unsafe { CStr::from_ptr(entry.ifa_name) } != name
        {
            continue;
        }
        let address = entry.ifa_addr.cast::<u8>();
        // SAFETY: Darwin socket addresses store their total byte length in sa_len.
        let bytes = unsafe { slice::from_raw_parts(address, usize::from(*address)) };
        let Some(family) = bytes.get(offset_of!(libc::sockaddr, sa_family)).copied() else {
            return Err(LiveFlowSourceError::Unavailable);
        };
        let family = libc::c_int::from(family);
        match family {
            libc::AF_LINK => link = Some(interface_link(bytes, entry.ifa_flags)?),
            libc::AF_INET | libc::AF_INET6 => {
                let address =
                    interface_ip(bytes, family).ok_or(LiveFlowSourceError::Unavailable)?;
                if is_unicast(address) {
                    addresses.insert(address);
                    if addresses.len() > MAX_LOCAL_ADDRESSES {
                        return Err(LiveFlowSourceError::UnsupportedInterface);
                    }
                }
            }
            _ => {}
        }
    }
    let mut interface = link.ok_or(LiveFlowSourceError::InterfaceChanged)?;
    interface.addresses = addresses;
    Ok(interface)
}

fn interface_link(
    bytes: &[u8],
    flags: libc::c_uint,
) -> Result<InterfaceSnapshot, LiveFlowSourceError> {
    let unsupported = LiveFlowSourceError::UnsupportedInterface;
    let index = offset_of!(libc::sockaddr_dl, sdl_index);
    let index = bytes.get(index..index + 2).ok_or(unsupported)?;
    let link_type = *bytes
        .get(offset_of!(libc::sockaddr_dl, sdl_type))
        .ok_or(unsupported)?;
    let name_len = *bytes
        .get(offset_of!(libc::sockaddr_dl, sdl_nlen))
        .ok_or(unsupported)?;
    let address_len = *bytes
        .get(offset_of!(libc::sockaddr_dl, sdl_alen))
        .ok_or(unsupported)?;
    if usize::from(address_len) != LINK_ADDRESS_BYTES {
        return Err(unsupported);
    }
    let start = offset_of!(libc::sockaddr_dl, sdl_data) + usize::from(name_len);
    let address = bytes
        .get(start..start + LINK_ADDRESS_BYTES)
        .ok_or(unsupported)?;
    Ok(InterfaceSnapshot {
        index: u32::from(u16::from_ne_bytes([index[0], index[1]])),
        flags: flags & (REQUIRED_FLAGS | LOOPBACK_FLAG),
        link_type,
        link_address: address.try_into().map_err(|_| unsupported)?,
        addresses: BTreeSet::new(),
    })
}

fn interface_ip(bytes: &[u8], family: libc::c_int) -> Option<IpAddr> {
    match family {
        libc::AF_INET => {
            let start = offset_of!(libc::sockaddr_in, sin_addr);
            let octets: [u8; 4] = bytes.get(start..start + 4)?.try_into().ok()?;
            Some(Ipv4Addr::from(octets).into())
        }
        libc::AF_INET6 => {
            let start = offset_of!(libc::sockaddr_in6, sin6_addr);
            let mut octets: [u8; 16] = bytes.get(start..start + 16)?.try_into().ok()?;
            if Ipv6Addr::from(octets).is_unicast_link_local() {
                // Darwin can embed the interface zone in this word of a link-local address.
                octets[2..4].fill(0);
            }
            Some(Ipv6Addr::from(octets).into())
        }
        _ => None,
    }
}

fn filter_expression(addresses: &BTreeSet<IpAddr>) -> CString {
    // The bounded kernel predicate covers untagged Ethernet and direct IPv6 transport headers.
    let hosts = addresses
        .iter()
        .map(|address| match address {
            IpAddr::V4(address) => format!("ip host {address}"),
            IpAddr::V6(address) => format!("ip6 host {address}"),
        })
        .collect::<Vec<_>>()
        .join(" or ");
    CString::new(format!("(tcp or udp) and ({hosts})")).expect("numeric addresses contain no NUL")
}

fn os_error(errno: Option<libc::c_int>, fallback: LiveFlowSourceError) -> LiveFlowSourceError {
    match errno {
        Some(libc::EACCES | libc::EPERM) => LiveFlowSourceError::PermissionDenied,
        _ => fallback,
    }
}

fn activation_error(status: libc::c_int, errno: Option<libc::c_int>) -> LiveFlowSourceError {
    match status {
        pcap::ERROR_PERM_DENIED | pcap::ERROR_PROMISC_PERM_DENIED => {
            LiveFlowSourceError::PermissionDenied
        }
        pcap::ERROR_NO_SUCH_DEVICE | pcap::ERROR_IFACE_NOT_UP => {
            LiveFlowSourceError::InterfaceChanged
        }
        _ => os_error(errno, LiveFlowSourceError::Unavailable),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DropCounts {
    capture: libc::c_uint,
    interface: libc::c_uint,
}

impl DropCounts {
    fn update(&mut self, current: Self) -> bool {
        std::mem::replace(self, current) != current
    }
}

struct FrameObservation {
    sample: Option<LiveFlowSample>,
    truncated: bool,
    decode_loss: bool,
}

struct FrameBatch {
    samples: Vec<LiveFlowSample>,
    truncated: bool,
    decode_loss: bool,
    read_limit_reached: bool,
}

impl FrameBatch {
    fn finish(self, kernel_drops: bool) -> LiveFlowRead {
        LiveFlowRead {
            samples: self.samples,
            evidence: LiveFlowSourceEvidence::Observed {
                source_drops: kernel_drops || self.decode_loss,
                truncated: self.truncated,
            },
            read_limit_reached: self.read_limit_reached,
        }
    }
}

fn collect_batch(
    mut next: impl FnMut() -> Result<Option<FrameObservation>, LiveFlowSourceError>,
) -> Result<FrameBatch, LiveFlowSourceError> {
    let mut batch = FrameBatch {
        samples: Vec::new(),
        truncated: false,
        decode_loss: false,
        read_limit_reached: false,
    };
    for _ in 0..MAX_FRAMES_PER_READ {
        let Some(frame) = next()? else {
            return Ok(batch);
        };
        batch.truncated |= frame.truncated;
        batch.decode_loss |= frame.decode_loss;
        batch.samples.extend(frame.sample);
    }
    batch.read_limit_reached = true;
    Ok(batch)
}

fn decode_frame(
    scope: LiveFlowScope,
    addresses: &BTreeSet<IpAddr>,
    timestamp_ms: u64,
    original_len: u32,
    prefix: &[u8],
) -> FrameObservation {
    let mut frame = FrameObservation {
        sample: None,
        truncated: prefix.len() < original_len as usize,
        decode_loss: false,
    };
    let Some((source, destination, protocol)) = ethernet_flow(prefix, original_len as usize) else {
        frame.decode_loss = true;
        return frame;
    };
    if is_unicast(source.address)
        && is_unicast(destination.address)
        && (addresses.contains(&source.address) ^ addresses.contains(&destination.address))
    {
        frame.sample = Some(LiveFlowSample {
            scope,
            timestamp_ms,
            source,
            destination,
            protocol,
            observed_bytes: prefix.len() as u32,
        });
    }
    frame
}

struct PcapHandle(NonNull<pcap::Handle>);

impl Drop for PcapHandle {
    fn drop(&mut self) {
        // SAFETY: This is the unique owner of the handle returned by pcap_create.
        unsafe { pcap::pcap_close(self.0.as_ptr()) };
    }
}

impl PcapHandle {
    fn open(name: &CStr, addresses: &BTreeSet<IpAddr>) -> Result<Self, LiveFlowSourceError> {
        let mut error = [0; pcap::ERRBUF_SIZE];
        // SAFETY: name is NUL-terminated and error has the SDK-required capacity.
        let raw = unsafe { pcap::pcap_create(name.as_ptr(), error.as_mut_ptr()) };
        let handle = Self(NonNull::new(raw).ok_or(LiveFlowSourceError::Unavailable)?);
        // SAFETY: These setters use the uniquely owned, inactive handle.
        unsafe {
            if pcap::pcap_set_snaplen(raw, SNAPSHOT_BYTES as libc::c_int) != 0
                || pcap::pcap_set_promisc(raw, 0) != 0
                || pcap::pcap_set_timeout(raw, BUFFER_TIMEOUT_MS) != 0
                || pcap::pcap_set_buffer_size(raw, CAPTURE_BUFFER_BYTES) != 0
            {
                return Err(LiveFlowSourceError::Unavailable);
            }
            *libc::__error() = 0;
            let status = pcap::pcap_activate(raw);
            if status != 0 {
                return Err(activation_error(
                    status,
                    io::Error::last_os_error().raw_os_error(),
                ));
            }
            if pcap::pcap_datalink(raw) != pcap::DLT_EN10MB {
                return Err(LiveFlowSourceError::UnsupportedLinkType);
            }
            if pcap::pcap_setnonblock(raw, 1, error.as_mut_ptr()) != 0 {
                return Err(LiveFlowSourceError::Unavailable);
            }
        }
        handle.install_kernel_filter(&filter_expression(addresses))?;
        Ok(handle)
    }

    fn install_kernel_filter(&self, expression: &CStr) -> Result<(), LiveFlowSourceError> {
        let raw = self.0.as_ptr();
        let mut program = pcap::BpfProgram {
            len: 0,
            instructions: ptr::null_mut(),
        };
        // SAFETY: The active local handle, C string, and program output remain live for each call.
        unsafe {
            let fd = pcap::pcap_fileno(raw);
            if fd < 0 || libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                return Err(LiveFlowSourceError::FilterUnavailable);
            }
            if pcap::pcap_compile(
                raw,
                &mut program,
                expression.as_ptr(),
                1,
                pcap::NETMASK_UNKNOWN,
            ) != 0
            {
                return Err(LiveFlowSourceError::FilterUnavailable);
            }
            // BIOCSETF requires kernel acceptance and flushes unfiltered packets and counters.
            let status = libc::ioctl(fd, pcap::BIOCSETF, &program as *const pcap::BpfProgram);
            let errno = io::Error::last_os_error().raw_os_error();
            pcap::pcap_freecode(&mut program);
            if status != 0 {
                return Err(os_error(errno, LiveFlowSourceError::FilterUnavailable));
            }
        }
        Ok(())
    }

    fn next(
        &mut self,
        scope: LiveFlowScope,
        addresses: &BTreeSet<IpAddr>,
    ) -> Result<Option<FrameObservation>, LiveFlowSourceError> {
        let mut header = ptr::null_mut();
        let mut bytes = ptr::null();
        // SAFETY: The output pointers are writable and the active handle is nonblocking.
        match unsafe { pcap::pcap_next_ex(self.0.as_ptr(), &mut header, &mut bytes) } {
            0 => return Ok(None),
            1 => {}
            _ => return Err(LiveFlowSourceError::Unavailable),
        }
        // SAFETY: A successful read lends a header until the next libpcap operation.
        let header = unsafe { header.as_ref() }.ok_or(LiveFlowSourceError::Unavailable)?;
        if bytes.is_null()
            || header.captured_len > SNAPSHOT_BYTES
            || header.captured_len > header.len
        {
            return Err(LiveFlowSourceError::Unavailable);
        }
        let timestamp = timestamp_ms(header.timestamp).ok_or(LiveFlowSourceError::Unavailable)?;
        // SAFETY: libpcap lends captured_len initialized bytes until the next read.
        let prefix = unsafe { slice::from_raw_parts(bytes, header.captured_len as usize) };
        Ok(Some(decode_frame(
            scope, addresses, timestamp, header.len, prefix,
        )))
    }

    fn drop_counts(&self) -> Result<DropCounts, LiveFlowSourceError> {
        let mut stats = pcap::Stats::default();
        // SAFETY: stats is writable storage of the SDK's pcap_stat layout.
        if unsafe { pcap::pcap_stats(self.0.as_ptr(), &mut stats) } != 0 {
            return Err(LiveFlowSourceError::Unavailable);
        }
        Ok(DropCounts {
            capture: stats.dropped,
            interface: stats.interface_dropped,
        })
    }
}

fn timestamp_ms(time: libc::timeval) -> Option<u64> {
    if !(0..1_000_000).contains(&time.tv_usec) {
        return None;
    }
    u64::try_from(time.tv_sec)
        .ok()?
        .checked_mul(1_000)?
        .checked_add((time.tv_usec / 1_000) as u64)
}

mod pcap {
    use std::mem::{size_of, MaybeUninit};

    use libc::{c_char, c_int, c_uchar, c_uint, c_ulong, c_void, timeval};

    // Darwin SDK pcap/pcap.h, pcap/dlt.h, net/bpf.h, and sys/ioccom.h.
    pub(super) const ERRBUF_SIZE: usize = 256;
    pub(super) const ERROR_NO_SUCH_DEVICE: c_int = -5;
    pub(super) const ERROR_PERM_DENIED: c_int = -8;
    pub(super) const ERROR_IFACE_NOT_UP: c_int = -9;
    pub(super) const ERROR_PROMISC_PERM_DENIED: c_int = -11;
    pub(super) const DLT_EN10MB: c_int = 1;
    pub(super) const NETMASK_UNKNOWN: u32 = u32::MAX;
    pub(super) const BIOCSETF: c_ulong = 0x8000_0000
        | (((size_of::<BpfProgram>() as c_ulong) & 0x1fff) << 16)
        | ((b'B' as c_ulong) << 8)
        | 103;

    #[repr(C)]
    pub(super) struct Handle {
        _opaque: [u8; 0],
    }

    #[repr(C)]
    pub(super) struct BpfProgram {
        pub(super) len: c_uint,
        pub(super) instructions: *mut c_void,
    }

    #[repr(C)]
    pub(super) struct PacketHeader {
        pub(super) timestamp: timeval,
        pub(super) captured_len: u32,
        pub(super) len: u32,
        _comment: [MaybeUninit<c_char>; 256],
    }

    #[cfg(test)]
    impl PacketHeader {
        pub(super) fn fixture(len: u32) -> Self {
            Self {
                timestamp: timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                captured_len: len,
                len,
                _comment: [MaybeUninit::uninit(); 256],
            }
        }
    }

    #[repr(C)]
    #[derive(Default)]
    pub(super) struct Stats {
        _received: c_uint,
        pub(super) dropped: c_uint,
        pub(super) interface_dropped: c_uint,
    }

    #[link(name = "pcap")]
    unsafe extern "C" {
        pub(super) fn pcap_create(name: *const c_char, error: *mut c_char) -> *mut Handle;
        pub(super) fn pcap_set_snaplen(handle: *mut Handle, len: c_int) -> c_int;
        pub(super) fn pcap_set_promisc(handle: *mut Handle, promiscuous: c_int) -> c_int;
        pub(super) fn pcap_set_timeout(handle: *mut Handle, milliseconds: c_int) -> c_int;
        pub(super) fn pcap_set_buffer_size(handle: *mut Handle, len: c_int) -> c_int;
        pub(super) fn pcap_activate(handle: *mut Handle) -> c_int;
        pub(super) fn pcap_datalink(handle: *mut Handle) -> c_int;
        pub(super) fn pcap_fileno(handle: *mut Handle) -> c_int;
        pub(super) fn pcap_compile(
            handle: *mut Handle,
            program: *mut BpfProgram,
            expression: *const c_char,
            optimize: c_int,
            netmask: u32,
        ) -> c_int;
        pub(super) fn pcap_freecode(program: *mut BpfProgram);
        pub(super) fn pcap_setnonblock(
            handle: *mut Handle,
            enabled: c_int,
            error: *mut c_char,
        ) -> c_int;
        pub(super) fn pcap_next_ex(
            handle: *mut Handle,
            header: *mut *mut PacketHeader,
            bytes: *mut *const c_uchar,
        ) -> c_int;
        pub(super) fn pcap_stats(handle: *mut Handle, stats: *mut Stats) -> c_int;
        pub(super) fn pcap_close(handle: *mut Handle);
        #[cfg(test)]
        pub(super) fn pcap_open_dead(link_type: c_int, snapshot_len: c_int) -> *mut Handle;
        #[cfg(test)]
        pub(super) fn pcap_offline_filter(
            program: *const BpfProgram,
            header: *const PacketHeader,
            bytes: *const c_uchar,
        ) -> c_uint;
    }
}

#[cfg(test)]
#[path = "live_flow_source_tests.rs"]
mod tests;
