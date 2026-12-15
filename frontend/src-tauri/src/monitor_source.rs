//! [INPUT]: Uses macOS interface names, flags, and per-interface link statistics through libc.
//! [OUTPUT]: Provides interface inventory and four cumulative counters for a selected interface.
//! [POS]: Supplies passive OS observations to the native monitor.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MonitorInterface {
    pub id: String,
    pub label: String,
    pub loopback: bool,
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use std::{
        net::{Ipv4Addr, UdpSocket},
        time::Duration,
    };

    #[test]
    fn macos_counts_an_owned_loopback_transfer() {
        let interface = list_interfaces()
            .unwrap()
            .into_iter()
            .find(|item| item.loopback && item.label == "lo0")
            .unwrap();
        assert_eq!(read_counters("0:lo0"), Err(SourceError::Unavailable));
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let destination = receiver.local_addr().unwrap();
        let before = read_counters(&interface.id).unwrap();
        for _ in 0..64 {
            sender.send_to(&[0; 512], destination).unwrap();
            assert_eq!(receiver.recv(&mut [0; 512]).unwrap(), 512);
        }
        let after = read_counters(&interface.id).unwrap();
        assert!(after
            .into_iter()
            .zip(before)
            .all(|(after, before)| after > before));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    Unsupported,
    PermissionDenied,
    Unavailable,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Unsupported => "Interface monitoring is unsupported",
            Self::PermissionDenied => "Access to interface monitoring was denied",
            Self::Unavailable => "Interface information is unavailable",
        })
    }
}

impl std::error::Error for SourceError {}

#[cfg(target_os = "macos")]
pub use macos::{list_interfaces, read_counters};

#[cfg(not(target_os = "macos"))]
pub fn list_interfaces() -> Result<Vec<MonitorInterface>, SourceError> {
    Err(SourceError::Unsupported)
}

#[cfg(not(target_os = "macos"))]
pub fn read_counters(_interface_id: &str) -> Result<[u64; 4], SourceError> {
    Err(SourceError::Unsupported)
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{MonitorInterface, SourceError};
    use std::{
        ffi::{CStr, CString},
        io,
        mem::{size_of, MaybeUninit},
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        ptr,
    };

    // Darwin's _IOWR('i', 17, struct ifreq) from sys/sockio.h.
    const SIOCGIFFLAGS: libc::c_ulong =
        0xc000_0000 | ((size_of::<libc::ifreq>() as libc::c_ulong) << 16) | 0x6911;

    struct InterfaceNames(*mut libc::if_nameindex);

    impl Drop for InterfaceNames {
        fn drop(&mut self) {
            // SAFETY: This owns the non-null allocation returned by if_nameindex.
            unsafe { libc::if_freenameindex(self.0) };
        }
    }

    pub fn list_interfaces() -> Result<Vec<MonitorInterface>, SourceError> {
        // SAFETY: if_nameindex takes no arguments and returns a sentinel-terminated list.
        let names = unsafe { libc::if_nameindex() };
        if names.is_null() {
            return Err(source_error(&io::Error::last_os_error()));
        }
        let names = InterfaceNames(names);

        // SAFETY: This opens an unbound descriptor solely for the interface flags ioctl.
        let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if socket < 0 {
            return Err(source_error(&io::Error::last_os_error()));
        }
        // SAFETY: socket returned a valid, uniquely owned descriptor.
        let socket = unsafe { OwnedFd::from_raw_fd(socket) };
        // SAFETY: The descriptor is live and F_SETFD accepts the integer flag.
        if unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(source_error(&io::Error::last_os_error()));
        }

        let mut interfaces = Vec::new();
        let mut current = names.0;
        loop {
            // SAFETY: The list remains owned by names and iteration stops at its sentinel.
            let entry = unsafe { &*current };
            if entry.if_index == 0 || entry.if_name.is_null() {
                break;
            }
            // SAFETY: A non-sentinel entry has a C string and a following entry.
            let name = unsafe { CStr::from_ptr(entry.if_name) };
            current = unsafe { current.add(1) };
            let Ok(label) = name.to_str() else {
                continue;
            };
            if label.is_empty() || name.to_bytes_with_nul().len() > libc::IFNAMSIZ {
                continue;
            }

            // SAFETY: ifreq permits zeroed storage before a flags request.
            let mut request = unsafe { std::mem::zeroed::<libc::ifreq>() };
            for (destination, &byte) in request.ifr_name.iter_mut().zip(name.to_bytes_with_nul()) {
                *destination = byte as libc::c_char;
            }
            // SAFETY: SIOCGIFFLAGS reads the name and writes the flags in this ifreq.
            if unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGIFFLAGS, ptr::addr_of_mut!(request)) }
                < 0
            {
                let error = io::Error::last_os_error();
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENXIO | libc::ENODEV | libc::ENOENT)
                ) {
                    continue;
                }
                return Err(source_error(&error));
            }
            // SAFETY: A successful SIOCGIFFLAGS initialized the flags member.
            let flags = unsafe { request.ifr_ifru.ifru_flags };
            if i32::from(flags) & libc::IFF_UP == 0 {
                continue;
            }
            interfaces.push(MonitorInterface {
                id: format!("{}:{label}", entry.if_index),
                label: label.to_owned(),
                loopback: i32::from(flags) & libc::IFF_LOOPBACK != 0,
            });
        }
        interfaces.sort_unstable_by(|left, right| left.label.cmp(&right.label));
        Ok(interfaces)
    }

    pub fn read_counters(interface_id: &str) -> Result<[u64; 4], SourceError> {
        // Keep the name and OS index together so a replacement with a new index needs selection.
        let (index, name) = interface_id
            .split_once(':')
            .ok_or(SourceError::Unavailable)?;
        let index = index
            .parse::<libc::c_int>()
            .map_err(|_| SourceError::Unavailable)?;
        if index <= 0 || name.is_empty() || name.len() >= libc::IFNAMSIZ {
            return Err(SourceError::Unavailable);
        }
        let name = CString::new(name).map_err(|_| SourceError::Unavailable)?;
        // SAFETY: name is NUL-terminated and lives through the call.
        let current_index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if current_index == 0 {
            return Err(source_error(&io::Error::last_os_error()));
        }
        if current_index != index as libc::c_uint {
            return Err(SourceError::Unavailable);
        }

        // The Darwin IFDATA_GENERAL leaf returns one ifmibdata with 64-bit link counters.
        let mut mib = [
            libc::CTL_NET,
            libc::AF_LINK,
            libc::NETLINK_GENERIC,
            libc::IFMIB_IFDATA,
            index,
            libc::IFDATA_GENERAL,
        ];
        let mut result = MaybeUninit::<libc::ifmibdata>::uninit();
        let mut length = size_of::<libc::ifmibdata>();
        // SAFETY: The MIB and output buffer match the supplied lengths. The call is read-only.
        let outcome = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as libc::c_uint,
                result.as_mut_ptr().cast(),
                &mut length,
                ptr::null_mut(),
                0,
            )
        };
        if outcome < 0 {
            return Err(source_error(&io::Error::last_os_error()));
        }
        if length != size_of::<libc::ifmibdata>() {
            return Err(SourceError::Unavailable);
        }
        // SAFETY: A successful sysctl returned the full ifmibdata record.
        let result = unsafe { result.assume_init() };
        if result.ifmd_flags & libc::IFF_UP as libc::c_uint == 0 {
            return Err(SourceError::Unavailable);
        }
        // Validate the returned name before using counters if the index changed during the lookup.
        if !result.ifmd_name[..name.to_bytes_with_nul().len()]
            .iter()
            .map(|&byte| byte as u8)
            .eq(name.to_bytes_with_nul().iter().copied())
        {
            return Err(SourceError::Unavailable);
        }
        let data = result.ifmd_data;
        Ok([
            data.ifi_ibytes,
            data.ifi_obytes,
            data.ifi_ipackets,
            data.ifi_opackets,
        ])
    }

    fn source_error(error: &io::Error) -> SourceError {
        match error.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => SourceError::PermissionDenied,
            Some(libc::ENOTSUP | libc::ENOSYS) => SourceError::Unsupported,
            _ => SourceError::Unavailable,
        }
    }
}
