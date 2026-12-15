//! [INPUT]: A native consented numeric endpoint, caller deadline, and cancellation flag.
//! [OUTPUT]: Owns one macOS Ollama serve process group and admits individually verified TCP streams.
//! [POS]: Seatbelt denies off-host egress for the signed executable and inherited runners.
//! Seatbelt's localhost filter grants host-local TCP. The fixed OLLAMA_HOST and Darwin
//! listener evidence enforce the server's numeric loopback address. Runner binding relies
//! on the signed runtime. The policy assumes a trusted host without a local egress relay
//! and signed runners that stay in the owned process group. A private HOME and write scope
//! preserve the installed model store. Qualify enforcement, runner startup, and teardown on
//! each supported Ollama and macOS pairing before enabling provider traffic.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, Metadata},
    io::ErrorKind,
    mem::{size_of, MaybeUninit},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use crate::ollama_endpoint::OllamaEndpoint;

const BUNDLE: &str = "/Applications/Ollama.app";
const EXECUTABLE: &str = "/Applications/Ollama.app/Contents/Resources/ollama";
const PUBLISHER: &str = "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"3MU9H2V9Y9\"";
const POLL: Duration = Duration::from_millis(15);
const START_LIMIT: Duration = Duration::from_secs(10);
const SOCKET_LIMIT: Duration = Duration::from_millis(500);
const REAP_LIMIT: Duration = Duration::from_millis(100);
const MAX_FDS: usize = 512;

fn sandbox_profile() -> String {
    format!(
        r#"(version 1)
(deny default)
(allow file-read-metadata)
(allow file-read-data (literal "/"))
(allow file-read*
    (subpath "/System")
    (subpath "/usr/lib")
    (subpath "/private/var/db/timezone")
    (subpath "{BUNDLE}")
    (subpath (param "STATE"))
    (subpath (param "MODELS"))
    (literal "/dev/null" "/dev/random" "/dev/urandom"))
(allow file-write* (subpath (param "STATE")) (literal "/dev/null"))
(allow file-map-executable
    (subpath "/System/Library")
    (subpath "/usr/lib")
    (subpath "{BUNDLE}/Contents/Resources"))
(allow process-exec (literal "{EXECUTABLE}"))
(allow process-fork sysctl-read)
(allow process-info* signal (target same-sandbox))
(allow mach-lookup (global-name "com.apple.logd"))
(allow system-socket (socket-domain AF_INET) (socket-domain AF_INET6))
(allow network-bind network-inbound (local tcp "localhost:*"))
(allow network-outbound (remote tcp "localhost:*"))
"#
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OllamaDaemonError {
    Cancelled,
    DeadlineExceeded,
    ExecutableUnavailable,
    SignatureRejected,
    EndpointOccupied,
    SessionUnavailable,
    ListenerUnverified,
}

type Error = OllamaDaemonError;

pub(crate) struct OwnedOllamaSession {
    endpoint: OllamaEndpoint,
    process: Option<ServeProcess>,
}

impl OwnedOllamaSession {
    /// The native caller must obtain explicit consent for this endpoint before calling.
    pub(crate) fn start(
        endpoint: OllamaEndpoint,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<Self, OllamaDaemonError> {
        let deadline = deadline.min(Instant::now() + START_LIMIT);
        checkpoint(cancelled, deadline)?;
        // Probe occupancy without connecting to, or changing, an existing service.
        drop(TcpListener::bind(endpoint.socket_addr()).map_err(|error| {
            if error.kind() == ErrorKind::AddrInUse {
                Error::EndpointOccupied
            } else {
                Error::SessionUnavailable
            }
        })?);

        let executable = executable_metadata()?;
        verify_signature(BUNDLE, true, cancelled, deadline)?;
        verify_signature(EXECUTABLE, false, cancelled, deadline)?;
        let state = PrivateState::new()?;
        let models = account_models(&state)?;
        check_executable(&executable)?;
        checkpoint(cancelled, deadline)?;
        let process = ServeProcess::spawn(state, &models, endpoint)?;
        let pid = process.pid;
        loop {
            checkpoint(cancelled, deadline)?;
            if !owns_child(pid)? {
                return Err(Error::SessionUnavailable);
            }
            let listener = inspect_sockets(pid, endpoint.socket_addr(), None, cancelled, deadline)?;
            if listener.other_listener {
                return Err(Error::ListenerUnverified);
            }
            if listener.listener {
                break;
            }
            pause(cancelled, deadline)?;
        }
        if !has_executable_path(pid) {
            return Err(Error::ListenerUnverified);
        }
        verify_signature(&pid.to_string(), false, cancelled, deadline)?;
        check_executable(&executable)?;
        checkpoint(cancelled, deadline)?;
        if !owns_child(pid)? {
            return Err(Error::SessionUnavailable);
        }
        Ok(Self {
            endpoint,
            process: Some(process),
        })
    }

    pub(crate) const fn endpoint(&self) -> OllamaEndpoint {
        self.endpoint
    }

    /// Call on the exact connected stream, before writing any request bytes.
    pub(crate) fn authorize_socket(
        &mut self,
        stream: &TcpStream,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<(), OllamaDaemonError> {
        let result = self.verify_socket(stream, cancelled, deadline);
        if result.is_err() {
            let _ = stream.shutdown(Shutdown::Both);
            if result != Err(Error::Cancelled) {
                self.process.take();
            }
        }
        result
    }

    fn verify_socket(
        &self,
        stream: &TcpStream,
        cancelled: &AtomicBool,
        deadline: Instant,
    ) -> Result<(), Error> {
        let attempt = deadline.min(Instant::now() + SOCKET_LIMIT);
        checkpoint(cancelled, attempt)?;
        let pid = self.process.as_ref().ok_or(Error::SessionUnavailable)?.pid;
        let endpoint = self.endpoint.socket_addr();
        let (local, peer) = match (stream.local_addr(), stream.peer_addr()) {
            (Ok(local), Ok(peer)) if peer == endpoint && local.ip() == endpoint.ip() => {
                (local, peer)
            }
            _ => return Err(Error::ListenerUnverified),
        };

        loop {
            if !owns_child(pid)? || !has_executable_path(pid) {
                return Err(Error::ListenerUnverified);
            }
            let found = inspect_sockets(pid, peer, Some(local), cancelled, attempt)?;
            if !found.listener || found.other_listener {
                return Err(Error::ListenerUnverified);
            }
            if found.accepted {
                checkpoint(cancelled, attempt)?;
                return if owns_child(pid)? && has_executable_path(pid) {
                    Ok(())
                } else {
                    Err(Error::ListenerUnverified)
                };
            }
            if let Err(error) = pause(cancelled, attempt) {
                return Err(if error == Error::DeadlineExceeded && attempt < deadline {
                    Error::ListenerUnverified
                } else {
                    error
                });
            }
        }
    }
}

fn checkpoint(cancelled: &AtomicBool, deadline: Instant) -> Result<(), Error> {
    if cancelled.load(Ordering::Acquire) {
        Err(Error::Cancelled)
    } else if Instant::now() >= deadline {
        Err(Error::DeadlineExceeded)
    } else {
        Ok(())
    }
}

fn pause(cancelled: &AtomicBool, deadline: Instant) -> Result<(), Error> {
    checkpoint(cancelled, deadline)?;
    thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
    checkpoint(cancelled, deadline)
}

fn executable_metadata() -> Result<Metadata, Error> {
    let path = Path::new(EXECUTABLE);
    if path.canonicalize().ok().as_deref() != Some(path) {
        return Err(Error::ExecutableUnavailable);
    }
    let meta = path.metadata().map_err(|_| Error::ExecutableUnavailable)?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 {
        return Err(Error::ExecutableUnavailable);
    }
    Ok(meta)
}

fn check_executable(original: &Metadata) -> Result<(), Error> {
    let current = executable_metadata()?;
    if current.dev() != original.dev()
        || current.ino() != original.ino()
        || current.ctime() != original.ctime()
        || current.ctime_nsec() != original.ctime_nsec()
    {
        return Err(Error::SignatureRejected);
    }
    Ok(())
}

fn verify_signature(
    subject: &str,
    bundle: bool,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<(), Error> {
    checkpoint(cancelled, deadline)?;
    let mut command = Command::new("/usr/bin/codesign");
    command.arg("--verify").arg("-R").arg(PUBLISHER);
    if bundle {
        command.args(["--deep", "--strict", "--all-architectures"]);
    } else if subject == EXECUTABLE {
        command.args(["--strict", "--all-architectures"]);
    }
    let mut child = command
        .arg(subject)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::SignatureRejected)?;
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return checkpoint(cancelled, deadline),
            Ok(Some(_)) => return Err(Error::SignatureRejected),
            Ok(None) => {}
            Err(_) => break Err(Error::SignatureRejected),
        }
        if let Err(error) = pause(cancelled, deadline) {
            break Err(error);
        }
    };
    let _ = child.kill();
    let _ = thread::Builder::new().spawn(move || child.wait());
    result
}

struct PrivateState(PathBuf);

impl PrivateState {
    fn new() -> Result<Self, Error> {
        let mut template = *b"/private/tmp/drishtinet-ollama.XXXXXX\0";
        // mkdtemp creates the directory atomically with mode 0700.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(Error::SessionUnavailable);
        }
        Ok(Self(PathBuf::from(OsStr::from_bytes(
            &template[..template.len() - 1],
        ))))
    }
}

impl Drop for PrivateState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn account_models(state: &PrivateState) -> Result<PathBuf, Error> {
    let mut account = MaybeUninit::<libc::passwd>::uninit();
    let mut result = ptr::null_mut();
    let mut buffer = [0; 16 * 1024];
    let status = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            account.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(Error::SessionUnavailable);
    }
    let home = unsafe { account.assume_init().pw_dir };
    if home.is_null() {
        return Err(Error::SessionUnavailable);
    }
    let home = Path::new(OsStr::from_bytes(
        unsafe { CStr::from_ptr(home) }.to_bytes(),
    ));
    if !home.is_absolute() {
        return Err(Error::SessionUnavailable);
    }
    let models = home.join(".ollama/models");
    match models.canonicalize() {
        Ok(path) if path.is_dir() => {
            let name =
                CString::new(path.as_os_str().as_bytes()).map_err(|_| Error::SessionUnavailable)?;
            let mut filesystem = MaybeUninit::<libc::statfs>::uninit();
            if unsafe { libc::statfs(name.as_ptr(), filesystem.as_mut_ptr()) } != 0
                || unsafe { filesystem.assume_init() }.f_flags & libc::MNT_LOCAL as u32 == 0
            {
                return Err(Error::SessionUnavailable);
            }
            Ok(path)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(state.0.join("models")),
        _ => Err(Error::SessionUnavailable),
    }
}

struct ServeProcess {
    pid: libc::pid_t,
    state: Option<PrivateState>,
}

impl ServeProcess {
    fn spawn(state: PrivateState, models: &Path, endpoint: OllamaEndpoint) -> Result<Self, Error> {
        let profile = CString::new(sandbox_profile()).map_err(|_| Error::SessionUnavailable)?;
        let state_path = state.0.as_os_str().as_bytes();
        let state_parameter = assignment(b"STATE=", state_path)?;
        let models_parameter = assignment(b"MODELS=", models.as_os_str().as_bytes())?;
        let path = c"/usr/bin/sandbox-exec";
        let executable = CString::new(EXECUTABLE).map_err(|_| Error::SessionUnavailable)?;
        let args: [&CStr; 9] = [
            path,
            c"-D",
            &state_parameter,
            c"-D",
            &models_parameter,
            c"-p",
            &profile,
            &executable,
            c"serve",
        ];
        let home = assignment(b"HOME=", state_path)?;
        let tmp = assignment(b"TMPDIR=", state_path)?;
        let models = assignment(b"OLLAMA_MODELS=", models.as_os_str().as_bytes())?;
        let host = assignment(b"OLLAMA_HOST=", endpoint.authority().as_bytes())?;
        let env: [&CStr; 6] = [
            &home,
            &tmp,
            &models,
            &host,
            c"OLLAMA_NO_CLOUD=1",
            c"OLLAMA_NOPRUNE=1",
        ];
        let mut argv: Vec<_> = args
            .into_iter()
            .map(|arg| arg.as_ptr().cast_mut())
            .collect();
        let mut envp: Vec<_> = env.into_iter().map(|arg| arg.as_ptr().cast_mut()).collect();
        argv.push(ptr::null_mut());
        envp.push(ptr::null_mut());
        let pid = spawn_isolated(path, &argv, &envp)?;
        Ok(Self {
            pid,
            state: Some(state),
        })
    }
}

fn assignment(key: &[u8], value: &[u8]) -> Result<CString, Error> {
    CString::new([key, value].concat()).map_err(|_| Error::SessionUnavailable)
}

fn spawn_isolated(
    path: &CStr,
    argv: &[*mut libc::c_char],
    envp: &[*mut libc::c_char],
) -> Result<libc::pid_t, Error> {
    let mut attributes = ptr::null_mut();
    let mut actions = ptr::null_mut();
    let mut pid = 0;
    // The child inherits only /dev/null on standard streams and starts a new process group.
    unsafe {
        if libc::posix_spawnattr_init(&mut attributes) != 0 {
            return Err(Error::SessionUnavailable);
        }
        if libc::posix_spawn_file_actions_init(&mut actions) != 0 {
            libc::posix_spawnattr_destroy(&mut attributes);
            return Err(Error::SessionUnavailable);
        }
        let flags =
            (libc::POSIX_SPAWN_SETPGROUP | libc::POSIX_SPAWN_CLOEXEC_DEFAULT) as libc::c_short;
        let success = libc::posix_spawnattr_setflags(&mut attributes, flags) == 0
            && libc::posix_spawnattr_setpgroup(&mut attributes, 0) == 0
            && (0..=2).all(|fd| {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions,
                    fd,
                    c"/dev/null".as_ptr(),
                    libc::O_RDWR,
                    0,
                ) == 0
            })
            && libc::posix_spawn(
                &mut pid,
                path.as_ptr(),
                &actions,
                &attributes,
                argv.as_ptr(),
                envp.as_ptr(),
            ) == 0;
        libc::posix_spawn_file_actions_destroy(&mut actions);
        libc::posix_spawnattr_destroy(&mut attributes);
        if !success || pid <= 1 {
            return Err(Error::SessionUnavailable);
        }
    }
    Ok(pid)
}

impl Drop for ServeProcess {
    fn drop(&mut self) {
        let pid = self.pid;
        // WNOWAIT keeps the leader's PID reserved through the group signal, even after exit.
        if owns_child(pid).is_ok() {
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        let until = Instant::now() + REAP_LIMIT;
        while !reap(pid, libc::WNOHANG) {
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let state = self.state.take();
                let _ = thread::Builder::new().spawn(move || {
                    reap(pid, 0);
                    drop(state);
                });
                return;
            }
            thread::sleep(POLL.min(remaining));
        }
    }
}

fn reap(pid: libc::pid_t, flags: libc::c_int) -> bool {
    loop {
        match unsafe { libc::waitpid(pid, ptr::null_mut(), flags) } {
            0 => return false,
            -1 if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted => continue,
            _ => return true,
        }
    }
}

fn owns_child(pid: libc::pid_t) -> Result<bool, Error> {
    if pid <= 1 {
        return Err(Error::SessionUnavailable);
    }
    // Darwin leaves this record zeroed when WNOHANG reports no state change.
    let mut status = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
    let code = unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut status,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if code != 0 {
        return Err(Error::SessionUnavailable);
    }
    Ok(unsafe { status.si_pid() } == 0)
}

fn has_executable_path(pid: libc::pid_t) -> bool {
    let mut path = [0; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let size = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    size > 0
        && CStr::from_bytes_until_nul(&path)
            .is_ok_and(|value| value.to_bytes() == EXECUTABLE.as_bytes())
}

// Stable Darwin sys/proc_info.h layout for 64-bit socket_fdinfo. Keep the unused
// members opaque. proc_pidfdinfo must return the exact struct size.
#[repr(C, align(8))]
struct SocketFdInfo {
    file_and_socket_prefix: [u8; 176],
    socket_type: libc::c_int,
    protocol: libc::c_int,
    family: libc::c_int,
    socket_state_and_buffers: [u8; 68],
    kind: libc::c_int,
    reserved: u32,
    tcp: TcpSockInfo,
    union_tail: [u8; 440],
}

#[repr(C)]
struct TcpSockInfo {
    foreign_port: libc::c_int,
    local_port: libc::c_int,
    ip_header: [u8; 24],
    foreign_address: [u8; 16],
    local_address: [u8; 16],
    ip_tail: [u8; 16],
    state: libc::c_int,
    tcp_tail: [u8; 4],
}

const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
const SOCKINFO_TCP: libc::c_int = 2;
const TCP_LISTEN: libc::c_int = 1;
const TCP_ESTABLISHED: libc::c_int = 4;

fn socket_address(family: libc::c_int, address: [u8; 16], port: libc::c_int) -> Option<SocketAddr> {
    let ip = match family {
        libc::AF_INET => IpAddr::V4(Ipv4Addr::new(
            address[12],
            address[13],
            address[14],
            address[15],
        )),
        libc::AF_INET6 => IpAddr::V6(Ipv6Addr::from(address)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, u16::from_be(u16::try_from(port).ok()?)))
}

struct SocketEvidence {
    pid: libc::pid_t,
    state: libc::c_int,
    local: SocketAddr,
    remote: SocketAddr,
}

#[derive(Default)]
struct SocketMatches {
    listener: bool,
    other_listener: bool,
    accepted: bool,
}

impl SocketMatches {
    fn record(
        &mut self,
        evidence: SocketEvidence,
        pid: libc::pid_t,
        endpoint: SocketAddr,
        client: Option<SocketAddr>,
    ) {
        if evidence.pid != pid {
            return;
        }
        if evidence.state == TCP_LISTEN {
            if evidence.local == endpoint
                && evidence.remote.ip().is_unspecified()
                && evidence.remote.port() == 0
            {
                self.listener = true;
            } else {
                self.other_listener = true;
            }
        }
        self.accepted |= evidence.state == TCP_ESTABLISHED
            && evidence.local == endpoint
            && Some(evidence.remote) == client;
    }
}

fn inspect_sockets(
    pid: libc::pid_t,
    endpoint: SocketAddr,
    client: Option<SocketAddr>,
    cancelled: &AtomicBool,
    deadline: Instant,
) -> Result<SocketMatches, Error> {
    let mut entries = [libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    }; MAX_FDS];
    let capacity = size_of::<libc::proc_fdinfo>() * entries.len();
    let count = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            entries.as_mut_ptr().cast(),
            capacity as libc::c_int,
        )
    };
    let count = usize::try_from(count).map_err(|_| Error::ListenerUnverified)?;
    let entry_size = size_of::<libc::proc_fdinfo>();
    if count == 0 || count >= capacity || count % entry_size != 0 {
        return Err(Error::ListenerUnverified);
    }
    let mut matches = SocketMatches::default();
    for entry in &entries[..count / entry_size] {
        checkpoint(cancelled, deadline)?;
        if entry.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        if let Some(evidence) = read_socket_evidence(pid, entry.proc_fd) {
            matches.record(evidence, pid, endpoint, client);
        }
        if matches.other_listener {
            break;
        }
    }
    Ok(matches)
}

fn read_socket_evidence(pid: libc::pid_t, fd: libc::c_int) -> Option<SocketEvidence> {
    let mut info = MaybeUninit::<SocketFdInfo>::uninit();
    let size = size_of::<SocketFdInfo>() as libc::c_int;
    // Darwin copies at most the given size. A closed or replaced fd supplies no usable evidence.
    let returned = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if returned != size {
        return None;
    }
    let info = unsafe { info.assume_init() };
    if info.kind != SOCKINFO_TCP
        || info.socket_type != libc::SOCK_STREAM
        || info.protocol != libc::IPPROTO_TCP
    {
        return None;
    }
    Some(SocketEvidence {
        pid,
        state: info.tcp.state,
        local: socket_address(info.family, info.tcp.local_address, info.tcp.local_port)?,
        remote: socket_address(info.family, info.tcp.foreign_address, info.tcp.foreign_port)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn darwin_decodes_listener_and_accepted_socket_for_both_loopback_families() {
        let pid = std::process::id() as libc::pid_t;
        for host in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let listener = TcpListener::bind(SocketAddr::new(host, 0)).unwrap();
            let target = listener.local_addr().unwrap();
            let client = TcpStream::connect(target).unwrap();
            let (accepted, peer) = listener.accept().unwrap();
            let live_listener = read_socket_evidence(pid, listener.as_raw_fd()).unwrap();
            let live_connection = read_socket_evidence(pid, accepted.as_raw_fd()).unwrap();
            assert_eq!(
                (live_listener.state, live_listener.local),
                (TCP_LISTEN, target)
            );
            assert_eq!(
                (
                    live_connection.state,
                    live_connection.local,
                    live_connection.remote
                ),
                (TCP_ESTABLISHED, target, peer)
            );
            assert_eq!(peer, client.local_addr().unwrap());
        }
    }

    #[test]
    fn seatbelt_policy_grants_only_host_local_tcp() {
        let policy = sandbox_profile();
        assert!(policy.contains("(deny default)"));
        let network_rules: Vec<_> = policy
            .lines()
            .filter(|line| line.contains("network-"))
            .collect();
        assert_eq!(
            network_rules,
            [
                r#"(allow network-bind network-inbound (local tcp "localhost:*"))"#,
                r#"(allow network-outbound (remote tcp "localhost:*"))"#,
            ],
        );
        assert!(policy.contains(&format!(r#"(allow process-exec (literal "{EXECUTABLE}"))"#)));
        assert!(policy
            .contains(r#"(allow file-write* (subpath (param "STATE")) (literal "/dev/null"))"#));
    }

    #[test]
    fn evidence_requires_the_owned_pid_and_both_ends_of_the_stream() {
        let endpoint = "127.0.0.1:11434".parse().unwrap();
        let client = "127.0.0.1:50000".parse().unwrap();
        let other = "127.0.0.1:50001".parse().unwrap();
        let mut found = SocketMatches::default();
        let mut record = |pid, state, local, remote| {
            found.record(
                SocketEvidence {
                    pid,
                    state,
                    local,
                    remote,
                },
                81,
                endpoint,
                Some(client),
            );
        };
        record(80, TCP_ESTABLISHED, endpoint, client);
        record(81, TCP_ESTABLISHED, other, client);
        record(81, TCP_ESTABLISHED, endpoint, other);
        assert!(!found.accepted);
        let wildcard = "0.0.0.0:11434".parse().unwrap();
        let unspecified = "0.0.0.0:0".parse().unwrap();
        found.record(
            SocketEvidence {
                pid: 81,
                state: TCP_LISTEN,
                local: wildcard,
                remote: unspecified,
            },
            81,
            endpoint,
            Some(client),
        );
        assert!(!found.listener && found.other_listener);
        let mut found = SocketMatches::default();
        found.record(
            SocketEvidence {
                pid: 81,
                state: TCP_LISTEN,
                local: endpoint,
                remote: unspecified,
            },
            81,
            endpoint,
            Some(client),
        );
        found.record(
            SocketEvidence {
                pid: 81,
                state: TCP_ESTABLISHED,
                local: endpoint,
                remote: client,
            },
            81,
            endpoint,
            Some(client),
        );
        assert!(found.listener && found.accepted);
    }

    #[test]
    fn cancelled_expired_and_occupied_start_fail_before_launch() {
        let endpoint = OllamaEndpoint::new("127.0.0.1", 11434).unwrap();
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            OwnedOllamaSession::start(endpoint, &cancelled, Instant::now()).err(),
            Some(Error::Cancelled),
        );
        cancelled.store(false, Ordering::Release);
        assert_eq!(
            OwnedOllamaSession::start(endpoint, &cancelled, Instant::now()).err(),
            Some(Error::DeadlineExceeded),
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let endpoint =
            OllamaEndpoint::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            OwnedOllamaSession::start(endpoint, &cancelled, deadline).err(),
            Some(Error::EndpointOccupied),
        );
    }
}
