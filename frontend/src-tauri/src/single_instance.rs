//! [INPUT]: Uses the canonical application data directory, Darwin's private user temporary directory, and an activation callback.
//! [OUTPUT]: Locks one application data root and activates its existing window on duplicate launch.
//! [POS]: Separates window activation from the engine and renderer IPC surfaces.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

use std::{
    ffi::{CStr, OsStr},
    fs::{self, DirBuilder, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

const ACTIVATE: &[u8] = b"activate";
const FOCUS_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

pub(crate) struct PrimaryInstance {
    socket_path: PathBuf,
    socket: UnixDatagram,
    stopping: Arc<AtomicBool>,
    listener: Option<JoinHandle<()>>,
    _lock: File,
}

impl PrimaryInstance {
    pub(crate) fn acquire(data_dir: &Path) -> io::Result<Option<Self>> {
        Self::acquire_with_temporary_directory(data_dir, darwin_user_temporary_directory)
    }

    fn acquire_with_temporary_directory(
        data_dir: &Path,
        temporary_directory: impl FnOnce() -> io::Result<PathBuf>,
    ) -> io::Result<Option<Self>> {
        fs::create_dir_all(data_dir)?;
        let data_dir = data_dir.canonicalize()?;
        let directory = data_dir.join(".run");
        // SAFETY: geteuid takes no arguments and has no memory preconditions.
        let user = unsafe { libc::geteuid() };
        create_private_directory(&directory, user)?;

        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(directory.join("lock"))?;
        let lock_info = lock.metadata()?;
        if !lock_info.is_file()
            || lock_info.uid() != user
            || lock_info.mode() & 0o777 != 0o600
            || lock_info.nlink() != 1
        {
            return Err(io::Error::other("Native instance lock is not private"));
        }
        let socket_path = activation_path(&data_dir, &directory, user, temporary_directory)?;
        // SAFETY: The open File keeps the descriptor valid for the flock call.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
            request_activation(&socket_path, user)?;
            return Ok(None);
        }
        match validate_socket(&socket_path, user) {
            Ok(()) => fs::remove_file(&socket_path)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let socket = UnixDatagram::bind(&socket_path)?;
        Ok(Some(Self {
            socket_path,
            socket,
            stopping: Arc::new(AtomicBool::new(false)),
            listener: None,
            _lock: lock,
        }))
    }

    pub(crate) fn listen(&mut self, activate: impl Fn() + Send + 'static) -> io::Result<()> {
        let socket = self.socket.try_clone()?;
        socket.set_read_timeout(Some(POLL_INTERVAL))?;
        let stopping = Arc::clone(&self.stopping);
        self.listener = Some(
            thread::Builder::new()
                .name("drishti-window-activation".into())
                .spawn(move || {
                    let mut buffer = [0; 9];
                    while !stopping.load(Ordering::Relaxed) {
                        match socket.recv(&mut buffer) {
                            Ok(size) if &buffer[..size] == ACTIVATE => activate(),
                            Ok(_) => {}
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                ) => {}
                            Err(_) => return,
                        }
                    }
                })?,
        );
        Ok(())
    }
}

fn create_private_directory(path: &Path, user: libc::uid_t) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    validate_private_directory(path, user)
}

fn validate_private_directory(path: &Path, user: libc::uid_t) -> io::Result<()> {
    let info = fs::symlink_metadata(path)?;
    if !info.is_dir() || info.uid() != user || info.mode() & 0o777 != 0o700 {
        return Err(io::Error::other("Native instance directory is not private"));
    }
    Ok(())
}

fn activation_path(
    data_dir: &Path,
    instance_dir: &Path,
    user: libc::uid_t,
    temporary_directory: impl FnOnce() -> io::Result<PathBuf>,
) -> io::Result<PathBuf> {
    let local = instance_dir.join("focus");
    if SocketAddr::from_pathname(&local).is_ok() {
        return Ok(local);
    }

    // Keep the lock in the data root. Only the activation socket needs a shorter path.
    let temporary = temporary_directory()?.canonicalize()?;
    validate_private_directory(&temporary, user)?;
    let digest = format!("{:x}", Sha256::digest(data_dir.as_os_str().as_bytes()));
    let directory = temporary.join(format!("dn-{}", &digest[..32]));
    let path = directory.join("f");
    SocketAddr::from_pathname(&path)?;
    create_private_directory(&directory, user)?;
    Ok(path)
}

fn darwin_user_temporary_directory() -> io::Result<PathBuf> {
    let unavailable = || io::Error::other("Native activation directory is unavailable");
    let mut path = [0_u8; libc::PATH_MAX as usize];
    // SAFETY: confstr writes at most the given length to the live buffer.
    let length = unsafe {
        libc::confstr(
            libc::_CS_DARWIN_USER_TEMP_DIR,
            path.as_mut_ptr().cast(),
            path.len(),
        )
    };
    if length == 0 || length > path.len() {
        return Err(unavailable());
    }
    let path = CStr::from_bytes_with_nul(&path[..length]).map_err(|_| unavailable())?;
    let path = PathBuf::from(OsStr::from_bytes(path.to_bytes()));
    if !path.is_absolute() {
        return Err(unavailable());
    }
    Ok(path)
}

fn validate_socket(path: &Path, user: libc::uid_t) -> io::Result<()> {
    let info = fs::symlink_metadata(path)?;
    if !info.file_type().is_socket() || info.uid() != user {
        return Err(io::Error::other("Native activation path is unsafe"));
    }
    Ok(())
}

fn request_activation(path: &Path, user: libc::uid_t) -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    let deadline = Instant::now() + FOCUS_TIMEOUT;
    loop {
        match validate_socket(path, user).and_then(|()| socket.send_to(ACTIVATE, path)) {
            Ok(_) => return Ok(()),
            Err(error)
                if Instant::now() < deadline
                    && matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::WouldBlock
                    ) =>
            {
                thread::sleep(POLL_INTERVAL);
            }
            Err(error) => return Err(error),
        }
    }
}

impl Drop for PrimaryInstance {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::symlink, sync::mpsc};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let root =
                Path::new("/private/tmp").join(format!("dn-{:032x}", u128::from_ne_bytes(random)));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            Self(root.canonicalize().unwrap())
        }

        fn acquire(&self, data_dir: &Path) -> io::Result<Option<PrimaryInstance>> {
            PrimaryInstance::acquire_with_temporary_directory(data_dir, || Ok(self.0.clone()))
        }

        fn fallback_path(&self, data_dir: &Path) -> PathBuf {
            let data_dir = data_dir.canonicalize().unwrap();
            // SAFETY: geteuid takes no arguments and has no memory preconditions.
            let user = unsafe { libc::geteuid() };
            activation_path(&data_dir, &data_dir.join(".run"), user, || {
                Ok(self.0.clone())
            })
            .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn darwin_reports_a_private_temporary_directory() {
        let directory = darwin_user_temporary_directory()
            .unwrap()
            .canonicalize()
            .unwrap();
        // SAFETY: geteuid takes no arguments and has no memory preconditions.
        let user = unsafe { libc::geteuid() };
        validate_private_directory(&directory, user).unwrap();
        assert!(
            SocketAddr::from_pathname(directory.join("dn-0123456789abcdef0123456789abcdef/f"))
                .is_ok()
        );
    }

    #[test]
    fn short_paths_keep_the_original_focus_socket() {
        let fixture = Fixture::new();
        let data_dir = fixture.0.join("app");
        let primary = PrimaryInstance::acquire_with_temporary_directory(&data_dir, || {
            panic!("short activation paths must not access the temporary directory")
        })
        .unwrap()
        .unwrap();
        assert_eq!(primary.socket_path, data_dir.join(".run/focus"));
        assert!(data_dir.join(".run/lock").is_file());
    }

    #[test]
    fn long_paths_forward_duplicates_without_moving_the_lock() {
        let fixture = Fixture::new();
        let data_dir = fixture.0.join("a".repeat(120));
        assert!(SocketAddr::from_pathname(data_dir.join(".run/focus")).is_err());
        let mut primary = fixture.acquire(&data_dir).unwrap().unwrap();
        let (activated, activation) = mpsc::channel();
        primary.listen(move || activated.send(()).unwrap()).unwrap();

        assert!(fixture.acquire(&data_dir.join(".")).unwrap().is_none());
        activation.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(data_dir.join(".run/lock").is_file());
        assert_eq!(primary.socket_path, fixture.fallback_path(&data_dir));

        let other = fixture
            .acquire(&fixture.0.join("b".repeat(120)))
            .unwrap()
            .unwrap();
        assert_ne!(primary.socket_path, other.socket_path);
    }

    #[test]
    fn long_paths_reject_substituted_fallback_directories() {
        let fixture = Fixture::new();
        let data_dir = fixture.0.join("a".repeat(120));
        fs::create_dir(&data_dir).unwrap();
        let path = fixture.fallback_path(&data_dir);
        let directory = path.parent().unwrap();
        fs::remove_dir(directory).unwrap();
        symlink(&data_dir, directory).unwrap();

        assert!(fixture.acquire(&data_dir).is_err());
        assert!(!data_dir.join("f").exists());
    }

    #[test]
    fn long_paths_recover_stale_sockets_and_reject_non_socket_files() {
        let fixture = Fixture::new();
        let data_dir = fixture.0.join("a".repeat(120));
        fs::create_dir(&data_dir).unwrap();
        let path = fixture.fallback_path(&data_dir);
        drop(UnixDatagram::bind(&path).unwrap());

        let primary = fixture.acquire(&data_dir).unwrap().unwrap();
        assert_eq!(primary.socket_path, path);
        drop(primary);
        assert!(!path.exists());

        fs::write(&path, b"fixture").unwrap();
        assert!(fixture.acquire(&data_dir).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"fixture");
    }
}
