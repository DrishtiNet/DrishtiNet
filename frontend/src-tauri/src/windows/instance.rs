//! [INPUT]: Uses the current process token and a callback that posts window activation.
//! [OUTPUT]: Owns Windows x64 startup admission and forwards duplicate launches to the primary window.
//! [POS]: Keeps activation in a local named pipe outside the engine and renderer IPC surfaces.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    slice,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle, ThreadId},
    time::{Duration, Instant},
};

use windows_sys::Win32::{
    Foundation::{
        GetLastError, LocalFree, SetLastError, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND,
        ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
        ERROR_PIPE_LISTENING, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
        WAIT_ABANDONED, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
        },
        GetTokenInformation, TokenSessionId, TokenUser, OWNER_SECURITY_INFORMATION, PSID,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING,
        PIPE_ACCESS_DUPLEX, READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        SYNCHRONIZE,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientSessionId,
            GetNamedPipeServerProcessId, SetNamedPipeHandleState, PIPE_NOWAIT,
            PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        },
        Threading::{
            CreateMutexExW, GetCurrentProcess, OpenProcessToken, ReleaseMutex, WaitForSingleObject,
            CREATE_MUTEX_INITIAL_OWNER, MUTEX_MODIFY_STATE,
        },
    },
    UI::WindowsAndMessaging::AllowSetForegroundWindow,
};

const APP_ID: &str = "dev.drishtinet.desktop.spike";
const ACTIVATE: &[u8; 8] = b"activate";
const ACCEPTED: &[u8; 2] = b"ok";
const FOCUS_TIMEOUT: Duration = Duration::from_secs(2);
const CLIENT_TIMEOUT: Duration = Duration::from_millis(250);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const JOIN_TIMEOUT_MS: u32 = 500;

pub(crate) struct PrimaryInstance {
    pipe: Option<OwnedHandle>,
    session: u32,
    stopping: Arc<AtomicBool>,
    listener: Option<JoinHandle<()>>,
    _mutex: InstanceMutex,
}

impl PrimaryInstance {
    pub(crate) fn acquire() -> io::Result<Option<Self>> {
        let (sid, session) = process_identity()?;
        let mutex_name = wide(&format!(r"Local\{APP_ID}.instance.{sid}"));
        // The pipe namespace spans sessions, while the Local mutex namespace is session-scoped.
        let pipe_name = wide(&format!(r"\\.\pipe\{APP_ID}.activate.{session}.{sid}"));
        let descriptor = security_descriptor(&sid)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };

        // SAFETY: The descriptor and terminated name remain valid through creation.
        let (handle, status) = unsafe {
            SetLastError(0);
            let handle = CreateMutexExW(
                &attributes,
                mutex_name.as_ptr(),
                CREATE_MUTEX_INITIAL_OWNER,
                READ_CONTROL | SYNCHRONIZE | MUTEX_MODIFY_STATE,
            );
            (handle, GetLastError())
        };
        // SAFETY: The value is an owned mutex handle or the API's null failure sentinel.
        let handle = unsafe { own_handle(handle, status)? };
        if status == ERROR_ALREADY_EXISTS {
            verify_owner(&handle, SE_KERNEL_OBJECT, &sid)?;
            // SAFETY: The handle has SYNCHRONIZE access and remains live for the zero-time wait.
            match unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } {
                WAIT_TIMEOUT => request_activation(&pipe_name, &sid)?,
                WAIT_OBJECT_0 | WAIT_ABANDONED => {
                    // SAFETY: Both wait results grant this thread ownership of the mutex.
                    unsafe { ReleaseMutex(handle.as_raw_handle()) };
                    return Err(io::Error::other(
                        "Existing instance mutex has no live owner",
                    ));
                }
                WAIT_FAILED => return Err(io::Error::last_os_error()),
                _ => return Err(io::Error::other("Unexpected instance mutex wait result")),
            }
            return Ok(None);
        }

        let mutex = InstanceMutex {
            handle,
            owner: thread::current().id(),
        };
        // SAFETY: The descriptor and terminated name outlive creation of the first pipe instance.
        let pipe = unsafe {
            let raw = CreateNamedPipeW(
                pipe_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE
                    | PIPE_READMODE_MESSAGE
                    | PIPE_NOWAIT
                    | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                ACCEPTED.len() as u32,
                ACTIVATE.len() as u32,
                0,
                &attributes,
            );
            own_handle(raw, GetLastError())?
        };
        Ok(Some(Self {
            pipe: Some(pipe),
            session,
            stopping: Arc::new(AtomicBool::new(false)),
            listener: None,
            _mutex: mutex,
        }))
    }

    /// The callback must queue activation on the UI thread and return promptly.
    pub(crate) fn listen(&mut self, activate: impl Fn() + Send + 'static) -> io::Result<()> {
        let pipe = self
            .pipe
            .take()
            .ok_or_else(|| io::Error::other("Instance activation listener already started"))?;
        let session = self.session;
        let stopping = Arc::clone(&self.stopping);
        self.listener = Some(
            thread::Builder::new()
                .name("drishti-window-activation".into())
                .spawn(move || listen_for_activation(&pipe, session, &stopping, activate))?,
        );
        Ok(())
    }
}

impl Drop for PrimaryInstance {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(listener) = self.listener.take() {
            // SAFETY: JoinHandle owns the thread handle throughout the finite wait.
            if unsafe { WaitForSingleObject(listener.as_raw_handle(), JOIN_TIMEOUT_MS) }
                == WAIT_OBJECT_0
            {
                let _ = listener.join();
            }
        }
    }
}

struct InstanceMutex {
    handle: OwnedHandle,
    owner: ThreadId,
}

impl Drop for InstanceMutex {
    fn drop(&mut self) {
        // ReleaseMutex is thread-affine. OwnedHandle closes the handle on every path.
        if self.owner == thread::current().id() {
            // SAFETY: The creating thread still owns the mutex.
            unsafe { ReleaseMutex(self.handle.as_raw_handle()) };
        }
    }
}

fn listen_for_activation(
    pipe: &OwnedHandle,
    session: u32,
    stopping: &AtomicBool,
    activate: impl Fn(),
) {
    let pipe = pipe.as_raw_handle();
    while !stopping.load(Ordering::Acquire) {
        // SAFETY: The pipe is live and uses synchronous, nonblocking wait mode.
        if unsafe { ConnectNamedPipe(pipe, null_mut()) } != 0 {
            continue;
        }
        match unsafe { GetLastError() } {
            ERROR_PIPE_CONNECTED => {
                let mut client_session = 0;
                // SAFETY: The output is writable and the handle is the connected server end.
                if unsafe { GetNamedPipeClientSessionId(pipe, &mut client_session) } != 0
                    && client_session == session
                {
                    let deadline = Instant::now() + CLIENT_TIMEOUT;
                    let received = read_frame::<{ ACTIVATE.len() }>(pipe, deadline, Some(stopping));
                    if received.is_ok_and(|frame| &frame == ACTIVATE)
                        && !stopping.load(Ordering::Acquire)
                    {
                        activate();
                        if write_frame(pipe, ACCEPTED, deadline, Some(stopping)).is_ok() {
                            // Disconnect discards unread data. Let the client consume the reply.
                            let _ = read_frame::<1>(pipe, deadline, Some(stopping));
                        }
                    }
                }
            }
            ERROR_NO_DATA => {}
            ERROR_PIPE_LISTENING => {
                thread::sleep(POLL_INTERVAL);
                continue;
            }
            _ => return,
        }
        // SAFETY: The server handle remains live until the listener returns.
        if unsafe { DisconnectNamedPipe(pipe) } == 0 {
            return;
        }
    }
}

fn request_activation(name: &[u16], sid: &str) -> io::Result<()> {
    let deadline = Instant::now() + FOCUS_TIMEOUT;
    let pipe = poll_until(deadline, None, || {
        // SAFETY: The path names the local pipe. Null attributes prevent inheritance.
        let raw = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        let status = unsafe { GetLastError() };
        if raw == INVALID_HANDLE_VALUE && matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY) {
            return Ok(None);
        }
        // SAFETY: The value is an owned pipe handle or the API's failure sentinel.
        unsafe { own_handle(raw, status) }.map(Some)
    })?;
    verify_owner(&pipe, SE_FILE_OBJECT, sid)?;
    let pipe = pipe.as_raw_handle();
    let mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    // SAFETY: The handle is owned and mode points to a valid pipe mode mask.
    if unsafe { SetNamedPipeHandleState(pipe, &mode, null(), null()) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut server_pid = 0;
    // SAFETY: The pipe remains live and the PID output is writable.
    if unsafe { GetNamedPipeServerProcessId(pipe, &mut server_pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if server_pid != 0 && server_pid != u32::MAX {
        // SAFETY: The PID identifies the verified pipe server. Windows enforces foreground policy.
        unsafe { AllowSetForegroundWindow(server_pid) };
    }
    write_frame(pipe, ACTIVATE, deadline, None)?;
    let response = read_frame::<{ ACCEPTED.len() }>(pipe, deadline, None)?;
    if &response != ACCEPTED {
        return Err(io::Error::other("Unexpected instance activation reply"));
    }
    Ok(())
}

fn read_frame<const N: usize>(
    pipe: HANDLE,
    deadline: Instant,
    stopping: Option<&AtomicBool>,
) -> io::Result<[u8; N]> {
    poll_until(deadline, stopping, || {
        let mut frame = [0; N];
        let mut bytes = 0;
        // SAFETY: The buffers are writable. A message read in PIPE_NOWAIT mode cannot pend.
        if unsafe { ReadFile(pipe, frame.as_mut_ptr(), N as u32, &mut bytes, null_mut()) } == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_DATA as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        if bytes as usize != N {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid activation frame size",
            ));
        }
        Ok(Some(frame))
    })
}

fn write_frame(
    pipe: HANDLE,
    frame: &[u8],
    deadline: Instant,
    stopping: Option<&AtomicBool>,
) -> io::Result<()> {
    poll_until(deadline, stopping, || {
        let mut bytes = 0;
        // SAFETY: The buffers are live. A message write in PIPE_NOWAIT mode cannot pend.
        if unsafe {
            WriteFile(
                pipe,
                frame.as_ptr(),
                frame.len() as u32,
                &mut bytes,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok((bytes as usize == frame.len()).then_some(()))
    })
}

fn poll_until<T>(
    deadline: Instant,
    stopping: Option<&AtomicBool>,
    mut operation: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<T> {
    loop {
        if stopping.is_some_and(|stop| stop.load(Ordering::Acquire)) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(result) = operation()? {
            return Ok(result);
        }
        thread::sleep(
            deadline
                .saturating_duration_since(Instant::now())
                .min(POLL_INTERVAL),
        );
    }
}

fn process_identity() -> io::Result<(String, u32)> {
    let mut token = null_mut();
    // SAFETY: The pseudo-handle identifies this process and the token output is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken succeeded and transferred ownership of the token handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let token = token.as_raw_handle();
    let mut bytes = 0;
    // SAFETY: A null buffer requests the required size of the TOKEN_USER and SID.
    if unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &mut bytes) } != 0
        || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
        || (bytes as usize) < size_of::<TOKEN_USER>()
    {
        return Err(io::Error::other("Instance process SID size is unavailable"));
    }
    let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
    // SAFETY: The pointer-aligned storage can hold the entire TOKEN_USER response.
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            storage.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The successful query initialized TOKEN_USER and its SID within storage.
    let sid = unsafe { sid_string((*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid)? };

    let mut session = 0u32;
    // SAFETY: TokenSessionId writes a DWORD and reports its size through bytes.
    if unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            (&mut session as *mut u32).cast(),
            size_of::<u32>() as u32,
            &mut bytes,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((sid, session))
}

fn security_descriptor(sid: &str) -> io::Result<LocalAllocation> {
    let sddl = wide(&format!("O:{sid}D:P(A;;GA;;;SY)(A;;GA;;;{sid})"));
    let mut descriptor = null_mut();
    // SAFETY: The SDDL buffer is terminated and the descriptor output is writable.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalAllocation(descriptor))
}

fn verify_owner(handle: &OwnedHandle, kind: SE_OBJECT_TYPE, expected: &str) -> io::Result<()> {
    let mut owner = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: The handle has READ_CONTROL and both requested outputs are writable.
    let status = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            kind,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = LocalAllocation(descriptor);
    // SAFETY: The owner SID points into the live security descriptor returned by GetSecurityInfo.
    if owner.is_null() || unsafe { sid_string(owner)? } != expected {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Unexpected instance object owner",
        ));
    }
    Ok(())
}

// The caller keeps the Win32 SID and its allocation live for the conversion.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut buffer = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut buffer) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _buffer = LocalAllocation(buffer.cast());
    // SAFETY: A successful conversion returns a terminated UTF-16 SID string.
    let length = (0..)
        .take_while(|&index| unsafe { *buffer.add(index) } != 0)
        .count();
    let sid = unsafe { slice::from_raw_parts(buffer, length) };
    String::from_utf16(sid).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: The Win32 security API transferred this LocalFree allocation.
        unsafe { LocalFree(self.0) };
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}

// The caller passes an owned, noninheritable handle or a Win32 failure sentinel.
unsafe fn own_handle(raw: HANDLE, status: u32) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}
