//! [INPUT]: Uses the native launcher's trusted engine path and validated primary workspace root.
//! [OUTPUT]: Owns the Windows engine PID, bootstrap and announcement pipes, shutdown event, and bounded process waits.
//! [POS]: Creates and contains the Windows engine process tree for the sidecar supervisor.
//! [PROTOCOL]: Update this header on change, then check AGENTS.md

#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

use std::fs::File;
use std::marker::PhantomData;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::{Component, Path};
use std::process::ExitStatus;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, DUPLICATE_SAME_ACCESS, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetSystemWindowsDirectoryW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, SetEvent, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, STARTF_USESTDHANDLES,
    STARTUPINFOEXW,
};

const CONTAINMENT_ERROR: &str = "Desktop engine process containment could not be configured";
const PIPE_ERROR: &str = "Desktop engine pipes could not be opened";
const WAIT_ERROR: &str = "Desktop engine process wait failed";
const JOB_POLL_INTERVAL: Duration = Duration::from_millis(20);

pub(crate) struct WindowsChild {
    // Drop the kill-on-close job before releasing the process and pipe handles.
    job: OwnedHandle,
    process: OwnedHandle,
    shutdown_event: OwnedHandle,
    pid: u32,
    stdin: Option<File>,
    stdout: Option<File>,
}

impl WindowsChild {
    /// The native launcher supplies the trusted executable and validated workspace selection.
    pub(crate) fn spawn(executable: &Path, data_root: &Path) -> Result<Self, String> {
        if !executable.is_absolute()
            || !executable
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case("drishtinet-engine.exe"))
        {
            return Err("Desktop engine launcher path is invalid".into());
        }
        if !data_root.is_absolute()
            || data_root.file_name().is_none()
            || data_root
                .components()
                .any(|part| part == Component::ParentDir)
        {
            return Err("Desktop engine data root is invalid".into());
        }

        let launcher_dir = executable
            .parent()
            .ok_or("Desktop engine launcher path is invalid")?;
        let application = path_units(executable)?;
        if application.contains(&u16::from(b'"')) {
            return Err("Desktop engine launcher path is invalid".into());
        }
        let mut command_line = Vec::new();
        command_line.push(u16::from(b'"'));
        command_line.extend_from_slice(&application);
        command_line.push(u16::from(b'"'));
        command_line.push(0);
        let mut application = application;
        application.push(0);
        let mut working_directory = path_units(launcher_dir)?;
        working_directory.push(0);
        let data_root = path_units(data_root)?;

        let job = create_job()?;
        // SAFETY: Null attributes and name create a noninheritable, unnamed event.
        let shutdown_event =
            unsafe { own_handle(CreateEventW(null(), 1, 0, null()), CONTAINMENT_ERROR)? };
        let (stdin_reader, stdin_writer) = create_pipe()?;
        let (stdout_reader, stdout_writer) = create_pipe()?;
        let child_stdin = inherit_handle(&stdin_reader, None)?;
        drop(stdin_reader);
        let child_stdout = inherit_handle(&stdout_writer, None)?;
        drop(stdout_writer);
        let child_stderr = open_null_stderr()?;
        let child_event = inherit_handle(&shutdown_event, Some(SYNCHRONIZE))?;
        let environment = environment_block(&data_root, child_event.as_raw_handle() as usize)?;

        let inherited = [
            child_stdin.as_raw_handle(),
            child_stdout.as_raw_handle(),
            child_stderr.as_raw_handle(),
            child_event.as_raw_handle(),
        ];
        let jobs = [job.as_raw_handle()];
        let mut attributes = ProcessAttributes::new(&inherited, &jobs)?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited[0];
        startup.StartupInfo.hStdOutput = inherited[1];
        startup.StartupInfo.hStdError = inherited[2];
        startup.lpAttributeList = attributes.as_ptr();
        let mut info = PROCESS_INFORMATION::default();

        // SAFETY: The UTF-16 buffers and attribute values outlive the call. The handle
        // list supplies all inherited handles and the job list binds the process at creation.
        let created = unsafe {
            CreateProcessW(
                application.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                environment.as_ptr().cast(),
                working_directory.as_ptr(),
                (&startup as *const STARTUPINFOEXW).cast(),
                &mut info,
            )
        };
        if created == 0 {
            return Err("Desktop engine could not be launched in its job".into());
        }

        // SAFETY: Successful creation returns two owned, noninheritable handles.
        let (process, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(info.hProcess),
                OwnedHandle::from_raw_handle(info.hThread),
            )
        };
        drop(thread);

        Ok(Self {
            job,
            process,
            shutdown_event,
            pid: info.dwProcessId,
            stdin: Some(File::from(stdin_writer)),
            stdout: Some(File::from(stdout_reader)),
        })
    }

    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    /// Drop the writer immediately after writing bootstrap so the engine sees EOF.
    pub(crate) fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    pub(crate) fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub(crate) fn try_wait(&self) -> Result<Option<ExitStatus>, String> {
        self.wait_timeout(Duration::ZERO)
    }

    pub(crate) fn signal_shutdown(&self) -> Result<(), String> {
        // SAFETY: The adapter owns the event with modify access.
        if unsafe { SetEvent(self.shutdown_event.as_raw_handle()) } == 0 {
            return Err("Desktop engine shutdown could not be signaled".into());
        }
        Ok(())
    }

    pub(crate) fn wait_timeout(&self, timeout: Duration) -> Result<Option<ExitStatus>, String> {
        let millis = timeout.as_nanos().div_ceil(1_000_000);
        let millis = millis.min(u128::from(INFINITE - 1)) as u32;
        let process = self.process.as_raw_handle();
        // SAFETY: The adapter retains the process handle throughout the finite wait.
        match unsafe { WaitForSingleObject(process, millis) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut exit_code = 0;
                // SAFETY: The signaled process is still owned and exit_code is writable.
                if unsafe { GetExitCodeProcess(process, &mut exit_code) } == 0 {
                    return Err(WAIT_ERROR.into());
                }
                Ok(Some(ExitStatus::from_raw(exit_code)))
            }
            _ => Err(WAIT_ERROR.into()),
        }
    }

    /// Terminates the job tree and returns the engine status once the job has no active members.
    pub(crate) fn terminate_and_wait(
        &self,
        timeout: Duration,
    ) -> Result<Option<ExitStatus>, String> {
        let started = Instant::now();
        let job = self.job.as_raw_handle();
        // SAFETY: The adapter owns the private job with terminate access.
        if unsafe { TerminateJobObject(job, 1) } == 0 {
            return Err("Desktop engine job could not be terminated".into());
        }
        loop {
            let mut accounting = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
            // SAFETY: The output buffer has the size and layout of the requested job information.
            let queried = unsafe {
                QueryInformationJobObject(
                    job,
                    JobObjectBasicAccountingInformation,
                    (&mut accounting as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    null_mut(),
                )
            };
            if queried == 0 {
                return Err(WAIT_ERROR.into());
            }
            let remaining = timeout.saturating_sub(started.elapsed());
            if accounting.ActiveProcesses == 0 {
                return self.wait_timeout(remaining);
            }
            if remaining.is_zero() {
                return Ok(None);
            }
            thread::sleep(remaining.min(JOB_POLL_INTERVAL));
        }
    }
}

fn create_job() -> Result<OwnedHandle, &'static str> {
    // SAFETY: Null attributes and name create a noninheritable, unnamed job.
    let job = unsafe { own_handle(CreateJobObjectW(null(), null()), CONTAINMENT_ERROR)? };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: The initialized limits match the information class and size.
    let configured = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if configured == 0 {
        return Err(CONTAINMENT_ERROR);
    }
    Ok(job)
}

fn create_pipe() -> Result<(OwnedHandle, OwnedHandle), &'static str> {
    let mut read = null_mut();
    let mut write = null_mut();
    // SAFETY: The two outputs are writable. Null attributes make both ends noninheritable.
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == 0 {
        return Err(PIPE_ERROR);
    }
    // SAFETY: Successful CreatePipe transfers ownership of both distinct handles.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        )
    })
}

fn inherit_handle(handle: &OwnedHandle, access: Option<u32>) -> Result<OwnedHandle, &'static str> {
    let mut inherited = null_mut();
    let (access, options) = access.map_or((0, DUPLICATE_SAME_ACCESS), |access| (access, 0));
    // SAFETY: The source is live and the duplicate is created in this process.
    unsafe {
        let current = GetCurrentProcess();
        if DuplicateHandle(
            current,
            handle.as_raw_handle(),
            current,
            &mut inherited,
            access,
            1,
            options,
        ) == 0
        {
            return Err(CONTAINMENT_ERROR);
        }
        Ok(OwnedHandle::from_raw_handle(inherited))
    }
}

fn open_null_stderr() -> Result<OwnedHandle, &'static str> {
    let device: Vec<u16> = "\\\\.\\NUL\0".encode_utf16().collect();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: The terminated device path and security attributes are valid for the call.
    unsafe {
        own_handle(
            CreateFileW(
                device.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attributes,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            ),
            PIPE_ERROR,
        )
    }
}

// The caller passes only an owned Win32 handle or the API's failure sentinel.
unsafe fn own_handle(raw: HANDLE, error: &'static str) -> Result<OwnedHandle, &'static str> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(error);
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

struct ProcessAttributes<'a> {
    storage: Vec<usize>,
    values: PhantomData<&'a [HANDLE]>,
}

impl<'a> ProcessAttributes<'a> {
    fn new(inherited: &'a [HANDLE], jobs: &'a [HANDLE]) -> Result<Self, &'static str> {
        let mut bytes = 0;
        // SAFETY: The sizing call takes a null list and writes the required byte count.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut bytes) };
        if bytes == 0 {
            return Err(CONTAINMENT_ERROR);
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        // SAFETY: The pointer-size-aligned allocation has at least the requested capacity.
        if unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 2, 0, &mut bytes)
        } == 0
        {
            return Err(CONTAINMENT_ERROR);
        }
        let mut list = Self {
            storage,
            values: PhantomData,
        };
        list.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited)?;
        list.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs)?;
        Ok(list)
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }

    fn set(&mut self, attribute: u32, handles: &'a [HANDLE]) -> Result<(), &'static str> {
        // SAFETY: Both attributes accept a HANDLE array that remains live until list destruction.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                attribute as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(handles),
                null_mut(),
                null(),
            )
        };
        if updated == 0 {
            return Err(CONTAINMENT_ERROR);
        }
        Ok(())
    }
}

impl Drop for ProcessAttributes<'_> {
    fn drop(&mut self) {
        // SAFETY: The attribute list was initialized and its allocation is still live.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

fn path_units(path: &Path) -> Result<Vec<u16>, &'static str> {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    if units.contains(&0) {
        return Err("Desktop engine launch path contains a null character");
    }
    Ok(units)
}

fn environment_block(data_root: &[u16], event: usize) -> Result<Vec<u16>, &'static str> {
    let windows = system_directory(GetSystemWindowsDirectoryW)?;
    let system = system_directory(GetSystemDirectoryW)?;
    let desktop_release: Vec<u16> = "desktop-release".encode_utf16().collect();
    let event: Vec<u16> = event.to_string().encode_utf16().collect();
    let mut environment = Vec::new();
    for (name, value) in [
        ("APP_ENV", desktop_release.as_slice()),
        ("DRISHTI_DESKTOP_DATA_ROOT", data_root),
        ("DRISHTI_SHUTDOWN_EVENT_HANDLE", event.as_slice()),
        ("PATH", system.as_slice()),
        ("SystemRoot", windows.as_slice()),
        ("WINDIR", windows.as_slice()),
    ] {
        environment.extend(name.encode_utf16());
        environment.push(u16::from(b'='));
        environment.extend_from_slice(value);
        environment.push(0);
    }
    environment.push(0);
    Ok(environment)
}

fn system_directory(
    get: unsafe extern "system" fn(*mut u16, u32) -> u32,
) -> Result<Vec<u16>, &'static str> {
    let mut buffer = vec![0; 260];
    loop {
        // SAFETY: Both directory APIs accept this writable UTF-16 buffer and its length.
        let length = unsafe { get(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        if length == 0 {
            return Err("Desktop engine system directories are unavailable");
        }
        if length < buffer.len() {
            buffer.truncate(length);
            return Ok(buffer);
        }
        buffer.resize(length + 1, 0);
    }
}
