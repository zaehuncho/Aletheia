use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{
    DuplicateHandle, GetLastError, SetHandleInformation, ERROR_INSUFFICIENT_BUFFER, HANDLE,
    HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    FreeSid, GetTokenInformation, TokenIsAppContainer, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_PROCESS_TIME,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread,
    SetEvent, UpdateProcThreadAttribute, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

const WALL_LIMIT_MS: u32 = 30_000;
const CPU_LIMIT_100NS: i64 = 15 * 10_000_000;
const MEMORY_LIMIT: usize = 512 * 1024 * 1024;
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00b7u32 as i32;
static PROFILE_READY: Mutex<bool> = Mutex::new(false);

pub(crate) struct Event(OwnedHandle);

impl Event {
    pub(crate) fn new() -> io::Result<Self> {
        // An unnamed, non-inheritable manual-reset event starts unsignalled.
        let handle = unsafe { CreateEventW(null(), 1, 0, null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub(crate) fn signal(&self) -> io::Result<()> {
        // The broker owns the handle with EVENT_MODIFY_STATE access.
        unsafe { check(SetEvent(self.0.as_raw_handle())) }
    }

    pub(crate) fn is_signalled(&self) -> bool {
        event_signalled(self.0.as_raw_handle() as usize)
    }

    fn inherit(&self) -> io::Result<OwnedHandle> {
        // No rights to signal/reset the event are granted to the worker.
        const SYNCHRONIZE: u32 = 0x0010_0000;
        let mut duplicate = null_mut();
        unsafe {
            let process = GetCurrentProcess();
            check(DuplicateHandle(
                process,
                self.0.as_raw_handle(),
                process,
                &mut duplicate,
                SYNCHRONIZE,
                1,
                0,
            ))?;
            Ok(OwnedHandle::from_raw_handle(duplicate))
        }
    }
}

pub(super) fn event_signalled(handle: usize) -> bool {
    // A zero timeout only checks the state. An invalid inherited event fails
    // closed as cancellation. The owning process retains the handle lifetime.
    unsafe { WaitForSingleObject(handle as HANDLE, 0) != WAIT_TIMEOUT }
}

#[cfg(test)]
#[test]
fn the_worker_event_can_only_be_waited_on() {
    let broker = Event::new().unwrap();
    let child = broker.inherit().unwrap();
    assert!(!event_signalled(child.as_raw_handle() as usize));
    // The duplicated handle is open but lacks modify rights.
    assert_eq!(unsafe { SetEvent(child.as_raw_handle()) }, 0);
    broker.signal().unwrap();
    assert!(event_signalled(child.as_raw_handle() as usize));
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn pipe(child_reads: bool) -> io::Result<(OwnedHandle, File)> {
    let (mut read, mut write) = (null_mut(), null_mut());
    let security = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // CreatePipe returns two new handles on success. The child's end alone is
    // eligible for inheritance, and CreateProcess receives an explicit list.
    unsafe {
        check(CreatePipe(&mut read, &mut write, &security, 0))?;
        let (read, write) = (
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        );
        let (child, parent) = if child_reads {
            (read, write)
        } else {
            (write, read)
        };
        check(SetHandleInformation(
            parent.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            0,
        ))?;
        Ok((child, File::from(parent)))
    }
}

struct AppContainerSid(PSID);

impl AppContainerSid {
    fn acquire() -> io::Result<Self> {
        let name = wide(OsStr::new("Aletheia.StaticWorker"));
        let mut sid = null_mut();
        // Profile creation is a one-time process-wide operation. Concurrent
        // calls into Userenv can fail even when the profile already exists.
        let mut ready = PROFILE_READY
            .lock()
            .map_err(|_| io::Error::other("AppContainer profile lock failed"))?;
        // A profile has no capability grants and is scoped to this Windows user.
        let result = unsafe {
            let result = if *ready {
                HRESULT_ALREADY_EXISTS
            } else {
                CreateAppContainerProfile(
                    name.as_ptr(),
                    name.as_ptr(),
                    name.as_ptr(),
                    null(),
                    0,
                    &mut sid,
                )
            };
            match result {
                HRESULT_ALREADY_EXISTS => {
                    DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid)
                }
                result => result,
            }
        };
        if result < 0 || sid.is_null() {
            return Err(io::Error::other(format!(
                "AppContainer profile failed ({result:#010x})"
            )));
        }
        *ready = true;
        Ok(Self(sid))
    }
}

impl Drop for AppContainerSid {
    fn drop(&mut self) {
        // The profile APIs allocate the returned SID for the caller.
        unsafe { FreeSid(self.0) };
    }
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut length = 0;
        // The first call obtains the storage size without initializing a list.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 3, 0, &mut length);
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER || length == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut storage = vec![0; length.div_ceil(size_of::<usize>())];
            check(InitializeProcThreadAttributeList(
                storage.as_mut_ptr().cast(),
                3,
                0,
                &mut length,
            ))?;
            Ok(Self(storage))
        }
    }

    fn as_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    fn set<T: ?Sized>(&mut self, kind: u32, value: &T) -> io::Result<()> {
        // Windows borrows value until CreateProcess returns. All three
        // attribute values live across that call in launch().
        unsafe {
            check(UpdateProcThreadAttribute(
                self.as_ptr(),
                0,
                kind as usize,
                (value as *const T).cast_mut().cast(),
                size_of_val(value),
                null_mut(),
                null(),
            ))
        }
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // Frees attribute internals. Rust owns the surrounding storage.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

fn job() -> io::Result<OwnedHandle> {
    // The job is owned by the broker and never inherited by the worker.
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(handle);
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_TIME
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.BasicLimitInformation.ActiveProcessLimit = 1;
        limits.BasicLimitInformation.PerProcessUserTimeLimit = CPU_LIMIT_100NS;
        limits.ProcessMemoryLimit = MEMORY_LIMIT;
        check(SetInformationJobObject(
            handle.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        ))?;
        Ok(handle)
    }
}

fn launch(
    executable: &Path,
    job: &OwnedHandle,
    request: &OwnedHandle,
    response: &OwnedHandle,
    cancellation: Option<&OwnedHandle>,
) -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sid = AppContainerSid::acquire()?;
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let mut inherited = vec![request.as_raw_handle(), response.as_raw_handle()];
    if let Some(event) = cancellation {
        inherited.push(event.as_raw_handle());
    }
    let jobs = [job.as_raw_handle()];
    let mut attributes = Attributes::new()?;
    attributes.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities)?;
    // Windows borrows the array's actual elements through the call below.
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.as_slice())?;
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    let image = wide(executable.as_os_str());
    // argv[0] is deliberately fixed; lpApplicationName selects the exact binary.
    let command = match cancellation {
        Some(event) => format!(
            "aletheia-app --static-worker {}",
            event.as_raw_handle() as usize
        ),
        None => "aletheia-app --static-worker".to_owned(),
    };
    let mut command = wide(OsStr::new(&command));
    // Windows uses these values when redirecting the AppContainer profile. An
    // allowlist keeps the rest of the desktop's environment out of the worker.
    let mut environment = Vec::new();
    for name in ["LOCALAPPDATA", "SYSTEMROOT", "TEMP", "TMP", "USERPROFILE"] {
        if let Some(value) = std::env::var_os(name) {
            let mut entry = std::ffi::OsString::from(format!("{name}="));
            entry.push(value);
            environment.extend(wide(&entry));
        }
    }
    environment.push(0);
    let system_root = std::env::var_os("SYSTEMROOT")
        .ok_or_else(|| io::Error::other("Windows system root is missing"))?;
    let directory = wide(Path::new(&system_root).join("System32").as_os_str());

    // CreateProcess attaches the job and restricted token before executing any
    // child code. Only the command/response pipes and optional wait-only
    // cancellation event are inherited.
    unsafe {
        let mut startup: STARTUPINFOEXW = zeroed();
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = request.as_raw_handle();
        startup.StartupInfo.hStdOutput = response.as_raw_handle();
        startup.StartupInfo.hStdError = response.as_raw_handle();
        startup.lpAttributeList = attributes.as_ptr();
        let mut process: PROCESS_INFORMATION = zeroed();
        check(CreateProcessW(
            image.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_NO_WINDOW
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT,
            environment.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut process,
        ))
        .map_err(|error| io::Error::other(format!("could not start AppContainer: {error}")))?;
        Ok((
            OwnedHandle::from_raw_handle(process.hProcess),
            OwnedHandle::from_raw_handle(process.hThread),
        ))
    }
}

fn require_app_container_token(process: HANDLE) -> io::Result<()> {
    // Verify the token before passing a byte of the sample. The child makes the
    // same check when entered directly from the executable command line.
    unsafe {
        let mut token = null_mut();
        check(OpenProcessToken(process, TOKEN_QUERY, &mut token))?;
        let token = OwnedHandle::from_raw_handle(token);
        let mut enabled: u32 = 0;
        let mut length = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenIsAppContainer,
            (&mut enabled as *mut u32).cast(),
            size_of_val(&enabled) as u32,
            &mut length,
        ))?;
        if enabled == 0 {
            return Err(io::Error::other("static worker has no AppContainer token"));
        }
        Ok(())
    }
}

pub(super) fn require_app_container() -> io::Result<()> {
    // GetCurrentProcess returns a borrowed pseudo handle.
    require_app_container_token(unsafe { GetCurrentProcess() })
}

pub(super) fn exchange<T>(
    executable: &Path,
    cancellation: Option<&Event>,
    exchange: impl FnOnce(File, File) -> io::Result<T>,
) -> io::Result<T> {
    let (child_request, request) = pipe(true)?;
    let (child_response, response) = pipe(false)?;
    let job = job()?;
    let child_event = cancellation.map(Event::inherit).transpose()?;
    let (process, main_thread) = launch(
        executable,
        &job,
        &child_request,
        &child_response,
        child_event.as_ref(),
    )?;
    drop((child_request, child_response, child_event));
    require_app_container_token(process.as_raw_handle())?;
    let mut attached = 0;
    // Both handles are live and the broker will only send bytes to its own job.
    unsafe {
        check(IsProcessInJob(
            process.as_raw_handle(),
            job.as_raw_handle(),
            &mut attached,
        ))?
    };
    if attached == 0 {
        return Err(io::Error::other(
            "static worker is outside its resource job",
        ));
    }

    // Resume only after verifying the two restrictions on the suspended child.
    if unsafe { ResumeThread(main_thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    drop(main_thread);

    std::thread::scope(|scope| {
        let watchdog = std::thread::Builder::new().spawn_scoped(scope, || {
            // Time spent blocked on either pipe also counts toward the wall limit.
            unsafe {
                match WaitForSingleObject(process.as_raw_handle(), WALL_LIMIT_MS) {
                    WAIT_OBJECT_0 => Ok(()),
                    result => {
                        let error = if result == WAIT_TIMEOUT {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "static worker exceeded its wall-clock limit",
                            )
                        } else {
                            io::Error::last_os_error()
                        };
                        TerminateJobObject(job.as_raw_handle(), 1);
                        Err(error)
                    }
                }
            }
        })?;
        let result = exchange(request, response);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() != io::ErrorKind::Interrupted)
        {
            // Unblock a worker that is still writing an invalid/oversized reply.
            unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
        }
        watchdog
            .join()
            .map_err(|_| io::Error::other("static worker watchdog failed"))??;
        let mut code = 0;
        // The watchdog has observed the process signal; code is final.
        unsafe { check(GetExitCodeProcess(process.as_raw_handle(), &mut code))? };
        if code != 0 {
            let detail = result
                .err()
                .map(|error| format!(" ({error})"))
                .unwrap_or_default();
            return Err(io::Error::other(format!(
                "static worker exited with status {code:#010x}{detail}"
            )));
        }
        result
    })
}
