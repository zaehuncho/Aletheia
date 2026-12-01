//! The Windows job object an oracle child runs in (suite plan T17 section
//! 4.6; corpus WP6). This is the only module of the crate's library with
//! `unsafe` code: four `kernel32` calls declared here by hand, because the
//! crate's dependency list (and so `Cargo.lock`) stays as it is.
//!
//! The job is created with kill-on-close, die-on-unhandled-exception, an
//! active-process limit, a per-process user-time limit, and a process
//! memory limit. The runner assigns the child before writing its spec, the
//! child refuses to run unless `IsProcessInJob` says it is in a job, and it
//! reports the limits it reads back from inside, which the runner checks
//! against these. Closing the job's handle (dropping [`Job`]) ends any
//! process still in it.
//!
//! Job objects cannot block sockets. "No network" for the oracle child is by
//! construction: the fixtures import only allowlisted C runtime symbols
//! (default refusal of anything else), the active-process limit of 1 stops
//! it starting helpers, the child's audit hook refuses socket creation,
//! subprocesses, and further library loads after setup, and its environment
//! is empty apart from `SystemRoot`.

/// Limits of the job object, checked against what the child reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobLimits {
    /// Bytes of committed memory the child may hold.
    pub process_memory: u64,
    /// Processes the job may hold at once (1: the child only).
    pub active_processes: u32,
    /// The child's user-mode CPU time limit, in 100 ns units.
    pub user_time_100ns: i64,
}

/// `JOB_OBJECT_LIMIT_PROCESS_TIME`.
pub const LIMIT_PROCESS_TIME: u32 = 0x0000_0002;
/// `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`.
pub const LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;
/// `JOB_OBJECT_LIMIT_PROCESS_MEMORY`.
pub const LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
/// `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`.
pub const LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub const LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
/// Every flag the oracle job sets.
pub const LIMIT_FLAGS: u32 = LIMIT_PROCESS_TIME
    | LIMIT_ACTIVE_PROCESS
    | LIMIT_PROCESS_MEMORY
    | LIMIT_DIE_ON_UNHANDLED_EXCEPTION
    | LIMIT_KILL_ON_JOB_CLOSE;

#[cfg(windows)]
pub(crate) use windows::Job;

#[cfg(not(windows))]
pub(crate) use other::Job;

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::process::Child;
    use std::ptr;

    use super::{JobLimits, LIMIT_FLAGS};

    type Handle = *mut c_void;

    /// `JOBOBJECT_BASIC_LIMIT_INFORMATION` (winnt.h), x64 layout.
    #[repr(C)]
    #[derive(Default)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    /// `IO_COUNTERS` (winnt.h).
    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        counters: [u64; 6],
    }

    /// `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` (winnt.h), x64 layout.
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimitInformation {
        basic: BasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(size_of::<ExtendedLimitInformation>() == 144);

    /// `JobObjectExtendedLimitInformation`.
    const EXTENDED_LIMIT_INFORMATION: i32 = 9;

    // SAFETY: each declaration matches the documented `kernel32` prototype
    // (Win32 job object API, `system` ABI on x64): `HANDLE` is the
    // pointer-sized `Handle`, `BOOL` and `JOBOBJECTINFOCLASS` are `i32`,
    // `DWORD` is `u32`, and each information buffer is an untyped pointer
    // whose length the caller passes. Each call site below has its own
    // SAFETY comment for the arguments it passes.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            class: i32,
            information: *const c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn QueryInformationJobObject(
            job: Handle,
            class: i32,
            information: *mut c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
    }

    /// An anonymous job object with the oracle limits.
    pub(crate) struct Job {
        handle: OwnedHandle,
    }

    impl Job {
        pub(crate) fn new(limits: &JobLimits) -> io::Result<Self> {
            // SAFETY: CreateJobObjectW takes two optional pointers; null for
            // both asks for an unnamed job with default security. It returns
            // a new handle or null, and has no other effect on this process.
            let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if raw.is_null() {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is the non-null handle CreateJobObjectW just
            // returned; nothing else owns it, so OwnedHandle may close it.
            let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
            let mut information = ExtendedLimitInformation::default();
            information.basic.limit_flags = LIMIT_FLAGS;
            information.basic.active_process_limit = limits.active_processes;
            information.basic.per_process_user_time_limit = limits.user_time_100ns;
            information.process_memory_limit =
                usize::try_from(limits.process_memory).unwrap_or(usize::MAX);
            // SAFETY: the handle is a live job handle owned above; the
            // information pointer and length describe one initialized
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION (layout asserted at 144
            // bytes) that outlives the call, which only reads it.
            let ok = unsafe {
                SetInformationJobObject(
                    handle.as_raw_handle(),
                    EXTENDED_LIMIT_INFORMATION,
                    ptr::from_ref(&information).cast(),
                    size_of::<ExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { handle })
        }

        /// Puts `child` into the job.
        pub(crate) fn assign(&self, child: &Child) -> io::Result<()> {
            // SAFETY: both handles are live for the call: the job handle is
            // owned by `self`, the process handle by `child`, which the
            // caller holds; the call only adds the process to the job.
            let ok = unsafe {
                AssignProcessToJobObject(self.handle.as_raw_handle(), child.as_raw_handle())
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// The peak committed memory of any process of the job, in bytes.
        pub(crate) fn peak_process_memory(&self) -> io::Result<u64> {
            let mut information = ExtendedLimitInformation::default();
            let mut returned = 0u32;
            // SAFETY: the job handle is live (owned by `self`); the output
            // pointer and length describe one writable
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION and `returned` is a
            // writable u32, both outliving the call.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle.as_raw_handle(),
                    EXTENDED_LIMIT_INFORMATION,
                    ptr::from_mut(&mut information).cast(),
                    size_of::<ExtendedLimitInformation>() as u32,
                    &mut returned,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(information.peak_process_memory_used as u64)
        }
    }
}

#[cfg(not(windows))]
mod other {
    use std::io;
    use std::process::Child;

    use super::JobLimits;

    /// Job objects exist only on Windows; the oracle runs only there.
    pub(crate) struct Job;

    impl Job {
        pub(crate) fn new(_limits: &JobLimits) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the native oracle needs Windows job objects",
            ))
        }

        pub(crate) fn assign(&self, _child: &Child) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }

        pub(crate) fn peak_process_memory(&self) -> io::Result<u64> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }
}
