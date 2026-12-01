//! Debug-API sessions (T08-P5): [`DebugApi`], the Windows engine behind
//! [`Target`](crate::dynamic::target::Target).
//!
//! [`DebugApi::spawn`] starts a program from an argument vector (no shell)
//! with `DEBUG_ONLY_THIS_PROCESS`, suspended, assigns it to a job object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and only then lets it run, so the
//! debuggee dies with the session even if the session is leaked or the
//! debugger thread exits. The debug API binds a debuggee to the thread that
//! created it, so a session is not `Send` and every call stays on that thread.
//!
//! The event loop keeps the thread table, the module table and the
//! breakpoint arbiter in step with debug events, handles its own re-arm steps
//! without stopping, and passes every exception it does not own to the
//! debuggee (after the loader breakpoint, which is the `Initial` stop).
//! Every write into the target is logged ([`InstLog`]).
//!
//! Debug registers set before the main thread leaves the loader are lost
//! when the loader's final `NtContinue` restores that thread's initial
//! context, so a hardware breakpoint armed then also plants an engine-only
//! one-shot `int3` at the main entry point that applies them again
//! (`Arbiter::add_loader_rearm`). The engine itself tracks whether the main
//! thread is known to be in the loader (`LoaderPhase`): from the `Initial`
//! stop until the main thread reaches an `int3` at its entry, the engine's or
//! the caller's. A session that leaves the `Initial` stop with nothing at the
//! entry cannot tell. A hardware breakpoint armed later then plants nothing
//! there, since the `int3` might never be reached, and the session records a
//! diagnostic: if the main thread is still in the loader it loses that
//! breakpoint. Arm hardware breakpoints at the `Initial` stop to avoid that.
//! New threads get the registers at their `CREATE_THREAD` event; whether that
//! survives their own start-up on every Windows build is not yet measured
//! (T08-M3's `dyn_threads.c` checks it).
//!
//! Known limits: page traps, attach and detach come in T08-M3; `StepOut`
//! needs the unwinder (T08-M10); WOW64 debuggees are not supported. While one
//! thread steps off a software breakpoint the other threads are suspended,
//! so a single instruction that waits on another thread stalls until a
//! budget ends the wait.
//!
//! The PE header helpers ([`image_headers`], [`find_export`]) read through a
//! callback with every offset and count checked, because the target's memory
//! is as hostile as any file.

use crate::dynamic::target::{DynError, ModuleInfo};
use std::ffi::OsString;
use std::path::PathBuf;

#[cfg(all(windows, target_arch = "x86_64"))]
use crate::dynamic::win::breakpoints::InstLog;

/// Per-session module budget (T08 §4.3).
pub const MAX_MODULES: usize = 4096;
/// Longest command line `CreateProcessW` accepts, in UTF-16 units with the NUL.
pub const MAX_COMMAND_LINE: usize = 32_767;
/// Diagnostics kept per session; later ones are counted.
pub const MAX_DIAGNOSTICS: usize = 256;
/// Longest module path label read, in UTF-16 units.
pub const MAX_PATH_UNITS: usize = 1024;
/// Export names searched per module.
pub const MAX_EXPORT_NAMES: usize = 65_536;
/// Longest export name looked up.
pub const MAX_EXPORT_NAME: usize = 256;
const HEADER_BYTES: usize = 0x1000;
const EXPORT_DIRECTORY_BYTES: usize = 40;

/// What to start: a program and its arguments, quoted by [`command_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpawnSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub current_dir: Option<PathBuf>,
}

/// Which debug events stop a wait besides breakpoints, steps, exceptions and
/// exit. Off by default: the tables are kept either way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionOptions {
    pub stop_on_module_load: bool,
    pub stop_on_thread_events: bool,
}

/// Mapped modules, keyed by base. At most [`MAX_MODULES`]; more are counted.
#[derive(Debug, Default)]
pub struct ModuleTable {
    modules: Vec<ModuleInfo>,
    untracked: u64,
}

impl ModuleTable {
    /// Adds or replaces the module at `module.base`; false when full.
    pub fn insert(&mut self, module: ModuleInfo) -> bool {
        if let Some(existing) = self.modules.iter_mut().find(|m| m.base == module.base) {
            *existing = module;
            return true;
        }
        if self.modules.len() >= MAX_MODULES {
            self.untracked = self.untracked.saturating_add(1);
            return false;
        }
        self.modules.push(module);
        true
    }

    pub fn remove(&mut self, base: u64) -> Option<ModuleInfo> {
        let index = self.modules.iter().position(|m| m.base == base)?;
        Some(self.modules.remove(index))
    }

    pub fn main(&self) -> Option<&ModuleInfo> {
        self.modules.iter().find(|m| m.main)
    }

    pub fn containing(&self, va: u64) -> Option<&ModuleInfo> {
        self.modules.iter().find(|m| m.contains(va))
    }

    pub fn as_slice(&self) -> &[ModuleInfo] {
        &self.modules
    }

    pub fn untracked(&self) -> u64 {
        self.untracked
    }
}

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;

/// The NUL-terminated `CreateProcessW` command line for `program` and
/// `args`, quoted so the Microsoft C runtime's parser gives back exactly
/// `args`. The program is always quoted and may not contain a quote.
pub fn command_line(program: &[u16], args: &[&[u16]]) -> Result<Vec<u16>, DynError> {
    if program.is_empty() {
        return Err(DynError::InvalidSpawn("the program path is empty"));
    }
    if program.contains(&0) || program.contains(&QUOTE) {
        return Err(DynError::InvalidSpawn(
            "the program path contains a NUL or a quote",
        ));
    }
    if args.iter().any(|arg| arg.contains(&0)) {
        return Err(DynError::InvalidSpawn("an argument contains a NUL"));
    }
    let raw: usize = program.len() + args.iter().map(|arg| arg.len() + 1).sum::<usize>();
    if raw >= MAX_COMMAND_LINE {
        return Err(DynError::InvalidSpawn("the command line is too long"));
    }
    let mut line = Vec::with_capacity(raw + 3);
    line.push(QUOTE);
    line.extend_from_slice(program);
    line.push(QUOTE);
    for arg in args {
        line.push(u16::from(b' '));
        quote_arg(arg, &mut line);
    }
    if line.len() >= MAX_COMMAND_LINE {
        return Err(DynError::InvalidSpawn("the command line is too long"));
    }
    line.push(0);
    Ok(line)
}

fn quote_arg(arg: &[u16], out: &mut Vec<u16>) {
    let special = |unit: u16| matches!(unit, 0x20 | 0x09 | 0x0A | 0x0B | QUOTE);
    if !arg.is_empty() && !arg.iter().copied().any(special) {
        out.extend_from_slice(arg);
        return;
    }
    out.push(QUOTE);
    let mut backslashes = 0usize;
    for &unit in arg {
        if unit == BACKSLASH {
            backslashes += 1;
            continue;
        }
        let escapes = if unit == QUOTE {
            backslashes * 2 + 1
        } else {
            backslashes
        };
        out.extend(std::iter::repeat_n(BACKSLASH, escapes));
        out.push(unit);
        backslashes = 0;
    }
    out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    out.push(QUOTE);
}

/// A module path label from UTF-16: the `\\?\` prefix dropped and control
/// characters escaped.
pub fn label_from_wide(units: &[u16]) -> String {
    let text = String::from_utf16_lossy(units);
    let text = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text
    };
    let mut label = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_control() {
            label.push_str(&format!("\\u{{{:x}}}", u32::from(ch)));
        } else {
            label.push(ch);
        }
    }
    label
}

/// The fields of a mapped PE's headers the engine uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageHeaders {
    pub entry_rva: u32,
    pub size_of_image: u32,
    pub export_rva: u32,
    pub export_size: u32,
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

/// Reads `len` bytes at `va`; `None` unless all of them are readable.
fn read_exact(
    read: &mut dyn FnMut(u64, &mut [u8]) -> usize,
    va: u64,
    len: usize,
) -> Option<Vec<u8>> {
    let mut bytes = vec![0; len];
    (read(va, &mut bytes) == len).then_some(bytes)
}

/// Parses the DOS, NT and optional headers of the image mapped at `base`.
/// `read(va, buf)` returns how many bytes of `buf` it filled from `va`.
pub fn image_headers(
    read: &mut dyn FnMut(u64, &mut [u8]) -> usize,
    base: u64,
) -> Option<ImageHeaders> {
    let mut headers = vec![0; HEADER_BYTES];
    let count = read(base, &mut headers).min(HEADER_BYTES);
    let headers = &headers[..count];
    if headers.get(..2)? != b"MZ" {
        return None;
    }
    let nt = usize::try_from(u32_at(headers, 0x3C)?).ok()?;
    if headers.get(nt..nt.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let optional = nt.checked_add(24)?;
    let (rva_count_at, directories) = match u16_at(headers, optional)? {
        0x20B => (optional + 108, optional + 112),
        0x10B => (optional + 92, optional + 96),
        _ => return None,
    };
    let entry_rva = u32_at(headers, optional + 16)?;
    let size_of_image = u32_at(headers, optional + 56)?;
    let (export_rva, export_size) = if u32_at(headers, rva_count_at)? >= 1 {
        (
            u32_at(headers, directories)?,
            u32_at(headers, directories + 4)?,
        )
    } else {
        (0, 0)
    };
    Some(ImageHeaders {
        entry_rva,
        size_of_image,
        export_rva,
        export_size,
    })
}

/// The address of the export `name` of the image mapped at `base`, through
/// its name and ordinal tables. `None` when the export is missing, is a
/// forwarder, or any table is unreadable or out of bounds.
pub fn find_export(
    read: &mut dyn FnMut(u64, &mut [u8]) -> usize,
    base: u64,
    name: &str,
) -> Option<u64> {
    if name.is_empty() || name.len() > MAX_EXPORT_NAME || name.contains('\0') {
        return None;
    }
    let headers = image_headers(read, base)?;
    if headers.export_rva == 0 || (headers.export_size as usize) < EXPORT_DIRECTORY_BYTES {
        return None;
    }
    let at = |rva: u32| base.checked_add(u64::from(rva));
    let directory = read_exact(read, at(headers.export_rva)?, EXPORT_DIRECTORY_BYTES)?;
    let function_count = u32_at(&directory, 0x14)?;
    let name_count = usize::try_from(u32_at(&directory, 0x18)?).ok()?;
    let functions = u32_at(&directory, 0x1C)?;
    let names = u32_at(&directory, 0x20)?;
    let ordinals = u32_at(&directory, 0x24)?;
    if name_count > MAX_EXPORT_NAMES {
        return None;
    }
    let name_table = read_exact(read, at(names)?, name_count * 4)?;
    let ordinal_table = read_exact(read, at(ordinals)?, name_count * 2)?;
    let wanted = name.as_bytes();
    let mut candidate = vec![0; wanted.len() + 1];
    for index in 0..name_count {
        let name_rva = u32_at(&name_table, index * 4)?;
        let Some(name_va) = at(name_rva) else {
            continue;
        };
        if read(name_va, &mut candidate) != candidate.len()
            || &candidate[..wanted.len()] != wanted
            || candidate[wanted.len()] != 0
        {
            continue;
        }
        let ordinal = u32::from(u16_at(&ordinal_table, index * 2)?);
        if ordinal >= function_count {
            return None;
        }
        let slot = functions.checked_add(ordinal.checked_mul(4)?)?;
        let function = u32_at(&read_exact(read, at(slot)?, 4)?, 0)?;
        let export_end = headers.export_rva.checked_add(headers.export_size)?;
        if function == 0 || (headers.export_rva..export_end).contains(&function) {
            return None;
        }
        return at(function);
    }
    None
}

pub use imp::DebugApi;

#[cfg(all(windows, target_arch = "x86_64"))]
mod imp {
    use super::{
        InstLog, MAX_DIAGNOSTICS, MAX_PATH_UNITS, ModuleTable, SessionOptions, SpawnSpec,
        command_line, find_export, image_headers, label_from_wide,
    };
    use crate::cancellation::Cancellation;
    use crate::dynamic::target::{
        BpId, BreakpointHit, BreakpointSpec, Budget, BudgetKind, DynError, HardwareAccess,
        ModuleInfo, PageAccess, Region, RegisterFile, Resume, Stop, Target, ThreadEvent,
        ThreadInfo,
    };
    use crate::dynamic::win::breakpoints::{
        Arbiter, DR6_HIT_MASK, DR6_SINGLE_STEP, INT3, InstKind, InstRecord, LoaderPhase,
        LoaderRearm, Owner, Removed,
    };
    use crate::dynamic::win::step::{
        MAX_INSTRUCTION_BYTES, Rearm, SingleStepClass, StepTable, ThreadStep, classify_single_step,
        step_over_target,
    };
    use crate::dynamic::win::threads::ThreadTable;
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_SEM_TIMEOUT,
        EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
        NTSTATUS,
    };
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_DEBUG_REGISTERS_AMD64, CONTEXT_INTEGER_AMD64,
        CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent, DEBUG_EVENT,
        DebugActiveProcessStop, EXCEPTION_DEBUG_EVENT, EXCEPTION_DEBUG_INFO,
        EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, FlushInstructionCache, GetThreadContext,
        LOAD_DLL_DEBUG_EVENT, RIP_EVENT, ReadProcessMemory, SetThreadContext,
        UNLOAD_DLL_DEBUG_EVENT, WaitForDebugEvent, WriteProcessMemory,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx};
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessW, DEBUG_ONLY_THIS_PROCESS,
        PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, SuspendThread, TerminateProcess,
    };

    const PAGE: u64 = 0x1000;
    const POLL: Duration = Duration::from_millis(50);
    const TRAP_FLAG: u32 = 0x100;
    const RESUME_FLAG: u32 = 0x1_0000;
    const KILL_DRAIN: Duration = Duration::from_secs(5);
    const MAX_KILL_EVENTS: usize = 100_000;
    const USER_SPACE_END: u64 = 0x8000_0000_0000;
    const CONTROL: u32 = CONTEXT_CONTROL_AMD64;
    const CONTROL_AND_INTEGER: u32 = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
    const CONTROL_AND_DEBUG: u32 = CONTEXT_CONTROL_AMD64 | CONTEXT_DEBUG_REGISTERS_AMD64;
    const DEBUG_REGISTERS: u32 = CONTEXT_DEBUG_REGISTERS_AMD64;

    /// The x64 `CONTEXT` must be 16-byte aligned; windows-sys declares it
    /// with 8-byte alignment.
    #[repr(C, align(16))]
    struct AlignedContext(CONTEXT);

    const _: () =
        assert!(std::mem::align_of::<AlignedContext>() == 16 && size_of::<CONTEXT>() == 1232);

    impl AlignedContext {
        fn with_flags(flags: u32) -> Self {
            // SAFETY: CONTEXT is a plain C structure of integers and unions
            // of integers; all zero bytes is a valid value.
            let mut context: CONTEXT = unsafe { zeroed() };
            context.ContextFlags = flags;
            Self(context)
        }

        fn set_debug_registers(&mut self, address: [u64; 4], dr7: u64) {
            self.0.Dr0 = address[0];
            self.0.Dr1 = address[1];
            self.0.Dr2 = address[2];
            self.0.Dr3 = address[3];
            self.0.Dr6 = 0;
            self.0.Dr7 = dr7;
        }
    }

    fn last_error() -> u32 {
        // SAFETY: reads the calling thread's last-error value; no arguments.
        unsafe { GetLastError() }
    }

    fn os_error(call: &'static str) -> DynError {
        DynError::Os {
            call,
            code: last_error(),
        }
    }

    fn get_context(thread: HANDLE, flags: u32) -> Result<AlignedContext, DynError> {
        let mut context = AlignedContext::with_flags(flags);
        // SAFETY: `thread` is a thread handle from a debug event, which has
        // THREAD_GET_CONTEXT; `context` is an aligned CONTEXT owned here.
        if unsafe { GetThreadContext(thread, &mut context.0) } == 0 {
            return Err(os_error("GetThreadContext"));
        }
        Ok(context)
    }

    fn set_context(thread: HANDLE, context: &AlignedContext) -> Result<(), DynError> {
        // SAFETY: as in get_context, with THREAD_SET_CONTEXT; the system
        // reads only the parts `ContextFlags` names.
        if unsafe { SetThreadContext(thread, &context.0) } == 0 {
            return Err(os_error("SetThreadContext"));
        }
        Ok(())
    }

    /// Reads target memory without shadows; the length of the readable
    /// prefix, page by page when the whole range is not readable.
    fn read_raw(process: HANDLE, va: u64, out: &mut [u8]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let mut count = 0usize;
        // SAFETY: `out` is a writable buffer of `out.len()` bytes and
        // `count` a local; ReadProcessMemory writes at most that many.
        let whole = unsafe {
            ReadProcessMemory(
                process,
                va as *const c_void,
                out.as_mut_ptr().cast(),
                out.len(),
                &mut count,
            )
        };
        if whole != 0 {
            return count.min(out.len());
        }
        let mut done = 0usize;
        while done < out.len() {
            let Some(address) = va.checked_add(done as u64) else {
                break;
            };
            let in_page = (PAGE - address % PAGE) as usize;
            let want = in_page.min(out.len() - done);
            let mut got = 0usize;
            // SAFETY: `out[done..done + want]` is in bounds and writable.
            let ok = unsafe {
                ReadProcessMemory(
                    process,
                    address as *const c_void,
                    out[done..].as_mut_ptr().cast(),
                    want,
                    &mut got,
                )
            };
            if ok == 0 || got == 0 {
                break;
            }
            done += got.min(want);
            if got < want {
                break;
            }
        }
        done
    }

    /// Writes target memory and flushes the instruction cache over it.
    fn write_raw(process: HANDLE, va: u64, bytes: &[u8]) -> Result<usize, DynError> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        // SAFETY: `bytes` is readable for its length; `written` is a local.
        let ok = unsafe {
            WriteProcessMemory(
                process,
                va as *const c_void,
                bytes.as_ptr().cast(),
                bytes.len(),
                &mut written,
            )
        };
        let error = (ok == 0).then(|| os_error("WriteProcessMemory"));
        let written = written.min(bytes.len());
        if written > 0 {
            // SAFETY: flushes the target's cache for the range just written;
            // the call only reads its arguments.
            unsafe { FlushInstructionCache(process, va as *const c_void, written) };
        }
        match error {
            Some(error) if written == 0 => Err(error),
            _ => Ok(written),
        }
    }

    fn close(handle: HANDLE) {
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            // SAFETY: the caller owns `handle` and does not use it again.
            unsafe { CloseHandle(handle) };
        }
    }

    /// A label for the image file behind a debug event's `hFile`.
    fn file_label(file: HANDLE) -> Option<String> {
        if file.is_null() || file == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buffer = vec![0u16; MAX_PATH_UNITS];
        // SAFETY: `buffer` holds MAX_PATH_UNITS units and that size is
        // passed; `file` is the open image handle from the event.
        let count = unsafe {
            GetFinalPathNameByHandleW(file, buffer.as_mut_ptr(), MAX_PATH_UNITS as u32, 0)
        } as usize;
        (count != 0 && count < MAX_PATH_UNITS).then(|| label_from_wide(&buffer[..count]))
    }

    fn create_job() -> Result<HANDLE, DynError> {
        // SAFETY: no security attributes and no name; the returned handle is
        // owned by the caller.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            return Err(os_error("CreateJobObjectW"));
        }
        // SAFETY: the limit structure is plain data, zero-initialized, and
        // passed with its own size.
        let ok = unsafe {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let error = os_error("SetInformationJobObject");
            close(job);
            return Err(error);
        }
        Ok(job)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Running,
        Stopped,
        Exited,
        Lost,
    }

    /// Where the stopped thread stands, for the step off it on resume.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum At {
        Software { va: u64 },
        HardwareExecute { slot: u8 },
        Other,
    }

    /// The debug event awaiting `ContinueDebugEvent`.
    #[derive(Debug, Clone, Copy)]
    struct Current {
        tid: u32,
        status: NTSTATUS,
        at: At,
    }

    enum Outcome {
        Stop(Stop),
        Internal,
        Exited(u32),
        Lost(String),
    }

    /// A debug-API session over one spawned process.
    pub struct DebugApi {
        process: HANDLE,
        initial_thread: HANDLE,
        job: HANDLE,
        pid: u32,
        state: State,
        lost_reason: String,
        current: Option<Current>,
        resumed: bool,
        loader_break_seen: bool,
        /// The thread of `CREATE_PROCESS_DEBUG_EVENT`.
        main_tid: Option<u32>,
        /// The main image's entry point, read at the `Initial` stop.
        entry: Option<u64>,
        /// Whether the main thread is known to be in the loader.
        loader: LoaderPhase,
        /// The `LoaderPhase::Unknown` diagnostic was recorded.
        loader_unknown_noted: bool,
        seq: u64,
        exit_code: Option<u32>,
        options: SessionOptions,
        threads: ThreadTable<HANDLE>,
        modules: ModuleTable,
        arbiter: Arbiter,
        steps: StepTable,
        inst: InstLog,
        diagnostics: Vec<String>,
        diagnostics_dropped: u64,
    }

    impl DebugApi {
        /// Starts `spec` under the debugger. The first wait reports module
        /// and thread events (when asked for) and then `Stop::Initial`.
        pub fn spawn(spec: &SpawnSpec, options: SessionOptions) -> Result<Self, DynError> {
            let program: Vec<u16> = spec.program.as_os_str().encode_wide().collect();
            let args: Vec<Vec<u16>> = spec
                .args
                .iter()
                .map(|arg| arg.encode_wide().collect())
                .collect();
            let arg_slices: Vec<&[u16]> = args.iter().map(Vec::as_slice).collect();
            let mut line = command_line(&program, &arg_slices)?;
            let mut application = program;
            application.push(0);
            let directory = match &spec.current_dir {
                Some(directory) => {
                    let mut wide: Vec<u16> = directory.as_os_str().encode_wide().collect();
                    if wide.contains(&0) {
                        return Err(DynError::InvalidSpawn(
                            "the working directory contains a NUL",
                        ));
                    }
                    wide.push(0);
                    Some(wide)
                }
                None => None,
            };
            let job = create_job()?;
            // SAFETY: plain C structures, zero-initialized; `cb` is set.
            let mut startup: STARTUPINFOW = unsafe { zeroed() };
            startup.cb = size_of::<STARTUPINFOW>() as u32;
            // SAFETY: as above; CreateProcessW fills it.
            let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
            // SAFETY: the application name, the mutable command line and the
            // directory are NUL-terminated buffers that outlive the call; no
            // handles are inherited; the two returned handles are owned by
            // the session below.
            let created = unsafe {
                CreateProcessW(
                    application.as_ptr(),
                    line.as_mut_ptr(),
                    null(),
                    null(),
                    0,
                    DEBUG_ONLY_THIS_PROCESS | CREATE_SUSPENDED | CREATE_NO_WINDOW,
                    null(),
                    directory.as_ref().map_or(null(), |wide| wide.as_ptr()),
                    &startup,
                    &mut info,
                )
            };
            if created == 0 {
                let error = os_error("CreateProcessW");
                close(job);
                return Err(error);
            }
            let mut session = Self {
                process: info.hProcess,
                initial_thread: info.hThread,
                job,
                pid: info.dwProcessId,
                state: State::Running,
                lost_reason: String::new(),
                current: None,
                resumed: false,
                loader_break_seen: false,
                main_tid: None,
                entry: None,
                loader: LoaderPhase::Loading,
                loader_unknown_noted: false,
                seq: 0,
                exit_code: None,
                options,
                threads: ThreadTable::new(),
                modules: ModuleTable::default(),
                arbiter: Arbiter::new(),
                steps: StepTable::new(),
                inst: InstLog::default(),
                diagnostics: Vec::new(),
                diagnostics_dropped: 0,
            };
            // On failure below, dropping the session terminates the process.
            // SAFETY: both handles are live and owned by the session.
            if unsafe { AssignProcessToJobObject(session.job, session.process) } == 0 {
                return Err(os_error("AssignProcessToJobObject"));
            }
            // SAFETY: the initial thread handle from CreateProcessW.
            if unsafe { ResumeThread(session.initial_thread) } == u32::MAX {
                return Err(os_error("ResumeThread"));
            }
            session.resumed = true;
            Ok(session)
        }

        pub fn pid(&self) -> u32 {
            self.pid
        }

        /// The exit code once the process has exited (or was killed).
        pub fn exit_code(&self) -> Option<u32> {
            self.exit_code
        }

        /// The debug event sequence number of the last event.
        pub fn seq(&self) -> u64 {
            self.seq
        }

        pub fn main_module(&self) -> Option<&ModuleInfo> {
            self.modules.main()
        }

        pub fn instrumentation(&self) -> &InstLog {
            &self.inst
        }

        pub fn diagnostics(&self) -> &[String] {
            &self.diagnostics
        }

        pub fn diagnostics_dropped(&self) -> u64 {
            self.diagnostics_dropped
        }

        /// The main image's entry point from its mapped headers.
        pub fn main_entry(&mut self) -> Result<Option<u64>, DynError> {
            self.require_alive()?;
            let Some(base) = self.modules.main().map(|module| module.base) else {
                return Ok(None);
            };
            let headers = image_headers(&mut self.reader(), base);
            Ok(headers
                .filter(|headers| headers.entry_rva != 0)
                .and_then(|headers| base.checked_add(u64::from(headers.entry_rva))))
        }

        /// The address of export `name` of the module mapped at `base`, read
        /// from target memory (see [`find_export`]).
        pub fn export_address(&mut self, base: u64, name: &str) -> Result<Option<u64>, DynError> {
            self.require_alive()?;
            Ok(find_export(&mut self.reader(), base, name))
        }

        /// Terminates the process with `code` and drains its debug events
        /// until it has exited. Returns the exit code.
        pub fn kill(&mut self, code: u32) -> Result<u32, DynError> {
            match self.state {
                State::Exited => return Ok(self.exit_code.unwrap_or(code)),
                State::Running | State::Stopped | State::Lost => {}
            }
            // SAFETY: the process handle is owned by the session and live.
            unsafe { TerminateProcess(self.process, code) };
            if !self.resumed {
                // SAFETY: this thread created the debuggee; detaching a
                // terminated process releases its debug object.
                unsafe { DebugActiveProcessStop(self.pid) };
                self.state = State::Exited;
                self.exit_code = Some(code);
                return Ok(code);
            }
            if let Some(current) = self.current.take() {
                // SAFETY: continues the event this session holds.
                unsafe { ContinueDebugEvent(self.pid, current.tid, DBG_CONTINUE) };
            }
            let started = Instant::now();
            for _ in 0..MAX_KILL_EVENTS {
                if started.elapsed() >= KILL_DRAIN {
                    break;
                }
                // SAFETY: a zeroed DEBUG_EVENT is a valid output buffer.
                let mut event: DEBUG_EVENT = unsafe { zeroed() };
                // SAFETY: `event` is a writable DEBUG_EVENT.
                if unsafe { WaitForDebugEvent(&mut event, 100) } == 0 {
                    if last_error() == ERROR_SEM_TIMEOUT {
                        continue;
                    }
                    break;
                }
                close_event_file(&event);
                // SAFETY: continues the event just received.
                unsafe { ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE) };
                if event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT {
                    // SAFETY: the event code says `u` holds ExitProcess.
                    let exit = unsafe { event.u.ExitProcess.dwExitCode };
                    self.state = State::Exited;
                    self.exit_code = Some(exit);
                    return Ok(exit);
                }
            }
            self.lose("no exit event after TerminateProcess".to_string());
            Err(DynError::Lost(self.lost_reason.clone()))
        }

        /// Target memory without shadow bytes, for tests of the arbiter.
        #[cfg(test)]
        fn read_unshadowed(&mut self, va: u64, out: &mut [u8]) -> usize {
            read_raw(self.process, va, out)
        }

        fn reader(&self) -> impl FnMut(u64, &mut [u8]) -> usize + '_ {
            let process = self.process;
            let arbiter = &self.arbiter;
            move |va, buf| {
                let count = read_raw(process, va, buf);
                arbiter.shadow_read(va, &mut buf[..count]);
                count
            }
        }

        fn require_alive(&self) -> Result<(), DynError> {
            match self.state {
                State::Running | State::Stopped => Ok(()),
                State::Exited => Err(DynError::Exited),
                State::Lost => Err(DynError::Lost(self.lost_reason.clone())),
            }
        }

        fn require_stopped(&self) -> Result<(), DynError> {
            self.require_alive()?;
            if self.state == State::Stopped && self.current.is_some() {
                Ok(())
            } else {
                Err(DynError::NotStopped)
            }
        }

        fn lose(&mut self, reason: String) {
            self.state = State::Lost;
            self.lost_reason = reason;
        }

        fn diagnose(&mut self, message: String) {
            if self.diagnostics.len() < MAX_DIAGNOSTICS {
                self.diagnostics.push(message);
            } else {
                self.diagnostics_dropped = self.diagnostics_dropped.saturating_add(1);
            }
        }

        fn thread(&self, tid: u32) -> Result<HANDLE, DynError> {
            self.threads.handle(tid).ok_or(DynError::UnknownThread(tid))
        }

        fn log(&mut self, va: u64, len: usize, kind: InstKind) {
            self.inst.push(InstRecord {
                seq: self.seq,
                va,
                len,
                kind,
            });
        }

        fn write_code(&mut self, va: u64, bytes: &[u8], kind: InstKind) -> Result<(), DynError> {
            let written = write_raw(self.process, va, bytes)?;
            self.log(va, written, kind);
            if written == bytes.len() {
                Ok(())
            } else {
                Err(DynError::Os {
                    call: "WriteProcessMemory",
                    code: last_error(),
                })
            }
        }

        fn plant(&mut self, va: u64, owner: Owner) -> Result<BpId, DynError> {
            if self
                .arbiter
                .software_at(va)
                .is_some_and(|bp| bp.owner == Owner::Internal)
            {
                // The engine's int3 is already there; hand it over.
                return self.arbiter.add_software(va, 0, owner);
            }
            let mut original = [0u8; 1];
            if read_raw(self.process, va, &mut original) != 1 {
                return Err(DynError::InvalidBreakpoint("the address is not readable"));
            }
            let id = self.arbiter.add_software(va, original[0], owner)?;
            if let Err(error) = self.write_code(va, &[INT3], InstKind::Int3Planted) {
                let _ = self.arbiter.remove(id);
                return Err(error);
            }
            Ok(id)
        }

        fn unplant(&mut self, id: BpId) -> Result<(), DynError> {
            match self.arbiter.remove(id)? {
                Removed::Software(bp) => {
                    if self.entry == Some(bp.va) {
                        self.loader = self.loader.entry_unarmed();
                    }
                    self.write_code(bp.va, &[bp.shadow], InstKind::Int3Removed)
                }
                Removed::Hardware { .. } => self.apply_debug_registers_everywhere(),
                Removed::Demoted => Ok(()),
            }
        }

        /// Removes the `RunTo` and `StepOver` breakpoints at a reported stop.
        fn end_temporaries(&mut self) {
            for id in self.arbiter.temporaries() {
                if let Err(error) = self.unplant(id) {
                    self.diagnose(format!("removing temporary breakpoint {id:?}: {error}"));
                }
            }
        }

        fn replant(&mut self, va: u64) {
            if self.arbiter.software_at(va).is_some()
                && let Err(error) = self.write_code(va, &[INT3], InstKind::Int3Replanted)
            {
                self.diagnose(format!("re-arming the breakpoint at {va:#x}: {error}"));
            }
        }

        /// Makes sure hardware breakpoints armed during loader initialization
        /// reach the main thread once it leaves the loader (see
        /// [`Arbiter::add_loader_rearm`]). It plants only while the main thread
        /// is known to be in the loader, so the `int3` is always reached.
        fn ensure_loader_rearm(&mut self) {
            if self.loader == LoaderPhase::Unknown && !self.loader_unknown_noted {
                self.loader_unknown_noted = true;
                self.diagnose(
                    "a hardware breakpoint was armed after the Initial stop with nothing at \
                     the main entry: if the main thread is still in the loader, the loader's \
                     NtContinue clears it on that thread"
                        .to_string(),
                );
            }
            if !self.loader.needs_rearm() || self.arbiter.loader_rearm().is_some() {
                return;
            }
            let Some(entry) = self.entry else {
                self.diagnose(
                    "no main entry point: hardware breakpoints set before it may not reach \
                     the main thread"
                        .to_string(),
                );
                return;
            };
            let mut original = [0u8; 1];
            if read_raw(self.process, entry, &mut original) != 1 {
                self.diagnose(format!("the main entry point {entry:#x} is not readable"));
                return;
            }
            match self.arbiter.add_loader_rearm(entry, original[0]) {
                Ok(true) => {
                    if let Err(error) = self.write_code(entry, &[INT3], InstKind::Int3Planted) {
                        self.arbiter.finish_loader_rearm(entry);
                        self.diagnose(format!("planting the loader re-arm at {entry:#x}: {error}"));
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    self.diagnose(format!("planting the loader re-arm at {entry:#x}: {error}"))
                }
            }
        }

        fn reapply_debug_registers(&mut self, tid: u32) {
            if !self.arbiter.has_hardware() {
                return;
            }
            let Some(thread) = self.threads.handle(tid) else {
                return;
            };
            if let Err(error) = self.apply_debug_registers(tid, thread) {
                self.diagnose(format!(
                    "re-applying debug registers to thread {tid}: {error}"
                ));
            }
        }

        fn apply_debug_registers(&mut self, tid: u32, thread: HANDLE) -> Result<(), DynError> {
            let registers = self
                .arbiter
                .debug_registers(self.steps.suppressed_slots(tid));
            let mut context = AlignedContext::with_flags(DEBUG_REGISTERS);
            context.set_debug_registers(registers.address, registers.dr7);
            set_context(thread, &context)?;
            self.log(
                0,
                0,
                InstKind::DebugRegisters {
                    tid,
                    dr7: registers.dr7,
                },
            );
            Ok(())
        }

        fn apply_debug_registers_everywhere(&mut self) -> Result<(), DynError> {
            for (tid, thread) in self.threads.live() {
                self.apply_debug_registers(tid, thread)?;
            }
            Ok(())
        }

        /// Sets the trap flag for the thread's pending step, once.
        fn ensure_trap(&mut self, tid: u32) -> Result<(), DynError> {
            if self.steps.get(tid).is_some_and(|step| step.trap_set) {
                return Ok(());
            }
            let thread = self.thread(tid)?;
            let mut context = get_context(thread, CONTROL)?;
            context.0.EFlags |= TRAP_FLAG;
            set_context(thread, &context)?;
            self.steps.entry(tid).trap_set = true;
            Ok(())
        }

        fn suspend_others(&mut self, tid: u32) -> Vec<u32> {
            let mut suspended = Vec::new();
            for (other, thread) in self.threads.live() {
                if other == tid {
                    continue;
                }
                // SAFETY: a live thread handle from a debug event, which has
                // THREAD_SUSPEND_RESUME.
                if unsafe { SuspendThread(thread) } == u32::MAX {
                    let error = last_error();
                    self.diagnose(format!("SuspendThread({other}) failed: {error}"));
                } else {
                    suspended.push(other);
                }
            }
            suspended
        }

        /// Puts back what a finished or abandoned step lifted, and resumes the
        /// threads suspended for it. Debug registers are the caller's.
        fn complete_rearm(&mut self, tid: u32, step: ThreadStep) {
            if let Some(Rearm::Software { va }) = step.rearm {
                self.replant(va);
            }
            for other in self.steps.release_suspended(tid) {
                if let Some(thread) = self.threads.handle(other) {
                    // SAFETY: as in suspend_others; balances its suspension.
                    unsafe { ResumeThread(thread) };
                }
            }
        }

        /// Ends a thread's pending step early (its thread raised another
        /// event): re-arms, clears the trap flag and restores its debug
        /// registers.
        fn abort_pending(&mut self, tid: u32) {
            let Some(step) = self.steps.take(tid) else {
                return;
            };
            self.complete_rearm(tid, step);
            let Some(thread) = self.threads.handle(tid) else {
                return;
            };
            if step.trap_set {
                let cleared = get_context(thread, CONTROL).and_then(|mut context| {
                    context.0.EFlags &= !TRAP_FLAG;
                    set_context(thread, &context)
                });
                if let Err(error) = cleared {
                    self.diagnose(format!("clearing the trap flag of thread {tid}: {error}"));
                }
            }
            if matches!(step.rearm, Some(Rearm::Hardware { .. }))
                && let Err(error) = self.apply_debug_registers(tid, thread)
            {
                self.diagnose(format!(
                    "restoring debug registers of thread {tid}: {error}"
                ));
            }
        }

        fn add_thread(&mut self, tid: u32, thread: HANDLE, start_va: u64, teb: u64) {
            let info = ThreadInfo {
                tid,
                start_va,
                teb,
                created_seq: self.seq,
                exited_seq: None,
                exit_code: None,
            };
            if !self.threads.insert(info, thread) {
                self.diagnose(format!(
                    "thread {tid} is untracked: the thread table is full"
                ));
            } else if self.arbiter.has_hardware()
                && let Err(error) = self.apply_debug_registers(tid, thread)
            {
                self.diagnose(format!("debug registers for new thread {tid}: {error}"));
            }
        }

        fn add_module(&mut self, base: u64, path: Option<String>, main: bool) {
            let size = image_headers(&mut self.reader(), base)
                .map_or(0, |headers| u64::from(headers.size_of_image));
            let module = ModuleInfo {
                base,
                size,
                path,
                main,
                loaded_seq: self.seq,
            };
            if !self.modules.insert(module) {
                self.diagnose(format!(
                    "module at {base:#x} is untracked: the module table is full"
                ));
            }
        }

        fn set_current(&mut self, tid: u32, status: NTSTATUS, at: At) {
            self.current = Some(Current { tid, status, at });
        }

        fn step_stop(&mut self, tid: u32, va: u64, budget: &mut Budget) -> Outcome {
            if budget.charge_step() {
                Outcome::Stop(Stop::Budget {
                    kind: BudgetKind::Steps,
                })
            } else {
                Outcome::Stop(Stop::Step { tid, va })
            }
        }

        fn foreign(&mut self, tid: u32, code: u32, va: u64, first_chance: bool) -> Outcome {
            self.set_current(tid, DBG_EXCEPTION_NOT_HANDLED, At::Other);
            self.end_temporaries();
            Outcome::Stop(Stop::Exception {
                tid,
                code,
                va,
                first_chance,
            })
        }

        fn dispatch(&mut self, event: &DEBUG_EVENT, budget: &mut Budget) -> Outcome {
            let tid = event.dwThreadId;
            self.set_current(tid, DBG_CONTINUE, At::Other);
            match event.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds CreateProcessInfo.
                    let info = unsafe { event.u.CreateProcessInfo };
                    let start = info.lpStartAddress.map_or(0, |start| start as usize as u64);
                    self.main_tid.get_or_insert(tid);
                    self.add_thread(tid, info.hThread, start, info.lpThreadLocalBase as u64);
                    let base = info.lpBaseOfImage as u64;
                    let path = file_label(info.hFile);
                    close(info.hFile);
                    self.add_module(base, path, true);
                    if self.options.stop_on_module_load {
                        Outcome::Stop(Stop::ModuleLoad { tid, base })
                    } else {
                        Outcome::Internal
                    }
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds CreateThread.
                    let info = unsafe { event.u.CreateThread };
                    let start = info.lpStartAddress.map_or(0, |start| start as usize as u64);
                    self.add_thread(tid, info.hThread, start, info.lpThreadLocalBase as u64);
                    if self.options.stop_on_thread_events {
                        Outcome::Stop(Stop::ThreadEvent {
                            tid,
                            event: ThreadEvent::Created,
                        })
                    } else {
                        Outcome::Internal
                    }
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds ExitThread.
                    let code = unsafe { event.u.ExitThread.dwExitCode };
                    if let Some(step) = self.steps.take(tid) {
                        self.complete_rearm(tid, step);
                    }
                    self.threads.exit(tid, self.seq, code);
                    if self.options.stop_on_thread_events {
                        Outcome::Stop(Stop::ThreadEvent {
                            tid,
                            event: ThreadEvent::Exited { code },
                        })
                    } else {
                        Outcome::Internal
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds LoadDll.
                    let info = unsafe { event.u.LoadDll };
                    let base = info.lpBaseOfDll as u64;
                    let path = file_label(info.hFile);
                    close(info.hFile);
                    self.add_module(base, path, false);
                    if self.options.stop_on_module_load {
                        Outcome::Stop(Stop::ModuleLoad { tid, base })
                    } else {
                        Outcome::Internal
                    }
                }
                UNLOAD_DLL_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds UnloadDll.
                    let base = unsafe { event.u.UnloadDll.lpBaseOfDll } as u64;
                    self.modules.remove(base);
                    Outcome::Internal
                }
                EXCEPTION_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds Exception.
                    let info = unsafe { event.u.Exception };
                    self.on_exception(tid, &info, budget)
                }
                RIP_EVENT => {
                    // SAFETY: the event code says `u` holds RipInfo.
                    let error = unsafe { event.u.RipInfo.dwError };
                    let reason = format!("RIP_EVENT with Windows error {error}");
                    self.lose(reason.clone());
                    Outcome::Lost(reason)
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    // SAFETY: the event code says `u` holds ExitProcess.
                    let code = unsafe { event.u.ExitProcess.dwExitCode };
                    self.current = None;
                    // SAFETY: continues the final event; the system then
                    // closes its process and thread handles.
                    unsafe { ContinueDebugEvent(self.pid, tid, DBG_CONTINUE) };
                    self.state = State::Exited;
                    self.exit_code = Some(code);
                    Outcome::Exited(code)
                }
                // OUTPUT_DEBUG_STRING_EVENT and anything newer.
                _ => Outcome::Internal,
            }
        }

        fn on_exception(
            &mut self,
            tid: u32,
            info: &EXCEPTION_DEBUG_INFO,
            budget: &mut Budget,
        ) -> Outcome {
            let record = &info.ExceptionRecord;
            let code = record.ExceptionCode;
            let va = record.ExceptionAddress as u64;
            let first_chance = info.dwFirstChance != 0;
            if code == EXCEPTION_BREAKPOINT {
                return self.on_breakpoint(tid, va, first_chance, budget);
            }
            if code == EXCEPTION_SINGLE_STEP {
                return self.on_single_step(tid, va, first_chance, budget);
            }
            self.abort_pending(tid);
            self.foreign(tid, code as u32, va, first_chance)
        }

        /// Points the thread back at the `int3` it executed, and settles its
        /// pending step's trap flag and debug registers in the same write.
        fn rewind(
            &mut self,
            tid: u32,
            va: u64,
            pending: Option<&ThreadStep>,
        ) -> Result<(), DynError> {
            let thread = self.thread(tid)?;
            let hardware_rearm =
                pending.is_some_and(|step| matches!(step.rearm, Some(Rearm::Hardware { .. })));
            let flags = if hardware_rearm {
                CONTROL_AND_DEBUG
            } else {
                CONTROL
            };
            let mut context = get_context(thread, flags)?;
            context.0.Rip = va;
            if pending.is_some_and(|step| step.trap_set) {
                context.0.EFlags &= !TRAP_FLAG;
            }
            if hardware_rearm {
                let registers = self
                    .arbiter
                    .debug_registers(self.steps.suppressed_slots(tid));
                context.set_debug_registers(registers.address, registers.dr7);
            }
            set_context(thread, &context)
        }

        fn on_breakpoint(
            &mut self,
            tid: u32,
            va: u64,
            first_chance: bool,
            budget: &mut Budget,
        ) -> Outcome {
            let code = EXCEPTION_BREAKPOINT as u32;
            if !self.loader_break_seen {
                self.loader_break_seen = true;
                self.entry = self.main_entry().ok().flatten();
                return Outcome::Stop(Stop::Initial { tid });
            }
            let Some(bp) = self.arbiter.software_at(va).copied() else {
                let mut byte = [0u8; 1];
                if self.arbiter.was_retired(va)
                    && read_raw(self.process, va, &mut byte) == 1
                    && byte[0] != INT3
                {
                    // An int3 of ours another thread reached before it was
                    // removed: run the original instruction.
                    let pending = self.steps.take(tid);
                    if self.rewind(tid, va, pending.as_ref()).is_ok() {
                        if let Some(step) = pending {
                            self.complete_rearm(tid, step);
                        }
                        return Outcome::Internal;
                    }
                }
                self.abort_pending(tid);
                return self.foreign(tid, code, va, first_chance);
            };
            let pending = self.steps.take(tid);
            if let Err(error) = self.rewind(tid, va, pending.as_ref()) {
                self.diagnose(format!("rewinding thread {tid} to {va:#x}: {error}"));
            }
            if let Some(step) = pending {
                self.complete_rearm(tid, step);
            }
            if self.entry == Some(va)
                && self.main_tid == Some(tid)
                && self.loader != LoaderPhase::Done
            {
                // The main thread has left the loader, whose NtContinue reset
                // its debug registers.
                self.loader = LoaderPhase::Done;
                let rearm = self.arbiter.finish_loader_rearm(va);
                self.reapply_debug_registers(tid);
                if let LoaderRearm::Removed(internal) = rearm {
                    if let Err(error) =
                        self.write_code(va, &[internal.shadow], InstKind::Int3Removed)
                    {
                        self.diagnose(format!("removing the loader re-arm at {va:#x}: {error}"));
                    }
                    return Outcome::Internal;
                }
            }
            match bp.owner {
                Owner::Internal => {
                    self.set_current(tid, DBG_CONTINUE, At::Software { va });
                    Outcome::Internal
                }
                Owner::StepOver { tid: owner } if owner != tid => {
                    self.set_current(tid, DBG_CONTINUE, At::Software { va });
                    Outcome::Internal
                }
                Owner::StepOver { .. } => {
                    self.end_temporaries();
                    self.step_stop(tid, va, budget)
                }
                Owner::RunTo => {
                    self.end_temporaries();
                    Outcome::Stop(Stop::Breakpoint {
                        id: bp.id,
                        tid,
                        va,
                        hit: BreakpointHit::Software,
                        temporary: true,
                    })
                }
                Owner::User => {
                    self.set_current(tid, DBG_CONTINUE, At::Software { va });
                    self.end_temporaries();
                    Outcome::Stop(Stop::Breakpoint {
                        id: bp.id,
                        tid,
                        va,
                        hit: BreakpointHit::Software,
                        temporary: false,
                    })
                }
            }
        }

        fn on_single_step(
            &mut self,
            tid: u32,
            va: u64,
            first_chance: bool,
            budget: &mut Budget,
        ) -> Outcome {
            let code = EXCEPTION_SINGLE_STEP as u32;
            let Some(thread) = self.threads.handle(tid) else {
                return self.foreign(tid, code, va, first_chance);
            };
            let mut context = match get_context(thread, CONTROL_AND_DEBUG) {
                Ok(context) => context,
                Err(error) => {
                    self.diagnose(format!("reading thread {tid} at a single step: {error}"));
                    self.abort_pending(tid);
                    return self.foreign(tid, code, va, first_chance);
                }
            };
            let dr6 = context.0.Dr6;
            let pending = self.steps.take(tid);
            // Classified before the step's re-arm below; the slot the step ran
            // without does not count (see classify_single_step).
            let class = classify_single_step(pending.as_ref(), dr6, &self.arbiter);
            let mut dirty = false;
            if dr6 & (DR6_HIT_MASK | DR6_SINGLE_STEP) != 0 {
                context.0.Dr6 = 0;
                dirty = true;
            }
            if pending.is_some_and(|step| step.trap_set) && context.0.EFlags & TRAP_FLAG != 0 {
                context.0.EFlags &= !TRAP_FLAG;
                dirty = true;
            }
            if pending.is_some_and(|step| matches!(step.rearm, Some(Rearm::Hardware { .. }))) {
                let registers = self.arbiter.debug_registers(0);
                context.set_debug_registers(registers.address, registers.dr7);
                self.log(
                    0,
                    0,
                    InstKind::DebugRegisters {
                        tid,
                        dr7: registers.dr7,
                    },
                );
                dirty = true;
            }
            if dirty && let Err(error) = set_context(thread, &context) {
                self.diagnose(format!("writing thread {tid} after a single step: {error}"));
            }
            if let Some(step) = pending {
                self.complete_rearm(tid, step);
            }
            let rip = context.0.Rip;
            match class {
                SingleStepClass::Hardware { slot } => {
                    let Some(bp) = self.arbiter.hardware_slot(slot).copied() else {
                        return self.foreign(tid, code, va, first_chance);
                    };
                    let at = if bp.access == HardwareAccess::Execute {
                        At::HardwareExecute { slot }
                    } else {
                        At::Other
                    };
                    self.set_current(tid, DBG_CONTINUE, at);
                    self.end_temporaries();
                    Outcome::Stop(Stop::Breakpoint {
                        id: bp.id,
                        tid,
                        va: bp.va,
                        hit: BreakpointHit::Hardware {
                            slot,
                            access: bp.access,
                        },
                        temporary: false,
                    })
                }
                SingleStepClass::Step => {
                    self.end_temporaries();
                    self.step_stop(tid, rip, budget)
                }
                SingleStepClass::Internal => Outcome::Internal,
                SingleStepClass::Foreign => self.foreign(tid, code, va, first_chance),
            }
        }

        /// Sets up the step off the current stop (lifting a software
        /// breakpoint or suppressing a hardware execute slot) and continues
        /// the held debug event.
        fn continue_current(&mut self) -> Result<(), DynError> {
            let current = self.current.ok_or(DynError::NotStopped)?;
            if self.loader_break_seen && self.loader == LoaderPhase::Loading {
                // Leaving the Initial stop: the entry is watched only if an
                // int3 is there now.
                let armed = self
                    .entry
                    .is_some_and(|entry| self.arbiter.software_at(entry).is_some());
                self.loader = self.loader.leave_initial(armed);
            }
            match current.at {
                At::Software { va } => {
                    if let Some(shadow) = self.arbiter.software_at(va).map(|bp| bp.shadow) {
                        self.write_code(va, &[shadow], InstKind::Int3Lifted)?;
                        if !self.steps.software_rearm_in_flight() {
                            let suspended = self.suspend_others(current.tid);
                            self.steps.record_suspended(current.tid, suspended);
                        }
                        self.steps.entry(current.tid).rearm = Some(Rearm::Software { va });
                        self.ensure_trap(current.tid)?;
                    }
                }
                At::HardwareExecute { slot } => {
                    if self
                        .arbiter
                        .hardware_slot(slot)
                        .is_some_and(|bp| bp.access == HardwareAccess::Execute)
                    {
                        self.steps.entry(current.tid).rearm = Some(Rearm::Hardware { slot });
                        let thread = self.thread(current.tid)?;
                        self.apply_debug_registers(current.tid, thread)?;
                        self.ensure_trap(current.tid)?;
                    }
                }
                At::Other => {}
            }
            self.current = None;
            // SAFETY: continues the debug event this session holds.
            if unsafe { ContinueDebugEvent(self.pid, current.tid, current.status) } == 0 {
                let error = os_error("ContinueDebugEvent");
                self.lose(error.to_string());
                return Err(error);
            }
            self.state = State::Running;
            Ok(())
        }
    }

    fn close_event_file(event: &DEBUG_EVENT) {
        match event.dwDebugEventCode {
            // SAFETY: the event code says which union member is live.
            CREATE_PROCESS_DEBUG_EVENT => close(unsafe { event.u.CreateProcessInfo.hFile }),
            // SAFETY: as above.
            LOAD_DLL_DEBUG_EVENT => close(unsafe { event.u.LoadDll.hFile }),
            _ => {}
        }
    }

    impl Target for DebugApi {
        fn wait(
            &mut self,
            budget: &mut Budget,
            cancel: Cancellation<'_>,
        ) -> Result<Stop, DynError> {
            self.require_alive()?;
            if self.state == State::Stopped {
                return Err(DynError::AlreadyStopped);
            }
            let mut quiet_since = Instant::now();
            loop {
                if cancel.check().is_err() {
                    return Ok(Stop::Cancelled);
                }
                if budget.wall_clock_spent() {
                    return Ok(Stop::Budget {
                        kind: BudgetKind::WallClock,
                    });
                }
                let mut slice = POLL.min(budget.remaining_wall_clock());
                if let Some(idle) = budget.idle {
                    let quiet = quiet_since.elapsed();
                    if quiet >= idle {
                        return Ok(Stop::Timeout);
                    }
                    slice = slice.min(idle - quiet);
                }
                let millis = u32::try_from(slice.as_millis()).unwrap_or(u32::MAX).max(1);
                // SAFETY: a zeroed DEBUG_EVENT is a valid output buffer.
                let mut event: DEBUG_EVENT = unsafe { zeroed() };
                // SAFETY: `event` is a writable DEBUG_EVENT; this thread is
                // the debugger of the process.
                if unsafe { WaitForDebugEvent(&mut event, millis) } == 0 {
                    let error = last_error();
                    if error == ERROR_SEM_TIMEOUT {
                        continue;
                    }
                    let reason = format!("WaitForDebugEvent failed with Windows error {error}");
                    self.lose(reason.clone());
                    return Ok(Stop::TargetLost { reason });
                }
                if event.dwProcessId != self.pid {
                    // DEBUG_ONLY_THIS_PROCESS: no other process reports here.
                    close_event_file(&event);
                    // SAFETY: continues the unexpected event untouched.
                    unsafe {
                        ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE)
                    };
                    continue;
                }
                quiet_since = Instant::now();
                self.seq = self.seq.saturating_add(1);
                let events_spent = budget.charge_event();
                match self.dispatch(&event, budget) {
                    Outcome::Exited(code) => return Ok(Stop::Exited { code }),
                    Outcome::Lost(reason) => return Ok(Stop::TargetLost { reason }),
                    Outcome::Stop(stop) => {
                        self.state = State::Stopped;
                        return Ok(if events_spent {
                            Stop::Budget {
                                kind: BudgetKind::Events,
                            }
                        } else {
                            stop
                        });
                    }
                    Outcome::Internal => {
                        if events_spent {
                            self.state = State::Stopped;
                            return Ok(Stop::Budget {
                                kind: BudgetKind::Events,
                            });
                        }
                        self.continue_current()?;
                    }
                }
            }
        }

        fn resume(&mut self, how: Resume) -> Result<(), DynError> {
            self.require_stopped()?;
            let Some(current) = self.current else {
                return Err(DynError::NotStopped);
            };
            let tid = current.tid;
            let user_step = match how {
                Resume::Continue => false,
                Resume::StepInto => true,
                Resume::StepOut => {
                    return Err(DynError::NotSupported(
                        "step out needs the unwinder (T08-M10)",
                    ));
                }
                Resume::RunTo(va) => {
                    if self
                        .arbiter
                        .software_at(va)
                        .is_none_or(|bp| bp.owner == Owner::Internal)
                    {
                        self.plant(va, Owner::RunTo)?;
                    }
                    false
                }
                Resume::StepOver => {
                    let rip = self.registers(tid)?.rip;
                    let mut bytes = [0u8; MAX_INSTRUCTION_BYTES];
                    let count = self.read_memory(rip, &mut bytes)?;
                    match step_over_target(&bytes[..count], rip) {
                        Some(next) => {
                            // A breakpoint already at the return address
                            // stops there as itself.
                            if self
                                .arbiter
                                .software_at(next)
                                .is_none_or(|bp| bp.owner == Owner::Internal)
                            {
                                self.plant(next, Owner::StepOver { tid })?;
                            }
                            false
                        }
                        None => true,
                    }
                }
            };
            if user_step {
                self.steps.entry(tid).user_step = true;
                self.ensure_trap(tid)?;
            }
            self.continue_current()
        }

        fn set_breakpoint(&mut self, spec: BreakpointSpec) -> Result<BpId, DynError> {
            self.require_stopped()?;
            match spec {
                BreakpointSpec::Software { va } => self.plant(va, Owner::User),
                BreakpointSpec::Hardware { va, len, access } => {
                    let (id, _) = self.arbiter.add_hardware(va, len, access)?;
                    if let Err(error) = self.apply_debug_registers_everywhere() {
                        let _ = self.arbiter.remove(id);
                        let _ = self.apply_debug_registers_everywhere();
                        return Err(error);
                    }
                    self.ensure_loader_rearm();
                    Ok(id)
                }
                BreakpointSpec::Page { .. } => {
                    Err(DynError::NotSupported("page traps arrive with T08-M3"))
                }
            }
        }

        fn modify_page_trap(&mut self, _id: BpId, _access: PageAccess) -> Result<(), DynError> {
            Err(DynError::NotSupported("page traps arrive with T08-M3"))
        }

        fn clear_breakpoint(&mut self, id: BpId) -> Result<(), DynError> {
            self.require_stopped()?;
            self.unplant(id)
        }

        fn read_memory(&mut self, va: u64, out: &mut [u8]) -> Result<usize, DynError> {
            self.require_alive()?;
            let count = read_raw(self.process, va, out);
            self.arbiter.shadow_read(va, &mut out[..count]);
            Ok(count)
        }

        fn write_memory(&mut self, va: u64, bytes: &[u8]) -> Result<usize, DynError> {
            self.require_stopped()?;
            let actual = self.arbiter.overlay_write(va, bytes);
            let written = write_raw(self.process, va, &actual)?;
            self.arbiter.commit_write(va, bytes, written);
            self.log(va, written, InstKind::MemoryWrite);
            Ok(written)
        }

        fn registers(&mut self, tid: u32) -> Result<RegisterFile, DynError> {
            self.require_stopped()?;
            let context = get_context(self.thread(tid)?, CONTROL_AND_INTEGER)?;
            let c = &context.0;
            Ok(RegisterFile {
                rax: c.Rax,
                rbx: c.Rbx,
                rcx: c.Rcx,
                rdx: c.Rdx,
                rsi: c.Rsi,
                rdi: c.Rdi,
                rbp: c.Rbp,
                rsp: c.Rsp,
                r8: c.R8,
                r9: c.R9,
                r10: c.R10,
                r11: c.R11,
                r12: c.R12,
                r13: c.R13,
                r14: c.R14,
                r15: c.R15,
                rip: c.Rip,
                rflags: u64::from(c.EFlags),
            })
        }

        fn set_registers(&mut self, tid: u32, regs: &RegisterFile) -> Result<(), DynError> {
            self.require_stopped()?;
            let thread = self.thread(tid)?;
            let mut context = get_context(thread, CONTROL_AND_INTEGER)?;
            let c = &mut context.0;
            c.Rax = regs.rax;
            c.Rbx = regs.rbx;
            c.Rcx = regs.rcx;
            c.Rdx = regs.rdx;
            c.Rsi = regs.rsi;
            c.Rdi = regs.rdi;
            c.Rbp = regs.rbp;
            c.Rsp = regs.rsp;
            c.R8 = regs.r8;
            c.R9 = regs.r9;
            c.R10 = regs.r10;
            c.R11 = regs.r11;
            c.R12 = regs.r12;
            c.R13 = regs.r13;
            c.R14 = regs.r14;
            c.R15 = regs.r15;
            c.Rip = regs.rip;
            let owned = TRAP_FLAG | RESUME_FLAG;
            c.EFlags = (regs.rflags as u32 & !owned) | (c.EFlags & owned);
            set_context(thread, &context)
        }

        fn threads(&self) -> &[ThreadInfo] {
            self.threads.infos()
        }

        fn modules(&self) -> &[ModuleInfo] {
            self.modules.as_slice()
        }

        fn regions(&mut self, limit: usize) -> Result<Vec<Region>, DynError> {
            self.require_alive()?;
            let mut regions = Vec::with_capacity(limit.min(1024));
            let mut address = 0u64;
            while address < USER_SPACE_END && regions.len() < limit {
                // SAFETY: a zeroed MEMORY_BASIC_INFORMATION is a valid output
                // buffer, passed with its size.
                let mut info: MEMORY_BASIC_INFORMATION = unsafe { zeroed() };
                // SAFETY: as above; the address is only a query key.
                let got = unsafe {
                    VirtualQueryEx(
                        self.process,
                        address as *const c_void,
                        &mut info,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if got < size_of::<MEMORY_BASIC_INFORMATION>() {
                    break;
                }
                let base = info.BaseAddress as u64;
                let size = info.RegionSize as u64;
                regions.push(Region {
                    base,
                    size,
                    state: info.State,
                    protect: info.Protect,
                    kind: info.Type,
                });
                match base.checked_add(size) {
                    Some(next) if next > address => address = next,
                    _ => break,
                }
            }
            Ok(regions)
        }
    }

    impl Drop for DebugApi {
        fn drop(&mut self) {
            if self.state != State::Exited {
                let _ = self.kill(1);
            }
            close(self.initial_thread);
            close(self.process);
            // Closing the job kills anything still in it.
            close(self.job);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::SpawnSpec;
        use super::*;
        use std::path::Path;

        fn cmd_exit_7() -> SpawnSpec {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
            SpawnSpec {
                program: Path::new(&root).join("System32").join("cmd.exe"),
                args: vec!["/c".into(), "exit".into(), "7".into()],
                current_dir: None,
            }
        }

        fn budget() -> Budget {
            Budget::new(Budget::DEFAULT_STEPS, 100_000, Duration::from_secs(60))
        }

        fn wait(api: &mut DebugApi, budget: &mut Budget) -> Stop {
            api.wait(budget, Cancellation::NEVER).unwrap()
        }

        /// Spawns `cmd.exe /c exit 7` and waits for the loader breakpoint.
        fn at_initial(options: SessionOptions) -> (DebugApi, u32) {
            let mut api = DebugApi::spawn(&cmd_exit_7(), options).unwrap();
            let mut budget = budget();
            loop {
                match wait(&mut api, &mut budget) {
                    Stop::Initial { tid } => return (api, tid),
                    Stop::ModuleLoad { .. } | Stop::ThreadEvent { .. } => {
                        api.resume(Resume::Continue).unwrap()
                    }
                    other => panic!("unexpected stop before the loader breakpoint: {other:?}"),
                }
            }
        }

        /// Continues through first-chance exceptions until the process exits.
        fn run_to_exit(api: &mut DebugApi, budget: &mut Budget) -> u32 {
            for _ in 0..64 {
                api.resume(Resume::Continue).unwrap();
                match wait(api, budget) {
                    Stop::Exited { code } => return code,
                    Stop::Exception {
                        first_chance: true, ..
                    } => {}
                    other => panic!("unexpected stop on the way to exit: {other:?}"),
                }
            }
            panic!("cmd.exe did not exit");
        }

        fn ends_with_ignore_case(path: &Option<String>, suffix: &str) -> bool {
            path.as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().ends_with(suffix))
        }

        #[test]
        fn windows_plain_run_of_cmd_exits_7() {
            let (mut api, tid) = at_initial(SessionOptions::default());
            assert_eq!(
                api.threads()[0].tid,
                tid,
                "the loader break is on the first thread"
            );
            let main = api.main_module().unwrap().clone();
            assert!(ends_with_ignore_case(&main.path, "\\cmd.exe"), "{main:?}");
            assert!(main.size > 0x1000);
            assert!(
                api.modules()
                    .iter()
                    .any(|module| ends_with_ignore_case(&module.path, "\\ntdll.dll"))
            );
            let mut budget = budget();
            assert_eq!(run_to_exit(&mut api, &mut budget), 7);
            assert_eq!(api.exit_code(), Some(7));
            assert_eq!(
                api.wait(&mut budget, Cancellation::NEVER),
                Err(DynError::Exited)
            );
            assert!(api.instrumentation().records().is_empty());
        }

        #[test]
        fn windows_module_and_thread_stops_are_reported_when_asked() {
            let options = SessionOptions {
                stop_on_module_load: true,
                stop_on_thread_events: true,
            };
            let mut api = DebugApi::spawn(&cmd_exit_7(), options).unwrap();
            let mut budget = budget();
            let mut stops = Vec::new();
            for _ in 0..512 {
                let stop = wait(&mut api, &mut budget);
                let done = matches!(stop, Stop::Exited { .. });
                stops.push(stop);
                if done {
                    break;
                }
                api.resume(Resume::Continue).unwrap();
            }
            let main = api.main_module().unwrap().clone();
            assert_eq!(
                stops[0],
                Stop::ModuleLoad {
                    tid: api.threads()[0].tid,
                    base: main.base
                }
            );
            let initial = stops
                .iter()
                .position(|stop| matches!(stop, Stop::Initial { .. }))
                .expect("an initial stop");
            let loads_before = stops[..initial]
                .iter()
                .filter(|stop| matches!(stop, Stop::ModuleLoad { .. }))
                .count();
            assert!(
                loads_before >= 2,
                "main image and ntdll load first: {stops:?}"
            );
            assert_eq!(stops.last(), Some(&Stop::Exited { code: 7 }));
            // Every module still mapped at exit was reported by a stop.
            for module in api.modules() {
                assert!(
                    stops.iter().any(|stop| matches!(
                        stop,
                        Stop::ModuleLoad { base, .. } if *base == module.base
                    )),
                    "{module:?}"
                );
            }
        }

        #[test]
        fn windows_entry_breakpoint_hits_and_reads_show_the_original_bytes() {
            let (mut api, tid) = at_initial(SessionOptions::default());
            let main = api.main_module().unwrap().clone();
            let entry = api
                .main_entry()
                .unwrap()
                .expect("cmd.exe has an entry point");
            assert!(
                main.contains(entry) && entry > main.base,
                "{entry:#x} {main:?}"
            );

            let mut before = [0u8; 16];
            assert_eq!(api.read_memory(entry, &mut before).unwrap(), 16);
            assert_ne!(before[0], INT3);
            let id = api
                .set_breakpoint(BreakpointSpec::Software { va: entry })
                .unwrap();
            let mut raw = [0u8; 16];
            assert_eq!(api.read_unshadowed(entry, &mut raw), 16);
            assert_eq!(raw[0], INT3, "the int3 is in target memory");
            assert_eq!(raw[1..], before[1..]);
            let mut after = [0u8; 16];
            assert_eq!(api.read_memory(entry, &mut after).unwrap(), 16);
            assert_eq!(after, before, "reads show the original byte");
            // A read that starts one byte before still sees the shadow.
            let mut straddle = [0u8; 2];
            api.read_memory(entry - 1, &mut straddle).unwrap();
            assert_eq!(straddle[1], before[0]);
            assert_eq!(
                api.set_breakpoint(BreakpointSpec::Software { va: entry }),
                Err(DynError::DuplicateBreakpoint { va: entry })
            );

            let mut budget = budget();
            api.resume(Resume::Continue).unwrap();
            assert_eq!(
                wait(&mut api, &mut budget),
                Stop::Breakpoint {
                    id,
                    tid,
                    va: entry,
                    hit: BreakpointHit::Software,
                    temporary: false,
                }
            );
            assert_eq!(api.registers(tid).unwrap().rip, entry);
            // Resuming lifts the int3 for one step and plants it again; the
            // original instruction runs, so cmd.exe still exits 7.
            assert_eq!(run_to_exit(&mut api, &mut budget), 7);
            let kinds: Vec<_> = api
                .instrumentation()
                .records()
                .iter()
                .filter(|record| record.va == entry)
                .map(|record| record.kind.clone())
                .collect();
            assert_eq!(
                kinds,
                vec![
                    InstKind::Int3Planted,
                    InstKind::Int3Lifted,
                    InstKind::Int3Replanted
                ]
            );
        }

        #[test]
        fn windows_hardware_execute_breakpoint_on_rtl_exit_user_process_hits_once() {
            let (mut api, tid) = at_initial(SessionOptions::default());
            let ntdll = api
                .modules()
                .iter()
                .find(|module| ends_with_ignore_case(&module.path, "\\ntdll.dll"))
                .cloned()
                .expect("ntdll is mapped at the loader breakpoint");
            let target = api
                .export_address(ntdll.base, "RtlExitUserProcess")
                .unwrap()
                .expect("ntdll exports RtlExitUserProcess");
            assert!(ntdll.contains(target), "{target:#x} {ntdll:?}");
            let id = api
                .set_breakpoint(BreakpointSpec::Hardware {
                    va: target,
                    len: 1,
                    access: HardwareAccess::Execute,
                })
                .unwrap();
            assert_eq!(api.loader, LoaderPhase::Loading);
            let mut budget = budget();
            let mut hits = 0;
            let mut exit = None;
            let mut stops = Vec::new();
            api.resume(Resume::Continue).unwrap();
            // Nothing but the engine's own int3 watches the entry.
            assert_eq!(api.loader, LoaderPhase::Watched);
            for _ in 0..64 {
                let stop = wait(&mut api, &mut budget);
                stops.push(stop.clone());
                match stop {
                    Stop::Breakpoint {
                        id: hit_id,
                        tid: hit_tid,
                        va,
                        hit,
                        temporary,
                    } => {
                        hits += 1;
                        assert_eq!((hit_id, va, temporary), (id, target, false));
                        assert_eq!(
                            hit,
                            BreakpointHit::Hardware {
                                slot: 0,
                                access: HardwareAccess::Execute
                            }
                        );
                        assert_eq!(hit_tid, tid, "cmd.exe exits on its main thread");
                        let registers = api.registers(hit_tid).unwrap();
                        assert_eq!(registers.rip, target);
                        assert_eq!(registers.rcx as u32, 7, "RtlExitUserProcess(7)");
                    }
                    Stop::Exited { code } => {
                        exit = Some(code);
                        break;
                    }
                    Stop::Exception {
                        first_chance: true, ..
                    } => {}
                    other => panic!("unexpected stop: {other:?}"),
                }
                api.resume(Resume::Continue).unwrap();
            }
            let context = || {
                format!(
                    "stops {stops:?}\nloader {:?}\ndiagnostics {:?}\ninstrumentation {:?}",
                    api.loader,
                    api.diagnostics(),
                    api.instrumentation().records()
                )
            };
            assert_eq!(
                hits,
                1,
                "the step off the hit runs the instruction once\n{}",
                context()
            );
            assert_eq!(exit, Some(7), "{}", context());
            assert_eq!(api.loader, LoaderPhase::Done, "{}", context());
            // DR7 reached the main thread at the Initial stop and again at
            // the entry, after the loader's NtContinue had reset it.
            let main_dr7 = api
                .instrumentation()
                .records()
                .iter()
                .filter(|record| {
                    matches!(record.kind, InstKind::DebugRegisters { tid: t, dr7: 1 } if t == tid)
                })
                .count();
            assert!(main_dr7 >= 2, "{:?}", api.instrumentation().records());
            let entry = api.entry.unwrap();
            let at_entry: Vec<_> = api
                .instrumentation()
                .records()
                .iter()
                .filter(|record| record.va == entry)
                .map(|record| record.kind.clone())
                .collect();
            assert_eq!(at_entry, vec![InstKind::Int3Planted, InstKind::Int3Removed]);
            assert!(api.diagnostics().is_empty(), "{:?}", api.diagnostics());
        }

        /// The ntdll export `name` in a session stopped at `Initial`.
        fn ntdll_export(api: &mut DebugApi, name: &str) -> u64 {
            let ntdll = api
                .modules()
                .iter()
                .find(|module| ends_with_ignore_case(&module.path, "\\ntdll.dll"))
                .cloned()
                .expect("ntdll is mapped at the loader breakpoint");
            let va = api
                .export_address(ntdll.base, name)
                .unwrap()
                .unwrap_or_else(|| panic!("ntdll exports {name}"));
            assert!(ntdll.contains(va), "{name} {va:#x} {ntdll:?}");
            va
        }

        /// Continues until a breakpoint stop, through first-chance exceptions.
        fn run_to_breakpoint(api: &mut DebugApi, budget: &mut Budget) -> Stop {
            for _ in 0..64 {
                api.resume(Resume::Continue).unwrap();
                match wait(api, budget) {
                    stop @ Stop::Breakpoint { .. } => return stop,
                    Stop::Exception {
                        first_chance: true, ..
                    } => {}
                    other => panic!("unexpected stop before the breakpoint: {other:?}"),
                }
            }
            panic!("no breakpoint stop");
        }

        /// Runs to exit and counts the stops of breakpoint `id` at `va` on
        /// thread `tid`.
        fn count_hits_to_exit(
            api: &mut DebugApi,
            budget: &mut Budget,
            id: BpId,
            va: u64,
            tid: u32,
        ) -> (usize, u32) {
            let mut hits = 0;
            for _ in 0..64 {
                api.resume(Resume::Continue).unwrap();
                match wait(api, budget) {
                    Stop::Breakpoint {
                        id: hit_id,
                        va: hit_va,
                        tid: hit_tid,
                        ..
                    } => {
                        assert_eq!((hit_id, hit_va, hit_tid), (id, va, tid));
                        hits += 1;
                    }
                    Stop::Exited { code } => return (hits, code),
                    Stop::Exception {
                        first_chance: true, ..
                    } => {}
                    other => panic!("unexpected stop: {other:?}"),
                }
            }
            panic!("cmd.exe did not exit");
        }

        #[test]
        fn windows_a_hardware_breakpoint_armed_past_an_unwatched_loader_plants_nothing() {
            // Nothing is at the entry when the session leaves the Initial
            // stop, so the engine cannot know when the loader ends.
            let (mut api, tid) = at_initial(SessionOptions::default());
            let exit_user_process = ntdll_export(&mut api, "RtlExitUserProcess");
            let terminate = ntdll_export(&mut api, "NtTerminateProcess");
            let entry = api.main_entry().unwrap().unwrap();
            api.set_breakpoint(BreakpointSpec::Software {
                va: exit_user_process,
            })
            .unwrap();
            let mut budget = budget();
            let stop = run_to_breakpoint(&mut api, &mut budget);
            assert!(
                matches!(stop, Stop::Breakpoint { va, tid: t, .. } if va == exit_user_process && t == tid),
                "{stop:?}"
            );
            assert_eq!(api.loader, LoaderPhase::Unknown);
            // The main thread is long past its entry: a hardware breakpoint
            // armed now must not leave an int3 there that nothing reaches.
            let hardware = api
                .set_breakpoint(BreakpointSpec::Hardware {
                    va: terminate,
                    len: 1,
                    access: HardwareAccess::Execute,
                })
                .unwrap();
            assert_eq!(api.arbiter.loader_rearm(), None);
            assert!(api.arbiter.software_at(entry).is_none());
            let mut raw = [0u8; 1];
            assert_eq!(api.read_unshadowed(entry, &mut raw), 1);
            assert_ne!(raw[0], INT3, "no int3 at the entry");
            assert_eq!(
                api.diagnostics().len(),
                1,
                "the uncertainty is reported: {:?}",
                api.diagnostics()
            );
            // RtlExitUserProcess calls NtTerminateProcess on the main thread.
            let (hits, code) = count_hits_to_exit(&mut api, &mut budget, hardware, terminate, tid);
            assert!(hits >= 1, "the hardware breakpoint hit");
            assert_eq!(code, 7);
            assert!(
                api.instrumentation()
                    .records()
                    .iter()
                    .all(|record| record.va != entry),
                "{:?}",
                api.instrumentation().records()
            );
            assert_eq!(api.loader, LoaderPhase::Unknown);
        }

        #[test]
        fn windows_a_caller_entry_breakpoint_ends_the_loader_phase_without_a_rearm() {
            // The caller's own int3 at the entry watches the loader's end.
            let (mut api, tid) = at_initial(SessionOptions::default());
            let exit_user_process = ntdll_export(&mut api, "RtlExitUserProcess");
            let entry = api.main_entry().unwrap().unwrap();
            let software = api
                .set_breakpoint(BreakpointSpec::Software { va: entry })
                .unwrap();
            let mut budget = budget();
            assert_eq!(
                run_to_breakpoint(&mut api, &mut budget),
                Stop::Breakpoint {
                    id: software,
                    tid,
                    va: entry,
                    hit: BreakpointHit::Software,
                    temporary: false,
                }
            );
            assert_eq!(api.loader, LoaderPhase::Done);
            api.clear_breakpoint(software).unwrap();
            assert_eq!(api.loader, LoaderPhase::Done, "Done is final");
            // Past the loader a hardware breakpoint needs no re-arm.
            let hardware = api
                .set_breakpoint(BreakpointSpec::Hardware {
                    va: exit_user_process,
                    len: 1,
                    access: HardwareAccess::Execute,
                })
                .unwrap();
            assert_eq!(api.arbiter.loader_rearm(), None);
            assert!(api.arbiter.software_at(entry).is_none());
            let (hits, code) =
                count_hits_to_exit(&mut api, &mut budget, hardware, exit_user_process, tid);
            assert_eq!((hits, code), (1, 7));
            let at_entry: Vec<_> = api
                .instrumentation()
                .records()
                .iter()
                .filter(|record| record.va == entry)
                .map(|record| record.kind.clone())
                .collect();
            // Cleared at its own stop, so it was never lifted for a step.
            assert_eq!(at_entry, vec![InstKind::Int3Planted, InstKind::Int3Removed]);
            assert!(api.diagnostics().is_empty(), "{:?}", api.diagnostics());
        }

        #[test]
        fn windows_removing_the_watching_entry_breakpoint_unhit_leaves_the_loader_phase_unknown() {
            let (mut api, tid) = at_initial(SessionOptions::default());
            let exit_user_process = ntdll_export(&mut api, "RtlExitUserProcess");
            let entry = api.main_entry().unwrap().unwrap();
            let watch = api
                .set_breakpoint(BreakpointSpec::Software { va: entry })
                .unwrap();
            // One step from the loader breakpoint: the main thread is still in
            // the loader, and the entry is watched.
            let mut budget = budget();
            api.resume(Resume::StepInto).unwrap();
            assert_eq!(api.loader, LoaderPhase::Watched);
            assert!(matches!(
                wait(&mut api, &mut budget),
                Stop::Step { tid: t, .. } if t == tid
            ));
            api.clear_breakpoint(watch).unwrap();
            assert_eq!(api.loader, LoaderPhase::Unknown);
            let hardware = api
                .set_breakpoint(BreakpointSpec::Hardware {
                    va: exit_user_process,
                    len: 1,
                    access: HardwareAccess::Execute,
                })
                .unwrap();
            // Nothing is planted for a loader end the engine cannot see.
            assert_eq!(api.arbiter.loader_rearm(), None);
            let mut raw = [0u8; 1];
            assert_eq!(api.read_unshadowed(entry, &mut raw), 1);
            assert_ne!(raw[0], INT3);
            assert_eq!(api.diagnostics().len(), 1, "{:?}", api.diagnostics());
            // Whether the loader's NtContinue drops the breakpoint is the
            // documented limit, so the hit count is not checked here.
            for _ in 0..64 {
                api.resume(Resume::Continue).unwrap();
                match wait(&mut api, &mut budget) {
                    Stop::Exited { code } => {
                        assert_eq!(code, 7);
                        break;
                    }
                    Stop::Breakpoint { id, .. } => assert_eq!(id, hardware),
                    Stop::Exception {
                        first_chance: true, ..
                    } => {}
                    other => panic!("unexpected stop: {other:?}"),
                }
            }
            assert_eq!(api.exit_code(), Some(7));
            let at_entry: Vec<_> = api
                .instrumentation()
                .records()
                .iter()
                .filter(|record| record.va == entry)
                .map(|record| record.kind.clone())
                .collect();
            assert_eq!(at_entry, vec![InstKind::Int3Planted, InstKind::Int3Removed]);
        }

        #[test]
        fn windows_a_caller_breakpoint_at_the_entry_takes_over_the_loader_rearm() {
            let (mut api, tid) = at_initial(SessionOptions::default());
            let ntdll = api
                .modules()
                .iter()
                .find(|module| ends_with_ignore_case(&module.path, "\\ntdll.dll"))
                .cloned()
                .unwrap();
            let target = api
                .export_address(ntdll.base, "RtlExitUserProcess")
                .unwrap()
                .unwrap();
            let hardware = api
                .set_breakpoint(BreakpointSpec::Hardware {
                    va: target,
                    len: 1,
                    access: HardwareAccess::Execute,
                })
                .unwrap();
            let entry = api.main_entry().unwrap().unwrap();
            let mut original = [0u8; 1];
            api.read_memory(entry, &mut original).unwrap();
            // The engine's int3 is already at the entry; the caller's
            // breakpoint reuses it with the true original byte.
            let software = api
                .set_breakpoint(BreakpointSpec::Software { va: entry })
                .unwrap();
            assert_ne!(original[0], INT3);
            let mut after = [0u8; 1];
            api.read_memory(entry, &mut after).unwrap();
            assert_eq!(after, original);
            let mut budget = budget();
            let mut seen = Vec::new();
            api.resume(Resume::Continue).unwrap();
            for _ in 0..64 {
                match wait(&mut api, &mut budget) {
                    Stop::Breakpoint { id, va, .. } => seen.push((id, va)),
                    Stop::Exited { code } => {
                        assert_eq!(code, 7);
                        break;
                    }
                    Stop::Exception {
                        first_chance: true, ..
                    } => {}
                    other => panic!("unexpected stop: {other:?}"),
                }
                api.resume(Resume::Continue).unwrap();
            }
            assert_eq!(seen, vec![(software, entry), (hardware, target)]);
            let planted = api
                .instrumentation()
                .records()
                .iter()
                .filter(|record| record.va == entry && record.kind == InstKind::Int3Planted)
                .count();
            assert_eq!(planted, 1, "one int3 serves both");
            assert_eq!(api.threads()[0].tid, tid);
        }

        #[test]
        fn windows_step_budget_of_1000_stops_and_the_process_is_killed() {
            let (mut api, tid) = at_initial(SessionOptions::default());
            let entry = api.main_entry().unwrap().unwrap();
            api.set_breakpoint(BreakpointSpec::Software { va: entry })
                .unwrap();
            let mut budget = budget();
            api.resume(Resume::Continue).unwrap();
            assert!(matches!(
                wait(&mut api, &mut budget),
                Stop::Breakpoint { va, .. } if va == entry
            ));
            let mut steps = Budget::new(1_000, 1_000_000, Duration::from_secs(60));
            let mut reported = Vec::new();
            let mut ended = false;
            for _ in 0..1_000 {
                api.resume(Resume::StepInto).unwrap();
                match wait(&mut api, &mut steps) {
                    Stop::Step { tid: step_tid, va } => {
                        assert_eq!(step_tid, tid);
                        reported.push(va);
                    }
                    Stop::Budget {
                        kind: BudgetKind::Steps,
                    } => {
                        ended = true;
                        break;
                    }
                    other => panic!("unexpected stop while stepping: {other:?}"),
                }
            }
            assert!(ended, "the budget ends the stepping");
            assert_eq!(reported.len(), 999);
            assert_eq!(steps.steps_used(), 1_000);
            assert_ne!(reported[0], entry, "the first step leaves the entry");
            assert!(reported.iter().any(|&va| va != reported[0]));
            // The entry int3 is back after the first step.
            let mut raw = [0u8; 1];
            assert_eq!(api.read_unshadowed(entry, &mut raw), 1);
            assert_eq!(raw[0], INT3);

            assert_eq!(api.kill(0xC0DE), Ok(0xC0DE));
            assert_eq!(api.exit_code(), Some(0xC0DE));
            assert_eq!(api.resume(Resume::Continue), Err(DynError::Exited));
        }

        #[test]
        fn windows_event_wall_clock_and_cancel_stops() {
            // The event budget stops at the third debug event.
            let mut api = DebugApi::spawn(&cmd_exit_7(), SessionOptions::default()).unwrap();
            let mut events = Budget::new(1_000, 3, Duration::from_secs(60));
            assert_eq!(
                wait(&mut api, &mut events),
                Stop::Budget {
                    kind: BudgetKind::Events
                }
            );
            assert_eq!(events.events_used(), 3);
            assert!(api.main_module().is_some());
            // Stopped at that event, so a further wait is refused.
            assert_eq!(
                api.wait(&mut events, Cancellation::NEVER),
                Err(DynError::AlreadyStopped)
            );
            assert_eq!(api.kill(5), Ok(5));

            // A spent wall clock and a fired cancellation return at once.
            let mut api = DebugApi::spawn(&cmd_exit_7(), SessionOptions::default()).unwrap();
            let mut spent = Budget::new(1_000, 1_000, Duration::ZERO);
            assert_eq!(
                wait(&mut api, &mut spent),
                Stop::Budget {
                    kind: BudgetKind::WallClock
                }
            );
            assert_eq!(spent.events_used(), 0);
            let cancelled = || true;
            assert_eq!(
                api.wait(&mut budget(), Cancellation::new(&cancelled)),
                Ok(Stop::Cancelled)
            );
            // Running: breakpoints and resumes need a stop.
            assert_eq!(
                api.set_breakpoint(BreakpointSpec::Software { va: 0x1000 }),
                Err(DynError::NotStopped)
            );
            assert_eq!(api.resume(Resume::Continue), Err(DynError::NotStopped));
            assert_eq!(api.kill(6), Ok(6));
        }

        #[test]
        fn windows_unsupported_requests_are_refused_at_a_stop() {
            let (mut api, _) = at_initial(SessionOptions::default());
            assert!(matches!(
                api.resume(Resume::StepOut),
                Err(DynError::NotSupported(_))
            ));
            assert!(matches!(
                api.set_breakpoint(BreakpointSpec::Page {
                    range: 0x1000..0x2000,
                    access: PageAccess::Execute,
                    mechanism: crate::dynamic::target::PageMechanism::Guard,
                }),
                Err(DynError::NotSupported(_))
            ));
            assert!(matches!(
                api.set_breakpoint(BreakpointSpec::Hardware {
                    va: 0x1001,
                    len: 4,
                    access: HardwareAccess::Write,
                }),
                Err(DynError::InvalidBreakpoint(_))
            ));
            let regions = api.regions(4096).unwrap();
            let main = api.main_module().unwrap().base;
            assert!(regions.iter().any(|region| region.base == main));
            // Still stopped at the loader breakpoint: the refusals changed
            // nothing, and the run completes.
            let mut budget = budget();
            assert_eq!(run_to_exit(&mut api, &mut budget), 7);
        }
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
mod imp {
    use super::{SessionOptions, SpawnSpec};
    use crate::cancellation::Cancellation;
    use crate::dynamic::target::{
        BpId, BreakpointSpec, Budget, DynError, ModuleInfo, PageAccess, Region, RegisterFile,
        Resume, Stop, Target, ThreadInfo,
    };
    use std::convert::Infallible;

    /// The debug-API engine needs 64-bit Windows; elsewhere it cannot be made.
    pub struct DebugApi {
        never: Infallible,
    }

    impl DebugApi {
        pub fn spawn(_spec: &SpawnSpec, _options: SessionOptions) -> Result<Self, DynError> {
            Err(DynError::NotSupported(
                "the debug-API engine needs 64-bit Windows",
            ))
        }

        pub fn kill(&mut self, _code: u32) -> Result<u32, DynError> {
            match self.never {}
        }
    }

    impl Target for DebugApi {
        fn wait(&mut self, _: &mut Budget, _: Cancellation<'_>) -> Result<Stop, DynError> {
            match self.never {}
        }
        fn resume(&mut self, _: Resume) -> Result<(), DynError> {
            match self.never {}
        }
        fn set_breakpoint(&mut self, _: BreakpointSpec) -> Result<BpId, DynError> {
            match self.never {}
        }
        fn modify_page_trap(&mut self, _: BpId, _: PageAccess) -> Result<(), DynError> {
            match self.never {}
        }
        fn clear_breakpoint(&mut self, _: BpId) -> Result<(), DynError> {
            match self.never {}
        }
        fn read_memory(&mut self, _: u64, _: &mut [u8]) -> Result<usize, DynError> {
            match self.never {}
        }
        fn write_memory(&mut self, _: u64, _: &[u8]) -> Result<usize, DynError> {
            match self.never {}
        }
        fn registers(&mut self, _: u32) -> Result<RegisterFile, DynError> {
            match self.never {}
        }
        fn set_registers(&mut self, _: u32, _: &RegisterFile) -> Result<(), DynError> {
            match self.never {}
        }
        fn threads(&self) -> &[ThreadInfo] {
            match self.never {}
        }
        fn modules(&self) -> &[ModuleInfo] {
            match self.never {}
        }
        fn regions(&mut self, _: usize) -> Result<Vec<Region>, DynError> {
            match self.never {}
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::path::PathBuf;

        #[test]
        fn spawn_is_not_supported_off_windows() {
            let spec = SpawnSpec {
                program: PathBuf::from("cmd.exe"),
                args: Vec::new(),
                current_dir: None,
            };
            assert!(matches!(
                DebugApi::spawn(&spec, SessionOptions::default()),
                Err(DynError::NotSupported(_))
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn line(program: &str, args: &[&str]) -> Result<String, DynError> {
        let args: Vec<Vec<u16>> = args.iter().map(|arg| wide(arg)).collect();
        let slices: Vec<&[u16]> = args.iter().map(Vec::as_slice).collect();
        let mut units = command_line(&wide(program), &slices)?;
        assert_eq!(units.pop(), Some(0), "the line is NUL-terminated");
        Ok(String::from_utf16(&units).unwrap())
    }

    #[test]
    fn command_lines_quote_as_the_c_runtime_parses() {
        assert_eq!(
            line(r"C:\Windows\System32\cmd.exe", &["/c", "exit", "7"]).unwrap(),
            r#""C:\Windows\System32\cmd.exe" /c exit 7"#
        );
        // Cases from Microsoft's "Parsing C++ command-line arguments" table,
        // written the other way round.
        assert_eq!(line("p", &["a b c"]).unwrap(), r#""p" "a b c""#);
        assert_eq!(line("p", &[r#"ab"c"#]).unwrap(), r#""p" "ab\"c""#);
        assert_eq!(line("p", &[r"a\\\b"]).unwrap(), r#""p" a\\\b"#);
        assert_eq!(line("p", &[r#"a\"b"#]).unwrap(), r#""p" "a\\\"b""#);
        assert_eq!(line("p", &[r"d e\"]).unwrap(), r#""p" "d e\\""#);
        assert_eq!(line("p", &["", "x\ty"]).unwrap(), "\"p\" \"\" \"x\ty\"");
    }

    #[test]
    fn command_lines_reject_nul_quotes_in_the_program_and_overlength() {
        assert!(line("", &[]).is_err());
        assert!(line("a\"b", &[]).is_err());
        assert!(line("a\0b", &[]).is_err());
        assert!(line("p", &["x\0"]).is_err());
        let long = "x".repeat(MAX_COMMAND_LINE);
        assert!(line("p", &[&long]).is_err());
        // An argument that only grows past the limit through quoting.
        let quotes = "\"".repeat(MAX_COMMAND_LINE / 2);
        assert!(line("p", &[&quotes]).is_err());
    }

    #[test]
    fn path_labels_drop_the_long_prefix_and_escape_controls() {
        assert_eq!(
            label_from_wide(&wide(r"\\?\C:\Windows\System32\ntdll.dll")),
            r"C:\Windows\System32\ntdll.dll"
        );
        assert_eq!(
            label_from_wide(&wide(r"\\?\UNC\server\share\a.dll")),
            r"\\server\share\a.dll"
        );
        assert_eq!(label_from_wide(&wide("a\u{1b}b\n")), r"a\u{1b}b\u{a}");
    }

    /// A mapped PE32+ image: headers at 0, an export directory at 0x1000
    /// with names "Alpha", "Beta" and a forwarder "Gamma", and functions
    /// whose ordinals are not in name order.
    fn image() -> Vec<u8> {
        let mut image = vec![0u8; 0x2000];
        image[..2].copy_from_slice(b"MZ");
        image[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        let optional = 0x80 + 24;
        image[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        image[optional + 16..optional + 20].copy_from_slice(&0x1234u32.to_le_bytes());
        image[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        image[optional + 112..optional + 116].copy_from_slice(&0x1000u32.to_le_bytes());
        image[optional + 116..optional + 120].copy_from_slice(&0x200u32.to_le_bytes());
        let put = |image: &mut Vec<u8>, at: usize, value: u32| {
            image[at..at + 4].copy_from_slice(&value.to_le_bytes())
        };
        // Export directory.
        put(&mut image, 0x1014, 3); // NumberOfFunctions
        put(&mut image, 0x1018, 3); // NumberOfNames
        put(&mut image, 0x101C, 0x1040); // AddressOfFunctions
        put(&mut image, 0x1020, 0x1060); // AddressOfNames
        put(&mut image, 0x1024, 0x1080); // AddressOfNameOrdinals
        // Functions: index 0 = 0x1500, 1 = 0x1600, 2 = a forwarder string.
        put(&mut image, 0x1040, 0x1500);
        put(&mut image, 0x1044, 0x1600);
        put(&mut image, 0x1048, 0x10C0);
        // Names (sorted) and their ordinals: Alpha -> 1, Beta -> 0, Gamma -> 2.
        put(&mut image, 0x1060, 0x10A0);
        put(&mut image, 0x1064, 0x10A8);
        put(&mut image, 0x1068, 0x10B0);
        image[0x1080..0x1082].copy_from_slice(&1u16.to_le_bytes());
        image[0x1082..0x1084].copy_from_slice(&0u16.to_le_bytes());
        image[0x1084..0x1086].copy_from_slice(&2u16.to_le_bytes());
        image[0x10A0..0x10A6].copy_from_slice(b"Alpha\0");
        image[0x10A8..0x10AD].copy_from_slice(b"Beta\0");
        image[0x10B0..0x10B6].copy_from_slice(b"Gamma\0");
        image[0x10C0..0x10CA].copy_from_slice(b"other.fn\0\0");
        image
    }

    const BASE: u64 = 0x7FF0_0000_0000;

    fn reader(image: &[u8]) -> impl FnMut(u64, &mut [u8]) -> usize + '_ {
        move |va, buf| {
            let Some(offset) = va.checked_sub(BASE).and_then(|o| usize::try_from(o).ok()) else {
                return 0;
            };
            let Some(available) = image.get(offset..) else {
                return 0;
            };
            let count = available.len().min(buf.len());
            buf[..count].copy_from_slice(&available[..count]);
            count
        }
    }

    #[test]
    fn image_headers_read_entry_size_and_export_directory() {
        let image = image();
        assert_eq!(
            image_headers(&mut reader(&image), BASE),
            Some(ImageHeaders {
                entry_rva: 0x1234,
                size_of_image: 0x2000,
                export_rva: 0x1000,
                export_size: 0x200,
            })
        );
        let mut bad = image.clone();
        bad[0x80] = b'X';
        assert_eq!(image_headers(&mut reader(&bad), BASE), None);
        let mut far = image.clone();
        far[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert_eq!(image_headers(&mut reader(&far), BASE), None);
        assert_eq!(image_headers(&mut reader(&image[..0x90]), BASE), None);
    }

    #[test]
    fn exports_resolve_through_the_ordinal_table() {
        let image = image();
        assert_eq!(
            find_export(&mut reader(&image), BASE, "Alpha"),
            Some(BASE + 0x1600)
        );
        assert_eq!(
            find_export(&mut reader(&image), BASE, "Beta"),
            Some(BASE + 0x1500)
        );
        // A forwarder points inside the export directory.
        assert_eq!(find_export(&mut reader(&image), BASE, "Gamma"), None);
        // No prefix matches.
        assert_eq!(find_export(&mut reader(&image), BASE, "Alph"), None);
        assert_eq!(find_export(&mut reader(&image), BASE, "Alphas"), None);
        assert_eq!(find_export(&mut reader(&image), BASE, ""), None);
    }

    #[test]
    fn malformed_export_tables_resolve_nothing() {
        let image = image();
        // An ordinal past NumberOfFunctions.
        let mut bad = image.clone();
        bad[0x1080..0x1082].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(find_export(&mut reader(&bad), BASE, "Alpha"), None);
        // A name count beyond the cap.
        let mut bad = image.clone();
        bad[0x1018..0x101C].copy_from_slice(&(MAX_EXPORT_NAMES as u32 + 1).to_le_bytes());
        assert_eq!(find_export(&mut reader(&bad), BASE, "Alpha"), None);
        // A name table past the end of the image.
        let mut bad = image.clone();
        bad[0x1020..0x1024].copy_from_slice(&0x1FFEu32.to_le_bytes());
        assert_eq!(find_export(&mut reader(&bad), BASE, "Alpha"), None);
        // A truncated image.
        assert_eq!(
            find_export(&mut reader(&image[..0x1050]), BASE, "Beta"),
            None
        );
        // No export directory.
        let mut bad = image.clone();
        let optional = 0x80 + 24;
        bad[optional + 108..optional + 112].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(find_export(&mut reader(&bad), BASE, "Beta"), None);
    }

    #[test]
    fn module_tables_replace_by_base_and_cap_their_size() {
        let module = |base: u64, main: bool| ModuleInfo {
            base,
            size: 0x1000,
            path: None,
            main,
            loaded_seq: 0,
        };
        let mut table = ModuleTable::default();
        assert!(table.insert(module(0x1000, true)));
        assert!(table.insert(module(0x5000, false)));
        assert!(table.insert(ModuleInfo {
            size: 0x2000,
            ..module(0x5000, false)
        }));
        assert_eq!(table.as_slice().len(), 2);
        assert_eq!(table.containing(0x6800).map(|m| m.base), Some(0x5000));
        assert_eq!(table.main().map(|m| m.base), Some(0x1000));
        assert!(table.remove(0x5000).is_some());
        assert!(table.containing(0x6800).is_none());
        for index in 1..MAX_MODULES as u64 {
            assert!(table.insert(module(0x10_0000 * (index + 1), false)));
        }
        assert!(!table.insert(module(0xFFFF_0000, false)));
        assert_eq!(table.untracked(), 1);
    }
}
