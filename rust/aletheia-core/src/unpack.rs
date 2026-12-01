//! Dynamic unpack detection. Port of `aletheia/unpack.py`, extended.
//!
//! Spawns a target under the Win32 Debug API, single-steps from its entry
//! point, and stops at the first transfer of control that the pure stage
//! predicate in [`predicate`] (T01-P1) classifies as a candidate. Each
//! candidate needs one hard signal:
//!
//! 1. Committed executable `MEM_PRIVATE` or `MEM_MAPPED` memory outside
//!    every loaded module — the Themida-style dynamic buffer (canary's
//!    `VirtualAlloc(RWX)` jump) or an executable view.
//! 2. A main-image page that is either in a reserved-empty section
//!    (`SizeOfRawData == 0`) or changed since the entry breakpoint, where a
//!    SHA-256 per page of the entry section and the other writable executable
//!    sections (at most 16 MiB) is the baseline. Only the page `RIP` enters
//!    from another page is re-checked, so the unchanged UPX stub never fires
//!    one byte past its entry.
//! 3. (Lever 2, opt-in) A page that has been *written since load* per our
//!    guard-page write tracker, classified as a changed page — the general
//!    "OEP is wherever the loader dumped bytes" predicate.
//!
//! A transfer out of the entry section, `rsp` equal to its value at the
//! entry breakpoint, and an MZ/PE header at a private or mapped region's
//! allocation base raise the candidate's score. The run records the candidate
//! in `UnpackResult::candidates`; `oep` is its address.
//!
//! Stealth (Lever 1): before releasing the target, we patch its PEB so
//! the two cheapest anti-debug checks (`IsDebuggerPresent`, the
//! `NtGlobalFlag & 0x70` heap-flag pattern) return "no debugger". Handles
//! most malware samples and every classical packer's stub self-check.
//!
//! API surface (Lever 3, opt-in): we breakpoint `ntdll!NtAllocateVirtualMemory`,
//! `NtProtectVirtualMemory`, and `NtCreateThreadEx`, and record every
//! executable allocation, W-to-X protect flip, and thread spawn. These
//! events fill `UnpackResult::events`; the memory dump on a W-to-X flip
//! is what catches reflective loaders that never make a clean OEP jump.
//!
//! Windows-only (uses `windows-sys`). On other platforms this module still
//! compiles as a `#[cfg]` stub that returns `NotSupported`.
//!
//! The private executable predicate follows `aletheia/unpack.py`. The native
//! debugger adds the mapped-view and in-image predicates described above.
//!
//! Every run reports `UnpackResult::steps` and a [`StepProfile`]: steps by
//! region class, `rep` iterations, debug events by code, wait timeouts, and
//! the time spent reading `RIP`, querying regions, matching packer targets,
//! setting the trap flag, and waiting on the target (T01-P6). The timeout and
//! step-budget reasons name the step count.

use serde::{Deserialize, Serialize};

#[cfg(any(windows, test))]
mod capture;
pub mod predicate;
pub mod profile;
// The byte-baseline predicate the stage predicate replaced; its tests stay.
#[cfg(test)]
mod targets;

pub use predicate::StageCandidate;
pub use profile::StepProfile;

#[derive(Debug)]
pub struct EntryCapture {
    pub artifact: Vec<u8>,
    pub entry_va: u64,
    pub payload_bytes: usize,
    pub partial: bool,
}

#[derive(Debug)]
pub struct CapturedUnpackRun {
    pub result: UnpackResult,
    pub capture: Result<Option<EntryCapture>, String>,
}

/// Result of a dynamic-unpack run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackResult {
    /// True iff any fire predicate matched (see module docs for the three
    /// predicates and their reason strings).
    pub detected: bool,
    /// Candidate OEP (absolute address) when `detected`.
    pub oep: Option<u64>,
    /// Main image base (for OEP → RVA conversion by the caller).
    pub main_base: u64,
    /// Guest process exit code (once terminated).
    pub exit_code: Option<u32>,
    /// True when the step budget was exhausted without detecting.
    pub gave_up: bool,
    /// Reason for the outcome (info string; not machine-parsed).
    pub reason: String,
    /// Observations from API hooks and guard-page tracking. See
    /// `UnpackEvent`. Empty when the corresponding lever is disabled.
    pub events: Vec<UnpackEvent>,
    /// Single steps counted on the stepping thread before the run ended.
    #[serde(default)]
    pub steps: u32,
    /// Where the run spent its steps and time. `None` in results written
    /// before the profile existed.
    #[serde(default)]
    pub profile: Option<StepProfile>,
    /// Stage candidates the predicate scored, in order, at most
    /// [`predicate::MAX_CANDIDATES`]. The loop stops at the first, so `oep`
    /// is its address. Empty in results written before T01-P1.
    #[serde(default)]
    pub candidates: Vec<StageCandidate>,
}

/// Options tuning a run. Defaults match `aletheia/unpack.py` plus the
/// three levers landed above the Python baseline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackOptions {
    pub max_steps: u32,
    pub timeout_ms: u32,
    /// Lever 1. Patch the target's `PEB.BeingDebugged` and
    /// `PEB.NtGlobalFlag` before releasing execution, so cheap anti-debug
    /// checks return "no debugger". Default on. Turn off only when
    /// diffing a run against a naked-debugger baseline.
    pub anti_anti_debug: bool,
    /// Lever 2. Install `PAGE_GUARD` on every executable page and track
    /// which pages get written to before executed. Adds "page was written
    /// since load" as a third fire predicate. **Default off**: this
    /// predicate is aimed at packers that unpack into an in-image page
    /// with no static tell (rare — every UPX/ASPack-family target we've
    /// hit is already caught by the packer-target predicate). When both
    /// `guard_pages` and `api_hooks` are enabled they share the BP replant
    /// pool and can double-plant a `0xCC`, so keep at most one on at a
    /// time. Enable this one when the packer-target predicate came up
    /// empty on a known-packed sample.
    pub guard_pages: bool,
    /// Lever 3. Breakpoint `NtAllocateVirtualMemory`,
    /// `NtProtectVirtualMemory`, `NtCreateThreadEx` in ntdll and record
    /// every executable-relevant call in `UnpackResult::events`. Default on.
    pub api_hooks: bool,
}
impl Default for UnpackOptions {
    fn default() -> Self {
        Self {
            max_steps: 200_000,
            timeout_ms: 30_000,
            anti_anti_debug: true,
            guard_pages: false,
            api_hooks: true,
        }
    }
}

/// One observation from an API-hook trigger or a guard-page write.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum UnpackEvent {
    /// `NtAllocateVirtualMemory` returned an executable region.
    Alloc { addr: u64, size: u64, protect: u32 },
    /// `NtProtectVirtualMemory` flipped a region to executable. `dumped`
    /// is a small hex-preview of the first 64 bytes right before the flip.
    ProtectFlipToX {
        addr: u64,
        size: u64,
        old_protect: u32,
        new_protect: u32,
        dumped: String,
    },
    /// `NtCreateThreadEx` spawned a thread whose entry sits in a
    /// non-image page (reflective loader signal).
    ThreadFromNonImage { start: u64 },
    /// A guard-page write fault (Lever 2) noted a write into a page that
    /// later gets executed. The event stays a note; the fire happens on
    /// the execution side.
    Wrote { page: u64 },
}

#[derive(Debug, thiserror::Error)]
pub enum UnpackError {
    #[error("dynamic unpack is Windows-only")]
    NotSupported,
    #[error("CreateProcess failed: {0}")]
    CreateProcess(String),
    #[error("Win32 error: {0}")]
    Win32(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("capture requires a preflight sample SHA-256")]
    InvalidCaptureIdentity,
}

/// Run `command` under the debugger. `command` is a full command line
/// (e.g. `"C:\\path\\to\\sample.exe"`).
pub fn run_unpack(command: &str, opts: &UnpackOptions) -> Result<UnpackResult, UnpackError> {
    #[cfg(target_os = "windows")]
    {
        win::run_unpack_impl(command, opts, None).map(|run| run.result)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (command, opts);
        Err(UnpackError::NotSupported)
    }
}

/// Capture the observed executable entry region of the already-debugged process.
/// The parent digest describes the caller's preflight bytes.
pub fn run_unpack_with_capture(
    command: &str,
    opts: &UnpackOptions,
    parent_sha256: &str,
) -> Result<CapturedUnpackRun, UnpackError> {
    if parent_sha256.len() != 64 || !parent_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(UnpackError::InvalidCaptureIdentity);
    }
    #[cfg(windows)]
    {
        win::run_unpack_impl(command, opts, Some(parent_sha256))
    }
    #[cfg(not(windows))]
    {
        let _ = (command, opts);
        Err(UnpackError::NotSupported)
    }
}

// ---------------------------------------------------------------------------
// Windows implementation
// ---------------------------------------------------------------------------
#[cfg(target_os = "windows")]
mod win {
    use super::predicate::{
        Layout, MAX_CANDIDATES, ModuleRange, RegionInfo, StageTracker, Step, TargetMemory,
        in_any_module,
    };
    use super::profile::{self, Phase, StepClass, StepRecorder};
    use super::*;
    use std::collections::HashMap;
    use std::mem::MaybeUninit;
    use std::ops::Range;
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{
        BOOL, CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_ACCESS_VIOLATION,
        EXCEPTION_BREAKPOINT, EXCEPTION_SINGLE_STEP, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT, CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, ContinueDebugEvent,
        DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT,
        GetThreadContext, LOAD_DLL_DEBUG_EVENT, OUTPUT_DEBUG_STRING_EVENT, RIP_EVENT,
        ReadProcessMemory, SetThreadContext, UNLOAD_DLL_DEBUG_EVENT, WaitForDebugEvent,
        WriteProcessMemory,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY, PAGE_READWRITE,
        PAGE_WRITECOPY, VirtualProtectEx, VirtualQueryEx,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, DEBUG_ONLY_THIS_PROCESS, OpenThread, PROCESS_BASIC_INFORMATION,
        PROCESS_INFORMATION, STARTUPINFOW, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
        THREAD_SUSPEND_RESUME, TerminateProcess,
    };

    // NtQueryInformationProcess isn't re-exported through windows-sys; declare
    // it against ntdll directly. Same for the NTSTATUS-style guard-page code.
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            ProcessHandle: HANDLE,
            ProcessInformationClass: u32,
            ProcessInformation: *mut core::ffi::c_void,
            ProcessInformationLength: u32,
            ReturnLength: *mut u32,
        ) -> i32;
    }
    const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
    /// Guest wrote to a page we had `PAGE_GUARD` on.
    const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x80000001;
    const PAGE_SIZE: u64 = 0x1000;

    // CONTEXT flags (Win SDK constants).
    const CONTEXT_AMD64: u32 = 0x0010_0000;
    const CONTEXT_CONTROL: u32 = CONTEXT_AMD64 | 0x1;
    const CONTEXT_INTEGER: u32 = CONTEXT_AMD64 | 0x2;
    const CONTEXT_ALL: u32 = CONTEXT_CONTROL | CONTEXT_INTEGER | (CONTEXT_AMD64 | 0x4);
    const TRAP_FLAG: u32 = 0x100;

    // The step profile buckets debug events by these codes without windows-sys.
    const _: () = assert!(
        EXCEPTION_DEBUG_EVENT == profile::EXCEPTION_DEBUG_EVENT
            && CREATE_THREAD_DEBUG_EVENT == profile::CREATE_THREAD_DEBUG_EVENT
            && CREATE_PROCESS_DEBUG_EVENT == profile::CREATE_PROCESS_DEBUG_EVENT
            && EXIT_THREAD_DEBUG_EVENT == profile::EXIT_THREAD_DEBUG_EVENT
            && EXIT_PROCESS_DEBUG_EVENT == profile::EXIT_PROCESS_DEBUG_EVENT
            && LOAD_DLL_DEBUG_EVENT == profile::LOAD_DLL_DEBUG_EVENT
            && UNLOAD_DLL_DEBUG_EVENT == profile::UNLOAD_DLL_DEBUG_EVENT
            && OUTPUT_DEBUG_STRING_EVENT == profile::OUTPUT_DEBUG_STRING_EVENT
            && RIP_EVENT == profile::RIP_EVENT
    );

    /// Adds the time since `clock` to `phase` and restarts `clock`.
    fn lap(recorder: &mut StepRecorder, phase: Phase, clock: &mut Instant) {
        let now = Instant::now();
        recorder.phase(phase, now.duration_since(*clock));
        *clock = now;
    }

    /// Aligned CONTEXT record: the x64 CONTEXT is 1232 bytes and must be
    /// 16-byte aligned. We allocate a padded buffer and slice out the CONTEXT.
    #[repr(align(16))]
    struct AlignedContext([u8; 1232]);
    impl AlignedContext {
        fn new() -> Self {
            Self([0u8; 1232])
        }
        unsafe fn as_ctx(&self) -> *const CONTEXT {
            self.0.as_ptr() as *const CONTEXT
        }
        unsafe fn as_ctx_mut(&mut self) -> *mut CONTEXT {
            self.0.as_mut_ptr() as *mut CONTEXT
        }
    }

    /// A loaded module range `[base, base + size)`.
    #[derive(Debug, Clone, Copy)]
    struct ImageRange {
        base: u64,
        size: u64,
    }

    /// The debuggee as the stage predicate reads it.
    struct TargetProcess {
        hproc: HANDLE,
        main_base: u64,
    }

    impl TargetMemory for TargetProcess {
        fn region(&mut self, address: u64) -> RegionInfo {
            query_region(self.hproc, address)
        }

        fn read_image(&mut self, address: u64, bytes: &mut [u8]) -> usize {
            read_capture_image_page(self.hproc, self.main_base, address, bytes).count
        }

        fn read(&mut self, address: u64, bytes: &mut [u8]) -> usize {
            read_capture_bytes(self.hproc, address, bytes)
        }
    }

    pub fn run_unpack_impl(
        command: &str,
        opts: &UnpackOptions,
        capture_parent: Option<&str>,
    ) -> Result<CapturedUnpackRun, UnpackError> {
        // ---- 1. Spawn the target under the Debug API ----
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let mut cmdline: Vec<u16> = command.encode_utf16().collect();
        cmdline.push(0);

        let ok: BOOL = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmdline.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DEBUG_ONLY_THIS_PROCESS,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            let e = unsafe { GetLastError() };
            let hint = match e {
                193 => {
                    " — ERROR_BAD_EXE_FORMAT: not a runnable Win32 EXE. \
                        Common causes: file is a DLL (not directly runnable — needs rundll32.exe), \
                        a driver (.sys — loads via SCM only), a 16-bit binary, \
                        or the wrong architecture for this Windows install."
                }
                2 => {
                    " — ERROR_FILE_NOT_FOUND: the path doesn't resolve. \
                        Check quoting / drive letter."
                }
                5 => {
                    " — ERROR_ACCESS_DENIED: the file is present but Windows \
                        refused to launch it. AV / SmartScreen / MOTW are the \
                        usual suspects; try 'Unblock' in file Properties."
                }
                740 => {
                    " — ERROR_ELEVATION_REQUIRED: the EXE's manifest requests \
                        admin. Aletheia can't self-elevate — relaunch elevated."
                }
                _ => "",
            };
            return Err(UnpackError::CreateProcess(format!(
                "last err = {} ({}){}",
                e, command, hint
            )));
        }
        let hproc = pi.hProcess;

        // ---- 2. Bookkeeping ----
        let mut modules: HashMap<u64, ImageRange> = HashMap::new();
        // The stage predicate's state; replaced at process create.
        let mut tracker = StageTracker::default();
        let mut candidates: Vec<StageCandidate> = Vec::new();
        let mut main_base: u64 = 0;
        let mut main_image: Range<u64> = 0..0;
        let mut recorder = StepRecorder::new();
        let mut entry_bp_saved: Option<(u64, u8)> = None; // (addr, saved byte)
        // API-hook breakpoints keyed by address -> (function label, saved byte).
        let mut api_bps: HashMap<u64, (&'static str, u8)> = HashMap::new();
        // Pending step-over of a restored API BP: (addr, orig_byte, label, tid).
        let mut api_step_over: Option<(u64, u8, &'static str, u32)> = None;
        // Pages we've seen written since load. Used by Lever 2's "written
        // then executed" fire predicate. Keyed by page-aligned base.
        let mut written_pages: std::collections::HashSet<u64> = std::collections::HashSet::new();
        // Pending re-arm of PAGE_GUARD on the page we just faulted from
        // (guard clears itself once fired). We re-arm after the single-step.
        let mut guard_rearm: Option<u64> = None;
        let mut stepping_tid: Option<u32> = None;
        let mut step_count: u32 = 0;
        let mut detected: bool = false;
        let mut oep: Option<u64> = None;
        let mut exit_code: Option<u32> = None;
        let mut reason = String::new();
        let mut events: Vec<UnpackEvent> = Vec::new();
        let mut capture = Ok(None);
        let mut capture_event = None;

        let started = Instant::now();
        let mut result_ready = false;
        let mut running = true;

        // ---- 3. Debug event loop ----
        while running {
            if started.elapsed().as_millis() as u32 > opts.timeout_ms {
                reason = profile::timeout_reason(opts.timeout_ms, step_count);
                unsafe { TerminateProcess(hproc, 1) };
                break;
            }

            let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };
            let mut phase_clock = Instant::now();
            let waited = unsafe { WaitForDebugEvent(&mut ev, 100) };
            if waited == 0 {
                lap(&mut recorder, Phase::WaitIdle, &mut phase_clock);
                recorder.wait_timeout();
                continue;
            }
            lap(&mut recorder, Phase::WaitContinue, &mut phase_clock);
            recorder.debug_event(ev.dwDebugEventCode);

            let mut continue_status = DBG_CONTINUE;

            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = unsafe { &ev.u.CreateProcessInfo };
                    main_base = info.lpBaseOfImage as u64;
                    let img_size = read_image_size(hproc, main_base);
                    main_image = main_base..main_base.saturating_add(img_size);
                    modules.insert(
                        main_base,
                        ImageRange {
                            base: main_base,
                            size: img_size,
                        },
                    );

                    // Read the main image's section table for the stage
                    // predicate (UPX0-style reserved holes, RWX sections, the
                    // entry section). Cheap: one ReadProcessMemory of the
                    // headers, done once at process create. Unreadable
                    // headers leave only the outside-module signals.
                    let layout =
                        read_layout(hproc, main_base, img_size).unwrap_or_else(|| Layout {
                            image: main_image.clone(),
                            ..Layout::default()
                        });
                    tracker = StageTracker::new(layout);

                    // Lever 1: patch PEB.BeingDebugged + PEB.NtGlobalFlag so
                    // IsDebuggerPresent-class checks return "no debugger".
                    if opts.anti_anti_debug {
                        apply_anti_debug_patches(hproc);
                    }

                    // Lever 2: arm PAGE_GUARD on every executable page in
                    // the main image so we can note writes into them.
                    if opts.guard_pages {
                        arm_guard_pages(hproc, main_base, img_size, tracker.layout());
                    }

                    // Set a one-shot 0xCC breakpoint at the entry point so we
                    // start stepping from a clean in-image moment.
                    let entry = read_entry_point(hproc, main_base);
                    if entry != 0
                        && let Some(orig) = write_int3(hproc, entry)
                    {
                        entry_bp_saved = Some((entry, orig));
                    }
                    if !info.hFile.is_null() && info.hFile != INVALID_HANDLE_VALUE {
                        unsafe { CloseHandle(info.hFile) };
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let dll = unsafe { &ev.u.LoadDll };
                    let base = dll.lpBaseOfDll as u64;
                    let sz = read_image_size(hproc, base);
                    modules.insert(base, ImageRange { base, size: sz });
                    // Lever 3: as soon as ntdll shows up, drop 0xCC on the
                    // three functions we care about so we get a callback on
                    // every executable-relevant allocation, protect-flip,
                    // and thread spawn.
                    if opts.api_hooks && api_bps.is_empty() && looks_like_ntdll(hproc, base, sz) {
                        for name in [
                            "NtAllocateVirtualMemory",
                            "NtProtectVirtualMemory",
                            "NtCreateThreadEx",
                        ] {
                            if let Some(addr) = resolve_export(hproc, base, name)
                                && let Some(orig) = write_int3(hproc, addr)
                            {
                                // Leak-shaped &'static comes from the array literal above.
                                let static_name: &'static str = match name {
                                    "NtAllocateVirtualMemory" => "NtAllocateVirtualMemory",
                                    "NtProtectVirtualMemory" => "NtProtectVirtualMemory",
                                    "NtCreateThreadEx" => "NtCreateThreadEx",
                                    _ => "?",
                                };
                                api_bps.insert(addr, (static_name, orig));
                            }
                        }
                    }
                    if !dll.hFile.is_null() && dll.hFile != INVALID_HANDLE_VALUE {
                        unsafe { CloseHandle(dll.hFile) };
                    }
                }
                UNLOAD_DLL_DEBUG_EVENT => {
                    let base = unsafe { ev.u.UnloadDll.lpBaseOfDll as u64 };
                    modules.remove(&base);
                }
                EXCEPTION_DEBUG_EVENT => {
                    let er = unsafe { &ev.u.Exception.ExceptionRecord };
                    let code: u32 = er.ExceptionCode as u32;
                    let fault_addr = er.ExceptionAddress as u64;

                    // ---- Lever 3: API breakpoint hit ----
                    if code == EXCEPTION_BREAKPOINT as u32 && api_bps.contains_key(&fault_addr) {
                        let (label, orig) = *api_bps.get(&fault_addr).unwrap();
                        // Snapshot register-passed args (x64 stdcall) BEFORE
                        // we let the function run, so we can characterize the
                        // requested region. Actual return value isn't easy to
                        // grab (we'd need a second BP on the caller's return
                        // address); we settle for intent + region.
                        if let Some(ev_out) = read_api_call(hproc, ev.dwThreadId, label) {
                            events.push(ev_out);
                        }
                        // Restore the original byte, rewind RIP, single-step
                        // past that instruction, then we'll re-plant the BP.
                        // Adopt this thread as the stepping thread so the
                        // follow-up SINGLE_STEP gets recognized as ours
                        // even when the first API hit lands before the
                        // entry BP has fired (loader activity is the usual
                        // case for NtAllocateVirtualMemory).
                        write_byte(hproc, fault_addr, orig);
                        rewind_and_set_trap(ev.dwThreadId, fault_addr);
                        api_step_over = Some((fault_addr, 0xCC, label, ev.dwThreadId));
                        stepping_tid = Some(ev.dwThreadId);
                        api_bps.remove(&fault_addr);
                    }
                    // ---- Lever 2: guard-page violation ----
                    else if code == STATUS_GUARD_PAGE_VIOLATION && opts.guard_pages {
                        // ExceptionInformation[0] = access type (0=read, 1=write, 8=exec)
                        // ExceptionInformation[1] = fault address inside the page.
                        let access = er.ExceptionInformation[0] as u64;
                        let page_addr = (er.ExceptionInformation[1] as u64) & !(PAGE_SIZE - 1);
                        if access == 1 {
                            // Write into a guarded page. Note it, re-arm the
                            // guard after we single-step past this write.
                            if !written_pages.contains(&page_addr) {
                                written_pages.insert(page_addr);
                                events.push(UnpackEvent::Wrote { page: page_addr });
                            }
                        } else if access == 8 && written_pages.contains(&page_addr) {
                            // Execution reached a page that was written since
                            // load. That's the general OEP predicate; the
                            // stage predicate scores it as a changed page.
                            let address = er.ExceptionInformation[1] as u64;
                            let executed = Step {
                                thread: ev.dwThreadId,
                                rip: address,
                                rsp: read_rip_rsp(ev.dwThreadId).map_or(0, |(_, rsp)| rsp),
                                in_module: is_image_address(&modules, address),
                            };
                            let mut memory = TargetProcess { hproc, main_base };
                            if let Some(candidate) =
                                tracker.written_page_executed(executed, &mut memory)
                            {
                                detected = true;
                                oep = Some(candidate.va);
                                reason = candidate.reason(main_base);
                                capture_event = Some(candidate.trigger.event());
                                if candidates.len() < MAX_CANDIDATES {
                                    candidates.push(candidate);
                                }
                                result_ready = true;
                            }
                        }
                        // In all cases the guard clears once, so re-arm it
                        // after we single-step past this instruction.
                        guard_rearm = Some(page_addr);
                        if !result_ready {
                            set_trap_flag(ev.dwThreadId);
                            stepping_tid = Some(ev.dwThreadId);
                        }
                    } else if code == EXCEPTION_BREAKPOINT as u32
                        && entry_bp_saved.is_some_and(|(a, _)| a == fault_addr)
                    {
                        // Entry breakpoint hit. Restore the byte, arm the
                        // stage predicate's page baseline and entry rsp,
                        // rewind RIP, set the trap flag, start stepping.
                        let (addr, orig) = entry_bp_saved.take().unwrap();
                        if write_byte(hproc, addr, orig) {
                            let entry_rsp = read_rip_rsp(ev.dwThreadId).map(|(_, rsp)| rsp);
                            let mut memory = TargetProcess { hproc, main_base };
                            tracker.arm(ev.dwThreadId, addr, entry_rsp, &mut memory);
                        }
                        rewind_and_set_trap(ev.dwThreadId, addr);
                        stepping_tid = Some(ev.dwThreadId);
                    } else if code == EXCEPTION_SINGLE_STEP as u32
                        && stepping_tid == Some(ev.dwThreadId)
                    {
                        step_count += 1;
                        let mut phase_clock = Instant::now();
                        let (rip, rsp) = read_rip_rsp(ev.dwThreadId).unwrap_or((0, 0));
                        lap(&mut recorder, Phase::ReadRip, &mut phase_clock);
                        // Outside every module the region is queried once,
                        // for the profile class and the stage predicate.
                        let mut memory = TargetProcess { hproc, main_base };
                        let in_module = is_image_address(&modules, rip);
                        let region = (!in_module).then(|| memory.region(rip));
                        let class = StepClass::of(
                            rip,
                            &main_image,
                            |rip| tracker.layout().in_target(rip),
                            in_module,
                            region.is_some_and(|region| region.is_private_executable()),
                        );
                        lap(&mut recorder, Phase::RegionQuery, &mut phase_clock);
                        recorder.step(ev.dwThreadId, rip, class, |address, bytes| {
                            read_capture_bytes(hproc, address, bytes)
                        });
                        lap(&mut recorder, Phase::RepCheck, &mut phase_clock);
                        let stepped = Step {
                            thread: ev.dwThreadId,
                            rip,
                            rsp,
                            in_module,
                        };
                        let candidate = tracker.step(stepped, region, &mut memory);
                        lap(&mut recorder, Phase::TargetMatch, &mut phase_clock);
                        if let Some(candidate) = candidate {
                            detected = true;
                            oep = Some(candidate.va);
                            reason = candidate.reason(main_base);
                            capture_event = Some(candidate.trigger.event());
                            if candidates.len() < MAX_CANDIDATES {
                                candidates.push(candidate);
                            }
                            result_ready = true;
                        } else if step_count >= opts.max_steps {
                            reason = profile::step_budget_reason(opts.max_steps, step_count);
                            unsafe { TerminateProcess(hproc, 0) };
                            result_ready = true;
                        } else {
                            // Between stops we may need to re-plant an API
                            // breakpoint we just stepped over, and/or re-arm
                            // a guard page whose fault cleared it.
                            let just_stepped_api = api_step_over.is_some();
                            if let Some((addr, _orig, label, _tid)) = api_step_over.take()
                                && let Some(new_orig) = write_int3(hproc, addr)
                            {
                                api_bps.insert(addr, (label, new_orig));
                            }
                            if let Some(page) = guard_rearm.take() {
                                arm_page_guard(hproc, page);
                            }
                            // While the entry breakpoint is pending, an API BP
                            // step-over should not induce continuous stepping
                            // through the loader (that burns the whole step
                            // budget in ntdll before main() even runs). The
                            // entry BP itself will re-engage stepping.
                            if just_stepped_api && entry_bp_saved.is_some() {
                                // clear stepping_tid so unrelated SINGLE_STEPs
                                // aren't misread as ours
                                stepping_tid = None;
                            } else {
                                let mut phase_clock = Instant::now();
                                set_trap_flag(ev.dwThreadId);
                                lap(&mut recorder, Phase::SetTrap, &mut phase_clock);
                            }
                        }
                    } else if code == EXCEPTION_ACCESS_VIOLATION as u32 {
                        continue_status = DBG_EXCEPTION_NOT_HANDLED;
                        recorder.exception_passed(code);
                    } else if code != EXCEPTION_BREAKPOINT as u32 {
                        // pass everything else back to the debuggee
                        if code == EXCEPTION_SINGLE_STEP as u32 {
                            recorder.foreign_single_step();
                        }
                        continue_status = DBG_EXCEPTION_NOT_HANDLED;
                        recorder.exception_passed(code);
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    exit_code = Some(unsafe { ev.u.ExitProcess.dwExitCode });
                    running = false;
                    if reason.is_empty() {
                        reason = "process exited without triggering detection".to_string();
                    }
                }
                CREATE_THREAD_DEBUG_EVENT
                | EXIT_THREAD_DEBUG_EVENT
                | OUTPUT_DEBUG_STRING_EVENT
                | RIP_EVENT => {}
                _ => {}
            }

            if result_ready && let (Some(entry), Some(event)) = (oep, capture_event) {
                // The detection event keeps the debuggee stopped until we continue it.
                if let Some(parent) = capture_parent {
                    let mut images: Vec<_> = modules
                        .values()
                        .map(|image| (image.base, image.size))
                        .collect();
                    images.sort_unstable();
                    capture =
                        capture_entry(hproc, entry, event, parent, main_base, &images).map(Some);
                }
                unsafe { TerminateProcess(hproc, 0) };
            }
            let mut phase_clock = Instant::now();
            unsafe { ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continue_status) };
            lap(&mut recorder, Phase::WaitContinue, &mut phase_clock);
            if result_ready {
                running = false;
            }
        }

        let elapsed = started.elapsed();
        unsafe {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        let result = UnpackResult {
            detected,
            oep,
            main_base,
            exit_code,
            gave_up: !detected && step_count >= opts.max_steps,
            reason,
            events,
            steps: step_count,
            profile: Some(recorder.finish(elapsed)),
            candidates,
        };
        Ok(CapturedUnpackRun { result, capture })
    }

    fn capture_entry(
        hproc: HANDLE,
        entry: u64,
        event: &str,
        parent_sha256: &str,
        main_base: u64,
        images: &[(u64, u64)],
    ) -> Result<EntryCapture, String> {
        let mut info = MaybeUninit::<MEMORY_BASIC_INFORMATION>::uninit();
        let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let address =
            usize::try_from(entry).map_err(|_| "The observed entry address is unsupported.")?;
        let result = unsafe { VirtualQueryEx(hproc, address as _, info.as_mut_ptr(), size) };
        if result < size {
            return Err("The observed entry's memory region could not be queried.".into());
        }
        let info = unsafe { info.assume_init() };
        let protection = info.Protect & 0xff;
        if info.State != MEM_COMMIT
            || info.Protect & PAGE_GUARD != 0
            || !matches!(
                protection,
                PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
        {
            return Err("The observed entry has no readable, unguarded executable mapping.".into());
        }
        let base = info.BaseAddress as u64;
        let end = base
            .checked_add(info.RegionSize as u64)
            .ok_or("The observed memory region exceeds the address range.")?;
        capture::encode_entry_region(
            base..end,
            entry,
            matches!(protection, PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY),
            event,
            parent_sha256,
            |address, bytes| read_capture_bytes(hproc, address, bytes),
            |mappings, payload| {
                capture::imports::collect(
                    mappings,
                    payload,
                    main_base,
                    images,
                    |base, address, bytes| read_capture_image_page(hproc, base, address, bytes),
                )
            },
        )
    }

    fn read_capture_bytes(hproc: HANDLE, address: u64, bytes: &mut [u8]) -> usize {
        let mut count = 0;
        let ok = unsafe {
            ReadProcessMemory(
                hproc,
                address as _,
                bytes.as_mut_ptr().cast(),
                bytes.len(),
                &mut count,
            )
        };
        if ok != 0 { count } else { 0 }
    }

    fn read_capture_image_page(
        hproc: HANDLE,
        base: u64,
        address: u64,
        bytes: &mut [u8],
    ) -> capture::imports::ReadPage {
        use capture::imports::ReadPage;

        let mut info = MaybeUninit::<MEMORY_BASIC_INFORMATION>::uninit();
        let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        if unsafe { VirtualQueryEx(hproc, address as _, info.as_mut_ptr(), size) } < size {
            return ReadPage::default();
        }
        let info = unsafe { info.assume_init() };
        if info.State != MEM_COMMIT
            || info.Type != MEM_IMAGE
            || info.AllocationBase as u64 != base
            || info.Protect & PAGE_GUARD != 0
            || address
                .checked_add(bytes.len() as u64)
                .zip((info.BaseAddress as u64).checked_add(info.RegionSize as u64))
                .is_none_or(|(end, stop)| end > stop)
        {
            return ReadPage::default();
        }
        let protection = info.Protect & 0xff;
        let readable = matches!(
            protection,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        );
        let writable = matches!(
            protection,
            PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        );
        let executable = matches!(
            protection,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        );
        ReadPage {
            count: if readable {
                read_capture_bytes(hproc, address, bytes)
            } else {
                0
            },
            readable,
            writable,
            executable,
        }
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    #[test]
    fn windows_capture_reads_an_executable_region_in_the_test_process() {
        use crate::cancellation::Cancellation;
        use crate::recovered::Snapshot;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        let entry = capture_entry as *const () as usize as u64;
        let capture = capture_entry(
            unsafe { GetCurrentProcess() },
            entry,
            "test process",
            &"a".repeat(64),
            0,
            &[],
        )
        .unwrap();
        assert!(capture.payload_bytes > 0);
        let snapshot = Snapshot::from_bytes(capture.artifact, Cancellation::NEVER).unwrap();
        let disassembly = snapshot
            .disassemble(entry, 1, false, Cancellation::NEVER)
            .unwrap();
        assert_eq!(disassembly.instructions[0].address, entry);
        let provenance = snapshot.metadata().manifest.capture.as_ref().unwrap();
        assert_eq!(provenance.observed_entry_va, Some(entry));
        assert_eq!(
            provenance.parent_sha256.as_deref(),
            Some("a".repeat(64).as_str())
        );
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    #[test]
    fn windows_capture_reconstructs_imports_from_its_own_loaded_images() {
        use crate::cancellation::Cancellation;
        use crate::recovered::{Coverage, Snapshot, imports::Status};
        use windows_sys::Win32::System::ProcessStatus::K32EnumProcessModules;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        let hproc = unsafe { GetCurrentProcess() };
        let mut handles = [std::ptr::null_mut(); 128];
        let buffer_bytes = std::mem::size_of_val(&handles) as u32;
        let mut required_bytes = 0;
        assert_ne!(
            unsafe {
                K32EnumProcessModules(
                    hproc,
                    handles.as_mut_ptr(),
                    buffer_bytes,
                    &mut required_bytes,
                )
            },
            0
        );
        assert!(required_bytes <= buffer_bytes);
        let mut images: Vec<_> = handles
            .into_iter()
            .filter(|handle| !handle.is_null())
            .map(|handle| {
                let base = handle as u64;
                (base, read_image_size(hproc, base))
            })
            .filter(|&(_, size)| size != 0)
            .collect();
        images.sort_unstable();
        let entry = capture_entry as *const () as usize as u64;
        let main_base = images
            .iter()
            .find_map(|&(base, size)| (base..base + size).contains(&entry).then_some(base))
            .unwrap();
        let capture = capture_entry(
            hproc,
            entry,
            "test process imports",
            &"a".repeat(64),
            main_base,
            &images,
        )
        .unwrap();
        let snapshot = Snapshot::from_bytes(capture.artifact, Cancellation::NEVER).unwrap();
        let metadata = snapshot.metadata();
        let imports = &metadata.manifest.imports;
        assert_eq!(imports.coverage, Coverage::Partial);
        assert!(!imports.reconstruction.as_ref().unwrap().modules.is_empty());
        let resolved = metadata
            .reconstructed_imports
            .iter()
            .filter(|entry| entry.status == Status::ExactExport)
            .count();
        assert!(resolved > 0);
        assert!(metadata.payload_bytes > capture.payload_bytes);
        println!(
            "{} original IAT slots, {resolved} exact exports",
            metadata.reconstructed_imports.len()
        );
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    fn assert_step_profile(result: &UnpackResult) {
        let profile = result
            .profile
            .as_ref()
            .expect("every run reports a step profile");
        assert!(result.steps > 0, "{}", result.reason);
        assert_eq!(profile.steps, u64::from(result.steps));
        assert_eq!(profile.steps_by_class.total(), profile.steps);
        assert!(profile.rep_steps < profile.steps);
        assert!(profile.debug_events_by_code.exception >= profile.steps);
        assert_eq!(profile.debug_events_by_code.create_process, 1);
        assert_eq!(profile.last_thread.is_some(), profile.steps > 0);
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    #[test]
    fn windows_step_profile_accounts_for_a_step_budget_stop_on_cmd() {
        // A system image stepped from its entry; its startup outlasts the budget.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let cmd = std::path::Path::new(&root).join("System32").join("cmd.exe");
        let options = UnpackOptions {
            max_steps: 2_000,
            timeout_ms: 30_000,
            anti_anti_debug: false,
            guard_pages: false,
            api_hooks: false,
        };
        let command = format!("\"{}\" /c exit 7", cmd.display());
        let result = run_unpack_impl(&command, &options, None).unwrap().result;
        assert_step_profile(&result);
        let profile = result.profile.as_ref().unwrap();
        assert!(profile.micros_by_phase.wait_continue > 0);
        assert!(result.gave_up && !result.detected, "{}", result.reason);
        assert_eq!(result.steps, options.max_steps);
        assert_eq!(
            result.reason,
            "step budget (2000) exhausted after 2000 steps; no unpacked payload observed"
        );
        println!("{}", serde_json::to_string(&result).unwrap());
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    #[test]
    fn windows_timeout_stop_reports_the_limit_and_the_step_count_on_cmd() {
        // A 1 ms limit stops the loop at its first check after 2 ms. A system
        // image stepped from its entry, with no step budget, cannot reach its
        // exit event by then. The limit differs from the usual step count
        // (0, still in the loader), so swapped arguments fail too.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let cmd = std::path::Path::new(&root).join("System32").join("cmd.exe");
        let options = UnpackOptions {
            max_steps: u32::MAX,
            timeout_ms: 1,
            anti_anti_debug: false,
            guard_pages: false,
            api_hooks: false,
        };
        let command = format!("\"{}\" /c exit 7", cmd.display());
        let result = run_unpack_impl(&command, &options, None).unwrap().result;
        assert!(!result.detected && !result.gave_up, "{}", result.reason);
        assert_eq!(result.exit_code, None, "{}", result.reason);
        assert_eq!(
            result.reason,
            format!("timeout after 1 ms ({} steps)", result.steps)
        );
        let profile = result
            .profile
            .as_ref()
            .expect("a timeout reports a profile");
        assert_eq!(profile.steps, u64::from(result.steps));
        assert_eq!(profile.steps_by_class.total(), profile.steps);
        assert_eq!(profile.debug_events_by_code.exit_process, 0);
        println!("{}", serde_json::to_string(&result).unwrap());
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    #[test]
    #[ignore = "executes the local canary builds named by ALETHEIA_TEST_RAW_CANARY and \
                ALETHEIA_TEST_UPX_CANARY; run only in a disposable guest"]
    fn windows_step_profile_accounts_for_every_step_on_the_local_canaries() {
        for variable in ["ALETHEIA_TEST_RAW_CANARY", "ALETHEIA_TEST_UPX_CANARY"] {
            let path = std::env::var_os(variable)
                .unwrap_or_else(|| panic!("set {variable} to a local canary build"));
            // The configuration of the 2026-11-26 Sandbox handoff run.
            let options = UnpackOptions {
                max_steps: 800_000,
                timeout_ms: 90_000,
                anti_anti_debug: false,
                guard_pages: false,
                api_hooks: false,
            };
            let command = format!("\"{}\"", std::path::Path::new(&path).display());
            let result = run_unpack_impl(&command, &options, None).unwrap().result;
            println!("{variable}: {}", serde_json::to_string(&result).unwrap());
            assert_step_profile(&result);
        }
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    #[test]
    #[ignore = "executes the local UPX canary build named by ALETHEIA_TEST_UPX_CANARY; \
                run only in a disposable guest"]
    fn windows_upx_canary_never_stops_inside_its_entry_section() {
        let path = std::env::var_os("ALETHEIA_TEST_UPX_CANARY")
            .unwrap_or_else(|| panic!("set ALETHEIA_TEST_UPX_CANARY to a local canary build"));
        // UPX1 is the section holding the packed entry; read from the file.
        let bytes = std::fs::read(&path).unwrap();
        let headers = &bytes[..bytes.len().min(0x1000)];
        let file_layout = Layout::from_headers(0, u64::from(u32::MAX), headers).unwrap();
        let upx1 = file_layout.entry_section().unwrap().range.clone();
        // The desktop caps (T01-M14).
        let options = UnpackOptions {
            max_steps: 2_000_000,
            timeout_ms: 120_000,
            anti_anti_debug: false,
            guard_pages: false,
            api_hooks: false,
        };
        let command = format!("\"{}\"", std::path::Path::new(&path).display());
        let result = run_unpack_impl(&command, &options, None).unwrap().result;
        println!("{}", serde_json::to_string(&result).unwrap());
        for candidate in &result.candidates {
            let rva = candidate.va.wrapping_sub(result.main_base);
            assert!(!upx1.contains(&rva), "{}", result.reason);
        }
        if result.detected {
            let rva = result.oep.unwrap().wrapping_sub(result.main_base);
            assert_eq!(rva, 0x125cc, "{}", result.reason);
            assert_eq!(result.candidates.len(), 1);
        } else {
            assert!(result.steps > 0, "{}", result.reason);
            assert!(result.reason.contains(" steps"), "{}", result.reason);
        }
    }

    // ---------------------------------------------------------------------
    // Lever 1: anti-anti-debug
    // ---------------------------------------------------------------------

    /// Patch the target's PEB so the two cheap anti-debug checks return
    /// "no debugger". Best-effort; failures are silent because a target
    /// that hasn't loaded ntdll's PEB yet is common and not fatal.
    fn apply_anti_debug_patches(hproc: HANDLE) {
        let peb = read_peb_address(hproc);
        if peb == 0 {
            return;
        }
        // PEB.BeingDebugged is a single byte at offset 0x02.
        let zero: u8 = 0;
        let mut wrote = 0usize;
        unsafe {
            WriteProcessMemory(
                hproc,
                (peb + 0x02) as _,
                &zero as *const u8 as _,
                1,
                &mut wrote,
            );
        }
        // PEB.NtGlobalFlag is at 0xBC on x64 (matches the standard layout on
        // Win7 through Win11). Clear the debugger-inherit trio (0x10 | 0x20 |
        // 0x40) so heap-flag scanners don't see a debugged pattern.
        let mut cur: u32 = 0;
        let mut got = 0usize;
        unsafe {
            ReadProcessMemory(
                hproc,
                (peb + 0xBC) as _,
                &mut cur as *mut u32 as _,
                4,
                &mut got,
            );
        }
        if got == 4 {
            let clean = cur & !0x70u32;
            unsafe {
                WriteProcessMemory(
                    hproc,
                    (peb + 0xBC) as _,
                    &clean as *const u32 as _,
                    4,
                    &mut wrote,
                );
            }
        }
    }

    fn read_peb_address(hproc: HANDLE) -> u64 {
        let mut pbi: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let mut ret_len: u32 = 0;
        let status = unsafe {
            NtQueryInformationProcess(
                hproc,
                PROCESS_BASIC_INFORMATION_CLASS,
                &mut pbi as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                &mut ret_len,
            )
        };
        if status != 0 {
            return 0;
        }
        pbi.PebBaseAddress as u64
    }

    // ---------------------------------------------------------------------
    // Lever 2: guard pages
    // ---------------------------------------------------------------------

    /// Install `PAGE_GUARD` on every executable page in the main image so we
    /// notice writes into them and executions of pages the loader wrote to.
    fn arm_guard_pages(hproc: HANDLE, base: u64, size: u64, layout: &Layout) {
        if size == 0 {
            return;
        }
        // Walk pages in the image range; only arm executable ones. Skip the
        // reserved-empty and writable executable sections' pages: the stage
        // predicate checks those without installing or clearing page guards.
        let mut addr = base & !(PAGE_SIZE - 1);
        let end = base + size;
        while addr < end {
            if !layout.in_target(addr) && page_is_executable(hproc, addr) {
                arm_page_guard(hproc, addr);
            }
            addr += PAGE_SIZE;
        }
    }

    fn page_is_executable(hproc: HANDLE, addr: u64) -> bool {
        let mut mbi: std::mem::MaybeUninit<MEMORY_BASIC_INFORMATION> =
            std::mem::MaybeUninit::uninit();
        let sz = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let got = unsafe { VirtualQueryEx(hproc, addr as _, mbi.as_mut_ptr(), sz) };
        if got < sz {
            return false;
        }
        let mbi = unsafe { mbi.assume_init() };
        if mbi.State != 0x1000 {
            return false;
        }
        matches!(
            mbi.Protect & !(0x100 | 0x200 | 0x400),
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    fn arm_page_guard(hproc: HANDLE, page_addr: u64) {
        let mut old_prot: u32 = 0;
        // Read current protection to preserve it beyond the GUARD flag.
        let mut mbi: std::mem::MaybeUninit<MEMORY_BASIC_INFORMATION> =
            std::mem::MaybeUninit::uninit();
        let sz = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let got = unsafe { VirtualQueryEx(hproc, page_addr as _, mbi.as_mut_ptr(), sz) };
        if got < sz {
            return;
        }
        let mbi = unsafe { mbi.assume_init() };
        let new_prot = mbi.Protect | PAGE_GUARD;
        unsafe {
            VirtualProtectEx(
                hproc,
                page_addr as _,
                PAGE_SIZE as usize,
                new_prot,
                &mut old_prot,
            );
        }
    }

    // ---------------------------------------------------------------------
    // Lever 3: API hooks
    // ---------------------------------------------------------------------

    /// Cheap check: is the module at `base` ntdll? We match on the export
    /// name of `NtCreateThreadEx` since it's ntdll-exclusive and cheap.
    fn looks_like_ntdll(hproc: HANDLE, base: u64, size: u64) -> bool {
        if size == 0 {
            return false;
        }
        resolve_export(hproc, base, "NtCreateThreadEx").is_some()
    }

    /// Walk `base`'s PE export directory in-process to find the RVA of the
    /// named export, then absolute address = base + rva. `None` if not found.
    fn resolve_export(hproc: HANDLE, base: u64, name: &str) -> Option<u64> {
        // Read the DOS + NT headers.
        let mut hdr = [0u8; 0x400];
        let mut got = 0usize;
        unsafe {
            if ReadProcessMemory(hproc, base as _, hdr.as_mut_ptr() as _, hdr.len(), &mut got) == 0
                || got < 0x40
            {
                return None;
            }
        }
        if &hdr[..2] != b"MZ" {
            return None;
        }
        let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().unwrap()) as usize;
        if e_lfanew + 24 > got || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return None;
        }
        let opt = e_lfanew + 4 + 20;
        // Optional header magic tells us the layout of the DataDirectory.
        let magic = u16::from_le_bytes(hdr[opt..opt + 2].try_into().unwrap());
        let dd_off = if magic == 0x20b { opt + 112 } else { opt + 96 }; // PE32+ vs PE32
        if dd_off + 8 > got {
            return None;
        }
        let export_rva = u32::from_le_bytes(hdr[dd_off..dd_off + 4].try_into().unwrap()) as u64;
        let export_sz = u32::from_le_bytes(hdr[dd_off + 4..dd_off + 8].try_into().unwrap()) as u64;
        if export_rva == 0 || export_sz == 0 {
            return None;
        }
        // Pull the export directory table + its name/ordinal/address arrays.
        let mut edata = vec![0u8; export_sz as usize];
        let mut got2 = 0usize;
        unsafe {
            if ReadProcessMemory(
                hproc,
                (base + export_rva) as _,
                edata.as_mut_ptr() as _,
                edata.len(),
                &mut got2,
            ) == 0
                || got2 < 40
            {
                return None;
            }
        }
        // IMAGE_EXPORT_DIRECTORY layout: 0x14 num_funcs, 0x18 num_names,
        // 0x1C addr_of_functions, 0x20 addr_of_names, 0x24 addr_of_ordinals.
        let num_names = u32::from_le_bytes(edata[0x18..0x1C].try_into().unwrap()) as usize;
        let addr_funcs = u32::from_le_bytes(edata[0x1C..0x20].try_into().unwrap()) as u64;
        let addr_names = u32::from_le_bytes(edata[0x20..0x24].try_into().unwrap()) as u64;
        let addr_ords = u32::from_le_bytes(edata[0x24..0x28].try_into().unwrap()) as u64;
        // We read the three tables into the guest-relative slice we already
        // have to avoid extra RPMs — but they may live outside `edata` if the
        // export directory is small. Fall back to individual reads for each.
        for i in 0..num_names {
            let name_rva_addr = base + addr_names + (i as u64) * 4;
            let mut name_rva: u32 = 0;
            let mut n = 0usize;
            unsafe {
                if ReadProcessMemory(
                    hproc,
                    name_rva_addr as _,
                    &mut name_rva as *mut u32 as _,
                    4,
                    &mut n,
                ) == 0
                    || n < 4
                {
                    return None;
                }
            }
            let mut buf = [0u8; 64];
            unsafe {
                if ReadProcessMemory(
                    hproc,
                    (base + name_rva as u64) as _,
                    buf.as_mut_ptr() as _,
                    buf.len(),
                    &mut n,
                ) == 0
                    || n == 0
                {
                    continue;
                }
            }
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if &buf[..end] == name.as_bytes() {
                // Found the name; read the matching ordinal, then the func RVA.
                let ord_addr = base + addr_ords + (i as u64) * 2;
                let mut ord: u16 = 0;
                unsafe {
                    if ReadProcessMemory(hproc, ord_addr as _, &mut ord as *mut u16 as _, 2, &mut n)
                        == 0
                    {
                        return None;
                    }
                }
                let fn_rva_addr = base + addr_funcs + (ord as u64) * 4;
                let mut fn_rva: u32 = 0;
                unsafe {
                    if ReadProcessMemory(
                        hproc,
                        fn_rva_addr as _,
                        &mut fn_rva as *mut u32 as _,
                        4,
                        &mut n,
                    ) == 0
                    {
                        return None;
                    }
                }
                if fn_rva == 0 {
                    return None;
                }
                return Some(base + fn_rva as u64);
            }
        }
        None
    }

    /// Snapshot the register-passed args at the moment an API BP fires and
    /// classify the intent. x64 stdcall: rcx, rdx, r8, r9.
    fn read_api_call(hproc: HANDLE, tid: u32, label: &'static str) -> Option<UnpackEvent> {
        let ht = open_thread_for_ctx(tid);
        if ht.is_null() {
            return None;
        }
        let mut buf = AlignedContext::new();
        let (rdx, r8, r9);
        unsafe {
            (*buf.as_ctx_mut()).ContextFlags = CONTEXT_ALL;
            if GetThreadContext(ht, buf.as_ctx_mut()) == 0 {
                CloseHandle(ht);
                return None;
            }
            let c = &*buf.as_ctx();
            // rcx (ProcessHandle) is always -1 for the calling process; we
            // don't need it, and grabbing it just to shut the compiler up
            // masks any legit shadowing bug later. Read rdx/r8/r9 only.
            rdx = c.Rdx;
            r8 = c.R8;
            r9 = c.R9;
            CloseHandle(ht);
        }
        match label {
            "NtAllocateVirtualMemory" => {
                // args: ProcessHandle=rcx, *BaseAddress=rdx, ZeroBits=r8,
                //       *RegionSize=r9, AllocationType=stack, Protect=stack.
                // Region size + protect need stack reads; skip for MVP and
                // just report the requested base (BaseAddress is *PVOID and
                // often NULL on input meaning "OS choose"). We characterize
                // the alloc as executable if the stack Protect suggests X;
                // read that too.
                let (mut base_out, mut size_out) = (0u64, 0u64);
                let mut protect_out: u32 = 0;
                let mut got = 0usize;
                unsafe {
                    ReadProcessMemory(hproc, rdx as _, &mut base_out as *mut u64 as _, 8, &mut got);
                    ReadProcessMemory(hproc, r9 as _, &mut size_out as *mut u64 as _, 8, &mut got);
                    // On x64, args 5+ are on the stack starting at [rsp+0x28]
                    // (past shadow + return addr). We need Rsp; read it again.
                }
                let ht2 = open_thread_for_ctx(tid);
                if !ht2.is_null() {
                    let mut b2 = AlignedContext::new();
                    unsafe {
                        (*b2.as_ctx_mut()).ContextFlags = CONTEXT_ALL;
                        if GetThreadContext(ht2, b2.as_ctx_mut()) != 0 {
                            let rsp = (*b2.as_ctx()).Rsp;
                            // Protect is arg #6 -> [rsp+0x30]
                            ReadProcessMemory(
                                hproc,
                                (rsp + 0x30) as _,
                                &mut protect_out as *mut u32 as _,
                                4,
                                &mut got,
                            );
                        }
                        CloseHandle(ht2);
                    }
                }
                let is_x = matches!(protect_out, 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x400);
                if is_x {
                    Some(UnpackEvent::Alloc {
                        addr: base_out,
                        size: size_out,
                        protect: protect_out,
                    })
                } else {
                    None
                }
            }
            "NtProtectVirtualMemory" => {
                // args: ProcessHandle=rcx, *BaseAddress=rdx, *NumberOfBytes=r8, NewAccessProtection=r9d, *OldAccessProtection=stack.
                let (mut base_out, mut size_out) = (0u64, 0u64);
                let mut got = 0usize;
                unsafe {
                    ReadProcessMemory(hproc, rdx as _, &mut base_out as *mut u64 as _, 8, &mut got);
                    ReadProcessMemory(hproc, r8 as _, &mut size_out as *mut u64 as _, 8, &mut got);
                }
                let new_prot = r9 as u32;
                let is_x = matches!(new_prot, 0x10 | 0x20 | 0x40 | 0x80);
                if !is_x {
                    return None;
                }
                // Dump the first 64 bytes right BEFORE the flip — useful when
                // the loader is about to hand execution to freshly written code.
                let mut dump = [0u8; 64];
                unsafe {
                    ReadProcessMemory(
                        hproc,
                        base_out as _,
                        dump.as_mut_ptr() as _,
                        dump.len(),
                        &mut got,
                    );
                }
                let dumped = dump
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<String>();
                Some(UnpackEvent::ProtectFlipToX {
                    addr: base_out,
                    size: size_out,
                    old_protect: 0,
                    new_protect: new_prot,
                    dumped,
                })
            }
            "NtCreateThreadEx" => {
                // args (Nt version): *hThread=rcx, DesiredAccess=rdx,
                //   *ObjectAttributes=r8, ProcessHandle=r9,
                //   StartRoutine=[rsp+0x28], StartParameter=[rsp+0x30], ...
                let mut start: u64 = 0;
                let mut got = 0usize;
                let ht2 = open_thread_for_ctx(tid);
                if !ht2.is_null() {
                    let mut b2 = AlignedContext::new();
                    unsafe {
                        (*b2.as_ctx_mut()).ContextFlags = CONTEXT_ALL;
                        if GetThreadContext(ht2, b2.as_ctx_mut()) != 0 {
                            let rsp = (*b2.as_ctx()).Rsp;
                            ReadProcessMemory(
                                hproc,
                                (rsp + 0x28) as _,
                                &mut start as *mut u64 as _,
                                8,
                                &mut got,
                            );
                        }
                        CloseHandle(ht2);
                    }
                }
                if start == 0 {
                    return None;
                }
                Some(UnpackEvent::ThreadFromNonImage { start })
            }
            _ => None,
        }
    }

    // ------------------ helpers ------------------

    fn read_image_size(hproc: HANDLE, base: u64) -> u64 {
        // SizeOfImage lives at optional_header + 56. First fetch e_lfanew from DOS
        // header, then the optional header magic tells us layout is the same for
        // both PE32/PE32+ at that field.
        let mut hdr = [0u8; 0x400];
        let mut got = 0usize;
        if unsafe {
            ReadProcessMemory(hproc, base as _, hdr.as_mut_ptr() as _, hdr.len(), &mut got)
        } == 0
        {
            return 0;
        }
        if got < 0x40 || &hdr[..2] != b"MZ" {
            return 0;
        }
        let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().unwrap()) as usize;
        if e_lfanew + 24 > got || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return 0;
        }
        let opt = e_lfanew + 4 + 20;
        if opt + 60 > got {
            return 0;
        }
        u32::from_le_bytes(hdr[opt + 56..opt + 60].try_into().unwrap()) as u64
    }

    /// Read the main image's section table in-process for the stage
    /// predicate. Cheap: one ReadProcessMemory of the first 4 KiB of headers.
    /// `None` when the headers do not parse (see `Layout::from_headers`).
    fn read_layout(hproc: HANDLE, base: u64, image_size: u64) -> Option<Layout> {
        let mut headers = [0; 0x1000];
        let count = read_capture_bytes(hproc, base, &mut headers);
        Layout::from_headers(base, image_size, &headers[..count])
    }

    fn read_entry_point(hproc: HANDLE, base: u64) -> u64 {
        let mut hdr = [0u8; 0x400];
        let mut got = 0usize;
        if unsafe {
            ReadProcessMemory(hproc, base as _, hdr.as_mut_ptr() as _, hdr.len(), &mut got)
        } == 0
        {
            return 0;
        }
        if got < 0x40 || &hdr[..2] != b"MZ" {
            return 0;
        }
        let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().unwrap()) as usize;
        if e_lfanew + 24 > got || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
            return 0;
        }
        let opt = e_lfanew + 4 + 20;
        if opt + 20 > got {
            return 0;
        }
        let entry_rva = u32::from_le_bytes(hdr[opt + 16..opt + 20].try_into().unwrap()) as u64;
        base + entry_rva
    }

    fn write_int3(hproc: HANDLE, addr: u64) -> Option<u8> {
        let mut orig = 0u8;
        let mut got = 0usize;
        if unsafe { ReadProcessMemory(hproc, addr as _, &mut orig as *mut u8 as _, 1, &mut got) }
            == 0
            || got != 1
        {
            return None;
        }
        let cc = 0xCCu8;
        let mut wrote = 0usize;
        if unsafe { WriteProcessMemory(hproc, addr as _, &cc as *const u8 as _, 1, &mut wrote) }
            == 0
            || wrote != 1
        {
            return None;
        }
        Some(orig)
    }

    fn write_byte(hproc: HANDLE, addr: u64, b: u8) -> bool {
        let mut wrote = 0usize;
        let ok =
            unsafe { WriteProcessMemory(hproc, addr as _, &b as *const u8 as _, 1, &mut wrote) };
        ok != 0 && wrote == 1
    }

    fn open_thread_for_ctx(tid: u32) -> HANDLE {
        unsafe {
            OpenThread(
                THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                0,
                tid,
            )
        }
    }

    /// `(Rip, Rsp)` of `tid`, or `None` when its context cannot be read.
    fn read_rip_rsp(tid: u32) -> Option<(u64, u64)> {
        let ht = open_thread_for_ctx(tid);
        if ht.is_null() {
            return None;
        }
        let mut buf = AlignedContext::new();
        unsafe {
            (*buf.as_ctx_mut()).ContextFlags = CONTEXT_ALL;
            if GetThreadContext(ht, buf.as_ctx_mut()) == 0 {
                CloseHandle(ht);
                return None;
            }
            let context = &*buf.as_ctx();
            let registers = (context.Rip, context.Rsp);
            CloseHandle(ht);
            Some(registers)
        }
    }

    fn set_trap_flag(tid: u32) {
        let ht = open_thread_for_ctx(tid);
        if ht.is_null() {
            return;
        }
        let mut buf = AlignedContext::new();
        unsafe {
            (*buf.as_ctx_mut()).ContextFlags = CONTEXT_ALL;
            if GetThreadContext(ht, buf.as_ctx_mut()) == 0 {
                CloseHandle(ht);
                return;
            }
            (*buf.as_ctx_mut()).EFlags |= TRAP_FLAG;
            SetThreadContext(ht, buf.as_ctx());
            CloseHandle(ht);
        }
    }

    fn rewind_and_set_trap(tid: u32, back_to: u64) {
        let ht = open_thread_for_ctx(tid);
        if ht.is_null() {
            return;
        }
        let mut buf = AlignedContext::new();
        unsafe {
            (*buf.as_ctx_mut()).ContextFlags = CONTEXT_ALL;
            if GetThreadContext(ht, buf.as_ctx_mut()) == 0 {
                CloseHandle(ht);
                return;
            }
            (*buf.as_ctx_mut()).Rip = back_to;
            (*buf.as_ctx_mut()).EFlags |= TRAP_FLAG;
            SetThreadContext(ht, buf.as_ctx());
            CloseHandle(ht);
        }
    }

    fn is_image_address(modules: &HashMap<u64, ImageRange>, addr: u64) -> bool {
        in_any_module(
            modules.values().map(|r| ModuleRange {
                base: r.base,
                size: r.size,
            }),
            addr,
        )
    }

    /// The region holding `addr`; `RegionInfo::default()` (state unknown)
    /// when `VirtualQueryEx` fails.
    fn query_region(hproc: HANDLE, addr: u64) -> RegionInfo {
        let mut mbi: MaybeUninit<MEMORY_BASIC_INFORMATION> = MaybeUninit::uninit();
        let sz = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let got = unsafe { VirtualQueryEx(hproc, addr as _, mbi.as_mut_ptr(), sz) };
        if got < sz {
            return RegionInfo::default();
        }
        let mbi = unsafe { mbi.assume_init() };
        RegionInfo::from_query(mbi.State, mbi.Type, mbi.Protect, mbi.AllocationBase as u64)
    }
}
