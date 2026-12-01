//! Step profile for the single-step unpack loop.
//!
//! T01-P6 measures where `win::run_unpack_impl` spends a run before anyone
//! changes the loop (T01-M14). [`StepRecorder`] is pure bookkeeping, compiled
//! on every host: the Windows loop hands it each debug event, each counted
//! single step with the region class of its `RIP`, and the time spent in each
//! phase. It decides one thing itself: a step that leaves `RIP` unchanged on
//! the same thread, where the instruction at that `RIP` decodes to a string
//! instruction with a `rep`, `repe`, or `repne` prefix, is a `rep` iteration
//! (the trap flag traps once per iteration).
//!
//! Counters saturate, the table of exceptions passed to the target is
//! bounded, and the `rep` check reads at most 15 bytes once per run of
//! unchanged-`RIP` steps.
//!
//! The reasons the loop gives for its two step-counted stops, a timeout and
//! an exhausted step budget, are formatted here as well, so both are tested on
//! every host.

use iced_x86::{Decoder, DecoderOptions};
use serde::{Deserialize, Serialize};
use std::ops::Range;
use std::time::Duration;

/// Distinct exception codes kept in [`StepProfile::exceptions_passed`].
pub const MAX_EXCEPTION_CODES: usize = 16;

const MAX_INSTRUCTION_BYTES: usize = 15;
const PAGE_BYTES: u64 = 4096;

// `DEBUG_EVENT.dwDebugEventCode` values (WinBase.h). The Windows loop checks
// them against `windows-sys` at compile time.
pub(super) const EXCEPTION_DEBUG_EVENT: u32 = 1;
pub(super) const CREATE_THREAD_DEBUG_EVENT: u32 = 2;
pub(super) const CREATE_PROCESS_DEBUG_EVENT: u32 = 3;
pub(super) const EXIT_THREAD_DEBUG_EVENT: u32 = 4;
pub(super) const EXIT_PROCESS_DEBUG_EVENT: u32 = 5;
pub(super) const LOAD_DLL_DEBUG_EVENT: u32 = 6;
pub(super) const UNLOAD_DLL_DEBUG_EVENT: u32 = 7;
pub(super) const OUTPUT_DEBUG_STRING_EVENT: u32 = 8;
pub(super) const RIP_EVENT: u32 = 9;

/// Where one dynamic-unpack run spent its steps and its time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StepProfile {
    /// Single steps counted on the stepping thread, equal to
    /// `UnpackResult::steps`.
    pub steps: u64,
    /// Wall time of the debug loop, spawn excluded.
    pub elapsed_ms: u64,
    /// `RIP` after the last counted step (0 when its context read failed).
    pub last_rip: Option<u64>,
    /// Thread of the last counted step.
    pub last_thread: Option<u32>,
    /// Steps that left `RIP` unchanged on a `rep`-prefixed string instruction.
    pub rep_steps: u64,
    /// Every counted step in exactly one class, so the classes sum to `steps`.
    pub steps_by_class: StepsByClass,
    /// Debug events returned by `WaitForDebugEvent`, by event code.
    pub debug_events_by_code: DebugEventsByCode,
    /// `WaitForDebugEvent` calls that returned no event (its 100 ms timeout).
    pub wait_timeouts: u64,
    /// Time per loop phase.
    pub micros_by_phase: MicrosByPhase,
    /// `EXCEPTION_SINGLE_STEP` events from a thread other than the stepping
    /// thread. The loop passes them back to the target.
    pub foreign_single_steps: u64,
    /// Exceptions passed back to the target as not handled, by code, in
    /// first-seen order.
    pub exceptions_passed: Vec<ExceptionCount>,
    /// Passed exceptions whose code arrived after the table was full.
    pub exceptions_passed_dropped: u64,
}

/// Region class of a stepped `RIP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepClass {
    /// In the main image, inside a reserved-empty or writable executable
    /// section (`predicate::Layout::in_target`).
    ImageTarget,
    /// In the main image, outside every packer-target section.
    ImageOther,
    /// In another loaded module (ntdll, kernel32, ...).
    Module,
    /// Outside every module, in committed executable `MEM_PRIVATE` memory:
    /// the step on which the private-region predicate fires.
    Private,
    /// Outside every module and not private executable memory, including a
    /// failed context read (`RIP` 0) and `MEM_MAPPED` views.
    Other,
}

impl StepClass {
    /// Classifies `rip`. `main_image` is `[base, base + SizeOfImage)`,
    /// `in_target` answers for packer-target sections, `in_module` is true
    /// inside any loaded image (the main one included), and
    /// `private_executable` is the private-region predicate's answer.
    pub fn of(
        rip: u64,
        main_image: &Range<u64>,
        in_target: impl FnOnce(u64) -> bool,
        in_module: bool,
        private_executable: bool,
    ) -> Self {
        if main_image.contains(&rip) {
            if in_target(rip) {
                Self::ImageTarget
            } else {
                Self::ImageOther
            }
        } else if in_module {
            Self::Module
        } else if private_executable {
            Self::Private
        } else {
            Self::Other
        }
    }
}

/// Counted steps by [`StepClass`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StepsByClass {
    pub image_target: u64,
    pub image_other: u64,
    pub module: u64,
    pub private: u64,
    pub other: u64,
}

impl StepsByClass {
    pub fn total(&self) -> u64 {
        [
            self.image_target,
            self.image_other,
            self.module,
            self.private,
            self.other,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    fn slot(&mut self, class: StepClass) -> &mut u64 {
        match class {
            StepClass::ImageTarget => &mut self.image_target,
            StepClass::ImageOther => &mut self.image_other,
            StepClass::Module => &mut self.module,
            StepClass::Private => &mut self.private,
            StepClass::Other => &mut self.other,
        }
    }
}

/// Debug events by `dwDebugEventCode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DebugEventsByCode {
    pub exception: u64,
    pub create_thread: u64,
    pub create_process: u64,
    pub exit_thread: u64,
    pub exit_process: u64,
    pub load_dll: u64,
    pub unload_dll: u64,
    pub output_debug_string: u64,
    pub rip: u64,
    /// Any other code.
    pub unknown: u64,
}

impl DebugEventsByCode {
    pub fn total(&self) -> u64 {
        [
            self.exception,
            self.create_thread,
            self.create_process,
            self.exit_thread,
            self.exit_process,
            self.load_dll,
            self.unload_dll,
            self.output_debug_string,
            self.rip,
            self.unknown,
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    fn slot(&mut self, code: u32) -> &mut u64 {
        match code {
            EXCEPTION_DEBUG_EVENT => &mut self.exception,
            CREATE_THREAD_DEBUG_EVENT => &mut self.create_thread,
            CREATE_PROCESS_DEBUG_EVENT => &mut self.create_process,
            EXIT_THREAD_DEBUG_EVENT => &mut self.exit_thread,
            EXIT_PROCESS_DEBUG_EVENT => &mut self.exit_process,
            LOAD_DLL_DEBUG_EVENT => &mut self.load_dll,
            UNLOAD_DLL_DEBUG_EVENT => &mut self.unload_dll,
            OUTPUT_DEBUG_STRING_EVENT => &mut self.output_debug_string,
            RIP_EVENT => &mut self.rip,
            _ => &mut self.unknown,
        }
    }
}

/// Whole microseconds per loop phase, each rounded down from the summed
/// nanoseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MicrosByPhase {
    /// `read_rip`: `OpenThread`, `GetThreadContext`, `CloseHandle`.
    pub read_rip: u64,
    /// The module lookup and, outside every module, `VirtualQueryEx`.
    pub region_query: u64,
    /// The stage predicate (`predicate::StageTracker::step`): the page
    /// re-check and `classify`.
    pub target_match: u64,
    /// `set_trap_flag` before continuing a step.
    pub set_trap: u64,
    /// `ContinueDebugEvent` plus each `WaitForDebugEvent` that returned an
    /// event. The target's own execution between events falls here.
    pub wait_continue: u64,
    /// `WaitForDebugEvent` calls that timed out.
    pub wait_idle: u64,
    /// The profiler's `rep` check, including its memory read.
    pub rep_check: u64,
    /// Loop time outside every phase above: other event handling, API-hook
    /// and guard-page work, the capture, and process termination.
    pub unattributed: u64,
}

/// A timed loop phase. [`MicrosByPhase::unattributed`] is derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    ReadRip,
    RegionQuery,
    TargetMatch,
    SetTrap,
    WaitContinue,
    WaitIdle,
    RepCheck,
}

const PHASES: usize = 7;

impl Phase {
    fn index(self) -> usize {
        match self {
            Self::ReadRip => 0,
            Self::RegionQuery => 1,
            Self::TargetMatch => 2,
            Self::SetTrap => 3,
            Self::WaitContinue => 4,
            Self::WaitIdle => 5,
            Self::RepCheck => 6,
        }
    }
}

/// An exception code passed back to the target and how often.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExceptionCount {
    pub code: u32,
    pub count: u64,
}

/// Accumulates a [`StepProfile`] from the loop's observations.
#[derive(Debug, Default)]
pub struct StepRecorder {
    profile: StepProfile,
    phase_nanos: [u64; PHASES],
    /// The `rep` verdict for the address of the current unchanged-`RIP` run.
    rep_site: Option<(u64, bool)>,
}

impl StepRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Steps counted so far.
    pub fn steps(&self) -> u64 {
        self.profile.steps
    }

    /// One event returned by `WaitForDebugEvent`.
    pub fn debug_event(&mut self, code: u32) {
        bump(self.profile.debug_events_by_code.slot(code));
    }

    /// One `WaitForDebugEvent` call that returned no event.
    pub fn wait_timeout(&mut self) {
        bump(&mut self.profile.wait_timeouts);
    }

    /// Time spent in `phase`.
    pub fn phase(&mut self, phase: Phase, spent: Duration) {
        let nanos = u64::try_from(spent.as_nanos()).unwrap_or(u64::MAX);
        let total = &mut self.phase_nanos[phase.index()];
        *total = total.saturating_add(nanos);
    }

    /// One counted single step that left `thread` at `rip`. When `rip` equals
    /// the previous step's `RIP` on the same thread, `read` supplies the
    /// instruction bytes at `rip` for the `rep` check; it is called at most
    /// twice (once per page) per run of unchanged-`RIP` steps.
    pub fn step(
        &mut self,
        thread: u32,
        rip: u64,
        class: StepClass,
        read: impl FnMut(u64, &mut [u8]) -> usize,
    ) {
        let profile = &mut self.profile;
        bump(&mut profile.steps);
        bump(profile.steps_by_class.slot(class));
        let unchanged = profile.last_thread == Some(thread) && profile.last_rip == Some(rip);
        if unchanged {
            let rep_string = match self.rep_site {
                Some((address, verdict)) if address == rip => verdict,
                _ => {
                    let verdict = is_rep_string(rip, read);
                    self.rep_site = Some((rip, verdict));
                    verdict
                }
            };
            if rep_string {
                bump(&mut profile.rep_steps);
            }
        } else {
            self.rep_site = None;
        }
        profile.last_rip = Some(rip);
        profile.last_thread = Some(thread);
    }

    /// An `EXCEPTION_SINGLE_STEP` from a thread that is not being stepped.
    pub fn foreign_single_step(&mut self) {
        bump(&mut self.profile.foreign_single_steps);
    }

    /// An exception the loop passes back to the target as not handled.
    pub fn exception_passed(&mut self, code: u32) {
        let profile = &mut self.profile;
        if let Some(entry) = profile
            .exceptions_passed
            .iter_mut()
            .find(|entry| entry.code == code)
        {
            bump(&mut entry.count);
        } else if profile.exceptions_passed.len() < MAX_EXCEPTION_CODES {
            profile
                .exceptions_passed
                .push(ExceptionCount { code, count: 1 });
        } else {
            bump(&mut profile.exceptions_passed_dropped);
        }
    }

    /// The profile of a loop that ran for `elapsed`.
    pub fn finish(self, elapsed: Duration) -> StepProfile {
        let mut profile = self.profile;
        let elapsed_nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        profile.elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let [
            read_rip,
            region_query,
            target_match,
            set_trap,
            wait_continue,
            wait_idle,
            rep_check,
        ] = self.phase_nanos;
        let attributed = self.phase_nanos.into_iter().fold(0, u64::saturating_add);
        profile.micros_by_phase = MicrosByPhase {
            read_rip: read_rip / 1000,
            region_query: region_query / 1000,
            target_match: target_match / 1000,
            set_trap: set_trap / 1000,
            wait_continue: wait_continue / 1000,
            wait_idle: wait_idle / 1000,
            rep_check: rep_check / 1000,
            unattributed: elapsed_nanos.saturating_sub(attributed) / 1000,
        };
        profile
    }
}

/// `UnpackResult::reason` for a run stopped by its `timeout_ms` limit after
/// `steps` counted steps.
#[cfg(any(windows, test))]
pub(super) fn timeout_reason(timeout_ms: u32, steps: u32) -> String {
    format!("timeout after {timeout_ms} ms ({steps} steps)")
}

/// `UnpackResult::reason` for a run that counted `steps` steps, reaching its
/// `max_steps` budget, without a detection.
#[cfg(any(windows, test))]
pub(super) fn step_budget_reason(max_steps: u32, steps: u32) -> String {
    format!("step budget ({max_steps}) exhausted after {steps} steps; no unpacked payload observed")
}

fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

/// True when the bytes at `address` decode as a string instruction carrying a
/// `rep`, `repe`, or `repne` prefix. Reads stop at the first short read and
/// never cross a page in one call.
fn is_rep_string(address: u64, mut read: impl FnMut(u64, &mut [u8]) -> usize) -> bool {
    let mut bytes = [0; MAX_INSTRUCTION_BYTES];
    let mut count = 0;
    while count < bytes.len() {
        let Some(cursor) = address.checked_add(count as u64) else {
            break;
        };
        let size = (bytes.len() - count).min(page_remaining(cursor));
        let got = read(cursor, &mut bytes[count..count + size]).min(size);
        count += got;
        if got != size {
            break;
        }
    }
    if count == 0 {
        return false;
    }
    let instruction = Decoder::with_ip(64, &bytes[..count], address, DecoderOptions::NONE).decode();
    !instruction.is_invalid()
        && instruction.is_string_instruction()
        && (instruction.has_rep_prefix() || instruction.has_repne_prefix())
}

fn page_remaining(address: u64) -> usize {
    (PAGE_BYTES - address % PAGE_BYTES) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x7ff6_8070_0000;
    const MAIN: Range<u64> = BASE..BASE + 0x23000;
    const UPX1: Range<u64> = BASE + 0x14000..BASE + 0x22000;

    fn memory(base: u64, data: &[u8]) -> impl FnMut(u64, &mut [u8]) -> usize + '_ {
        move |address, output| {
            let Some(input) = address
                .checked_sub(base)
                .and_then(|offset| usize::try_from(offset).ok())
                .and_then(|offset| data.get(offset..))
            else {
                return 0;
            };
            let count = input.len().min(output.len());
            output[..count].copy_from_slice(&input[..count]);
            count
        }
    }

    fn unread(_: u64, _: &mut [u8]) -> usize {
        panic!("a step with a changed RIP never reads memory")
    }

    fn class(rip: u64, in_module: bool, private: bool) -> StepClass {
        StepClass::of(rip, &MAIN, |rip| UPX1.contains(&rip), in_module, private)
    }

    #[test]
    fn classes_split_the_main_image_modules_and_outside_memory() {
        assert_eq!(class(BASE + 0x20c20, true, false), StepClass::ImageTarget);
        assert_eq!(class(BASE + 0x21fff, true, false), StepClass::ImageTarget);
        assert_eq!(class(BASE + 0x22000, true, false), StepClass::ImageOther);
        assert_eq!(class(BASE + 0x125cc, true, false), StepClass::ImageOther);
        assert_eq!(class(BASE + 0x23000, true, false), StepClass::Module);
        assert_eq!(class(BASE - 1, true, false), StepClass::Module);
        assert_eq!(class(0x1_0000_0000, false, true), StepClass::Private);
        assert_eq!(class(0x1_0000_0000, false, false), StepClass::Other);
        assert_eq!(class(0, false, false), StepClass::Other);
        // The main image wins over a stale private answer.
        assert_eq!(class(BASE, true, true), StepClass::ImageOther);
    }

    #[test]
    fn scripted_run_counts_every_counter_and_the_class_split() {
        let mut recorder = StepRecorder::new();
        let script = [
            (7, BASE + 0x20c20, class(BASE + 0x20c20, true, false)),
            (7, BASE + 0x20c21, class(BASE + 0x20c21, true, false)),
            (7, 0x7ffc_0000_1000, class(0x7ffc_0000_1000, true, false)),
            (7, BASE + 0x1000, class(BASE + 0x1000, true, false)),
            (7, 0, class(0, false, false)),
            (7, 0x2_0000_0000, class(0x2_0000_0000, false, true)),
        ];
        for (thread, rip, step_class) in script {
            recorder.step(thread, rip, step_class, unread);
        }
        for code in [3, 6, 6, 2, 1, 1, 4, 5, 7, 8, 9, 42] {
            recorder.debug_event(code);
        }
        recorder.wait_timeout();
        recorder.wait_timeout();
        recorder.foreign_single_step();
        for code in [0xc000_0005, 0x8000_0004, 0xc000_0005] {
            recorder.exception_passed(code);
        }
        for (phase, micros) in [
            (Phase::ReadRip, 40),
            (Phase::RegionQuery, 15),
            (Phase::TargetMatch, 25),
            (Phase::SetTrap, 60),
            (Phase::WaitContinue, 300),
            (Phase::WaitIdle, 200_000),
            (Phase::RepCheck, 1),
            (Phase::ReadRip, 2),
        ] {
            recorder.phase(phase, Duration::from_micros(micros));
        }
        // Sub-microsecond laps sum before rounding instead of vanishing.
        for _ in 0..4 {
            recorder.phase(Phase::RegionQuery, Duration::from_nanos(250));
        }
        assert_eq!(recorder.steps(), 6);
        let profile = recorder.finish(Duration::from_micros(201_500));

        assert_eq!(profile.steps, 6);
        assert_eq!(profile.elapsed_ms, 201);
        assert_eq!(profile.last_rip, Some(0x2_0000_0000));
        assert_eq!(profile.last_thread, Some(7));
        assert_eq!(profile.rep_steps, 0);
        assert_eq!(
            profile.steps_by_class,
            StepsByClass {
                image_target: 2,
                image_other: 1,
                module: 1,
                private: 1,
                other: 1,
            }
        );
        assert_eq!(profile.steps_by_class.total(), profile.steps);
        assert_eq!(
            profile.debug_events_by_code,
            DebugEventsByCode {
                exception: 2,
                create_thread: 1,
                create_process: 1,
                exit_thread: 1,
                exit_process: 1,
                load_dll: 2,
                unload_dll: 1,
                output_debug_string: 1,
                rip: 1,
                unknown: 1,
            }
        );
        assert_eq!(profile.debug_events_by_code.total(), 12);
        assert_eq!(profile.wait_timeouts, 2);
        assert_eq!(profile.foreign_single_steps, 1);
        assert_eq!(
            profile.exceptions_passed,
            [
                ExceptionCount {
                    code: 0xc000_0005,
                    count: 2
                },
                ExceptionCount {
                    code: 0x8000_0004,
                    count: 1
                },
            ]
        );
        assert_eq!(profile.exceptions_passed_dropped, 0);
        assert_eq!(
            profile.micros_by_phase,
            MicrosByPhase {
                read_rip: 42,
                region_query: 16,
                target_match: 25,
                set_trap: 60,
                wait_continue: 300,
                wait_idle: 200_000,
                rep_check: 1,
                unattributed: 201_500 - 200_444,
            }
        );
    }

    #[test]
    fn rep_movsb_iterations_count_as_rep_steps_with_one_read_per_run() {
        // mov rcx, 4 ; rep movsb ; ret
        let entry = BASE + 0x20c20;
        let code = [0x48, 0xc7, 0xc1, 4, 0, 0, 0, 0xf3, 0xa4, 0xc3];
        let rep = entry + 7;
        let mut reads = Vec::new();
        let mut recorder = StepRecorder::new();
        // The trap flag stops at `rep movsb`, after each of its first three
        // iterations with RIP unchanged, then after the fourth at `ret`.
        for rip in [entry, rep, rep, rep, rep, rep + 2] {
            recorder.step(1, rip, StepClass::ImageTarget, |address, output| {
                reads.push(address);
                memory(entry, &code)(address, output)
            });
        }
        let profile = recorder.finish(Duration::ZERO);
        assert_eq!(profile.steps, 6);
        assert_eq!(profile.rep_steps, 3);
        assert_eq!(reads, [rep]);
        assert_eq!(profile.steps_by_class.image_target, 6);
        assert_eq!(profile.last_rip, Some(rep + 2));
    }

    #[test]
    fn unchanged_rip_without_a_rep_string_instruction_is_not_a_rep_step() {
        for code in [
            &[0xeb, 0xfe][..],         // jmp $ (a spin)
            &[0xa4],                   // movsb without rep
            &[0xf3, 0x0f, 0xb8, 0xc1], // popcnt eax, ecx (F3 is mandatory)
            &[0xf3],                   // truncated
            &[],                       // unreadable
        ] {
            let mut recorder = StepRecorder::new();
            for _ in 0..3 {
                recorder.step(1, BASE, StepClass::ImageOther, memory(BASE, code));
            }
            assert_eq!(recorder.finish(Duration::ZERO).rep_steps, 0, "{code:02x?}");
        }
    }

    #[test]
    fn rep_prefixed_string_forms_all_count() {
        for code in [
            &[0xf3, 0x48, 0xab][..], // rep stosq
            &[0xf3, 0xa6],           // repe cmpsb
            &[0xf2, 0xae],           // repne scasb
            &[0xf3, 0x66, 0xa5],     // rep movsw
        ] {
            let mut recorder = StepRecorder::new();
            recorder.step(1, BASE, StepClass::ImageOther, unread);
            recorder.step(1, BASE, StepClass::ImageOther, memory(BASE, code));
            assert_eq!(recorder.finish(Duration::ZERO).rep_steps, 1, "{code:02x?}");
        }
    }

    #[test]
    fn rep_check_reads_page_by_page_and_stops_at_an_unreadable_page() {
        let rip = BASE + 0xfff;
        // F3 on the last byte of one page, A4 on the next.
        let code = [0xf3, 0xa4];
        let mut reads = Vec::new();
        let mut recorder = StepRecorder::new();
        for _ in 0..3 {
            recorder.step(1, rip, StepClass::ImageOther, |address, output| {
                reads.push((address, output.len()));
                memory(rip, &code)(address, output)
            });
        }
        assert_eq!(recorder.finish(Duration::ZERO).rep_steps, 2);
        assert_eq!(reads, [(rip, 1), (rip + 1, 14)]);

        let mut recorder = StepRecorder::new();
        for _ in 0..2 {
            recorder.step(1, rip, StepClass::ImageOther, |address, output| {
                if address == rip {
                    memory(rip, &code)(address, output)
                } else {
                    0
                }
            });
        }
        assert_eq!(recorder.finish(Duration::ZERO).rep_steps, 0);

        // The last page of the address space has no next page to read.
        let mut recorder = StepRecorder::new();
        for _ in 0..2 {
            recorder.step(1, u64::MAX, StepClass::Other, |_, output| {
                output[0] = 0xf3;
                1
            });
        }
        assert_eq!(recorder.finish(Duration::ZERO).rep_steps, 0);
    }

    #[test]
    fn a_thread_switch_or_new_address_starts_a_new_rep_run() {
        let code = [0xf3, 0xa4];
        let mut reads = 0;
        let mut recorder = StepRecorder::new();
        let mut read = |address, output: &mut [u8]| {
            reads += 1;
            memory(BASE, &code)(address, output)
        };
        recorder.step(1, BASE, StepClass::ImageOther, &mut read);
        recorder.step(2, BASE, StepClass::ImageOther, &mut read);
        recorder.step(2, BASE, StepClass::ImageOther, &mut read);
        recorder.step(2, BASE + 2, StepClass::ImageOther, &mut read);
        recorder.step(2, BASE, StepClass::ImageOther, &mut read);
        recorder.step(2, BASE, StepClass::ImageOther, &mut read);
        let profile = recorder.finish(Duration::ZERO);
        assert_eq!(profile.rep_steps, 2);
        assert_eq!(reads, 2);
        assert_eq!(profile.last_thread, Some(2));
    }

    #[test]
    fn exception_table_is_bounded_and_counters_saturate() {
        let mut recorder = StepRecorder::new();
        for code in 0..MAX_EXCEPTION_CODES as u32 + 3 {
            recorder.exception_passed(code);
        }
        recorder.exception_passed(0);
        recorder.exception_passed(MAX_EXCEPTION_CODES as u32);
        recorder.phase(Phase::WaitContinue, Duration::MAX);
        recorder.phase(Phase::WaitContinue, Duration::MAX);
        recorder.profile.steps = u64::MAX;
        recorder.step(1, 0, StepClass::Other, unread);
        let profile = recorder.finish(Duration::from_secs(1));
        assert_eq!(profile.exceptions_passed.len(), MAX_EXCEPTION_CODES);
        assert_eq!(profile.exceptions_passed[0].count, 2);
        assert_eq!(profile.exceptions_passed_dropped, 4);
        assert_eq!(profile.steps, u64::MAX);
        assert_eq!(profile.micros_by_phase.wait_continue, u64::MAX / 1000);
        assert_eq!(profile.micros_by_phase.unattributed, 0);
    }

    #[test]
    fn profile_json_round_trips_and_missing_fields_default() {
        let mut recorder = StepRecorder::new();
        recorder.step(3, BASE, StepClass::ImageOther, unread);
        recorder.exception_passed(0x8000_0003);
        let profile = recorder.finish(Duration::from_millis(5));
        let json = serde_json::to_string(&profile).unwrap();
        assert_eq!(serde_json::from_str::<StepProfile>(&json).unwrap(), profile);
        let sparse: StepProfile = serde_json::from_str(r#"{"steps": 9}"#).unwrap();
        assert_eq!(sparse.steps, 9);
        assert_eq!(sparse.steps_by_class, StepsByClass::default());
        assert!(sparse.last_rip.is_none());
    }

    #[test]
    fn unpack_results_without_steps_or_profile_deserialize_with_defaults() {
        use crate::unpack::UnpackResult;

        // A result as written before T01-P6, with neither field.
        let old = r#"{"detected": false, "oep": null, "main_base": 140696693506048,
            "exit_code": 7, "gave_up": false,
            "reason": "process exited without triggering detection",
            "events": [{"kind": "Wrote", "page": 140696693510144}]}"#;
        let result: UnpackResult = serde_json::from_str(old).unwrap();
        assert_eq!((result.steps, result.profile), (0, None));
        assert_eq!((result.main_base, result.exit_code), (BASE, Some(7)));
        assert_eq!(result.events.len(), 1);

        // Each field defaults on its own, and both survive a round trip.
        let mut recorder = StepRecorder::new();
        recorder.step(3, BASE, StepClass::ImageOther, unread);
        recorder.step(3, BASE + 1, StepClass::ImageOther, unread);
        let profile = recorder.finish(Duration::from_millis(5));
        let current = UnpackResult {
            detected: false,
            oep: None,
            main_base: BASE,
            exit_code: None,
            gave_up: true,
            reason: step_budget_reason(2, 2),
            events: Vec::new(),
            steps: 2,
            profile: Some(profile.clone()),
            candidates: Vec::new(),
        };
        let json = serde_json::to_value(&current).unwrap();
        for missing in [&["steps"][..], &["profile"], &["steps", "profile"], &[]] {
            let mut stored = json.clone();
            for field in missing {
                let removed = stored.as_object_mut().unwrap().remove(*field);
                assert!(removed.is_some(), "{field}");
            }
            let parsed: UnpackResult = serde_json::from_value(stored)
                .unwrap_or_else(|error| panic!("without {missing:?}: {error}"));
            let steps = if missing.contains(&"steps") { 0 } else { 2 };
            let kept = (!missing.contains(&"profile")).then(|| profile.clone());
            assert_eq!((parsed.steps, parsed.profile), (steps, kept), "{missing:?}");
            assert!(parsed.gave_up);
            assert_eq!(parsed.reason, current.reason);
        }
    }

    #[test]
    fn stop_reasons_name_the_limit_and_the_step_count() {
        assert_eq!(
            timeout_reason(90_000, 123_456),
            "timeout after 90000 ms (123456 steps)"
        );
        assert_eq!(timeout_reason(0, 0), "timeout after 0 ms (0 steps)");
        assert_eq!(
            timeout_reason(u32::MAX, 7),
            "timeout after 4294967295 ms (7 steps)"
        );
        assert_eq!(
            step_budget_reason(800_000, 800_000),
            "step budget (800000) exhausted after 800000 steps; no unpacked payload observed"
        );
        assert_eq!(
            step_budget_reason(2_000, 2_001),
            "step budget (2000) exhausted after 2001 steps; no unpacked payload observed"
        );
    }
}
