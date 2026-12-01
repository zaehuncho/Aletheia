//! The debugger seam (T08 §4.4): the [`Target`] trait and the types it uses.
//!
//! A target is stopped or running. [`Target::wait`] blocks until the target
//! stops, a [`Budget`] runs out, the caller cancels, or the target is lost;
//! [`Target::resume`] lets a stopped target run again. Breakpoints, memory
//! and register access need a stopped target, and return
//! [`DynError::NotStopped`] otherwise.
//!
//! Everything here is platform-neutral. The Windows debug-API engine is
//! `dynamic::win::DebugApi`; emulated, replay and dump targets come in later
//! milestones (T08-M9, M10).

use crate::cancellation::Cancellation;
use serde::Serialize;
use std::ops::Range;
use std::time::{Duration, Instant};

/// A breakpoint handle. Ids are never reused within a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct BpId(pub u32);

/// How a stopped target continues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    /// Run until the next stop.
    Continue,
    /// Execute one instruction on the stopped thread.
    StepInto,
    /// Like `StepInto`, except that a call runs until it returns to the next
    /// instruction (through a one-shot breakpoint there).
    StepOver,
    /// Run until the current function returns. Needs the unwinder (T08-M10).
    StepOut,
    /// Run until any thread reaches this address (a one-shot breakpoint).
    RunTo(u64),
}

/// The access a hardware breakpoint watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareAccess {
    /// Instruction fetch at the address (length 1).
    Execute,
    /// Data writes.
    Write,
    /// Data reads or writes.
    ReadWrite,
}

/// The access a page trap is armed for (T08-M3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PageAccess {
    Read,
    Write,
    Execute,
}

/// How a page trap is implemented (master plan D19; T08-M3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PageMechanism {
    /// One-shot `PAGE_GUARD`, re-armed after a step.
    Guard,
    /// A protection flip: write-armed is RX without W, exec-armed RW without X.
    ProtectionFlip,
}

/// What to break on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakpointSpec {
    /// An `int3` at `va`, with the original byte kept as a shadow.
    Software { va: u64 },
    /// A debug-register breakpoint. `len` is 1, 2, 4 or 8, `va` is aligned to
    /// it, and `Execute` needs length 1.
    Hardware {
        va: u64,
        len: u8,
        access: HardwareAccess,
    },
    /// A page trap over `range` (T08-M3; not supported before then).
    Page {
        range: Range<u64>,
        access: PageAccess,
        mechanism: PageMechanism,
    },
}

/// Which mechanism reported a breakpoint stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "mechanism", rename_all = "snake_case")]
pub enum BreakpointHit {
    Software,
    Hardware { slot: u8, access: HardwareAccess },
}

/// The budget that ended a wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKind {
    Steps,
    Events,
    WallClock,
}

/// A thread lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ThreadEvent {
    Created,
    Exited { code: u32 },
}

/// Why [`Target::wait`] returned.
///
/// After `Initial`, `Breakpoint`, `Step`, `Exception`, `ModuleLoad`,
/// `ThreadEvent`, and a `Budget` stop for steps or events, the target is
/// stopped and can be inspected and resumed. After a `Budget` stop for wall
/// clock time, `Timeout` and `Cancelled` it is still running: the caller may
/// wait again or kill it. After `Exited` and `TargetLost` it is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "stop", rename_all = "snake_case")]
pub enum Stop {
    /// The loader breakpoint, before the main image's entry point runs.
    Initial { tid: u32 },
    /// A breakpoint of this session. `temporary` marks a `RunTo` target, which
    /// is removed when it is hit.
    Breakpoint {
        id: BpId,
        tid: u32,
        va: u64,
        hit: BreakpointHit,
        temporary: bool,
    },
    /// A `StepInto` or `StepOver` finished; `va` is the new instruction
    /// pointer.
    Step { tid: u32, va: u64 },
    /// An exception this session does not own. Resuming passes it to the
    /// debuggee's handlers.
    Exception {
        tid: u32,
        code: u32,
        va: u64,
        first_chance: bool,
    },
    /// A module was mapped (the main image included), when the session asks
    /// for module stops.
    ModuleLoad { tid: u32, base: u64 },
    /// A thread started or exited, when the session asks for thread stops.
    ThreadEvent { tid: u32, event: ThreadEvent },
    /// The process exited with this code.
    Exited { code: u32 },
    /// A budget ran out. For `Steps` the target stands after the last allowed
    /// step; for `Events` at the event that used the budget up.
    Budget { kind: BudgetKind },
    /// No debug event arrived within [`Budget::idle`].
    Timeout,
    /// The caller's cancellation fired.
    Cancelled,
    /// The debug channel failed; the reason names the call.
    TargetLost { reason: String },
}

/// Step, event and wall-clock limits for a run of waits.
///
/// The wall clock starts when the budget is made. Steps count every
/// finished `StepInto` or `StepOver`; events count every debug event,
/// including those the engine handles without stopping. A budget of `n` steps
/// allows `n` steps: the stop at which the `n`th finishes is reported as
/// `Budget { kind: Steps }` instead of `Step`.
#[derive(Debug, Clone)]
pub struct Budget {
    pub max_steps: u64,
    pub max_events: u64,
    pub wall_clock: Duration,
    /// Longest time one wait may go without any debug event before it returns
    /// `Stop::Timeout`. `None` waits until the wall clock runs out.
    pub idle: Option<Duration>,
    started: Instant,
    steps: u64,
    events: u64,
}

impl Budget {
    /// `UnpackOptions`'s step default.
    pub const DEFAULT_STEPS: u64 = 200_000;
    pub const DEFAULT_EVENTS: u64 = 1_000_000;
    /// `UnpackOptions`'s timeout default.
    pub const DEFAULT_WALL_CLOCK: Duration = Duration::from_secs(30);

    pub fn new(max_steps: u64, max_events: u64, wall_clock: Duration) -> Self {
        Self {
            max_steps,
            max_events,
            wall_clock,
            idle: None,
            started: Instant::now(),
            steps: 0,
            events: 0,
        }
    }

    pub fn with_idle(mut self, idle: Duration) -> Self {
        self.idle = Some(idle);
        self
    }

    pub fn steps_used(&self) -> u64 {
        self.steps
    }

    pub fn events_used(&self) -> u64 {
        self.events
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// Counts one finished step; true when that used the step budget up.
    pub fn charge_step(&mut self) -> bool {
        self.steps = self.steps.saturating_add(1);
        self.steps >= self.max_steps
    }

    /// Counts one debug event; true when that used the event budget up.
    pub fn charge_event(&mut self) -> bool {
        self.events = self.events.saturating_add(1);
        self.events >= self.max_events
    }

    pub fn wall_clock_spent(&self) -> bool {
        self.elapsed() >= self.wall_clock
    }

    pub fn remaining_wall_clock(&self) -> Duration {
        self.wall_clock.saturating_sub(self.elapsed())
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new(
            Self::DEFAULT_STEPS,
            Self::DEFAULT_EVENTS,
            Self::DEFAULT_WALL_CLOCK,
        )
    }
}

/// x64 general registers, the instruction pointer and the flags.
///
/// Debug registers belong to the breakpoint arbiter and are not part of it.
/// [`Target::set_registers`] keeps the trap and resume flags the engine owns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct RegisterFile {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

/// A thread the session has seen. `created_seq` and `exited_seq` are debug
/// event sequence numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreadInfo {
    pub tid: u32,
    pub start_va: u64,
    pub teb: u64,
    pub created_seq: u64,
    pub exited_seq: Option<u64>,
    pub exit_code: Option<u32>,
}

/// A mapped module. `path` is what the system reported for the image file;
/// it is a label, never a path to open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleInfo {
    pub base: u64,
    pub size: u64,
    pub path: Option<String>,
    pub main: bool,
    pub loaded_seq: u64,
}

impl ModuleInfo {
    pub fn contains(&self, va: u64) -> bool {
        va >= self.base && va - self.base < self.size
    }
}

/// One `VirtualQueryEx`-style region: raw state, protection and type values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DynError {
    #[error("not supported: {0}")]
    NotSupported(&'static str),
    #[error("the target is running; wait for a stop first")]
    NotStopped,
    #[error("the target is stopped; resume it before waiting")]
    AlreadyStopped,
    #[error("the target has exited")]
    Exited,
    #[error("the target was lost: {0}")]
    Lost(String),
    #[error("invalid spawn request: {0}")]
    InvalidSpawn(&'static str),
    #[error("{call} failed with Windows error {code}")]
    Os { call: &'static str, code: u32 },
    #[error("invalid breakpoint: {0}")]
    InvalidBreakpoint(&'static str),
    #[error("a software breakpoint already exists at {va:#x}")]
    DuplicateBreakpoint { va: u64 },
    #[error("all four hardware breakpoint slots are in use")]
    NoHardwareSlot,
    #[error("unknown breakpoint {0:?}")]
    UnknownBreakpoint(BpId),
    #[error("unknown thread {0}")]
    UnknownThread(u32),
    #[error("{what} limit of {limit} reached")]
    Limit { what: &'static str, limit: usize },
}

/// A debuggee the suite can stop, inspect and resume (T08 §4.4).
pub trait Target {
    fn wait(&mut self, budget: &mut Budget, cancel: Cancellation<'_>) -> Result<Stop, DynError>;
    fn resume(&mut self, how: Resume) -> Result<(), DynError>;
    fn set_breakpoint(&mut self, spec: BreakpointSpec) -> Result<BpId, DynError>;
    /// Flips a page trap between exec-armed and write-armed (T08-M3).
    fn modify_page_trap(&mut self, id: BpId, access: PageAccess) -> Result<(), DynError>;
    fn clear_breakpoint(&mut self, id: BpId) -> Result<(), DynError>;
    /// Reads target memory; software breakpoints show their original bytes.
    /// Returns the length of the readable prefix.
    fn read_memory(&mut self, va: u64, out: &mut [u8]) -> Result<usize, DynError>;
    /// Writes target memory; bytes under a software breakpoint update its
    /// shadow and the `int3` stays. Logged as instrumentation.
    fn write_memory(&mut self, va: u64, bytes: &[u8]) -> Result<usize, DynError>;
    fn registers(&mut self, tid: u32) -> Result<RegisterFile, DynError>;
    fn set_registers(&mut self, tid: u32, regs: &RegisterFile) -> Result<(), DynError>;
    fn threads(&self) -> &[ThreadInfo];
    fn modules(&self) -> &[ModuleInfo];
    fn regions(&mut self, limit: usize) -> Result<Vec<Region>, DynError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_step_budget_of_three_is_used_up_by_the_third_step() {
        let mut budget = Budget::new(3, 10, Duration::from_secs(60));
        assert!(!budget.charge_step());
        assert!(!budget.charge_step());
        assert!(budget.charge_step());
        assert_eq!(budget.steps_used(), 3);
        assert_eq!(budget.events_used(), 0);
    }

    #[test]
    fn an_event_budget_counts_independently_of_steps() {
        let mut budget = Budget::new(1, 2, Duration::from_secs(60));
        assert!(!budget.charge_event());
        assert!(budget.charge_event());
        assert_eq!(budget.events_used(), 2);
        assert_eq!(budget.steps_used(), 0);
    }

    #[test]
    fn a_zero_wall_clock_is_spent_at_once() {
        let budget = Budget::new(1, 1, Duration::ZERO);
        assert!(budget.wall_clock_spent());
        assert_eq!(budget.remaining_wall_clock(), Duration::ZERO);
        let budget = Budget::new(1, 1, Duration::from_secs(3600));
        assert!(!budget.wall_clock_spent());
    }

    #[test]
    fn stops_serialize_with_a_stop_tag() {
        let stop = Stop::Budget {
            kind: BudgetKind::Steps,
        };
        assert_eq!(
            serde_json::to_string(&stop).unwrap(),
            r#"{"stop":"budget","kind":"steps"}"#
        );
        let stop = Stop::Breakpoint {
            id: BpId(3),
            tid: 9,
            va: 16,
            hit: BreakpointHit::Hardware {
                slot: 1,
                access: HardwareAccess::Execute,
            },
            temporary: false,
        };
        assert_eq!(
            serde_json::to_string(&stop).unwrap(),
            r#"{"stop":"breakpoint","id":3,"tid":9,"va":16,"hit":{"mechanism":"hardware","slot":1,"access":"execute"},"temporary":false}"#
        );
    }

    #[test]
    fn module_ranges_are_half_open() {
        let module = ModuleInfo {
            base: 0x1000,
            size: 0x10,
            path: None,
            main: false,
            loaded_seq: 1,
        };
        assert!(module.contains(0x1000));
        assert!(module.contains(0x100f));
        assert!(!module.contains(0x1010));
        assert!(!module.contains(0xfff));
    }
}
