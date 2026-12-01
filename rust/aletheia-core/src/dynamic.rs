//! Dynamic analysis core (T08 §4.2, §4.4).
//!
//! [`target`] is the platform-neutral debugger seam: the [`Target`] trait,
//! [`Budget`], [`Stop`] reasons, breakpoint specs and register files. [`win`]
//! is the Windows debug-API engine behind it, [`win::DebugApi`]: a session
//! that spawns a process under `DEBUG_ONLY_THIS_PROCESS` in a kill-on-close
//! job, keeps a thread table from debug events, and arbitrates software and
//! hardware breakpoints (shadow bytes, `FlushInstructionCache`, per-thread
//! restore → step → re-arm). It holds no unpack policy; `unpack.rs` is rebased
//! onto it in T08-M3, which also adds page traps.
//!
//! Off 64-bit Windows the engine is a stub whose `spawn` returns
//! [`DynError::NotSupported`].

pub mod target;

pub use target::{
    BpId, BreakpointHit, BreakpointSpec, Budget, BudgetKind, DynError, HardwareAccess, ModuleInfo,
    PageAccess, PageMechanism, Region, RegisterFile, Resume, Stop, Target, ThreadEvent, ThreadInfo,
};

/// The Windows debug-API engine. The bookkeeping in [`win::breakpoints`],
/// [`win::step`] and [`win::threads`] is platform-neutral; [`win::process`]
/// holds the Windows calls.
pub mod win {
    pub mod breakpoints;
    pub mod process;
    pub mod step;
    pub mod threads;

    pub use process::{DebugApi, SessionOptions, SpawnSpec};
}
