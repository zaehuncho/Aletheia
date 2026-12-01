//! Per-thread step bookkeeping (T08 §4.4).
//!
//! Every restore → step → re-arm sequence is a [`ThreadStep`] owned by one
//! thread: resuming off a software breakpoint lifts its `int3` and steps that
//! thread once with the other threads suspended; resuming off a hardware
//! execute hit disables that slot on that thread for one step. The trap-flag
//! exception that ends the step re-arms it. A caller's `StepInto` rides the
//! same step. [`classify_single_step`] decides what a single-step exception
//! means; [`step_over_target`] finds the return address a `StepOver` of a call
//! runs to.

use crate::dynamic::win::breakpoints::Arbiter;
use iced_x86::{Decoder, DecoderOptions, FlowControl};
use std::collections::BTreeMap;

/// The longest x86 instruction.
pub const MAX_INSTRUCTION_BYTES: usize = 15;

/// What a pending step must put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rearm {
    /// Write the `int3` at `va` again.
    Software { va: u64 },
    /// Enable debug-register `slot` on this thread again.
    Hardware { slot: u8 },
}

/// A thread's step in flight.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ThreadStep {
    pub rearm: Option<Rearm>,
    /// The caller asked for this step (`StepInto`, or `StepOver` of a
    /// non-call), so its end is reported.
    pub user_step: bool,
    /// The trap flag is already set for this step.
    pub trap_set: bool,
}

impl ThreadStep {
    /// The debug-register slots this thread runs without.
    pub fn suppressed_slots(&self) -> u8 {
        match self.rearm {
            Some(Rearm::Hardware { slot }) => 1 << (slot & 3),
            _ => 0,
        }
    }
}

/// Steps in flight, and the threads suspended for a software re-arm.
#[derive(Debug, Default)]
pub struct StepTable {
    threads: BTreeMap<u32, ThreadStep>,
    suspended: Vec<u32>,
    suspended_for: Option<u32>,
}

impl StepTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entry(&mut self, tid: u32) -> &mut ThreadStep {
        self.threads.entry(tid).or_default()
    }

    pub fn get(&self, tid: u32) -> Option<&ThreadStep> {
        self.threads.get(&tid)
    }

    pub fn take(&mut self, tid: u32) -> Option<ThreadStep> {
        self.threads.remove(&tid)
    }

    pub fn suppressed_slots(&self, tid: u32) -> u8 {
        self.threads
            .get(&tid)
            .map_or(0, ThreadStep::suppressed_slots)
    }

    /// Whether some thread is stepping off a software breakpoint with the
    /// others suspended.
    pub fn software_rearm_in_flight(&self) -> bool {
        self.suspended_for.is_some()
    }

    /// Records the threads suspended while `owner` steps.
    pub fn record_suspended(&mut self, owner: u32, suspended: Vec<u32>) {
        self.suspended_for = Some(owner);
        self.suspended = suspended;
    }

    /// The threads to resume once `owner`'s step is over; empty when `owner`
    /// did not suspend any.
    pub fn release_suspended(&mut self, owner: u32) -> Vec<u32> {
        if self.suspended_for == Some(owner) {
            self.suspended_for = None;
            std::mem::take(&mut self.suspended)
        } else {
            Vec::new()
        }
    }
}

/// What a single-step exception on a thread is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleStepClass {
    /// A hardware breakpoint of this session hit.
    Hardware { slot: u8 },
    /// The end of a step the caller asked for.
    Step,
    /// The end of an engine-only re-arm step: continue without stopping.
    Internal,
    /// Not this session's: pass it to the debuggee.
    Foreign,
}

/// Classifies a single-step exception on a thread from its pending step and
/// the DR6 value of the exception.
///
/// A DR6 hit bit (B0–B3) counts only for an occupied slot that was enabled
/// while the thread ran. The Intel SDM (vol. 3, 18.2.3) says B0–B3 may be set
/// for a breakpoint whose L/G enable in DR7 is clear, and that a handler
/// should check only the bits of enabled breakpoints. The slot of a hardware
/// execute hit is disabled on its thread for the step off it
/// ([`ThreadStep::suppressed_slots`]), so a bit for that slot on the trap that
/// ends the step is not a new hit.
pub fn classify_single_step(
    pending: Option<&ThreadStep>,
    dr6: u64,
    arbiter: &Arbiter,
) -> SingleStepClass {
    let suppressed = pending.map_or(0, ThreadStep::suppressed_slots);
    let hardware = arbiter.hardware_hit(dr6 & !u64::from(suppressed));
    match (pending, hardware) {
        (_, Some(slot)) => SingleStepClass::Hardware { slot },
        (Some(step), None) if step.user_step => SingleStepClass::Step,
        (Some(_), None) => SingleStepClass::Internal,
        (None, None) => SingleStepClass::Foreign,
    }
}

/// For a call instruction at `rip`, the address after it; `None` for any
/// other instruction or bytes that do not decode.
pub fn step_over_target(bytes: &[u8], rip: u64) -> Option<u64> {
    let bytes = &bytes[..bytes.len().min(MAX_INSTRUCTION_BYTES)];
    let mut decoder = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let instruction = decoder.decode();
    if instruction.is_invalid() {
        return None;
    }
    matches!(
        instruction.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    )
    .then(|| instruction.next_ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::dynamic::target::HardwareAccess;
    use crate::dynamic::win::breakpoints::DR6_SINGLE_STEP;

    /// An arbiter with an execute breakpoint in each of the first `slots` slots.
    fn arbiter_with(slots: u8) -> Arbiter {
        let mut arbiter = Arbiter::new();
        for slot in 0..slots {
            let (_, got) = arbiter
                .add_hardware(0x1000 + u64::from(slot), 1, HardwareAccess::Execute)
                .unwrap();
            assert_eq!(got, slot);
        }
        arbiter
    }

    #[test]
    fn a_hardware_hit_wins_over_a_pending_step() {
        let arbiter = arbiter_with(3);
        let step = ThreadStep {
            rearm: Some(Rearm::Software { va: 1 }),
            user_step: true,
            trap_set: true,
        };
        assert_eq!(
            classify_single_step(Some(&step), DR6_SINGLE_STEP | 0b100, &arbiter),
            SingleStepClass::Hardware { slot: 2 }
        );
        assert_eq!(
            classify_single_step(None, 0b001, &arbiter),
            SingleStepClass::Hardware { slot: 0 }
        );
        // A bit for an empty slot is not a hit.
        assert_eq!(
            classify_single_step(None, 0b1000, &arbiter),
            SingleStepClass::Foreign
        );
    }

    #[test]
    fn pending_steps_are_reported_only_when_the_caller_asked() {
        let arbiter = arbiter_with(2);
        let user = ThreadStep {
            rearm: None,
            user_step: true,
            trap_set: true,
        };
        let rearm_only = ThreadStep {
            rearm: Some(Rearm::Hardware { slot: 1 }),
            user_step: false,
            trap_set: true,
        };
        assert_eq!(
            classify_single_step(Some(&user), DR6_SINGLE_STEP, &arbiter),
            SingleStepClass::Step
        );
        assert_eq!(
            classify_single_step(Some(&rearm_only), DR6_SINGLE_STEP, &arbiter),
            SingleStepClass::Internal
        );
        assert_eq!(
            classify_single_step(None, DR6_SINGLE_STEP, &arbiter),
            SingleStepClass::Foreign
        );
    }

    #[test]
    fn a_stale_dr6_bit_for_the_slot_suppressed_by_the_step_off_is_not_a_hit() {
        let arbiter = arbiter_with(2);
        // The step off a hardware execute hit in slot 0 runs with slot 0
        // disabled. A B0 bit on the trap that ends it is stale, whatever the
        // step was for.
        let rearm_only = ThreadStep {
            rearm: Some(Rearm::Hardware { slot: 0 }),
            user_step: false,
            trap_set: true,
        };
        let stepping = ThreadStep {
            user_step: true,
            ..rearm_only
        };
        let stale = DR6_SINGLE_STEP | 0b01;
        assert_eq!(
            classify_single_step(Some(&rearm_only), stale, &arbiter),
            SingleStepClass::Internal
        );
        assert_eq!(
            classify_single_step(Some(&stepping), stale, &arbiter),
            SingleStepClass::Step
        );
        assert_eq!(
            classify_single_step(Some(&rearm_only), 0b01, &arbiter),
            SingleStepClass::Internal
        );
        // Slot 1 stayed enabled during that step: its bit is a real hit.
        assert_eq!(
            classify_single_step(Some(&rearm_only), DR6_SINGLE_STEP | 0b11, &arbiter),
            SingleStepClass::Hardware { slot: 1 }
        );
        // Without a step in flight nothing is suppressed, so B0 is a hit.
        assert_eq!(
            classify_single_step(None, stale, &arbiter),
            SingleStepClass::Hardware { slot: 0 }
        );
        // A software step-off suppresses no slot.
        let software = ThreadStep {
            rearm: Some(Rearm::Software { va: 0x1000 }),
            user_step: false,
            trap_set: true,
        };
        assert_eq!(
            classify_single_step(Some(&software), stale, &arbiter),
            SingleStepClass::Hardware { slot: 0 }
        );
    }

    #[test]
    fn a_hardware_rearm_suppresses_only_its_slot() {
        let mut table = StepTable::new();
        table.entry(7).rearm = Some(Rearm::Hardware { slot: 3 });
        table.entry(8).rearm = Some(Rearm::Software { va: 0x10 });
        assert_eq!(table.suppressed_slots(7), 0b1000);
        assert_eq!(table.suppressed_slots(8), 0);
        assert_eq!(table.suppressed_slots(9), 0);
        assert_eq!(
            table.take(7).unwrap().rearm,
            Some(Rearm::Hardware { slot: 3 })
        );
        assert_eq!(table.suppressed_slots(7), 0);
    }

    #[test]
    fn suspended_threads_are_released_only_to_their_owner() {
        let mut table = StepTable::new();
        table.record_suspended(5, vec![6, 7]);
        assert!(table.software_rearm_in_flight());
        assert!(table.release_suspended(6).is_empty());
        assert_eq!(table.release_suspended(5), vec![6, 7]);
        assert!(!table.software_rearm_in_flight());
        assert!(table.release_suspended(5).is_empty());
    }

    #[test]
    fn step_over_targets_follow_calls_only() {
        // call rel32
        assert_eq!(step_over_target(&[0xE8, 0, 0, 0, 0], 0x1000), Some(0x1005));
        // call qword ptr [rip+0]
        assert_eq!(
            step_over_target(&[0xFF, 0x15, 0, 0, 0, 0, 0x90], 0x2000),
            Some(0x2006)
        );
        // call rax
        assert_eq!(step_over_target(&[0xFF, 0xD0], 0x3000), Some(0x3002));
        // jmp rel32, nop, ret, a truncated call, nothing
        assert_eq!(step_over_target(&[0xE9, 0, 0, 0, 0], 0x1000), None);
        assert_eq!(step_over_target(&[0x90], 0x1000), None);
        assert_eq!(step_over_target(&[0xC3], 0x1000), None);
        assert_eq!(step_over_target(&[0xE8, 0], 0x1000), None);
        assert_eq!(step_over_target(&[], 0x1000), None);
    }
}
