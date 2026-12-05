//! Partial integer state for proving read footprints from finite selectors.

use super::{EvalError, Flags, Machine};
use crate::cancellation::Cancellation;
use crate::ir::{Condition, Gpr, Operation, flow::written_registers, liveness};

#[derive(Clone, Copy)]
pub(crate) struct IntegerState {
    registers: [u64; 16],
    known: [u64; 16],
    flags: Flags,
}

pub(crate) struct IntegerProbe(Machine);

impl IntegerProbe {
    pub(crate) fn new() -> Self {
        Self(Machine::strict())
    }

    pub(crate) fn state(&self) -> IntegerState {
        IntegerState {
            registers: self.0.registers,
            known: self.0.gpr_known,
            flags: self.0.flags,
        }
    }

    pub(crate) fn restore(&mut self, state: IntegerState) {
        self.0.registers = state.registers;
        self.0.gpr_known = state.known;
        self.0.flags = state.flags;
    }

    pub(crate) fn seed(&mut self, register: Gpr, value: u64) {
        self.0.set_register(register, value);
    }

    pub(crate) fn known(&self, register: Gpr) -> Option<u64> {
        self.0.known_register(register).ok()
    }

    pub(crate) fn condition(&self, condition: Condition) -> Option<bool> {
        self.0.flags.test(condition).ok()
    }

    pub(crate) fn forget(&mut self, operation: &Operation) {
        for register in written_registers(operation).into_iter().flatten() {
            self.0.gpr_known[register.parent as usize] = 0;
        }
        if liveness::effects(operation).defs.has_flags() {
            self.0.flags = Flags::default();
        }
    }

    pub(crate) fn step(&mut self, va: u64, operation: &Operation) -> bool {
        if !matches!(
            operation,
            Operation::Nop
                | Operation::Move { .. }
                | Operation::Address { .. }
                | Operation::Update { .. }
                | Operation::Compare { .. }
                | Operation::CarryArithmetic { .. }
                | Operation::ConditionalMove { .. }
                | Operation::SetCondition { .. }
                | Operation::BitNot { .. }
                | Operation::Shift { .. }
        ) {
            return false;
        }
        let effects = liveness::effects(operation);
        if effects.reads_memory || effects.writes_memory {
            return false;
        }
        match self.0.integer_effect(va, operation, Cancellation::NEVER) {
            Ok(()) => true,
            Err(EvalError::UninitializedRegister(_) | EvalError::UndefinedFlag(_)) => {
                self.forget(operation);
                true
            }
            Err(_) => false,
        }
    }
}
