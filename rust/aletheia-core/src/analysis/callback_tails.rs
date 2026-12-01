//! Identify a terminal transfer through a caller-supplied Win64 register.

use super::{AnalysisSnapshot, local_tails::VERIFIED_TAIL_INSTRUCTIONS};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::frame::{MAX_FIXED_STACK_BYTES, WIN64_HOME_BYTES, fixed_rsp_adjustment};
use crate::ir::liveness::{self, RegSet};
use crate::ir::{
    Address, AddressWidth, Extend, Function, Gpr, Location, Operation, Register, RegisterPart,
    Source, Target, Value, Width,
};
use crate::pe::unwind;
use std::collections::BTreeMap;

pub(crate) struct CallbackTail {
    pub(crate) source: Source,
    pub(crate) register: Register,
    pub(crate) incoming: Gpr,
}

impl AnalysisSnapshot {
    pub(super) fn prove_callback_tail(
        &self,
        function: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<Option<CallbackTail>, Cancelled> {
        if function.instructions.is_empty()
            || function.instructions.len() > VERIFIED_TAIL_INSTRUCTIONS as usize
            || function.seh.is_some()
            || function.cxx_eh.is_some()
        {
            return Ok(None);
        }
        let entry = &function.instructions[0];
        let Some(rva) = entry
            .source
            .rva
            .filter(|_| entry.source.va == function.entry_va)
        else {
            return Ok(None);
        };
        let Ok(Some(unwind)) =
            unwind::for_entry(&self.raw, &self.pe, &self.x64_function_table, rva)
        else {
            return Ok(None);
        };
        if unwind.handler_flags != 0
            || function.instructions.iter().any(|instruction| {
                instruction.source.rva.is_none_or(|rva| {
                    rva < unwind.range.start_rva
                        || rva
                            .checked_add(instruction.source.byte_len)
                            .is_none_or(|end| end > unwind.range.end_rva)
                })
            })
        {
            return Ok(None);
        }

        let layout = Layout::new(function, cancel)?;
        if layout.overlapping || layout.needs_label(0) {
            return Ok(None);
        }
        let mut exits = function
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, instruction)| function.successors(instruction).unresolved);
        let Some((jump, instruction)) = exits.next() else {
            return Ok(None);
        };
        let Operation::Jump {
            target:
                Target::Indirect {
                    location: Location::Register { register },
                },
        } = instruction.operation
        else {
            return Ok(None);
        };
        if exits.next().is_some() || register.part != RegisterPart::Full64 {
            return Ok(None);
        }
        let mut reaching = vec![false; function.instructions.len()];
        let mut pending = vec![jump];
        while let Some(at) = pending.pop() {
            cancel.check()?;
            if std::mem::replace(&mut reaching[at], true) {
                continue;
            }
            // Forward edges permit one bounded pass and an exact join.
            if layout.predecessors[at].iter().any(|&prior| prior >= at) {
                return Ok(None);
            }
            if at != 0
                && let Some(rva) = function.instructions[at].source.rva
                && self
                    .function_catalog
                    .candidates
                    .binary_search_by_key(&rva, |entry| entry.rva)
                    .is_ok()
            {
                return Ok(None);
            }
            pending.extend(layout.predecessors[at].iter().copied());
        }
        if !reaching[0] {
            return Ok(None);
        }
        for instruction in &function.instructions {
            cancel.check()?;
            if function
                .successors(instruction)
                .addresses()
                .any(|va| layout.index(va).is_none())
            {
                return Ok(None);
            }
            if let Operation::Call { target, .. } = instruction.operation {
                let destination = match target {
                    Target::Direct { va } => Some(va),
                    Target::Indirect { .. } => function
                        .indirect_target(instruction.source.va)
                        .map(|target| target.target_va),
                };
                if destination
                    .and_then(|va| layout.index(va))
                    .is_some_and(|at| at != 0 && reaching[at])
                {
                    return Ok(None);
                }
            }
        }

        let mut states = vec![None; reaching.len()];
        let initial = State::entry();
        states[0] = Some(initial.clone());
        for at in 0..jump {
            cancel.check()?;
            let Some(mut state) = states[at].take() else {
                continue;
            };
            if !state.apply(&function.instructions[at].operation) {
                return Ok(None);
            }
            for &next in layout.successors(at).iter().filter(|&&next| reaching[next]) {
                if let Some(old) = &mut states[next] {
                    if !old.merge(&state) {
                        return Ok(None);
                    }
                } else {
                    states[next] = Some(state.clone());
                }
            }
        }
        let Some(state) = &states[jump] else {
            return Ok(None);
        };
        let preserved =
            RegSet::WIN64_RETURN.difference(RegSet::gpr(Gpr::Rax).union(RegSet::gpr(Gpr::Rsp)));
        if state.rsp != 0
            || preserved.gprs().any(|register| {
                state.registers[register as usize] != initial.registers[register as usize]
            })
        {
            return Ok(None);
        }
        Ok(state.registers[register.parent as usize]
            .filter(|&incoming| matches!(incoming, Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9))
            .map(|incoming| CallbackTail {
                source: instruction.source,
                register,
                incoming,
            }))
    }
}

/// Each tracked value is the exact full-width value of an entry register.
#[derive(Clone)]
struct State {
    rsp: i64,
    registers: [Option<Gpr>; 16],
    saves: BTreeMap<i64, Gpr>,
}

impl State {
    fn entry() -> Self {
        let mut registers = [None; 16];
        for gpr in RegSet::ALL.gprs().filter(|&gpr| gpr != Gpr::Rsp) {
            registers[gpr as usize] = Some(gpr);
        }
        Self {
            rsp: 0,
            registers,
            saves: BTreeMap::new(),
        }
    }

    fn merge(&mut self, other: &Self) -> bool {
        if self.rsp != other.rsp {
            return false;
        }
        for (value, right) in self.registers.iter_mut().zip(other.registers) {
            if *value != right {
                *value = None;
            }
        }
        self.saves
            .retain(|offset, value| other.saves.get(offset) == Some(value));
        true
    }

    fn adjust(&mut self, delta: i64) -> bool {
        let Some(rsp) = self
            .rsp
            .checked_add(delta)
            .filter(|rsp| (-MAX_FIXED_STACK_BYTES..=0).contains(rsp))
        else {
            return false;
        };
        self.rsp = rsp;
        self.saves.retain(|&offset, _| offset >= rsp);
        true
    }

    fn stack_slot(&self, address: Address, width: Width) -> Option<i64> {
        if address.width != AddressWidth::W64
            || address.base != Some(Gpr::Rsp)
            || address.index.is_some()
        {
            return None;
        }
        let start = self.rsp.checked_add(address.displacement as i64)?;
        let end = start.checked_add(i64::from(width.bits() / 8))?;
        (start >= self.rsp && (end <= 0 || (start >= 8 && end <= 8 + WIN64_HOME_BYTES)))
            .then_some(start)
    }

    fn origin(&self, source: Value) -> Option<Gpr> {
        match source {
            Value::Read {
                location: Location::Register { register },
            } if register.part == RegisterPart::Full64 => self.registers[register.parent as usize],
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W64,
                    },
            } => self
                .saves
                .get(&self.stack_slot(address, Width::W64)?)
                .copied(),
            _ => None,
        }
    }

    fn store(&mut self, start: i64, width: Width, value: Option<Gpr>) {
        let end = start + i64::from(width.bits() / 8);
        self.saves
            .retain(|&offset, _| end <= offset || offset + 8 <= start);
        if width == Width::W64
            && let Some(value) = value
        {
            self.saves.insert(start, value);
        }
    }

    fn apply(&mut self, operation: &Operation) -> bool {
        if let Some(delta) = fixed_rsp_adjustment(operation) {
            return self.adjust(delta);
        }
        match *operation {
            Operation::Move {
                destination: Location::Register { register },
                source,
                extend,
            } if register.parent != Gpr::Rsp => {
                let origin = if register.part == RegisterPart::Full64 && extend == Extend::None {
                    self.origin(source)
                } else {
                    None
                };
                self.registers[register.parent as usize] = origin;
            }
            Operation::Move {
                destination: Location::Memory { address, width },
                source,
                extend,
            } => {
                let Some(start) = self.stack_slot(address, width) else {
                    return false;
                };
                let origin = if extend == Extend::None {
                    self.origin(source)
                } else {
                    None
                };
                self.store(start, width, origin);
            }
            Operation::Push { source } if source.part == RegisterPart::Full64 => {
                if !self.adjust(-8) {
                    return false;
                }
                self.store(self.rsp, Width::W64, self.registers[source.parent as usize]);
            }
            Operation::Pop { destination }
                if destination.part == RegisterPart::Full64 && destination.parent != Gpr::Rsp =>
            {
                let value = self.saves.get(&self.rsp).copied();
                if !self.adjust(8) {
                    return false;
                }
                self.registers[destination.parent as usize] = value;
            }
            Operation::Nop
            | Operation::Branch { .. }
            | Operation::Jump {
                target: Target::Direct { .. },
            }
            | Operation::Compare { .. }
            | Operation::Update { .. }
            | Operation::Address { .. }
            | Operation::ConditionalMove { .. }
            | Operation::SetCondition { .. } => {
                let effects = liveness::effects(operation);
                if effects.untracked || effects.writes_memory || effects.defs.contains_gpr(Gpr::Rsp)
                {
                    return false;
                }
                for register in effects.defs.gprs() {
                    self.registers[register as usize] = None;
                }
            }
            _ => return false,
        }
        true
    }
}
