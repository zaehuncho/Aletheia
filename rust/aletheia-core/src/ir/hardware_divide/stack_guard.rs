//! Prove a private stack operand nonzero up to its divide or register reload.

use super::nonzero::{MAX_GUARD_SPAN, nonzero_edge};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::liveness::{self, RegSet};
use crate::ir::{
    AddressWidth, Alu, FlagEffects, Gpr, Location, Operation, RegisterPart, Value, Width,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Guard {
    pub(crate) compare: usize,
    pub(crate) branch: usize,
    pub(crate) read: usize,
    pub(crate) width: Width,
}

impl Guard {
    pub(super) fn prove(
        layout: &Layout<'_>,
        ssa: &Ssa,
        at: usize,
        divisor: Location,
    ) -> Option<Self> {
        if layout.overlapping {
            return None;
        }
        let instructions = &layout.function.instructions;
        let (read, location) = match divisor {
            Location::Memory { .. } => (at, divisor),
            Location::Register { register } => {
                let Definition::Write(read) = ssa.register(at, register.parent)? else {
                    return None;
                };
                let Operation::Move {
                    destination: Location::Register { register: written },
                    source: Value::Read { location },
                    ..
                } = instructions[read].operation
                else {
                    return None;
                };
                if written != register
                    || written.part == RegisterPart::High8
                    || location.width().bits() > register.part.width().bits()
                {
                    return None;
                }
                (read, location)
            }
        };
        let Location::Memory { address, width } = location else {
            return None;
        };
        if address.width != AddressWidth::W64
            || address.base != Some(Gpr::Rsp)
            || address.index.is_some()
        {
            return None;
        }
        let mut next = read;
        for _ in 0..MAX_GUARD_SPAN {
            let [prior] = layout.predecessors[next].as_slice() else {
                return None;
            };
            if !layout.has_incoming(next, &[*prior]) {
                return None;
            }
            let operation = &instructions[*prior].operation;
            if matches!(operation, Operation::Branch { .. }) {
                let (compare, target) = nonzero_edge(layout, ssa, *prior)?;
                if target != next
                    || instructions[compare].operation
                        != (Operation::Compare {
                            operator: Alu::Subtract,
                            left: Value::Read { location },
                            right: Value::Immediate { bits: 0, width },
                            flags: FlagEffects::Arithmetic,
                        })
                    || instructions[compare + 1..*prior].iter().any(|instruction| {
                        !preserves_slot(&instruction.operation)
                            || liveness::effects(&instruction.operation)
                                .defs
                                .intersects(RegSet::FLAGS)
                    })
                {
                    return None;
                }
                return Some(Self {
                    compare,
                    branch: *prior,
                    read,
                    width,
                });
            }
            if !layout.falls_through(*prior) || !preserves_slot(operation) {
                return None;
            }
            next = *prior;
        }
        None
    }
}

fn preserves_slot(operation: &Operation) -> bool {
    let effects = liveness::effects(operation);
    !effects.writes_memory && !effects.defs.contains_gpr(Gpr::Rsp)
}
