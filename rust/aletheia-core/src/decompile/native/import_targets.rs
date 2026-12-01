//! Identify named import slots from the exact call or tail jump operands.

use crate::ir::flow::Layout;
use crate::ir::frame::WIN64_HOME_BYTES;
use crate::ir::liveness::{self, RegSet};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Location, Operation, Register, RegisterPart, Target, Value,
    Width,
};

const MAX_SETUP_INSTRUCTIONS: usize = 8;

pub(in crate::decompile) struct ImportTarget {
    pub slot_va: u64,
    pub setup: Vec<u64>,
}

pub(in crate::decompile) fn at_call(layout: &Layout<'_>, at: usize) -> Option<ImportTarget> {
    let Operation::Call {
        target: Target::Indirect { location },
        ..
    } = layout.function.instructions.get(at)?.operation
    else {
        return None;
    };
    from_operand(layout, at, location)
}

pub(super) fn from_operand(
    layout: &Layout<'_>,
    at: usize,
    location: Location,
) -> Option<ImportTarget> {
    let Location::Register { mut register } = location else {
        return Some(ImportTarget {
            slot_va: slot(location)?,
            setup: Vec::new(),
        });
    };
    if layout.overlapping || !target_register(register) {
        return None;
    }

    let mut next = at;
    let mut touched = RegSet::default();
    let mut setup = Vec::new();
    for _ in 0..=MAX_SETUP_INSTRUCTIONS {
        let previous = next.checked_sub(1)?;
        if !layout.falls_through(previous) || !layout.has_incoming(next, &[previous]) {
            return None;
        }
        next = previous;
        let operation = &layout.function.instructions[previous].operation;
        if let Operation::Move {
            destination: Location::Register { register: defined },
            source: Value::Read { location },
            extend: Extend::None,
        } = *operation
            && defined == register
        {
            setup.push(layout.va(previous));
            if let Location::Register { register: source } = location {
                // The source still holds the pointer after the copy.
                if !target_register(source) || touched.contains_gpr(source.parent) {
                    return None;
                }
                register = source;
                continue;
            }
            setup.reverse();
            return Some(ImportTarget {
                slot_va: slot(location)?,
                setup,
            });
        }

        // Every intervening instruction must preserve the loaded pointer and
        // leave the load's value used exclusively by the transfer.
        let effect = liveness::effects(operation);
        let registers = effect.uses.union(effect.defs);
        if effect.untracked
            || effect.reads_memory
            || effect.writes_memory && !stack_argument_store(operation)
            || registers.contains_gpr(register.parent)
        {
            return None;
        }
        touched = touched.union(registers);
    }
    None
}

fn target_register(register: Register) -> bool {
    register.part == RegisterPart::Full64
        && matches!(register.parent, Gpr::Rax | Gpr::R10 | Gpr::R11)
}

fn stack_argument_store(operation: &Operation) -> bool {
    // The target is already in a register. The C stack proof still checks
    // the store's actual slot, width, and active frame bounds.
    matches!(
        *operation,
        Operation::Move {
            destination: Location::Memory {
                address: Address {
                    width: AddressWidth::W64,
                    base: Some(Gpr::Rsp),
                    index: None,
                    displacement,
                    ..
                },
                ..
            },
            extend: Extend::None,
            ..
        } if displacement as i64 >= WIN64_HOME_BYTES
    )
}

pub(in crate::decompile) fn at_tail(layout: &Layout<'_>, at: usize) -> Option<ImportTarget> {
    from_operand(layout, at, tail_location(layout.function, at)?)
}

pub(super) fn tail_location(function: &crate::ir::Function, at: usize) -> Option<Location> {
    let instruction = function.instructions.get(at)?;
    let Operation::Jump {
        target: Target::Indirect { location },
    } = instruction.operation
    else {
        return None;
    };
    if function.indirect_target(instruction.source.va).is_some()
        || function.jump_table(instruction.source.va).is_some()
    {
        return None;
    }
    Some(location)
}

pub(super) fn slot(location: Location) -> Option<u64> {
    let Location::Memory {
        address:
            Address {
                width: AddressWidth::W64,
                base: None,
                index: None,
                displacement,
                ..
            },
        width: Width::W64,
    } = location
    else {
        return None;
    };
    Some(displacement)
}
