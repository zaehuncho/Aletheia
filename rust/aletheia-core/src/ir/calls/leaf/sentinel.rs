//! Recognize local readers that advance by one element until a zero value.

use super::ARGUMENT_REGISTERS;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::{AccessKind, FieldAccess, StackState};
use crate::ir::liveness;
use crate::ir::{
    AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Location, Operation, Register,
    RegisterPart, Value,
};

mod length;

#[derive(Clone, Copy)]
/// A sentinel scan whose result is independent of the buffer's address.
pub(in crate::ir::calls) struct Reader {
    pub(in crate::ir::calls) load: usize,
    pub(in crate::ir::calls) access: FieldAccess,
    pub(in crate::ir::calls) returns_byte_length: bool,
    initial: Option<(usize, FieldAccess)>,
}

impl Reader {
    pub(in crate::ir::calls) fn accesses(self) -> impl Iterator<Item = (usize, FieldAccess)> {
        self.initial.into_iter().chain([(self.load, self.access)])
    }
}

pub(crate) fn sentinel_length_accesses(
    layout: &Layout<'_>,
    states: &[StackState],
) -> Vec<FieldAccess> {
    length::prove(layout, states)
        .into_iter()
        .flat_map(|(_, reader)| reader.accesses().map(|(_, access)| access))
        .collect()
}

pub(super) fn readers(
    layout: &Layout<'_>,
    ssa: &Ssa,
    states: &[StackState],
    cancel: Cancellation<'_>,
) -> Result<[Option<Reader>; 4], Cancelled> {
    let mut readers = [None; 4];
    if let Some((argument, reader)) = length::prove(layout, states) {
        readers[argument] = Some(reader);
        return Ok(readers);
    }
    let instructions = &layout.function.instructions;
    for (branch, instruction) in instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Branch {
            condition: Condition::NotEqual,
            target_va,
            fallthrough_va,
        } = instruction.operation
        else {
            continue;
        };
        let Some(load) = layout.index(target_va) else {
            continue;
        };
        let Some(next) = layout.index(fallthrough_va) else {
            continue;
        };
        if branch <= load
            || next <= branch
            || !layout.straight(load, branch)
            || !layout.has_incoming(branch, &[branch - 1])
            || !layout.predecessors[load].contains(&branch)
        {
            continue;
        }
        let source = &instructions[load];
        let Operation::Move {
            destination: Location::Register { register: value },
            source:
                Value::Read {
                    location: Location::Memory { address, width },
                },
            extend,
        } = source.operation
        else {
            continue;
        };
        let Some(pointer) = address.base else {
            continue;
        };
        let Some(position) = ARGUMENT_REGISTERS
            .iter()
            .position(|&register| pointer == register)
        else {
            continue;
        };
        if address.width != AddressWidth::W64
            || address.displacement != 0
            || address.index.is_some()
            || value.parent == pointer
            || value.part == RegisterPart::High8
            || !(extend == Extend::Zero && value.part.width().bits() >= width.bits()
                || extend == Extend::None && value.part.width() == width)
        {
            continue;
        }
        let Some(Definition::Write(test)) = ssa.flags(branch) else {
            continue;
        };
        if !(load < test && test < branch)
            || ssa.register(test, value.parent) != Some(Definition::Write(load))
            || !tests_zero(&instructions[test].operation, value)
        {
            continue;
        }
        let mut advances = 0;
        let mut exclusive = true;
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            let effect = liveness::effects(&instruction.operation);
            if at == load || !effect.uses.union(effect.defs).contains_gpr(pointer) {
                continue;
            }
            if load < at
                && at < branch
                && advances_by(&instruction.operation, pointer, u64::from(width.bits() / 8))
                // A flag from the pointer increment can expose its address.
                && (!effect.defs.has_flags()
                    || (at < test && instructions[at + 1..test].iter().all(|instruction| {
                        !liveness::effects(&instruction.operation).uses.has_flags()
                    })))
            {
                advances += 1;
            } else {
                exclusive = false;
                break;
            }
        }
        if exclusive && advances == 1 {
            readers[position] = Some(Reader {
                load,
                access: FieldAccess {
                    source: source.source,
                    address,
                    offset: 0,
                    width,
                    kind: AccessKind::Read,
                },
                initial: None,
                returns_byte_length: false,
            });
        }
    }
    Ok(readers)
}

fn tests_zero(operation: &Operation, register: Register) -> bool {
    let value = Value::Read {
        location: Location::Register { register },
    };
    match *operation {
        Operation::Compare {
            left,
            right,
            operator: Alu::And,
            flags: FlagEffects::Logical,
        } => left == value && right == value,
        Operation::Compare {
            left,
            right: Value::Immediate { bits: 0, .. },
            operator: Alu::Subtract,
            flags: FlagEffects::Arithmetic,
        } => left == value,
        _ => false,
    }
}

fn advances_by(operation: &Operation, pointer: Gpr, bytes: u64) -> bool {
    let register = Register {
        parent: pointer,
        part: RegisterPart::Full64,
    };
    match *operation {
        Operation::Update {
            destination: Location::Register {
                register: destination,
            },
            operator: Alu::Add,
            source: Value::Immediate { bits, .. },
            ..
        } => destination == register && bits == bytes,
        Operation::Address {
            destination,
            address,
        } => {
            destination == register
                && address.base == Some(pointer)
                && address.width == AddressWidth::W64
                && address.index.is_none()
                && address.displacement == bytes
        }
        _ => false,
    }
}
