//! Prove byte scans whose returned pointer difference is invariant under relocation.

use super::{ARGUMENT_REGISTERS, Reader, advances_by, tests_zero};
use crate::ir::flow::Layout;
use crate::ir::frame::{
    AccessKind, FieldAccess, StackState, VOLATILE_REGS, WIN64_HOME_BYTES, fixed_rsp_adjustment,
};
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Instruction, Location,
    Operation, Register, RegisterPart, Target, Value, Width,
};

pub(super) fn prove(layout: &Layout<'_>, states: &[StackState]) -> Option<(usize, Reader)> {
    let function = layout.function;
    if layout.overlapping
        || function.seh.is_some()
        || function.cxx_eh.is_some()
        || layout.index(function.entry_va) != Some(0)
    {
        return None;
    }
    match function.instructions.len() {
        9 => in_registers(layout),
        19 if states.len() == 19 => in_slots(layout, states),
        _ => None,
    }
}

fn in_registers(layout: &Layout<'_>) -> Option<(usize, Reader)> {
    let instructions = &layout.function.instructions;
    // Test the first byte, save the base, and skip the loop if it is zero.
    let first = compare_byte(&instructions[0])?;
    let pointer = first.address.base?;
    let argument = argument_position(pointer)?;
    let (base, copied) = register_copy(&instructions[1].operation)?;
    if base == pointer
        || copied != pointer
        || !branch(layout, 2, Condition::Equal, 6, 3)
        || !advances_by(&instructions[3].operation, pointer, 1)
    {
        return None;
    }
    let access = compare_byte(&instructions[4])?;
    if access.address.base != Some(pointer)
        || !branch(layout, 5, Condition::NotEqual, 3, 6)
        || !returns_length(instructions, 6, pointer, base)
        || !matches!(
            instructions[8].operation,
            Operation::Return { stack_adjust: 0 }
        )
        || !linear(layout, &[0, 1, 3, 4, 6, 7])
    {
        return None;
    }
    Some((
        argument,
        Reader {
            load: 4,
            access,
            initial: Some((0, first)),
            returns_byte_length: true,
        },
    ))
}

fn in_slots(layout: &Layout<'_>, states: &[StackState]) -> Option<(usize, Reader)> {
    let instructions = &layout.function.instructions;
    // A1 separates the caller's object from the cursor home and private base slot.
    // The entry pointer is homed, then copied into the private slot.
    let (cursor, argument) = store_pointer(instructions, states, 0)?;
    let position = argument_position(argument)?;
    let allocation = fixed_rsp_adjustment(&instructions[1].operation)?;
    let (initial, from_home) = load_pointer(instructions, states, 2)?;
    let (base, saved) = store_pointer(instructions, states, 3)?;
    if cursor < 8
        || cursor.checked_add(8)? > 8 + WIN64_HOME_BYTES
        || base.checked_add(8)? > 0
        || allocation >= 0
        || allocation.checked_neg()? != fixed_rsp_adjustment(&instructions[17].operation)?
        || from_home != cursor
        || saved != initial
        || !jump(layout, 4, 8)
    {
        return None;
    }

    // The back edge updates only the cursor, by exactly one, then retests it.
    let (step, step_source) = load_pointer(instructions, states, 5)?;
    let (step_slot, updated) = store_pointer(instructions, states, 7)?;
    let (test, test_slot) = load_pointer(instructions, states, 8)?;
    if step_source != cursor
        || step_slot != cursor
        || updated != step
        || test_slot != cursor
        || !advances_by(&instructions[6].operation, step, 1)
    {
        return None;
    }
    let (value, access) = load_byte(&instructions[9])?;
    if access.address.base != Some(test)
        || !tests_zero(&instructions[10].operation, value)
        || !branch(layout, 11, Condition::Equal, 13, 12)
        || !jump(layout, 12, 5)
    {
        return None;
    }

    // Only the pointer difference leaves the callee. Neither pointer is returned.
    let (start, start_slot) = load_pointer(instructions, states, 13)?;
    let (end, end_slot) = load_pointer(instructions, states, 14)?;
    if start_slot != base
        || end_slot != cursor
        || !returns_length(instructions, 15, end, start)
        || !matches!(
            instructions[18].operation,
            Operation::Return { stack_adjust: 0 }
        )
        || !linear(layout, &[0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 13, 14, 15, 16, 17])
    {
        return None;
    }
    Some((
        position,
        Reader {
            load: 9,
            access,
            initial: None,
            returns_byte_length: true,
        },
    ))
}

fn argument_position(pointer: Gpr) -> Option<usize> {
    ARGUMENT_REGISTERS
        .iter()
        .position(|&entry| entry == pointer)
}

fn linear(layout: &Layout<'_>, indices: &[usize]) -> bool {
    indices.iter().all(|&index| layout.falls_through(index))
}

fn jump(layout: &Layout<'_>, at: usize, to: usize) -> bool {
    matches!(layout.function.instructions[at].operation, Operation::Jump { target: Target::Direct { va } } if va == layout.va(to))
        && layout.successors(at) == [to]
}

fn branch(
    layout: &Layout<'_>,
    at: usize,
    test: Condition,
    taken: usize,
    fallthrough: usize,
) -> bool {
    matches!(
        layout.function.instructions[at].operation,
        Operation::Branch { condition, target_va, fallthrough_va }
            if condition == test && target_va == layout.va(taken) && fallthrough_va == layout.va(fallthrough)
    ) && layout.successors(at).len() == 2
        && layout.successors(at).contains(&taken)
        && layout.successors(at).contains(&fallthrough)
}

fn returns_length(instructions: &[Instruction], subtract: usize, end: Gpr, base: Gpr) -> bool {
    end != base
        && matches!(instructions[subtract].operation, Operation::Update {
            destination, operator: Alu::Subtract, source: Value::Read { location }, ..
        } if full_register(destination) == Some(end) && full_register(location) == Some(base))
        && register_copy(&instructions[subtract + 1].operation) == Some((Gpr::Rax, end))
}

fn full_register(location: Location) -> Option<Gpr> {
    match location {
        Location::Register {
            register:
                Register {
                    parent,
                    part: RegisterPart::Full64,
                },
        } if VOLATILE_REGS.contains(&parent) => Some(parent),
        _ => None,
    }
}

fn moved(operation: &Operation) -> Option<(Location, Location)> {
    match *operation {
        Operation::Move {
            destination,
            source: Value::Read { location },
            extend: Extend::None,
        } => Some((destination, location)),
        _ => None,
    }
}

fn register_copy(operation: &Operation) -> Option<(Gpr, Gpr)> {
    let (destination, source) = moved(operation)?;
    Some((full_register(destination)?, full_register(source)?))
}

fn slot(location: Location, rsp: i64) -> Option<i64> {
    let Location::Memory {
        address:
            Address {
                width: AddressWidth::W64,
                base: Some(Gpr::Rsp),
                index: None,
                displacement,
                ..
            },
        width: Width::W64,
    } = location
    else {
        return None;
    };
    let start = rsp.checked_add(displacement as i64)?;
    let end = start.checked_add(8)?;
    (start >= rsp && (end <= 0 || (start >= 8 && end <= 8 + WIN64_HOME_BYTES))).then_some(start)
}

fn load_pointer(
    instructions: &[Instruction],
    states: &[StackState],
    at: usize,
) -> Option<(Gpr, i64)> {
    let (destination, source) = moved(&instructions[at].operation)?;
    Some((full_register(destination)?, slot(source, states[at].rsp?)?))
}

fn store_pointer(
    instructions: &[Instruction],
    states: &[StackState],
    at: usize,
) -> Option<(i64, Gpr)> {
    let (destination, source) = moved(&instructions[at].operation)?;
    Some((slot(destination, states[at].rsp?)?, full_register(source)?))
}

fn byte_access(instruction: &Instruction, location: Location) -> Option<FieldAccess> {
    let Location::Memory {
        address:
            address @ Address {
                width: AddressWidth::W64,
                base: Some(_),
                index: None,
                displacement: 0,
                ..
            },
        width: Width::W8,
    } = location
    else {
        return None;
    };
    Some(FieldAccess {
        source: instruction.source,
        address,
        offset: 0,
        width: Width::W8,
        kind: AccessKind::Read,
    })
}

fn compare_byte(instruction: &Instruction) -> Option<FieldAccess> {
    let Operation::Compare {
        left: Value::Read { location },
        right: Value::Immediate {
            bits: 0,
            width: Width::W8,
        },
        operator: Alu::Subtract,
        flags: FlagEffects::Arithmetic,
    } = instruction.operation
    else {
        return None;
    };
    byte_access(instruction, location)
}

fn load_byte(instruction: &Instruction) -> Option<(Register, FieldAccess)> {
    let Operation::Move {
        destination: Location::Register { register },
        source: Value::Read { location },
        extend,
    } = instruction.operation
    else {
        return None;
    };
    let width = register.part.width();
    if !VOLATILE_REGS.contains(&register.parent)
        || register.part == RegisterPart::High8
        || (extend == Extend::None && width != Width::W8)
    {
        return None;
    }
    Some((register, byte_access(instruction, location)?))
}
