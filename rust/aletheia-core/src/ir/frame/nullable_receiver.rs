//! Prove the null-preserving adjustment used by Win64 base-pointer casts.

use super::{ArgumentVirtualCall, Flow, aggregate::Origins, private_slot, virtual_call};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa, constant_written};
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, Gpr, Location, Operation, Register,
    RegisterPart, Target, Value, Width,
};
use std::collections::BTreeSet;

const MAX_SUFFIX_INSTRUCTIONS: usize = 64;

pub(super) enum Storage {
    Register(Register),
    Stack(i64),
}

struct Cast {
    start: usize,
    location: Storage,
    argument: u8,
    adjustment: u32,
}

pub(super) fn collect(
    calls: &mut Vec<ArgumentVirtualCall>,
    layout: &Layout<'_>,
    ssa: &Ssa,
    flow: &Flow,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut known_calls: BTreeSet<_> = calls.iter().map(|call| call.call.va).collect();
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if !matches!(
            instruction.operation,
            Operation::Branch { .. } | Operation::ConditionalMove { .. }
        ) {
            continue;
        }
        let Some(argument) = tested_argument(layout, ssa, flow, at) else {
            continue;
        };
        let cast = match instruction.operation {
            Operation::ConditionalMove { .. } => conditional_move(layout, ssa, flow, at, argument),
            Operation::Branch { .. } => branch(layout, flow, at, argument),
            _ => None,
        };
        let Some(cast) = cast else { continue };
        let Some(call) = dispatch(layout, flow, at, cast, cancel)? else {
            continue;
        };
        if known_calls.insert(call.call.va) {
            calls.push(call);
        }
    }
    calls.sort_by_key(|call| call.call.va);
    Ok(())
}

fn tested_argument(layout: &Layout<'_>, ssa: &Ssa, flow: &Flow, at: usize) -> Option<u8> {
    let Definition::Write(compare) = ssa.flags(at)? else {
        return None;
    };
    if !layout.straight(compare, at) || !layout.has_incoming(at, &[at - 1]) {
        return None;
    }
    let instruction = &layout.function.instructions[compare];
    let Operation::Compare {
        left,
        operator,
        right,
        ..
    } = instruction.operation
    else {
        return None;
    };
    let tests_zero = match operator {
        Alu::And => left == right,
        Alu::Subtract => matches!(
            right,
            Value::Immediate {
                width: Width::W64,
                bits: 0
            }
        ),
        _ => false,
    };
    if left.width() != Width::W64 || !tests_zero {
        return None;
    }
    let state = flow.before[compare]?;
    state
        .origins
        .entry_argument(left, instruction.source, |address| {
            private_slot(state, address, Width::W64)
        })
}

fn conditional_move(
    layout: &Layout<'_>,
    ssa: &Ssa,
    flow: &Flow,
    at: usize,
    argument: u8,
) -> Option<Cast> {
    let instruction = &layout.function.instructions[at];
    let Operation::ConditionalMove {
        destination,
        source: Location::Register { register: zero },
        condition: Condition::Equal,
    } = instruction.operation
    else {
        return None;
    };
    if !layout.falls_through(at)
        || !layout.has_incoming(at + 1, &[at])
        || destination.parent == Gpr::Rsp
        || zero.part != RegisterPart::Full64
    {
        return None;
    }
    let Definition::Write(definition) = ssa.register(at, zero.parent)? else {
        return None;
    };
    if constant_written(&layout.function.instructions[definition].operation, zero) != Some(0) {
        return None;
    }
    let adjustment = adjusted_argument(flow, layout, at, destination, argument)?;
    Some(Cast {
        start: at + 1,
        location: Storage::Register(destination),
        argument,
        adjustment,
    })
}

fn branch(layout: &Layout<'_>, flow: &Flow, at: usize, argument: u8) -> Option<Cast> {
    let instructions = &layout.function.instructions;
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = instructions[at].operation
    else {
        return None;
    };
    let (null_va, nonnull_va) = match condition {
        Condition::Equal => (target_va, fallthrough_va),
        Condition::NotEqual => (fallthrough_va, target_va),
        _ => return None,
    };
    let (null, nonnull) = (layout.index(null_va)?, layout.index(nonnull_va)?);
    if null <= at
        || nonnull <= at
        || null == nonnull
        || !layout.has_incoming(null, &[at])
        || !layout.has_incoming(nonnull, &[at])
    {
        return None;
    }
    let jump = layout.straight_end(nonnull);
    if jump <= nonnull || !layout.has_incoming(jump, &[jump - 1]) {
        return None;
    }
    let Operation::Jump {
        target: Target::Direct { va: join },
    } = instructions[jump].operation
    else {
        return None;
    };
    let join = layout.index(join)?;
    if join <= jump
        || join != null + 1
        || !layout.falls_through(null)
        || !layout.has_incoming(join, &[jump, null])
    {
        return None;
    }
    let (offset, zero) = stack_store(layout, flow, null)?;
    if zero
        != (Value::Immediate {
            width: Width::W64,
            bits: 0,
        })
    {
        return None;
    }
    let (other_offset, source) = stack_store(layout, flow, jump - 1)?;
    let Value::Read {
        location: Location::Register { register },
    } = source
    else {
        return None;
    };
    if offset != other_offset {
        return None;
    }
    let adjustment = adjusted_argument(flow, layout, jump - 1, register, argument)?;
    Some(Cast {
        start: join,
        location: Storage::Stack(offset),
        argument,
        adjustment,
    })
}

fn stack_store(layout: &Layout<'_>, flow: &Flow, at: usize) -> Option<(i64, Value)> {
    let Operation::Move {
        destination:
            Location::Memory {
                address,
                width: Width::W64,
            },
        source,
        extend: Extend::None,
    } = layout.function.instructions[at].operation
    else {
        return None;
    };
    Some((private_slot(flow.before[at]?, address, Width::W64)?, source))
}

fn adjusted_argument(
    flow: &Flow,
    layout: &Layout<'_>,
    at: usize,
    register: Register,
    argument: u8,
) -> Option<u32> {
    if register.part != RegisterPart::Full64 {
        return None;
    }
    let (position, offset) = flow.before[at]?.origins.direct_argument_address(
        Address {
            width: AddressWidth::W64,
            base: Some(register.parent),
            index: None,
            scale: 1,
            displacement: 0,
        },
        layout.function.instructions[at].source,
    )?;
    (position == argument && offset != 0).then_some(offset)
}

fn dispatch(
    layout: &Layout<'_>,
    flow: &Flow,
    guard: usize,
    cast: Cast,
    cancel: Cancellation<'_>,
) -> Result<Option<ArgumentVirtualCall>, Cancelled> {
    let Some(mut state) = flow.before[cast.start] else {
        return Ok(None);
    };
    let instructions = &layout.function.instructions;
    state.origins =
        Origins::from_receiver_cast(cast.argument, cast.location, state.alias(Gpr::Rsp));
    let end = layout
        .straight_end(cast.start)
        .min(cast.start + MAX_SUFFIX_INSTRUCTIONS - 1);
    for (at, instruction) in instructions
        .iter()
        .enumerate()
        .take(end + 1)
        .skip(cast.start)
    {
        cancel.check()?;
        if at != cast.start && !layout.has_incoming(at, &[at - 1]) {
            break;
        }
        if matches!(instruction.operation, Operation::Call { .. }) {
            // Both the vptr load and RCX must derive from the same cast value,
            // including when it is null. The first load uses zero displacement
            // from that value. This is declared-slot evidence only.
            return Ok(
                virtual_call(layout, state, instruction).and_then(|mut call| {
                    if call.object_offset != 0 {
                        return None;
                    }
                    call.object_offset = cast.adjustment;
                    call.nullable_base_cast = Some(instructions[guard].source);
                    Some(call)
                }),
            );
        }
        state = state.after(instruction, None, None, false, false, None, None);
    }
    Ok(None)
}
