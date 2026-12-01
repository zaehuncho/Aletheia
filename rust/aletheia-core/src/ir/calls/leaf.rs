//! Qualify local callees whose observable inputs fit a scalar C hook.

use super::{PointerMemory, graph::LocalFunction, stack};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{
    AccessKind, ArgumentAccess, IncomingBits, MAX_FIXED_STACK_BYTES, StackRegion,
    closed_call_argument_accesses, fixed_rsp_adjustment,
};
use crate::ir::hardware_divide::{self, Divisor as ProvedDivisor};
use crate::ir::liveness::{self, Effects, Liveness, RegSet};
use crate::ir::{
    Address, AddressWidth, Gpr, Location, Operation, Register, RegisterPart, ShiftCount, Target,
    Value, Width,
};

mod confined;
mod initialization;
mod preservation;
mod read_footprint;
mod sentinel;
mod specialize;
pub(super) use confined::proves_stack_confinement;
pub(crate) use sentinel::sentinel_length_accesses;
pub(super) use specialize::specialize;

#[derive(Default)]
pub(super) struct Proof {
    pub(super) memory: PointerMemory,
    pub(super) pointer_sizes: [Option<u32>; 4],
    pub(super) relocatable: [bool; 4],
    pub(super) writes_before_read: bool,
    pub(super) sentinels: [Option<sentinel::Reader>; 4],
}

pub(super) const ARGUMENT_REGISTERS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

pub(super) fn prove(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    ssa: &Ssa,
    inputs: &[stack::Incoming],
    maximum_object_bytes: Option<u32>,
    cancel: Cancellation<'_>,
) -> Result<Option<Proof>, Cancelled> {
    prove_body(
        callee,
        layout,
        ssa,
        inputs,
        maximum_object_bytes,
        &[],
        cancel,
    )
}

pub(super) fn prove_body(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    ssa: &Ssa,
    inputs: &[stack::Incoming],
    maximum_object_bytes: Option<u32>,
    nested_calls: &[Option<Effects>],
    cancel: Cancellation<'_>,
) -> Result<Option<Proof>, Cancelled> {
    let frame = &callee.frame;
    let function = &callee.function;
    if layout.overlapping
        || frame.partial
        || function.seh.is_some()
        || function.cxx_eh.is_some()
        || !frame.scalar_arguments.is_empty()
        || callee.stack_states.len() != function.instructions.len()
    {
        return Ok(None);
    }
    let Some(saves) = preservation::Plan::collect(callee, layout, cancel)? else {
        return Ok(None);
    };
    let mut proof = Proof {
        relocatable: [true; 4],
        sentinels: if nested_calls.is_empty() {
            sentinel::readers(layout, ssa, &callee.stack_states, cancel)?
        } else {
            [None; 4]
        },
        ..Proof::default()
    };
    let enforced_return = if saves.active() {
        // The separate save proof checks the preserved caller state.
        RegSet::gpr(Gpr::Rsp).union(RegSet::gpr(Gpr::Rax))
    } else {
        RegSet::WIN64_RETURN
    };
    let mut modeled_entry = enforced_return.difference(RegSet::gpr(Gpr::Rax));
    for (&register, reader) in ARGUMENT_REGISTERS.iter().zip(&proof.sentinels) {
        if reader.is_some() {
            modeled_entry = modeled_entry.union(RegSet::gpr(register));
        }
    }
    for argument in &frame.arguments {
        if proof.sentinels[usize::from(argument.position - 1)].is_some() {
            continue;
        }
        // A partial or path-dependent read can still consume entry bits.
        // The hook passes the whole observed part. Entry liveness below
        // checks that these parts cover every actual incoming dependency.
        for usage in &argument.uses {
            modeled_entry = modeled_entry.union(RegSet::register(Register {
                parent: argument.register,
                part: usage.part,
            }));
        }
    }
    let Some(entry) = layout.index(function.entry_va) else {
        return Ok(None);
    };
    let live = if nested_calls.is_empty() && !saves.active() {
        Liveness::compute(layout, cancel)?
    } else {
        Liveness::compute_with_effects(
            layout,
            enforced_return,
            |instruction| {
                let at = layout.index(instruction.source.va)?;
                nested_calls
                    .get(at)
                    .copied()
                    .flatten()
                    .or_else(|| saves.liveness_effect(at, &instruction.operation))
            },
            cancel,
        )?
    };
    if !modeled_entry.contains(live.live_in(entry)) {
        return Ok(None);
    }

    let mut stack_access = vec![false; function.instructions.len()];
    let mut private_reads = vec![None; function.instructions.len()];
    for slot in &frame.stack_slots {
        cancel.check()?;
        let Some(width) = slot.width else {
            return Ok(None);
        };
        let start = slot.entry_offset;
        let Some(end) = start.checked_add(i64::from(width.bits() / 8)) else {
            return Ok(None);
        };
        let private = match slot.region {
            StackRegion::Local => end <= 0,
            StackRegion::RegisterHome { .. } => (8..40).contains(&start) && end <= 40,
            _ => false,
        };
        for access in &slot.accesses {
            let Some(at) = layout.index(access.source.va) else {
                return Ok(None);
            };
            if std::mem::replace(&mut stack_access[at], true) {
                return Ok(None);
            }
            if let Some(action) = saves.actions[at] {
                if access.source != function.instructions[at].source
                    || !action.matches_slot(slot, access.kind)
                {
                    return Ok(None);
                }
                continue;
            }
            if saves.overlaps(start, end) {
                return Ok(None);
            }
            match slot.region {
                StackRegion::ReturnAddress
                    if start == 0
                        && width == Width::W64
                        && access.kind == AccessKind::Read
                        && matches!(
                            function.instructions[at].operation,
                            Operation::Return { .. }
                        ) => {}
                _ if private && callee.stack_states[at].rsp.is_some_and(|rsp| rsp <= start) => {
                    match access.kind {
                        AccessKind::Read | AccessKind::ReadWrite => {
                            private_reads[at] = Some((start, width));
                        }
                        AccessKind::Write => {}
                        _ => return Ok(None),
                    }
                }
                StackRegion::IncomingArgument { position }
                    if access.kind == AccessKind::Read
                        && inputs.iter().any(|input| {
                            input.position == position
                                && input.offset == start
                                && input.width == width
                        }) => {}
                _ => return Ok(None),
            }
        }
    }
    let argument_accesses = if function
        .instructions
        .iter()
        .enumerate()
        .any(|(at, instruction)| {
            if stack_access[at] || nested_calls.get(at).is_some_and(Option::is_some) {
                return false;
            }
            let effect = liveness::effects(&instruction.operation);
            effect.reads_memory || effect.writes_memory
        }) {
        if !nested_calls.is_empty() {
            return Ok(None);
        }
        // A1 and A2 keep the callee's frame separate from its entry objects.
        // The C caller proof must also keep its promoted frame private, so
        // a pointee cannot observe storage that the caller has moved.
        let include_indirect_reads = !saves.active() && proof.sentinels.iter().all(Option::is_none);
        closed_call_argument_accesses(
            function,
            maximum_object_bytes,
            None,
            None,
            include_indirect_reads,
            None,
            cancel,
        )?
    } else {
        Vec::new()
    };
    let mut pointer_accesses = vec![None; function.instructions.len()];
    let pointer_input = |position: u8, require_all: bool| {
        frame.arguments.iter().any(|argument| {
            argument.position == position
                && argument.uses.iter().any(|usage| {
                    usage.part == RegisterPart::Full64
                        && (!require_all || usage.incoming == IncomingBits::All)
                })
        })
    };
    for evidence in argument_accesses {
        cancel.check()?;
        let ArgumentAccess {
            position,
            field: access,
            ..
        } = evidence;
        if access.kind == AccessKind::Address {
            continue;
        }
        let Some(at) = layout.index(access.source.va) else {
            return Ok(None);
        };
        if proof.sentinels[usize::from(position - 1)]
            .is_some_and(|reader| reader.accesses().any(|(load, _)| load == at))
        {
            continue;
        }
        if !pointer_input(position, true)
            || stack_access[at]
            || pointer_accesses[at]
                .replace(evidence)
                .is_some_and(|previous| previous != evidence)
        {
            return Ok(None);
        }
    }
    for (index, reader) in proof.sentinels.iter().enumerate() {
        if let Some(reader) = reader {
            for (load, field) in reader.accesses() {
                let access = ArgumentAccess {
                    position: index as u8 + 1,
                    field,
                    indirect: false,
                };
                if stack_access[load] || pointer_accesses[load].replace(access).is_some() {
                    return Ok(None);
                }
            }
        }
    }
    let bounded_reads = if nested_calls.is_empty()
        && !saves.active()
        && proof.sentinels.iter().all(Option::is_none)
        && frame
            .stack_slots
            .iter()
            .all(|slot| slot.region == StackRegion::ReturnAddress)
        && function
            .instructions
            .iter()
            .enumerate()
            .any(|(at, instruction)| {
                !stack_access[at]
                    && pointer_accesses[at].is_none()
                    && liveness::effects(&instruction.operation).reads_memory
            }) {
        read_footprint::prove(layout, maximum_object_bytes, cancel)?
    } else {
        None
    };
    let has_indirect_reads = pointer_accesses
        .iter()
        .flatten()
        .any(|access| access.indirect);
    if bounded_reads.is_some() || has_indirect_reads {
        // Neither proof permits moving a caller's private buffer. Pointees
        // can also alias other arguments or point back into the root object.
        proof.relocatable.fill(false);
    }
    let divisions = hardware_divide::Proofs::collect(layout, ssa, cancel)?;
    let mut pointer_writes = vec![false; function.instructions.len()];
    for (at, instruction) in function.instructions.iter().enumerate() {
        cancel.check()?;
        let Some(rsp) = callee.stack_states[at]
            .rsp
            .filter(|rsp| (-MAX_FIXED_STACK_BYTES..=0).contains(rsp))
        else {
            return Ok(None);
        };
        let operation = &instruction.operation;
        if saves.actions[at].is_some() {
            if !stack_access[at] || pointer_accesses[at].is_some() {
                return Ok(None);
            }
            continue;
        }
        if nested_calls.get(at).is_some_and(Option::is_some) {
            if stack_access[at] || live.live_out(at).intersects(super::INTEGER_CALL_CLOBBERS) {
                return Ok(None);
            }
            continue;
        }
        if matches!(operation, Operation::Return { stack_adjust: 0 }) {
            if rsp != 0 {
                return Ok(None);
            }
            continue;
        }
        if let Some(delta) = fixed_rsp_adjustment(operation) {
            let [next] = layout.successors(at) else {
                return Ok(None);
            };
            if stack_access[at]
                || pointer_accesses[at].is_some()
                || live.live_out(at).has_flags()
                || rsp.checked_add(delta) != callee.stack_states[*next].rsp
            {
                return Ok(None);
            }
            continue;
        }
        let effect = liveness::effects(operation);
        let fixed = pointer_accesses[at].map(|access| access.field);
        let bounded = bounded_reads.as_ref().and_then(|reads| reads[at]);
        let memory_operand = bounded
            .map(|read| (read.address, read.width))
            .or_else(|| fixed.map(|access| (access.address, access.width)));
        if !scalar_instruction(operation, memory_operand)
            || !saves.active()
                && effect
                    .uses
                    .union(effect.defs)
                    .intersects(preservation::NONVOLATILE)
            || (effect.reads_memory || effect.writes_memory)
                != (stack_access[at] || memory_operand.is_some())
        {
            return Ok(None);
        }
        if hardware_divide::is_division(operation) {
            let Some(division) = divisions.prove_at(layout, ssa, at) else {
                return Ok(None);
            };
            if live.live_out(at).has_flags() {
                return Ok(None);
            }
            if let ProvedDivisor::Guarded {
                stack: Some(guard), ..
            } = division.divisor
                && !private_reads[guard.compare].is_some_and(|(start, width)| {
                    width == guard.width && private_reads[guard.read] == Some((start, width))
                })
            {
                return Ok(None);
            }
        }
        for (index, register) in ARGUMENT_REGISTERS.into_iter().enumerate() {
            if effect.defs.contains_gpr(register)
                || effect.uses.contains_gpr(register)
                    && !pointer_accesses[at].is_some_and(
                        |ArgumentAccess {
                             position,
                             field: access,
                             ..
                         }| {
                            usize::from(position) == index + 1
                                && access.address.base == Some(register)
                                && address_only(operation, access.kind, register)
                        },
                    )
            {
                proof.relocatable[index] = false;
            }
        }
        if let Some(read) = bounded {
            // The footprint already proved the incoming address for each
            // access, even when other paths bypass the load entirely.
            if !effect.reads_memory
                || effect.writes_memory
                || !pointer_input(read.position as u8 + 1, false)
            {
                return Ok(None);
            }
            proof.memory.reads = true;
            let required = &mut proof.pointer_sizes[read.position];
            *required = Some(required.unwrap_or(0).max(read.end));
        } else if let Some(ArgumentAccess {
            position,
            field: access,
            indirect,
        }) = pointer_accesses[at]
        {
            let reads = matches!(access.kind, AccessKind::Read | AccessKind::ReadWrite);
            let writes = matches!(access.kind, AccessKind::Write | AccessKind::ReadWrite);
            if reads != effect.reads_memory || writes != effect.writes_memory {
                return Ok(None);
            }
            proof.memory.reads |= reads;
            proof.memory.writes |= writes;
            if !indirect {
                let size = access.offset + access.width.bits() / 8;
                let Some(required) = position
                    .checked_sub(1)
                    .and_then(|index| proof.pointer_sizes.get_mut(usize::from(index)))
                else {
                    return Ok(None);
                };
                *required = Some(required.unwrap_or(0).max(size));
            }
            pointer_writes[at] = writes;
        }
    }
    if has_indirect_reads && proof.memory.writes {
        return Ok(None);
    }
    if saves.active()
        && !saves.proves(
            callee,
            layout,
            &live,
            nested_calls,
            &pointer_accesses,
            cancel,
        )?
    {
        return Ok(None);
    }
    if private_reads.iter().any(Option::is_some) {
        let accesses = stack::Accesses::new(
            layout,
            ssa,
            &callee.stack_states,
            &frame.stack_slots,
            cancel,
        )?;
        let sites = if nested_calls.is_empty() {
            &[]
        } else {
            frame.call_sites.as_slice()
        };
        for (at, read) in private_reads.into_iter().enumerate() {
            if let Some((start, width)) = read
                && !accesses.initialized(at, start, width, &pointer_writes, sites, cancel)?
            {
                return Ok(None);
            }
        }
    }
    if proof.memory.writes
        && let Some(pointer) = proof.pointer_sizes.iter().position(Option::is_some)
        && proof.relocatable[pointer]
        && proof
            .pointer_sizes
            .iter()
            .filter(|size| size.is_some())
            .count()
            == 1
    {
        proof.writes_before_read =
            initialization::writes_before_reads(layout, &pointer_accesses, cancel)?;
    }
    Ok(Some(proof))
}

fn address_only(operation: &Operation, kind: AccessKind, parent: Gpr) -> bool {
    match (operation, kind) {
        (
            Operation::Move {
                destination: Location::Register { .. },
                source:
                    Value::Read {
                        location: Location::Memory { .. },
                    },
                ..
            },
            AccessKind::Read,
        ) => true,
        (
            Operation::Move {
                destination: Location::Memory { .. },
                source,
                ..
            },
            AccessKind::Write,
        ) => !matches!(source, Value::Read { location: Location::Register { register } }
            if register.parent == parent),
        _ => false,
    }
}

fn scalar_instruction(operation: &Operation, pointer: Option<(Address, Width)>) -> bool {
    fn non_stack(register: Register) -> bool {
        register.parent != Gpr::Rsp
    }
    let location = |operand| match operand {
        Location::Register { register } => non_stack(register),
        Location::Memory { address, width } => {
            address.width == AddressWidth::W64
                && address.index.is_none()
                && (address.base == Some(Gpr::Rsp) || pointer == Some((address, width)))
        }
    };
    let value = |operand| match operand {
        Value::Read { location: operand } => location(operand),
        Value::Immediate { .. } => true,
    };
    match *operation {
        Operation::Move {
            destination,
            source,
            ..
        }
        | Operation::Update {
            destination,
            source,
            ..
        } => location(destination) && value(source),
        Operation::Negate { destination } => location(destination),
        // A CL count adds an input that this proof does not track.
        Operation::Shift {
            destination,
            count: ShiftCount::Immediate(count),
            ..
        } => (1..destination.width().bits()).contains(&u32::from(count)) && location(destination),
        Operation::BitNot { destination, .. } => non_stack(destination),
        Operation::BitTest {
            base: destination,
            bit,
        }
        | Operation::BitComplement { destination, bit }
        | Operation::BitReset { destination, bit }
        | Operation::BitSet { destination, bit } => {
            let width = destination.part.width();
            non_stack(destination)
                && width != Width::W8
                && match bit {
                    Value::Immediate { width: count, .. } => count == Width::W8 || count == width,
                    Value::Read {
                        location: Location::Register { register },
                    } => non_stack(register) && register.part.width() == width,
                    Value::Read { .. } => false,
                }
        }
        Operation::Compare { left, right, .. } => value(left) && value(right),
        Operation::Multiply {
            destination,
            left,
            right,
        } => non_stack(destination) && value(left) && value(right),
        Operation::SignExtendDividend { width } => matches!(width, Width::W32 | Width::W64),
        Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
            location(divisor)
        }
        Operation::Address {
            destination,
            address,
        } => {
            non_stack(destination)
                && address.base != Some(Gpr::Rsp)
                && address.index != Some(Gpr::Rsp)
        }
        Operation::SetCondition { destination, .. } => location(destination),
        Operation::ConditionalMove {
            destination,
            source,
            ..
        } => non_stack(destination) && location(source),
        Operation::Nop
        | Operation::Branch { .. }
        | Operation::Jump {
            target: Target::Direct { .. },
        } => true,
        _ => false,
    }
}
