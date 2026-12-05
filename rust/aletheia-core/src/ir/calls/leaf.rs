//! Qualify local callees whose observable inputs fit a scalar C hook.

use super::{
    ByteResult, ImageMemory, PointerMemory, TaggedOutput, byte_results, constant_argument_index,
    graph::{LocalFunction, ThunkEffect},
    stack,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{
    AccessKind, ArgumentAccess, ArgumentMemoryAccess, IncomingBits, MAX_FIXED_STACK_BYTES,
    StackRegion, WIN64_HOME_BYTES, byte_copy_accesses, captured_reads,
    closed_call_argument_accesses, closed_leaf_argument_accesses, fixed_rsp_adjustment,
    guarded_buffer_argument_accesses,
};
use crate::ir::hardware_divide::{self, Divisor as ProvedDivisor};
use crate::ir::liveness::{self, Effects, Liveness, RegSet};
use crate::ir::{
    Address, AddressWidth, Gpr, Location, Operation, Register, RegisterPart, ShiftCount, Target,
    Value, Width,
};
use std::collections::BTreeMap;

mod byte_fill;
mod confined;
mod initialization;
mod preservation;
mod scratch;
pub(super) use scratch::private_call_fill;
pub(super) mod read_footprint;
mod sentinel;
mod specialize;
mod tagged_output;
pub(super) use byte_fill::prove as prove_byte_fill;
pub(super) use confined::proves_stack_confinement;
pub(crate) use sentinel::sentinel_length_accesses;
pub(super) use specialize::specialize;

#[derive(Default)]
pub(super) struct Proof {
    pub(super) memory: PointerMemory,
    pub(super) image_memory: ImageMemory,
    pub(super) pointer_sizes: [Option<u32>; 4],
    pub(super) fixed_pointer_effects: bool,
    pub(super) direct_cursor_effects: bool,
    pub(super) relocatable: [bool; 4],
    pub(super) writes_before_read: bool,
    pub(super) tagged_output: Option<TaggedOutput>,
    pub(super) sentinels: [Option<sentinel::Reader>; 4],
    pub(super) byte_result: Option<ByteResult>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PointerEffects {
    Fixed,
    DirectCursors,
}

impl Proof {
    pub(super) fn pointer_effects(&self) -> Option<PointerEffects> {
        if self.fixed_pointer_effects {
            Some(PointerEffects::Fixed)
        } else {
            self.direct_cursor_effects
                .then_some(PointerEffects::DirectCursors)
        }
    }
}

pub(super) const ARGUMENT_REGISTERS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];

#[derive(Default)]
pub(super) struct NestedEffects<'a> {
    pub(super) calls: &'a [Option<Effects>],
    pub(super) narrow_result: Option<Width>,
    pub(super) pointer_sizes: [Option<u32>; 4],
    pub(super) cursor_arguments: [bool; 4],
    pub(super) cursor_writes: bool,
    pub(super) memory: PointerMemory,
    pub(super) image_memory: ImageMemory,
    pub(super) disjoint_writes: &'a [bool],
    pub(super) private_fills: Option<&'a BTreeMap<usize, scratch::Fill>>,
    pub(super) allow_argument_access: bool,
    pub(super) imported_calls: Option<&'a BTreeMap<u64, ThunkEffect>>,
}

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
        NestedEffects::default(),
        cancel,
    )
}

pub(super) fn prove_body(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    ssa: &Ssa,
    inputs: &[stack::Incoming],
    maximum_object_bytes: Option<u32>,
    nested: NestedEffects<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<Proof>, Cancelled> {
    let frame = &callee.frame;
    let function = &callee.function;
    let nested_calls = nested.calls;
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
    // Nested calls only receive the documented inputs. Passing a saved lane
    // as a stack argument would expose the caller's incoming register value.
    if saves.active()
        && !nested_calls.is_empty()
        && frame
            .call_sites
            .iter()
            .flat_map(|site| &site.stack_arguments)
            .any(|argument| {
                argument.caller_entry_offset.is_some_and(|start| {
                    saves.overlaps(
                        start,
                        start.saturating_add(i64::from(argument.width.bits() / 8)),
                    )
                })
            })
    {
        return Ok(None);
    }
    let mut proof = Proof {
        memory: nested.memory,
        image_memory: nested.image_memory,
        pointer_sizes: nested.pointer_sizes,
        relocatable: [!nested.allow_argument_access; 4],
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
    let enforced_return = nested.narrow_result.map_or(enforced_return, |width| {
        enforced_return
            .difference(RegSet::gpr(Gpr::Rax))
            .union(RegSet::register(crate::ir::accumulator_halves(width).0))
    });
    let live = if nested_calls.is_empty() && !saves.active() && nested.narrow_result.is_none() {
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

    let scratch = match scratch::Scratch::collect(
        callee,
        layout,
        ssa,
        &live,
        &saves,
        nested.private_fills,
        cancel,
    )? {
        Some(scratch) => scratch,
        None if nested.private_fills.is_none_or(BTreeMap::is_empty) => scratch::Scratch::default(),
        None => return Ok(None),
    };
    let dead_frame_setup = if saves.active() {
        dead_frame_setup(callee, layout, &live)
    } else {
        None
    };
    let mut stack_access = vec![false; function.instructions.len()];
    let mut private_reads = vec![None; function.instructions.len()];
    let mut private_writes = vec![None; function.instructions.len()];
    for slot in &frame.stack_slots {
        cancel.check()?;
        let Some(width) = slot.width else {
            if !slot.accesses.is_empty()
                && slot.accesses.iter().all(|access| {
                    access.kind == AccessKind::Address
                        && ((scratch.active() && scratch.addresses.contains(&access.source.va))
                            || dead_frame_setup.is_some_and(|(at, offset)| {
                                offset == slot.entry_offset
                                    && function.instructions[at].source == access.source
                            }))
                })
            {
                continue;
            }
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
                        AccessKind::Read => private_reads[at] = Some((start, width)),
                        AccessKind::ReadWrite => {
                            private_reads[at] = Some((start, width));
                            private_writes[at] = Some((start, width));
                        }
                        AccessKind::Write => private_writes[at] = Some((start, width)),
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
    for &at in scratch.indexed.keys() {
        if std::mem::replace(&mut stack_access[at], true) {
            return Ok(None);
        }
    }
    let preserves_spills = |va| {
        layout
            .index(va)
            .is_some_and(|at| nested_calls.get(at).is_some_and(Option::is_some))
    };
    let mut scratch_cursors = Vec::new();
    let argument_accesses = if scratch.active() {
        let private_write = |source: crate::ir::Source| {
            let at = layout.index(source.va)?;
            (function.instructions[at].source == source)
                .then(|| scratch.write_span(at))
                .flatten()
        };
        let (fixed, cursors) = guarded_buffer_argument_accesses(
            layout,
            &callee.frame.indexed_stack_accesses,
            &|index| constant_argument_index(layout, ssa, index),
            &private_write,
            &preserves_spills,
            Some(&callee.frame.proved_calls),
            cancel,
        )?;
        scratch_cursors = cursors;
        fixed
    } else if function
        .instructions
        .iter()
        .enumerate()
        .any(|(at, instruction)| {
            if stack_access[at] || nested_calls.get(at).is_some_and(Option::is_some) {
                return false;
            }
            let effect = liveness::effects(&instruction.operation);
            effect.reads_memory || effect.writes_memory
        })
    {
        if !nested_calls.is_empty() && !nested.allow_argument_access {
            return Ok(None);
        }
        // A1 and A2 keep the callee's frame separate from its entry objects.
        // The C caller proof must also keep its promoted frame private, so
        // a pointee cannot observe storage that the caller has moved.
        let include_indirect_reads = !nested.allow_argument_access
            && !saves.active()
            && proof.sentinels.iter().all(Option::is_none);
        closed_call_argument_accesses(
            function,
            maximum_object_bytes,
            &|index| constant_argument_index(layout, ssa, index),
            include_indirect_reads,
            nested
                .allow_argument_access
                .then_some(&preserves_spills as &dyn Fn(u64) -> bool),
            Some(&frame.proved_calls),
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
    for (index, size) in nested.pointer_sizes.iter().enumerate() {
        if (size.is_some() || nested.cursor_arguments[index])
            && !pointer_input(index as u8 + 1, false)
        {
            return Ok(None);
        }
    }
    let record_fixed = |pointer_accesses: &mut [Option<ArgumentAccess>],
                        evidence: ArgumentAccess| {
        let ArgumentAccess {
            position,
            field: access,
            ..
        } = evidence;
        if access.kind == AccessKind::Address {
            return true;
        }
        let Some(at) = layout.index(access.source.va) else {
            return false;
        };
        if proof.sentinels[usize::from(position - 1)]
            .is_some_and(|reader| reader.accesses().any(|(load, _)| load == at))
        {
            return true;
        }
        pointer_input(position, true)
            && !stack_access[at]
            && pointer_accesses[at]
                .replace(evidence)
                .is_none_or(|previous| previous == evidence)
    };
    for evidence in argument_accesses {
        cancel.check()?;
        if !record_fixed(&mut pointer_accesses, evidence) {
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
    let needs_cursor_proof = function
        .instructions
        .iter()
        .enumerate()
        .any(|(at, instruction)| {
            let effects = liveness::effects(&instruction.operation);
            !stack_access[at]
                && !preserves_spills(instruction.source.va)
                && !scratch.fills_at(at)
                && pointer_accesses[at].is_none()
                && !callee.image.accesses.contains_key(&instruction.source.va)
                && (effects.reads_memory || effects.writes_memory)
        });
    let closed_read_only_calls = !nested_calls.is_empty()
        && nested.allow_argument_access
        && !nested.memory.writes
        && !nested.image_memory.writes;
    let can_prove_cursor =
        (scratch.active() || nested_calls.is_empty() && !saves.active() || closed_read_only_calls)
            && proof.sentinels.iter().all(Option::is_none)
            && needs_cursor_proof;
    let bounded_reads = if !scratch.active()
        && nested_calls.is_empty()
        && needs_cursor_proof
        && proof.sentinels.iter().all(Option::is_none)
        && stack_access
            .iter()
            .zip(&saves.actions)
            .enumerate()
            .all(|(at, (&access, save))| {
                !access
                    || save.is_some()
                    || matches!(
                        function.instructions[at].operation,
                        Operation::Return { stack_adjust: 0 }
                    )
            }) {
        read_footprint::prove(layout, maximum_object_bytes, &saves.actions, cancel)?
    } else {
        None
    };
    let mut cursor_arguments = nested.cursor_arguments;
    let mut has_cursor_writes = nested.cursor_writes;
    let mut cursor_accesses = if can_prove_cursor && bounded_reads.is_none() {
        let mut accesses = vec![None; function.instructions.len()];
        let mut candidates = if scratch.active() {
            scratch_cursors
        } else {
            let (fixed, candidates) = closed_leaf_argument_accesses(
                layout,
                maximum_object_bytes,
                &|index| constant_argument_index(layout, ssa, index),
                closed_read_only_calls.then_some(&preserves_spills as &dyn Fn(u64) -> bool),
                Some(&frame.proved_calls),
                cancel,
            )?;
            // Guarded stores can preserve a private argument spill across
            // paths where the unguarded walk loses it.
            for evidence in fixed {
                cancel.check()?;
                if !record_fixed(&mut pointer_accesses, evidence) {
                    return Ok(None);
                }
            }
            candidates
        };
        if !scratch.active() && nested_calls.is_empty() {
            for access in byte_copy_accesses(layout, ssa, cancel)? {
                if !candidates.contains(&access) {
                    candidates.push(access);
                }
            }
        }
        for access in candidates {
            cancel.check()?;
            let Some(argument) = access.cursor_argument else {
                continue;
            };
            let position = usize::from(argument - 1);
            let Some(at) = layout.index(access.source.va) else {
                return Ok(None);
            };
            if !pointer_input(argument, false) || stack_access[at] || accesses[at].is_some() {
                return Ok(None);
            }
            if let Some(fixed) = pointer_accesses[at] {
                if fixed.position != argument
                    || fixed.indirect
                    || !access.agrees_with_field(fixed.field)
                {
                    return Ok(None);
                }
                continue;
            }
            if access.kind != AccessKind::Read {
                // Qualify byte stores with no hidden or read-modify-write operand.
                if scratch.active()
                    || !nested_calls.is_empty()
                    || !cursor_byte_store(&function.instructions[at].operation, access)
                {
                    return Ok(None);
                }
                has_cursor_writes = true;
            }
            accesses[at] = Some(access);
            cursor_arguments[position] = true;
        }
        accesses
    } else {
        Vec::new()
    };
    let has_indirect_reads = pointer_accesses
        .iter()
        .flatten()
        .any(|access| access.indirect);
    let mut has_captured_reads = false;
    if nested_calls.is_empty()
        && !scratch.active()
        && !has_indirect_reads
        && needs_cursor_proof
        && bounded_reads.is_none()
        && proof.sentinels.iter().all(Option::is_none)
    {
        let reads = captured_object_reads(
            layout,
            ssa,
            &stack_access,
            &pointer_accesses,
            &cursor_accesses,
            cancel,
        )?;
        has_captured_reads = !reads.is_empty();
        if has_captured_reads {
            cursor_accesses.resize(function.instructions.len(), None);
            for (at, position, access) in reads {
                if !pointer_input(position, true) {
                    return Ok(None);
                }
                cursor_accesses[at] = Some(access);
                cursor_arguments[usize::from(position - 1)] = true;
            }
            // Only the exact fixed effects may write. Treat the combined
            // contract as a cursor writer for binding and image safety.
            has_cursor_writes |= pointer_accesses.iter().flatten().any(|access| {
                matches!(access.field.kind, AccessKind::Write | AccessKind::ReadWrite)
            });
        }
    }
    let has_cursors = cursor_arguments.contains(&true);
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
            pointer_writes[at] = nested.disjoint_writes.get(at).copied().unwrap_or(false);
            let mut unavailable = super::INTEGER_CALL_CLOBBERS;
            if nested
                .imported_calls
                .and_then(|calls| calls.get(&instruction.source.va))
                == Some(&ThunkEffect::Rotate(Width::W32))
            {
                // A narrow import only promises the low result lane.
                unavailable = unavailable.union(RegSet::gpr(Gpr::Rax).difference(
                    RegSet::register(Register {
                        parent: Gpr::Rax,
                        part: RegisterPart::Low32,
                    }),
                ));
            }
            if let Ok(site) = frame
                .call_sites
                .binary_search_by_key(&instruction.source.va, |site| site.source.va)
                && let Some(width) = frame.call_sites[site].projected_result
            {
                unavailable = unavailable.union(
                    RegSet::gpr(Gpr::Rax)
                        .difference(RegSet::register(crate::ir::accumulator_halves(width).0)),
                );
            }
            if stack_access[at] || live.live_out(at).intersects(unavailable) {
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
        if dead_frame_setup.is_some_and(|(setup, _)| setup == at) {
            if stack_access[at] || pointer_accesses[at].is_some() {
                return Ok(None);
            }
            // The saved-register proof checks this write and restoration.
            continue;
        }
        let effect = liveness::effects(operation);
        if scratch.addresses.contains(&instruction.source.va) || scratch.fills_at(at) {
            if !saves.active()
                && effect
                    .uses
                    .union(effect.defs)
                    .intersects(preservation::NONVOLATILE)
            {
                return Ok(None);
            }
            continue;
        }
        let fixed = pointer_accesses[at].map(|access| access.field);
        let proved_read = bounded_reads.as_ref().and_then(|reads| reads[at]);
        let cursor = cursor_accesses.get(at).copied().flatten();
        let image_operand = callee.image.accesses.get(&instruction.source.va).copied();
        let scratch_operand = scratch
            .indexed
            .get(&at)
            .map(|access| (access.address, access.width));
        let memory_operand = scratch_operand
            .or_else(|| proved_read.map(|read| (read.address, read.width)))
            .or_else(|| cursor.map(|access| (access.address, access.width)))
            .or_else(|| fixed.map(|access| (access.address, access.width)))
            .or(image_operand);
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
        if let Some(read) = proved_read {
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
        } else if let Some(access) = cursor {
            let writes = access.kind == AccessKind::Write;
            if effect.writes_memory != writes || effect.reads_memory == writes {
                return Ok(None);
            }
            proof.memory.reads |= !writes;
            proof.memory.writes |= writes;
            pointer_writes[at] = writes;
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
        } else if image_operand.is_some() {
            proof.image_memory.reads |= effect.reads_memory;
            proof.image_memory.writes |= effect.writes_memory;
        }
    }
    let composed_cursor = !nested_calls.is_empty() && has_cursors;
    if scratch.active() && (proof.memory.writes || proof.image_memory.writes)
        || has_cursor_writes && !callee.image.code_is_read_only
        || (has_indirect_reads || has_cursors && !has_cursor_writes) && proof.memory.writes
        || (has_indirect_reads || has_captured_reads || composed_cursor || has_cursor_writes)
            && proof.image_memory.writes
    {
        return Ok(None);
    }
    if saves.active()
        && !saves.proves(
            callee,
            layout,
            &live,
            nested_calls,
            // Captured reads use A1/A2 to keep their entry objects and
            // captured pointees separate from this leaf's saved registers.
            |at| {
                !scratch.active()
                    && !nested.allow_argument_access
                    && !has_captured_reads
                    && pointer_accesses[at].is_some()
                    && !bounded_reads
                        .as_ref()
                        .is_some_and(|reads| reads[at].is_some())
            },
            cancel,
        )?
    {
        return Ok(None);
    }
    if scratch.active() {
        if !scratch.initialized(callee, layout, &private_reads, &private_writes, cancel)? {
            return Ok(None);
        }
    } else if private_reads.iter().any(Option::is_some) {
        let accesses = stack::Accesses::new(
            layout,
            ssa,
            &callee.stack_states,
            &frame.stack_slots,
            cancel,
        )?;
        let spill_calls = stack::SpillCalls {
            sites: if nested_calls.is_empty() {
                &[]
            } else {
                &frame.call_sites
            },
            disjoint_writes: &pointer_writes,
            // An unchecked pointee write can replace the import binding.
            imports: nested.imported_calls.filter(|calls| {
                !proof.memory.writes
                    || calls
                        .values()
                        .all(|&effect| effect == ThunkEffect::ReadOnlyIatCopy)
            }),
            ..stack::SpillCalls::default()
        };
        for (at, &read) in private_reads.iter().enumerate() {
            if let Some((start, width)) = read
                && !accesses.initialized(at, start, width, &spill_calls, cancel)?
            {
                return Ok(None);
            }
        }
    }
    if proof.memory.writes
        && callee.image.code_is_read_only
        && !proof.image_memory.observed()
        && nested_calls.is_empty()
        && !scratch.active()
        && !has_indirect_reads
        && bounded_reads.is_none()
        && (!has_cursors || has_captured_reads)
        && proof.sentinels.iter().all(Option::is_none)
    {
        for (index, size) in proof.pointer_sizes.iter().enumerate() {
            if proof.relocatable[index]
                && !cursor_arguments[index]
                && let Some(size @ 1..=64) = *size
                && let Some(output) =
                    tagged_output::prove(layout, &pointer_accesses, index as u8 + 1, size, cancel)?
            {
                proof.tagged_output = Some(output);
                break;
            }
        }
    }
    if bounded_reads.is_some() || has_cursors || has_indirect_reads {
        // A beginning or extent is not a relocation proof. Tagged outputs
        // additionally require the caller to separate every other pointer.
        proof.relocatable.fill(false);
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
    for (size, cursor) in proof.pointer_sizes.iter_mut().zip(cursor_arguments) {
        if cursor {
            // Some(0) marks a pointer with no proven finite extent.
            *size = Some(0);
        }
    }
    proof.fixed_pointer_effects = (proof.memory.reads || proof.memory.writes)
        && !has_indirect_reads
        && !has_cursors
        && bounded_reads.is_none()
        && proof.sentinels.iter().all(Option::is_none);
    proof.direct_cursor_effects = (proof.memory.reads || proof.memory.writes)
        && (!proof.memory.writes || has_cursor_writes)
        && !proof.image_memory.writes
        && !has_indirect_reads
        && (has_cursors || proof.sentinels.iter().any(Option::is_some));
    if proof.direct_cursor_effects
        && !has_captured_reads
        && !proof.memory.writes
        && !proof.image_memory.observed()
        && callee.image.code_is_read_only
        && !proof
            .sentinels
            .iter()
            .flatten()
            .any(|reader| reader.returns_byte_length)
    {
        let write = |at: usize| {
            if let Some((start, end)) = scratch.write_span(at) {
                return Some(start..end);
            }
            let (start, width): (i64, Width) = private_writes.get(at).copied().flatten()?;
            Some(start..start + i64::from(width.bits() / 8))
        };
        let read = |at: usize| {
            let (argument, address) =
                if let Some(access) = pointer_accesses.get(at).copied().flatten() {
                    if access.indirect
                        || access.field.width != Width::W8
                        || access.field.kind != AccessKind::Read
                    {
                        return None;
                    }
                    (access.position, access.field.address)
                } else {
                    let access = cursor_accesses.get(at).copied().flatten()?;
                    if access.width != Width::W8 || access.kind != AccessKind::Read {
                        return None;
                    }
                    (access.cursor_argument?, access.address)
                };
            if address.width != AddressWidth::W64 || address.index.is_some() {
                return None;
            }
            Some((argument, address.base?, address.displacement))
        };
        let call = |at: usize| {
            nested_calls.get(at).copied().flatten()?;
            let instruction = function.instructions.get(at)?;
            let rsp = callee.stack_states[at].rsp?;
            let mut home_end = rsp.checked_add(WIN64_HOME_BYTES)?;
            let mut result = None;
            if let Some(site) = frame
                .call_sites
                .iter()
                .find(|site| site.source == instruction.source)
            {
                for argument in &site.stack_arguments {
                    let end = argument
                        .caller_entry_offset?
                        .checked_add(i64::from(argument.width.bits() / 8))?;
                    home_end = home_end.max(end);
                }
                if matches!(instruction.operation, Operation::Call {
                    target: Target::Direct { va }, ..
                } if va == site.target_va)
                {
                    result = site.byte_result_register();
                }
            }
            Some(byte_results::Call { home_end, result })
        };
        let evidence = byte_results::Evidence {
            stack: &callee.stack_states,
            private_write: &write,
            byte_read: &read,
            pointer_load: &|_| false,
            call: &call,
        };
        if let Some(facts) = byte_results::Facts::collect(layout, evidence, cancel)? {
            proof.byte_result = facts.returned(layout, cancel)?;
        }
    }
    Ok(Some(proof))
}

fn captured_object_reads(
    layout: &Layout<'_>,
    ssa: &Ssa,
    stack: &[bool],
    fixed: &[Option<ArgumentAccess>],
    cursors: &[Option<ArgumentMemoryAccess>],
    cancel: Cancellation<'_>,
) -> Result<Vec<(usize, u8, ArgumentMemoryAccess)>, Cancelled> {
    let mut reads = Vec::new();
    let mut blocked = None;
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if stack[at] || fixed[at].is_some() || cursors.get(at).is_some_and(Option::is_some) {
            continue;
        }
        let Some((address, width)) = captured_read_operand(&instruction.operation) else {
            continue;
        };
        if blocked.is_none() {
            blocked = Some(captured_reads::prefix_barriers(
                layout,
                |at, operation| {
                    let effects = liveness::effects(operation);
                    effects.untracked || effects.writes_memory && !stack[at]
                },
                cancel,
            )?);
        }
        let root = captured_reads::root(
            layout,
            ssa,
            at,
            (address, width),
            |source, address| {
                layout.index(source.va).is_some_and(|capture| {
                    fixed[capture].is_some_and(|access| {
                        !access.indirect
                            && access.field.source == source
                            && access.field.address == address
                            && access.field.width == Width::W64
                            && access.field.kind == AccessKind::Read
                    })
                })
            },
            blocked.as_ref().unwrap(),
        );
        if let Some(position) = root.and_then(|root| {
            ARGUMENT_REGISTERS
                .iter()
                .position(|&register| root == register)
        }) {
            let position = position as u8 + 1;
            reads.push((
                at,
                position,
                ArgumentMemoryAccess::cursor(
                    instruction.source,
                    address,
                    width,
                    AccessKind::Read,
                    Some(position),
                ),
            ));
        }
    }
    Ok(reads)
}

fn captured_read_operand(operation: &Operation) -> Option<(Address, Width)> {
    let memory = |value| match value {
        Value::Read {
            location: Location::Memory { address, width },
        } => Some((address, width)),
        _ => None,
    };
    match *operation {
        Operation::Move {
            destination: Location::Register { .. },
            source,
            ..
        } => memory(source),
        Operation::Compare { left, right, .. } => match (memory(left), memory(right)) {
            (Some(operand), None) | (None, Some(operand)) => Some(operand),
            _ => None,
        },
        _ => None,
    }
}

fn cursor_byte_store(
    operation: &Operation,
    access: crate::ir::frame::ArgumentMemoryAccess,
) -> bool {
    access.kind == AccessKind::Write
        && access.width == Width::W8
        && matches!(operation, Operation::Move {
            destination: Location::Memory { address, width: Width::W8 },
            source,
            extend: crate::ir::Extend::None,
        } if *address == access.address && source.width() == Width::W8
            && !matches!(source, Value::Read { location: Location::Memory { .. } }))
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

/// The unwind-matched address calculation only writes the frame register.
/// Liveness checks the value is unused, and preservation checks restoration.
fn dead_frame_setup(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    live: &Liveness,
) -> Option<(usize, i64)> {
    let crate::ir::frame::UnwindReport::Matched { info } = &callee.frame.unwind else {
        return None;
    };
    let frame = info.frame?;
    let action = info
        .actions
        .iter()
        .find(|action| matches!(action.operation, crate::pe::unwind::Operation::SetFrame))?;
    let end = info
        .range
        .start_rva
        .checked_add(u32::from(action.end_offset))?;
    let (at, instruction) =
        layout
            .function
            .instructions
            .iter()
            .enumerate()
            .find(|(_, instruction)| {
                instruction
                    .source
                    .rva
                    .and_then(|rva| rva.checked_add(instruction.source.byte_len))
                    == Some(end)
            })?;
    let [next] = layout.successors(at) else {
        return None;
    };
    let Operation::Address {
        destination,
        address,
    } = instruction.operation
    else {
        return None;
    };
    let register = callee.frame.unwind.stack_base_register();
    let rsp = callee.stack_states[at].rsp?;
    let offset = rsp.checked_add(i64::from(frame.offset_from_rsp))?;
    let after = callee.stack_states[*next];
    (destination.parent == register
        && destination.part == RegisterPart::Full64
        && address.width == AddressWidth::W64
        && address.base == Some(Gpr::Rsp)
        && address.index.is_none()
        && address.displacement == u64::from(frame.offset_from_rsp)
        && after.rsp == Some(rsp)
        && after.frame_base == Some(offset)
        && !live.live_out(at).contains_gpr(register))
    .then_some((at, offset))
}

fn scalar_instruction(operation: &Operation, pointer: Option<(Address, Width)>) -> bool {
    fn non_stack(register: Register) -> bool {
        register.parent != Gpr::Rsp
    }
    let location = |operand| match operand {
        Location::Register { register } => non_stack(register),
        Location::Memory { address, width } => {
            address.width == AddressWidth::W64
                && (address.base == Some(Gpr::Rsp) && address.index.is_none()
                    || pointer == Some((address, width)) && address.index != Some(Gpr::Rsp))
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
        }
        | Operation::CarryArithmetic {
            destination,
            source,
            ..
        } => location(destination) && value(source),
        Operation::Negate { destination } => location(destination),
        // Liveness accounts for both CL and the flags retained at count zero.
        Operation::Shift {
            destination,
            count: ShiftCount::Cl,
            ..
        } => location(destination),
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
        Operation::WideMultiply { factor, .. } => location(factor),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir;

    #[test]
    fn bounded_qword_reads_preserve_a_nonvolatile_saved_in_home_space() {
        let code = [
            0x48, 0x89, 0x5c, 0x24, 0x08, // mov [rsp+8],rbx
            0x41, 0x83, 0xe0, 0x1f, // and r8d,31
            0x31, 0xdb, // xor ebx,ebx
            0x41, 0x83, 0xf8, 0x08, // cmp r8d,8
            0x72, 0x14, // jb done
            0x41, 0xc1, 0xe8, 0x03, // shr r8d,3
            0x48, 0x8b, 0x02, // loop: mov rax,[rdx]
            0x48, 0x31, 0xc3, // xor rbx,rax
            0x48, 0x83, 0xc2, 0x08, // add rdx,8
            0x41, 0x83, 0xe8, 0x01, // sub r8d,1
            0x75, 0xf0, // jnz loop
            0x48, 0x8b, 0xc3, // done: mov rax,rbx
            0x48, 0x8b, 0x5c, 0x24, 0x08, // mov rbx,[rsp+8]
            0xc3, // ret
        ];
        let proof = prove_code(&code).expect("read-only loop with a balanced home-space save");
        assert!(proof.memory.reads && !proof.memory.writes);
        assert_eq!(proof.pointer_sizes, [None, Some(24), None, None]);
        assert!(!proof.relocatable[1] && !proof.fixed_pointer_effects);

        let mut wrong_slot = code;
        wrong_slot[code.len() - 2] = 16;
        assert!(prove_code(&wrong_slot).is_none());

        let mut unknown_base = code;
        unknown_base[21..24].copy_from_slice(&[0x49, 0x8b, 0x03]); // mov rax,[r11]
        assert!(prove_code(&unknown_base).is_none());
    }

    #[test]
    fn indexed_scratch_requires_every_possible_byte_to_be_initialized() {
        let code = [
            0x48, 0x83, 0xec, 0x18, // sub rsp,18h
            0x31, 0xc0, // xor eax,eax
            0x48, 0x89, 0x04, 0x24, // mov [rsp],rax
            0x48, 0x89, 0x44, 0x24, 0x08, // mov [rsp+8],rax
            0x83, 0xe1, 0x01, // and ecx,1
            0x48, 0x8b, 0x04, 0xcc, // mov rax,[rsp+rcx*8]
            0x48, 0x83, 0xc4, 0x18, // add rsp,18h
            0xc3, // ret
        ];
        let proof = prove_code(&code).expect("both possible qword reads are initialized");
        assert!(!proof.memory.reads && !proof.memory.writes);

        let mut gap = code;
        gap[14] = 0x10; // initialize the wrong slot
        assert!(prove_code(&gap).is_none());

        let mut partial = code;
        partial[10] = 0x90; // nop; mov [rsp+8],eax
        assert!(prove_code(&partial).is_none());

        let mut wide_index = code;
        wide_index[17] = 0x03; // the indexed access can escape the allocated frame
        assert!(prove_code(&wide_index).is_none());
    }

    #[test]
    fn a_cl_shift_tracks_its_incoming_count() {
        let code = [
            0x48, 0x89, 0xd0, // mov rax,rdx
            0x48, 0xd3, 0xe0, // shl rax,cl
            0xc3, // ret
        ];
        assert!(prove_code(&code).is_some());
    }

    fn prove_code(bytes: &[u8]) -> Option<Proof> {
        prove_code_with_read_only_code(bytes, false)
    }

    fn prove_code_with_read_only_code(bytes: &[u8], code_is_read_only: bool) -> Option<Proof> {
        const ENTRY: u64 = 0x140001000;
        let cancel = Cancellation::NEVER;
        let decoded = crate::disasm::disassemble_linear(bytes, ENTRY, 64);
        let function = ir::lift_function(None, ENTRY, &decoded, Vec::new(), cancel).unwrap();
        let (frame, stack_states) = ir::frame::recover(&function, Ok(None), cancel).unwrap();
        let callee = LocalFunction {
            rva: 0x1000,
            function,
            frame,
            stack_states,
            image: crate::ir::calls::graph::ImageCallFacts {
                code_is_read_only,
                ..Default::default()
            },
        };
        let layout = Layout::new(&callee.function, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        prove(&callee, &layout, &ssa, &[], None, cancel).unwrap()
    }

    #[test]
    fn captured_cursor_summary_preserves_unknown_extent_and_requires_read_only_code() {
        let code = [
            0x56, // push rsi
            0x33, 0xc0, // xor eax,eax
            0x4c, 0x8b, 0x02, // mov r8,[rdx]
            0x4c, 0x8b, 0x4a, 8, // mov r9,[rdx+8]
            0x4c, 0x8b, 0x52, 16, // mov r10,[rdx+16]
            0x4d, 0x3b, 0xd1, // cmp r10,r9
            0x73, 12, // jae done
            0x43, 0x0f, 0xb6, 0x04, 0x10, // movzx eax,byte [r8+r10]
            0x49, 0xff, 0xc2, // inc r10
            0x4c, 0x89, 0x52, 16, // mov [rdx+16],r10
            0x5e, 0xc3, // done: pop rsi; ret
        ];
        let proof = prove_code_with_read_only_code(&code, true).unwrap();
        assert_eq!(proof.pointer_sizes, [None, Some(0), None, None]);
        assert_eq!(proof.relocatable, [false; 4]);
        assert!(proof.direct_cursor_effects && !proof.fixed_pointer_effects);
        assert!(proof.memory.reads && proof.memory.writes);
        assert!(prove_code_with_read_only_code(&code, false).is_none());
    }

    #[test]
    fn wide_multiply_call_proof_requires_a_modeled_factor() {
        let code = [
            0x48, 0x8b, 0xc1, // mov rax,rcx
            0x48, 0xf7, 0x2a, // imul qword ptr [rdx]
            0x48, 0x33, 0xc2, // xor rax,rdx
            0xc3, // ret
        ];
        let proof = prove_code(&code).unwrap();
        assert_eq!(proof.pointer_sizes, [None, Some(8), None, None]);
        assert!(proof.memory.reads && !proof.memory.writes);
        assert!(proof.fixed_pointer_effects);

        let stack_factor = [
            0x48, 0x8b, 0xc1, // mov rax,rcx
            0x48, 0xf7, 0xe4, // mul rsp
            0xc3, // ret
        ];
        assert!(prove_code(&stack_factor).is_none());
    }

    #[test]
    fn summarizes_guarded_indexed_byte_writes_without_a_finite_extent() {
        let fill = [
            0x48, 0x83, 0xec, 8, // sub rsp, 8
            0x48, 0x89, 0x0c, 0x24, // mov [rsp], rcx
            0x48, 0x85, 0xd2, // test rdx, rdx
            0x74, 0x16, // je done
            0x48, 0x89, 0xd0, // mov rax, rdx
            0x48, 0xff, 0xc8, // dec rax
            0xc6, 0x04, 0x01, 0x6a, // mov byte [rcx+rax], 6ah
            0xc6, 0x44, 0x11, 0xff, 0x7b, // mov byte [rcx+rdx-1], 7bh
            0x48, 0x8b, 0x0c, 0x24, // mov rcx, [rsp]
            0xc6, 0x01, 0x55, // mov byte [rcx], 55h
            0x31, 0xc0, // done: xor eax, eax
            0x48, 0x83, 0xc4, 8, 0xc3, // add rsp, 8; ret
        ];
        let effect = prove_code_with_read_only_code(&fill, true)
            .expect("the guarded stores preserve the private pointer spill");
        assert_eq!(effect.pointer_sizes, [Some(0), None, None, None]);
        assert_eq!(effect.relocatable, [false; 4]);
        assert_eq!(
            effect.memory,
            PointerMemory {
                reads: false,
                writes: true
            }
        );
        assert!(effect.direct_cursor_effects);
        assert!(!effect.fixed_pointer_effects);
        assert!(prove_code(&fill).is_none());

        let mut missing_guard = fill;
        missing_guard[11] = 0x75; // jne done: the subtract can now underflow
        assert!(prove_code_with_read_only_code(&missing_guard, true).is_none());
    }

    #[test]
    fn proves_read_only_argument_cursor_without_granting_an_extent_or_relocation() {
        let scan = [
            0x4d, 0x85, 0xc0, 0x74, 0x0d, // test r8,r8; je done
            0x38, 0x11, 0x74, 0x09, // loop: cmp [rcx],dl; je done
            0x48, 0xff, 0xc1, // inc rcx
            0x49, 0x83, 0xe8, 0x01, 0x75, 0xf3, // sub r8,1; jne loop
            0x33, 0xc0, 0x4d, 0x85, 0xc0, // done: xor eax,eax; test r8,r8
            0x48, 0x0f, 0x45, 0xc1, 0xc3, // cmovne rax,rcx; ret
        ];
        let proof = prove_code(&scan).expect("all loads use the first argument's cursor");
        assert_eq!(proof.pointer_sizes, [Some(0), None, None, None]);
        assert_eq!(
            proof.memory,
            PointerMemory {
                reads: true,
                writes: false
            }
        );
        assert!(!proof.fixed_pointer_effects);
        assert_eq!(proof.relocatable, [false; 4]);

        let mut changed = scan;
        changed[9..12].copy_from_slice(&[0x4c, 0x89, 0xc9]); // mov rcx,r9
        assert!(prove_code(&changed).is_none());
        changed[9..12].copy_from_slice(&[0xff, 0xc1, 0x90]); // inc ecx; nop
        assert!(prove_code(&changed).is_none());
        changed = scan;
        changed[5] = 0x08; // or [rcx],dl
        assert!(prove_code(&changed).is_none());
        let write_then_scan = [&[0x41, 0xc6, 0x01, 0x00][..], &scan].concat(); // mov byte ptr [r9],0
        assert!(prove_code(&write_then_scan).is_none());
    }
}
