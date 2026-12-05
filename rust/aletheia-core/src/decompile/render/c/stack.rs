//! Promote private, initialized Win64 stack slots to C locals.

use super::{StackEvidence, calls, repeat, unsigned_type, zero};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::RegisterFlow;
use crate::decompile::{CRefusal, ProjectionStage};
use crate::ir::calls::{
    byte_results, constant_argument_index, proven_constant, sentinel_length_accesses,
    stack::Accesses,
};
use crate::ir::flow::{Definition, Layout, Ssa, full_register_origin};
use crate::ir::frame::{
    AccessKind, ArgumentMemoryAccess, MAX_FIXED_STACK_BYTES, StackProbe, StackRegion, StackSlot,
    StackState, byte_copy_accesses, c_argument_accesses, c_buffer_argument_reads, captured_reads,
    closed_call_cursor_roots, closed_call_pointer_sizes, fixed_rsp_adjustment,
    immediate_rsp_adjustment, mapped_byte_copy_accesses,
};
use crate::ir::liveness::{self, Liveness, RegSet};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Function, Gpr, Instruction, Location, Operation,
    RegisterPart, ShiftCount, Source, Target, Value, Width,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

mod arguments;
mod buffers;
mod cleanup_accesses;

fn refusal(address: Option<u64>) -> CRefusal {
    CRefusal::UnsupportedProjection {
        stage: ProjectionStage::Stack,
        address,
    }
}

fn register_home_span(start: i64, end: i64) -> bool {
    start >= 8 && start < end && end <= 8 + calls::HOME_BYTES
}

pub(super) fn buffer_name(offset: i64) -> String {
    if offset > 0 {
        format!("local_home_{offset:x}")
    } else {
        format!("local_{:x}", offset.unsigned_abs())
    }
}

#[derive(Default)]
pub(super) struct Stack {
    structural: BTreeSet<u64>,
    omitted_registers: RegSet,
    frame_pointer: Option<Gpr>,
    accesses: Vec<Option<Access>>,
    locals: Vec<Local>,
    buffers: buffers::Buffers,
    arguments: arguments::PrivateArguments,
    copy_locals: BTreeMap<u64, usize>,
    repeat_fields: BTreeMap<u64, Range<usize>>,
    cleanup_steps: BTreeMap<u64, &'static str>,
}

struct Local {
    offset: i64,
    width: Width,
    name: String,
    parameter: bool,
    outgoing_constant: Option<OutgoingConstant>,
}

#[derive(Clone, Copy)]
struct OutgoingConstant {
    bits: u64,
    store: u64,
    register_definition: Option<u64>,
}

#[derive(Clone, Copy)]
enum Access {
    Local {
        index: usize,
        kind: AccessKind,
        width: Width,
    },
    Saved {
        register: Gpr,
        offset: i64,
    },
    Joined {
        first: usize,
        count: usize,
        width: Width,
    },
}

#[derive(Clone, Copy)]
pub(super) enum FrameOp {
    Adjust(i64),
    Save(Gpr),
    Restore(Gpr),
    SetBase(i64),
    ResetSp(i64),
}

#[derive(Default)]
struct Step {
    clear_locals: u128,
    initialize_locals: u128,
    require_locals: u128,
    require_saves: u16,
    save: u32,
    restore: u32,
    return_site: bool,
    unconfined_pointer_call: bool,
    clobbered_saves: u32,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Incoming {
    initialized: u128,
    saved: u32,
}

impl Stack {
    pub(super) fn prove(
        layout: &Layout<'_>,
        ssa: &Ssa,
        evidence: &StackEvidence<'_>,
        calls: &calls::Calls,
        live: &Liveness,
        (repeats, zeroes, packed): (&repeat::Repeats, &zero::Zeroes, &super::packed::Packed),
        cancel: Cancellation<'_>,
    ) -> Result<Result<Self, CRefusal>, Cancelled> {
        let instructions = &layout.function.instructions;
        let mut stack = Self::default();
        let states = evidence.states;
        let frame_register = evidence.frame_register;
        let mut operations: Vec<_> = instructions
            .iter()
            .map(|instruction| {
                operation(&instruction.operation, frame_register)
                    .or_else(|| probed_adjustment(instruction, evidence.probe))
            })
            .collect();
        let frame_limit = evidence.frame_limit();
        let frame_pointer = operations
            .iter()
            .any(|op| matches!(op, Some(FrameOp::SetBase(_))))
            .then_some(frame_register);
        stack.frame_pointer = frame_pointer;
        if states.len() == instructions.len() {
            stack.arguments = arguments::PrivateArguments::collect(
                layout,
                ssa,
                evidence,
                calls,
                live,
                frame_pointer,
                cancel,
            )?;
        }
        let mut slots = Vec::new();
        let mut dead_addresses = BTreeSet::new();
        for slot in evidence.slots {
            cancel.check()?;
            if !slot.accesses.is_empty()
                && slot
                    .accesses
                    .iter()
                    .all(|access| packed.saves_or_restores(access.source.va))
            {
                continue;
            }
            // Only matched unwind evidence identifies fixed save slots.
            if let StackRegion::SavedRegister { register } = slot.region
                && saveable(register)
            {
                for access in &slot.accesses {
                    cancel.check()?;
                    let Some(at) = layout.index(access.source.va) else {
                        return Ok(Err(refusal(None)));
                    };
                    if operations[at].is_none()
                        && let Some(&state) = states.get(at)
                    {
                        operations[at] = saved_register_move(
                            &instructions[at].operation,
                            register,
                            access.kind,
                            frame_pointer,
                            state,
                            slot.entry_offset,
                        );
                    }
                }
            } else if matches!(slot.region, StackRegion::RegisterHome { .. }) {
                // Without unwind save records, a home-space slot that only
                // moves one callee-saved register to and from the same
                // offset is still a save/restore pair.
                let mut inferred = Vec::new();
                let mut saved = None;
                for access in &slot.accesses {
                    cancel.check()?;
                    let Some(at) = layout.index(access.source.va) else {
                        return Ok(Err(refusal(None)));
                    };
                    let Some((register, operation)) = states.get(at).and_then(|&state| {
                        [
                            Gpr::Rbx,
                            Gpr::Rbp,
                            Gpr::Rsi,
                            Gpr::Rdi,
                            Gpr::R12,
                            Gpr::R13,
                            Gpr::R14,
                            Gpr::R15,
                        ]
                        .into_iter()
                        .filter(|&register| saved.is_none_or(|saved| saved == register))
                        .find_map(|register| {
                            saved_register_move(
                                &instructions[at].operation,
                                register,
                                access.kind,
                                frame_pointer,
                                state,
                                slot.entry_offset,
                            )
                            .map(|operation| (register, operation))
                        })
                    }) else {
                        inferred.clear();
                        break;
                    };
                    saved = Some(register);
                    inferred.push((at, operation));
                }
                if inferred
                    .iter()
                    .any(|&(_, op)| matches!(op, FrameOp::Save(_)))
                    && inferred
                        .iter()
                        .any(|&(_, op)| matches!(op, FrameOp::Restore(_)))
                {
                    for (at, operation) in inferred {
                        if operations[at].is_none() {
                            operations[at] = Some(operation);
                        }
                    }
                }
            }
            if implicit_return_slot(slot, layout, calls) || frame_anchor(slot, layout, &operations)
            {
                continue;
            }
            if slot.width.is_none()
                && matches!(
                    slot.region,
                    StackRegion::Local | StackRegion::RegisterHome { .. }
                )
                && slot.accesses.iter().all(|access| {
                    access.kind == AccessKind::Address
                        && (stack.arguments.defines(access.source.va)
                            || repeats.removes(access.source.va))
                })
            {
                continue;
            } else if dead_address_slot(slot, layout, live) {
                dead_addresses.extend(slot.accesses.iter().map(|access| access.source.va));
            } else {
                slots.push(slot);
            }
        }
        if slots.is_empty()
            && evidence.indexed.is_empty()
            && !operations.iter().any(Option::is_some)
            && !instructions.iter().any(|instruction| {
                calls.get(instruction.source.va).is_some()
                    || saved_register_mask(liveness::effects(&instruction.operation).defs) != 0
            })
        {
            return Ok(Ok(stack));
        }
        if slots.len() > u128::BITS as usize || states.len() != instructions.len() {
            return Ok(Err(refusal(None)));
        }
        stack.accesses.resize(instructions.len(), None);
        let Some(buffers) = buffers::Buffers::recover(
            &mut slots,
            evidence,
            &stack.arguments,
            (layout, ssa),
            frame_pointer,
            (&operations, zeroes, repeats),
            cancel,
        )?
        else {
            return Ok(Err(refusal(None)));
        };
        stack.buffers = buffers;
        // That analysis uses a fixed-frame bitmap. Keep the original stores
        // in a large probed frame, where many offsets are beyond that bitmap.
        let discarded = if evidence.probe.is_some() {
            BTreeMap::new()
        } else {
            discard_unobserved_stores(&mut slots, layout, calls, &stack.arguments, repeats, cancel)?
        };
        let joined_reads = separate_joined_reads(&mut slots, cancel)?;
        let mut save_offsets = [None; 16];
        let mut ranges: Vec<_> = stack
            .buffers
            .regions
            .iter()
            .map(|span| (span.start, span.end))
            .collect();
        for (index, &width) in evidence.tail_stack.iter().enumerate() {
            let position = calls::ARGUMENT_REGISTERS.len() + index + 1;
            let offset = calls::stack_argument_offset(position - 1, true);
            ranges.push((offset, offset + i64::from(width.bits() / 8)));
            stack.locals.push(Local {
                offset,
                width,
                name: format!("arg{position}"),
                parameter: true,
                outgoing_constant: None,
            });
        }
        // See the full storage before a same-address, narrower read. In
        // little-endian memory that read observes the low bits of the local.
        slots.sort_by_key(|slot| (slot.entry_offset, Reverse(slot.width.map(Width::bits))));
        for slot in slots {
            cancel.check()?;
            let Some(width) = slot.width else {
                return Ok(Err(refusal(None)));
            };
            let offset = slot.entry_offset;
            let Some(end) = offset.checked_add(i64::from(width.bits() / 8)) else {
                return Ok(Err(refusal(None)));
            };
            let tail_index = matches!(slot.region, StackRegion::IncomingArgument { .. })
                .then(|| {
                    stack.locals[..evidence.tail_stack.len()]
                        .iter()
                        .position(|local| local.offset == offset)
                })
                .flatten();
            let private_storage = match slot.region {
                StackRegion::Local => end <= 0,
                StackRegion::RegisterHome { position } => {
                    (1..=4).contains(&position) && offset == 8 * i64::from(position)
                }
                _ => false,
            };
            let low_read_index = (private_storage
                && slot
                    .accesses
                    .iter()
                    .all(|access| access.kind == AccessKind::Read))
            .then(|| {
                stack.locals.iter().rposition(|local| {
                    !local.parameter && local.offset == offset && local.width.bits() > width.bits()
                })
            })
            .flatten();
            let local_index = tail_index.or(low_read_index);
            if local_index.is_none() {
                ranges.push((offset, end));
            }
            let saved = slot.accesses.iter().find_map(|access| {
                match operations[layout.index(access.source.va)?]? {
                    FrameOp::Save(register) | FrameOp::Restore(register) => Some(register),
                    _ => None,
                }
            });
            let index = local_index.unwrap_or(stack.locals.len());
            if let Some(index) = local_index {
                if saved.is_some() || width.bits() > stack.locals[index].width.bits() {
                    return Ok(Err(refusal(None)));
                }
            } else if let Some(register) = saved {
                // A RegisterHome slot can only carry Save/Restore ops through
                // the synthetic inference above; unwind saves keep their
                // SavedRegister region.
                let matched = match slot.region {
                    StackRegion::SavedRegister { register: unwind } => unwind == register,
                    StackRegion::RegisterHome { .. } => true,
                    _ => false,
                };
                let private = end <= 0 && (slot.region == StackRegion::Local || matched);
                // Entry RSP points at the return address. The four home slots
                // start at +8, +16, +24, and +32.
                let home = matched && (8..=calls::HOME_BYTES).contains(&offset) && offset % 8 == 0;
                if width != Width::W64
                    || !(private || home)
                    || save_offsets[register as usize].replace(offset).is_some()
                {
                    return Ok(Err(refusal(None)));
                }
            } else {
                let (name, parameter) = match slot.region {
                    StackRegion::Local => (format!("local_{:x}", offset.unsigned_abs()), false),
                    StackRegion::RegisterHome { .. } => (format!("local_home_{offset:x}"), false),
                    StackRegion::IncomingArgument { position } => {
                        let read_only = evidence.arguments.iter().any(|arg| {
                            arg.position == position && arg.offset == offset && arg.width == width
                        }) && slot
                            .accesses
                            .iter()
                            .all(|access| access.kind == AccessKind::Read);
                        if !read_only {
                            return Ok(Err(refusal(None)));
                        }
                        (format!("arg{position}"), true)
                    }
                    _ => return Ok(Err(refusal(None))),
                };
                stack.locals.push(Local {
                    offset,
                    width,
                    name,
                    parameter,
                    outgoing_constant: None,
                });
            }
            for evidence in &slot.accesses {
                cancel.check()?;
                let Some(at) = layout.index(evidence.source.va) else {
                    return Ok(Err(refusal(None)));
                };
                let access = match saved {
                    Some(register) => match (operations[at], evidence.kind) {
                        (Some(FrameOp::Save(saved)), AccessKind::Write)
                        | (Some(FrameOp::Restore(saved)), AccessKind::Read)
                            if register == saved =>
                        {
                            Access::Saved { register, offset }
                        }
                        _ => return Ok(Err(refusal(Some(evidence.source.va)))),
                    },
                    None => Access::Local {
                        index,
                        kind: evidence.kind,
                        width,
                    },
                };
                if stack.accesses[at].replace(access).is_some() {
                    return Ok(Err(refusal(Some(evidence.source.va))));
                }
            }
        }
        if stack.locals.len() > u128::BITS as usize {
            return Ok(Err(refusal(None)));
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Ok(Err(refusal(None)));
        }
        let mut joined_locals = 0;
        for (slot, width, count) in joined_reads {
            cancel.check()?;
            let Some(parts) = stack.tiled_locals(slot.entry_offset, width.bits() / 8) else {
                return Ok(Err(refusal(None)));
            };
            let first = parts.start;
            if parts.len() != count {
                return Ok(Err(refusal(None)));
            }
            joined_locals |= joined_mask(first, count);
            for access in &slot.accesses {
                cancel.check()?;
                let Some(at) = layout.index(access.source.va) else {
                    return Ok(Err(refusal(None)));
                };
                if stack.accesses[at]
                    .replace(Access::Joined {
                        first,
                        count,
                        width,
                    })
                    .is_some()
                {
                    return Ok(Err(refusal(None)));
                }
            }
        }
        for (&va, copy) in &repeats.copies {
            cancel.check()?;
            let Some(parts) = stack.tiled_locals(copy.start, copy.bytes) else {
                return Ok(Err(refusal(Some(va))));
            };
            joined_locals |= joined_mask(parts.start, parts.len());
            stack.repeat_fields.insert(va, parts);
        }

        let mut steps: Vec<_> = std::iter::repeat_with(Step::default)
            .take(instructions.len())
            .collect();
        let has_home_saves = save_offsets.iter().flatten().any(|&offset| offset > 0);
        let has_incoming_slots = stack.locals.iter().any(|local| local.parameter);
        let mut blocked_prefix_reads = None;
        let mut cleanup_accesses = None;
        let writes_incoming = stack.accesses.iter().any(|access| {
            matches!(access, Some(Access::Local {
                index,
                kind: AccessKind::Write | AccessKind::ReadWrite,
                ..
            }) if stack.locals[*index].parameter)
        });
        // Conventional Win64 frame separation (A1) excludes this activation's
        // private locals and register home space from incoming pointer objects.
        // Require an exact operand proof below and confine returning calls
        // to their own stack writes before tracking through them.
        let has_tagged_results = stack.arguments.objects().any(|(_, object)| object.tagged);
        let private_argument_frame = !writes_incoming
            && (frame_pointer.is_none() || has_tagged_results)
            && evidence.probe.is_none()
            && evidence.scaffolding.is_empty()
            && evidence.indexed.is_empty()
            && evidence.slots.iter().all(|slot| {
                has_tagged_results && frame_anchor(slot, layout, &operations)
                    || slot.accesses.iter().all(|access| {
                        access.kind != AccessKind::Address
                            || repeats.removes(access.source.va)
                            || stack.arguments.tagged_definition(access.source.va)
                    })
            });
        let writes_through_calls = calls
            .sites()
            .any(|(_, call)| call.pointer_memory.is_some_and(|memory| memory.writes));
        let writes_image_through_calls = calls.sites().any(|(_, call)| call.writes_image);
        let mut tail_view = None;
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            if calls
                .get(instruction.source.va)
                .is_some_and(|call| call.tail)
            {
                // Close the memory walk at the verified tail. Rendering and
                // replay retain the original jump and its operand definitions.
                tail_view
                    .get_or_insert_with(|| layout.function.clone())
                    .instructions[at]
                    .operation = Operation::Return { stack_adjust: 0 };
            }
        }
        let argument_flow = (layout, tail_view.as_ref().unwrap_or(layout.function));
        let abi_slots = packed.abi_slots();
        let has_vector_saves = abi_slots.iter().any(Option::is_some);
        if has_vector_saves && !private_argument_frame {
            return Ok(Err(refusal(None)));
        }
        let guarded_arguments = private_argument_frame
            && (!writes_through_calls || !has_incoming_slots)
            && calls_confined_to_entry_objects(
                argument_flow,
                ssa,
                calls,
                states,
                evidence.image,
                &stack.arguments,
                cancel,
            )?;
        if has_tagged_results && !guarded_arguments {
            return Ok(Err(refusal(None)));
        }
        // A1 separates incoming reads from the promoted frame. Every write
        // belongs to a proved stack operand, an ABI call frame or a proved
        // private fill. Each input read stays at its original instruction.
        let buffered_calls = !evidence.indexed.is_empty()
            && calls_confined_to_buffers(layout, ssa, calls, states, &stack.arguments, cancel)?;
        let buffered_argument_reads = !evidence.indexed.is_empty()
            && buffered_calls
            && frame_pointer.is_none()
            && evidence.probe.is_none()
            && evidence.scaffolding.is_empty()
            && !has_incoming_slots
            && evidence.slots.iter().all(|slot| {
                slot.accesses.iter().all(|site| {
                    site.kind != AccessKind::Address
                        || repeats.removes(site.source.va)
                        || stack.arguments.defines(site.source.va)
                        || layout
                            .index(site.source.va)
                            .is_some_and(|at| stack.buffers.has_access(at))
                })
            })
            && instructions.iter().enumerate().all(|(at, instruction)| {
                stack.buffers.has_access(at)
                    || stack.accesses[at].is_some()
                    || discarded.contains_key(&instruction.source.va)
                    || operations[at].is_some()
                    || calls.get(instruction.source.va).is_some()
                    || !liveness::effects(&instruction.operation).writes_memory
            });
        let mut argument_fields = None;
        let mut image_reads = None;
        let mut spill_accesses = None;
        for (at, (instruction, step)) in instructions.iter().zip(&mut steps).enumerate() {
            cancel.check()?;
            let instruction_refusal = || refusal(Some(instruction.source.va));
            let operation = &instruction.operation;
            let Some(rsp) = states[at].rsp else {
                // No frame state reaches this instruction: it sits after a
                // proven terminal call or jump and is unreachable. The
                // structurer emits no statements for it.
                continue;
            };
            if !(-frame_limit..=0).contains(&rsp) {
                return Ok(Err(instruction_refusal()));
            }
            if evidence
                .probe
                .is_some_and(|proof| proof.call == instruction.source)
            {
                if !matches!(operation, Operation::Nop) || rsp != 0 {
                    return Ok(Err(instruction_refusal()));
                }
                stack.structural.insert(instruction.source.va);
            } else if let Some(frame_op) = operations[at] {
                let [successor] = layout.successors(at) else {
                    return Ok(Err(instruction_refusal()));
                };
                let after = states[*successor];
                let next = match frame_op {
                    FrameOp::Adjust(delta) if !live.live_out(at).has_flags() => {
                        rsp.checked_add(delta)
                    }
                    FrameOp::Save(register) => {
                        let push = matches!(operation, Operation::Push { .. });
                        let Some(next) = rsp.checked_sub(if push { 8 } else { 0 }) else {
                            return Ok(Err(instruction_refusal()));
                        };
                        if !matches!(
                            stack.accesses[at],
                            Some(Access::Saved { register: saved, offset })
                                if saved == register && offset >= next && (!push || offset == next)
                        ) {
                            return Ok(Err(instruction_refusal()));
                        }
                        step.save = u32::from(register_bit(register));
                        Some(next)
                    }
                    FrameOp::Restore(register) => {
                        let pop = matches!(operation, Operation::Pop { .. });
                        if !matches!(
                            stack.accesses[at],
                            Some(Access::Saved { register: saved, offset })
                                if saved == register && offset >= rsp && (!pop || offset == rsp)
                        ) {
                            return Ok(Err(instruction_refusal()));
                        }
                        step.restore = u32::from(register_bit(register));
                        stack.omitted_registers =
                            stack.omitted_registers.union(RegSet::gpr(register));
                        rsp.checked_add(if pop { 8 } else { 0 })
                    }
                    FrameOp::SetBase(displacement) => {
                        let Some(base) = rsp.checked_add(displacement) else {
                            return Ok(Err(instruction_refusal()));
                        };
                        if !(rsp..=0).contains(&base) || after.frame_base != Some(base) {
                            return Ok(Err(instruction_refusal()));
                        }
                        step.require_saves = register_bit(frame_register);
                        stack.omitted_registers =
                            stack.omitted_registers.union(RegSet::gpr(frame_register));
                        Some(rsp)
                    }
                    FrameOp::ResetSp(displacement) => {
                        step.require_saves = register_bit(frame_register);
                        states[at]
                            .frame_base
                            .and_then(|base| base.checked_add(displacement))
                            .filter(|next| *next >= rsp)
                    }
                    _ => None,
                };
                let Some(next) = next else {
                    return Ok(Err(instruction_refusal()));
                };
                if after.rsp != Some(next) {
                    return Ok(Err(instruction_refusal()));
                }
                if next != rsp {
                    stack.omitted_registers = stack.omitted_registers.union(RegSet::gpr(Gpr::Rsp));
                    for (index, local) in stack.locals.iter().enumerate() {
                        if local.offset < rsp.max(next) {
                            step.clear_locals |= 1_u128 << index;
                        }
                    }
                }
                stack.structural.insert(instruction.source.va);
            } else if let Some(call) = calls.get(instruction.source.va) {
                // The fill range can depend on live stack slots. Using it
                // requires this same guarded walk to confine every store.
                if call.requires_guarded_frame && !guarded_arguments {
                    return Ok(Err(instruction_refusal()));
                }
                if has_home_saves && call.imported() && !call.frame_preserving_import() {
                    return Ok(Err(instruction_refusal()));
                }
                if let Some(copy) = stack.arguments.scalar_copy(instruction.source.va) {
                    let Some(index) = stack.locals.iter().position(|local| {
                        !local.parameter && local.offset == copy.offset && local.width == copy.width
                    }) else {
                        return Ok(Err(instruction_refusal()));
                    };
                    if copy.position == 0 {
                        step.initialize_locals |= 1_u128 << index;
                    } else {
                        step.require_locals |= 1_u128 << index;
                    }
                    stack.copy_locals.insert(instruction.source.va, index);
                }
                for (position, argument) in call.arguments.iter().enumerate() {
                    if let calls::Argument::Stack { offset, width } = *argument {
                        let Some(index) = stack.outgoing_index(offset, width, call.tail) else {
                            return Ok(Err(instruction_refusal()));
                        };
                        if offset != rsp + calls::stack_argument_offset(position, call.tail) {
                            return Ok(Err(instruction_refusal()));
                        }
                        step.require_locals |= 1_u128 << index;
                    }
                }
                step.unconfined_pointer_call = !guarded_arguments
                    && !buffered_argument_reads
                    && call.pointer_memory.is_some()
                    && call.arguments.iter().enumerate().any(|(position, arg)| {
                        matches!(arg, calls::Argument::Pointer { .. })
                            && stack
                                .arguments
                                .at(instruction.source.va, position)
                                .is_none()
                    });
                if has_vector_saves
                    && (call.imported() && !call.preserves_private_vector_slots()
                        || !call.imported() && call.clobbers_all_frame() && !guarded_arguments)
                {
                    step.clobbered_saves = u32::MAX << 16;
                }
                if has_home_saves && step.unconfined_pointer_call {
                    return Ok(Err(instruction_refusal()));
                }
                if call.tail {
                    if rsp != 0
                        || call.pointer_memory.is_some_and(|memory| memory.writes)
                            && !guarded_arguments
                    {
                        return Ok(Err(instruction_refusal()));
                    }
                    step.return_site = true;
                    continue;
                }
                let reserved_end = rsp + call.reserved_bytes();
                if has_vector_saves {
                    for (register, slot) in abi_slots.iter().enumerate() {
                        if slot.is_some_and(|offset| offset < reserved_end && offset + 16 > rsp) {
                            step.clobbered_saves |= 1 << (16 + register);
                        }
                    }
                }
                let home_end = rsp + calls::HOME_BYTES;
                let clobbered_end = if call.imported() {
                    reserved_end
                } else {
                    home_end
                };
                // A proven noreturn call ends the path: there is no
                // successor whose frame state must match.
                let terminal = layout
                    .function
                    .call_effect(instruction.source.va)
                    .is_some_and(|effect| {
                        matches!(
                            effect.kind,
                            crate::ir::CallEffectKind::NoReturn
                                | crate::ir::CallEffectKind::Terminator
                        )
                    });
                let successor_ok = match layout.successors(at) {
                    [next] => states[*next].rsp == Some(rsp),
                    [] => terminal,
                    _ => false,
                };
                if rsp.rem_euclid(16) != 8
                    || reserved_end > 0
                    || !successor_ok
                    || save_offsets
                        .iter()
                        .flatten()
                        .any(|&offset| offset < clobbered_end && offset + 8 > rsp)
                {
                    return Ok(Err(instruction_refusal()));
                }
                if call.clobbers_all_frame()
                    && !guarded_arguments
                    && stack.arguments.fill(instruction.source.va).is_none()
                {
                    // A write through an incoming pointer may alias a value
                    // in the caller's frame that C promoted to a local.
                    step.clear_locals = u128::MAX;
                } else {
                    for (index, local) in stack.locals.iter().enumerate() {
                        let end = local.offset + i64::from(local.width.bits() / 8);
                        if local.offset < home_end && end > rsp {
                            step.clear_locals |= 1_u128 << index;
                        }
                    }
                }
            } else if matches!(operation, Operation::Return { .. }) {
                if rsp != 0 {
                    return Ok(Err(instruction_refusal()));
                }
                step.return_site = true;
            } else if packed.saves_or_restores(instruction.source.va) {
                if has_vector_saves {
                    // The upper half of the save mask tracks the XMM registers.
                    match *operation {
                        Operation::StoreXmm { source, .. } => step.save = 1 << (16 + source as u8),
                        Operation::LoadXmm { destination, .. } => {
                            step.restore = 1 << (16 + destination as u8)
                        }
                        _ => return Ok(Err(instruction_refusal())),
                    }
                }
                stack.structural.insert(instruction.source.va);
            } else if repeats.removes(instruction.source.va) {
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
            } else if let Some(parts) = stack.repeat_fields.get(&instruction.source.va) {
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
                step.require_locals = joined_mask(parts.start, parts.len());
            } else if stack.arguments.defines(instruction.source.va) {
                stack.structural.insert(instruction.source.va);
                if stack.arguments.tagged_definition(instruction.source.va) {
                    let effects = liveness::effects(operation);
                    step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
                }
            } else if dead_addresses.contains(&instruction.source.va)
                || stack.buffers.has_access(at)
            {
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
            } else if let Some(&(offset, width)) = discarded.get(&instruction.source.va) {
                if offset < rsp
                    || !matches_stack_operand(operation, frame_pointer, states[at], offset, width)
                {
                    return Ok(Err(instruction_refusal()));
                }
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
                stack.structural.insert(instruction.source.va);
            } else if let Some(Access::Local {
                index,
                kind,
                width: access_width,
            }) = stack.accesses[at]
            {
                let local = &stack.locals[index];
                if !matches_stack_operand(
                    operation,
                    frame_pointer,
                    states[at],
                    local.offset,
                    access_width,
                ) {
                    return Ok(Err(instruction_refusal()));
                }
                if access_width != local.width && kind == AccessKind::Write {
                    step.require_locals |= 1_u128 << index;
                }
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
            } else if let Some(Access::Joined { first, width, .. }) = stack.accesses[at] {
                let effects = liveness::effects(operation);
                if !effects.reads_memory
                    || effects.writes_memory
                    || stack.locals[first].offset < rsp
                    || !matches_stack_operand(
                        operation,
                        frame_pointer,
                        states[at],
                        stack.locals[first].offset,
                        width,
                    )
                {
                    return Ok(Err(instruction_refusal()));
                }
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
            } else if !calls.folds_target_setup(instruction.source.va) {
                let effects = liveness::effects(operation);
                let touches = effects.uses.union(effects.defs);
                // A raw stack-pointer use could expose the promoted frame.
                if touches.contains_gpr(Gpr::Rsp)
                    || frame_pointer.is_some_and(|register| touches.contains_gpr(register))
                {
                    return Ok(Err(instruction_refusal()));
                }
                // Argument objects may overlap caller-owned incoming slots.
                // Promoted C parameters capture the value on entry.
                if (writes_incoming || has_incoming_slots && effects.writes_memory)
                    && packed.proves_argument_memory(instruction.source.va)
                {
                    return Ok(Err(instruction_refusal()));
                }
                if (effects.writes_memory
                    || effects.reads_memory
                        && calls.pointer_load(instruction.source.va).is_none()
                        && !evidence.tables.elides(instruction.source.va))
                    && !packed.proves_memory(instruction.source.va)
                {
                    // An absolute address inside the image is a global: it can
                    // never alias the promoted frame or an argument object.
                    if absolute_image_access(operation, frame_pointer, evidence.image) {
                        step.require_saves = saved_register_mask(touches);
                        continue;
                    }
                    if !effects.writes_memory {
                        if image_reads.is_none()
                            && let Some(image) = evidence.image
                        {
                            let reads =
                                instructions.iter().enumerate().map(|(at, instruction)| {
                                    if stack.accesses[at].is_some()
                                        || stack.buffers.has_access(at)
                                        || discarded.contains_key(&instruction.source.va)
                                        || calls.pointer_load(instruction.source.va).is_some()
                                    {
                                        return None;
                                    }
                                    let effects = liveness::effects(&instruction.operation);
                                    if effects.writes_memory || !effects.reads_memory {
                                        return None;
                                    }
                                    let (address, width) =
                                        memory_operand(&instruction.operation, frame_pointer)?;
                                    if address.base.into_iter().chain(address.index).any(
                                        |register| {
                                            ssa.register(at, register) == Some(Definition::Entry)
                                        },
                                    ) {
                                        return None;
                                    }
                                    Some((at, address, width))
                                });
                            image_reads =
                                Some(image.prove_reads(layout.function, reads, cancel)?);
                        }
                        if image_reads
                            .as_ref()
                            .is_some_and(|reads| reads.contains(&at))
                        {
                            step.require_saves = saved_register_mask(touches);
                            continue;
                        }
                    }
                    let isolated = private_argument_frame && !has_home_saves && !has_incoming_slots;
                    if isolated && evidence.cleanup {
                        if cleanup_accesses.is_none() {
                            cleanup_accesses = Some(cleanup_accesses::prove(
                                layout,
                                ssa,
                                live,
                                &operations,
                                (
                                    |at| stack.writes_private_local(at),
                                    |at| {
                                        has_vector_saves && packed.saves_or_restores(layout.va(at))
                                    },
                                    |at| {
                                        calls.get(layout.va(at)).is_some_and(|call| {
                                            call.preserves_cleanup_frame()
                                                && call.returns_with_abi_frame(layout, states, at)
                                        })
                                    },
                                ),
                                cancel,
                            )?);
                        }
                        if let Some(access) = cleanup_accesses
                            .as_ref()
                            .and_then(|accesses| accesses[at].as_ref())
                        {
                            if let Some(instruction) = access.step {
                                stack.cleanup_steps.insert(layout.va(at), instruction);
                            }
                            step.require_saves = saved_register_mask(touches);
                            continue;
                        }
                    }
                    if isolated
                        && effects.reads_memory
                        && !effects.writes_memory
                        && entry_prefix_read(layout, ssa, at)
                    {
                        if blocked_prefix_reads.is_none() {
                            blocked_prefix_reads = Some(prefix_read_barriers(
                                layout,
                                &operations,
                                |_| false,
                                |at| has_vector_saves && packed.saves_or_restores(layout.va(at)),
                                cancel,
                            )?);
                        }
                        if blocked_prefix_reads
                            .as_ref()
                            .is_some_and(|blocked| !blocked[at])
                        {
                            step.require_saves = saved_register_mask(touches);
                            continue;
                        }
                    }
                    // A1 reserves home save slots for this activation. The
                    // guarded path has no frame address escape and only
                    // permits calls with separately proved confined effects.
                    // Incoming stack arguments are outside the reserved home area.
                    if (has_home_saves
                        && !guarded_arguments
                        && !buffered_argument_reads
                        && !opaque_pointer_access(operation, frame_pointer, layout, ssa, at))
                        || writes_incoming
                        || has_incoming_slots && effects.writes_memory
                    {
                        return Ok(Err(instruction_refusal()));
                    }
                    if argument_fields.is_none() {
                        // A2 excludes this frame from entry pointees. This frame
                        // has no materialized address. A call that writes into
                        // an entry object can replace that object's pointers,
                        // including an entry object backed by image data.
                        let include_indirect_reads = guarded_arguments
                            && !writes_through_calls
                            && !writes_image_through_calls
                            && instructions.iter().enumerate().all(|(at, instruction)| {
                                calls.get(instruction.source.va).is_some()
                                    || stack.accesses[at].is_some()
                                    || stack.buffers.has_access(at)
                                    || discarded.contains_key(&instruction.source.va)
                                    || !liveness::effects(&instruction.operation).writes_memory
                            });
                        argument_fields = Some(if buffered_argument_reads {
                            let mut fields = BTreeMap::new();
                            let private_write = |source: Source| {
                                let at = layout.index(source.va)?;
                                if instructions[at].source != source {
                                    return None;
                                }
                                stack.buffers.private_write_bounds(at)
                            };
                            for field in c_buffer_argument_reads(
                                layout,
                                evidence.indexed,
                                &|index| constant_argument_index(layout, ssa, index),
                                &private_write,
                                &|va| calls.get(va).is_some(),
                                Some(evidence.proved_calls),
                                cancel,
                            )? {
                                cancel.check()?;
                                if fields.insert(field.source.va, field).is_some() {
                                    return Ok(Err(refusal(Some(field.source.va))));
                                }
                            }
                            fields
                        } else {
                            let mut fields = collect_argument_fields(
                                argument_flow,
                                ssa,
                                calls,
                                guarded_arguments,
                                include_indirect_reads,
                                states,
                                evidence.proved_calls,
                                cancel,
                            )?;
                            let capture_pointees = guarded_arguments
                                && !writes_through_calls
                                && !writes_image_through_calls
                                && instructions.iter().zip(&operations).all(
                                    |(instruction, frame)| {
                                        (has_vector_saves
                                            && packed.saves_or_restores(instruction.source.va))
                                            || confines_captured_pointees(
                                                &instruction.operation,
                                                *frame,
                                            )
                                    },
                                )
                                && calls.sites().all(|(va, call)| {
                                    !call.imported()
                                        && layout.index(va).is_some_and(|at| {
                                            matches!(
                                                instructions[at].operation,
                                                Operation::Call {
                                                    target: Target::Direct { .. },
                                                    ..
                                                }
                                            )
                                        })
                                });
                            if (include_indirect_reads || capture_pointees)
                                && calls.sites().any(|(_, call)| call.byte_result.is_some())
                                && let Some(image) = evidence.image
                                && image.has_read_only_code(cancel)?
                            {
                                let access =
                                    (include_indirect_reads, capture_pointees.then_some(&fields));
                                for field in stack.returned_cursor_accesses(
                                    layout, calls, states, access, cancel,
                                )? {
                                    fields.entry(field.source.va).or_insert(field);
                                }
                            }
                            fields
                        });
                    }
                    if let Some(field) = argument_fields
                        .as_ref()
                        .and_then(|fields| fields.get(&instruction.source.va))
                    {
                        let reads = matches!(field.kind, AccessKind::Read | AccessKind::ReadWrite);
                        let writes =
                            matches!(field.kind, AccessKind::Write | AccessKind::ReadWrite);
                        if reads != effects.reads_memory
                            || writes != effects.writes_memory
                            || memory_operand(operation, frame_pointer)
                                != Some((field.address, field.width))
                        {
                            return Ok(Err(instruction_refusal()));
                        }
                    } else if guarded_arguments && effects.writes_memory
                        || !opaque_pointer_access(operation, frame_pointer, layout, ssa, at)
                    {
                        if guarded_arguments
                            && calls.is_empty()
                            && effects.reads_memory
                            && !effects.writes_memory
                            && let Some(operand) = memory_operand(operation, frame_pointer)
                            && let Some(fields) = argument_fields.as_ref()
                        {
                            if blocked_prefix_reads.is_none() {
                                blocked_prefix_reads = Some(prefix_read_barriers(
                                    layout,
                                    &operations,
                                    |_| false,
                                    |at| {
                                        has_vector_saves && packed.saves_or_restores(layout.va(at))
                                    },
                                    cancel,
                                )?);
                            }
                            if captured_reads::root(
                                layout,
                                ssa,
                                at,
                                operand,
                                |source, address| {
                                    fields.get(&source.va).is_some_and(|field| {
                                        field.source == source
                                            && field.address == address
                                            && field.width == Width::W64
                                            && field.kind == AccessKind::Read
                                    })
                                },
                                blocked_prefix_reads.as_ref().unwrap(),
                            )
                            .is_some()
                            {
                                step.require_saves = saved_register_mask(touches);
                                continue;
                            }
                        }
                        // Guarded argument bounds can depend on private
                        // spills. An opaque store has no disjointness proof.
                        if !guarded_arguments || effects.writes_memory {
                            return Ok(Err(instruction_refusal()));
                        }
                        if spill_accesses.is_none() {
                            spill_accesses =
                                Some(Accesses::new(layout, ssa, states, evidence.slots, cancel)?);
                        }
                        let accesses = spill_accesses.as_ref().unwrap();
                        let checked_write = |write: usize| {
                            let instruction = &instructions[write];
                            stack.writes_private_local(write)
                                || discarded.get(&instruction.source.va).is_some_and(
                                    |&(offset, width)| {
                                        matches_stack_operand(
                                            &instruction.operation,
                                            frame_pointer,
                                            states[write],
                                            offset,
                                            width,
                                        )
                                    },
                                )
                        };
                        let reaching_store = |load, offset| {
                            accesses.unique_private_store(
                                load,
                                offset,
                                Width::W64,
                                evidence.calls,
                                &checked_write,
                                cancel,
                            )
                        };
                        if !stack.spilled_call_pointer_access(
                            layout,
                            ssa,
                            calls,
                            at,
                            reaching_store,
                        )? {
                            return Ok(Err(instruction_refusal()));
                        }
                    }
                }
                step.require_saves = saved_register_mask(touches);
            }
        }
        if let Err(refusal) =
            stack.initialized(layout, states, &steps, (&save_offsets, abi_slots), cancel)?
        {
            return Ok(Err(refusal));
        }
        if !stack.buffers.initialized(
            layout,
            ssa,
            (states, &operations),
            calls,
            &stack.arguments,
            cancel,
        )? {
            return Ok(Err(refusal(None)));
        }
        let outgoing = steps
            .iter()
            .fold(0, |mask, step| mask | step.require_locals);
        let addressed = stack
            .copy_locals
            .values()
            .fold(0, |mask, index| mask | (1_u128 << index));
        // A joined read observes the backing stores even when a constituent
        // also happens to be an outgoing stack argument.
        stack.fold_outgoing_constants(
            layout,
            ssa,
            outgoing & !(addressed | joined_locals),
            cancel,
        )?;
        Ok(Ok(stack))
    }

    // An outgoing slot with a single constant store and no independent read
    // can be folded into the calls. The initialization proof accounts for
    // every path to those calls, including clobbers by earlier calls.
    fn fold_outgoing_constants(
        &mut self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        outgoing: u128,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        if outgoing == 0 {
            return Ok(());
        }
        let mut candidates = vec![None; self.locals.len()];
        let mut seen = 0;
        for (at, access) in self.accesses.iter().enumerate() {
            cancel.check()?;
            let Some(Access::Local { index, kind, .. }) = *access else {
                continue;
            };
            let bit = 1_u128 << index;
            if outgoing & bit == 0 || self.locals[index].parameter {
                continue;
            }
            let instruction = &layout.function.instructions[at];
            let value = match instruction.operation {
                Operation::Move {
                    source,
                    extend: Extend::None,
                    ..
                } if seen & bit == 0 && kind == AccessKind::Write => match source {
                    Value::Immediate { bits, .. } => Some((bits, None)),
                    Value::Read {
                        location: Location::Register { register },
                    } => proven_constant(layout, ssa, at, register)
                        .map(|(bits, source)| (bits, Some(source.va))),
                    Value::Read { .. } => None,
                },
                _ => None,
            };
            candidates[index] = value.map(|(bits, register_definition)| OutgoingConstant {
                bits: bits & self.locals[index].width.mask(),
                store: instruction.source.va,
                register_definition,
            });
            seen |= bit;
        }
        for (local, candidate) in self.locals.iter_mut().zip(candidates) {
            if let Some(constant) = candidate {
                self.structural.insert(constant.store);
                local.outgoing_constant = Some(constant);
            }
        }
        Ok(())
    }

    fn initialized(
        &self,
        layout: &Layout<'_>,
        states: &[StackState],
        steps: &[Step],
        (save_offsets, abi_slots): (&[Option<i64>; 16], &[Option<i64>; 16]),
        cancel: Cancellation<'_>,
    ) -> Result<Result<(), CRefusal>, Cancelled> {
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(Err(refusal(None)));
        };
        let mut incoming = vec![None; self.accesses.len()];
        let initialized = self
            .locals
            .iter()
            .enumerate()
            .fold(0, |mask, (index, local)| {
                if local.parameter {
                    mask | (1_u128 << index)
                } else {
                    mask
                }
            });
        incoming[entry] = Some(Incoming {
            initialized,
            saved: 0,
        });
        let mut pending = VecDeque::from([entry]);
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            let mut outgoing = incoming[at].expect("queued reachable instruction");
            let step = &steps[at];
            let required = u32::from(step.require_saves) | step.restore;
            if outgoing.saved & required != required
                || outgoing.saved & (step.save | step.clobbered_saves) != 0
                || step.unconfined_pointer_call && outgoing.saved != 0
                || step.return_site && outgoing.saved != 0
            {
                return Ok(Err(refusal(Some(layout.va(at)))));
            }
            let rsp = states[at].rsp.expect("proved stack position");
            let mut active = outgoing.saved;
            while active != 0 {
                let register = active.trailing_zeros() as usize;
                active &= active - 1;
                let offset = if register < 16 {
                    save_offsets[register]
                } else {
                    abi_slots[register - 16]
                };
                if offset.is_none_or(|offset| rsp > offset) {
                    return Ok(Err(refusal(Some(layout.va(at)))));
                }
            }
            outgoing.saved = (outgoing.saved | step.save) & !step.restore;
            outgoing.initialized &= !step.clear_locals;
            outgoing.initialized |= step.initialize_locals;
            if let Some(Access::Local {
                index,
                kind: AccessKind::Write | AccessKind::ReadWrite,
                width,
            }) = self.accesses[at]
                && width == self.locals[index].width
            {
                outgoing.initialized |= 1_u128 << index;
            }
            for &next in layout.successors(at) {
                let mut merged = outgoing;
                if let Some(previous) = incoming[next] {
                    if previous.saved != outgoing.saved {
                        return Ok(Err(refusal(Some(layout.va(next)))));
                    }
                    merged.initialized &= previous.initialized;
                }
                if incoming[next] != Some(merged) {
                    incoming[next] = Some(merged);
                    pending.push_back(next);
                }
            }
        }
        for (at, access) in self.accesses.iter().enumerate() {
            cancel.check()?;
            let mut required = steps[at].require_locals;
            if let Some(Access::Joined { first, count, .. }) = *access {
                required |= joined_mask(first, count);
            }
            if required != 0
                && incoming[at].is_none_or(|flow| flow.initialized & required != required)
            {
                return Ok(Err(refusal(Some(layout.va(at)))));
            }
            if let Some(Access::Local {
                index,
                kind: AccessKind::Read | AccessKind::ReadWrite,
                ..
            }) = access
                && incoming[at].is_none_or(|flow| flow.initialized & (1_u128 << index) == 0)
            {
                return Ok(Err(refusal(Some(layout.va(at)))));
            }
        }
        Ok(Ok(()))
    }

    pub(super) fn elides(&self, va: u64) -> bool {
        self.structural.contains(&va)
    }

    pub(super) fn prove_joins(
        &mut self,
        flow: &RegisterFlow,
        layout: &Layout<'_>,
        calls: &calls::Calls,
        materializes: impl Fn(Source) -> bool,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let mut projected = RegSet::EMPTY;
        let mut required = BTreeMap::<usize, RegSet>::new();
        for phi in &flow.phis {
            cancel.check()?;
            if !self.omits_register(phi.register)
                || phi
                    .inputs
                    .iter()
                    .all(|input| input.variable == phi.variable)
            {
                continue;
            }
            if phi.register == Gpr::Rsp || self.frame_pointer == Some(phi.register) {
                return Ok(false);
            }
            let Some(at) = layout.index(phi.va) else {
                return Ok(false);
            };
            let lanes = RegSet::gpr(phi.register);
            projected = projected.union(lanes);
            let value = required.entry(at).or_default();
            *value = value.union(lanes);
        }
        if projected.is_empty() {
            return Ok(true);
        }
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(false);
        };
        // Other saved registers can feed this join's values. Their original
        // caller bits are just as unavailable as those of the joined register.
        let scratch: Vec<_> = RegSet::WIN64_RETURN
            .gprs()
            .filter(|register| saveable(*register) && self.frame_pointer != Some(*register))
            .map(RegSet::gpr)
            .collect();
        let mut incoming = vec![None; layout.function.instructions.len()];
        incoming[entry] = Some(RegSet::EMPTY);
        let mut pending = VecDeque::from([entry]);
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            let mut available = incoming[at].expect("queued instruction has reaching state");
            if required
                .get(&at)
                .is_some_and(|value| !available.contains(*value))
            {
                return Ok(false);
            }
            let instruction = &layout.function.instructions[at];
            let va = instruction.source.va;
            let effect = liveness::effects(&instruction.operation);
            let elided = self.elides(va)
                || calls.folds_target_setup(va)
                || !materializes(instruction.source);
            for &value in &scratch {
                if elided {
                    // Restores produce the caller's original register bits.
                    // The C function has no input for that machine value.
                    if effect.defs.intersects(value) {
                        available = available.difference(value);
                    }
                } else if calls.get(va).is_none() {
                    let writes = effect.defs.intersects(value);
                    let replaces = effect.kills.contains(value);
                    // Partial writes preserve the previous bits and therefore
                    // still need a materialized value for the full C local.
                    if (effect.uses.intersects(value) || writes && !replaces)
                        && !available.contains(value)
                    {
                        return Ok(false);
                    }
                    if writes && replaces {
                        available = available.union(value);
                    }
                }
            }
            for &next in layout.successors(at) {
                let merged =
                    incoming[next].map_or(available, |known| known.intersection(available));
                if incoming[next] != Some(merged) {
                    incoming[next] = Some(merged);
                    pending.push_back(next);
                }
            }
        }
        self.omitted_registers = self.omitted_registers.difference(projected);
        Ok(true)
    }

    pub(super) fn omits_register(&self, register: Gpr) -> bool {
        self.omitted_registers.contains_gpr(register)
    }

    pub(super) fn local(&self, at: usize, width: Width) -> Option<(&str, Width)> {
        let Access::Local {
            index,
            width: access_width,
            ..
        } = self.accesses.get(at).copied().flatten()?
        else {
            return None;
        };
        let local = &self.locals[index];
        (access_width == width).then_some((local.name.as_str(), local.width))
    }

    fn tiled_locals(&self, start: i64, bytes: u32) -> Option<Range<usize>> {
        let end = start.checked_add(i64::from(bytes))?;
        let first = self
            .locals
            .iter()
            .position(|local| local.offset == start && !local.parameter)?;
        let mut cursor = start;
        for (index, local) in self.locals.iter().enumerate().skip(first) {
            if local.offset != cursor || local.parameter {
                return None;
            }
            cursor = cursor.checked_add(i64::from(local.width.bits() / 8))?;
            if cursor >= end {
                return (cursor == end).then_some(first..index + 1);
            }
        }
        None
    }

    pub(super) fn repeat_fields(&self, va: u64) -> Option<impl Iterator<Item = (&str, Width)>> {
        let parts = self.repeat_fields.get(&va)?.clone();
        Some(
            self.locals[parts]
                .iter()
                .map(|local| (local.name.as_str(), local.width)),
        )
    }

    pub(super) fn joined_value(&self, at: usize, width: Width) -> Option<String> {
        let Access::Joined {
            first,
            count,
            width: access_width,
        } = self.accesses.get(at).copied().flatten()?
        else {
            return None;
        };
        if width != access_width {
            return None;
        }
        let ty = unsigned_type(width);
        let mut shift = 0;
        let mut parts = Vec::with_capacity(count);
        for local in &self.locals[first..first + count] {
            let name = &local.name;
            parts.push(if shift == 0 {
                format!("({ty}){name}")
            } else {
                format!("(({ty}){name} << {shift})")
            });
            shift += local.width.bits();
        }
        Some(format!("({})", parts.join(" | ")))
    }

    fn private_read_index(&self, at: usize, width: Width) -> Option<usize> {
        match self.accesses.get(at).copied().flatten()? {
            Access::Local {
                index,
                kind: AccessKind::Read,
                width: access_width,
            } if access_width == width => Some(index),
            _ => None,
        }
    }

    pub(super) fn cleanup_step(&self, va: u64) -> Option<&'static str> {
        self.cleanup_steps.get(&va).copied()
    }

    fn writes_private_local(&self, at: usize) -> bool {
        matches!(self.accesses[at], Some(Access::Local {
            index,
            kind: AccessKind::Write | AccessKind::ReadWrite,
            ..
        }) if !self.locals[index].parameter)
    }

    fn returned_cursor_accesses(
        &self,
        layout: &Layout<'_>,
        calls: &calls::Calls,
        states: &[StackState],
        (allow_direct_reads, pointer_fields): (bool, Option<&BTreeMap<u64, ArgumentMemoryAccess>>),
        cancel: Cancellation<'_>,
    ) -> Result<Vec<ArgumentMemoryAccess>, Cancelled> {
        let write = |at: usize| {
            let Some(Access::Local {
                index,
                kind: AccessKind::Write | AccessKind::ReadWrite,
                width,
            }) = self.accesses[at]
            else {
                return None;
            };
            let local = &self.locals[index];
            (!local.parameter).then_some(local.offset..local.offset + i64::from(width.bits() / 8))
        };
        let call = |at: usize| {
            let instruction = &layout.function.instructions[at];
            if !matches!(
                instruction.operation,
                Operation::Call {
                    target: Target::Direct { .. },
                    ..
                }
            ) {
                return None;
            }
            let call = calls.get(instruction.source.va)?;
            if call.imported() {
                return None;
            }
            let home_end = return_spill_boundary(layout, calls, states, at)?;
            Some(byte_results::Call {
                home_end,
                result: call.byte_result,
            })
        };
        let pointer_load = |at: usize| {
            let instruction = &layout.function.instructions[at];
            let field = pointer_fields?.get(&instruction.source.va)?;
            let Operation::Move {
                destination: Location::Register { register },
                source:
                    Value::Read {
                        location:
                            Location::Memory {
                                address,
                                width: Width::W64,
                            },
                    },
                extend: Extend::None,
            } = instruction.operation
            else {
                return None;
            };
            (register.part == RegisterPart::Full64
                && field.source == instruction.source
                && field.kind == AccessKind::Read
                && field.width == Width::W64
                && field.address == address)
                .then_some(address)
        };
        let evidence = byte_results::Evidence {
            stack: states,
            private_write: &write,
            byte_read: &|_| None,
            pointer_load: &|at| pointer_load(at).is_some(),
            call: &call,
        };
        let Some(facts) = byte_results::Facts::collect(layout, evidence, cancel)? else {
            return Ok(Vec::new());
        };
        let mut captured_fields = BTreeSet::new();
        if pointer_fields.is_some() {
            for at in 0..layout.function.instructions.len() {
                cancel.check()?;
                if let Some(field) =
                    pointer_load(at).and_then(|address| facts.entry_field(at, address))
                {
                    captured_fields.insert(field);
                }
            }
        }
        let mut fields = Vec::new();
        for (at, instruction) in layout.function.instructions.iter().enumerate() {
            cancel.check()?;
            let effects = liveness::effects(&instruction.operation);
            let Some((address, width)) = memory_operand(&instruction.operation, None) else {
                continue;
            };
            if width == Width::W64
                && !effects.reads_memory
                && effects.writes_memory
                && byte_results::plain_store(&instruction.operation, width) == Some(address)
                && let Some(field @ (_, offset)) = facts.entry_field(at, address)
                && captured_fields.contains(&field)
            {
                fields.push(
                    crate::ir::frame::FieldAccess {
                        source: instruction.source,
                        address,
                        width,
                        offset,
                        kind: AccessKind::Write,
                    }
                    .into(),
                );
                continue;
            }
            if width != Width::W8 {
                continue;
            }
            let read_only = effects.reads_memory && !effects.writes_memory;
            let (kind, argument) = match facts.cursor(at, address) {
                Some(byte_results::Root::Argument(argument)) if allow_direct_reads && read_only => {
                    (AccessKind::Read, Some(argument))
                }
                Some(byte_results::Root::Loaded(_)) if read_only => (AccessKind::Read, None),
                Some(byte_results::Root::Loaded(_))
                    if effects.writes_memory
                        && !effects.reads_memory
                        && byte_results::plain_store(&instruction.operation, width)
                            == Some(address) =>
                {
                    (AccessKind::Write, None)
                }
                _ => continue,
            };
            fields.push(ArgumentMemoryAccess::cursor(
                instruction.source,
                address,
                Width::W8,
                kind,
                argument,
            ));
        }
        Ok(fields)
    }

    /// Follow full-width register copies and exact private spills back to a
    /// modeled local return. The caller has already ruled out frame escape.
    fn spilled_call_pointer_access(
        &self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        calls: &calls::Calls,
        mut at: usize,
        reaching_store: impl Fn(usize, i64) -> Result<Option<usize>, Cancelled>,
    ) -> Result<bool, Cancelled> {
        let Some((address, _)) = memory_operand(&layout.function.instructions[at].operation, None)
        else {
            return Ok(false);
        };
        let Some(mut register) = address.base else {
            return Ok(false);
        };
        if address.width != AddressWidth::W64 || address.index.is_some() {
            return Ok(false);
        }
        let mut crossed_spill = false;
        for _ in 0..8 {
            let Some(Definition::Write(definition)) = ssa.register(at, register) else {
                return Ok(false);
            };
            let instruction = &layout.function.instructions[definition];
            if matches!(instruction.operation, Operation::Call { .. }) {
                let va = instruction.source.va;
                return Ok(crossed_spill
                    && register == Gpr::Rax
                    && calls.get(va).is_some_and(|call| {
                        !call.tail && !call.imported() && call.result == Some(RegisterPart::Full64)
                    })
                    && self.arguments.scalar_copy(va).is_none()
                    && !self.arguments.objects().any(|(call, _)| call == va));
            }
            let Operation::Move {
                destination:
                    Location::Register {
                        register: destination,
                    },
                source: Value::Read { location },
                extend: Extend::None,
            } = instruction.operation
            else {
                return Ok(false);
            };
            if destination.parent != register || destination.part != RegisterPart::Full64 {
                return Ok(false);
            }
            let (origin, source) = match location {
                Location::Register { register } => (definition, register),
                Location::Memory {
                    width: Width::W64, ..
                } => {
                    let Some(index) = self.private_read_index(definition, Width::W64) else {
                        return Ok(false);
                    };
                    let local = &self.locals[index];
                    if local.parameter || local.width != Width::W64 {
                        return Ok(false);
                    }
                    let Some(store) = reaching_store(definition, local.offset)? else {
                        return Ok(false);
                    };
                    if !matches!(self.accesses[store], Some(Access::Local {
                        index: stored,
                        kind: AccessKind::Write,
                        width: Width::W64,
                    }) if stored == index)
                    {
                        return Ok(false);
                    }
                    let Operation::Move {
                        destination:
                            Location::Memory {
                                width: Width::W64, ..
                            },
                        source:
                            Value::Read {
                                location: Location::Register { register },
                            },
                        extend: Extend::None,
                    } = layout.function.instructions[store].operation
                    else {
                        return Ok(false);
                    };
                    crossed_spill = true;
                    (store, register)
                }
                _ => return Ok(false),
            };
            if source.part != RegisterPart::Full64 {
                return Ok(false);
            }
            at = origin;
            register = source.parent;
        }
        Ok(false)
    }

    pub(super) fn private_read(&self, at: usize, width: Width) -> Option<&str> {
        let local = &self.locals[self.private_read_index(at, width)?];
        (!local.parameter && local.width == width).then_some(local.name.as_str())
    }

    /// The stack proof must promote both reads to the same initialized local.
    pub(super) fn same_private_read(
        &self,
        first: usize,
        second: usize,
        width: Width,
    ) -> Option<&str> {
        if self.private_read_index(first, width)? != self.private_read_index(second, width)? {
            return None;
        }
        self.private_read(first, width)
    }

    fn outgoing_index(&self, offset: i64, width: Width, tail: bool) -> Option<usize> {
        self.locals.iter().position(|local| {
            local.parameter == tail && local.offset == offset && local.width.bits() >= width.bits()
        })
    }

    pub(super) fn outgoing(
        &self,
        offset: i64,
        width: Width,
        tail: bool,
    ) -> Option<(String, [Option<u64>; 2])> {
        let local = &self.locals[self.outgoing_index(offset, width, tail)?];
        Some(match local.outgoing_constant {
            Some(constant) => (
                format!(
                    "({}){:#x}ULL",
                    unsigned_type(width),
                    constant.bits & width.mask()
                ),
                [Some(constant.store), constant.register_definition],
            ),
            None if local.width == width => (local.name.clone(), [None; 2]),
            None => (
                format!("({}){}", unsigned_type(width), local.name),
                [None; 2],
            ),
        })
    }

    pub(super) fn declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.locals
            .iter()
            .filter(|local| !local.parameter && local.outgoing_constant.is_none())
            .map(|local| format!("{} {};", unsigned_type(local.width), local.name))
            .chain(self.buffers.regions.iter().map(|span| {
                format!(
                    "uint8_t {}[{}];",
                    buffer_name(span.start),
                    span.end - span.start
                )
            }))
    }

    pub(super) fn buffer_address(
        &self,
        at: usize,
        address: Address,
    ) -> Option<buffers::BufferAddress> {
        self.buffers.address(at, address)
    }

    pub(super) fn zero_store(&self, at: usize) -> Option<(i64, i64)> {
        self.buffers.zero_store(at)
    }

    pub(super) fn fill_store(&self, at: usize) -> Option<(i64, i64, u32, u8)> {
        self.buffers.fill_store(at)
    }

    pub(super) fn is_private_fill(&self, va: u64) -> bool {
        self.arguments.fill(va).is_some()
    }

    pub(super) fn pointer_argument(&self, call: u64, position: usize) -> Option<(String, &[u64])> {
        let object = self.arguments.at(call, position)?;
        let region =
            self.buffers.regions.iter().find(|region| {
                region.start <= object.span.start && object.span.end <= region.end
            })?;
        let buffer = buffer_name(region.start);
        let offset = object.span.start - region.start;
        Some((format!("(void *)&{buffer}[{offset}]"), &object.definitions))
    }

    pub(super) fn scalar_copy_argument(
        &self,
        call: u64,
        position: usize,
    ) -> Option<(String, &[u64])> {
        let copy = self.arguments.scalar_copy(call)?;
        if copy.position != position {
            return None;
        }
        let local = &self.locals[*self.copy_locals.get(&call)?];
        Some((format!("(uint64_t)&{}", local.name), &copy.definitions))
    }
}

fn dead_address_slot(slot: &StackSlot, layout: &Layout<'_>, live: &Liveness) -> bool {
    slot.width.is_none()
        && slot.accesses.iter().all(|access| {
            access.kind == AccessKind::Address
                && layout.index(access.source.va).is_some_and(|at| {
                    let operation = &layout.function.instructions[at].operation;
                    matches!(operation, Operation::Address { destination, .. } if destination.parent != Gpr::Rsp)
                        && !live.live_out(at).intersects(liveness::effects(operation).defs)
                })
        })
}

// Split only read-only views of multiple disjoint storage slots. The
// ordinary overlap check still applies to every slot that supplies bytes.
fn separate_joined_reads<'a>(
    slots: &mut Vec<&'a StackSlot>,
    cancel: Cancellation<'_>,
) -> Result<Vec<(&'a StackSlot, Width, usize)>, Cancelled> {
    let mut writes = BTreeMap::new();
    for &slot in slots.iter() {
        cancel.check()?;
        if slot.region == StackRegion::Local
            && let Some(width) = slot.width
            && slot
                .accesses
                .iter()
                .any(|access| matches!(access.kind, AccessKind::Write | AccessKind::ReadWrite))
        {
            writes.insert(slot.entry_offset, i64::from(width.bits() / 8));
        }
    }
    let mut joined = Vec::new();
    slots.retain(|slot| {
        let Some(width) = slot.width else { return true };
        let Some(end) = slot.entry_offset.checked_add(i64::from(width.bits() / 8)) else {
            return true;
        };
        if slot.region != StackRegion::Local
            || end > 0
            || !slot
                .accesses
                .iter()
                .all(|access| access.kind == AccessKind::Read)
        {
            return true;
        }
        let mut cursor = slot.entry_offset;
        let mut count = 0;
        while cursor < end {
            let Some(next) = writes
                .get(&cursor)
                .and_then(|bytes| cursor.checked_add(*bytes))
            else {
                return true;
            };
            cursor = next;
            count += 1;
        }
        if cursor == end && count > 1 {
            joined.push((*slot, width, count));
            false
        } else {
            true
        }
    });
    Ok(joined)
}

fn joined_mask(first: usize, count: usize) -> u128 {
    ((1_u128 << count) - 1) << first
}

fn discard_unobserved_stores(
    slots: &mut Vec<&StackSlot>,
    layout: &Layout<'_>,
    calls: &calls::Calls,
    arguments: &arguments::PrivateArguments,
    repeats: &repeat::Repeats,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, (i64, Width)>, Cancelled> {
    let mut read_bytes = [false; MAX_FIXED_STACK_BYTES as usize];
    let mut record_read = |offset: i64, bytes: u32| {
        let start = offset.max(-MAX_FIXED_STACK_BYTES);
        let end = offset.saturating_add(i64::from(bytes)).min(0);
        if start < end {
            let first = (start + MAX_FIXED_STACK_BYTES) as usize;
            let last = (end + MAX_FIXED_STACK_BYTES) as usize;
            read_bytes[first..last].fill(true);
        }
    };
    for slot in slots.iter() {
        cancel.check()?;
        if let Some(width) = slot.width
            && slot
                .accesses
                .iter()
                .any(|access| access.kind != AccessKind::Write)
        {
            record_read(slot.entry_offset, width.bits() / 8);
        }
    }
    for source in arguments.copy_sources() {
        record_read(source.offset, source.width.bits() / 8);
    }
    for copy in repeats.copies.values() {
        record_read(copy.start, copy.bytes);
    }
    for instruction in &layout.function.instructions {
        cancel.check()?;
        if let Some(call) = calls.get(instruction.source.va) {
            for argument in &call.arguments {
                if let calls::Argument::Stack { offset, width } = *argument {
                    record_read(offset, width.bits() / 8);
                }
            }
        }
    }
    let mut discarded = BTreeMap::new();
    slots.retain(|slot| {
        let Some(width) = slot.width else { return true };
        let offset = slot.entry_offset;
        let end = offset.saturating_add(i64::from(width.bits() / 8));
        if slot.region != StackRegion::Local
            || offset < -MAX_FIXED_STACK_BYTES
            || end > 0
            || read_bytes
                [(offset + MAX_FIXED_STACK_BYTES) as usize..(end + MAX_FIXED_STACK_BYTES) as usize]
                .iter()
                .any(|&read| read)
            || !slot.accesses.iter().all(|access| {
                access.kind == AccessKind::Write
                    && layout.index(access.source.va).is_some_and(|at| {
                        matches!(
                            layout.function.instructions[at].operation,
                            Operation::Move {
                                destination: Location::Memory { .. },
                                source: Value::Immediate { .. }
                                    | Value::Read {
                                        location: Location::Register { .. },
                                    },
                                ..
                            }
                        )
                    })
            })
        {
            return true;
        }
        for access in &slot.accesses {
            discarded.insert(access.source.va, (slot.entry_offset, width));
        }
        false
    });
    Ok(discarded)
}

fn matches_stack_operand(
    operation: &Operation,
    frame_pointer: Option<Gpr>,
    state: StackState,
    offset: i64,
    width: Width,
) -> bool {
    let Some((address, operand_width)) = memory_operand(operation, frame_pointer) else {
        return false;
    };
    operand_width == width && stack_offset(address, frame_pointer, state) == Some(offset)
}

pub(super) fn stack_offset(
    address: Address,
    frame_pointer: Option<Gpr>,
    state: StackState,
) -> Option<i64> {
    if address.index.is_some() || address.width != AddressWidth::W64 {
        return None;
    }
    let base = match address.base {
        Some(Gpr::Rsp) => state.rsp?,
        Some(base) if Some(base) == frame_pointer => state.frame_base?,
        _ => return None,
    };
    base.checked_add(address.displacement as i64)
}

pub(super) fn private_stack_write(operation: &Operation, state: StackState) -> bool {
    if matches!(operation, Operation::Push { .. }) {
        return state.rsp.is_some();
    }
    let Some((address, width)) = memory_operand(operation, None) else {
        return false;
    };
    let Some(start) = stack_offset(address, None, state) else {
        return false;
    };
    let Some(end) = start.checked_add(i64::from(width.bits() / 8)) else {
        return false;
    };
    state.rsp.is_some_and(|rsp| start >= rsp) && (end <= 0 || register_home_span(start, end))
}

fn saved_register_move(
    operation: &Operation,
    register: Gpr,
    kind: AccessKind,
    frame_pointer: Option<Gpr>,
    state: StackState,
    offset: i64,
) -> Option<FrameOp> {
    let Operation::Move {
        destination,
        source: Value::Read { location: source },
        extend: Extend::None,
    } = *operation
    else {
        return None;
    };
    let (memory, operand, frame_op) = match kind {
        AccessKind::Write => (destination, source, FrameOp::Save(register)),
        AccessKind::Read => (source, destination, FrameOp::Restore(register)),
        _ => return None,
    };
    let (
        Location::Memory {
            address,
            width: Width::W64,
        },
        Location::Register { register: operand },
    ) = (memory, operand)
    else {
        return None;
    };
    (operand.parent == register
        && operand.part == RegisterPart::Full64
        && stack_offset(address, frame_pointer, state) == Some(offset))
    .then_some(frame_op)
}

#[allow(clippy::too_many_arguments)]
fn collect_argument_fields(
    (layout, function): (&Layout<'_>, &Function),
    ssa: &Ssa,
    calls: &calls::Calls,
    guarded_arguments: bool,
    include_indirect_reads: bool,
    states: &[StackState],
    proved_calls: &BTreeMap<u64, crate::ir::frame::ProvedCall>,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, ArgumentMemoryAccess>, Cancelled> {
    let guarded_view = (guarded_arguments && !std::ptr::eq(function, layout.function))
        .then(|| Layout::new(function, cancel))
        .transpose()?;
    let guarded_layout = guarded_arguments.then(|| guarded_view.as_ref().unwrap_or(layout));
    let resolve_index = |index| constant_argument_index(layout, ssa, index);
    let mut fields = BTreeMap::new();
    let preserves_spills = |va| {
        layout
            .index(va)
            .is_some_and(|at| return_spill_boundary(layout, calls, states, at).is_some())
    };
    let call_boundary = |va| {
        if !calls.get(va)?.preserves_argument_bounds() {
            return None;
        }
        return_spill_boundary(layout, calls, states, layout.index(va)?)
    };
    for access in c_argument_accesses(
        function,
        &resolve_index,
        guarded_layout,
        include_indirect_reads,
        guarded_arguments.then_some(&preserves_spills),
        Some(proved_calls),
        &call_boundary,
        cancel,
    )? {
        cancel.check()?;
        if access.kind != AccessKind::Address && fields.insert(access.source.va, access).is_some() {
            return Ok(BTreeMap::new());
        }
    }
    if guarded_arguments {
        let mapped = mapped_byte_copy_accesses(
            layout,
            ssa,
            |address| calls.get(address).is_some_and(calls::Call::maps_byte),
            |register, definition| super::fill::clamped_count(layout, ssa, register, definition),
            cancel,
        )?;
        for access in byte_copy_accesses(layout, ssa, cancel)?
            .into_iter()
            .chain(mapped)
        {
            let field = fields.entry(access.source.va).or_insert(access);
            if field.address != access.address
                || field.width != access.width
                || field.kind != access.kind
            {
                return Ok(BTreeMap::new());
            }
        }
    }
    if guarded_arguments && calls.is_empty() {
        for access in sentinel_length_accesses(layout, states) {
            if fields
                .insert(access.source.va, access.into())
                .is_some_and(|previous| !previous.agrees_with_field(access))
            {
                return Ok(BTreeMap::new());
            }
        }
    }
    Ok(fields)
}

fn calls_confined_to_buffers(
    layout: &Layout<'_>,
    ssa: &Ssa,
    calls: &calls::Calls,
    states: &[StackState],
    arguments: &arguments::PrivateArguments,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut cursors = Vec::new();
    for (va, call) in calls.sites() {
        cancel.check()?;
        let Some(at) = layout.index(va) else {
            return Ok(false);
        };
        if call.imported()
            || call.writes_image
            || return_spill_boundary(layout, calls, states, at).is_none()
        {
            return Ok(false);
        }
        if arguments.fill(va).is_some() {
            continue;
        }
        if call.pointer_memory.is_some_and(|memory| memory.writes) {
            return Ok(false);
        }
        for &argument in &call.arguments {
            if let calls::Argument::Pointer { register, .. } = argument {
                cursors.push((at, register.parent));
            }
        }
    }
    // Establish each direct input root without relying on surviving spills
    // across a fill. The subsequent memory walk can use the exact write span.
    Ok(closed_call_cursor_roots(
        layout.function,
        ssa,
        &cursors,
        &BTreeMap::new(),
        &|va| calls.get(va).is_some() && arguments.fill(va).is_none(),
        cancel,
    )?
    .is_some())
}

fn calls_confined_to_entry_objects(
    (layout, function): (&Layout<'_>, &Function),
    ssa: &Ssa,
    calls: &calls::Calls,
    states: &[StackState],
    image: Option<super::image::Image<'_>>,
    arguments: &arguments::PrivateArguments,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut accesses = Vec::new();
    let mut cursors = Vec::new();
    let mut lengths = BTreeMap::new();
    let preserves_arguments = |va| {
        layout
            .index(va)
            .is_some_and(|at| return_spill_boundary(layout, calls, states, at).is_some())
    };
    for (va, call) in calls.sites() {
        cancel.check()?;
        let Some(at) = layout.index(va) else {
            return Ok(false);
        };
        let confined_tail = call.tail
            && !call.imported()
            && states[at].rsp == Some(0)
            && matches!(
                layout.function.instructions[at].operation,
                Operation::Jump {
                    target: Target::Direct { .. }
                }
            );
        if !confined_tail && !preserves_arguments(va) {
            return Ok(false);
        }
        if let Some(input) = call.byte_length_register {
            lengths.insert(va, input);
        }
        if call.pointer_memory.is_some_and(|memory| memory.writes) {
            for (position, &argument) in call.arguments.iter().enumerate() {
                if arguments
                    .at(va, position)
                    .is_some_and(|object| object.tagged)
                {
                    continue;
                }
                if let calls::Argument::Pointer {
                    register,
                    minimum_size,
                    nul_terminated_unit,
                    ..
                } = argument
                {
                    if nul_terminated_unit.is_some() {
                        return Ok(false);
                    }
                    if minimum_size == 0 {
                        cursors.push((at, register.parent));
                    } else {
                        accesses.push((at, register.parent, minimum_size));
                    }
                }
            }
        }
    }
    if !cursors.is_empty() && !lengths.is_empty() {
        let stable = match image {
            Some(image) => image.has_read_only_code(cancel)?,
            None => false,
        };
        if !stable {
            lengths.clear();
        }
    }
    if closed_call_cursor_roots(
        function,
        ssa,
        &cursors,
        &lengths,
        &preserves_arguments,
        cancel,
    )?
    .is_none()
    {
        return Ok(false);
    }
    Ok(closed_call_pointer_sizes(
        function,
        &accesses,
        &|index| constant_argument_index(layout, ssa, index),
        &preserves_arguments,
        cancel,
    )?
    .is_some())
}

/// The RSP a proved call restores: a direct, non-imported local call, or an
/// import with a frame-preserving contract. Such a call may still write
/// through pointers or into the image, so the frame flow does not treat it
/// as read-only (see `closed_call_argument_accesses`).
///
/// This differs on purpose from the frame rerun's predicate
/// (`ir/calls/graph.rs proved_read_only_calls`, Codex #867): a `Calls` entry
/// here holds only proved calls and may carry a proved site-specific leaf
/// contract, which the preliminary frame rerun conservatively omits because
/// it cannot prove those specializations there.
fn return_spill_boundary(
    layout: &Layout<'_>,
    calls: &calls::Calls,
    states: &[StackState],
    at: usize,
) -> Option<i64> {
    let instruction = &layout.function.instructions[at];
    let Operation::Call { target, .. } = instruction.operation else {
        return None;
    };
    let call = calls.get(instruction.source.va)?;
    if call.frame_preserving_import() || !call.imported() && matches!(target, Target::Direct { .. })
    {
        call.spill_boundary(layout, states, at)
    } else {
        None
    }
}

fn implicit_return_slot(slot: &StackSlot, layout: &Layout<'_>, calls: &calls::Calls) -> bool {
    slot.region == StackRegion::ReturnAddress
        && slot.entry_offset == 0
        && slot.width == Some(Width::W64)
        && slot.accesses.iter().all(|access| {
            access.kind == AccessKind::Read
                && layout.index(access.source.va).is_some_and(|at| {
                    matches!(
                        layout.function.instructions[at].operation,
                        Operation::Return { stack_adjust: 0 }
                    ) || calls.get(access.source.va).is_some_and(|call| call.tail)
                })
        })
}

fn frame_anchor(slot: &StackSlot, layout: &Layout<'_>, operations: &[Option<FrameOp>]) -> bool {
    slot.width.is_none()
        && slot.accesses.iter().all(|access| {
            access.kind == AccessKind::Address
                && layout.index(access.source.va).is_some_and(|at| {
                    matches!(
                        operations[at],
                        Some(FrameOp::SetBase(_) | FrameOp::ResetSp(_))
                    )
                })
        })
}

pub(super) fn probed_adjustment(
    instruction: &Instruction,
    probe: Option<&StackProbe>,
) -> Option<FrameOp> {
    let probe = probe?;
    let delta = immediate_rsp_adjustment(&instruction.operation)?;
    let allocation = i64::from(probe.size);
    (delta == allocation || (instruction.source == probe.adjustment && delta == -allocation))
        .then_some(FrameOp::Adjust(delta))
}

pub(super) fn operation(operation: &Operation, frame_register: Gpr) -> Option<FrameOp> {
    if let Some(delta) = fixed_rsp_adjustment(operation) {
        return Some(FrameOp::Adjust(delta));
    }
    match *operation {
        Operation::Push { source }
            if source.part == RegisterPart::Full64 && saveable(source.parent) =>
        {
            Some(FrameOp::Save(source.parent))
        }
        Operation::Pop { destination }
            if destination.part == RegisterPart::Full64 && saveable(destination.parent) =>
        {
            Some(FrameOp::Restore(destination.parent))
        }
        Operation::Move {
            destination: Location::Register { register },
            source:
                Value::Read {
                    location: Location::Register { register: base },
                },
            extend: Extend::None,
        } if register.part == RegisterPart::Full64 && base.part == RegisterPart::Full64 => {
            frame_base(register.parent, base.parent, 0, frame_register)
        }
        Operation::Address {
            destination,
            address,
        } if destination.part == RegisterPart::Full64
            && address.width == AddressWidth::W64
            && address.index.is_none() =>
        {
            frame_base(
                destination.parent,
                address.base?,
                address.displacement as i64,
                frame_register,
            )
        }
        _ => None,
    }
}

fn frame_base(destination: Gpr, base: Gpr, displacement: i64, frame: Gpr) -> Option<FrameOp> {
    match (destination, base) {
        (destination, Gpr::Rsp) if destination == frame => Some(FrameOp::SetBase(displacement)),
        (Gpr::Rsp, base) if base == frame => Some(FrameOp::ResetSp(displacement)),
        _ => None,
    }
}

fn saveable(register: Gpr) -> bool {
    matches!(
        register,
        Gpr::Rbx | Gpr::Rbp | Gpr::Rsi | Gpr::Rdi | Gpr::R12 | Gpr::R13 | Gpr::R14 | Gpr::R15
    )
}

fn register_bit(register: Gpr) -> u16 {
    1 << (register as u32)
}

fn saved_register_mask(registers: RegSet) -> u16 {
    registers
        .gprs()
        .filter(|&register| saveable(register))
        .fold(0, |mask, register| mask | register_bit(register))
}

/// Absolute (base- and index-free) W64 accesses inside the mapped image are
/// globals. Their fixed addresses cannot alias stack slots or argument
/// objects, so they need no field proof.
fn absolute_image_access(
    operation: &Operation,
    frame_pointer: Option<Gpr>,
    image: Option<super::image::Image<'_>>,
) -> bool {
    let Some(image) = image else {
        return false;
    };
    let Some((address, width)) = memory_operand(operation, frame_pointer) else {
        return false;
    };
    if address.width != AddressWidth::W64 || address.base.is_some() || address.index.is_some() {
        return false;
    }
    let pe = image.1;
    address.displacement >= pe.image_base
        && address
            .displacement
            .checked_add(u64::from(width.bits() / 8))
            .is_some_and(|end| end <= pe.image_base.saturating_add(u64::from(pe.size_of_image)))
}

/// Keep a fixed read of a header immediately before an incoming pointer.
fn entry_prefix_read(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> bool {
    let instruction = &layout.function.instructions[at];
    let Some((address, width)) = memory_operand(&instruction.operation, None) else {
        return false;
    };
    let offset = address.displacement as i64;
    if address.width != AddressWidth::W64
        || address.index.is_some()
        || !(-MAX_FIXED_STACK_BYTES..=-i64::from(width.bits() / 8)).contains(&offset)
    {
        return false;
    }
    let Some((register, definition)) = address.base.and_then(|register| {
        full_register_origin(layout, ssa, register, ssa.register(at, register)?)
    }) else {
        return false;
    };
    definition == Definition::Entry && calls::ARGUMENT_REGISTERS.contains(&register)
}

// Mark every instruction preceded on any path by an unproved call, an
// unproved write, or a use that could expose the current frame.
fn prefix_read_barriers(
    layout: &Layout<'_>,
    frame_operations: &[Option<FrameOp>],
    proved_local_write: impl Fn(usize) -> bool,
    proved_effect: impl Fn(usize) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    captured_reads::prefix_barriers(
        layout,
        |at, operation| {
            if proved_effect(at) {
                return false;
            }
            let frame = frame_operations[at];
            let effects = liveness::effects(operation);
            effects.untracked
                || matches!(operation, Operation::Call { .. })
                || effects.writes_memory
                    && !matches!(frame, Some(FrameOp::Save(_)))
                    && !proved_local_write(at)
                || !confines_captured_pointees(operation, frame)
        },
        cancel,
    )
}

// Explicit stack-address data can make later memory accesses alias locals.
fn confines_captured_pointees(operation: &Operation, frame: Option<FrameOp>) -> bool {
    let effects = liveness::effects(operation);
    if !effects.uses.union(effects.defs).contains_gpr(Gpr::Rsp)
        || matches!(
            frame,
            Some(FrameOp::Adjust(_) | FrameOp::Save(_) | FrameOp::Restore(_))
        )
        || matches!(
            operation,
            Operation::Call { .. } | Operation::Return { stack_adjust: 0 }
        )
    {
        return true;
    }
    // The new writes rely on the frame address remaining inaccessible
    // through an argument or a pointer loaded from one.
    let operand = |location| match location {
        Location::Register { register } => register.parent != Gpr::Rsp,
        Location::Memory { address, .. } => address.index != Some(Gpr::Rsp),
    };
    let value = |source| match source {
        Value::Read { location } => operand(location),
        Value::Immediate { .. } => true,
    };
    match *operation {
        Operation::Move {
            destination,
            source,
            ..
        } => operand(destination) && value(source),
        Operation::Compare { left, right, .. } => value(left) && value(right),
        _ => false,
    }
}

fn opaque_pointer_access(
    operation: &Operation,
    frame_pointer: Option<Gpr>,
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
) -> bool {
    let Some((address, _width)) = memory_operand(operation, frame_pointer) else {
        return false;
    };
    // An absolute access carries no registers and keeps its legacy
    // admission. A based access is opaque when either register carries
    // pointer provenance: the summed address remains caller or callee
    // memory regardless of what the other register contributes, since
    // the frame address never materializes in a proved function.
    let mut registers = address.base.into_iter().chain(address.index).peekable();
    if registers.peek().is_none() {
        return true;
    }
    registers.any(|register| opaque_pointer_register(layout, ssa, at, register, frame_pointer))
}

// A register carries opaque pointer provenance when its value originates
// from a call result, a Win64 entry argument register, or memory loaded
// outside the frame. Each origin is memory owned outside this activation:
// the callee frame is fresh storage whose address never escapes a proved
// function, so no such pointer can address it. The walk follows full-width
// register copies with a bounded length so divergent control flow cannot
// loop the search.
fn opaque_pointer_register(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Gpr,
    frame_pointer: Option<Gpr>,
) -> bool {
    let mut budget = 8u32;
    opaque_pointer_walk(layout, ssa, at, register, frame_pointer, &mut budget)
}

#[allow(clippy::too_many_arguments)]
fn opaque_pointer_walk(
    layout: &Layout<'_>,
    ssa: &Ssa,
    mut at: usize,
    mut register: Gpr,
    frame_pointer: Option<Gpr>,
    budget: &mut u32,
) -> bool {
    while *budget > 0 {
        *budget -= 1;
        match ssa.register(at, register) {
            Some(Definition::Entry) => {
                return calls::ARGUMENT_REGISTERS.contains(&register);
            }
            Some(Definition::Write(definition)) => {
                match layout.function.instructions[definition].operation {
                    Operation::Call { .. } => return true,
                    Operation::Move {
                        destination: Location::Register { register: target },
                        source:
                            Value::Read {
                                location: Location::Register { register: source },
                            },
                        extend: Extend::None,
                    } if target.parent == register => {
                        at = definition;
                        register = source.parent;
                    }
                    // A load from memory that is not directly frame-based
                    // cannot yield the frame address: no frame pointer is
                    // stored outside the frame in a proved function.
                    Operation::Move {
                        destination: Location::Register { register: target },
                        source:
                            Value::Read {
                                location:
                                    Location::Memory {
                                        address: load_address,
                                        ..
                                    },
                            },
                        ..
                    } if target.parent == register => {
                        let frame_based = load_address
                            .base
                            .into_iter()
                            .chain(load_address.index)
                            .any(|base| base == Gpr::Rsp || Some(base) == frame_pointer);
                        return !frame_based;
                    }
                    // Arithmetic on a non-frame pointer stays non-frame:
                    // the frame address never materializes as a value in a
                    // proved function, so no sum or difference of outside
                    // values can produce it. Either input can carry the
                    // provenance; the accumulator is the primary candidate.
                    Operation::Update {
                        destination: Location::Register { register: target },
                        operator: Alu::Add | Alu::Subtract,
                        source,
                        ..
                    } if target.parent == register => {
                        if opaque_pointer_walk(
                            layout,
                            ssa,
                            definition,
                            register,
                            frame_pointer,
                            budget,
                        ) {
                            return true;
                        }
                        if let Value::Read {
                            location: Location::Register { register: source },
                        } = source
                        {
                            return opaque_pointer_walk(
                                layout,
                                ssa,
                                definition,
                                source.parent,
                                frame_pointer,
                                budget,
                            );
                        }
                        return false;
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    false
}

pub(super) fn memory_operand(
    operation: &Operation,
    frame_pointer: Option<Gpr>,
) -> Option<(Address, Width)> {
    let read = |value| match value {
        Value::Read { location } => Some(location),
        Value::Immediate { .. } => None,
    };
    let operands = match *operation {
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
        } => [Some(destination), read(source)],
        Operation::Compare { left, right, .. } | Operation::Multiply { left, right, .. } => {
            [read(left), read(right)]
        }
        Operation::SetCondition { destination, .. }
        | Operation::Shift { destination, .. }
        | Operation::CarryRotate { destination, .. }
        | Operation::Negate { destination } => [Some(destination), None],
        Operation::DoubleShift {
            destination,
            source,
            count,
            ..
        } => [
            Some(destination),
            (count != ShiftCount::Immediate(0)).then_some(Location::Register { register: source }),
        ],
        Operation::FlaglessShift { source, .. }
        | Operation::FlaglessRotateRight { source, .. }
        | Operation::BitScanForward { source, .. }
        | Operation::BitScanReverse { source, .. } => [Some(source), None],
        Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
            [Some(divisor), None]
        }
        _ => return None,
    };
    let mut memory = None;
    for operand in operands.into_iter().flatten() {
        match operand {
            Location::Register { register }
                if register.parent == Gpr::Rsp || Some(register.parent) == frame_pointer =>
            {
                return None;
            }
            Location::Memory { address, width } => {
                if memory.replace((address, width)).is_some() {
                    return None;
                }
            }
            Location::Register { .. } => {}
        }
    }
    memory
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::ast::{RegisterPhi, RegisterPhiInput, VarId};
    use crate::{disasm::disassemble_linear, ir::lift_function};

    #[test]
    fn prefix_reads_require_an_entry_pointer_and_no_preceding_opaque_effect() {
        const ENTRY: u64 = 0x1_4000_1000;
        const NEVER: Cancellation<'static> = Cancellation::NEVER;
        let prefix = [
            0x56, // push rsi
            0x48, 0x89, 0xce, // mov rsi, rcx
            0x85, 0xd2, // test edx, edx
            0x74, 0x05, // je read
        ];
        for (fallthrough, address, entry_pointer, blocked) in [
            ([0x90; 5], [0x48, 0x8b, 0x46, 0xf8], true, false),
            ([0x90; 5], [0x48, 0x8b, 0x46, 0xfc], false, false),
            (
                [0x89, 0xce, 0x90, 0x90, 0x90],
                [0x48, 0x8b, 0x46, 0xf8],
                false,
                false,
            ),
            (
                [0x41, 0x89, 0x00, 0x90, 0x90],
                [0x48, 0x8b, 0x46, 0xf8],
                true,
                true,
            ),
            (
                [0x48, 0x89, 0xe0, 0x90, 0x90],
                [0x48, 0x8b, 0x46, 0xf8],
                true,
                true,
            ),
            (
                [0xe8, 0x20, 0x00, 0x00, 0x00],
                [0x48, 0x8b, 0x46, 0xf8],
                true,
                true,
            ),
        ] {
            let bytes = [prefix.as_slice(), &fallthrough, &address, &[0x5e, 0xc3]].concat();
            let decoded = disassemble_linear(&bytes, ENTRY, 64);
            let function =
                lift_function(Some(0x1_4000_0000), ENTRY, &decoded, vec![], NEVER).unwrap();
            let layout = Layout::new(&function, NEVER).unwrap();
            let ssa = Ssa::build(&layout, NEVER).unwrap();
            let at = layout.index(ENTRY + 13).unwrap();
            let mut frame = vec![None; function.instructions.len()];
            frame[0] = Some(FrameOp::Save(Gpr::Rsi));
            assert_eq!(
                entry_prefix_read(&layout, &ssa, at),
                entry_pointer,
                "{fallthrough:02x?} {address:02x?}"
            );
            assert_eq!(
                prefix_read_barriers(&layout, &frame, |_| false, |_| false, NEVER).unwrap()[at],
                blocked,
                "{fallthrough:02x?} {address:02x?}"
            );
        }
    }

    #[test]
    fn saved_joins_require_computed_values_on_every_path() {
        const ENTRY: u64 = 0x1_4000_1000;
        const NEVER: Cancellation<'static> = Cancellation::NEVER;
        let prefix = [
            0x57, // push rdi
            0x31, 0xff, // xor edi,edi
            0x85, 0xd2, // test edx,edx
            0x74, 2, // je joined
            0x89, 0xcf, // mov edi,ecx
        ];
        let body = [0x89, 0xf8, 0x5f, 0xc3]; // mov eax,edi; pop rdi; ret
        let computed = [prefix.as_slice(), &body].concat();
        let mut incoming_value = computed.clone();
        incoming_value[1..3].fill(0x90);
        let resaved = [prefix.as_slice(), &[0x5f, 0x57], &body].concat();
        let flow = RegisterFlow {
            inputs: vec![],
            accesses: vec![],
            phis: vec![RegisterPhi {
                va: ENTRY + 9,
                register: Gpr::Rdi,
                variable: VarId(2),
                inputs: vec![
                    RegisterPhiInput {
                        predecessor_va: Some(ENTRY + 5),
                        variable: VarId(0),
                    },
                    RegisterPhiInput {
                        predecessor_va: Some(ENTRY + 7),
                        variable: VarId(1),
                    },
                ],
            }],
        };
        for (bytes, hidden, expected) in [
            (&computed, &[0, 11][..], true),
            (&incoming_value, &[0, 11], false),
            (&resaved, &[0, 9, 10, 13], false),
        ] {
            let decoded = disassemble_linear(bytes, ENTRY, 64);
            let function =
                lift_function(Some(0x1_4000_0000), ENTRY, &decoded, vec![], NEVER).unwrap();
            let layout = Layout::new(&function, NEVER).unwrap();
            let mut stack = Stack {
                structural: hidden.iter().map(|&offset| ENTRY + offset).collect(),
                omitted_registers: RegSet::gpr(Gpr::Rdi),
                ..Default::default()
            };
            assert_eq!(
                stack
                    .prove_joins(&flow, &layout, &calls::Calls::default(), |_| true, NEVER)
                    .unwrap(),
                expected
            );
        }
    }
}
