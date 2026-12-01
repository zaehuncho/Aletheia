//! Promote private, initialized Win64 stack slots to C locals.

use super::{StackEvidence, calls, unsigned_type};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{proven_constant, sentinel_length_accesses};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::{
    AccessKind, FieldAccess, IndexEvidence, MAX_FIXED_STACK_BYTES, StackProbe, StackRegion,
    StackSlot, StackState, closed_call_argument_accesses, fixed_rsp_adjustment,
    immediate_rsp_adjustment,
};
use crate::ir::liveness::{self, Liveness, RegSet};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Instruction, Location, Operation, Register, RegisterPart,
    Target, Value, Width,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

mod arguments;
mod buffers;

#[derive(Default)]
pub(super) struct Stack {
    structural: BTreeSet<u64>,
    omitted_registers: RegSet,
    accesses: Vec<Option<Access>>,
    locals: Vec<Local>,
    buffers: buffers::Buffers,
    arguments: arguments::PrivateArguments,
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
    require_locals: u128,
    require_saves: u16,
    save: u16,
    restore: u16,
    return_site: bool,
    pointer_call: bool,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Incoming {
    initialized: u128,
    saved: u16,
}

impl Stack {
    pub(super) fn prove(
        layout: &Layout<'_>,
        ssa: &Ssa,
        evidence: &StackEvidence<'_>,
        calls: &calls::Calls,
        live: &Liveness,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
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
            // Only matched unwind evidence identifies fixed save slots.
            if let StackRegion::SavedRegister { register } = slot.region
                && saveable(register)
            {
                for access in &slot.accesses {
                    cancel.check()?;
                    let Some(at) = layout.index(access.source.va) else {
                        return Ok(None);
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
            }
            if implicit_return_slot(slot, layout, calls) || frame_anchor(slot, layout, &operations)
            {
                continue;
            }
            if slot.width.is_none()
                && slot.region == StackRegion::Local
                && slot.accesses.iter().all(|access| {
                    access.kind == AccessKind::Address && stack.arguments.defines(access.source.va)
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
            return Ok(Some(stack));
        }
        if slots.len() > u128::BITS as usize || states.len() != instructions.len() {
            return Ok(None);
        }
        stack.accesses.resize(instructions.len(), None);
        let Some(buffers) = buffers::Buffers::recover(
            &mut slots,
            evidence,
            &stack.arguments,
            layout,
            frame_pointer,
            &operations,
            cancel,
        )?
        else {
            return Ok(None);
        };
        stack.buffers = buffers;
        // That analysis uses a fixed-frame bitmap. Keep the original stores
        // in a large probed frame, where many offsets are beyond that bitmap.
        let discarded = if evidence.probe.is_some() {
            BTreeMap::new()
        } else {
            discard_unobserved_stores(&mut slots, layout, calls, cancel)?
        };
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
                return Ok(None);
            };
            let offset = slot.entry_offset;
            let Some(end) = offset.checked_add(i64::from(width.bits() / 8)) else {
                return Ok(None);
            };
            let tail_index = matches!(slot.region, StackRegion::IncomingArgument { .. })
                .then(|| {
                    stack.locals[..evidence.tail_stack.len()]
                        .iter()
                        .position(|local| local.offset == offset)
                })
                .flatten();
            let low_read_index = (slot.region == StackRegion::Local
                && end <= 0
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
                    return Ok(None);
                }
            } else if let Some(register) = saved {
                let matched = slot.region == (StackRegion::SavedRegister { register });
                let private = end <= 0 && (slot.region == StackRegion::Local || matched);
                // Entry RSP points at the return address. The four home slots
                // start at +8, +16, +24, and +32.
                let home = matched && (8..=calls::HOME_BYTES).contains(&offset) && offset % 8 == 0;
                if width != Width::W64
                    || !(private || home)
                    || save_offsets[register as usize].replace(offset).is_some()
                {
                    return Ok(None);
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
                            return Ok(None);
                        }
                        (format!("arg{position}"), true)
                    }
                    _ => return Ok(None),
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
                    return Ok(None);
                };
                let access = match saved {
                    Some(register) => match (operations[at], evidence.kind) {
                        (Some(FrameOp::Save(saved)), AccessKind::Write)
                        | (Some(FrameOp::Restore(saved)), AccessKind::Read)
                            if register == saved =>
                        {
                            Access::Saved { register, offset }
                        }
                        _ => return Ok(None),
                    },
                    None => Access::Local {
                        index,
                        kind: evidence.kind,
                        width,
                    },
                };
                if stack.accesses[at].replace(access).is_some() {
                    return Ok(None);
                }
            }
        }
        if stack.locals.len() > u128::BITS as usize {
            return Ok(None);
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
            return Ok(None);
        }

        let mut steps: Vec<_> = std::iter::repeat_with(Step::default)
            .take(instructions.len())
            .collect();
        let has_home_saves = save_offsets.iter().flatten().any(|&offset| offset > 0);
        let has_incoming_slots = stack.locals.iter().any(|local| local.parameter);
        let writes_incoming = stack.accesses.iter().any(|access| {
            matches!(access, Some(Access::Local {
                index,
                kind: AccessKind::Write | AccessKind::ReadWrite,
                ..
            }) if stack.locals[*index].parameter)
        });
        // Conventional Win64 frame separation (A1) excludes this activation's
        // private locals and register home space from incoming pointer objects.
        // Any remaining memory operand still needs its own proof. The
        // guarded-index proof also requires a leaf.
        let private_argument_frame = !has_home_saves
            && !writes_incoming
            && frame_pointer.is_none()
            && evidence.probe.is_none()
            && evidence.scaffolding.is_empty()
            && evidence.indexed.is_empty()
            && evidence.slots.iter().all(|slot| {
                slot.accesses
                    .iter()
                    .all(|access| access.kind != AccessKind::Address)
            });
        let guarded_arguments = private_argument_frame
            && calls.sites().next().is_none()
            && instructions
                .iter()
                .all(|instruction| !matches!(instruction.operation, Operation::Call { .. }));
        let mut argument_fields = None;
        let mut image_reads = None;
        for (at, (instruction, step)) in instructions.iter().zip(&mut steps).enumerate() {
            cancel.check()?;
            let operation = &instruction.operation;
            let Some(rsp) = states[at].rsp else {
                return Ok(None);
            };
            if !(-frame_limit..=0).contains(&rsp) {
                return Ok(None);
            }
            if evidence
                .probe
                .is_some_and(|proof| proof.call == instruction.source)
            {
                if !matches!(operation, Operation::Nop) || rsp != 0 {
                    return Ok(None);
                }
                stack.structural.insert(instruction.source.va);
            } else if let Some(frame_op) = operations[at] {
                let [successor] = layout.successors(at) else {
                    return Ok(None);
                };
                let after = states[*successor];
                let next = match frame_op {
                    FrameOp::Adjust(delta) if !live.live_out(at).has_flags() => {
                        rsp.checked_add(delta)
                    }
                    FrameOp::Save(register) => {
                        let push = matches!(operation, Operation::Push { .. });
                        let Some(next) = rsp.checked_sub(if push { 8 } else { 0 }) else {
                            return Ok(None);
                        };
                        if !matches!(
                            stack.accesses[at],
                            Some(Access::Saved { register: saved, offset })
                                if saved == register && offset >= next && (!push || offset == next)
                        ) {
                            return Ok(None);
                        }
                        step.save = register_bit(register);
                        Some(next)
                    }
                    FrameOp::Restore(register) => {
                        let pop = matches!(operation, Operation::Pop { .. });
                        if !matches!(
                            stack.accesses[at],
                            Some(Access::Saved { register: saved, offset })
                                if saved == register && offset >= rsp && (!pop || offset == rsp)
                        ) {
                            return Ok(None);
                        }
                        step.restore = register_bit(register);
                        stack.omitted_registers =
                            stack.omitted_registers.union(RegSet::gpr(register));
                        rsp.checked_add(if pop { 8 } else { 0 })
                    }
                    FrameOp::SetBase(displacement) => {
                        let Some(base) = rsp.checked_add(displacement) else {
                            return Ok(None);
                        };
                        if !(rsp..=0).contains(&base) || after.frame_base != Some(base) {
                            return Ok(None);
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
                let Some(next) = next else { return Ok(None) };
                if after.rsp != Some(next) {
                    return Ok(None);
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
                if has_home_saves && call.imported {
                    return Ok(None);
                }
                for (position, argument) in call.arguments.iter().enumerate() {
                    if let calls::Argument::Stack { offset, width } = *argument {
                        let Some(index) = stack.outgoing_index(offset, width, call.tail) else {
                            return Ok(None);
                        };
                        if offset != rsp + calls::stack_argument_offset(position, call.tail) {
                            return Ok(None);
                        }
                        step.require_locals |= 1_u128 << index;
                    }
                }
                step.pointer_call = call.pointer_memory.is_some()
                    && call.arguments.iter().enumerate().any(|(position, arg)| {
                        matches!(arg, calls::Argument::Pointer { .. })
                            && stack
                                .arguments
                                .at(instruction.source.va, position)
                                .is_none()
                    });
                if has_home_saves && step.pointer_call {
                    return Ok(None);
                }
                if call.tail {
                    if rsp != 0 {
                        return Ok(None);
                    }
                    step.return_site = true;
                    continue;
                }
                let reserved_end = rsp + call.reserved_bytes();
                let home_end = rsp + calls::HOME_BYTES;
                let clobbered_end = if call.imported {
                    reserved_end
                } else {
                    home_end
                };
                if rsp.rem_euclid(16) != 8
                    || reserved_end > 0
                    || !matches!(layout.successors(at), [next] if states[*next].rsp == Some(rsp))
                    || save_offsets
                        .iter()
                        .flatten()
                        .any(|&offset| offset < clobbered_end && offset + 8 > rsp)
                {
                    return Ok(None);
                }
                if call.imported || call.pointer_memory.is_some_and(|memory| memory.writes) {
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
                    return Ok(None);
                }
                step.return_site = true;
            } else if stack.arguments.defines(instruction.source.va) {
                stack.structural.insert(instruction.source.va);
            } else if dead_addresses.contains(&instruction.source.va)
                || stack.buffers.has_access(at)
            {
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
            } else if let Some(&(offset, width)) = discarded.get(&instruction.source.va) {
                if offset < rsp
                    || !matches_stack_operand(operation, frame_pointer, states[at], offset, width)
                {
                    return Ok(None);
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
                    return Ok(None);
                }
                if access_width != local.width && kind == AccessKind::Write {
                    step.require_locals |= 1_u128 << index;
                }
                let effects = liveness::effects(operation);
                step.require_saves = saved_register_mask(effects.uses.union(effects.defs));
            } else if !calls.folds_target_setup(instruction.source.va) {
                let effects = liveness::effects(operation);
                let touches = effects.uses.union(effects.defs);
                // A raw stack-pointer use could expose the promoted frame.
                if touches.contains_gpr(Gpr::Rsp)
                    || frame_pointer.is_some_and(|register| touches.contains_gpr(register))
                {
                    return Ok(None);
                }
                if effects.writes_memory
                    || effects.reads_memory
                        && calls.pointer_load(instruction.source.va).is_none()
                        && !evidence.tables.elides(instruction.source.va)
                {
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
                    // An argument object can observe caller memory, including
                    // home slots whose bytes survive restoration of a register.
                    if has_home_saves
                        || writes_incoming
                        || has_incoming_slots && effects.writes_memory
                    {
                        return Ok(None);
                    }
                    if argument_fields.is_none() {
                        // A2 excludes this frame from entry pointees. This frame
                        // has no materialized address and all calls are closed
                        // local calls that only write to their own frames.
                        let include_indirect_reads = private_argument_frame
                            && calls.sites().all(|(_, call)| !call.tail)
                            && instructions.iter().enumerate().all(|(at, instruction)| {
                                if matches!(instruction.operation, Operation::Call { .. }) {
                                    return returns_from_read_only_call(layout, calls, states, at);
                                }
                                stack.accesses[at].is_some()
                                    || stack.buffers.has_access(at)
                                    || discarded.contains_key(&instruction.source.va)
                                    || !liveness::effects(&instruction.operation).writes_memory
                            });
                        argument_fields = Some(collect_argument_fields(
                            layout,
                            ssa,
                            calls,
                            guarded_arguments,
                            include_indirect_reads,
                            states,
                            cancel,
                        )?);
                    }
                    let Some(field) = argument_fields
                        .as_ref()
                        .and_then(|fields| fields.get(&instruction.source.va))
                    else {
                        return Ok(None);
                    };
                    let reads = matches!(field.kind, AccessKind::Read | AccessKind::ReadWrite);
                    let writes = matches!(field.kind, AccessKind::Write | AccessKind::ReadWrite);
                    if reads != effects.reads_memory
                        || writes != effects.writes_memory
                        || memory_operand(operation, frame_pointer)
                            != Some((field.address, field.width))
                    {
                        return Ok(None);
                    }
                }
                step.require_saves = saved_register_mask(touches);
            }
        }
        if !stack.initialized(layout, states, &steps, &save_offsets, cancel)?
            || !stack.buffers.initialized(
                layout,
                ssa,
                (states, &operations),
                calls,
                &stack.arguments,
                cancel,
            )?
        {
            return Ok(None);
        }
        let outgoing = steps
            .iter()
            .fold(0, |mask, step| mask | step.require_locals);
        stack.fold_outgoing_constants(layout, ssa, outgoing, cancel)?;
        Ok(Some(stack))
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
        save_offsets: &[Option<i64>; 16],
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(false);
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
            let required = step.require_saves | step.restore;
            if outgoing.saved & required != required
                || outgoing.saved & step.save != 0
                || step.pointer_call && outgoing.saved != 0
                || step.return_site && outgoing.saved != 0
            {
                return Ok(false);
            }
            let rsp = states[at].rsp.expect("proved stack position");
            for (register, offset) in save_offsets.iter().enumerate() {
                if outgoing.saved & (1 << register) != 0 && offset.is_none_or(|offset| rsp > offset)
                {
                    return Ok(false);
                }
            }
            outgoing.saved = (outgoing.saved | step.save) & !step.restore;
            outgoing.initialized &= !step.clear_locals;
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
                        return Ok(false);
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
            let required = steps[at].require_locals;
            if required != 0
                && incoming[at].is_none_or(|flow| flow.initialized & required != required)
            {
                return Ok(false);
            }
            if let Some(Access::Local {
                index,
                kind: AccessKind::Read | AccessKind::ReadWrite,
                ..
            }) = access
                && incoming[at].is_none_or(|flow| flow.initialized & (1_u128 << index) == 0)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn elides(&self, va: u64) -> bool {
        self.structural.contains(&va)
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

    /// The stack proof must promote both reads to the same initialized local.
    pub(super) fn same_private_read(
        &self,
        first: usize,
        second: usize,
        width: Width,
    ) -> Option<&str> {
        let read = |at: usize| match self.accesses.get(at).copied().flatten()? {
            Access::Local {
                index,
                kind: AccessKind::Read,
                width: access_width,
            } if access_width == width => Some(index),
            _ => None,
        };
        let index = read(first)?;
        let local = &self.locals[index];
        (read(second)? == index && !local.parameter && local.width == width)
            .then_some(local.name.as_str())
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
                    "uint8_t local_{:x}[{}];",
                    span.start.unsigned_abs(),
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

    pub(super) fn pointer_argument(&self, call: u64, position: usize) -> Option<(String, &[u64])> {
        let object = self.arguments.at(call, position)?;
        let region =
            self.buffers.regions.iter().find(|region| {
                region.start <= object.span.start && object.span.end <= region.end
            })?;
        let buffer = region.start.unsigned_abs();
        let offset = object.span.start - region.start;
        Some((
            format!("(void *)&local_{buffer:x}[{offset}]"),
            &object.definitions,
        ))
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

fn discard_unobserved_stores(
    slots: &mut Vec<&StackSlot>,
    layout: &Layout<'_>,
    calls: &calls::Calls,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, (i64, Width)>, Cancelled> {
    let mut read_bytes = [false; MAX_FIXED_STACK_BYTES as usize];
    let mut record_read = |offset: i64, width: Width| {
        let start = offset.max(-MAX_FIXED_STACK_BYTES);
        let end = offset.saturating_add(i64::from(width.bits() / 8)).min(0);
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
            record_read(slot.entry_offset, width);
        }
    }
    for instruction in &layout.function.instructions {
        cancel.check()?;
        if let Some(call) = calls.get(instruction.source.va) {
            for argument in &call.arguments {
                if let calls::Argument::Stack { offset, width } = *argument {
                    record_read(offset, width);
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

fn stack_offset(address: Address, frame_pointer: Option<Gpr>, state: StackState) -> Option<i64> {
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

fn collect_argument_fields(
    layout: &Layout<'_>,
    ssa: &Ssa,
    calls: &calls::Calls,
    guarded_arguments: bool,
    include_indirect_reads: bool,
    states: &[StackState],
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, FieldAccess>, Cancelled> {
    let mut view = None;
    for (va, call) in calls.sites() {
        cancel.check()?;
        if call.tail {
            let Some(at) = layout.index(va) else {
                return Ok(BTreeMap::new());
            };
            // As in Win64 frame recovery, the proved tail terminates this
            // memory walk. Rendering and replay retain the original jump.
            view.get_or_insert_with(|| layout.function.clone())
                .instructions[at]
                .operation = Operation::Return { stack_adjust: 0 };
        }
    }
    let function = view.as_ref().unwrap_or(layout.function);
    let resolve_index = |index: IndexEvidence| {
        let at = layout.index(index.source.va)?;
        (layout.function.instructions[at].source == index.source).then_some(())?;
        proven_constant(
            layout,
            ssa,
            at,
            Register {
                parent: index.register,
                part: RegisterPart::Full64,
            },
        )
        .map(|(bits, _)| bits)
    };
    let mut fields = BTreeMap::new();
    let preserves_arguments = |va| {
        layout
            .index(va)
            .is_some_and(|at| returns_from_read_only_call(layout, calls, states, at))
    };
    for access in closed_call_argument_accesses(
        function,
        None,
        Some(&resolve_index),
        guarded_arguments.then_some(layout),
        include_indirect_reads,
        include_indirect_reads.then_some(&preserves_arguments),
        cancel,
    )? {
        cancel.check()?;
        let field = access.field;
        if field.kind != AccessKind::Address && fields.insert(field.source.va, field).is_some() {
            return Ok(BTreeMap::new());
        }
    }
    if guarded_arguments {
        for access in sentinel_length_accesses(layout, states) {
            if fields
                .insert(access.source.va, access)
                .is_some_and(|field| field != access)
            {
                return Ok(BTreeMap::new());
            }
        }
    }
    Ok(fields)
}

fn returns_from_read_only_call(
    layout: &Layout<'_>,
    calls: &calls::Calls,
    states: &[StackState],
    at: usize,
) -> bool {
    let instruction = &layout.function.instructions[at];
    let Operation::Call {
        target: Target::Direct { .. },
        ..
    } = instruction.operation
    else {
        return false;
    };
    let Some(call) = calls.get(instruction.source.va) else {
        return false;
    };
    let (Some(rsp), [next]) = (states[at].rsp, layout.successors(at)) else {
        return false;
    };
    !call.tail
        && !call.imported
        && call.pointer_memory.is_none_or(|memory| !memory.writes)
        && rsp.rem_euclid(16) == 8
        && rsp
            .checked_add(calls::HOME_BYTES)
            .is_some_and(|end| end <= 0)
        && states[*next].rsp == Some(rsp)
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

fn memory_operand(operation: &Operation, frame_pointer: Option<Gpr>) -> Option<(Address, Width)> {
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
        } => [Some(destination), read(source)],
        Operation::Compare { left, right, .. } | Operation::Multiply { left, right, .. } => {
            [read(left), read(right)]
        }
        Operation::SetCondition { destination, .. } | Operation::Negate { destination } => {
            [Some(destination), None]
        }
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
