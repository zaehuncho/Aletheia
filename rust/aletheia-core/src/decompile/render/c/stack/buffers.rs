//! Local byte buffers for proved indexed accesses to private stack storage.

use super::{
    FrameOp, StackEvidence,
    arguments::{PrivateArguments, constant_store},
    calls, memory_operand,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{AccessKind, IndexedStackAccess, StackRegion, StackSlot, StackState};
use crate::ir::{Address, AddressWidth, Gpr, Width, liveness, selfcheck};
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

type Sweeps = BTreeMap<(usize, usize), Vec<Range<i64>>>;

#[derive(Default)]
pub(super) struct Buffers {
    pub(super) regions: Vec<Range<i64>>,
    accesses: BTreeMap<usize, Access>,
}

struct Access {
    address: Address,
    span: Range<i64>,
    kind: AccessKind,
    width: Width,
    projection: BufferAddress,
}

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
enum Byte {
    Uninitialized,
    Written,
    Zero,
}

#[derive(Clone, Copy)]
pub(in crate::decompile::render::c) struct BufferAddress {
    pub buffer_start: i64,
    pub displacement: u64,
    pub index: Option<(Gpr, u8)>,
}

impl Buffers {
    pub(super) fn recover(
        slots: &mut Vec<&StackSlot>,
        stack: &StackEvidence<'_>,
        arguments: &PrivateArguments,
        layout: &Layout<'_>,
        frame_pointer: Option<Gpr>,
        operations: &[Option<FrameOp>],
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let indexed = stack.indexed;
        let states = stack.states;
        let mut intervals: Vec<_> = indexed
            .iter()
            .map(|access| (access.entry_start, access.entry_end, true))
            .chain(
                arguments
                    .objects()
                    .map(|(_, object)| (object.span.start, object.span.end, true)),
            )
            .collect();
        if intervals.is_empty() {
            return Ok(Some(Self::default()));
        }
        intervals.extend(slots.iter().filter_map(|slot| {
            let (start, end, _) = private_slot(slot)?;
            Some((start, end, false))
        }));
        intervals.sort_unstable();
        let mut merged: Vec<(i64, i64, bool)> = Vec::new();
        for (start, end, indexed) in intervals {
            cancel.check()?;
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                last.1 = last.1.max(end);
                last.2 |= indexed;
            } else {
                merged.push((start, end, indexed));
            }
        }
        let mut buffers = Self {
            regions: merged
                .into_iter()
                .filter_map(|(start, end, indexed)| indexed.then_some(start..end))
                .collect(),
            accesses: BTreeMap::new(),
        };
        if buffers
            .regions
            .iter()
            .any(|span| span.start < -stack.frame_limit() || span.end > 0)
        {
            return Ok(None);
        }
        for &access in indexed {
            cancel.check()?;
            if buffers
                .add(layout, states, frame_pointer, operations, access)
                .is_none()
            {
                return Ok(None);
            }
        }

        // Fixed-width accesses overlapping an indexed range must address the
        // same C storage, even when the original operand widths differ.
        let mut scalar = Vec::new();
        for slot in std::mem::take(slots) {
            cancel.check()?;
            let Some((start, end, width)) = private_slot(slot) else {
                scalar.push(slot);
                continue;
            };
            if !buffers
                .regions
                .iter()
                .any(|span| span.start <= start && end <= span.end)
            {
                scalar.push(slot);
                continue;
            }
            for access in &slot.accesses {
                cancel.check()?;
                let Some(at) = layout.index(access.source.va) else {
                    return Ok(None);
                };
                let Some((address, _)) =
                    memory_operand(&layout.function.instructions[at].operation, frame_pointer)
                else {
                    return Ok(None);
                };
                if address.index.is_some()
                    || buffers
                        .add(
                            layout,
                            states,
                            frame_pointer,
                            operations,
                            IndexedStackAccess {
                                source: access.source,
                                address,
                                width,
                                kind: access.kind,
                                entry_start: start,
                                entry_end: end,
                            },
                        )
                        .is_none()
                {
                    return Ok(None);
                }
            }
        }
        *slots = scalar;
        Ok(Some(buffers))
    }

    fn add(
        &mut self,
        layout: &Layout<'_>,
        states: &[StackState],
        frame_pointer: Option<Gpr>,
        operations: &[Option<FrameOp>],
        access: IndexedStackAccess,
    ) -> Option<()> {
        let at = layout.index(access.source.va)?;
        let state = states[at];
        let operation = &layout.function.instructions[at].operation;
        let address = access.address;
        let span = access.entry_start..access.entry_end;
        let width = i64::from(access.width.bits() / 8);
        let buffer = self
            .regions
            .iter()
            .find(|region| region.start <= span.start && span.end <= region.end)?;
        let base = match address.base {
            Some(Gpr::Rsp) => state.rsp?,
            Some(base) if Some(base) == frame_pointer => state.frame_base?,
            _ => return None,
        };
        let origin = base.checked_add(address.displacement as i64)?;
        let effects = liveness::effects(operation);
        if address.width != AddressWidth::W64
            || span.start < state.rsp?
            || span.end.checked_sub(span.start)? < width
            || address
                .index
                .is_some_and(|index| index == Gpr::Rsp || Some(index) == frame_pointer)
            || address.index.is_none() && (origin != span.start || span.end - span.start != width)
            || !matches!(address.scale, 1 | 2 | 4 | 8)
            || access.kind == AccessKind::Address
            || operations[at].is_some()
            || memory_operand(operation, frame_pointer) != Some((address, access.width))
            || reads(access.kind) != effects.reads_memory
            || writes(access.kind) != effects.writes_memory
        {
            return None;
        }
        let projection = BufferAddress {
            buffer_start: buffer.start,
            displacement: origin.checked_sub(buffer.start)? as u64,
            index: address.index.map(|index| (index, address.scale)),
        };
        if self
            .accesses
            .insert(
                at,
                Access {
                    address,
                    span,
                    kind: access.kind,
                    width: access.width,
                    projection,
                },
            )
            .is_some()
        {
            return None;
        }
        Some(())
    }

    pub(super) fn has_access(&self, at: usize) -> bool {
        self.accesses.contains_key(&at)
    }

    pub(super) fn address(&self, at: usize, address: Address) -> Option<BufferAddress> {
        let access = self.accesses.get(&at)?;
        (access.address == address).then_some(access.projection)
    }

    pub(super) fn initialized(
        &self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        (states, operations): (&[StackState], &[Option<FrameOp>]),
        calls: &calls::Calls,
        arguments: &PrivateArguments,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        if arguments.objects().next().is_none()
            && !self.accesses.values().any(|access| reads(access.kind))
        {
            return Ok(true);
        }
        let low = self.regions.first().expect("an access has a buffer").start;
        let high = self.regions.last().expect("an access has a buffer").end;
        let width = (high - low) as usize;
        let instructions = layout.function.instructions.len();
        const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
        const MAX_WORK_BYTES: usize = 32 * 1024 * 1024;
        if instructions.saturating_mul(width) > MAX_STATE_BYTES {
            return Ok(false);
        }
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(false);
        };
        let slice = |span: Range<i64>| (span.start - low) as usize..(span.end - low) as usize;
        let sweeps = self.completed_sweeps(layout, cancel)?;
        let mut constants = BTreeMap::new();
        if arguments
            .objects()
            .any(|(_, object)| object.terminator.is_some())
        {
            for (&at, access) in &self.accesses {
                cancel.check()?;
                if writes(access.kind)
                    && let Some(bits) = constant_store(layout, ssa, at)
                {
                    constants.insert(at, bits);
                }
            }
        }
        let mut incoming = vec![None; instructions];
        incoming[entry] = Some(vec![Byte::Uninitialized; width]);
        let mut pending = VecDeque::from([entry]);
        let mut queued = vec![false; instructions];
        queued[entry] = true;
        let mut work = 0usize;
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            queued[at] = false;
            let successors = layout.successors(at);
            work = work.saturating_add(width.saturating_mul(successors.len() + 2));
            if work > MAX_WORK_BYTES {
                return Ok(false);
            }
            let mut outgoing = incoming[at].as_ref().expect("queued state").clone();
            let rsp = states[at].rsp.expect("proved stack position");
            let clear = if let Some(call) = calls.get(layout.va(at)) {
                if call.imported || call.pointer_memory.is_some_and(|memory| memory.writes) {
                    low..high
                } else {
                    rsp..rsp + calls::HOME_BYTES
                }
            } else if operations[at].is_some()
                && let [next] = successors
                && let Some(after) = states[*next].rsp
                && after != rsp
            {
                rsp.min(after)..rsp.max(after)
            } else {
                0..0
            };
            let clear = clear.start.max(low)..clear.end.min(high);
            if !clear.is_empty() {
                outgoing[slice(clear)].fill(Byte::Uninitialized);
            }
            if let Some(access) = self.accesses.get(&at)
                && writes(access.kind)
            {
                let bytes = &mut outgoing[slice(access.span.clone())];
                if bytes.len() == access.width.bits() as usize / 8 {
                    bytes.fill(Byte::Written);
                    if let Some(bits) = constants.get(&at) {
                        for (byte, value) in bytes.iter_mut().zip(bits.to_le_bytes()) {
                            if value == 0 {
                                *byte = Byte::Zero;
                            }
                        }
                    }
                } else {
                    for byte in bytes {
                        *byte = (*byte).min(Byte::Written);
                    }
                }
            }
            for &next in successors {
                let mut completed;
                let outgoing = if let Some(spans) = sweeps.get(&(at, next)) {
                    completed = outgoing.clone();
                    for span in spans {
                        completed[slice(span.clone())].fill(Byte::Written);
                    }
                    &completed
                } else {
                    &outgoing
                };
                let changed = if let Some(existing) = &mut incoming[next] {
                    let mut changed = false;
                    for (byte, &written) in existing.iter_mut().zip(outgoing) {
                        changed |= *byte > written;
                        *byte = (*byte).min(written);
                    }
                    changed
                } else {
                    incoming[next] = Some(outgoing.clone());
                    true
                };
                if changed && !queued[next] {
                    queued[next] = true;
                    pending.push_back(next);
                }
            }
        }
        for (&at, access) in &self.accesses {
            cancel.check()?;
            if reads(access.kind)
                && incoming[at].as_ref().is_none_or(|bytes| {
                    bytes[slice(access.span.clone())].contains(&Byte::Uninitialized)
                })
            {
                return Ok(false);
            }
        }
        for (call, object) in arguments.objects() {
            cancel.check()?;
            if object.writes_before_read {
                continue;
            }
            if layout
                .index(call)
                .and_then(|at| incoming[at].as_ref())
                .is_none_or(|bytes| {
                    let span = &bytes[slice(object.span.clone())];
                    match object.terminator {
                        Some(width) => !has_terminator(span, width),
                        None => span.contains(&Byte::Uninitialized),
                    }
                })
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn completed_sweeps(
        &self,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Sweeps, Cancelled> {
        let mut requests = Vec::new();
        for (&at, access) in &self.accesses {
            cancel.check()?;
            if access.kind == AccessKind::Write
                && access.span.end - access.span.start > i64::from(access.width.bits() / 8)
                && let Some(index) = access.address.index
            {
                requests.push((at, index));
            }
        }
        let mut sweeps = BTreeMap::<_, Vec<_>>::new();
        if !requests.is_empty() {
            let ranges = selfcheck::prove_index_sweeps(layout.function, &requests, cancel)?;
            for ((at, _), range) in requests.into_iter().zip(ranges) {
                cancel.check()?;
                let Some(range) = range else { continue };
                let Some(sweep) = range.sweep else { continue };
                let access = &self.accesses[&at];
                let scale = i128::from(access.address.scale);
                let width = i128::from(access.width.bits() / 8);
                let origin = i128::from(access.projection.buffer_start)
                    + i128::from(access.projection.displacement as i64);
                if i128::from(sweep.stride) * scale == width
                    && origin + i128::from(range.min) * scale == i128::from(access.span.start)
                    && origin + i128::from(range.max) * scale + width == i128::from(access.span.end)
                {
                    sweeps
                        .entry((sweep.exit, sweep.next))
                        .or_default()
                        .push(access.span.clone());
                }
            }
        }
        Ok(sweeps)
    }
}

fn has_terminator(span: &[Byte], width: Width) -> bool {
    for unit in span.chunks_exact(width.bits() as usize / 8) {
        if unit.contains(&Byte::Uninitialized) {
            return false;
        }
        if unit.iter().all(|&byte| byte == Byte::Zero) {
            return true;
        }
    }
    false
}

fn private_slot(slot: &StackSlot) -> Option<(i64, i64, Width)> {
    if slot.region != StackRegion::Local {
        return None;
    }
    let width = slot.width?;
    let start = slot.entry_offset;
    let end = start.checked_add(i64::from(width.bits() / 8))?;
    (end <= 0).then_some((start, end, width))
}

fn reads(kind: AccessKind) -> bool {
    matches!(kind, AccessKind::Read | AccessKind::ReadWrite)
}

fn writes(kind: AccessKind) -> bool {
    matches!(kind, AccessKind::Write | AccessKind::ReadWrite)
}
