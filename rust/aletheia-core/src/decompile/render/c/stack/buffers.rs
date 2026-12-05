//! Local byte buffers for proved indexed accesses to private stack storage.

use super::{
    FrameOp, StackEvidence,
    arguments::{PrivateArguments, constant_store},
    calls, memory_operand, register_home_span, repeat,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::render::c::zero::Zeroes;
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::initialization::{Byte, Memory, Store, Sweeps, Writes};
use crate::ir::frame::private_address::private_address_uses;
use crate::ir::frame::{AccessKind, IndexedStackAccess, StackRegion, StackSlot, StackState};
use crate::ir::liveness;
use crate::ir::{Address, AddressWidth, Gpr, Operation, RegisterPart, Width, selfcheck};
use std::collections::BTreeMap;
use std::ops::Range;

mod tagged;

#[derive(Default)]
pub(super) struct Buffers {
    pub(super) regions: Vec<Range<i64>>,
    accesses: BTreeMap<usize, Access>,
    fills: BTreeMap<usize, repeat::Fill>,
}

struct Access {
    address: Address,
    span: Range<i64>,
    kind: AccessKind,
    width: Width,
    projection: Option<BufferAddress>,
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
        (layout, ssa): (&Layout<'_>, &Ssa),
        frame_pointer: Option<Gpr>,
        (operations, zeroes, repeats): (&[Option<FrameOp>], &Zeroes, &repeat::Repeats),
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let indexed = stack.indexed;
        let states = stack.states;
        let mut fills: BTreeMap<_, _> = zeroes
            .stores
            .iter()
            .map(|(&at, span)| {
                (
                    at,
                    repeat::Fill {
                        span: span.clone(),
                        byte: 0,
                        producers: Vec::new(),
                    },
                )
            })
            .chain(repeats.fills.iter().map(|(&at, fill)| (at, fill.clone())))
            .collect();
        for (va, object) in arguments.objects() {
            cancel.check()?;
            if let Some(fill) = object.fill {
                let Some(at) = layout.index(va) else {
                    return Ok(None);
                };
                if fills
                    .insert(
                        at,
                        repeat::Fill {
                            span: object.span.clone(),
                            byte: fill.value,
                            producers: object.definitions.clone(),
                        },
                    )
                    .is_some()
                {
                    return Ok(None);
                }
            }
        }
        let mut intervals: Vec<_> = indexed
            .iter()
            .map(|access| (access.entry_start, access.entry_end, true))
            .chain(
                fills
                    .values()
                    .map(|fill| (fill.span.start, fill.span.end, true)),
            )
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
            fills,
        };
        if buffers.regions.iter().any(|span| {
            span.start < -stack.frame_limit()
                || span.end > 0 && !register_home_span(span.start, span.end)
        }) {
            return Ok(None);
        }
        // An indexed LEA can use a fixed address of the same buffer as its
        // base. Only promote fixed LEAs needed by a recorded indexed access.
        for access in indexed {
            cancel.check()?;
            let Some(at) = layout.index(access.source.va) else {
                return Ok(None);
            };
            let Some(base) = access
                .address
                .base
                .filter(|&base| base != Gpr::Rsp && Some(base) != frame_pointer)
            else {
                continue;
            };
            let Some(Definition::Write(definition)) = ssa.register(at, base) else {
                return Ok(None);
            };
            let producer = &layout.function.instructions[definition];
            if indexed
                .iter()
                .any(|other| other.kind == AccessKind::Address && other.source == producer.source)
                || buffers.has_access(definition)
            {
                continue;
            }
            let Operation::Address {
                address,
                destination,
            } = producer.operation
            else {
                return Ok(None);
            };
            let Some(offset) = slots.iter().find_map(|slot| {
                (slot.width.is_none()
                    && slot.region == StackRegion::Local
                    && slot.accesses.iter().any(|site| {
                        site.source == producer.source && site.kind == AccessKind::Address
                    }))
                .then_some(slot.entry_offset)
            }) else {
                return Ok(None);
            };
            let Some(end) = offset.checked_add(1) else {
                return Ok(None);
            };
            if address.index.is_some()
                || !(address.base == Some(Gpr::Rsp)
                    || frame_pointer.is_some_and(|frame| address.base == Some(frame)))
                || destination.parent != base
                || buffers
                    .add(
                        layout,
                        states,
                        frame_pointer,
                        operations,
                        IndexedStackAccess {
                            source: producer.source,
                            address,
                            width: Width::W8,
                            kind: AccessKind::Address,
                            entry_start: offset,
                            entry_end: end,
                        },
                    )
                    .is_none()
            {
                return Ok(None);
            }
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
        if !buffers.addresses_stay_private(layout, ssa, cancel)? {
            return Ok(None);
        }

        // Fixed-width accesses overlapping an indexed range must address the
        // same C storage, even when the original operand widths differ.
        let mut scalar = Vec::new();
        for slot in std::mem::take(slots) {
            cancel.check()?;
            if slot.byte_width == Some(16)
                && !slot.accesses.is_empty()
                && slot.accesses.iter().all(|site| {
                    site.kind == AccessKind::Write
                        && layout
                            .index(site.source.va)
                            .and_then(|at| zeroes.stores.get(&at))
                            .is_some_and(|span| span.start == slot.entry_offset)
                })
            {
                continue;
            }
            if slot.width.is_none()
                && !slot.accesses.is_empty()
                && slot.accesses.iter().all(|site| {
                    site.kind == AccessKind::Address
                        && (layout
                            .index(site.source.va)
                            .is_some_and(|at| buffers.has_access(at))
                            || arguments.defines(site.source.va)
                            || repeats.removes(site.source.va))
                })
            {
                continue;
            }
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
                let fixed = buffers.accesses.get_mut(&at).expect("added fixed access");
                if fixed.projection.is_none()
                    && let Some(Definition::Write(definition)) =
                        address.base.and_then(|register| ssa.register(at, register))
                    && let Some(object) = arguments.tagged_object(layout.va(definition))
                {
                    if object.span.start.checked_add(address.displacement as i64) != Some(start)
                        || end > object.span.end
                        || start < object.span.start
                    {
                        return Ok(None);
                    }
                    let region = buffers
                        .regions
                        .iter()
                        .find(|region| region.start <= start && end <= region.end)
                        .expect("access contained in a buffer");
                    fixed.projection = Some(BufferAddress {
                        buffer_start: region.start,
                        displacement: (start - region.start) as u64,
                        index: None,
                    });
                }
            }
        }
        if !tagged::proves_uses(layout, ssa, arguments, &buffers.accesses, cancel)? {
            return Ok(None);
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
        let base = match address.base? {
            Gpr::Rsp => Some(state.rsp?),
            base if Some(base) == frame_pointer => Some(state.frame_base?),
            _ => None,
        };
        let origin = match base {
            Some(base) => Some(base.checked_add(address.displacement as i64)?),
            None => None,
        };
        let exact_operand = if access.kind == AccessKind::Address {
            matches!(operation, Operation::Address { address: used, destination }
                if *used == address && destination.part == RegisterPart::Full64)
        } else {
            memory_operand(operation, frame_pointer) == Some((address, access.width))
        };
        let effects = liveness::effects(operation);
        if address.width != AddressWidth::W64
            || span.start < state.rsp?
            || span.end.checked_sub(span.start)? < width
            || address
                .index
                .is_some_and(|index| index == Gpr::Rsp || Some(index) == frame_pointer)
            || address.index.is_none()
                && origin
                    .is_some_and(|origin| origin != span.start || span.end - span.start != width)
            || !matches!(address.scale, 1 | 2 | 4 | 8)
            || operations[at].is_some()
            || !exact_operand
            || reads(access.kind) != effects.reads_memory
            || writes(access.kind) != effects.writes_memory
        {
            return None;
        }
        let projection = if let Some(origin) = origin {
            Some(BufferAddress {
                buffer_start: buffer.start,
                displacement: origin.checked_sub(buffer.start)? as u64,
                index: address.index.map(|index| (index, address.scale)),
            })
        } else {
            None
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
        self.accesses.contains_key(&at) || self.fills.contains_key(&at)
    }

    pub(super) fn private_write_bounds(&self, at: usize) -> Option<(i64, i64)> {
        let span = if let Some(fill) = self.fills.get(&at) {
            &fill.span
        } else {
            let access = self.accesses.get(&at)?;
            if !writes(access.kind)
                || (access.address.index.is_none() && access.projection.is_some())
            {
                return None;
            }
            &access.span
        };
        (span.end <= 0).then_some((span.start, span.end))
    }

    pub(super) fn address(&self, at: usize, address: Address) -> Option<BufferAddress> {
        let access = self.accesses.get(&at)?;
        (access.address == address).then_some(access.projection)?
    }

    pub(super) fn zero_store(&self, at: usize) -> Option<(i64, i64)> {
        let (buffer, start, _, _) = self.fill_store(at)?;
        Some((buffer, start))
    }

    pub(super) fn fill_store(&self, at: usize) -> Option<(i64, i64, u32, u8)> {
        let fill = self.fills.get(&at)?;
        let span = &fill.span;
        let buffer = self
            .regions
            .iter()
            .find(|buffer| buffer.start <= span.start && span.end <= buffer.end)?;
        Some((
            buffer.start,
            span.start - buffer.start,
            u32::try_from(span.end - span.start).ok()?,
            fill.byte,
        ))
    }

    fn addresses_stay_private(
        &self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let region = |access: &Access| {
            self.regions.iter().position(|region| {
                region.start <= access.span.start && access.span.end <= region.end
            })
        };
        for (&at, access) in &self.accesses {
            cancel.check()?;
            if access.projection.is_some() {
                continue;
            }
            let Some(Definition::Write(definition)) =
                access.address.base.and_then(|base| ssa.register(at, base))
            else {
                return Ok(false);
            };
            if !self.accesses.get(&definition).is_some_and(|capture| {
                capture.kind == AccessKind::Address && region(capture) == region(access)
            }) {
                return Ok(false);
            }
        }

        let definitions = self
            .accesses
            .iter()
            .filter_map(|(&at, access)| (access.kind == AccessKind::Address).then_some(at));
        private_address_uses(
            layout,
            ssa,
            definitions,
            |at| {
                let access = self.accesses.get(&at)?;
                access.projection.is_none().then_some(access.address)
            },
            cancel,
        )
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
        let mut sweeps = self.completed_sweeps(layout, cancel)?;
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
        let writes = |at| {
            let successors = layout.successors(at);
            let rsp = states[at].rsp.expect("proved stack position");
            let clear = if let Some(call) = calls.get(layout.va(at)) {
                if call.clobbers_all_frame() && arguments.fill(layout.va(at)).is_none() {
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
            let fill = self.fills.get(&at).map(|fill| {
                let byte = if fill.byte == 0 {
                    Byte::Zero
                } else {
                    Byte::Written
                };
                (fill.span.clone(), byte)
            });
            let store = self
                .accesses
                .get(&at)
                .filter(|access| writes(access.kind))
                .map(|access| Store {
                    span: access.span.clone(),
                    width: access.width,
                    bits: constants.get(&at).copied(),
                });
            Writes { clear, fill, store }
        };
        tagged::add_sweeps(
            layout,
            calls,
            arguments,
            &self.accesses,
            &writes,
            &mut sweeps,
            cancel,
        )?;
        let Some(memory) = Memory::analyze(layout, low..high, writes, &sweeps, cancel)? else {
            return Ok(false);
        };
        for (&at, access) in &self.accesses {
            cancel.check()?;
            if reads(access.kind)
                && memory
                    .before(at, &access.span)
                    .is_none_or(|bytes| bytes.contains(&Byte::Uninitialized))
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
                .and_then(|at| memory.before(at, &object.span))
                .is_none_or(|span| match object.terminator {
                    Some(width) => !has_terminator(span, width),
                    None => span.contains(&Byte::Uninitialized),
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
                && access.projection.is_some()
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
                let Some(projection) = access.projection else {
                    continue;
                };
                let scale = i128::from(access.address.scale);
                let width = i128::from(access.width.bits() / 8);
                let origin = i128::from(projection.buffer_start)
                    + i128::from(projection.displacement as i64);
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

// Once a hardware address becomes a C buffer pointer, its numeric value may
// only be used to form another proved address or as a proved memory operand.
fn private_slot(slot: &StackSlot) -> Option<(i64, i64, Width)> {
    let width = slot.width?;
    let start = slot.entry_offset;
    let end = start.checked_add(i64::from(width.bits() / 8))?;
    let private = match slot.region {
        StackRegion::Local => end <= 0,
        StackRegion::RegisterHome { .. } => register_home_span(start, end),
        _ => false,
    };
    private.then_some((start, end, width))
}

fn reads(kind: AccessKind) -> bool {
    matches!(kind, AccessKind::Read | AccessKind::ReadWrite)
}

fn writes(kind: AccessKind) -> bool {
    matches!(kind, AccessKind::Write | AccessKind::ReadWrite)
}
