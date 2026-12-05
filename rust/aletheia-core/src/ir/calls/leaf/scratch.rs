//! Verify bounded private scratch storage used by a local integer callee.

use super::{LocalFunction, preservation};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{CallSite, proven_constant};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::{
    AccessKind, IndexedStackAccess, StackRegion, WIN64_HOME_BYTES,
    initialization::{Byte, Memory, Store, Sweeps, Writes},
    private_address::{normally_returning_paths, private_address, private_address_uses},
};
use crate::ir::liveness::Liveness;
use crate::ir::{
    AddressWidth, Gpr, Location, Operation, Register, RegisterPart, RepeatByteOperator, Target,
    Value, Width,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const MAX_FILL_BYTES: u32 = 64;

pub(in crate::ir::calls) struct Fill {
    span: Range<i64>,
    producers: Vec<u64>,
}

#[derive(Default)]
pub(super) struct Scratch {
    pub(super) indexed: BTreeMap<usize, IndexedStackAccess>,
    fills: BTreeMap<usize, Range<i64>>,
    pub(super) addresses: BTreeSet<u64>,
}

impl Scratch {
    pub(super) fn collect(
        callee: &LocalFunction,
        layout: &Layout<'_>,
        ssa: &Ssa,
        live: &Liveness,
        saves: &preservation::Plan,
        call_fills: Option<&BTreeMap<usize, Fill>>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        if callee.frame.indexed_stack_accesses.is_empty() {
            return Ok(call_fills
                .is_none_or(BTreeMap::is_empty)
                .then(Self::default));
        }
        let mut result = Self::default();
        for access in &callee.frame.indexed_stack_accesses {
            cancel.check()?;
            let Some(at) = layout.index(access.source.va) else {
                return Ok(None);
            };
            let instruction = &layout.function.instructions[at];
            if instruction.source != access.source
                || access.address.width != AddressWidth::W64
                || access.address.index == Some(Gpr::Rsp)
                || !matches_indexed_operand(&instruction.operation, access)
                || access
                    .entry_end
                    .checked_sub(access.entry_start)
                    .is_none_or(|size| size < i64::from(access.width.bits() / 8))
                || !private_span(callee, at, &(access.entry_start..access.entry_end))
                || saves.overlaps(access.entry_start, access.entry_end)
                || result.indexed.insert(at, *access).is_some()
            {
                return Ok(None);
            }
        }
        let mut address_definitions = BTreeSet::new();
        for (&at, access) in &result.indexed {
            cancel.check()?;
            if access.kind == AccessKind::Address {
                address_definitions.insert(at);
            }
            if access.address.base == Some(Gpr::Rsp) {
                continue;
            }
            let Some(Definition::Write(definition)) =
                access.address.base.and_then(|base| ssa.register(at, base))
            else {
                return Ok(None);
            };
            if !result
                .indexed
                .get(&definition)
                .is_some_and(|producer| producer.kind == AccessKind::Address)
                && !fixed_address(callee, definition)
            {
                return Ok(None);
            }
            address_definitions.insert(definition);
        }
        if !private_address_uses(
            layout,
            ssa,
            address_definitions.iter().copied(),
            |at| result.indexed.get(&at).map(|access| access.address),
            cancel,
        )? {
            return Ok(None);
        }
        result
            .addresses
            .extend(address_definitions.into_iter().map(|at| layout.va(at)));
        for (&at, fill) in call_fills.into_iter().flatten() {
            cancel.check()?;
            if saves.overlaps(fill.span.start, fill.span.end) || !result.add_fill(at, fill) {
                return Ok(None);
            }
        }
        let mut repeats = layout
            .function
            .instructions
            .iter()
            .enumerate()
            .filter(|(_, instruction)| {
                matches!(instruction.operation, Operation::RepeatByte { .. })
            })
            .peekable();
        if repeats.peek().is_some() {
            // Without a direction write the normal Win64 return convention
            // carries clear DF back to each repeat in a closed returning leaf.
            if layout.function.instructions.iter().any(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::Call { .. }
                        | Operation::SetDirection { .. }
                        | Operation::Unknown { .. }
                )
            }) || !normally_returning_paths(layout, ssa, &callee.stack_states, cancel)?
            {
                return Ok(None);
            }
            for (at, instruction) in repeats {
                cancel.check()?;
                if instruction.operation
                    != (Operation::RepeatByte {
                        operator: RepeatByteOperator::Fill,
                    })
                {
                    return Ok(None);
                }
                let Some((count, _)) = proven_constant(layout, ssa, at, RepeatByteOperator::COUNT)
                else {
                    return Ok(None);
                };
                let Some(fill) = private_fill(
                    callee,
                    layout,
                    ssa,
                    live,
                    at,
                    RepeatByteOperator::DESTINATION,
                    count,
                ) else {
                    return Ok(None);
                };
                if saves.overlaps(fill.span.start, fill.span.end) || !result.add_fill(at, &fill) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(result))
    }

    pub(super) fn active(&self) -> bool {
        !self.indexed.is_empty()
    }

    fn add_fill(&mut self, at: usize, fill: &Fill) -> bool {
        self.fills.insert(at, fill.span.clone()).is_none()
            && fill.producers.iter().all(|&va| self.addresses.insert(va))
    }

    pub(super) fn fills_at(&self, at: usize) -> bool {
        self.fills.contains_key(&at)
    }

    pub(super) fn write_span(&self, at: usize) -> Option<(i64, i64)> {
        self.fills
            .get(&at)
            .map(|fill| (fill.start, fill.end))
            .or_else(|| {
                let access = self.indexed.get(&at)?;
                writes(access.kind).then_some((access.entry_start, access.entry_end))
            })
    }

    pub(super) fn initialized(
        &self,
        callee: &LocalFunction,
        layout: &Layout<'_>,
        fixed_reads: &[Option<(i64, Width)>],
        fixed_writes: &[Option<(i64, Width)>],
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some(low) = callee
            .stack_states
            .iter()
            .filter_map(|state| state.rsp)
            .min()
        else {
            return Ok(false);
        };
        let changes = |at: usize| {
            let rsp = callee.stack_states[at]
                .rsp
                .expect("validated stack position");
            let clear = if matches!(
                layout.function.instructions[at].operation,
                Operation::Call { .. }
            ) {
                rsp..rsp + WIN64_HOME_BYTES
            } else if let [next] = layout.successors(at)
                && let Some(after) = callee.stack_states[*next].rsp
                && after != rsp
            {
                rsp.min(after)..rsp.max(after)
            } else {
                0..0
            };
            let store = fixed_writes[at]
                .map(|(start, width)| Store {
                    span: start..start + i64::from(width.bits() / 8),
                    width,
                    bits: None,
                })
                .or_else(|| {
                    self.indexed
                        .get(&at)
                        .filter(|access| writes(access.kind))
                        .map(|access| Store {
                            span: access.entry_start..access.entry_end,
                            width: access.width,
                            bits: None,
                        })
                });
            Writes {
                clear,
                fill: self
                    .fills
                    .get(&at)
                    .map(|span| (span.clone(), Byte::Written)),
                store,
            }
        };
        let Some(memory) = Memory::analyze(
            layout,
            low..8 + WIN64_HOME_BYTES,
            changes,
            &Sweeps::new(),
            cancel,
        )?
        else {
            return Ok(false);
        };
        let initialized = |at, range| {
            memory
                .before(at, &range)
                .is_some_and(|bytes| !bytes.contains(&Byte::Uninitialized))
        };
        for (at, read) in fixed_reads.iter().enumerate() {
            cancel.check()?;
            if let Some((start, width)) = read
                && !initialized(at, *start..*start + i64::from(width.bits() / 8))
            {
                return Ok(false);
            }
        }
        for (&at, access) in &self.indexed {
            cancel.check()?;
            if matches!(access.kind, AccessKind::Read | AccessKind::ReadWrite)
                && !initialized(at, access.entry_start..access.entry_end)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

pub(in crate::ir::calls) fn private_call_fill(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    ssa: &Ssa,
    live: &Liveness,
    at: usize,
    site: &CallSite,
) -> Option<Fill> {
    // The closed byte-fill proof supplies an exact full write. Its returned
    // address belongs to this activation and must be dead after the call.
    let fill = site.byte_fill?;
    if !matches!(layout.function.instructions[at].operation, Operation::Call {
        target: Target::Direct { va }, ..
    } if va == site.target_va)
        || live.live_out(at).contains_gpr(Gpr::Rax)
    {
        return None;
    }
    let pointer = Register {
        parent: Gpr::Rcx,
        part: RegisterPart::Full64,
    };
    let result = private_fill(
        callee,
        layout,
        ssa,
        live,
        at,
        pointer,
        u64::from(fill.count),
    )?;
    let outgoing_end = callee.stack_states[at].rsp?.checked_add(WIN64_HOME_BYTES)?;
    (outgoing_end <= result.span.start).then_some(result)
}

fn private_fill(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    ssa: &Ssa,
    live: &Liveness,
    at: usize,
    pointer: Register,
    count: u64,
) -> Option<Fill> {
    if !(1..=u64::from(MAX_FILL_BYTES)).contains(&count) {
        return None;
    }
    let (start, producers) =
        private_address(layout, ssa, &callee.stack_states, None, live, (at, pointer))?;
    let span = start..start.checked_add(i64::try_from(count).ok()?)?;
    private_span(callee, at, &span).then_some(Fill { span, producers })
}

fn private_span(callee: &LocalFunction, at: usize, span: &Range<i64>) -> bool {
    span.start < span.end
        && span.end <= 0
        && callee.stack_states[at]
            .rsp
            .is_some_and(|rsp| rsp <= span.start)
}

fn matches_indexed_operand(operation: &Operation, evidence: &IndexedStackAccess) -> bool {
    let memory = Location::Memory {
        address: evidence.address,
        width: evidence.width,
    };
    match (operation, evidence.kind) {
        (
            Operation::Address {
                destination,
                address,
            },
            AccessKind::Address,
        ) => *address == evidence.address && destination.part == RegisterPart::Full64,
        (
            Operation::Move {
                source: Value::Read { location },
                ..
            },
            AccessKind::Read,
        ) => *location == memory,
        (Operation::Move { destination, .. }, AccessKind::Write)
        | (Operation::Update { destination, .. }, AccessKind::ReadWrite) => *destination == memory,
        _ => false,
    }
}

fn fixed_address(callee: &LocalFunction, at: usize) -> bool {
    let instruction = &callee.function.instructions[at];
    let Operation::Address {
        destination,
        address,
    } = instruction.operation
    else {
        return false;
    };
    if destination.part != RegisterPart::Full64
        || address.width != AddressWidth::W64
        || address.base != Some(Gpr::Rsp)
        || address.index.is_some()
    {
        return false;
    }
    let Some(rsp) = callee.stack_states[at].rsp else {
        return false;
    };
    let Some(start) = rsp.checked_add(address.displacement as i64) else {
        return false;
    };
    (rsp..0).contains(&start)
        && callee.frame.stack_slots.iter().any(|slot| {
            slot.region == StackRegion::Local
                && slot.width.is_none()
                && slot.entry_offset == start
                && slot.accesses.iter().any(|access| {
                    access.kind == AccessKind::Address && access.source == instruction.source
                })
        })
}

fn writes(kind: AccessKind) -> bool {
    matches!(kind, AccessKind::Write | AccessKind::ReadWrite)
}
