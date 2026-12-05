//! Project bounded Win64 byte copies and fills with a proved private operand.

use super::{Builder, StackEvidence};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::proven_constant;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{
    closed_call_pointer_sizes,
    private_address::{normally_returning_paths, private_address},
};
use crate::ir::liveness::{self, Liveness};
use crate::ir::{Location, Operation, Register, RepeatByteOperator, Target, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

const MAX_REPEAT_BYTES: u32 = 64;

#[derive(Default)]
pub(super) struct Repeats {
    pub(super) copies: BTreeMap<u64, Copy>,
    pub(super) fills: BTreeMap<usize, Fill>,
    removed: BTreeSet<u64>,
}

pub(super) struct Copy {
    pub(super) start: i64,
    pub(super) bytes: u32,
    producers: Vec<u64>,
}

#[derive(Clone)]
pub(super) struct Fill {
    pub(super) span: Range<i64>,
    pub(super) byte: u8,
    pub(super) producers: Vec<u64>,
}

impl Repeats {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        evidence: &StackEvidence<'_>,
        live: &Liveness,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let instructions = &layout.function.instructions;
        if !instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, Operation::RepeatByte { .. }))
            || layout.overlapping
            || evidence.states.len() != instructions.len()
        {
            return Ok(Self::default());
        }
        let mut plan = Self::default();
        let mut clear_writes = BTreeSet::new();
        let mut repeats = Vec::new();
        let mut leaf = true;
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            match instruction.operation {
                Operation::RepeatByte { operator } => repeats.push((at, operator)),
                Operation::SetDirection { backwards: false } => {
                    clear_writes.insert(instruction.source.va);
                }
                Operation::Call { .. }
                | Operation::Jump {
                    target: Target::Indirect { .. },
                }
                | Operation::Unknown { .. }
                | Operation::SetDirection { backwards: true } => leaf = false,
                _ => {}
            }
        }
        if !leaf {
            return Ok(Self::default());
        }
        let unknown = if clear_writes.is_empty() {
            None
        } else {
            let Some(entry) = layout.index(layout.function.entry_va) else {
                return Ok(Self::default());
            };
            // Traverse exactly the paths that have yet to execute CLD.
            let mut pending = vec![entry];
            let mut unknown = vec![false; instructions.len()];
            while let Some(at) = pending.pop() {
                cancel.check()?;
                if !std::mem::replace(&mut unknown[at], true)
                    && !clear_writes.contains(&layout.va(at))
                {
                    pending.extend_from_slice(layout.successors(at));
                }
            }
            Some(unknown)
        };
        let returns_with_clear_df = unknown.is_none()
            && repeats
                .iter()
                .any(|&(_, op)| op == RepeatByteOperator::Fill)
            && normally_returning_paths(layout, ssa, evidence.states, cancel)?;
        let mut destinations = Vec::new();
        plan.removed = clear_writes;
        for (at, operator) in repeats {
            cancel.check()?;
            // Under the Win64 ABI DF is clear at a normal return. In a
            // DF-preserving leaf with a straight exit it has the same value
            // here. A CLD elsewhere invalidates that inference across it.
            let forward = match &unknown {
                Some(unknown) => !unknown[at],
                None if operator == RepeatByteOperator::Fill => returns_with_clear_df,
                None => matches!(
                    instructions[layout.straight_end(at)].operation,
                    Operation::Return { stack_adjust: 0 }
                ),
            };
            if !forward
                || live
                    .live_out(at)
                    .intersects(liveness::effects(&instructions[at].operation).defs)
            {
                continue;
            }
            let Some(bytes) = proven_constant(layout, ssa, at, RepeatByteOperator::COUNT)
                .and_then(|(bytes, _)| u32::try_from(bytes).ok())
                .filter(|bytes| (1..=MAX_REPEAT_BYTES).contains(bytes))
            else {
                continue;
            };
            let private_operand = match operator {
                RepeatByteOperator::Copy => operator.source(),
                RepeatByteOperator::Fill => RepeatByteOperator::DESTINATION,
            };
            let Some((start, producers)) = private_address(
                layout,
                ssa,
                evidence.states,
                Some(evidence.frame_register),
                live,
                (at, private_operand),
            ) else {
                continue;
            };
            let Some(end) = start.checked_add(i64::from(bytes)) else {
                continue;
            };
            if evidence.states[at].rsp.is_none_or(|rsp| start < rsp)
                || end > 0
                || producers
                    .iter()
                    .any(|producer| plan.removed.contains(producer))
            {
                continue;
            }
            match operator {
                RepeatByteOperator::Copy => {
                    plan.removed.extend(producers.iter().copied());
                    destinations.push((at, RepeatByteOperator::DESTINATION.parent, bytes));
                    plan.copies.insert(
                        layout.va(at),
                        Copy {
                            start,
                            bytes,
                            producers,
                        },
                    );
                }
                RepeatByteOperator::Fill => {
                    let Some((byte, _)) = proven_constant(layout, ssa, at, operator.source())
                    else {
                        continue;
                    };
                    plan.removed.extend(producers.iter().copied());
                    plan.fills.insert(
                        at,
                        Fill {
                            span: start..end,
                            byte: byte as u8,
                            producers,
                        },
                    );
                }
            }
        }
        // The destination must remain rooted in an entry object, disjoint
        // from this activation's private stack under the usual frame model.
        if plan.copies.is_empty() && plan.fills.is_empty()
            || !destinations.is_empty()
                && closed_call_pointer_sizes(
                    layout.function,
                    &destinations,
                    &|_| None,
                    &|_| false,
                    cancel,
                )?
                .is_none()
        {
            return Ok(Self::default());
        }
        Ok(plan)
    }

    pub(super) fn removes(&self, va: u64) -> bool {
        self.removed.contains(&va)
    }

    pub(super) fn represents(&self, at: usize, va: u64) -> bool {
        self.removes(va) || self.copies.contains_key(&va) || self.fills.contains_key(&at)
    }
}

impl Builder<'_> {
    pub(super) fn repeat_fill(&mut self, at: usize) -> Option<String> {
        let fill = self.repeats.fills.get(&at)?;
        self.references
            .folded
            .extend(fill.producers.iter().copied());
        self.write_fill(at)
    }

    pub(super) fn write_fill(&mut self, at: usize) -> Option<String> {
        let (buffer, start, bytes, byte) = self.stack.fill_store(at)?;
        let buffer = super::stack::buffer_name(buffer);
        let word = u64::from_le_bytes([byte; 8]);
        let mut stores = Vec::new();
        let full_bytes = bytes / 8 * 8;
        for offset in (0..full_bytes).step_by(8) {
            self.stores.insert(64);
            let offset = start + i64::from(offset);
            stores.push(format!(
                "store_u64((uint64_t)(&{buffer}[{offset}]), {word:#x}ULL)"
            ));
        }
        for offset in full_bytes..bytes {
            self.stores.insert(8);
            let offset = start + i64::from(offset);
            stores.push(format!(
                "store_u8((uint64_t)(&{buffer}[{offset}]), {byte:#x}U)"
            ));
        }
        Some(stores.join(", ") + ";")
    }

    pub(super) fn repeat_assignment(&mut self, va: u64, copy: &Copy) -> Option<String> {
        let register: Register = RepeatByteOperator::DESTINATION;
        let destination = self.value(
            va,
            Value::Read {
                location: Location::Register { register },
            },
        )?;
        self.stores.insert(8);
        self.references
            .folded
            .extend(copy.producers.iter().copied());
        let mut stores = Vec::with_capacity(copy.bytes as usize);
        let mut offset = 0;
        for (name, width) in self.stack.repeat_fields(va)? {
            for shift in (0..width.bits()).step_by(8) {
                let byte = if shift == 0 {
                    format!("(uint8_t){name}")
                } else {
                    format!("(uint8_t)({name} >> {shift})")
                };
                let address = if offset == 0 {
                    destination.clone()
                } else {
                    format!("{destination} + {offset}ULL")
                };
                stores.push(format!("store_u8({address}, {byte})"));
                offset += 1;
            }
        }
        (offset == copy.bytes).then(|| stores.join(", ") + ";")
    }
}
