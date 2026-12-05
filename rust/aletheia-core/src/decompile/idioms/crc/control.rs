//! Closed control flow for a byte loop with an optional bit-counter loop.

use super::{EAX, bits, register};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Alu, BitwiseUnary, Condition, Extend, FlagEffects, Instruction, Location, Operation, Register,
    RegisterPart, Value, Width,
};

#[derive(Clone, Copy)]
pub(super) struct Inner {
    pub head: usize,
    pub latch: usize,
    pub counter: Register,
}

pub(super) struct Loop {
    pub guard: usize,
    pub head: usize,
    pub latch: usize,
    pub cursor: Register,
    pub length: Register,
    pub accumulator: Register,
    pub final_invert_va: u64,
    pub inner: Option<Inner>,
}

impl Loop {
    pub fn find(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Option<Self>, Cancelled> {
        let ir = layout.function;
        let code = &ir.instructions;
        let Some((invert, accumulator)) = return_complement(code) else {
            return Ok(None);
        };
        if layout.overlapping
            || !ir.jump_tables.is_empty()
            || !ir.indirect_targets.is_empty()
            || !ir.call_effects.is_empty()
            || !ir.shortcut_reads.is_empty()
            || ir.seh.is_some()
            || ir.cxx_eh.is_some()
            || code.first().map(|row| row.source.va) != Some(ir.entry_va)
        {
            return Ok(None);
        }
        let mut branches = Vec::with_capacity(3);
        for (index, row) in code.iter().enumerate() {
            cancel.check()?;
            if matches!(row.operation, Operation::Branch { .. }) {
                if branches.len() == 3 {
                    return Ok(None);
                }
                branches.push(index);
            }
        }
        let Some(shape) = Self::connect(layout, &branches, invert, accumulator) else {
            return Ok(None);
        };
        for (at, incoming) in layout.predecessors.iter().enumerate() {
            cancel.check()?;
            let valid = match at {
                0 => incoming.is_empty(),
                at if at == shape.head => layout.has_incoming(at, &[at - 1, shape.latch]),
                at if at == shape.latch + 1 => layout.has_incoming(at, &[shape.guard, shape.latch]),
                at => {
                    if let Some(inner) = shape.inner.filter(|inner| at == inner.head) {
                        layout.has_incoming(at, &[at - 1, inner.latch])
                    } else {
                        layout.has_incoming(at, &[at - 1])
                    }
                }
            };
            let linear = at + 1 == code.len() || branches.contains(&at) || layout.falls_through(at);
            if !valid || !linear {
                return Ok(None);
            }
        }
        Ok(Some(shape))
    }

    fn connect(
        layout: &Layout<'_>,
        branches: &[usize],
        invert: usize,
        accumulator: Register,
    ) -> Option<Self> {
        let (guard, nested, latch) = match *branches {
            [guard, latch] => (guard, None, latch),
            [guard, inner, latch] => (guard, Some(inner), latch),
            _ => return None,
        };
        let (exit, fallthrough) = branch(layout, guard, Condition::Equal)?;
        let (head, end) = branch(layout, latch, Condition::Below)?;
        let code = &layout.function.instructions;
        if guard == 0
            || fallthrough != guard + 1
            || fallthrough > head
            || head >= latch - 1
            || end != exit
            || exit != latch + 1
            || exit > invert
            || !nops(&code[fallthrough..head])
            || !nops(&code[exit..invert])
        {
            return None;
        }
        let Operation::Compare {
            left,
            operator: Alu::Subtract,
            right,
            flags: FlagEffects::Arithmetic,
        } = code[latch - 1].operation
        else {
            return None;
        };
        let (cursor, length) = (register(left)?, register(right)?);
        if cursor.part != RegisterPart::Full64 || length.part != RegisterPart::Full64 {
            return None;
        }
        let inner = match nested {
            Some(at) => Some(inner(layout, head, at, latch)?),
            None => None,
        };
        Some(Self {
            guard,
            head,
            latch,
            cursor,
            length,
            accumulator,
            final_invert_va: code[invert].source.va,
            inner,
        })
    }
}

fn branch(layout: &Layout<'_>, at: usize, expected: Condition) -> Option<(usize, usize)> {
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = layout.function.instructions[at].operation
    else {
        return None;
    };
    (condition == expected).then_some((layout.index(target_va)?, layout.index(fallthrough_va)?))
}

fn inner(layout: &Layout<'_>, byte_head: usize, latch: usize, outer_latch: usize) -> Option<Inner> {
    let (head, end) = branch(layout, latch, Condition::NotEqual)?;
    if head <= byte_head || head >= latch - 1 || end != latch + 1 || end >= outer_latch - 1 {
        return None;
    }
    let Operation::Update {
        destination: Location::Register { register: counter },
        operator: Alu::Subtract,
        source,
        flags: FlagEffects::Arithmetic,
    } = layout.function.instructions[latch - 1].operation
    else {
        return None;
    };
    (matches!(counter.part, RegisterPart::Low32 | RegisterPart::Full64)
        && bits(source, counter.part.width()) == Some(1))
    .then_some(Inner {
        head,
        latch,
        counter,
    })
}

fn return_complement(code: &[Instruction]) -> Option<(usize, Register)> {
    let (ret, body) = code.split_last()?;
    if !matches!(ret.operation, Operation::Return { stack_adjust: 0 }) {
        return None;
    }
    let mut suffix = body
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, row)| !matches!(row.operation, Operation::Nop));
    let (mut at, mut row) = suffix.next()?;
    let expected = match row.operation {
        Operation::Move {
            destination: Location::Register { register: EAX },
            source,
            extend: Extend::None,
        } => {
            (at, row) = suffix.next()?;
            register(source)?
        }
        _ => EAX,
    };
    let Operation::BitNot {
        destination,
        operator: BitwiseUnary::Not,
    } = row.operation
    else {
        return None;
    };
    (destination == expected && destination.part == RegisterPart::Low32)
        .then_some((at, destination))
}

fn nops(code: &[Instruction]) -> bool {
    code.iter()
        .all(|row| matches!(row.operation, Operation::Nop))
}

pub(super) fn zero_guard(operation: &Operation) -> Option<Value> {
    match *operation {
        Operation::Compare {
            left,
            operator: Alu::And,
            right,
            flags: FlagEffects::Logical,
        } if left.width() == Width::W64 && left == right => Some(left),
        Operation::Compare {
            left,
            operator: Alu::Subtract,
            right,
            flags: FlagEffects::Arithmetic,
        } if left.width() == Width::W64 && bits(right, Width::W64) == Some(0) => Some(left),
        _ => None,
    }
}
