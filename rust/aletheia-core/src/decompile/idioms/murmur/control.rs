//! Check the entry guard, counter arithmetic, tail selection, and return.

use super::{
    Evidence, FIRST_FINAL_FACTOR, HashConstant, MurmurLoop, SECOND_FINAL_FACTOR, bits, constant,
    full, low, recurrence, reg,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Instruction, Location,
    Operation, Register, RegisterPart, Shift, ShiftCount, Width,
};

pub(super) struct Shape {
    head: usize,
    latch: usize,
}

impl Shape {
    pub fn find(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Option<Self>, Cancelled> {
        let ir = layout.function;
        let code = &ir.instructions;
        if layout.overlapping
            || !ir.jump_tables.is_empty()
            || !ir.indirect_targets.is_empty()
            || !ir.call_effects.is_empty()
            || !ir.shortcut_reads.is_empty()
            || ir.seh.is_some()
            || ir.cxx_eh.is_some()
            || code.first().map(|row| row.source.va) != Some(ir.entry_va)
            || !code
                .last()
                .is_some_and(|row| matches!(row.operation, Operation::Return { stack_adjust: 0 }))
        {
            return Ok(None);
        }
        let mut latch = None;
        let mut final_multiply = false;
        for (at, row) in code.iter().enumerate() {
            cancel.check()?;
            match row.operation {
                Operation::Branch {
                    target_va,
                    fallthrough_va,
                    ..
                } => {
                    let (Some(target), Some(fallthrough)) =
                        (layout.index(target_va), layout.index(fallthrough_va))
                    else {
                        return Ok(None);
                    };
                    if at + 1 != fallthrough
                        || row.source.next_va() != Some(fallthrough_va)
                        || (target <= at && latch.replace((target, at)).is_some())
                    {
                        return Ok(None);
                    }
                }
                Operation::Return { .. } if at + 1 == code.len() => {}
                _ if !layout.falls_through(at) => return Ok(None),
                Operation::Multiply { right, .. } => {
                    final_multiply |= bits(right, Width::W32) == Some(SECOND_FINAL_FACTOR);
                }
                _ => {}
            }
        }
        Ok(latch
            .filter(|&(head, latch)| final_multiply && head + 1 < latch)
            .map(|(head, latch)| Self { head, latch }))
    }
}

pub(super) struct Live {
    pub data: Gpr,
    pub rounded: Gpr,
    pub zero: Gpr,
    pub pointer: Gpr,
    pub counter: Gpr,
}

impl Live {
    pub fn scratch(&self, reg: Gpr) -> bool {
        volatile(reg)
            && ![
                self.data,
                self.rounded,
                self.zero,
                self.pointer,
                self.counter,
                Gpr::Rdx,
            ]
            .contains(&reg)
    }

    pub fn tail_scratch(&self, reg: Gpr) -> bool {
        volatile(reg) && ![self.data, self.rounded, Gpr::Rdx].contains(&reg)
    }
}

pub(super) fn prove(layout: &Layout<'_>, shape: &Shape) -> Option<MurmurLoop> {
    let code = &layout.function.instructions;
    let tail_start = shape.latch.checked_add(1)?;
    let mut entry = Rows::new(&code[..shape.head]);
    let mut evidence = Evidence::default();
    let (live, seed) = prologue(&mut entry, code[tail_start].source.va, &mut evidence)?;
    entry.done()?;
    let Operation::Branch {
        condition: Condition::NotEqual,
        target_va,
        fallthrough_va,
    } = code[shape.latch].operation
    else {
        return None;
    };
    if target_va != code[shape.head].source.va || fallthrough_va != code[tail_start].source.va {
        return None;
    }
    arithmetic(
        &code[shape.latch - 1],
        full(live.counter),
        Alu::Subtract,
        1,
        Some(FlagEffects::Arithmetic),
    )?;
    recurrence::block(&code[shape.head..shape.latch - 1], &live, &mut evidence)?;

    let mut tail = Rows::new(&code[tail_start..]);
    let selector = code[tail_start].source.va;
    let (read_first, read_second, join) = select_tail(&mut tail, &live)?;
    let join = layout.index(join)?;
    let start = tail_start + tail.position;
    let (one, two) = (layout.index(read_first)?, layout.index(read_second)?);
    if !(start <= two && two < one && one < join) {
        return None;
    }
    for (at, remainder) in [(one, 1), (two, 2), (start, 3)] {
        recurrence::tail(&code[at..join], &live, remainder, &mut evidence)?;
    }
    let finalizer_va = finalize(&code[join..], &mut evidence)?;
    evidence.constants.sort_by_key(|item| item.va);
    evidence.tail_loads.sort_unstable();
    Some(MurmurLoop {
        seed,
        constants: evidence.constants,
        block_load_sites: evidence.block_loads,
        block_back_edge_va: code[shape.latch].source.va,
        tail_selector_va: selector,
        tail_load_sites: evidence.tail_loads,
        finalizer_va,
    })
}

fn prologue(
    rows: &mut Rows<'_>,
    exit: u64,
    evidence: &mut Evidence,
) -> Option<(Live, HashConstant)> {
    saved(rows.next()?, Gpr::Rbx, 8)?;
    saved(rows.next()?, Gpr::Rdi, 16)?;
    let seed = rows.next()?;
    let Operation::Update {
        destination: Location::Register { register: zero },
        operator: Alu::Xor,
        source,
        ..
    } = seed.operation
    else {
        return None;
    };
    if zero.part != RegisterPart::Low32
        || reg(source)? != zero
        || !volatile(zero.parent)
        || [Gpr::Rcx, Gpr::Rdx].contains(&zero.parent)
    {
        return None;
    }
    let rounded = moved(rows.next()?, full(Gpr::Rdx))?.parent;
    let data = moved(rows.next()?, full(Gpr::Rcx))?.parent;
    if !volatile(rounded)
        || [Gpr::Rcx, Gpr::Rdx, zero.parent].contains(&rounded)
        || !(volatile(data) || data == Gpr::Rdi)
        || [Gpr::Rcx, Gpr::Rdx, rounded, zero.parent].contains(&data)
        || moved(rows.next()?, zero)? != low(Gpr::Rbx)
    {
        return None;
    }
    let align = rows.next()?;
    arithmetic(
        align,
        full(rounded),
        Alu::And,
        !3,
        Some(FlagEffects::Logical),
    )?;
    let guard = rows.next()?;
    if align.source.next_va()? != guard.source.va || branch(guard, Condition::BelowOrEqual)? != exit
    {
        return None;
    }
    let counter = addressed(rows.next()?, rounded, -1)?;
    if !volatile(counter) || [Gpr::Rcx, Gpr::Rdx, rounded, data, zero.parent].contains(&counter) {
        return None;
    }
    shifted(rows.next()?, full(counter), Shift::RightLogical, 2)?;
    let pointer = addressed(rows.next()?, Gpr::Rcx, 2)?;
    if !(volatile(pointer) || pointer == Gpr::Rdi)
        || [Gpr::Rdx, rounded, data, zero.parent, counter].contains(&pointer)
    {
        return None;
    }
    arithmetic(rows.next()?, full(counter), Alu::Add, 1, None)?;
    evidence.constant(!3, align.source.va);
    Some((
        Live {
            data,
            rounded,
            zero: zero.parent,
            pointer,
            counter,
        },
        constant(0, seed.source.va),
    ))
}

fn select_tail(rows: &mut Rows<'_>, live: &Live) -> Option<(u64, u64, u64)> {
    let selector = moved(rows.next()?, full(Gpr::Rdx))?;
    if !live.tail_scratch(selector.parent) || selector.parent == live.zero {
        return None;
    }
    // A Low32 write clears the high half. Subsequent 64-bit subtracts
    // therefore start at exactly length % 4, including for large inputs.
    arithmetic(
        rows.next()?,
        low(selector.parent),
        Alu::And,
        3,
        Some(FlagEffects::Logical),
    )?;
    arithmetic(
        rows.next()?,
        selector,
        Alu::Subtract,
        1,
        Some(FlagEffects::Arithmetic),
    )?;
    let one = branch(rows.next()?, Condition::Equal)?;
    arithmetic(
        rows.next()?,
        selector,
        Alu::Subtract,
        1,
        Some(FlagEffects::Arithmetic),
    )?;
    let two = branch(rows.next()?, Condition::Equal)?;
    let Operation::Compare {
        left,
        operator: Alu::Subtract,
        right,
        flags: FlagEffects::Arithmetic,
    } = rows.next()?.operation
    else {
        return None;
    };
    if reg(left)? != selector || bits(right, Width::W64) != Some(1) {
        return None;
    }
    let join = branch(rows.next()?, Condition::NotEqual)?;
    Some((one, two, join))
}

fn finalize(code: &[Instruction], evidence: &mut Evidence) -> Option<u64> {
    let mut rows = Rows::new(code);
    restored(rows.next()?, Gpr::Rdi, 16)?;
    let length_mix = rows.next()?;
    xor(length_mix, low(Gpr::Rdx), low(Gpr::Rbx))?;
    restored(rows.next()?, Gpr::Rbx, 8)?;
    let first = mix_shift(&mut rows, low(Gpr::Rdx), 16, evidence)?;
    let first = final_multiply(rows.next()?, first, FIRST_FINAL_FACTOR, evidence)?;
    let second = mix_shift(&mut rows, first, 13, evidence)?;
    let second = final_multiply(rows.next()?, second, SECOND_FINAL_FACTOR, evidence)?;
    if mix_shift(&mut rows, second, 16, evidence)? != low(Gpr::Rax)
        || !matches!(
            rows.next()?.operation,
            Operation::Return { stack_adjust: 0 }
        )
    {
        return None;
    }
    rows.done()?;
    Some(length_mix.source.va)
}

fn mix_shift(
    rows: &mut Rows<'_>,
    source: Register,
    count: u8,
    evidence: &mut Evidence,
) -> Option<Register> {
    let temp = moved(rows.next()?, source)?;
    if temp == source || !volatile(temp.parent) {
        return None;
    }
    let shift = rows.next()?;
    shifted(shift, temp, Shift::RightLogical, count)?;
    evidence.constant(u64::from(count), shift.source.va);
    xor(rows.next()?, temp, source)?;
    Some(temp)
}

fn final_multiply(
    row: &Instruction,
    source: Register,
    factor: u64,
    evidence: &mut Evidence,
) -> Option<Register> {
    let Operation::Multiply {
        destination,
        left,
        right,
    } = row.operation
    else {
        return None;
    };
    if destination.part != RegisterPart::Low32
        || !volatile(destination.parent)
        || reg(left)? != source
        || bits(right, Width::W32) != Some(factor)
    {
        return None;
    }
    evidence.constant(factor, row.source.va);
    Some(destination)
}

fn saved(row: &Instruction, expected: Gpr, slot: u64) -> Option<()> {
    let Operation::Move {
        destination,
        source,
        extend: Extend::None,
    } = row.operation
    else {
        return None;
    };
    (destination == home(slot) && reg(source)? == full(expected)).then_some(())
}

fn restored(row: &Instruction, expected: Gpr, slot: u64) -> Option<()> {
    let Operation::Move {
        destination: Location::Register { register },
        source: crate::ir::Value::Read { location },
        extend: Extend::None,
    } = row.operation
    else {
        return None;
    };
    (location == home(slot) && register == full(expected)).then_some(())
}

fn home(slot: u64) -> Location {
    Location::Memory {
        address: Address {
            width: AddressWidth::W64,
            base: Some(Gpr::Rsp),
            index: None,
            scale: 1,
            displacement: slot,
        },
        width: Width::W64,
    }
}

fn moved(row: &Instruction, source: Register) -> Option<Register> {
    let Operation::Move {
        destination: Location::Register { register },
        source: from,
        extend: Extend::None,
    } = row.operation
    else {
        return None;
    };
    (reg(from)? == source && register.part == source.part).then_some(register)
}

fn addressed(row: &Instruction, base: Gpr, displacement: i64) -> Option<Gpr> {
    let Operation::Address {
        destination,
        address:
            Address {
                width: AddressWidth::W64,
                base: Some(actual),
                index: None,
                scale: 1,
                displacement: offset,
            },
    } = row.operation
    else {
        return None;
    };
    (destination.part == RegisterPart::Full64 && actual == base && offset as i64 == displacement)
        .then_some(destination.parent)
}

fn arithmetic(
    row: &Instruction,
    expected: Register,
    alu: Alu,
    immediate: u64,
    effects: Option<FlagEffects>,
) -> Option<()> {
    let Operation::Update {
        destination: Location::Register { register },
        operator,
        source,
        flags,
    } = row.operation
    else {
        return None;
    };
    (register == expected
        && operator == alu
        && bits(source, expected.part.width()) == Some(immediate)
        && effects.is_none_or(|value| flags == value))
    .then_some(())
}

fn shifted(row: &Instruction, expected: Register, shift: Shift, amount: u8) -> Option<()> {
    let Operation::Shift {
        destination: Location::Register { register },
        operator,
        count: ShiftCount::Immediate(count),
    } = row.operation
    else {
        return None;
    };
    (register == expected && operator == shift && amount == count).then_some(())
}

fn xor(row: &Instruction, destination: Register, from: Register) -> Option<()> {
    let Operation::Update {
        destination: Location::Register { register },
        operator: Alu::Xor,
        source,
        ..
    } = row.operation
    else {
        return None;
    };
    (register == destination && reg(source)? == from).then_some(())
}

fn branch(row: &Instruction, expected: Condition) -> Option<u64> {
    let Operation::Branch {
        condition,
        target_va,
        ..
    } = row.operation
    else {
        return None;
    };
    (condition == expected).then_some(target_va)
}

fn volatile(reg: Gpr) -> bool {
    matches!(
        reg,
        Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9 | Gpr::R10 | Gpr::R11
    )
}

struct Rows<'a> {
    code: &'a [Instruction],
    position: usize,
}

impl<'a> Rows<'a> {
    fn new(code: &'a [Instruction]) -> Self {
        Self { code, position: 0 }
    }

    fn next(&mut self) -> Option<&'a Instruction> {
        while let Some(row) = self.code.get(self.position) {
            self.position += 1;
            if !matches!(row.operation, Operation::Nop) {
                return Some(row);
            }
        }
        None
    }

    fn done(&mut self) -> Option<()> {
        self.next().is_none().then_some(())
    }
}
