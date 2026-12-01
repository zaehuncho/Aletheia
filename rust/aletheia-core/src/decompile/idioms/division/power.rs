//! Exact shifts, masks, and sign corrections for power-of-two divisors.

use super::{DivisionIdiom, RegisterValue, Trace};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Gpr, Location, Operation, Register,
    RegisterPart, Shift, ShiftCount, Value, Width, accumulator_halves,
};

pub(crate) fn power_of_two_candidate(operation: &Operation) -> bool {
    match *operation {
        Operation::Shift {
            operator: Shift::RightLogical | Shift::RightArithmetic,
            count: ShiftCount::Immediate(_),
            ..
        }
        | Operation::SignExtendDividend { .. }
        | Operation::BitReset {
            bit: Value::Immediate { .. },
            ..
        } => true,
        Operation::Update {
            destination,
            operator: Alu::And,
            source: Value::Immediate { bits, .. },
            ..
        } => divisor(
            bits & destination.width().mask(),
            destination.width(),
            false,
        )
        .is_some(),
        _ => false,
    }
}

pub(crate) fn match_power_of_two(
    layout: &Layout<'_>,
    ssa: &Ssa,
    index: usize,
) -> Option<DivisionIdiom> {
    if layout.overlapping {
        return None;
    }
    let trace = Trace {
        layout,
        ssa,
        end: index,
        sources: vec![index],
    };
    match *trace.operation(index)? {
        Operation::Shift {
            destination: Location::Register { register },
            operator,
            count: ShiftCount::Immediate(count),
        } if count != 0 && u32::from(count) < register.part.width().bits() => {
            let width = register.part.width();
            let mask = (1u64 << count) - 1;
            let input = trace.read(index, register)?;
            let result = trace.written_result(register)?;
            match operator {
                Shift::RightLogical => finish(trace, (index, input), result, mask, false, false),
                Shift::RightArithmetic => {
                    let mut trace = trace;
                    let (dividend, _) = corrected_input(&mut trace, input, mask, width, true)?;
                    finish(trace, dividend, result, mask, true, false)
                }
                _ => None,
            }
        }
        Operation::BitReset {
            destination: register,
            bit:
                Value::Immediate {
                    bits,
                    width: index_width,
                },
        } if register.part.width() != Width::W8
            && (index_width == Width::W8 || index_width == register.part.width())
            && bits % u64::from(register.part.width().bits())
                == u64::from(register.part.width().bits() - 1) =>
        {
            let input = trace.read(index, register)?;
            let result = trace.written_result(register)?;
            let mask = register.part.width().mask() >> 1;
            finish(trace, (index, input), result, mask, false, true)
        }
        Operation::Update {
            destination: Location::Register { register },
            operator: Alu::And,
            source: Value::Immediate { width, bits },
            ..
        } if width == register.part.width() => {
            let input = trace.read(index, register)?;
            let result = trace.written_result(register)?;
            finish(
                trace,
                (index, input),
                result,
                bits & width.mask(),
                false,
                true,
            )
        }
        Operation::Update {
            destination: Location::Register { register },
            operator: Alu::Subtract,
            source:
                Value::Read {
                    location:
                        Location::Register {
                            register: correction,
                        },
                },
            ..
        } if correction.part.width() == register.part.width() => {
            let value = trace.read(index, register)?;
            let correction = trace.read(index, correction)?;
            let result = trace.written_result(register)?;
            signed_remainder(trace.clone(), value, correction, result)
                .or_else(|| signed_parity(trace, value, correction, result))
        }
        _ => None,
    }
}

/// A 32-bit MSVC residue calculation ending in two near returns. After the
/// sign-and-residue mask the positive arm returns the low bits. The negative
/// arm's decrement, high-bit fill, and increment return zero for zero residue
/// and subtract the divisor otherwise.
pub(crate) fn match_terminal_remainder(layout: &Layout<'_>) -> Option<(Register, i128)> {
    let entry = layout.function.entry_va;
    let instructions = &layout.function.instructions;
    if layout.overlapping
        || instructions.len() != 8
        || layout.va(0) != entry
        || !layout.predecessors[0].is_empty()
        || !layout.straight(0, 1)
    {
        return None;
    }
    let width = Width::W32;
    let Operation::Update {
        destination: Location::Register { register: dividend },
        operator: Alu::And,
        source: Value::Immediate {
            width: Width::W32,
            bits,
        },
        flags: FlagEffects::Logical,
    } = instructions[0].operation
    else {
        return None;
    };
    // A sole Win64 register argument has no memory or preserved-register
    // obligations when the C view replaces the two return arms.
    if dividend
        != (Register {
            parent: Gpr::Rcx,
            part: RegisterPart::Low32,
        })
    {
        return None;
    }
    let sign = 1u64 << 31;
    let mask = bits & (sign - 1);
    if bits & width.mask() != (sign | mask) {
        return None;
    }
    let divisor = divisor(mask, width, true)?;
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = instructions[1].operation
    else {
        return None;
    };
    let (positive, negative) = match condition {
        Condition::GreaterOrEqual | Condition::NoSign => (target_va, fallthrough_va),
        Condition::Less | Condition::Sign => (fallthrough_va, target_va),
        _ => return None,
    };
    let positive = layout.index(positive)?;
    let negative = layout.index(negative)?;
    let [neg_lea, neg_or, neg_inc, neg_return] = instructions.get(negative..negative + 4)? else {
        return None;
    };
    let [pos_move, pos_return] = instructions.get(positive..positive + 2)? else {
        return None;
    };
    if !layout.has_incoming(positive, &[1])
        || !layout.has_incoming(negative, &[1])
        || !layout.straight(positive, positive + 1)
        || !layout.straight(negative, negative + 3)
        || pos_return.operation != (Operation::Return { stack_adjust: 0 })
        || neg_return.operation != (Operation::Return { stack_adjust: 0 })
    {
        return None;
    }
    let eax = Register {
        parent: Gpr::Rax,
        part: RegisterPart::Low32,
    };
    let result = Location::Register { register: eax };
    let input = Location::Register { register: dividend };
    let copy = Operation::Move {
        destination: result,
        source: Value::Read { location: input },
        extend: Extend::None,
    };
    if pos_move.operation != copy
        || !matches!(neg_lea.operation, Operation::Address {
            destination,
            address: Address {
                base: Some(Gpr::Rcx), index: None, scale: 1, width: AddressWidth::W64, displacement,
            },
        } if destination == eax && displacement == u64::MAX)
        || !matches!(neg_or.operation, Operation::Update {
            destination, operator: Alu::Or, source: Value::Immediate { bits, width: Width::W32 },
            flags: FlagEffects::Logical,
        } if destination == result && bits & width.mask() == width.mask() & !mask)
        || !matches!(neg_inc.operation, Operation::Update {
            destination, operator: Alu::Add, source: Value::Immediate { bits: 1, width: Width::W32 },
            flags: FlagEffects::Arithmetic | FlagEffects::PreserveCarry,
        } if destination == result)
    {
        return None;
    }
    Some((dividend, divisor))
}

fn divisor(mask: u64, width: Width, signed: bool) -> Option<i128> {
    let divisor = i128::from(mask) + 1;
    let limit = 1i128 << (width.bits() - u32::from(signed));
    (mask != 0 && mask & mask.wrapping_add(1) == 0 && divisor < limit).then_some(divisor)
}

fn finish(
    trace: Trace<'_, '_>,
    (at, dividend): (usize, RegisterValue),
    result: RegisterValue,
    mask: u64,
    signed: bool,
    remainder: bool,
) -> Option<DivisionIdiom> {
    let divisor = divisor(mask, result.register.part.width(), signed)?;
    let mut idiom = trace.finish(dividend, at, result, divisor, signed)?;
    idiom.remainder = remainder;
    idiom.proof = "power_of_two";
    Some(idiom)
}

/// Normalize an all-zero or all-one word derived from the dividend's sign bit.
fn sign(
    trace: &mut Trace<'_, '_>,
    value: RegisterValue,
    width: Width,
) -> Option<(usize, RegisterValue)> {
    let value = trace.resolve_copies(value)?;
    let at = trace.written_at(value)?;
    let accumulator = match *trace.operation(at)? {
        Operation::SignExtendDividend { width: actual } if actual == width => {
            let (low, high) = accumulator_halves(width);
            if !reads_low_word(value.register, high) {
                return None;
            }
            low
        }
        Operation::Shift {
            destination: Location::Register { register },
            operator: Shift::RightArithmetic,
            count: ShiftCount::Immediate(count),
        } if register.part.width() == width
            && reads_low_word(value.register, register)
            && u32::from(count) == width.bits() - 1 =>
        {
            register
        }
        _ => return None,
    };
    trace.track(at)?;
    trace.resolve_read(at, trace.read(at, accumulator)?)
}

/// An operand can observe the low 32 bits of a full sign word. Conversely,
/// an AND to a 32-bit destination zero-extends its result to 64 bits.
fn reads_low_word(read: Register, written: Register) -> bool {
    read == written
        || (read.parent == written.parent
            && read.part == RegisterPart::Low32
            && written.part == RegisterPart::Full64)
}

fn masked(trace: &mut Trace<'_, '_>, value: RegisterValue) -> Option<(usize, RegisterValue, u64)> {
    let value = trace.resolve_copies(value)?;
    let at = trace.written_at(value)?;
    let Operation::Update {
        destination: Location::Register { register },
        operator: Alu::And,
        source,
        ..
    } = *trace.operation(at)?
    else {
        return None;
    };
    let width = register.part.width();
    if width != source.width() || !reads_low_word(register, value.register) {
        return None;
    }
    let bits = match source {
        Value::Immediate { bits, .. } => bits,
        Value::Read {
            location: Location::Register { register },
        } => trace.constant(trace.read(at, register)?)?,
        _ => return None,
    };
    trace.track(at)?;
    Some((at, trace.read(at, register)?, bits & width.mask()))
}

/// x + (sign(x) & (d - 1)) is the non-overflowing bias that makes an
/// arithmetic right shift round toward zero. For d=2, x - sign(x)
/// supplies the same bias using the unmasked sign word.
fn corrected_input(
    trace: &mut Trace<'_, '_>,
    value: RegisterValue,
    mask: u64,
    width: Width,
    allow_subtract: bool,
) -> Option<((usize, RegisterValue), RegisterValue)> {
    let value = trace.resolve_copies(value)?;
    let at = trace.written_at(value)?;
    let ((dividend, correction), sign_word) = match *trace.operation(at)? {
        Operation::Update {
            operator: Alu::Add, ..
        } => {
            let [left, right] = trace.update(value, Alu::Add)?;
            let (_, sign_word, found_mask) = masked(trace, right)?;
            if mask != found_mask {
                return None;
            }
            ((left, right), sign_word)
        }
        Operation::Update {
            operator: Alu::Subtract,
            ..
        } if allow_subtract && mask == 1 => {
            let [left, right] = trace.update(value, Alu::Subtract)?;
            ((left, right), right)
        }
        _ => return None,
    };
    let dividend = trace.resolve_read(at, dividend)?;
    let (_, sign_input) = sign(trace, sign_word, width)?;
    (dividend.1 == sign_input).then_some((dividend, correction))
}

/// ((x + bias) & (d - 1)) - bias, with the exact same bias at both uses.
fn signed_remainder(
    mut trace: Trace<'_, '_>,
    value: RegisterValue,
    correction: RegisterValue,
    result: RegisterValue,
) -> Option<DivisionIdiom> {
    let width = result.register.part.width();
    let (mask_at, input, mask) = masked(&mut trace, value)?;
    // The mask may be on EAX even when the preceding add was on RAX.
    let biased = trace.read(
        mask_at,
        Register {
            part: result.register.part,
            ..input.register
        },
    )?;
    let (dividend, bias) = corrected_input(&mut trace, biased, mask, width, false)?;
    if trace.resolve_copies(correction)? != trace.resolve_copies(bias)? {
        return None;
    }
    finish(trace, dividend, result, mask, true, true)
}

/// (x & 1) XOR sign, then subtract sign, gives x % 2.
fn signed_parity(
    mut trace: Trace<'_, '_>,
    value: RegisterValue,
    correction: RegisterValue,
    result: RegisterValue,
) -> Option<DivisionIdiom> {
    let value = trace.resolve_copies(value)?;
    let [left, right] = trace.update(value, Alu::Xor)?;
    if trace.resolve_copies(right)? != trace.resolve_copies(correction)? {
        return None;
    }
    let (at, masked, 1) = masked(&mut trace, left)? else {
        return None;
    };
    let input = trace.read(
        at,
        Register {
            part: result.register.part,
            ..masked.register
        },
    )?;
    let (_, input) = trace.resolve_read(at, input)?;
    let dividend = sign(&mut trace, correction, result.register.part.width())?;
    if input != dividend.1 {
        return None;
    }
    finish(trace, dividend, result, 1, true, true)
}
