//! Flag values from SHLD and SHRD at a proved nonzero count.

use crate::ir::calls::proven_constant;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::liveness::{Flag, RegSet};
use crate::ir::{Condition, DoubleShiftDirection, Operation, ShiftCount};

pub(super) const RESULT: &str = "double_shift_result";

pub(super) fn distance(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<u32> {
    let Operation::DoubleShift {
        destination,
        source,
        count,
        ..
    } = layout.function.instructions[at].operation
    else {
        return None;
    };
    if !count.valid_double_shift(destination, source) {
        return None;
    }
    let width = destination.width();
    let count = match count {
        ShiftCount::Immediate(count) => u32::from(count),
        ShiftCount::Cl => {
            let (raw, _) = proven_constant(layout, ssa, at, ShiftCount::REGISTER)?;
            u32::from(raw as u8 & ShiftCount::mask(width))
        }
    };
    (1..=width.bits()).contains(&count).then_some(count)
}

pub(super) fn defined_flags(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> RegSet {
    let Some(distance) = distance(layout, ssa, at) else {
        return RegSet::EMPTY;
    };
    let defined = RegSet::flag(Flag::Carry)
        .union(RegSet::flag(Flag::Parity))
        .union(RegSet::flag(Flag::Zero))
        .union(RegSet::flag(Flag::Sign));
    if distance == 1 {
        defined.union(RegSet::flag(Flag::Overflow))
    } else {
        defined
    }
}

// Use the hardware flag positions so a native memory helper can supply the
// same word directly after the single read-modify-write.
pub(super) fn flag_word(
    original: &str,
    bits: u32,
    direction: DoubleShiftDirection,
    distance: u32,
    live: RegSet,
) -> String {
    let mut terms = Vec::new();
    if live.intersects(RegSet::flag(Flag::Carry)) {
        let offset = match direction {
            DoubleShiftDirection::Left => bits - distance,
            DoubleShiftDirection::Right => distance - 1,
        };
        terms.push(format!("(((uint64_t)({original}) >> {offset}) & 1u)"));
    }
    if live.intersects(RegSet::flag(Flag::Zero)) {
        terms.push(format!("((uint32_t)({RESULT} == 0) << 6)"));
    }
    if live.intersects(RegSet::flag(Flag::Sign)) {
        terms.push(format!("((({RESULT} >> {}) & 1u) << 7)", bits - 1));
    }
    if live.intersects(RegSet::flag(Flag::Parity)) {
        // XOR the byte's two nibbles, then test their even parity.
        terms.push(format!(
            "(((0x9669u >> (({RESULT} ^ ({RESULT} >> 4)) & 15u)) & 1u) << 2)"
        ));
    }
    if live.intersects(RegSet::flag(Flag::Overflow)) {
        terms.push(format!(
            "(((((uint64_t)({original}) ^ {RESULT}) >> {}) & 1u) << 11)",
            bits - 1
        ));
    }
    terms.join(" | ")
}

pub(super) fn flag_test(flags: &str, mask: u32, inverted: bool) -> String {
    let relation = if inverted { "==" } else { "!=" };
    format!("({flags} & {mask}u) {relation} 0u")
}

pub(super) fn condition(flags: &str, condition: Condition) -> String {
    use Condition::*;
    let flag_test = |mask, inverted| flag_test(flags, mask, inverted);
    let signed = format!("((({flags} >> 7) ^ ({flags} >> 11)) & 1u)");
    match condition {
        Overflow => flag_test(0x800, false),
        NoOverflow => flag_test(0x800, true),
        Below => flag_test(1, false),
        AboveOrEqual => flag_test(1, true),
        Equal => flag_test(0x40, false),
        NotEqual => flag_test(0x40, true),
        BelowOrEqual => flag_test(0x41, false),
        Above => flag_test(0x41, true),
        Sign => flag_test(0x80, false),
        NoSign => flag_test(0x80, true),
        Parity => flag_test(4, false),
        NoParity => flag_test(4, true),
        Less => format!("{signed} != 0u"),
        GreaterOrEqual => format!("{signed} == 0u"),
        LessOrEqual => format!("({signed} != 0u || {})", flag_test(0x40, false)),
        Greater => format!("({signed} == 0u && {})", flag_test(0x40, true)),
    }
}
