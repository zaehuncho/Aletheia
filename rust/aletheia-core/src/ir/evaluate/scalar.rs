//! SSE and AVX floating-point lanes with a modeled MXCSR environment.

use super::{
    EmbeddedRounding, F16Rounding, FloatPredicate, FloatToIntegerRounding, FmaOperator, FmaOrder,
    PackedConversion, ScalarCompareMode, ScalarOperator, ScalarWidth, VectorWidth, Width,
    YMM_BYTES,
};
use std::cmp::Ordering;
use std::ops::Range;

pub(super) const RESET_MXCSR: u16 = 0x1f80;
pub(super) const EXCEPTIONS: u16 = 0x3f;
const INVALID: u16 = 1;
const DENORMAL: u16 = 1 << 1;
const DIVIDE_BY_ZERO: u16 = 1 << 2;
const OVERFLOW: u16 = 1 << 3;
const UNDERFLOW: u16 = 1 << 4;
const PRECISION: u16 = 1 << 5;
const DAZ: u16 = 1 << 6;
const FTZ: u16 = 1 << 15;

pub(super) fn masks(mxcsr: u16) -> u16 {
    (mxcsr >> 7) & EXCEPTIONS
}

pub(super) fn mxcsr_with_sae(mxcsr: u16, rounding: EmbeddedRounding) -> u16 {
    let rc = match Rounding::embedded(rounding) {
        Rounding::Nearest => 0,
        Rounding::Down => 1,
        Rounding::Up => 2,
        Rounding::Zero => 3,
    };
    // SAE computes with masked exceptions and never commits their status.
    (mxcsr & !(3 << 13)) | RESET_MXCSR | (rc << 13)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rounding {
    Nearest,
    Down,
    Up,
    Zero,
}

impl Rounding {
    fn from_mxcsr(mxcsr: u16) -> Self {
        match (mxcsr >> 13) & 3 {
            0 => Self::Nearest,
            1 => Self::Down,
            2 => Self::Up,
            _ => Self::Zero,
        }
    }

    fn embedded(rounding: EmbeddedRounding) -> Self {
        match rounding {
            EmbeddedRounding::NearestEven => Self::Nearest,
            EmbeddedRounding::Down => Self::Down,
            EmbeddedRounding::Up => Self::Up,
            EmbeddedRounding::TowardZero => Self::Zero,
        }
    }

    fn away_from_zero(self, sign: bool) -> bool {
        matches!((self, sign), (Self::Down, true) | (Self::Up, false))
    }

    fn round(self, bits: u128, shift: i32, sign: bool) -> (u128, bool) {
        if shift <= 0 {
            return (bits << -shift, false);
        }
        let truncated = bits.checked_shr(shift as u32).unwrap_or(0);
        let lost = bits ^ truncated.checked_shl(shift as u32).unwrap_or(0);
        let increment = if self == Self::Nearest {
            1u128
                .checked_shl((shift - 1) as u32)
                .is_some_and(|half| lost > half || (lost == half && truncated & 1 != 0))
        } else {
            lost != 0 && self.away_from_zero(sign)
        };
        (truncated + u128::from(increment), lost != 0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Zero,
    Subnormal,
    Normal,
    Infinity,
    QuietNan,
    SignalingNan,
}

impl Class {
    fn nan(self) -> bool {
        matches!(self, Self::QuietNan | Self::SignalingNan)
    }
}

struct Format {
    fraction: u32,
    exponent_bits: u32,
}

impl Format {
    const BINARY16: Self = Self {
        fraction: 10,
        exponent_bits: 5,
    };

    fn from_width(width: ScalarWidth) -> Self {
        match width {
            ScalarWidth::W32 => Self {
                fraction: 23,
                exponent_bits: 8,
            },
            ScalarWidth::W64 => Self {
                fraction: 52,
                exponent_bits: 11,
            },
        }
    }

    fn sign_mask(&self) -> u64 {
        1 << (self.fraction + self.exponent_bits)
    }

    fn infinity(&self) -> u64 {
        ((1 << self.exponent_bits) - 1) << self.fraction
    }

    fn quiet_bit(&self) -> u64 {
        1 << (self.fraction - 1)
    }

    fn indefinite(&self) -> u64 {
        self.sign_mask() | self.infinity() | self.quiet_bit()
    }

    fn bias(&self) -> i32 {
        (1 << (self.exponent_bits - 1)) - 1
    }

    fn classify(&self, bits: u64) -> Class {
        let magnitude = bits & !self.sign_mask();
        match magnitude {
            0 => Class::Zero,
            magnitude if magnitude < (1 << self.fraction) => Class::Subnormal,
            magnitude if magnitude < self.infinity() => Class::Normal,
            magnitude if magnitude == self.infinity() => Class::Infinity,
            magnitude if magnitude & self.quiet_bit() != 0 => Class::QuietNan,
            _ => Class::SignalingNan,
        }
    }

    fn apply_daz(&self, bits: u64, class: Class, mxcsr: u16) -> (u64, Class) {
        if mxcsr & DAZ != 0 && class == Class::Subnormal {
            (bits & self.sign_mask(), Class::Zero)
        } else {
            (bits, class)
        }
    }

    fn order(&self, lhs: u64, rhs: u64) -> Ordering {
        let mask = self.sign_mask();
        let left_sign = lhs & mask;
        let right_sign = rhs & mask;
        if (lhs | rhs) & !mask == 0 {
            Ordering::Equal
        } else if left_sign != right_sign {
            right_sign.cmp(&left_sign)
        } else if left_sign != 0 {
            rhs.cmp(&lhs)
        } else {
            lhs.cmp(&rhs)
        }
    }

    fn finite(&self, bits: u64) -> Finite {
        let raw_exponent = ((bits & self.infinity()) >> self.fraction) as i32;
        let significand = u128::from(
            (bits & ((1 << self.fraction) - 1)) | (u64::from(raw_exponent != 0) << self.fraction),
        );
        let sign = bits & self.sign_mask() != 0;
        if significand == 0 {
            return Finite {
                sign,
                significand,
                exponent: 0,
            };
        }
        let shift = self.fraction - (127 - significand.leading_zeros());
        Finite {
            sign,
            significand: significand << shift,
            exponent: raw_exponent.max(1) - self.bias() - self.fraction as i32 - shift as i32,
        }
    }

    fn finish(&self, value: Finite, round: Rounding, mxcsr: u16) -> (u64, u16) {
        self.finish_with_precision(value, round, mxcsr, false)
    }

    fn finish_with_precision(
        &self,
        value: Finite,
        round: Rounding,
        mxcsr: u16,
        keep_trap_precision: bool,
    ) -> (u64, u16) {
        let sign_bits = if value.sign { self.sign_mask() } else { 0 };
        if value.significand == 0 {
            return (sign_bits, 0);
        }
        let fraction = self.fraction as i32;
        let shift = 127 - value.significand.leading_zeros() as i32 - fraction;
        let (mut significand, inexact) = round.round(value.significand, shift, value.sign);
        let mut exponent = value.exponent + shift + fraction;
        let hidden = 1u128 << self.fraction;
        if significand == hidden * 2 {
            significand >>= 1;
            exponent += 1;
        }
        // F16C reports precision from rounding at an unbounded exponent
        // even when an unmasked range exception prevents the write.
        let trap_precision = if keep_trap_precision && inexact {
            PRECISION
        } else {
            0
        };
        if exponent > self.bias() {
            let magnitude = if round == Rounding::Nearest || round.away_from_zero(value.sign) {
                self.infinity()
            } else {
                self.infinity() - 1
            };
            let precision = if masks(mxcsr) & OVERFLOW == 0 {
                trap_precision
            } else {
                PRECISION
            };
            return (sign_bits | magnitude, OVERFLOW | precision);
        }
        let minimum = 1 - self.bias();
        if exponent < minimum {
            if masks(mxcsr) & UNDERFLOW == 0 {
                return (sign_bits, UNDERFLOW | trap_precision);
            }
            if mxcsr & FTZ != 0 {
                return (sign_bits, UNDERFLOW | PRECISION);
            }
            // Round the original value directly to the subnormal grid to avoid double rounding.
            let (subnormal, inexact) = round.round(
                value.significand,
                minimum - fraction - value.exponent,
                value.sign,
            );
            return (
                sign_bits | subnormal as u64,
                if inexact { UNDERFLOW | PRECISION } else { 0 },
            );
        }
        let biased = ((exponent + self.bias()) as u64) << self.fraction;
        (
            sign_bits | biased | (significand - hidden) as u64,
            if inexact { PRECISION } else { 0 },
        )
    }

    fn convert_special(&self, bits: u64, class: Class, destination: &Self) -> Option<(u64, u16)> {
        let sign = if bits & self.sign_mask() != 0 {
            destination.sign_mask()
        } else {
            0
        };
        if class.nan() {
            let fraction = bits & ((1 << self.fraction) - 1);
            let payload = if destination.fraction > self.fraction {
                fraction << (destination.fraction - self.fraction)
            } else {
                fraction >> (self.fraction - destination.fraction)
            };
            let exceptions = if class == Class::SignalingNan {
                INVALID
            } else {
                0
            };
            Some((
                sign | destination.infinity() | destination.quiet_bit() | payload,
                exceptions,
            ))
        } else if class == Class::Infinity {
            Some((sign | destination.infinity(), 0))
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
struct Finite {
    sign: bool,
    significand: u128,
    // The significand is an integer and its least significant bit has this exponent.
    exponent: i32,
}

impl Finite {
    fn normalize_to(self, leading_bit: u32) -> Self {
        if self.significand == 0 {
            return self;
        }
        let shift = leading_bit - (127 - self.significand.leading_zeros());
        Self {
            significand: self.significand << shift,
            exponent: self.exponent - shift as i32,
            ..self
        }
    }

    fn add(self, other: Self, round: Rounding) -> Self {
        if self.significand == 0 || other.significand == 0 {
            if self.significand != 0 {
                return self;
            }
            if other.significand != 0 {
                return other;
            }
            return Self {
                sign: if self.sign == other.sign {
                    self.sign
                } else {
                    round == Rounding::Down
                },
                ..self
            };
        }
        let (larger, smaller) =
            if (self.exponent, self.significand) >= (other.exponent, other.significand) {
                (self, other)
            } else {
                (other, self)
            };
        // Keep guard, round and sticky bits when aligning the smaller operand.
        let shift = (larger.exponent - smaller.exponent) as u32;
        let lower = smaller.significand << 3;
        let aligned = lower.checked_shr(shift).unwrap_or(0);
        let jammed = aligned | u128::from(aligned.checked_shl(shift).unwrap_or(0) != lower);
        let upper = larger.significand << 3;
        let significand = if self.sign == other.sign {
            upper + jammed
        } else {
            upper - jammed
        };
        Self {
            sign: if significand == 0 {
                round == Rounding::Down
            } else {
                larger.sign
            },
            significand,
            exponent: larger.exponent - 3,
        }
    }
}

pub(super) fn arithmetic(
    operator: ScalarOperator,
    width: ScalarWidth,
    lhs: u64,
    mut rhs: u64,
    mxcsr: u16,
) -> (u64, u16) {
    use {Class::*, ScalarOperator::*};
    let format = Format::from_width(width);
    let left = format.classify(lhs);
    let right = format.classify(rhs);
    if matches!(operator, Minimum | Maximum) {
        let (lhs, left) = format.apply_daz(lhs, left, mxcsr);
        let (rhs, right) = format.apply_daz(rhs, right, mxcsr);
        if left.nan() || right.nan() {
            return (rhs, INVALID);
        }
        let preferred = if operator == Minimum {
            Ordering::Less
        } else {
            Ordering::Greater
        };
        let result = if format.order(lhs, rhs) == preferred {
            lhs
        } else {
            rhs
        };
        let exceptions = if left == Subnormal || right == Subnormal {
            DENORMAL
        } else {
            0
        };
        return (result, exceptions);
    }
    if left.nan() || right.nan() {
        let nan = if left.nan() { lhs } else { rhs };
        let flags = if left == SignalingNan || right == SignalingNan {
            INVALID
        } else {
            0
        };
        return (nan | format.quiet_bit(), flags);
    }
    let sign_mask = format.sign_mask();
    if operator == Subtract {
        rhs ^= sign_mask;
    }
    let (lhs, left) = format.apply_daz(lhs, left, mxcsr);
    let (rhs, right) = format.apply_daz(rhs, right, mxcsr);
    let signed = (lhs ^ rhs) & sign_mask;
    let invalid = match (operator, left, right) {
        (Add | Subtract, Infinity, Infinity) => signed != 0,
        (Multiply, Infinity, Zero)
        | (Multiply, Zero, Infinity)
        | (Divide, Infinity, Infinity)
        | (Divide, Zero, Zero) => true,
        _ => false,
    };
    if invalid {
        return (format.indefinite(), INVALID);
    }
    if operator == Divide && left != Infinity && right == Zero {
        return (signed | format.infinity(), DIVIDE_BY_ZERO);
    }
    let flags = if left == Subnormal || right == Subnormal {
        DENORMAL
    } else {
        0
    };
    if flags & !masks(mxcsr) != 0 {
        return (0, flags);
    }
    let special = match (operator, left, right) {
        (Add | Subtract, Infinity, _) => Some(lhs),
        (Add | Subtract, _, Infinity) => Some(rhs),
        (Multiply, Infinity, _) | (Multiply, _, Infinity) | (Divide, Infinity, _) => {
            Some(signed | format.infinity())
        }
        (Multiply, Zero, _) | (Multiply, _, Zero) | (Divide, _, Infinity) | (Divide, Zero, _) => {
            Some(signed)
        }
        _ => None,
    };
    if let Some(bits) = special {
        return (bits, flags);
    }
    let left = format.finite(lhs);
    let right = format.finite(rhs);
    let round = Rounding::from_mxcsr(mxcsr);
    let value = match operator {
        Add | Subtract => left.add(right, round),
        Multiply => Finite {
            sign: signed != 0,
            significand: left.significand * right.significand,
            exponent: left.exponent + right.exponent,
        },
        Divide => {
            let guard = format.fraction + 4;
            let numerator = left.significand << guard;
            Finite {
                sign: signed != 0,
                significand: (numerator / right.significand)
                    | u128::from(!numerator.is_multiple_of(right.significand)),
                exponent: left.exponent - right.exponent - guard as i32,
            }
        }
        Minimum | Maximum => unreachable!("scalar min and max are operand selections"),
    };
    let (result, rounding_flags) = format.finish(value, round, mxcsr);
    (result, flags | rounding_flags)
}

pub(super) fn square_root(width: ScalarWidth, bits: u64, mxcsr: u16) -> (u64, u16) {
    let format = Format::from_width(width);
    let class = format.classify(bits);
    if class.nan() {
        let exceptions = if class == Class::SignalingNan {
            INVALID
        } else {
            0
        };
        return (bits | format.quiet_bit(), exceptions);
    }
    let (bits, class) = format.apply_daz(bits, class, mxcsr);
    if class == Class::Zero {
        return (bits, 0);
    }
    if bits & format.sign_mask() != 0 {
        return (format.indefinite(), INVALID);
    }
    if class == Class::Infinity {
        return (bits, 0);
    }
    let flags = if class == Class::Subnormal {
        DENORMAL
    } else {
        0
    };
    if flags & !masks(mxcsr) != 0 {
        return (0, flags);
    }
    let value = format.finite(bits);
    let odd = value.exponent & 1;
    let extra = format.fraction / 2 + 4;
    // Make the exponent even and compute guard bits with an integer square root.
    // The remainder indicates any discarded nonzero bits.
    let radicand = value.significand << (2 * extra + odd as u32);
    let root = radicand.isqrt();
    let unrounded = Finite {
        sign: false,
        significand: root | u128::from(root * root != radicand),
        exponent: (value.exponent - odd) / 2 - extra as i32,
    };
    let (result, rounding_flags) = format.finish(unrounded, Rounding::from_mxcsr(mxcsr), mxcsr);
    (result, flags | rounding_flags)
}

pub(super) fn packed(
    width: VectorWidth,
    element_width: ScalarWidth,
    left: Option<(ScalarOperator, [u8; YMM_BYTES])>,
    right: [u8; YMM_BYTES],
    mxcsr: u16,
) -> ([u8; YMM_BYTES], u16) {
    packed_result(width.bytes(), element_width.bytes(), mxcsr, |_, range| {
        let rhs = lane_bits(&right[range.clone()]);
        if let Some((operator, left)) = &left {
            arithmetic(
                *operator,
                element_width,
                lane_bits(&left[range]),
                rhs,
                mxcsr,
            )
        } else {
            square_root(element_width, rhs, mxcsr)
        }
    })
}

pub(super) fn fused(
    element_width: ScalarWidth,
    operator: FmaOperator,
    order: FmaOrder,
    operands: [u64; 3],
    lane: usize,
    mxcsr: u16,
) -> (u64, u16) {
    use {Class::*, FmaOperator::*};
    let format = Format::from_width(element_width);
    let [first, second, addend] = order.operands().map(|index| operands[index]);
    let classes = [first, second, addend].map(|bits| format.classify(bits));
    if let Some(index) = classes.iter().position(|class| class.nan()) {
        let flags = if classes.contains(&SignalingNan) {
            INVALID
        } else {
            0
        };
        return ([first, second, addend][index] | format.quiet_bit(), flags);
    }
    let (first, first_class) = format.apply_daz(first, classes[0], mxcsr);
    let (second, second_class) = format.apply_daz(second, classes[1], mxcsr);
    let (mut addend, addend_class) = format.apply_daz(addend, classes[2], mxcsr);
    let negative_product = matches!(operator, NegativeMultiplyAdd | NegativeMultiplySubtract);
    let subtract = match operator {
        MultiplyAdd | NegativeMultiplyAdd => false,
        MultiplySubtract | NegativeMultiplySubtract => true,
        MultiplyAddSubtract => lane.is_multiple_of(2),
        MultiplySubtractAdd => !lane.is_multiple_of(2),
    };
    let sign_mask = format.sign_mask();
    let product_negative = ((first ^ second) & sign_mask != 0) ^ negative_product;
    if subtract {
        addend ^= sign_mask;
    }
    let infinity_product = first_class == Infinity || second_class == Infinity;
    let invalid_product = infinity_product && (first_class == Zero || second_class == Zero);
    let opposing_infinities = infinity_product
        && addend_class == Infinity
        && product_negative != (addend & sign_mask != 0);
    if invalid_product || opposing_infinities {
        return (format.indefinite(), INVALID);
    }
    let flags = if [first_class, second_class, addend_class].contains(&Subnormal) {
        DENORMAL
    } else {
        0
    };
    if flags & !masks(mxcsr) != 0 {
        return (0, flags);
    }
    if infinity_product {
        let sign = if product_negative { sign_mask } else { 0 };
        return (sign | format.infinity(), flags);
    }
    if addend_class == Infinity {
        return (addend, flags);
    }
    let left = format.finite(first);
    let right = format.finite(second);
    let product = Finite {
        sign: product_negative,
        significand: left.significand * right.significand,
        exponent: left.exponent + right.exponent,
    };
    // The exact product fits in 48 or 106 bits. Align both leading bits at
    // that precision before adding so close cancellation loses no bits.
    let leading_bit = format.fraction * 2 + 1;
    let round = Rounding::from_mxcsr(mxcsr);
    let sum = product
        .normalize_to(leading_bit)
        .add(format.finite(addend).normalize_to(leading_bit), round);
    let (bits, rounded) = format.finish(sum, round, mxcsr);
    (bits, flags | rounded)
}

pub(super) fn packed_fused(
    width: VectorWidth,
    element_width: ScalarWidth,
    operator: FmaOperator,
    order: FmaOrder,
    operands: [[u8; YMM_BYTES]; 3],
    mxcsr: u16,
) -> ([u8; YMM_BYTES], u16) {
    packed_result(
        width.bytes(),
        element_width.bytes(),
        mxcsr,
        |lane, range| {
            let bits = operands
                .each_ref()
                .map(|operand| lane_bits(&operand[range.clone()]));
            fused(element_width, operator, order, bits, lane, mxcsr)
        },
    )
}

fn lane_bits(lane: &[u8]) -> u64 {
    let mut value = [0; 8];
    value[..lane.len()].copy_from_slice(lane);
    u64::from_le_bytes(value)
}

fn packed_result(
    bytes: u8,
    element_bytes: u8,
    mxcsr: u16,
    evaluate: impl Fn(usize, Range<usize>) -> (u64, u16),
) -> ([u8; YMM_BYTES], u16) {
    let mut result = [0; YMM_BYTES];
    let mut exceptions = 0;
    let element_bytes = usize::from(element_bytes);
    for (lane, start) in (0..usize::from(bytes)).step_by(element_bytes).enumerate() {
        let end = start + element_bytes;
        let (value, status) = evaluate(lane, start..end);
        result[start..end].copy_from_slice(&value.to_le_bytes()[..element_bytes]);
        exceptions |= status;
    }
    (result, packed_exceptions(mxcsr, exceptions))
}

pub(super) fn packed_exceptions(mxcsr: u16, exceptions: u16) -> u16 {
    let pre_computation = exceptions & (INVALID | DENORMAL | DIVIDE_BY_ZERO);
    if pre_computation & !masks(mxcsr) != 0 {
        // An unmasked input exception stops every lane before rounding.
        pre_computation
    } else {
        exceptions
    }
}

pub(super) fn compare(
    mode: ScalarCompareMode,
    width: ScalarWidth,
    lhs: u64,
    rhs: u64,
    mxcsr: u16,
) -> (Option<Ordering>, u16) {
    let format = Format::from_width(width);
    let left = format.classify(lhs);
    let right = format.classify(rhs);
    if left.nan() || right.nan() {
        let invalid = mode == ScalarCompareMode::Signaling
            || left == Class::SignalingNan
            || right == Class::SignalingNan;
        return (None, if invalid { INVALID } else { 0 });
    }
    let (lhs, left) = format.apply_daz(lhs, left, mxcsr);
    let (rhs, right) = format.apply_daz(rhs, right, mxcsr);
    let relation = format.order(lhs, rhs);
    let exceptions = if left == Class::Subnormal || right == Class::Subnormal {
        DENORMAL
    } else {
        0
    };
    (Some(relation), exceptions)
}

pub(super) fn compare_mask(
    predicate: FloatPredicate,
    width: ScalarWidth,
    lhs: u64,
    rhs: u64,
    mxcsr: u16,
) -> (u64, u16) {
    use FloatPredicate::*;
    use Ordering::{Equal, Greater, Less};

    let mode = match predicate {
        LtOs | LeOs | NltUs | NleUs | NgeUs | NgtUs | GeOs | GtOs | EqOs | UnordS | NeqUs
        | OrdS | EqUs | FalseOs | NeqOs | TrueUs => ScalarCompareMode::Signaling,
        _ => ScalarCompareMode::Quiet,
    };
    let (relation, exceptions) = compare(mode, width, lhs, rhs, mxcsr);
    let yes = match predicate {
        EqOq | EqOs => relation == Some(Equal),
        LtOs | LtOq => relation == Some(Less),
        LeOs | LeOq => matches!(relation, Some(Less | Equal)),
        UnordQ | UnordS => relation.is_none(),
        NeqUq | NeqUs => relation != Some(Equal),
        NltUs | NltUq => relation != Some(Less),
        NleUs | NleUq => !matches!(relation, Some(Less | Equal)),
        OrdQ | OrdS => relation.is_some(),
        EqUq | EqUs => matches!(relation, Some(Equal) | None),
        NgeUs | NgeUq => !matches!(relation, Some(Greater | Equal)),
        NgtUs | NgtUq => relation != Some(Greater),
        FalseOq | FalseOs => false,
        NeqOq | NeqOs => matches!(relation, Some(Less | Greater)),
        GeOs | GeOq => matches!(relation, Some(Greater | Equal)),
        GtOs | GtOq => relation == Some(Greater),
        TrueUq | TrueUs => true,
    };
    (if yes { width.width().mask() } else { 0 }, exceptions)
}

pub(super) fn packed_compare_mask(
    width: VectorWidth,
    element_width: ScalarWidth,
    predicate: FloatPredicate,
    lhs: [u8; YMM_BYTES],
    rhs: [u8; YMM_BYTES],
    mxcsr: u16,
) -> ([u8; YMM_BYTES], u16) {
    packed_result(width.bytes(), element_width.bytes(), mxcsr, |_, range| {
        let lhs = lane_bits(&lhs[range.clone()]);
        let rhs = lane_bits(&rhs[range]);
        compare_mask(predicate, element_width, lhs, rhs, mxcsr)
    })
}

pub(super) fn packed_convert(
    kind: PackedConversion,
    output_bytes: u8,
    source: [u8; YMM_BYTES],
    mxcsr: u16,
) -> ([u8; YMM_BYTES], u16) {
    use PackedConversion::*;

    let (from, to) = kind.element_widths();
    let input_lane_bytes = usize::from(from.bytes());
    packed_result(output_bytes, to.bytes(), mxcsr, |lane, _| {
        let start = lane * input_lane_bytes;
        let input = lane_bits(&source[start..start + input_lane_bytes]);
        match kind {
            DqToPs | DqToPd => signed_to_scalar(i64::from(input as i32), to, mxcsr),
            PsToPd | PdToPs => convert_scalar(input, from, to, mxcsr),
            PsToDq | PdToDq => scalar_to_signed(input, from, Width::W32, false, mxcsr),
            TruncatePsToDq | TruncatePdToDq => {
                scalar_to_signed(input, from, Width::W32, true, mxcsr)
            }
        }
    })
}

pub(super) fn widen_f16(
    width: VectorWidth,
    source: [u8; YMM_BYTES],
    mxcsr: u16,
) -> ([u8; YMM_BYTES], u16) {
    let from = Format::BINARY16;
    let to = Format::from_width(ScalarWidth::W32);
    packed_result(width.bytes(), 4, mxcsr, |lane, _| {
        let bits = lane_bits(&source[lane * 2..lane * 2 + 2]);
        let class = from.classify(bits);
        // Binary16 subnormals widen exactly to binary32 normals, independently of DAZ.
        from.convert_special(bits, class, &to)
            .unwrap_or_else(|| to.finish(from.finite(bits), Rounding::Nearest, mxcsr))
    })
}

pub(super) fn narrow_f16(
    width: VectorWidth,
    source: [u8; YMM_BYTES],
    control: F16Rounding,
    mxcsr: u16,
) -> ([u8; YMM_BYTES], u16) {
    let from = Format::from_width(ScalarWidth::W32);
    let to = Format::BINARY16;
    let round = match control {
        F16Rounding::NearestEven => Rounding::Nearest,
        F16Rounding::Down => Rounding::Down,
        F16Rounding::Up => Rounding::Up,
        F16Rounding::TowardZero => Rounding::Zero,
        F16Rounding::Mxcsr => Rounding::from_mxcsr(mxcsr),
    };
    let mxcsr = mxcsr & !FTZ;
    packed_result(width.bytes() / 2, 2, mxcsr, |lane, _| {
        let bits = lane_bits(&source[lane * 4..lane * 4 + 4]);
        let class = from.classify(bits);
        if let Some(special) = from.convert_special(bits, class, &to) {
            return special;
        }
        let (bits, class) = from.apply_daz(bits, class, mxcsr);
        let denormal = if class == Class::Subnormal {
            DENORMAL
        } else {
            0
        };
        if denormal & !masks(mxcsr) != 0 {
            return (0, denormal);
        }
        let (result, status) = to.finish_with_precision(from.finite(bits), round, mxcsr, true);
        (result, status | denormal)
    })
}

pub(super) fn signed_to_scalar(bits: i64, width: ScalarWidth, mxcsr: u16) -> (u64, u16) {
    integer_to_scalar(
        bits.unsigned_abs(),
        bits.is_negative(),
        width,
        Rounding::from_mxcsr(mxcsr),
        mxcsr,
    )
}

pub(super) fn unsigned_to_scalar(
    bits: u64,
    width: ScalarWidth,
    rounding: Option<EmbeddedRounding>,
    mxcsr: u16,
) -> (u64, u16) {
    let round = rounding.map_or_else(|| Rounding::from_mxcsr(mxcsr), Rounding::embedded);
    integer_to_scalar(bits, false, width, round, mxcsr)
}

fn integer_to_scalar(
    magnitude: u64,
    sign: bool,
    width: ScalarWidth,
    round: Rounding,
    mxcsr: u16,
) -> (u64, u16) {
    Format::from_width(width).finish(
        Finite {
            sign,
            significand: u128::from(magnitude),
            exponent: 0,
        },
        round,
        mxcsr,
    )
}

pub(super) fn scalar_to_signed(
    bits: u64,
    from: ScalarWidth,
    to: Width,
    truncate: bool,
    mxcsr: u16,
) -> (u64, u16) {
    let round = if truncate {
        Rounding::Zero
    } else {
        Rounding::from_mxcsr(mxcsr)
    };
    float_to_integer(bits, Format::from_width(from), to, true, round, mxcsr)
}

pub(super) fn scalar_to_unsigned(
    bits: u64,
    from: ScalarWidth,
    to: Width,
    rounding: FloatToIntegerRounding,
    mxcsr: u16,
) -> (u64, u16) {
    float_to_integer(
        bits,
        Format::from_width(from),
        to,
        false,
        integer_rounding(rounding, mxcsr),
        mxcsr,
    )
}

pub(super) fn integer_to_half(
    bits: u64,
    input: Width,
    signed: bool,
    rounding: Option<EmbeddedRounding>,
    mxcsr: u16,
) -> (u64, u16) {
    let (sign, magnitude) = if signed {
        let shift = u64::BITS - input.bits();
        let value = ((bits << shift) as i64) >> shift;
        (value.is_negative(), value.unsigned_abs())
    } else {
        (false, bits & input.mask())
    };
    let round = rounding.map_or_else(|| Rounding::from_mxcsr(mxcsr), Rounding::embedded);
    let value = Finite {
        sign,
        significand: u128::from(magnitude),
        exponent: 0,
    };
    let (bits, mut exceptions) = Format::BINARY16.finish(value, round, mxcsr);
    // AVX-512 FP16 integer conversions report precision with overflow even
    // when an unmasked overflow stops the destination write.
    if exceptions & OVERFLOW != 0 {
        exceptions |= PRECISION;
    }
    (bits, exceptions)
}

pub(super) fn half_to_integer(
    bits: u64,
    to: Width,
    signed: bool,
    rounding: FloatToIntegerRounding,
    mxcsr: u16,
) -> (u64, u16) {
    // The FP16 input keeps subnormals independently of MXCSR.DAZ.
    float_to_integer(
        bits,
        Format::BINARY16,
        to,
        signed,
        integer_rounding(rounding, mxcsr),
        mxcsr & !DAZ,
    )
}

fn integer_rounding(rounding: FloatToIntegerRounding, mxcsr: u16) -> Rounding {
    match rounding {
        FloatToIntegerRounding::Mxcsr => Rounding::from_mxcsr(mxcsr),
        FloatToIntegerRounding::Embedded { rounding } => Rounding::embedded(rounding),
        FloatToIntegerRounding::Truncate { .. } => Rounding::Zero,
    }
}

fn float_to_integer(
    bits: u64,
    format: Format,
    to: Width,
    signed: bool,
    round: Rounding,
    mxcsr: u16,
) -> (u64, u16) {
    let sign_bit = 1 << (to.bits() - 1);
    let indefinite = if signed { sign_bit } else { to.mask() };
    let Some((negative, magnitude, inexact)) = rounded_integer(bits, format, to, round, mxcsr)
    else {
        return (indefinite, INVALID);
    };
    let maximum = if signed {
        sign_bit - u64::from(!negative)
    } else {
        to.mask()
    };
    if magnitude > u128::from(maximum) || !signed && negative && magnitude != 0 {
        return (indefinite, INVALID);
    }
    let magnitude = magnitude as u64;
    let result = if negative {
        magnitude.wrapping_neg()
    } else {
        magnitude
    };
    (result & to.mask(), if inexact { PRECISION } else { 0 })
}

fn rounded_integer(
    bits: u64,
    format: Format,
    to: Width,
    round: Rounding,
    mxcsr: u16,
) -> Option<(bool, u128, bool)> {
    let class = format.classify(bits);
    if class.nan() || class == Class::Infinity {
        return None;
    }
    // With DAZ clear, rounding a subnormal to an integer can raise precision.
    // These instructions do not report denormal operand status.
    let (bits, _) = format.apply_daz(bits, class, mxcsr);
    let value = format.finite(bits);
    if value.exponent > to.bits() as i32 {
        return None;
    }
    let (magnitude, inexact) = round.round(value.significand, -value.exponent, value.sign);
    Some((value.sign, magnitude, inexact))
}

pub(super) fn convert_scalar(
    bits: u64,
    from: ScalarWidth,
    to: ScalarWidth,
    mxcsr: u16,
) -> (u64, u16) {
    let src = Format::from_width(from);
    let dst = Format::from_width(to);
    let class = src.classify(bits);
    if let Some(special) = src.convert_special(bits, class, &dst) {
        return special;
    }
    let (bits, class) = src.apply_daz(bits, class, mxcsr);
    let flags = if class == Class::Subnormal {
        DENORMAL
    } else {
        0
    };
    if flags & !masks(mxcsr) != 0 {
        return (0, flags);
    }
    let (result, rounding_flags) = dst.finish(src.finite(bits), Rounding::from_mxcsr(mxcsr), mxcsr);
    (result, flags | rounding_flags)
}
