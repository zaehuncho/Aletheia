//! Prove division by a constant from a reciprocal multiply and its corrections.

use crate::ir::flow::{Definition, Layout, Ssa, constant_written};
use crate::ir::{
    AddressWidth, Alu, Extend, Location, Operation, Register, Shift, ShiftCount, Value, Width,
    accumulator_halves,
};

mod power;
pub(crate) use power::{match_power_of_two, match_terminal_remainder, power_of_two_candidate};

const MAX_SEQUENCE: usize = 32;

/// Prove an unsigned quotient from a word-sized multiplier and post-shift.
/// With the add correction, the machine computes
/// `(high + ((dividend - high) >> 1)) >> shift`.
pub(crate) fn prove_unsigned(
    width: Width,
    magic: u128,
    shift: u32,
    add_fixup: bool,
) -> Option<u64> {
    let bits = width.bits();
    let word = 1u128 << bits;
    if magic == 0 || magic >= word || shift >= bits {
        return None;
    }
    let (magic, shift) = if add_fixup {
        (word + magic, shift + 1)
    } else {
        (magic, shift)
    };
    let scale = 1u128.checked_shl(bits + shift)?;
    let divisor = scale.div_ceil(magic);
    let error = magic.checked_mul(divisor)?.checked_sub(scale)?;
    // Granlund–Montgomery theorem 4.2, https://doi.org/10.1145/178243.178249.
    let allowance = 1u128 << shift;
    if divisor >= word || error > allowance {
        return None;
    }
    u64::try_from(divisor).ok()
}

/// Prove a signed quotient from an effective multiplier, arithmetic shift,
/// and correction of a negative provisional quotient by one.
pub(crate) fn prove_signed(width: Width, magic: i128, shift: u32) -> Option<i64> {
    let bits = width.bits();
    let half = 1u128 << (bits - 1);
    let magnitude = magic.unsigned_abs();
    if magnitude == 0 || magnitude >= 2 * half || shift >= bits {
        return None;
    }
    let scale = 1u128.checked_shl(bits + shift)?;
    // Theorem 5.1 requires a strictly upward-rounded reciprocal.
    let divisor = (scale / magnitude).checked_add(1)?;
    let error = magnitude.checked_mul(divisor)?.checked_sub(scale)?;
    let allowance = 1u128 << (shift + 1);
    let negative = magic < 0;
    if divisor > half || error > allowance || (!negative && divisor == half) {
        return None;
    }
    // The proof rounds negative provisional quotients toward zero. For a
    // negative divisor, the most-negative dividend gives a positive quotient.
    // At the inclusive error bound, that endpoint could round up instead.
    if negative && error == allowance && half % divisor == divisor - 1 {
        return None;
    }
    let divisor = i128::try_from(divisor).ok()?;
    i64::try_from(if negative { -divisor } else { divisor }).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegisterValue {
    pub register: Register,
    pub definition: Definition,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DivisionIdiom {
    /// Instruction indices in source order. Other results and flags still
    /// need a liveness check before elision.
    pub sources: Vec<usize>,
    /// The dividend and the original instruction that reads it.
    pub dividend: RegisterValue,
    pub dividend_at: usize,
    /// Where the dividend must be available when projecting the recipe.
    pub dividend_available_at: usize,
    pub result: RegisterValue,
    pub divisor: i128,
    pub signed: bool,
    pub remainder: bool,
    pub proof: &'static str,
}

/// Match `dividend - (proved_quotient * divisor)` at the subtraction.
pub(crate) fn match_remainder(
    layout: &Layout<'_>,
    ssa: &Ssa,
    index: usize,
) -> Option<DivisionIdiom> {
    let mut trace = Trace {
        layout,
        ssa,
        end: index,
        sources: vec![index],
    };
    let Operation::Update {
        destination: Location::Register { register },
        operator: Alu::Subtract,
        source:
            Value::Read {
                location: Location::Register { register: product },
            },
        ..
    } = *trace.operation(index)?
    else {
        return None;
    };
    let width = register.part.width();
    if width != product.part.width() {
        return None;
    }
    let (quotient, factor) = trace.quotient_product(trace.read(index, product)?)?;
    let dividend = trace.read(index, register)?;
    if dividend != quotient.dividend || factor != (quotient.divisor as u64 & width.mask()) {
        return None;
    }
    for at in quotient.sources {
        trace.track(at)?;
    }
    let result = trace.written_result(register)?;
    let mut remainder = trace.finish(
        dividend,
        quotient.dividend_at,
        result,
        quotient.divisor,
        quotient.signed,
    )?;
    remainder.remainder = true;
    remainder.proof = "quotient_product_difference";
    Some(remainder)
}

/// Match the quotient produced by the instruction at `index`.
pub(crate) fn match_division(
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
        Operation::WideMultiply {
            factor: Location::Register { register },
            signed: false,
        } => trace.unsigned(accumulator_halves(register.part.width()).1, 0),
        Operation::Shift {
            destination: Location::Register { register },
            operator: Shift::RightLogical,
            count: ShiftCount::Immediate(count),
        } if count != 0 && u32::from(count) < register.part.width().bits() => {
            trace.unsigned(register, u32::from(count))
        }
        Operation::Update {
            destination: Location::Register { register },
            operator,
            source:
                Value::Read {
                    location: Location::Register { register: source },
                },
            ..
        } if register.part.width() == source.part.width() => match operator {
            Alu::Add => trace
                .clone()
                .signed(register, source, Shift::RightLogical, true)
                .or_else(|| trace.unsigned(register, 0)),
            Alu::Subtract => trace.signed(register, source, Shift::RightArithmetic, false),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone)]
struct Trace<'a, 'function> {
    layout: &'a Layout<'function>,
    ssa: &'a Ssa,
    end: usize,
    sources: Vec<usize>,
}

struct Product {
    magic: u64,
    dividend: RegisterValue,
    dividend_at: usize,
}

impl Trace<'_, '_> {
    fn operation(&self, at: usize) -> Option<&Operation> {
        Some(&self.layout.function.instructions.get(at)?.operation)
    }

    fn track(&mut self, at: usize) -> Option<()> {
        if self.end.checked_sub(at)? >= MAX_SEQUENCE {
            return None;
        }
        self.sources.push(at);
        Some(())
    }

    fn read(&self, at: usize, register: Register) -> Option<RegisterValue> {
        Some(RegisterValue {
            register,
            definition: self.ssa.register(at, register.parent)?,
        })
    }

    fn written_at(&self, value: RegisterValue) -> Option<usize> {
        match value.definition {
            Definition::Write(at) if self.end.checked_sub(at)? < MAX_SEQUENCE => Some(at),
            _ => None,
        }
    }

    fn resolve_copies(&mut self, value: RegisterValue) -> Option<RegisterValue> {
        self.resolve_read(self.end, value).map(|(_, value)| value)
    }

    /// Follow width-preserving copies and retain a real read of the input.
    fn resolve_read(
        &mut self,
        mut read_at: usize,
        mut value: RegisterValue,
    ) -> Option<(usize, RegisterValue)> {
        while let Some(at) = self.written_at(value) {
            match *self.operation(at)? {
                Operation::Move {
                    destination: Location::Register { register },
                    source:
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                    extend: Extend::None,
                } if register == value.register && register.part.width() == source.part.width() => {
                    self.track(at)?;
                    let previous = self.read(at, source)?;
                    if matches!(previous.definition, Definition::Write(write) if write >= at) {
                        return None;
                    }
                    read_at = at;
                    value = previous;
                }
                _ => break,
            }
        }
        Some((read_at, value))
    }

    fn shift(&mut self, value: RegisterValue, operator: Shift) -> Option<(RegisterValue, u32)> {
        let at = self.written_at(value)?;
        match *self.operation(at)? {
            Operation::Shift {
                destination: Location::Register { register },
                operator: actual,
                count: ShiftCount::Immediate(count),
            } if operator == actual
                && register == value.register
                && count != 0
                && u32::from(count) < register.part.width().bits() =>
            {
                self.track(at)?;
                Some((self.read(at, register)?, u32::from(count)))
            }
            _ => None,
        }
    }

    fn update(&mut self, value: RegisterValue, operator: Alu) -> Option<[RegisterValue; 2]> {
        let at = self.written_at(value)?;
        match *self.operation(at)? {
            Operation::Update {
                destination: Location::Register { register },
                operator: actual,
                source:
                    Value::Read {
                        location: Location::Register { register: source },
                    },
                ..
            } if operator == actual
                && register == value.register
                && register.part.width() == source.part.width() =>
            {
                self.track(at)?;
                Some([self.read(at, register)?, self.read(at, source)?])
            }
            _ => None,
        }
    }

    fn product(&mut self, high: RegisterValue, signed: bool) -> Option<Product> {
        let width = high.register.part.width();
        let (accumulator, result) = accumulator_halves(width);
        if high.register != result {
            return None;
        }
        let at = self.written_at(high)?;
        let Operation::WideMultiply {
            factor: Location::Register { register },
            signed: actual,
        } = *self.operation(at)?
        else {
            return None;
        };
        if actual != signed || register.part.width() != width {
            return None;
        }
        self.track(at)?;
        let accumulator = self.read(at, accumulator)?;
        let factor = self.read(at, register)?;
        let (magic, dividend) = if let Some(magic) = self.constant(accumulator) {
            (magic, factor)
        } else {
            (self.constant(factor)?, accumulator)
        };
        Some(Product {
            magic,
            dividend,
            dividend_at: at,
        })
    }

    fn quotient_product(&mut self, input: RegisterValue) -> Option<(DivisionIdiom, u64)> {
        let mut value = input;
        let width = value.register.part.width();
        let mut factor = 1u64;
        loop {
            value = self.resolve_copies(value)?;
            let register = value.register;
            let at = self.written_at(value)?;
            if let Some(quotient) = match_division(self.layout, self.ssa, at)
                && quotient.result == value
            {
                return Some((quotient, factor & width.mask()));
            }
            let (source, scale) = match *self.operation(at)? {
                Operation::Address {
                    destination,
                    address,
                } if destination == register
                    && address.displacement == 0
                    && address.base == address.index
                    && (address.width == AddressWidth::W64 || width != Width::W64) =>
                {
                    (
                        Register {
                            parent: address.base?,
                            part: register.part,
                        },
                        1 + u64::from(address.scale),
                    )
                }
                Operation::Multiply {
                    destination,
                    left,
                    right,
                } if destination == register => match (left, right) {
                    (
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                        Value::Immediate {
                            width: immediate,
                            bits,
                        },
                    )
                    | (
                        Value::Immediate {
                            width: immediate,
                            bits,
                        },
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                    ) if immediate == width && source.part.width() == width => (source, bits),
                    _ => return None,
                },
                Operation::Update {
                    destination:
                        Location::Register {
                            register: destination,
                        },
                    operator: Alu::Add,
                    source:
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                    ..
                } if destination == register && source == register => (register, 2),
                Operation::Shift {
                    destination:
                        Location::Register {
                            register: destination,
                        },
                    operator: Shift::Left,
                    count: ShiftCount::Immediate(count),
                } if destination == register && count != 0 && u32::from(count) < width.bits() => {
                    (register, 1u64 << count)
                }
                _ => return None,
            };
            self.track(at)?;
            factor = factor.wrapping_mul(scale);
            value = self.read(at, source)?;
            if matches!(value.definition, Definition::Write(write) if write >= at) {
                return None;
            }
        }
    }

    fn constant(&mut self, value: RegisterValue) -> Option<u64> {
        let at = self.written_at(value)?;
        let bits = constant_written(self.operation(at)?, value.register)?;
        self.track(at)?;
        Some(bits)
    }

    fn written_result(&self, register: Register) -> Option<RegisterValue> {
        let definition = Definition::Write(self.end);
        (self.ssa.register_after(self.end, register.parent)? == definition).then_some(
            RegisterValue {
                register,
                definition,
            },
        )
    }

    fn unsigned(mut self, register: Register, shift: u32) -> Option<DivisionIdiom> {
        let result = self.written_result(register)?;
        let high = if shift == 0 {
            result
        } else {
            self.read(self.end, register)?
        };
        let high = self.resolve_copies(high)?;
        let width = register.part.width();
        let mut direct = self.clone();
        if let Some(product) = direct.product(high, false) {
            let divisor = prove_unsigned(width, u128::from(product.magic), shift, false)?;
            return direct.finish(
                product.dividend,
                product.dividend_at,
                result,
                divisor.into(),
                false,
            );
        }
        let [left, right] = self.update(high, Alu::Add)?;
        self.clone()
            .unsigned_with_add(left, right, result, shift)
            .or_else(|| self.unsigned_with_add(right, left, result, shift))
    }

    fn unsigned_with_add(
        mut self,
        high: RegisterValue,
        correction: RegisterValue,
        result: RegisterValue,
        shift: u32,
    ) -> Option<DivisionIdiom> {
        let high = self.resolve_copies(high)?;
        let product = self.product(high, false)?;
        let correction = self.resolve_copies(correction)?;
        let (before_shift, 1) = self.shift(correction, Shift::RightLogical)? else {
            return None;
        };
        let before_shift = self.resolve_copies(before_shift)?;
        let [dividend, subtracted] = self.update(before_shift, Alu::Subtract)?;
        if self.resolve_copies(subtracted)? != high
            || self.resolve_copies(dividend)? != self.resolve_copies(product.dividend)?
        {
            return None;
        }
        let divisor = prove_unsigned(
            result.register.part.width(),
            u128::from(product.magic),
            shift,
            true,
        )?;
        self.finish(
            product.dividend,
            product.dividend_at,
            result,
            divisor.into(),
            false,
        )
    }

    fn signed(
        self,
        register: Register,
        source: Register,
        shift: Shift,
        commutative: bool,
    ) -> Option<DivisionIdiom> {
        let result = self.written_result(register)?;
        let left = self.read(self.end, register)?;
        let right = self.read(self.end, source)?;
        if !commutative {
            return self.signed_with_sign(left, right, result, shift);
        }
        self.clone()
            .signed_with_sign(left, right, result, shift)
            .or_else(|| self.signed_with_sign(right, left, result, shift))
    }

    fn signed_with_sign(
        mut self,
        provisional: RegisterValue,
        sign: RegisterValue,
        result: RegisterValue,
        operator: Shift,
    ) -> Option<DivisionIdiom> {
        let width = result.register.part.width();
        let provisional = self.resolve_copies(provisional)?;
        let sign = self.resolve_copies(sign)?;
        let (sign_input, bit) = self.shift(sign, operator)?;
        if bit != width.bits() - 1 {
            return None;
        }
        let sign_input = self.resolve_copies(sign_input)?;
        let shift = self.shift(provisional, Shift::RightArithmetic);
        let (high, shift) = shift.unwrap_or((provisional, 0));
        let high = self.resolve_copies(high)?;
        let (product, multiplier) = self.signed_product(high)?;
        if sign_input != provisional
            && (multiplier < 0 || sign_input != self.resolve_copies(product.dividend)?)
        {
            return None;
        }
        let divisor = prove_signed(width, multiplier, shift)?;
        self.finish(
            product.dividend,
            product.dividend_at,
            result,
            divisor.into(),
            true,
        )
    }

    fn signed_product(&mut self, value: RegisterValue) -> Option<(Product, i128)> {
        let width = value.register.part.width();
        let word = 1i128 << width.bits();
        if let Some(product) = self.product(value, true) {
            let multiplier = signed_literal(width, product.magic);
            return Some((product, multiplier));
        }
        if let Some([left, right]) = self.update(value, Alu::Add) {
            let mut swapped = self.clone();
            if let Some(product) = swapped.corrected_product(right, left) {
                *self = swapped;
                let multiplier = signed_literal(width, product.magic) + word;
                return Some((product, multiplier));
            }
            let product = self.corrected_product(left, right)?;
            let multiplier = signed_literal(width, product.magic) + word;
            return Some((product, multiplier));
        }
        let [high, dividend] = self.update(value, Alu::Subtract)?;
        let product = self.corrected_product(high, dividend)?;
        let multiplier = signed_literal(width, product.magic) - word;
        Some((product, multiplier))
    }

    fn corrected_product(
        &mut self,
        high: RegisterValue,
        dividend: RegisterValue,
    ) -> Option<Product> {
        let high = self.resolve_copies(high)?;
        let product = self.product(high, true)?;
        (self.resolve_copies(dividend)? == self.resolve_copies(product.dividend)?)
            .then_some(product)
    }

    fn interleaved_dividend_write(
        &self,
        start: usize,
        dividend: RegisterValue,
        dividend_at: usize,
    ) -> Option<usize> {
        let write = self.written_at(dividend)?;
        if write != start + 1
            || dividend_at != write + 1
            || self.sources.binary_search(&write).is_ok()
            || self.sources.binary_search(&dividend_at).is_err()
            || !matches!(self.operation(dividend_at)?, Operation::WideMultiply { .. })
        {
            return None;
        }
        let Operation::Move {
            destination: Location::Register { register: magic },
            source: Value::Immediate { .. },
            ..
        } = *self.operation(start)?
        else {
            return None;
        };
        let Operation::Multiply {
            destination,
            left:
                Value::Read {
                    location: Location::Register { register: input },
                },
            right: Value::Immediate { .. },
        } = *self.operation(write)?
        else {
            return None;
        };
        // The multiply remains in the output. It can cross the removed
        // literal move only if the move supplies none of its register inputs.
        (destination == dividend.register
            && destination.parent != magic.parent
            && input.parent != magic.parent)
            .then_some(write)
    }

    fn finish(
        mut self,
        dividend: RegisterValue,
        dividend_at: usize,
        result: RegisterValue,
        divisor: i128,
        signed: bool,
    ) -> Option<DivisionIdiom> {
        self.sources.sort_unstable();
        self.sources.dedup();
        let start = *self.sources.first()?;
        if start < self.end
            && (!self.layout.straight(start, self.end)
                || !self
                    .layout
                    .has_incoming(self.end, &[self.end.checked_sub(1)?]))
        {
            return None;
        }
        let preserved = self.interleaved_dividend_write(start, dividend, dividend_at);
        // Unknown instructions can clobber registers without a definition in
        // the v1 SSA. Accept only the proven operations and explicit no-ops.
        if (start..self.end).any(|at| {
            Some(at) != preserved
                && self.sources.binary_search(&at).is_err()
                && !matches!(self.operation(at), Some(Operation::Nop))
        }) {
            return None;
        }
        Some(DivisionIdiom {
            sources: self.sources,
            dividend,
            dividend_at,
            dividend_available_at: preserved.map_or(start, |_| dividend_at),
            result,
            divisor,
            signed,
            remainder: false,
            proof: "reciprocal_multiply",
        })
    }
}

fn signed_literal(width: Width, value: u64) -> i128 {
    let word = 1i128 << width.bits();
    let value = i128::from(value);
    if value >= word / 2 {
        value - word
    } else {
        value
    }
}

#[cfg(test)]
mod tests;
