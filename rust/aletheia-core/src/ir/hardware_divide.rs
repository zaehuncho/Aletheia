//! Identify register-width dividends and prove when a division cannot fault.

use super::calls::proven_constant;
use super::flow::{Definition, Layout, Ssa};
use super::{Extend, Gpr, Location, Operation, Register, Source, Value, Width, accumulator_halves};
use crate::cancellation::{Cancellation, Cancelled};

mod nonzero;
mod stack_guard;

pub(crate) use nonzero::Nonzero;
pub(crate) use stack_guard::Guard as StackGuard;

pub(crate) struct Proofs(Nonzero);

pub(crate) struct Division {
    pub(crate) operands: Operands,
    pub(crate) divisor: Divisor,
}

pub(crate) struct Operands {
    pub(crate) signed: bool,
    pub(crate) low: Register,
    pub(crate) high: Register,
    pub(crate) location: Location,
    pub(crate) high_half: HighHalf,
}

pub(crate) enum Divisor {
    Constant {
        value: i128,
        source: Source,
    },
    Guarded {
        location: Location,
        stack: Option<StackGuard>,
    },
}

pub(crate) enum HighHalf {
    Zero(Source),
    SignExtended(usize),
    Explicit,
}

pub(crate) fn is_division(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::SignedDivide { .. } | Operation::UnsignedDivide { .. }
    )
}

impl Proofs {
    pub(crate) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let nonzero = if layout
            .function
            .instructions
            .iter()
            .any(|i| is_division(&i.operation))
        {
            Nonzero::collect(layout, ssa, cancel)?
        } else {
            Nonzero::default()
        };
        Ok(Self(nonzero))
    }

    /// A stack guard also needs the consumer to prove both reads observe the
    /// same initialized private stack bytes. The guard proves the control edge
    /// and the absence of a write or RSP change between the two reads.
    pub(crate) fn prove_at(&self, layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<Division> {
        let operands = operands_at(layout, ssa, at)?;
        let Operands {
            signed,
            location,
            low,
            ..
        } = operands;
        let register = match location {
            Location::Register { register } => Some(register),
            Location::Memory { .. } => None,
        };
        let width = location.width();
        let divisor = if let Some((bits, source)) =
            register.and_then(|register| proven_constant(layout, ssa, at, register))
        {
            let value = match (signed, width) {
                (true, Width::W32) => i128::from(bits as i32),
                (true, _) => i128::from(bits as i64),
                (false, _) => i128::from(bits),
            };
            if value == 0 || signed && value == -1 {
                return None;
            }
            Divisor::Constant { value, source }
        } else {
            if signed && !signed_dividend_excludes_min(layout, ssa, at, low) {
                return None;
            }
            let stack = if register.is_some_and(|register| self.0.proves(at, register)) {
                None
            } else {
                Some(StackGuard::prove(layout, ssa, at, location)?)
            };
            Divisor::Guarded { location, stack }
        };
        Some(Division { operands, divisor })
    }
}

/// A zero high half and a positive register divisor guarantee that unsigned
/// division completes and that its quotient fits the low half.
pub(crate) fn unsigned_constant_divisor(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
) -> Option<(Register, u64)> {
    let operands = operands_at(layout, ssa, at)?;
    let Location::Register { register } = operands.location else {
        return None;
    };
    if operands.signed {
        return None;
    }
    let (value, _) = proven_constant(layout, ssa, at, register)?;
    (value != 0).then_some((operands.low, value))
}

/// The high half adds no information beyond the native-width low half.
/// The divisor can still be zero or produce an out-of-range quotient.
pub(crate) fn operands_at(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<Operands> {
    let operands = checked_operands_at(layout, ssa, at)?;
    (matches!(operands.location.width(), Width::W32 | Width::W64)
        && !matches!(operands.high_half, HighHalf::Explicit)
        && !matches!(operands.location, Location::Register { register }
            if matches!(register.parent, Gpr::Rax | Gpr::Rdx)))
    .then_some(operands)
}

/// A checked C projection can preserve a full unsigned dividend and fault at
/// runtime. Signed projection still requires the exact sign extension.
pub(crate) fn checked_operands_at(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<Operands> {
    let instructions = &layout.function.instructions;
    let (signed, location) = match instructions[at].operation {
        Operation::SignedDivide { divisor } => (true, divisor),
        Operation::UnsignedDivide { divisor } => (false, divisor),
        _ => return None,
    };
    let width = location.width();
    let (low, high) = accumulator_halves(width);
    let high_half = if signed {
        let divisor_observes_high = match location {
            Location::Register { register } => register.parent == high.parent,
            Location::Memory { address, .. } => {
                address.base == Some(high.parent) || address.index == Some(high.parent)
            }
        };
        if divisor_observes_high {
            return None;
        }
        let Definition::Write(extend) = ssa.register(at, high.parent)? else {
            return None;
        };
        if at.checked_sub(extend)? > 8
            || !layout.straight(extend, at)
            || instructions[extend].operation != (Operation::SignExtendDividend { width })
            || (width != Width::W8
                && ssa.register(at, low.parent)? != ssa.register(extend, low.parent)?)
        {
            return None;
        }
        HighHalf::SignExtended(extend)
    } else if let Some((0, source)) = proven_constant(layout, ssa, at, high) {
        HighHalf::Zero(source)
    } else {
        HighHalf::Explicit
    };
    Some(Operands {
        signed,
        low,
        high,
        location,
        high_half,
    })
}

fn signed_dividend_excludes_min(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    dividend: Register,
) -> bool {
    let width = dividend.part.width();
    if let Some((bits, _)) = proven_constant(layout, ssa, at, dividend) {
        return bits != 1 << (width.bits() - 1);
    }
    let value = Value::Read {
        location: Location::Register { register: dividend },
    };
    if signed_source_width(layout, ssa, at, value).is_some() {
        return true;
    }
    let Some(Definition::Write(product)) = ssa.register(at, dividend.parent) else {
        return false;
    };
    let Operation::Multiply {
        destination,
        left,
        right,
    } = layout.function.instructions[product].operation
    else {
        return false;
    };
    // The product of two sign-extended values fits below the signed minimum's
    // magnitude when their original widths sum to the product width or less.
    destination == dividend
        && signed_source_width(layout, ssa, product, left)
            .zip(signed_source_width(layout, ssa, product, right))
            .is_some_and(|(left, right)| left.bits() + right.bits() <= width.bits())
}

fn signed_source_width(layout: &Layout<'_>, ssa: &Ssa, at: usize, value: Value) -> Option<Width> {
    let Value::Read {
        location: Location::Register { register },
    } = value
    else {
        return None;
    };
    let Definition::Write(extend) = ssa.register(at, register.parent)? else {
        return None;
    };
    let Operation::Move {
        destination: Location::Register { register: written },
        source,
        extend: Extend::Sign,
    } = layout.function.instructions[extend].operation
    else {
        return None;
    };
    (written == register && source.width().bits() < register.part.width().bits())
        .then_some(source.width())
}
