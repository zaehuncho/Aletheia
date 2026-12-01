//! Nonzero register facts that hold on every incoming edge.

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::liveness::{self, RegSet};
use crate::ir::{Alu, Condition, FlagEffects, Location, Operation, Register, RegisterPart, Value};
use std::collections::VecDeque;

const UNKNOWN: u8 = u8::MAX;
const MAX_INSTRUCTIONS: usize = 4096;
pub(super) const MAX_GUARD_SPAN: usize = 16;

// A fact records the smallest low-bit prefix proved nonzero. At a join the
// larger prefix works for both incoming values. An unknown input loses it.
type Facts = [u8; 16];

#[derive(Default)]
pub(super) struct Nonzero {
    before: Vec<Option<Facts>>,
}

impl Nonzero {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let instructions = &layout.function.instructions;
        if layout.overlapping || instructions.len() > MAX_INSTRUCTIONS {
            return Ok(Self::default());
        }
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(Self::default());
        };
        let mut guards = Vec::with_capacity(instructions.len());
        for at in 0..instructions.len() {
            cancel.check()?;
            guards.push(guard(layout, ssa, at));
        }
        let mut before = vec![None; instructions.len()];
        before[entry] = Some([UNKNOWN; 16]);
        let mut pending = VecDeque::from([entry]);
        // Per register only the four widths and the unknown state are possible.
        let mut fuel = 96 * instructions.len();
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            if fuel == 0 {
                return Ok(Self::default());
            }
            fuel -= 1;
            let facts = before[at].expect("only reached instructions are queued");
            let after = transfer(facts, &instructions[at].operation);
            for &successor in layout.successors(at) {
                let mut incoming = after;
                if let Some((target, edge)) = guards[at]
                    && successor == target
                {
                    for (fact, proof) in incoming.iter_mut().zip(edge) {
                        *fact = (*fact).min(proof);
                    }
                }
                if let Some(prior) = before[successor] {
                    for (fact, old) in incoming.iter_mut().zip(prior) {
                        *fact = (*fact).max(old);
                    }
                    if prior == incoming {
                        continue;
                    }
                }
                before[successor] = Some(incoming);
                pending.push_back(successor);
            }
        }
        Ok(Self { before })
    }

    pub(super) fn proves(&self, at: usize, register: Register) -> bool {
        self.before
            .get(at)
            .and_then(Option::as_ref)
            .is_some_and(|facts| prefix(*facts, register) != UNKNOWN)
    }
}

fn prefix(facts: Facts, register: Register) -> u8 {
    let bits = facts[register.parent as usize];
    if register.part != RegisterPart::High8 && u32::from(bits) <= register.part.width().bits() {
        bits
    } else {
        UNKNOWN
    }
}

fn transfer(mut facts: Facts, operation: &Operation) -> Facts {
    let copy = if let Operation::Move {
        destination: Location::Register { register },
        source,
        ..
    } = *operation
        && register.part != RegisterPart::High8
    {
        let bits = match source {
            Value::Read {
                location: Location::Register { register: source },
            } => prefix(facts, source),
            Value::Immediate { bits, width } if bits & width.mask() != 0 => width.bits() as u8,
            _ => UNKNOWN,
        };
        (u32::from(bits) <= register.part.width().bits()).then_some((register, bits))
    } else {
        None
    };
    for written in liveness::effects(operation).defs.gprs() {
        facts[written as usize] = UNKNOWN;
    }
    if let Some((register, bits)) = copy {
        facts[register.parent as usize] = bits;
    }
    facts
}

pub(super) fn nonzero_edge(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<(usize, usize)> {
    let instructions = &layout.function.instructions;
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = instructions[at].operation
    else {
        return None;
    };
    if target_va == fallthrough_va {
        return None;
    }
    let target = layout.index(match condition {
        Condition::NotEqual => target_va,
        Condition::Equal => fallthrough_va,
        _ => return None,
    })?;
    let Definition::Write(compare) = ssa.flags(at)? else {
        return None;
    };
    if at.checked_sub(compare)? > MAX_GUARD_SPAN || !layout.straight(compare, at) {
        return None;
    }
    Some((compare, target))
}

fn guard(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<(usize, Facts)> {
    let instructions = &layout.function.instructions;
    let (compare, target) = nonzero_edge(layout, ssa, at)?;
    let Operation::Compare {
        operator,
        left: left @ Value::Read {
            location: Location::Register { register },
        },
        right,
        flags,
    } = instructions[compare].operation
    else {
        return None;
    };
    let width = register.part.width();
    let zero_test = match (operator, flags, right) {
        (Alu::And, FlagEffects::Logical, right) => left == right,
        (
            Alu::Subtract,
            FlagEffects::Arithmetic,
            Value::Immediate {
                bits: 0,
                width: size,
            },
        ) => size == width,
        _ => false,
    };
    let guarded = RegSet::gpr(register.parent);
    if !zero_test
        || register.part == RegisterPart::High8
        || instructions[compare + 1..at].iter().any(|instruction| {
            liveness::effects(&instruction.operation)
                .defs
                .intersects(guarded.union(RegSet::FLAGS))
        })
    {
        return None;
    }
    let mut edge = [UNKNOWN; 16];
    edge[register.parent as usize] = width.bits() as u8;
    // A copy may precede the test, as on both incoming edges of MSVC's GCD
    // loop. The single-entry window and the write check bind it to the tested
    // value in this execution, even when the window runs on a back edge.
    for other in RegSet::ALL.gprs().filter(|other| *other != register.parent) {
        let Some(Definition::Write(copy)) = ssa.register(at, other) else {
            continue;
        };
        if copy >= compare || at - copy > MAX_GUARD_SPAN || !layout.straight(copy, at) {
            continue;
        }
        let Operation::Move {
            destination: Location::Register { register: dest },
            source:
                Value::Read {
                    location: Location::Register { register: source },
                },
            ..
        } = instructions[copy].operation
        else {
            continue;
        };
        if source.parent == register.parent
            && source.part != RegisterPart::High8
            && source.part.width().bits() >= width.bits()
            && dest.parent == other
            && dest.part != RegisterPart::High8
            && dest.part.width().bits() >= width.bits()
            && instructions[copy + 1..at].iter().all(|instruction| {
                !liveness::effects(&instruction.operation)
                    .defs
                    .intersects(guarded.union(RegSet::gpr(other)))
            })
        {
            edge[other as usize] = width.bits() as u8;
        }
    }
    Some((target, edge))
}
