//! Prove exclusive uses of a materialized private Win64 stack address.

use super::{StackState, VOLATILE_REGS};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::liveness::{self, Liveness, RegSet};
use crate::ir::{Address, AddressWidth, Extend, Gpr, Location, Operation, Register, Value};
use std::collections::VecDeque;

/// Without CLD, use the convention at normal Win64 returns only for a leaf
/// that keeps DF unchanged and whose reachable blocks all lead to such exits.
pub(crate) fn normally_returning_paths(
    layout: &Layout<'_>,
    ssa: &Ssa,
    states: &[StackState],
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut returns = Vec::new();
    for (at, (state, instruction)) in states.iter().zip(&layout.function.instructions).enumerate() {
        cancel.check()?;
        if ssa.register(at, Gpr::Rsp).is_none() || !layout.successors(at).is_empty() {
            continue;
        }
        if state.rsp != Some(0)
            || !matches!(instruction.operation, Operation::Return { stack_adjust: 0 })
        {
            return Ok(false);
        }
        returns.push(at);
    }
    let mut reaches_return = vec![false; states.len()];
    while let Some(at) = returns.pop() {
        cancel.check()?;
        if !std::mem::replace(&mut reaches_return[at], true) {
            returns.extend_from_slice(&layout.predecessors[at]);
        }
    }
    Ok(reaches_return
        .into_iter()
        .enumerate()
        .all(|(at, reaches_return)| reaches_return || ssa.register(at, Gpr::Rsp).is_none()))
}

pub(crate) fn private_address(
    layout: &Layout<'_>,
    ssa: &Ssa,
    states: &[StackState],
    frame_register: Option<Gpr>,
    live: &Liveness,
    (mut used_at, mut register): (usize, Register),
) -> Option<(i64, Vec<u64>)> {
    let instructions = &layout.function.instructions;
    let mut producers = Vec::new();
    for _ in 0..8 {
        let Definition::Write(at) = ssa.register(used_at, register.parent)? else {
            return None;
        };
        let bits = RegSet::gpr(register.parent);
        if !layout.straight(at, used_at)
            || live.live_out(used_at).intersects(bits)
            || instructions[at + 1..used_at].iter().any(|instruction| {
                liveness::effects(&instruction.operation)
                    .uses
                    .intersects(bits)
            })
        {
            return None;
        }
        producers.push(layout.va(at));
        match instructions[at].operation {
            Operation::Move {
                destination: Location::Register { register: written },
                source:
                    Value::Read {
                        location: Location::Register { register: input },
                    },
                extend: Extend::None,
            } if written == register && input.part == register.part => {
                register = input;
                used_at = at;
            }
            Operation::Address {
                destination,
                address,
            } if destination == register
                && !matches!(destination.parent, Gpr::Rsp | Gpr::Rbp)
                && Some(destination.parent) != frame_register =>
            {
                if address.width != AddressWidth::W64 || address.index.is_some() {
                    return None;
                }
                let state = states.get(at)?;
                let base = match address.base {
                    Some(Gpr::Rsp) => state.rsp?,
                    Some(base) if Some(base) == frame_register => state.frame_base?,
                    _ => return None,
                };
                return Some((base.checked_add(address.displacement as i64)?, producers));
            }
            _ => return None,
        }
    }
    None
}

/// Every use of a captured frame address must be the base of a verified
/// private operand. Neither the value nor a partial copy may escape.
pub(crate) fn private_address_uses(
    layout: &Layout<'_>,
    ssa: &Ssa,
    definitions: impl IntoIterator<Item = usize>,
    private_operand: impl Fn(usize) -> Option<Address>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let instructions = &layout.function.instructions;
    let mut budget = 65_536;
    for definition in definitions {
        let Operation::Address { destination, .. } = instructions[definition].operation else {
            return Ok(false);
        };
        let register = destination.parent;
        if !VOLATILE_REGS.contains(&register) {
            return Ok(false);
        }
        let lanes = RegSet::gpr(register);
        let mut visited = vec![false; instructions.len()];
        let mut pending = VecDeque::from(layout.successors(definition).to_vec());
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            if std::mem::replace(&mut visited[at], true) {
                continue;
            }
            if budget == 0 {
                return Ok(false);
            }
            budget -= 1;
            let operation = &instructions[at].operation;
            let effects = liveness::effects(operation);
            if effects.untracked
                || matches!(operation, Operation::Call { .. })
                || matches!(operation, Operation::Jump { .. }) && layout.successors(at).is_empty()
                || matches!(operation, Operation::Return { .. }) && register == Gpr::Rax
            {
                return Ok(false);
            }
            if effects.uses.intersects(lanes)
                && !private_operand(at).is_some_and(|address| {
                    address.base == Some(register)
                        && address.index != Some(register)
                        && ssa.register(at, register) == Some(Definition::Write(definition))
                        && address_only_use(operation, register)
                })
            {
                return Ok(false);
            }
            if !effects.kills.contains(lanes) {
                pending.extend(layout.successors(at));
            }
        }
    }
    Ok(true)
}

fn address_only_use(operation: &Operation, base: Gpr) -> bool {
    match operation {
        Operation::Address { .. }
        | Operation::Move {
            destination: Location::Register { .. },
            source: Value::Read {
                location: Location::Memory { .. },
            },
            ..
        } => true,
        Operation::Move {
            destination: Location::Memory { .. },
            source,
            ..
        } => !matches!(source, Value::Read { location: Location::Register { register } }
                if register.parent == base),
        _ => false,
    }
}
