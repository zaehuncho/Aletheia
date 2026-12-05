//! Transfer definite output writes through a caller's exact tag test.

use super::{Access, AccessKind, PrivateArguments, Sweeps, Writes, calls};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::VOLATILE_REGS;
use crate::ir::liveness::{self, RegSet};
use crate::ir::{Alu, Condition, FlagEffects, Gpr, Location, Operation, Value, Width};
use std::collections::BTreeMap;
use std::ops::Range;

pub(super) fn add_sweeps(
    layout: &Layout<'_>,
    calls: &calls::Calls,
    arguments: &PrivateArguments,
    accesses: &BTreeMap<usize, Access>,
    writes: &impl Fn(usize) -> Writes,
    sweeps: &mut Sweeps,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    for (va, object) in arguments.objects().filter(|(_, object)| object.tagged) {
        cancel.check()?;
        let Some(at) = layout.index(va) else { continue };
        let [next] = layout.successors(at) else {
            continue;
        };
        let Some(output) = calls.get(va).and_then(|call| call.tagged_output.as_ref()) else {
            continue;
        };
        let masks = &output.initialized;
        if let Some(mask) = masks.values().copied().reduce(|left, right| left & right) {
            mark(sweeps, (at, *next), &object.span, mask);
        }
        let tag_address = object.span.start + i64::from(output.tag_offset);
        for (&compare, access) in accesses {
            cancel.check()?;
            if access.kind != AccessKind::Read
                || access.width != Width::W8
                || access.span != (tag_address..tag_address + 1)
            {
                continue;
            }
            let Some((branch, value, equal)) = tag_test(layout, compare, access) else {
                continue;
            };
            if !unmodified(layout, at, compare, &object.span, writes, cancel)? {
                continue;
            }
            for &next in layout.successors(branch) {
                let matching = layout.va(next) == equal;
                if let Some(mask) = masks
                    .iter()
                    .filter(|&(&tag, _)| (tag == value) == matching)
                    .map(|(_, &mask)| mask)
                    .reduce(|left, right| left & right)
                {
                    mark(sweeps, (branch, next), &object.span, mask);
                }
            }
        }
    }
    Ok(())
}

pub(super) fn proves_uses(
    layout: &Layout<'_>,
    ssa: &Ssa,
    arguments: &PrivateArguments,
    accesses: &BTreeMap<usize, Access>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    const MAX_VISITS: usize = 16_384;
    let instructions = &layout.function.instructions;
    let mut visits = 0;
    for (call, object) in arguments.objects().filter(|(_, object)| object.tagged) {
        for &producer in &object.definitions {
            cancel.check()?;
            let Some(definition) = layout.index(producer) else {
                return Ok(false);
            };
            let register = match instructions[definition].operation {
                Operation::Address { destination, .. }
                | Operation::Move {
                    destination:
                        Location::Register {
                            register: destination,
                        },
                    ..
                } => destination.parent,
                _ => return Ok(false),
            };
            // The ordinary setup proof consumes volatile copies at the call.
            if VOLATILE_REGS.contains(&register) {
                continue;
            }
            let lanes = RegSet::gpr(register);
            let mut visited = vec![false; instructions.len()];
            let mut pending = layout.successors(definition).to_vec();
            while let Some(at) = pending.pop() {
                cancel.check()?;
                if std::mem::replace(&mut visited[at], true) {
                    continue;
                }
                visits += 1;
                if visits > MAX_VISITS {
                    return Ok(false);
                }
                let instruction = &instructions[at];
                if instruction.source.va == call {
                    // This direct callee preserves the nonvolatile register.
                    pending.extend_from_slice(layout.successors(at));
                    continue;
                }
                let operation = &instruction.operation;
                let effects = liveness::effects(operation);
                if effects.untracked
                    || matches!(operation, Operation::Call { .. })
                    || matches!(operation, Operation::Jump { .. })
                        && layout.successors(at).is_empty()
                {
                    return Ok(false);
                }
                if effects.uses.intersects(lanes) {
                    let copy = object.definitions.contains(&instruction.source.va)
                        && matches!(operation, Operation::Move { .. });
                    let memory = accesses.get(&at).is_some_and(|access| {
                        access.projection.is_some()
                            && access.address.base == Some(register)
                            && access.address.index.is_none()
                            && access.span.start >= object.span.start
                            && access.span.end <= object.span.end
                            && address_only(operation, register)
                    });
                    if ssa.register(at, register) != Some(Definition::Write(definition))
                        || !(copy || memory)
                    {
                        return Ok(false);
                    }
                }
                if !effects.kills.contains(lanes) {
                    pending.extend_from_slice(layout.successors(at));
                }
            }
        }
    }
    Ok(true)
}

fn address_only(operation: &Operation, register: Gpr) -> bool {
    let reads_register = |value| {
        matches!(value,
        Value::Read { location: Location::Register { register: used } } if used.parent == register)
    };
    match *operation {
        Operation::Move {
            destination,
            source,
            ..
        } => {
            let writes_memory = matches!(destination, Location::Memory { .. });
            !writes_memory || !reads_register(source)
        }
        Operation::Compare { left, right, .. } => !reads_register(left) && !reads_register(right),
        _ => false,
    }
}

fn tag_test(layout: &Layout<'_>, compare: usize, access: &Access) -> Option<(usize, u8, u64)> {
    let branch = compare + 1;
    if !layout.falls_through(compare) || !layout.has_incoming(branch, &[compare]) {
        return None;
    }
    let Operation::Compare {
        left,
        right,
        operator: Alu::Subtract,
        flags: FlagEffects::Arithmetic,
    } = layout.function.instructions[compare].operation
    else {
        return None;
    };
    let operand = Value::Read {
        location: Location::Memory {
            address: access.address,
            width: Width::W8,
        },
    };
    let immediate = if left == operand {
        right
    } else if right == operand {
        left
    } else {
        return None;
    };
    let Value::Immediate {
        bits,
        width: Width::W8,
    } = immediate
    else {
        return None;
    };
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = layout.function.instructions.get(branch)?.operation
    else {
        return None;
    };
    if target_va == fallthrough_va {
        return None;
    }
    let equal = match condition {
        Condition::Equal => target_va,
        Condition::NotEqual => fallthrough_va,
        _ => return None,
    };
    Some((branch, bits as u8, equal))
}

fn unmodified(
    layout: &Layout<'_>,
    call: usize,
    compare: usize,
    span: &Range<i64>,
    writes: &impl Fn(usize) -> Writes,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    const MAX_VISITS: usize = 4096;
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(false);
    };
    let overlaps = |other: &Range<i64>| other.start < span.end && span.start < other.end;
    let mut seen = vec![false; layout.function.instructions.len()];
    let mut pending = vec![compare];
    let mut reached_call = false;
    let mut visits = 0;
    while let Some(at) = pending.pop() {
        cancel.check()?;
        if std::mem::replace(&mut seen[at], true) {
            continue;
        }
        if at == call {
            reached_call = true;
            continue;
        }
        visits += 1;
        if at == entry || layout.predecessors[at].is_empty() || visits > MAX_VISITS {
            return Ok(false);
        }
        let Writes { clear, fill, store } = writes(at);
        let effects = liveness::effects(&layout.function.instructions[at].operation);
        if effects.untracked
            || effects.writes_memory && fill.is_none() && store.is_none()
            || overlaps(&clear)
            || fill.is_some_and(|(range, _)| overlaps(&range))
            || store.is_some_and(|store| overlaps(&store.span))
        {
            return Ok(false);
        }
        pending.extend_from_slice(&layout.predecessors[at]);
    }
    Ok(reached_call)
}

fn mark(sweeps: &mut Sweeps, edge: (usize, usize), span: &Range<i64>, mut mask: u64) {
    let ranges = sweeps.entry(edge).or_default();
    while mask != 0 {
        let start = i64::from(mask.trailing_zeros());
        let width = (mask >> start).trailing_ones();
        let from = span.start + start;
        let to = from + i64::from(width);
        if to <= span.end {
            ranges.push(from..to);
        }
        mask &= !(u64::MAX >> (u64::BITS - width) << start);
    }
}
