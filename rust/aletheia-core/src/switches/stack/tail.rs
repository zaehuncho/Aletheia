//! Prove the finite destinations of a stack table used by a Win64 tail jump.

use super::{MAX_INSTRUCTIONS, State};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::frame::fixed_rsp_adjustment;
use crate::ir::liveness::{self, RegSet};
use crate::ir::{
    Address, AddressWidth, Alu, Condition, Extend, FlagEffects, Function, Gpr, Location, Operation,
    Register, RegisterPart, Source, Target, Value, Width,
};
use crate::pe::unwind;

const MAX_TAIL_CASES: u64 = 32;

pub(crate) struct Proof {
    pub(crate) source: Source,
    pub(crate) load_va: u64,
    pub(crate) register: Register,
    /// One destination per guarded selector index in ascending index order.
    pub(crate) targets: Vec<u64>,
}

pub(crate) fn prove(
    function: &Function,
    unwind: &unwind::Info,
    cancel: Cancellation<'_>,
) -> Result<Option<Proof>, Cancelled> {
    cancel.check()?;
    let instructions = &function.instructions;
    if unwind.handler_flags != 0
        || function.seh.is_some()
        || function.cxx_eh.is_some()
        || instructions.is_empty()
        || instructions.len() > MAX_INSTRUCTIONS
        || instructions[0].source.va != function.entry_va
        || !function.jump_tables.is_empty()
        || !function.indirect_targets.is_empty()
        || instructions.iter().any(|instruction| {
            instruction.source.rva.is_none_or(|rva| {
                rva < unwind.range.start_rva
                    || rva
                        .checked_add(instruction.source.byte_len)
                        .is_none_or(|end| end > unwind.range.end_rva)
            })
        })
    {
        return Ok(None);
    }
    let mut indirect = instructions
        .iter()
        .enumerate()
        .filter_map(|(at, instruction)| {
            let Operation::Jump {
                target: Target::Indirect { location },
            } = instruction.operation
            else {
                return None;
            };
            Some((at, location))
        });
    let Some((jump, Location::Register { register: target })) = indirect.next() else {
        return Ok(None);
    };
    if indirect.next().is_some() || target.part != RegisterPart::Full64 || jump < 3 {
        return Ok(None);
    }
    let load = jump - 2;
    let Operation::Move {
        destination: Location::Register { register },
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address:
                            address @ Address {
                                width: AddressWidth::W64,
                                base: Some(Gpr::Rsp),
                                index: Some(index),
                                scale: 8,
                                ..
                            },
                        width: Width::W64,
                    },
            },
        extend: Extend::None,
    } = instructions[load].operation
    else {
        return Ok(None);
    };
    if register != target || index == Gpr::Rsp || target.parent == Gpr::Rsp {
        return Ok(None);
    }
    let Some(restore) =
        fixed_rsp_adjustment(&instructions[jump - 1].operation).filter(|delta| *delta > 0)
    else {
        return Ok(None);
    };
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping
        || layout.needs_label(0)
        || !layout.straight(load, jump)
        || instructions.iter().enumerate().any(|(at, instruction)| {
            if at == jump {
                return false;
            }
            let flow = function.successors(instruction);
            matches!(instruction.operation, Operation::Call { .. })
                || flow.unresolved
                || flow.addresses().any(|va| layout.index(va).is_none())
        })
    {
        return Ok(None);
    }

    let preserved =
        RegSet::WIN64_RETURN.difference(RegSet::gpr(Gpr::Rax).union(RegSet::gpr(Gpr::Rsp)));
    if preserved.contains_gpr(target.parent) {
        return Ok(None);
    }
    let mut result = None;
    for branch in 1..load {
        cancel.check()?;
        let Some((start, selector, count)) = guard(&layout, branch, load) else {
            continue;
        };
        if !keeps_index(&layout, start, load, selector, index, preserved) {
            continue;
        }
        let mut initial = State::default();
        for instruction in &instructions[..branch - 1] {
            cancel.check()?;
            let effect = liveness::effects(&instruction.operation);
            if effect.untracked
                || effect.defs.intersects(preserved)
                || initial.step(&instruction.operation).is_none()
            {
                return Ok(None);
            }
        }
        if initial.rsp.checked_add(restore) != Some(0) {
            continue;
        }
        let Some(targets) = slots(&initial, address, count) else {
            continue;
        };
        if result.is_some() {
            return Ok(None);
        }
        result = Some(Proof {
            source: instructions[jump].source,
            load_va: layout.va(load),
            register: target,
            targets,
        });
    }
    Ok(result)
}

fn guard(layout: &Layout<'_>, branch: usize, load: usize) -> Option<(usize, Register, u64)> {
    let instructions = &layout.function.instructions;
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = instructions[branch].operation
    else {
        return None;
    };
    let in_range = match condition {
        Condition::Below => target_va,
        Condition::AboveOrEqual => fallthrough_va,
        _ => return None,
    };
    let start = layout.index(in_range)?;
    if branch >= start
        || start > load
        || !layout.has_incoming(start, &[branch])
        || !layout.straight(branch - 1, branch)
        || start < load && !layout.straight(start, load)
        || branch > 1 && !layout.straight(0, branch - 1)
    {
        return None;
    }
    let Operation::Compare {
        left: Value::Read {
            location: Location::Register { register },
        },
        operator: Alu::Subtract,
        right: Value::Immediate { width, bits },
        flags: FlagEffects::Arithmetic,
    } = instructions[branch - 1].operation
    else {
        return None;
    };
    if !matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
        || register.parent == Gpr::Rsp
        || register.part.width() != width
        || !(2..=MAX_TAIL_CASES).contains(&bits)
    {
        return None;
    }
    Some((start, register, bits))
}

fn keeps_index(
    layout: &Layout<'_>,
    start: usize,
    load: usize,
    selector: Register,
    index: Gpr,
    preserved: RegSet,
) -> bool {
    let mut selector_intact = true;
    let mut index_is_bounded = selector.parent == index && selector.part == RegisterPart::Full64;
    for instruction in &layout.function.instructions[start..load] {
        let effect = liveness::effects(&instruction.operation);
        if effect.untracked
            || effect.writes_memory
            || effect.defs.contains_gpr(Gpr::Rsp)
            || effect.defs.intersects(preserved)
        {
            return false;
        }
        if effect.defs.contains_gpr(index) {
            index_is_bounded = selector_intact
                && instruction.operation
                    == (Operation::Move {
                        destination: Location::Register {
                            register: Register {
                                parent: index,
                                part: selector.part,
                            },
                        },
                        source: Value::Read {
                            location: Location::Register { register: selector },
                        },
                        extend: Extend::None,
                    });
        }
        selector_intact &= !effect.defs.contains_gpr(selector.parent);
    }
    index_is_bounded
}

fn slots(state: &State, mut address: Address, count: u64) -> Option<Vec<u64>> {
    address.index = None;
    address.scale = 1;
    let displacement = address.displacement as i64;
    let mut targets = Vec::new();
    for index in 0..i64::try_from(count).ok()? {
        address.displacement = displacement.checked_add(index * 8)? as u64;
        targets.push(state.read(Location::Memory {
            address,
            width: Width::W64,
        })??);
    }
    Some(targets)
}
