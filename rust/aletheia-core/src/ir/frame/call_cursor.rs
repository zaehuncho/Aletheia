//! Bound call arguments that advance through private stack spills in a loop.

use super::{Flow, State, WIN64_HOME_BYTES, extend_pointer_size, private_slot};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{CursorValues, CursorWord, INTEGER_CALL_CLOBBERS, small_unknown_mask};
use crate::ir::evaluate::{Flags, constant_alu, supports_integer_effect};
use crate::ir::flow::Layout;
use crate::ir::liveness::{self, RegSet};
use crate::ir::{
    Address, Alu, Extend, FlagEffects, Function, Gpr, Instruction, Location, Operation, Register,
    RegisterPart, Target, Value, Width,
};
use std::collections::{BTreeMap, HashSet, VecDeque};

const MAX_STATES: usize = 2048;
const MAX_SPILLS: usize = 24;

#[derive(Clone, PartialEq, Eq, Hash)]
struct Path {
    registers: CursorValues,
    spills: BTreeMap<i64, (u32, CursorWord)>,
    entry_addresses: [[u64; 2]; 4],
}

impl Path {
    fn value(&self, operand: Value, frame: State) -> CursorWord {
        if let Value::Read {
            location: Location::Memory { address, width },
        } = operand
        {
            return private_slot(frame, address, width)
                .and_then(|slot| self.spills.get(&slot))
                .filter(|(saved_bytes, _)| *saved_bytes == width.bits() / 8)
                .map_or(CursorWord::Unknown, |(_, value)| *value);
        }
        self.registers.value(operand)
    }

    fn store(&mut self, at: i64, width: Width, value: CursorWord) -> Option<()> {
        let bytes = width.bits() / 8;
        let end = at.checked_add(i64::from(bytes))?;
        self.spills.retain(|offset, (saved_bytes, _)| {
            *offset >= end || offset.saturating_add(i64::from(*saved_bytes)) <= at
        });
        if value != CursorWord::Unknown {
            if self.spills.len() == MAX_SPILLS {
                return None;
            }
            self.spills.insert(at, (bytes, value));
        }
        Some(())
    }

    fn pointer_comparison(&self, operation: &Operation, frame: State) -> Option<ComparedPointers> {
        let Operation::Compare {
            left,
            right,
            operator: Alu::Subtract,
            flags: FlagEffects::Arithmetic,
        } = *operation
        else {
            return None;
        };
        if left.width() != Width::W64 || right.width() != Width::W64 {
            return None;
        }
        let (
            CursorWord::Argument {
                position,
                offset: left,
            },
            CursorWord::Argument {
                position: right_position,
                offset: right,
            },
        ) = (self.value(left, frame), self.value(right, frame))
        else {
            return None;
        };
        (position == right_position).then_some(ComparedPointers {
            position,
            offsets: [left as u64, right as u64],
        })
    }

    fn external_store(&self, address: Address, width: Width) -> Option<()> {
        let (_, offset) = self.registers.argument_address(address)?;
        u32::try_from(offset).ok()?.checked_add(width.bits() / 8)?;
        Some(())
    }

    fn apply(&mut self, instruction: &Instruction, frame: State) -> Option<()> {
        let operation = &instruction.operation;
        let effects = liveness::effects(operation);
        match *operation {
            Operation::Move {
                destination: Location::Memory { address, width },
                source,
                extend,
            } => {
                if let Some(slot) = private_slot(frame, address, width) {
                    let value = if extend == Extend::None && source.width() == width {
                        self.value(source, frame)
                    } else {
                        CursorWord::Unknown
                    };
                    self.store(slot, width, value)?;
                } else {
                    self.external_store(address, width)?;
                }
            }
            Operation::Move {
                destination: Location::Register { register },
                source:
                    Value::Read {
                        location: location @ Location::Memory { width, .. },
                    },
                extend,
            } => {
                let value = if extend == Extend::None && register.part.width() == width {
                    self.value(Value::Read { location }, frame)
                } else {
                    CursorWord::Unknown
                };
                self.registers.write(register, value);
            }
            Operation::Update {
                destination: Location::Memory { address, width },
                source,
                operator,
                flags,
            } => {
                if let Some(slot) = private_slot(frame, address, width) {
                    let destination = Value::Read {
                        location: Location::Memory { address, width },
                    };
                    let result = match (self.value(destination, frame), self.value(source, frame)) {
                        (CursorWord::Scalar(lhs), CursorWord::Scalar(rhs)) => {
                            constant_alu(operator, flags, width, lhs, rhs).ok()
                        }
                        _ => None,
                    };
                    if let Some((bits, flags)) = result {
                        self.registers.flags = flags;
                        self.store(slot, width, CursorWord::Scalar(bits))?;
                    } else {
                        self.registers.forget(effects.defs);
                        self.store(slot, width, CursorWord::Unknown)?;
                    }
                } else {
                    self.external_store(address, width)?;
                    self.registers.forget(effects.defs);
                }
            }
            Operation::Compare {
                left,
                right,
                operator,
                flags,
            } if effects.reads_memory => {
                self.registers.flags = match (self.value(left, frame), self.value(right, frame)) {
                    (CursorWord::Scalar(lhs), CursorWord::Scalar(rhs)) => {
                        constant_alu(operator, flags, left.width(), lhs, rhs)
                            .ok()?
                            .1
                    }
                    _ => Default::default(),
                };
            }
            _ if supports_integer_effect(operation)
                && !effects.untracked
                && !effects.writes_memory =>
            {
                self.registers.apply_scalar(instruction, effects);
            }
            _ => return None,
        }
        Some(())
    }

    fn across_call(&mut self, rsp: i64) -> Option<()> {
        let end = rsp.checked_add(WIN64_HOME_BYTES)?;
        if rsp.rem_euclid(16) != 8 || end > 0 {
            return None;
        }
        // The binding checks all of the child's pointer operands on this path.
        // Entry objects are outside this frame and the child's home is not.
        self.spills.retain(|offset, _| *offset >= end);
        self.registers
            .forget(INTEGER_CALL_CLOBBERS.union(RegSet::gpr(Gpr::Rax)));
        Some(())
    }
}

struct ComparedPointers {
    position: usize,
    offsets: [u64; 2],
}

impl ComparedPointers {
    fn paths(self, path: &Path) -> Vec<Path> {
        let [mut first, last] = path.entry_addresses[self.position];
        // Each operand is monotone in the entry address until it wraps to
        // zero. Their unsigned order is constant between those cut points.
        let mut cuts = self.offsets.map(u64::wrapping_neg);
        cuts.sort_unstable();
        let mut paths = Vec::with_capacity(3);
        for cut in cuts {
            if first < cut && cut <= last {
                paths.push(self.path(path, [first, cut - 1]));
                first = cut;
            }
        }
        paths.push(self.path(path, [first, last]));
        paths
    }

    fn path(&self, previous: &Path, range: [u64; 2]) -> Path {
        let [left, right] = self.offsets.map(|offset| range[0].wrapping_add(offset));
        let mut path = previous.clone();
        path.entry_addresses[self.position] = range;
        path.registers.flags = Flags {
            carry: Some(left < right),
            zero: Some(left == right),
            ..Flags::default()
        };
        path
    }
}

pub(super) fn prove(
    function: &Function,
    flow: &Flow,
    accesses: &[(usize, Gpr, u32)],
    preserves_spills: &dyn Fn(u64) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Option<[Option<u32>; 4]>, Cancelled> {
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping || function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(None);
    }
    let Some(entry) = layout.index(function.entry_va) else {
        return Ok(None);
    };
    let mut requests = vec![Vec::new(); function.instructions.len()];
    for (id, &(at, register, bytes)) in accesses.iter().enumerate() {
        requests[at].push((id, register, bytes));
    }
    let mut seen = vec![false; accesses.len()];
    let mut sizes = [None; 4];
    let mut visited = HashSet::new();
    let mut pending = VecDeque::from([(
        entry,
        Path {
            registers: CursorValues::entry(),
            spills: BTreeMap::new(),
            entry_addresses: [[0, u64::MAX]; 4],
        },
    )]);
    let mut returned = false;
    while let Some((at, mut path)) = pending.pop_front() {
        cancel.check()?;
        let Some(frame) = flow.before[at] else {
            return Ok(None);
        };
        let Some(rsp) = frame.alias(Gpr::Rsp) else {
            return Ok(None);
        };
        path.spills.retain(|offset, _| *offset >= rsp);
        if !visited.insert((at, path.clone())) {
            continue;
        }
        if visited.len() > MAX_STATES {
            return Ok(None);
        }
        let instruction = &function.instructions[at];
        match instruction.operation {
            Operation::Return { stack_adjust: 0 } => {
                returned = true;
                continue;
            }
            Operation::Branch {
                condition,
                target_va,
                fallthrough_va,
            } => {
                let (Some(taken), Some(fallthrough)) =
                    (layout.index(target_va), layout.index(fallthrough_va))
                else {
                    return Ok(None);
                };
                match path.registers.flags.test(condition) {
                    Ok(true) => pending.push_back((taken, path)),
                    Ok(false) => pending.push_back((fallthrough, path)),
                    Err(_) => {
                        pending.push_back((taken, path.clone()));
                        pending.push_back((fallthrough, path));
                    }
                }
                continue;
            }
            _ => {}
        }
        let [next] = layout.successors(at) else {
            return Ok(None);
        };
        match instruction.operation {
            Operation::Call { .. } => {
                if !preserves_spills(instruction.source.va)
                    || flow.before[*next].and_then(|state| state.alias(Gpr::Rsp)) != Some(rsp)
                {
                    return Ok(None);
                }
                for &(id, parent, bytes) in &requests[at] {
                    let register = Register {
                        parent,
                        part: RegisterPart::Full64,
                    };
                    let CursorWord::Argument { position, offset } =
                        path.registers.value(Value::Read {
                            location: Location::Register { register },
                        })
                    else {
                        return Ok(None);
                    };
                    let offset = i128::from(offset);
                    if !extend_pointer_size(&mut sizes[position], offset, offset, bytes) {
                        return Ok(None);
                    }
                    seen[id] = true;
                }
                if path.across_call(rsp).is_none() {
                    return Ok(None);
                }
            }
            Operation::Jump {
                target: Target::Direct { .. },
            } => {}
            _ => {
                if let Some(compare) = path.pointer_comparison(&instruction.operation, frame) {
                    pending.extend(compare.paths(&path).into_iter().map(|path| (*next, path)));
                    continue;
                }
                if let Some((register, mask)) =
                    small_unknown_mask(&path.registers, &instruction.operation)
                {
                    for bits in 0..=mask {
                        if bits & !mask != 0 {
                            continue;
                        }
                        cancel.check()?;
                        let Ok((value, flags)) = constant_alu(
                            Alu::And,
                            FlagEffects::Logical,
                            register.part.width(),
                            bits,
                            mask,
                        ) else {
                            return Ok(None);
                        };
                        let mut successor = path.clone();
                        successor
                            .registers
                            .write(register, CursorWord::Scalar(value));
                        successor.registers.flags = flags;
                        pending.push_back((*next, successor));
                    }
                    continue;
                }
                if path.apply(instruction, frame).is_none() {
                    return Ok(None);
                }
            }
        }
        pending.push_back((*next, path));
    }
    Ok((returned && seen.into_iter().all(|visited| visited)).then_some(sizes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_order_splits_at_both_wrap_points() {
        let path = Path {
            registers: CursorValues::entry(),
            spills: BTreeMap::new(),
            entry_addresses: [[0, u64::MAX]; 4],
        };
        let cases = [
            ([2, 8], [u64::MAX - 8, u64::MAX - 2, u64::MAX]),
            ([2, u64::MAX], [0, u64::MAX - 2, u64::MAX]),
        ];
        for (offsets, expected_ends) in cases {
            let paths = ComparedPointers {
                position: 0,
                offsets,
            }
            .paths(&path);
            let mut start = 0;
            let mut ends = Vec::new();
            for part in paths {
                let [lo, hi] = part.entry_addresses[0];
                assert_eq!(lo, start);
                for base in [lo, hi] {
                    let [left, right] = offsets.map(|offset| base.wrapping_add(offset));
                    assert_eq!(part.registers.flags.carry, Some(left < right));
                    assert_eq!(part.registers.flags.zero, Some(left == right));
                }
                start = hi.saturating_add(1);
                ends.push(hi);
            }
            assert_eq!(ends, expected_ends);
        }
    }
}
