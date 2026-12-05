//! Bind a full-width NUL offset to the exact entry pointer it scanned.

use crate::ir::flow::{Definition, Ssa};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Function, Gpr, Location, Operation, Register, RegisterPart,
    Target, Value,
};
use std::collections::BTreeMap;

pub(super) fn root(
    function: &Function,
    ssa: &Ssa,
    (at, register): (usize, Gpr),
    lengths: &BTreeMap<u64, Gpr>,
    entry_argument: &dyn Fn(usize, Gpr) -> Option<u8>,
    preserves_spills: &dyn Fn(u64) -> bool,
) -> Option<u8> {
    let (add, result) = full_definition(function, ssa, at, register)?;
    let (left, right) = operands(&function.instructions[add].operation, result)?;
    for (base, length) in [(left, right), (right, left)] {
        let Some(root) = entry_argument(add, base) else {
            continue;
        };
        let Some((producer, Gpr::Rax)) = full_definition(function, ssa, add, length) else {
            continue;
        };
        let instruction = &function.instructions[producer];
        if !matches!(
            instruction.operation,
            Operation::Call {
                target: Target::Direct { .. },
                ..
            }
        ) || !preserves_spills(instruction.source.va)
        {
            continue;
        }
        if let Some(&input) = lengths.get(&instruction.source.va)
            && entry_argument(producer, input) == Some(root)
        {
            // This exact full-width sum reaches a byte already visited by
            // the scan. The caller keeps the original pointer and its copy
            // effects under the usual entry-object separation (A1).
            return Some(root);
        }
    }
    None
}

fn full_definition(
    function: &Function,
    ssa: &Ssa,
    mut at: usize,
    mut register: Gpr,
) -> Option<(usize, Gpr)> {
    for _ in 0..16 {
        let Definition::Write(definition) = ssa.register(at, register)? else {
            return None;
        };
        if let Operation::Move {
            destination,
            source: Value::Read { location },
            extend: Extend::None,
        } = function.instructions[definition].operation
            && full_register(destination) == Some(register)
            && let Some(source) = full_register(location)
        {
            at = definition;
            register = source;
        } else {
            return Some((definition, register));
        }
    }
    None
}

fn operands(operation: &Operation, result: Gpr) -> Option<(Gpr, Gpr)> {
    match *operation {
        Operation::Address {
            destination:
                Register {
                    parent,
                    part: RegisterPart::Full64,
                },
            address:
                Address {
                    width: AddressWidth::W64,
                    base: Some(base),
                    index: Some(index),
                    scale: 1,
                    displacement: 0,
                },
        } if parent == result => Some((base, index)),
        Operation::Update {
            destination,
            operator: Alu::Add,
            source: Value::Read { location },
            ..
        } if full_register(destination) == Some(result) => Some((result, full_register(location)?)),
        _ => None,
    }
}

fn full_register(location: Location) -> Option<Gpr> {
    match location {
        Location::Register {
            register:
                Register {
                    parent,
                    part: RegisterPart::Full64,
                },
        } => Some(parent),
        _ => None,
    }
}
