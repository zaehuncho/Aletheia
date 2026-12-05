//! Prove read effects for a stack copy returned as an integer and its wrappers.

use super::{Callee, MappedCopy, PointerMemory, leaf::Proof};
use crate::ir::frame::{WIN64_HOME_BYTES, arg_index, fixed_rsp_adjustment};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Instruction, Location, Operation, RegisterPart, Target,
    Value, Width,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy)]
enum Origin {
    Entry(usize),
    Constant(u64),
    Stack(i64),
    Image(u64),
    Unknown,
}

struct Prefix {
    rsp: i64,
    arguments: [Origin; 4],
    home: [Option<Origin>; 4],
}

impl Prefix {
    fn entry() -> Self {
        Self {
            rsp: 0,
            arguments: std::array::from_fn(Origin::Entry),
            home: [None; 4],
        }
    }

    fn recover(instructions: &[Instruction]) -> Option<Self> {
        let mut prefix = Self::entry();
        for instruction in instructions {
            prefix.step(&instruction.operation)?;
        }
        prefix.call_frame().then_some(prefix)
    }

    fn call_frame(&self) -> bool {
        self.rsp.rem_euclid(16) == 8 && self.rsp + WIN64_HOME_BYTES <= 0
    }

    fn step(&mut self, operation: &Operation) -> Option<()> {
        if let Some(delta) = fixed_rsp_adjustment(operation) {
            if self.rsp != 0 || delta >= 0 {
                return None;
            }
            self.rsp = delta;
            return Some(());
        }
        match *operation {
            Operation::Move {
                destination,
                source,
                extend: Extend::None,
            } => {
                self.store(destination, source)?;
            }
            Operation::Address {
                destination,
                address,
            } if destination.part == RegisterPart::Full64 => {
                self.arguments[arg_index(destination.parent)?] =
                    Origin::Stack(self.offset(address)?);
            }
            Operation::Nop => {}
            _ => return None,
        }
        Some(())
    }

    fn offset(&self, address: Address) -> Option<i64> {
        if address.width != AddressWidth::W64
            || address.base != Some(Gpr::Rsp)
            || address.index.is_some()
        {
            return None;
        }
        self.rsp.checked_add(address.displacement as i64)
    }

    fn home_index(&self, address: Address) -> Option<usize> {
        let offset = self.offset(address)?;
        if offset % 8 != 0 || !(8..=WIN64_HOME_BYTES).contains(&offset) {
            return None;
        }
        Some((offset / 8 - 1) as usize)
    }

    fn store(&mut self, destination: Location, source: Value) -> Option<()> {
        let origin = match source {
            Value::Immediate { bits, width } if width == destination.width() => {
                Origin::Constant(bits & width.mask())
            }
            Value::Read { location }
                if location.width() == Width::W64 && destination.width() == Width::W64 =>
            {
                match location {
                    Location::Register { register } => self.arguments[arg_index(register.parent)?],
                    Location::Memory { address, .. } => self.home[self.home_index(address)?]?,
                }
            }
            _ => return None,
        };
        match destination {
            Location::Register { register }
                if matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64) =>
            {
                self.arguments[arg_index(register.parent)?] = origin;
            }
            Location::Memory {
                address,
                width: Width::W64,
            } if !matches!(origin, Origin::Stack(_)) => {
                self.home[self.home_index(address)?] = Some(origin);
            }
            _ => return None,
        }
        Some(())
    }
}

/// Prove a verified linear procedure whose only visible memory effects are
/// fixed CRT copies to image data. Follow entry pointers through full-width
/// register copies and private home spills. Only the copy can observe them.
pub(super) fn prove_image_copies(
    callee: &Callee,
    copies: &BTreeMap<usize, MappedCopy>,
) -> Option<Proof> {
    if callee.observed_result.as_ref()?.width != Width::W64
        || !callee.stack_inputs.is_empty()
        || !callee.local.frame.scalar_arguments.is_empty()
    {
        return None;
    }
    let instructions = &callee.local.function.instructions;
    let [body @ .., restore, ret] = instructions.as_slice() else {
        return None;
    };
    let mut prefix = Prefix::entry();
    let mut proof = Proof::default();
    let mut result_ready = false;
    for (at, instruction) in body.iter().enumerate() {
        match instruction.operation {
            Operation::Call {
                target: Target::Direct { .. },
                return_va,
            } => {
                let copy = copies.get(&at)?;
                let [
                    Origin::Image(destination),
                    source,
                    Origin::Constant(count),
                    _,
                ] = prefix.arguments
                else {
                    return None;
                };
                if !prefix.call_frame()
                    || destination != copy.destination
                    || count != u64::from(copy.bytes)
                    || return_va != instructions[at + 1].source.va
                {
                    return None;
                }
                match source {
                    Origin::Image(va) if copy.source == Some(va) => proof.image_memory.reads = true,
                    Origin::Entry(position) if copy.source.is_none() => {
                        proof.memory.reads = true;
                        let size = &mut proof.pointer_sizes[position];
                        *size = Some(size.unwrap_or(0).max(copy.bytes));
                        proof.relocatable[position] = true;
                    }
                    _ => return None,
                }
                proof.image_memory.writes = true;
                prefix.arguments.fill(Origin::Unknown);
                result_ready = true;
            }
            Operation::Address {
                destination,
                address,
            } if destination.part == RegisterPart::Full64
                && address.width == AddressWidth::W64
                && address.base.is_none()
                && address.index.is_none() =>
            {
                if destination.parent == Gpr::Rax {
                    // Base-free address expressions outside proved image
                    // data do not have a relocation-aware C result.
                    if !copies.values().any(|copy| {
                        address.displacement == copy.destination
                            || copy.source == Some(address.displacement)
                    }) {
                        return None;
                    }
                    result_ready = true;
                } else {
                    prefix.arguments[arg_index(destination.parent)?] =
                        Origin::Image(address.displacement);
                }
            }
            _ => prefix.step(&instruction.operation)?,
        }
    }
    if !result_ready
        || !proof.image_memory.writes
        || fixed_rsp_adjustment(&restore.operation) != prefix.rsp.checked_neg()
        || !matches!(ret.operation, Operation::Return { stack_adjust: 0 })
    {
        return None;
    }
    for (position, size) in proof.pointer_sizes.iter().enumerate() {
        if size.is_some()
            && !callee.local.frame.arguments.iter().any(|argument| {
                usize::from(argument.position) == position + 1
                    && argument
                        .uses
                        .iter()
                        .any(|usage| usage.part == RegisterPart::Full64)
            })
        {
            return None;
        }
    }
    proof.fixed_pointer_effects = proof.memory.reads;
    Some(proof)
}

pub(super) fn prove(callee: &Callee, copy_targets: &BTreeSet<u64>) -> Option<Proof> {
    let instructions = &callee.local.function.instructions;
    let result = callee.observed_result.as_ref()?.width;
    if !matches!(result, Width::W32 | Width::W64)
        || !callee.stack_inputs.is_empty()
        || !callee.local.frame.scalar_arguments.is_empty()
    {
        return None;
    }
    let [body @ .., restore, ret] = instructions.as_slice() else {
        return None;
    };
    let index = body
        .iter()
        .position(|item| matches!(item.operation, Operation::Call { .. }))?;
    let call = &body[index];
    let Operation::Call {
        target: Target::Direct { va },
        return_va,
    } = call.operation
    else {
        return None;
    };
    let prefix = Prefix::recover(&body[..index])?;
    if return_va != instructions[index + 1].source.va
        || fixed_rsp_adjustment(&restore.operation) != Some(-prefix.rsp)
        || !matches!(ret.operation, Operation::Return { stack_adjust: 0 })
    {
        return None;
    }
    let (origin, size, relocatable) = match &body[index + 1..] {
        [load] if copy_targets.contains(&va) => {
            let [
                Origin::Stack(offset),
                Origin::Entry(input),
                Origin::Constant(size),
                _,
            ] = prefix.arguments
            else {
                return None;
            };
            let Operation::Move {
                destination: Location::Register { register },
                source:
                    Value::Read {
                        location: Location::Memory { address, width },
                    },
                extend: Extend::None,
            } = load.operation
            else {
                return None;
            };
            if register.parent != Gpr::Rax
                || register.part.width() != result
                || width != result
                || size != u64::from(width.bits() / 8)
                || offset < prefix.rsp + WIN64_HOME_BYTES
                || offset.checked_add(size as i64)? > 0
                || prefix.offset(address) != Some(offset)
            {
                return None;
            }
            (input, size as u32, true)
        }
        [] => forwarded_read(callee, call, va, &prefix, result)?,
        _ => return None,
    };
    // Recovery must report the same entry input for callers to materialize it.
    if !callee.local.frame.arguments.iter().any(|argument| {
        usize::from(argument.position) == origin + 1
            && argument
                .uses
                .iter()
                .any(|usage| usage.part == RegisterPart::Full64)
    }) {
        return None;
    }
    let mut proof = Proof {
        memory: PointerMemory {
            reads: true,
            writes: false,
        },
        fixed_pointer_effects: relocatable
            || callee
                .leaf_proof
                .as_ref()
                .is_some_and(|proof| proof.fixed_pointer_effects),
        ..Proof::default()
    };
    proof.pointer_sizes[origin] = Some(size);
    proof.relocatable[origin] = relocatable;
    Some(proof)
}

fn forwarded_read(
    callee: &Callee,
    call: &Instruction,
    target: u64,
    prefix: &Prefix,
    result: Width,
) -> Option<(usize, u32, bool)> {
    let [site] = callee.local.frame.call_sites.as_slice() else {
        return None;
    };
    let [input] = site.arguments.as_slice() else {
        return None;
    };
    if site.source != call.source
        || site.target_va != target
        || site.tail
        || !site.has_closed_integer_proof()
        || site.image_memory.is_some()
        || site.pointer_memory
            != Some(PointerMemory {
                reads: true,
                writes: false,
            })
        || !site.scalar_arguments.is_empty()
        || !site.stack_arguments.is_empty()
        || site.observed_result.as_ref()?.width != result
        || input.register.part != RegisterPart::Full64
        || input.nul_terminated_unit.is_some()
    {
        return None;
    }
    let Origin::Entry(input_position) = prefix.arguments[arg_index(input.register.parent)?] else {
        return None;
    };
    Some((
        input_position,
        input.minimum_object_size?,
        input.relocatable_pointer,
    ))
}
