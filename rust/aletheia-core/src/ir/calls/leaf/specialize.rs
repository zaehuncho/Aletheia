//! Specialize pointer offsets using integer values proved at one call site.

use super::{ARGUMENT_REGISTERS, Proof, prove};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{graph::LocalFunction, stack};
use crate::ir::flow::{
    Definition, Layout, Ssa, constant_written, register_projection, written_register,
};
use crate::ir::{
    Address, AddressWidth, Extend, Location, Operation, Register, RegisterPart, Value,
};

pub(in crate::ir::calls) fn specialize(
    callee: &LocalFunction,
    inputs: &[stack::Incoming],
    arguments: [Option<u64>; 4],
    maximum_object_bytes: Option<u32>,
    cancel: Cancellation<'_>,
) -> Result<Option<Proof>, Cancelled> {
    let indexed_memory = |location| {
        matches!(
            location,
            Location::Memory {
                address: Address { index: Some(_), .. },
                ..
            }
        )
    };
    if arguments.iter().all(Option::is_none)
        || callee.frame.partial
        || !callee.function.instructions.iter().any(|instruction| {
            matches!(instruction.operation, Operation::Move { destination, source, .. }
                if indexed_memory(destination)
                    || matches!(source, Value::Read { location } if indexed_memory(location)))
        })
    {
        return Ok(None);
    }
    let layout = Layout::new(&callee.function, cancel)?;
    if layout.overlapping {
        return Ok(None);
    }
    let ssa = Ssa::build(&layout, cancel)?;
    let constants = Constants {
        layout: &layout,
        ssa: &ssa,
        arguments,
    };
    let mut normalized = None;
    for (index, instruction) in callee.function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Move {
            destination,
            source,
            extend,
        } = instruction.operation
        else {
            continue;
        };
        let new_destination = constants.location(index, destination);
        let new_source = match source {
            Value::Read { location } => Value::Read {
                location: constants.location(index, location),
            },
            _ => source,
        };
        if new_destination != destination || new_source != source {
            normalized
                .get_or_insert_with(|| callee.function.clone())
                .instructions[index]
                .operation = Operation::Move {
                destination: new_destination,
                source: new_source,
                extend,
            };
        }
    }
    let Some(function) = normalized else {
        return Ok(None);
    };
    // Original caller and callee IR retain their indexed operands. Reuse the
    // closed-leaf proof on a view in which the address is equivalent at this site.
    let callee = LocalFunction {
        rva: callee.rva,
        function,
        frame: callee.frame.clone(),
        stack_states: callee.stack_states.clone(),
        image: callee.image.clone(),
    };
    let layout = Layout::new(&callee.function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    let Some(mut proof) = prove(&callee, &layout, &ssa, inputs, maximum_object_bytes, cancel)?
    else {
        return Ok(None);
    };
    // A known entry value can contribute to an address after recompilation.
    // Such an argument must keep its numeric identity at this call site.
    for (relocatable, constant) in proof.relocatable.iter_mut().zip(arguments) {
        if constant.is_some() {
            *relocatable = false;
        }
    }
    Ok(Some(proof))
}

struct Constants<'a> {
    layout: &'a Layout<'a>,
    ssa: &'a Ssa,
    arguments: [Option<u64>; 4],
}

impl Constants<'_> {
    fn location(&self, at: usize, location: Location) -> Location {
        let Location::Memory { address, width } = location else {
            return location;
        };
        self.address(at, address)
            .map_or(location, |address| Location::Memory { address, width })
    }

    fn address(&self, at: usize, address: Address) -> Option<Address> {
        if address.width != AddressWidth::W64 {
            return None;
        }
        let base = address.base?;
        let index = address.index?;
        let full = |parent| Register {
            parent,
            part: RegisterPart::Full64,
        };
        let constant = |parent| self.read(at, full(parent), 16);
        // Leave one ABI pointer register as the base. The closed-leaf proof
        // still verifies that it reaches this use as an entry pointer.
        let (base, offset) = if ARGUMENT_REGISTERS.contains(&base) {
            (
                base,
                constant(index)?.wrapping_mul(u64::from(address.scale)),
            )
        } else if address.scale == 1 && ARGUMENT_REGISTERS.contains(&index) {
            (index, constant(base)?)
        } else {
            return None;
        };
        Some(Address {
            base: Some(base),
            index: None,
            scale: 1,
            width: AddressWidth::W64,
            displacement: address.displacement.wrapping_add(offset),
        })
    }

    fn read(&self, at: usize, read: Register, remaining: usize) -> Option<u64> {
        let remaining = remaining.checked_sub(1)?;
        let full = |parent| Register {
            parent,
            part: RegisterPart::Full64,
        };
        let index = match self.ssa.register(at, read.parent)? {
            Definition::Entry => {
                let arg = ARGUMENT_REGISTERS
                    .iter()
                    .position(|&arg| arg == read.parent)?;
                return register_projection(self.arguments[arg]?, full(read.parent), read);
            }
            Definition::Write(index) => index,
            Definition::Phi(_) => return None,
        };
        let operation = &self.layout.function.instructions[index].operation;
        if let Some(bits) = constant_written(operation, read) {
            return Some(bits);
        }
        let written = written_register(operation, read.parent)?;
        let bits = match *operation {
            Operation::Address { address, .. } if address.index.is_none() => {
                let base = self.read(index, full(address.base?), remaining)?;
                let bits = base.wrapping_add(address.displacement);
                match address.width {
                    AddressWidth::W32 => bits & u64::from(u32::MAX),
                    AddressWidth::W64 => bits,
                }
            }
            Operation::Move {
                source:
                    Value::Read {
                        location: Location::Register { register },
                    },
                extend: Extend::None,
                ..
            } if register.part.width() == written.part.width() => {
                self.read(index, register, remaining)?
            }
            _ => return None,
        };
        register_projection(bits, written, read)
    }
}
