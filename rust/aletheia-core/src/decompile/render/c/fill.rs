//! Prove that a CRT fill stays within its entry buffer.

use super::calls::ARGUMENT_REGISTERS;
use super::stack::stack_offset;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{ValueOrigin, value_origin};
use crate::ir::flow::{Definition, Layout, Ssa, full_register_origin};
use crate::ir::frame::{CallSpillBoundary, StackState, guarded_entry_partition};
use crate::ir::liveness;
use crate::ir::{
    Address, AddressWidth, Alu, Condition, FlagEffects, Gpr, Location, Operation, Register,
    RegisterPart, Value, Width,
};

pub(super) fn within_entry_object(layout: &Layout<'_>, ssa: &Ssa, call: usize) -> bool {
    // The call uses (entry_base + bias, (entry_size - bias) & !mask).
    // The same bounded bias must reach both calculations.
    let Some(Definition::Write(add)) = ssa.register(call, Gpr::Rcx) else {
        return false;
    };
    let Some(Definition::Write(round)) = ssa.register(call, Gpr::R8) else {
        return false;
    };
    let Some(bias) = register_update(layout, add, Gpr::Rcx, Alu::Add) else {
        return false;
    };
    let Some(Definition::Write(mask_at)) = ssa.register(add, bias) else {
        return false;
    };
    let Some(mask) = low_mask(layout, mask_at, bias) else {
        return false;
    };
    let operations = &layout.function.instructions;
    if !matches!(
        operations[round].operation,
        Operation::Update {
            destination: Location::Register { register: Register {
                parent: Gpr::R8, part: RegisterPart::Full64,
            }},
            operator: Alu::And,
            source: Value::Immediate { width: Width::W64, bits },
            ..
        } if bits == !mask
    ) {
        return false;
    }
    let Some(Definition::Write(subtract)) = ssa.register(round, Gpr::R8) else {
        return false;
    };
    if register_update(layout, subtract, Gpr::R8, Alu::Subtract) != Some(bias)
        || ssa.register(subtract, bias) != Some(Definition::Write(mask_at))
    {
        return false;
    }
    let Some(base) = entry_register(layout, ssa, add, Gpr::Rcx) else {
        return false;
    };
    let Some(size) = entry_register(layout, ssa, subtract, Gpr::R8) else {
        return false;
    };
    // bias <= mask. An original count above 2*mask prevents subtraction
    // from wrapping and leaves at least one byte after rounding down.
    base != size
        && mask
            .checked_mul(2)
            .and_then(|twice| twice.checked_add(1))
            .is_some_and(|minimum| guarded_floor(layout, ssa, subtract, size, minimum))
}

pub(super) fn clamped_padding(layout: &Layout<'_>, ssa: &Ssa, call: usize) -> Option<()> {
    // Recover (base + used, capacity - used) from full-width values.
    let (dst, Definition::Write(address)) = full_definition(layout, ssa, call, Gpr::Rcx)? else {
        return None;
    };
    let (count, Definition::Write(subtract)) = full_definition(layout, ssa, call, Gpr::R8)? else {
        return None;
    };
    let used = register_update(layout, subtract, count, Alu::Subtract)?;
    let used_definition = full_definition(layout, ssa, subtract, used)?;
    let capacity = clamped_count(layout, ssa, used_definition.0, used_definition.1)?;
    if entry_register(layout, ssa, subtract, count) != Some(capacity) {
        return None;
    }
    let Operation::Address {
        destination,
        address:
            Address {
                width: AddressWidth::W64,
                base: Some(base),
                index: Some(index),
                scale: 1,
                displacement: 0,
                ..
            },
    } = layout.function.instructions[address].operation
    else {
        return None;
    };
    if full_register(destination)? != dst {
        return None;
    }
    for (base, offset) in [(base, index), (index, base)] {
        if entry_register(layout, ssa, address, base).is_some_and(|base| base != capacity)
            && full_definition(layout, ssa, address, offset) == Some(used_definition)
        {
            return Some(());
        }
    }
    None
}

/// Recover the same partition when the compiler stores the clamped count
/// at a control-flow join and reloads it for each calculation.
pub(super) fn spilled_padding(
    layout: &Layout<'_>,
    ssa: &Ssa,
    states: &[StackState],
    call: usize,
    call_boundary: CallSpillBoundary<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some((destination, Definition::Write(add))) = full_definition(layout, ssa, call, Gpr::Rcx)
    else {
        return Ok(false);
    };
    let Some((capacity, Definition::Write(subtract))) = full_definition(layout, ssa, call, Gpr::R8)
    else {
        return Ok(false);
    };
    let (Some(address_offset), Some(used)) = (
        register_update(layout, add, destination, Alu::Add),
        register_update(layout, subtract, capacity, Alu::Subtract),
    ) else {
        return Ok(false);
    };
    let (Some((first, slot)), Some((second, other_slot))) = (
        private_reload(layout, ssa, states, subtract, used),
        private_reload(layout, ssa, states, add, address_offset),
    ) else {
        return Ok(false);
    };
    let (start, end) = (first.min(second), first.max(second));
    // The additions, subtractions and reloads must come from the same
    // execution of the straight-line suffix, even if the body has loops.
    if slot != other_slot
        || !(start..call).contains(&subtract)
        || !(start..call).contains(&add)
        || !layout.straight(start, call)
    {
        return Ok(false);
    }
    for (instruction, state) in layout.function.instructions[start..end]
        .iter()
        .zip(&states[start..end])
    {
        cancel.check()?;
        let effects = liveness::effects(&instruction.operation);
        if effects.writes_memory || effects.untracked || state.rsp != states[end].rsp {
            return Ok(false);
        }
    }
    guarded_entry_partition(
        layout,
        (subtract, capacity, used),
        (add, destination),
        call_boundary,
        cancel,
    )
}

fn private_reload(
    layout: &Layout<'_>,
    ssa: &Ssa,
    states: &[StackState],
    at: usize,
    register: Gpr,
) -> Option<(usize, i64)> {
    let (parent, Definition::Write(load)) = full_definition(layout, ssa, at, register)? else {
        return None;
    };
    let Operation::Move {
        destination: Location::Register { register },
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W64,
                    },
            },
        extend: crate::ir::Extend::None,
    } = layout.function.instructions[load].operation
    else {
        return None;
    };
    let state = states[load];
    let offset = stack_offset(address, None, state)?;
    (full_register(register)? == parent && offset >= state.rsp? && offset.checked_add(8)? <= 0)
        .then_some((load, offset))
}

/// If capacity is nonzero, selecting value on value < capacity and
/// `capacity - 1` otherwise makes the result strictly less than capacity.
pub(super) fn clamped_count(
    layout: &Layout<'_>,
    ssa: &Ssa,
    register: Gpr,
    definition: Definition,
) -> Option<Gpr> {
    let (register, Definition::Write(select)) =
        full_register_origin(layout, ssa, register, definition)?
    else {
        return None;
    };
    let Operation::ConditionalMove {
        destination,
        source: Location::Register { register: selected },
        condition: Condition::Below,
    } = layout.function.instructions[select].operation
    else {
        return None;
    };
    if full_register(destination)? != register {
        return None;
    }
    let selected = full_register(selected)?;
    let Definition::Write(compare) = ssa.flags(select)? else {
        return None;
    };
    let Operation::Compare {
        left,
        right,
        operator: Alu::Subtract,
        flags: FlagEffects::Arithmetic,
    } = layout.function.instructions[compare].operation
    else {
        return None;
    };
    let compared = full_operand(left)?;
    if full_definition(layout, ssa, compare, compared)?
        != full_definition(layout, ssa, select, selected)?
    {
        return None;
    }
    let capacity = entry_register(layout, ssa, compare, full_operand(right)?)?;
    let (fallback, Definition::Write(bias)) = full_definition(layout, ssa, select, register)?
    else {
        return None;
    };
    let Operation::Address {
        destination,
        address:
            Address {
                width: AddressWidth::W64,
                base: Some(base),
                index: None,
                displacement: u64::MAX,
                ..
            },
    } = layout.function.instructions[bias].operation
    else {
        return None;
    };
    (full_register(destination)? == fallback
        && entry_register(layout, ssa, bias, base) == Some(capacity)
        && guarded_floor(layout, ssa, select, capacity, 1))
    .then_some(capacity)
}

fn full_definition(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Gpr,
) -> Option<(Gpr, Definition)> {
    full_register_origin(layout, ssa, register, ssa.register(at, register)?)
}

fn full_operand(value: Value) -> Option<Gpr> {
    match value {
        Value::Read {
            location: Location::Register { register },
        } => full_register(register),
        _ => None,
    }
}

fn full_register(register: Register) -> Option<Gpr> {
    (register.part == RegisterPart::Full64).then_some(register.parent)
}

fn register_update(layout: &Layout<'_>, at: usize, target: Gpr, operator: Alu) -> Option<Gpr> {
    match layout.function.instructions[at].operation {
        Operation::Update {
            destination:
                Location::Register {
                    register:
                        Register {
                            parent,
                            part: RegisterPart::Full64,
                        },
                },
            operator: actual,
            source:
                Value::Read {
                    location:
                        Location::Register {
                            register:
                                Register {
                                    parent: input,
                                    part: RegisterPart::Full64,
                                },
                        },
                },
            ..
        } if parent == target && actual == operator => Some(input),
        _ => None,
    }
}

fn low_mask(layout: &Layout<'_>, at: usize, bias: Gpr) -> Option<u64> {
    let Operation::Update {
        destination: Location::Register { register },
        operator: Alu::And,
        source: Value::Immediate { width, bits },
        ..
    } = layout.function.instructions[at].operation
    else {
        return None;
    };
    // A write to a 32-bit register zero-extends the entire bias.
    (register.parent == bias
        && matches!(register.part, RegisterPart::Full64 | RegisterPart::Low32)
        && register.part.width() == width
        && bits <= width.mask()
        && bits > 0
        && bits.checked_add(1).is_some_and(u64::is_power_of_two))
    .then_some(bits)
}

fn entry_register(layout: &Layout<'_>, ssa: &Ssa, at: usize, parent: Gpr) -> Option<Gpr> {
    let register = Register {
        parent,
        part: RegisterPart::Full64,
    };
    let input = match value_origin(layout, ssa, at, register) {
        ValueOrigin::Forwarded => register,
        ValueOrigin::ForwardedRegister { input, .. } => input,
        _ => return None,
    };
    (input.part == RegisterPart::Full64 && ARGUMENT_REGISTERS.contains(&input.parent))
        .then_some(input.parent)
}

fn guarded_floor(layout: &Layout<'_>, ssa: &Ssa, mut at: usize, size: Gpr, minimum: u64) -> bool {
    for _ in 0..16 {
        let &[previous] = layout.predecessors[at].as_slice() else {
            break;
        };
        if previous >= at || !layout.has_incoming(at, &[previous]) {
            break;
        }
        if unsigned_floor(layout, ssa, previous, at, size).is_some_and(|floor| floor >= minimum) {
            return true;
        }
        at = previous;
    }
    false
}

fn unsigned_floor(
    layout: &Layout<'_>,
    ssa: &Ssa,
    branch: usize,
    accepted: usize,
    size: Gpr,
) -> Option<u64> {
    let instructions = &layout.function.instructions;
    let Operation::Branch {
        condition,
        target_va,
        fallthrough_va,
    } = instructions[branch].operation
    else {
        return None;
    };
    let destination = layout.va(accepted);
    if target_va == fallthrough_va || ![target_va, fallthrough_va].contains(&destination) {
        return None;
    }
    let Definition::Write(compare) = ssa.flags(branch)? else {
        return None;
    };
    if matches!(
        (condition, destination == target_va),
        (Condition::NotEqual, true) | (Condition::Equal, false)
    ) {
        let Operation::Compare {
            left,
            right,
            operator: Alu::And,
            flags: FlagEffects::Logical,
        } = instructions[compare].operation
        else {
            return None;
        };
        return (left == right
            && entry_register(layout, ssa, compare, full_operand(left)?) == Some(size))
        .then_some(1);
    }
    let strict = match (condition, destination == target_va) {
        (Condition::Above, true) | (Condition::BelowOrEqual, false) => true,
        (Condition::AboveOrEqual, true) | (Condition::Below, false) => false,
        _ => return None,
    };
    let Operation::Compare {
        left: Value::Read {
            location: Location::Register { register },
        },
        operator: Alu::Subtract,
        right: Value::Immediate {
            width: Width::W64,
            bits,
        },
        flags: FlagEffects::Arithmetic,
    } = instructions[compare].operation
    else {
        return None;
    };
    if register.part != RegisterPart::Full64
        || entry_register(layout, ssa, compare, register.parent) != Some(size)
    {
        return None;
    }
    bits.checked_add(u64::from(strict))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;
    use crate::{disasm::disassemble_linear, ir::lift_function};

    #[test]
    fn clamped_padding_reuses_the_full_width_count_and_its_nonzero_capacity() {
        const ENTRY: u64 = 0x1_4000_1000;
        let code = [
            0x48, 0x85, 0xd2, // test rdx, rdx
            0x74, 26, // je done
            0x4c, 0x8d, 0x4a, 0xff, // lea r9, [rdx-1]
            0x4c, 0x3b, 0xc2, // cmp r8, rdx
            0x4d, 0x0f, 0x42, 0xc8, // cmovb r9, r8
            0x4a, 0x8d, 0x0c, 0x09, // lea rcx, [rcx+r9]
            0x4c, 0x29, 0xca, // sub rdx, r9
            0x4c, 0x8b, 0xc2, // mov r8, rdx
            0xe8, 0, 0, 0, 0,    // call fill
            0xc3, // done: ret
        ];
        let prove = |code: &[u8], fill_offset: u64| {
            let cancel = Cancellation::NEVER;
            let decoded = disassemble_linear(code, ENTRY, 64);
            let function =
                lift_function(Some(0x1_4000_0000), ENTRY, &decoded, vec![], cancel).unwrap();
            let layout = Layout::new(&function, cancel).unwrap();
            let ssa = Ssa::build(&layout, cancel).unwrap();
            clamped_padding(&layout, &ssa, layout.index(ENTRY + fill_offset).unwrap()).is_some()
        };
        assert!(prove(&code, 26));
        let mut unchanged_join = code.to_vec();
        unchanged_join.splice(16..16, [0x85, 0xc9, 0x74, 1, 0x90]);
        unchanged_join[4] += 5;
        assert!(prove(&unchanged_join, 31));

        let mut changed_join = code.to_vec();
        changed_join.splice(16..16, [0x85, 0xc9, 0x74, 3, 0x4d, 0x8b, 0xc8]);
        changed_join[4] += 7;
        assert!(!prove(&changed_join, 33));
        for (offset, byte) in [
            (2, 0xc9),  // check a different input
            (3, 0x75),  // enter on zero capacity
            (8, 0),     // capacity rather than capacity minus one
            (9, 0x44),  // compare low halves only
            (14, 0x4c), // signed selection
            (19, 0x49), // scaled destination index
            (22, 0xc2), // subtract the unclamped input
        ] {
            let mut changed = code;
            changed[offset] = byte;
            assert!(!prove(&changed, 26), "mutation at byte {offset}");
        }
    }
}
