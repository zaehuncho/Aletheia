//! Prove reads through unmodified qwords loaded from entry objects.

use super::{IndexEvidence, argument_bounds::register_guard_limit};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Definition, Layout, Ssa, full_register_origin};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Location, Operation, RegisterPart, Source, Value, Width,
};

struct Capture {
    root: Gpr,
    offset: u32,
    at: usize,
}

/// The memory read will keep its exact operand and width. The guard proves
/// the relation between the index and the captured limit on that path.
pub(crate) fn root(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    (address, width): (Address, Width),
    entry_field: impl Fn(Source, Address) -> bool,
    blocked: &[bool],
) -> Option<Gpr> {
    let capture = |at, register| {
        capture(layout, ssa, at, register, &entry_field).filter(|capture| !blocked[capture.at])
    };
    let base = address.base?;
    if address.width != AddressWidth::W64 {
        return None;
    }
    let pointer = capture(at, base)?;
    let Some(index) = address.index else {
        return u32::try_from(address.displacement)
            .ok()
            .and_then(|offset| offset.checked_add(width.bits() / 8))
            .map(|_| pointer.root);
    };
    if width != Width::W8 || address.scale != 1 || address.displacement != 0 || index == base {
        return None;
    }
    let source = layout.function.instructions[at].source;
    let (
        compare,
        Value::Read {
            location: Location::Register { register },
        },
    ) = register_guard_limit(
        layout,
        IndexEvidence {
            source,
            register: index,
            stride: 1,
        },
    )?
    else {
        return None;
    };
    (register.part == RegisterPart::Full64
        && capture(compare, register.parent).is_some_and(|limit| {
            limit.root == pointer.root && limit.offset.abs_diff(pointer.offset) >= 8
        }))
    .then_some(pointer.root)
}

fn capture(
    layout: &Layout<'_>,
    ssa: &Ssa,
    at: usize,
    register: Gpr,
    entry_field: &impl Fn(Source, Address) -> bool,
) -> Option<Capture> {
    let (definition_register, Definition::Write(at)) =
        full_register_origin(layout, ssa, register, ssa.register(at, register)?)?
    else {
        return None;
    };
    let instruction = &layout.function.instructions[at];
    let Operation::Move {
        destination: Location::Register { register: target },
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W64,
                    },
            },
        extend: Extend::None,
    } = instruction.operation
    else {
        return None;
    };
    if target.parent != definition_register
        || target.part != RegisterPart::Full64
        || address.width != AddressWidth::W64
        || address.index.is_some()
        || !entry_field(instruction.source, address)
    {
        return None;
    }
    let base = address.base?;
    let (root, definition) = full_register_origin(layout, ssa, base, ssa.register(at, base)?)?;
    if definition != Definition::Entry || !super::ARG_REGS.contains(&root) {
        return None;
    }
    let offset = u32::try_from(address.displacement).ok()?;
    offset.checked_add(8)?;
    Some(Capture { root, offset, at })
}

/// Mark each instruction reached after a barrier, including via a back edge.
pub(crate) fn prefix_barriers(
    layout: &Layout<'_>,
    barrier: impl Fn(usize, &Operation) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut blocked = vec![false; layout.function.instructions.len()];
    let mut pending = Vec::new();
    let mut block_successors = |at, pending: &mut Vec<usize>| {
        for &next in layout.successors(at) {
            if !std::mem::replace(&mut blocked[next], true) {
                pending.push(next);
            }
        }
    };
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if barrier(at, &instruction.operation) {
            block_successors(at, &mut pending);
        }
    }
    while let Some(at) = pending.pop() {
        cancel.check()?;
        block_successors(at, &mut pending);
    }
    Ok(blocked)
}
