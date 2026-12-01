//! Prove stack confinement independently of the scalar C call contract.

use super::{LocalFunction, preservation};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::frame::{MAX_FIXED_STACK_BYTES, WIN64_HOME_BYTES, fixed_rsp_adjustment};
use crate::ir::liveness::{self, Control, Effects, Liveness, RegSet};
use crate::ir::{Address, AddressWidth, Gpr, Location, Operation, Target};
use std::collections::BTreeSet;

pub(in crate::ir::calls) fn proves_stack_confinement(
    callee: &LocalFunction,
    confined: &BTreeSet<u64>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let function = &callee.function;
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping
        || callee.stack_states.len() != function.instructions.len()
        || callee.frame.partial
        || function.seh.is_some()
        || function.cxx_eh.is_some()
    {
        return Ok(false);
    }
    let Some(saves) = preservation::Plan::collect(callee, &layout, cancel)? else {
        return Ok(false);
    };
    let mut nested = vec![None; function.instructions.len()];
    let mut returns = false;
    for (at, instruction) in function.instructions.iter().enumerate() {
        cancel.check()?;
        let Some(rsp) = callee.stack_states[at]
            .rsp
            .filter(|rsp| (-MAX_FIXED_STACK_BYTES..=0).contains(rsp))
        else {
            return Ok(false);
        };
        let operation = &instruction.operation;
        let successors = function.successors(instruction);
        if successors.unresolved || successors.addresses().any(|va| layout.index(va).is_none()) {
            return Ok(false);
        }
        if let Operation::Call { target, return_va } = *operation {
            let [next] = layout.successors(at) else {
                return Ok(false);
            };
            if !matches!(target, Target::Direct { va } if confined.contains(&va))
                || rsp.rem_euclid(16) != 8
                || rsp + WIN64_HOME_BYTES > 0
                || layout.va(*next) != return_va
                || callee.stack_states[*next].rsp != Some(rsp)
            {
                return Ok(false);
            }
            let clobbers = super::super::INTEGER_CALL_CLOBBERS.union(RegSet::gpr(Gpr::Rax));
            nested[at] = Some(Effects {
                uses: RegSet::ALL,
                defs: clobbers,
                kills: clobbers,
                reads_memory: true,
                writes_memory: true,
                untracked: false,
                control: Control::Next,
            });
            continue;
        }
        if let Operation::Return { stack_adjust } = *operation {
            if rsp != 0 || stack_adjust != 0 {
                return Ok(false);
            }
            returns = true;
            continue;
        }
        // The save plan checks the concrete offsets, ordering and lifetime
        // of every PUSH/POP save and restore, including across nested calls.
        if saves.actions[at].is_some() {
            continue;
        }
        let effects = liveness::effects(operation);
        if effects.untracked || effects.control == Control::Barrier {
            return Ok(false);
        }
        if effects.defs.contains_gpr(Gpr::Rsp) {
            let (Some(delta), [next]) = (fixed_rsp_adjustment(operation), layout.successors(at))
            else {
                return Ok(false);
            };
            if rsp.checked_add(delta) != callee.stack_states[*next].rsp {
                return Ok(false);
            }
        }
        if effects.writes_memory {
            let Some((start, end)) = fixed_stack_write(operation, rsp) else {
                return Ok(false);
            };
            if start < rsp
                || !(end <= 0 || start >= 8 && end <= 8 + WIN64_HOME_BYTES)
                || saves.overlaps(start, end)
            {
                return Ok(false);
            }
        }
    }
    if !returns {
        return Ok(false);
    }
    let live = Liveness::compute_with_effects(
        &layout,
        RegSet::gpr(Gpr::Rsp),
        |instruction| nested[layout.index(instruction.source.va)?],
        cancel,
    )?;
    // Reads through pointers can affect values and branches, but cannot
    // overwrite a saved lane. The write checks above supply that guarantee.
    let pointer_writes = vec![None; function.instructions.len()];
    saves.proves(callee, &layout, &live, &nested, &pointer_writes, cancel)
}

fn fixed_stack_write(operation: &Operation, rsp: i64) -> Option<(i64, i64)> {
    let (Operation::Move { destination, .. } | Operation::Update { destination, .. }) = *operation
    else {
        return None;
    };
    let Location::Memory {
        address:
            Address {
                width: AddressWidth::W64,
                base: Some(Gpr::Rsp),
                index: None,
                displacement,
                ..
            },
        width,
    } = destination
    else {
        return None;
    };
    let start = rsp.checked_add(displacement as i64)?;
    Some((start, start.checked_add(i64::from(width.bits() / 8))?))
}
