//! Compose a Win64 integer proof from verified local call effects.

use super::{CallSite, INTEGER_CALL_CLOBBERS, ValueOrigin, graph::LocalFunction, leaf, stack};
use crate::cancellation::{Cancellation, Cancelled};
use crate::indirect::Kind;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::WIN64_HOME_BYTES;
use crate::ir::liveness::{self, Control, Effects, RegSet};
use crate::ir::{Gpr, Location, Operation, Target, Value, Width};
use std::collections::BTreeMap;

pub(super) fn prove(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    ssa: &Ssa,
    inputs: &[stack::Incoming],
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if callee.frame.call_sites.is_empty() {
        return Ok(false);
    }
    let mut effects = vec![None; callee.function.instructions.len()];
    let mut pointer_loads = BTreeMap::new();
    let mut sites = callee.frame.call_sites.iter();
    for (at, instruction) in callee.function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Call { target, return_va } = instruction.operation else {
            continue;
        };
        let va = match target {
            Target::Direct { va } => va,
            Target::Indirect { location } => {
                let Some(proof) = callee
                    .function
                    .indirect_target(instruction.source.va)
                    .filter(|proof| proof.kind == Kind::Call)
                else {
                    return Ok(false);
                };
                if matches!(location, Location::Memory { .. })
                    && !proof
                        .pointer_slots
                        .iter()
                        .any(|slot| slot.reads.contains(&instruction.source))
                    || !proof.record_pointer_loads(layout, &mut pointer_loads, cancel)?
                {
                    return Ok(false);
                }
                proof.target_va
            }
        };
        // A near indirect jump reads the same target operand as a near call.
        let target_uses = liveness::effects(&Operation::Jump { target }).uses;
        let Some(effect) = sites
            .next()
            .and_then(|site| call_effects(callee, layout, at, return_va, va, target_uses, site))
        else {
            return Ok(false);
        };
        effects[at] = Some(effect);
    }
    if sites.next().is_some() {
        return Ok(false);
    }
    if pointer_loads.is_empty() {
        return Ok(
            leaf::prove_body(callee, layout, ssa, inputs, None, &effects, cancel)?.is_some(),
        );
    }

    // The same read-only loads are rendered as constants in C. Use their
    // values in the proof while retaining the original instructions and
    // call evidence in the report.
    let mut normalized = callee.clone();
    for instruction in &mut normalized.function.instructions {
        cancel.check()?;
        if let Some(&bits) = pointer_loads.get(&instruction.source.va)
            && let Operation::Move { source, .. } = &mut instruction.operation
        {
            *source = Value::Immediate {
                bits,
                width: Width::W64,
            };
        }
    }
    let layout = Layout::new(&normalized.function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    Ok(leaf::prove_body(&normalized, &layout, &ssa, inputs, None, &effects, cancel)?.is_some())
}

fn call_effects(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    at: usize,
    return_va: u64,
    target: u64,
    target_uses: RegSet,
    site: &CallSite,
) -> Option<Effects> {
    if callee.function.instructions[at].source != site.source
        || target != site.target_va
        || !site.has_closed_integer_proof()
        || site.pointer_memory.is_some()
        || !site.scalar_arguments.is_empty()
        || site.observed_scalar_result.is_some()
        || !matches!(
            site.observed_result.as_ref()?.width,
            Width::W32 | Width::W64
        )
    {
        return None;
    }

    let rsp = callee.stack_states.get(at)?.rsp?;
    let [next] = layout.successors(at) else {
        return None;
    };
    if rsp.rem_euclid(16) != 8
        || rsp.checked_add(WIN64_HOME_BYTES)? > 0
        || callee.stack_states.get(*next)?.rsp != Some(rsp)
        || layout.va(*next) != return_va
    {
        return None;
    }
    for argument in &site.stack_arguments {
        // Nested stack parameters must be backed by initialized caller bytes.
        let start = rsp.checked_add(argument.caller_rsp_offset)?;
        let end = start.checked_add(i64::from(argument.width.bits() / 8))?;
        if argument.caller_rsp_offset < WIN64_HOME_BYTES
            || argument.caller_entry_offset != Some(start)
            || end > 0
            || argument.value == ValueOrigin::Unknown
        {
            return None;
        }
    }
    let uses = site.arguments.iter().fold(
        RegSet::gpr(Gpr::Rsp).union(target_uses),
        |uses, argument| uses.union(RegSet::register(argument.register)),
    );
    let clobbers = INTEGER_CALL_CLOBBERS.union(RegSet::gpr(Gpr::Rax));
    Some(Effects {
        uses,
        defs: clobbers,
        kills: clobbers,
        reads_memory: true,
        writes_memory: true,
        untracked: false,
        control: Control::Next,
    })
}
