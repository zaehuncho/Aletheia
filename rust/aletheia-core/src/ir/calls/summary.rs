//! Compose a Win64 integer proof from verified local call effects.

use super::{
    CallSite, INTEGER_CALL_CLOBBERS, PointerMemory, ValueOrigin, constant_argument_index,
    graph::{LocalFunction, ThunkEffect},
    leaf, stack,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::indirect::Kind;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{WIN64_HOME_BYTES, closed_call_cursor_roots, closed_call_pointer_sizes};
use crate::ir::liveness::{self, Control, Effects, Liveness, RegSet};
use crate::ir::{Gpr, Location, Operation, Register, RegisterPart, Target, Value, Width};
use std::collections::BTreeMap;

pub(super) fn proof(
    callee: &LocalFunction,
    (layout, ssa): (&Layout<'_>, &Ssa),
    inputs: &[stack::Incoming],
    narrow_result: Option<Width>,
    pointer_effects: &dyn Fn(u64) -> Option<leaf::PointerEffects>,
    imported_calls: &BTreeMap<u64, ThunkEffect>,
    cancel: Cancellation<'_>,
) -> Result<Option<leaf::Proof>, Cancelled> {
    if callee.frame.call_sites.is_empty() && imported_calls.is_empty() {
        return Ok(None);
    }
    let mut effects = vec![None; callee.function.instructions.len()];
    let mut pointer_loads = BTreeMap::new();
    let mut accesses = Vec::new();
    let mut cursor_accesses = Vec::new();
    let mut lengths = BTreeMap::new();
    let mut cursor_write_sites = 0;
    let mut memory = PointerMemory::default();
    let mut image_memory = super::ImageMemory::default();
    let mut disjoint_writes = vec![false; callee.function.instructions.len()];
    let mut private_fills = BTreeMap::new();
    let mut fill_live = None;
    let mut sites = callee.frame.call_sites.iter();
    for (at, instruction) in callee.function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Call { target, return_va } = instruction.operation else {
            continue;
        };
        if let Some(&effect) = imported_calls.get(&instruction.source.va) {
            if call_stack(callee, layout, at, return_va).is_none() {
                return Ok(None);
            }
            if effect == ThunkEffect::ReadOnlyIatCopy {
                cursor_accesses.extend([(at, Gpr::Rcx), (at, Gpr::Rdx)]);
                cursor_write_sites += 1;
                memory.reads = true;
                memory.writes = true;
                disjoint_writes[at] = true;
            }
            let uses = import_arguments(effect).fold(RegSet::gpr(Gpr::Rsp), |uses, register| {
                uses.union(RegSet::register(register))
            });
            effects[at] = Some(proven_call_effects(uses));
            continue;
        }
        let va = match target {
            Target::Direct { va } => va,
            Target::Indirect { location } => {
                let Some(proof) = callee
                    .function
                    .indirect_target(instruction.source.va)
                    .filter(|proof| proof.kind == Kind::Call)
                else {
                    return Ok(None);
                };
                if matches!(location, Location::Memory { .. })
                    && !proof
                        .pointer_slots
                        .iter()
                        .any(|slot| slot.reads.contains(&instruction.source))
                    || !proof.record_pointer_loads(layout, &mut pointer_loads, cancel)?
                {
                    return Ok(None);
                }
                proof.target_va
            }
        };
        // A near indirect jump reads the same target operand as a near call.
        let target_uses = liveness::effects(&Operation::Jump { target }).uses;
        let Some(site) = sites.next() else {
            return Ok(None);
        };
        let Some(effect) = call_effects(callee, layout, at, return_va, va, target_uses, site)
        else {
            return Ok(None);
        };
        if site.byte_fill.is_some() && !callee.frame.indexed_stack_accesses.is_empty() {
            let live = match &mut fill_live {
                Some(live) => live,
                slot @ None => slot.insert(Liveness::compute(layout, cancel)?),
            };
            if let Some(fill) = leaf::private_call_fill(callee, layout, ssa, live, at, site) {
                private_fills.insert(at, fill);
                effects[at] = Some(effect);
                continue;
            }
        }
        if callee.image.code_is_read_only
            && matches!(target, Target::Direct { .. })
            && let Some(input) = site.byte_length_register()
        {
            lengths.insert(instruction.source.va, input);
        }
        if let Some(effect) = site.pointer_memory {
            let Some(contract) = pointer_effects(va) else {
                return Ok(None);
            };
            let mut observed = false;
            let mut writes_cursor = false;
            for argument in &site.arguments {
                let sentinel = argument.nul_terminated_unit.is_some();
                let Some(bytes) = argument.minimum_object_size.or(sentinel.then_some(0)) else {
                    continue;
                };
                if argument.register.part != RegisterPart::Full64 {
                    return Ok(None);
                }
                observed = true;
                let register = argument.register.parent;
                if bytes == 0 || sentinel {
                    if contract != leaf::PointerEffects::DirectCursors
                        || effect.writes && (sentinel || !matches!(target, Target::Direct { .. }))
                    {
                        return Ok(None);
                    }
                    cursor_accesses.push((at, register));
                    writes_cursor |= effect.writes;
                    memory.reads |= effect.reads;
                    memory.writes |= effect.writes;
                } else if let Some(bounds) = callee
                    .image
                    .arguments
                    .get(&(site.source.va, register as usize))
                {
                    if bounds.readable < bytes || effect.writes && bounds.writable < bytes {
                        return Ok(None);
                    }
                    image_memory.reads |= effect.reads;
                    image_memory.writes |= effect.writes;
                } else {
                    accesses.push((at, register, bytes));
                    memory.reads |= effect.reads;
                    memory.writes |= effect.writes;
                }
            }
            if !observed {
                return Ok(None);
            }
            cursor_write_sites += usize::from(writes_cursor);
            disjoint_writes[at] = effect.writes;
        }
        if let Some(effect) = site.image_memory {
            image_memory.reads |= effect.reads;
            image_memory.writes |= effect.writes;
        }
        effects[at] = Some(effect);
    }
    if sites.next().is_some() {
        return Ok(None);
    }
    let cursor_writes = cursor_write_sites != 0;
    if cursor_writes && cursor_write_sites + lengths.len() != effects.iter().flatten().count() {
        // A writable entry object may overlap the image's import slots.
        // Compose only writer chains whose calls have no mutable bindings.
        return Ok(None);
    }
    let preserves_spills = |va| layout.index(va).is_some_and(|at| effects[at].is_some());
    let Some(cursor_arguments) = closed_call_cursor_roots(
        &callee.function,
        ssa,
        &cursor_accesses,
        &lengths,
        &preserves_spills,
        cancel,
    )?
    else {
        return Ok(None);
    };
    let Some(pointer_sizes) = closed_call_pointer_sizes(
        &callee.function,
        &accesses,
        &|index| constant_argument_index(layout, ssa, index),
        &preserves_spills,
        cancel,
    )?
    else {
        return Ok(None);
    };
    let nested = leaf::NestedEffects {
        calls: &effects,
        narrow_result,
        pointer_sizes,
        cursor_arguments,
        cursor_writes,
        memory,
        image_memory,
        disjoint_writes: &disjoint_writes,
        private_fills: Some(&private_fills),
        // The bound copy writes only its two verified entry objects. Avoid
        // mixing it with additional external memory accesses in the wrapper.
        allow_argument_access: !imported_calls
            .values()
            .any(|&effect| effect == ThunkEffect::ReadOnlyIatCopy),
        imported_calls: Some(imported_calls),
    };
    if pointer_loads.is_empty() {
        return leaf::prove_body(callee, layout, ssa, inputs, None, nested, cancel);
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
            normalized.image.accesses.remove(&instruction.source.va);
        }
    }
    let layout = Layout::new(&normalized.function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    leaf::prove_body(&normalized, &layout, &ssa, inputs, None, nested, cancel)
}

pub(super) fn import_arguments(effect: ThunkEffect) -> impl Iterator<Item = Register> {
    let arguments = match effect {
        ThunkEffect::ReadOnlyIatCopy => [Gpr::Rcx, Gpr::Rdx, Gpr::R8].map(|parent| {
            Some(Register {
                parent,
                part: RegisterPart::Full64,
            })
        }),
        ThunkEffect::Rotate(width) => [
            Some(Register {
                parent: Gpr::Rcx,
                part: if width == Width::W64 {
                    RegisterPart::Full64
                } else {
                    RegisterPart::Low32
                },
            }),
            Some(Register {
                parent: Gpr::Rdx,
                part: RegisterPart::Low32,
            }),
            None,
        ],
    };
    arguments.into_iter().flatten()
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
        || !site.scalar_arguments.is_empty()
        || site.observed_scalar_result.is_some()
        || site.result_width().is_none()
    {
        return None;
    }

    let rsp = call_stack(callee, layout, at, return_va)?;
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
    Some(proven_call_effects(uses))
}

fn call_stack(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    at: usize,
    return_va: u64,
) -> Option<i64> {
    let rsp = callee.stack_states.get(at)?.rsp?;
    let [next] = layout.successors(at) else {
        return None;
    };
    (rsp.rem_euclid(16) == 8
        && rsp.checked_add(WIN64_HOME_BYTES)? <= 0
        && callee.stack_states.get(*next)?.rsp == Some(rsp)
        && layout.va(*next) == return_va)
        .then_some(rsp)
}

fn proven_call_effects(uses: RegSet) -> Effects {
    let clobbers = INTEGER_CALL_CLOBBERS.union(RegSet::gpr(Gpr::Rax));
    Effects {
        uses,
        defs: clobbers,
        kills: clobbers,
        reads_memory: true,
        writes_memory: true,
        untracked: false,
        control: Control::Next,
    }
}
