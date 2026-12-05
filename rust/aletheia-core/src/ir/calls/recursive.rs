//! Infer signatures for closed recursive components, then prove their effects.

use super::graph::{LocalFunction, Sites};
use super::{
    CallResultWidth, Callee, ImageMemory, PointerMemory, ReturnObservation, leaf, observed_result,
    recover, summary,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::StackRegion;
use crate::ir::{Operation, RegisterPart, Target, Width};
use std::collections::{BTreeMap, VecDeque};

pub(super) fn prove(
    members: &[u64],
    sites: &Sites,
    functions: &BTreeMap<u64, LocalFunction>,
    callees: &mut BTreeMap<u64, Callee>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut bodies = Vec::with_capacity(members.len());
    let mut has_base = false;
    for &va in members {
        cancel.check()?;
        let Some(local) = functions.get(&va) else {
            return Ok(false);
        };
        let layout = Layout::new(&local.function, cancel)?;
        if local.frame.partial
            || layout.overlapping
            || !local.frame.scalar_arguments.is_empty()
            || local.frame.scalar_result.is_some()
            || local
                .frame
                .stack_slots
                .iter()
                .any(|slot| matches!(slot.region, StackRegion::IncomingArgument { .. }))
        {
            return Ok(false);
        }
        let mut edges = sites[&va].iter().copied();
        for (index, instruction) in local.function.instructions.iter().enumerate() {
            cancel.check()?;
            if let Operation::Call { target, .. } = instruction.operation
                && !matches!(target, Target::Direct { va } if edges.next() == Some((index, va)))
            {
                return Ok(false);
            }
        }
        if edges.next().is_some() {
            return Ok(false);
        }
        has_base |= reaches_base(&layout, members, cancel)?;
        let ssa = Ssa::build(&layout, cancel)?;
        bodies.push(Body {
            va,
            local,
            layout,
            ssa,
            sites: &sites[&va],
        });
    }
    if !has_base {
        return Ok(false);
    }

    // Provisional entries stay private to this function unless every body
    // satisfies the existing frame-confinement proof.
    for body in &bodies {
        callees.insert(
            body.va,
            Callee {
                local: body.local.clone(),
                observed_result: None,
                projected_result: None,
                stack_inputs: Vec::new(),
                leaf_proof: None,
                closed_integer_summary: true,
                reads_incoming_volatile: false,
                entry_reads: None,
            },
        );
    }
    let result = prove_installed(&bodies, members, callees, cancel);
    if !matches!(result, Ok(true)) {
        for va in members {
            callees.remove(va);
        }
    }
    result
}

struct Body<'a> {
    va: u64,
    local: &'a LocalFunction,
    layout: Layout<'a>,
    ssa: Ssa,
    sites: &'a [(usize, u64)],
}

fn prove_installed(
    bodies: &[Body<'_>],
    members: &[u64],
    callees: &mut BTreeMap<u64, Callee>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    // A return width starts unknown and can grow from 32 to 64 bits.
    // An unresolved call outside the component supplies no assumption.
    let mut widths_fixed = false;
    for _ in 0..=2 * bodies.len() {
        let mut next = Vec::with_capacity(bodies.len());
        for body in bodies {
            let observed = observed_result(
                &body.layout,
                &body.ssa,
                |source| {
                    let index = body.layout.index(source)?;
                    let edge = body
                        .sites
                        .binary_search_by_key(&index, |&(at, _)| at)
                        .ok()?;
                    let target = body.sites[edge].1;
                    let result = callees.get(&target)?.observed_result.as_ref();
                    result
                        .map(|result| CallResultWidth::Local(result.width))
                        .or_else(|| {
                            members
                                .contains(&target)
                                .then_some(CallResultWidth::Pending)
                        })
                },
                cancel,
            )?;
            match observed {
                ReturnObservation::Integer(result)
                    if matches!(result.width, Width::W32 | Width::W64) =>
                {
                    next.push(Some(result))
                }
                ReturnObservation::Unwritten => next.push(None),
                _ => return Ok(false),
            }
        }
        let mut changed = false;
        for (body, result) in bodies.iter().zip(next) {
            let stored = &mut callees
                .get_mut(&body.va)
                .expect("provisional callee")
                .observed_result;
            changed |= stored.as_ref().map(|result| result.width)
                != result.as_ref().map(|result| result.width);
            *stored = result;
        }
        if !changed {
            widths_fixed = bodies
                .iter()
                .all(|body| callees[&body.va].observed_result.is_some());
            break;
        }
    }
    if !widths_fixed {
        return Ok(false);
    }

    // Recompute each member's uses from its original body and the preceding
    // round of call signatures. Forwarding alone cannot introduce an input.
    // Each member has four argument positions with at most two widths.
    for _ in 0..=8 * bodies.len() {
        let mut next = Vec::with_capacity(bodies.len());
        for body in bodies {
            let mut frame = body.local.frame.clone();
            frame.call_sites = recover(
                &body.layout,
                &body.ssa,
                body.sites,
                callees,
                &body.local.stack_states,
                &mut frame,
                cancel,
            )?;
            next.push(frame);
        }
        let mut changed = false;
        for (body, frame) in bodies.iter().zip(next) {
            let stored = &mut callees
                .get_mut(&body.va)
                .expect("provisional callee")
                .local
                .frame;
            changed |= stored.arguments != frame.arguments;
            *stored = frame;
        }
        if !changed {
            return prove_memory_effects(bodies, callees, cancel);
        }
    }
    Ok(false)
}

fn prove_memory_effects(
    bodies: &[Body<'_>],
    callees: &mut BTreeMap<u64, Callee>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let imported_calls = BTreeMap::new();
    // Start with no memory effects. Each round proves the original bodies
    // against the preceding round, including the binding at each call.
    // Publish only if every body proves the same contract it assumed.
    for _ in 0..=4 * bodies.len() {
        let fixed = |target| {
            callees
                .get(&target)
                .and_then(|callee| callee.leaf_proof.as_ref())
                .filter(|proof| proof.fixed_pointer_effects)
                .map(|_| leaf::PointerEffects::Fixed)
        };
        let mut next = Vec::with_capacity(bodies.len());
        for body in bodies {
            cancel.check()?;
            let mut local = body.local.clone();
            local.frame.call_sites = recover(
                &body.layout,
                &body.ssa,
                body.sites,
                callees,
                &local.stack_states,
                &mut local.frame,
                cancel,
            )?;
            if !supports_signature(&local)
                || local.frame.arguments != callees[&body.va].local.frame.arguments
            {
                return Ok(false);
            }
            let Some(proof) = summary::proof(
                &local,
                (&body.layout, &body.ssa),
                &[],
                None,
                &fixed,
                &imported_calls,
                cancel,
            )?
            else {
                return Ok(false);
            };
            let has_pointer_memory = proof.memory.reads || proof.memory.writes;
            if has_pointer_memory && !proof.fixed_pointer_effects {
                return Ok(false);
            }
            let has_memory = has_pointer_memory || proof.image_memory.observed();
            next.push((local.frame, has_memory.then_some(proof)));
        }
        let mut changed = false;
        for (body, (frame, proof)) in bodies.iter().zip(next) {
            let stored = callees.get_mut(&body.va).expect("provisional callee");
            changed |= footprint(stored.leaf_proof.as_ref()) != footprint(proof.as_ref());
            stored.local.frame = frame;
            stored.leaf_proof = proof;
        }
        if !changed {
            return Ok(true);
        }
    }
    // A recursive edge that keeps shifting a pointer can keep growing its
    // required extent. An exhausted proof budget leaves the component open.
    Ok(false)
}

fn footprint(
    proof: Option<&leaf::Proof>,
) -> Option<([Option<u32>; 4], PointerMemory, ImageMemory)> {
    proof.map(|proof| (proof.pointer_sizes, proof.memory, proof.image_memory))
}

fn supports_signature(local: &LocalFunction) -> bool {
    local.frame.scalar_arguments.is_empty()
        && local.frame.scalar_result.is_none()
        && local
            .frame
            .arguments
            .iter()
            .enumerate()
            .all(|(index, argument)| {
                usize::from(argument.position) == index + 1
                    && argument.uses.iter().all(|usage| {
                        matches!(usage.part, RegisterPart::Low32 | RegisterPart::Full64)
                    })
            })
}

fn reaches_base(
    layout: &Layout<'_>,
    members: &[u64],
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(false);
    };
    let mut pending = VecDeque::from([entry]);
    let mut visited = vec![false; layout.function.instructions.len()];
    while let Some(at) = pending.pop_front() {
        cancel.check()?;
        if std::mem::replace(&mut visited[at], true) {
            continue;
        }
        match layout.function.instructions[at].operation {
            Operation::Return { stack_adjust: 0 } => return Ok(true),
            Operation::Call {
                target: Target::Direct { va },
                ..
            } if members.contains(&va) => {}
            _ => pending.extend(layout.successors(at)),
        }
    }
    Ok(false)
}
