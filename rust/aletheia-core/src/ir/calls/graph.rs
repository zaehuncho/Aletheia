use super::{
    CallFunction, CallResultWidth, Callee, leaf, observed_result, recover, recursive, stack,
    summary,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{Analysis, StackState};
use crate::ir::{Function, Operation};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
pub(crate) struct LocalFunction {
    pub rva: u32,
    pub function: Function,
    pub frame: Analysis,
    pub stack_states: Vec<StackState>,
}

pub(super) type Sites = BTreeMap<u64, Vec<(usize, u64)>>;

#[derive(Default)]
pub(crate) struct Graph {
    pub sites: Sites,
    pub functions: BTreeMap<u64, LocalFunction>,
}

impl Graph {
    pub(crate) fn stack_confined(
        &self,
        eligible: impl Fn(&LocalFunction) -> bool,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeSet<u64>, Cancelled> {
        let mut pending: BTreeMap<_, _> = self
            .functions
            .iter()
            .filter_map(|(&va, callee)| eligible(callee).then_some((va, callee)))
            .collect();
        let mut proved = BTreeSet::new();
        loop {
            let previous = proved.len();
            let mut done = Vec::new();
            for (&va, callee) in &pending {
                cancel.check()?;
                if self
                    .sites
                    .get(&va)
                    .is_some_and(|sites| sites.iter().all(|&(_, target)| proved.contains(&target)))
                {
                    if leaf::proves_stack_confinement(callee, &proved, cancel)? {
                        proved.insert(va);
                    }
                    done.push(va);
                }
            }
            for va in done {
                pending.remove(&va);
            }
            // Recursive components and calls with missing targets cannot
            // be established by this bottom-up proof.
            if proved.len() == previous {
                return Ok(proved);
            }
        }
    }

    pub(crate) fn summarize(
        mut self,
        root: &Function,
        mut frame: Analysis,
        stack_states: &[StackState],
        limited: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Analysis, Cancelled> {
        let root_va = root.entry_va;
        let sites = self.sites.get(&root_va).map_or(&[][..], Vec::as_slice);
        let has_bit_copies = !frame.partial
            && root.instructions.iter().any(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::BitsToXmm { .. } | Operation::XmmToBits { .. }
                )
            });
        if sites.is_empty() && !has_bit_copies {
            return Ok(frame);
        }
        let layout = Layout::new(root, cancel)?;
        let ssa = Ssa::build(&layout, cancel)?;
        if has_bit_copies && !layout.overlapping {
            frame.duplicated_scalar_arguments = super::duplicate::arguments(&layout, &ssa, cancel)?;
        }
        if sites.is_empty() {
            return Ok(frame);
        }

        let mut groups = groups(&self.sites, cancel)?;
        let root_group = groups
            .iter()
            .find(|group| group.contains(&root_va) && is_recursive(group, &self.sites))
            .cloned()
            .unwrap_or_default();
        if !root_group.is_empty()
            && let Some(rva) = layout
                .index(root_va)
                .and_then(|index| root.instructions[index].source.rva)
        {
            self.functions.insert(
                root_va,
                LocalFunction {
                    rva,
                    function: root.clone(),
                    frame: frame.clone(),
                    stack_states: stack_states.to_vec(),
                },
            );
        }

        let mut resolved = BTreeSet::new();
        let mut callees = BTreeMap::new();
        let mut refused_recursion = false;
        while !groups.is_empty() {
            cancel.check()?;
            let next = groups
                .iter()
                .position(|group| {
                    group.iter().all(|va| {
                        self.sites[va].iter().all(|&(_, target)| {
                            group.contains(&target)
                                || !self.sites.contains_key(&target)
                                || resolved.contains(&target)
                        })
                    })
                })
                .expect("components form an acyclic graph");
            let group = groups.remove(next);
            let recursive = is_recursive(&group, &self.sites);
            let proved = recursive
                && !limited
                && recursive::prove(&group, &self.sites, &self.functions, &mut callees, cancel)?;
            refused_recursion |= recursive && !proved;
            for &va in &group {
                resolved.insert(va);
                let Some(function) = self.functions.remove(&va) else {
                    continue;
                };
                if !proved {
                    let sites: Vec<_> = self.sites[&va]
                        .iter()
                        .copied()
                        .filter(|&(_, target)| !recursive || !group.contains(&target))
                        .collect();
                    let callee = summarize_callee(function, &sites, &callees, cancel)?;
                    callees.insert(va, callee);
                }
            }
        }

        if let Some(callee) = callees.remove(&root_va) {
            frame = callee.local.frame;
        } else {
            let retained: Vec<_> = sites
                .iter()
                .copied()
                .filter(|&(_, target)| !root_group.contains(&target))
                .collect();
            frame.call_sites = recover(
                &layout,
                &ssa,
                &retained,
                &callees,
                stack_states,
                &mut frame,
                cancel,
            )?;
        }
        if refused_recursion {
            frame
                .warnings
                .push("Local call evidence stopped at unproven recursive call edges.".into());
        }
        let mut reachable = BTreeSet::from([root_va]);
        let mut pending: Vec<_> = frame.call_sites.iter().map(|site| site.target_va).collect();
        while let Some(target) = pending.pop() {
            cancel.check()?;
            if reachable.insert(target)
                && let Some(callee) = callees.get(&target)
            {
                pending.extend(
                    callee
                        .local
                        .frame
                        .call_sites
                        .iter()
                        .map(|site| site.target_va),
                );
            }
        }
        frame.call_functions = callees
            .into_iter()
            .filter_map(|(entry_va, callee)| {
                (reachable.contains(&entry_va) && !callee.local.frame.call_sites.is_empty())
                    .then_some(CallFunction {
                        entry_va,
                        entry_rva: callee.local.rva,
                        call_sites: callee.local.frame.call_sites,
                    })
            })
            .collect();
        Ok(frame)
    }
}

fn is_recursive(group: &[u64], sites: &Sites) -> bool {
    group.len() > 1
        || sites[&group[0]]
            .iter()
            .any(|&(_, target)| target == group[0])
}

fn groups(sites: &Sites, cancel: Cancellation<'_>) -> Result<Vec<Vec<u64>>, Cancelled> {
    // The graph has a small fixed callee limit. Group mutually reachable
    // members before removing any edges from failed recursive proofs.
    let mut pending: BTreeSet<_> = sites.keys().copied().collect();
    let mut groups = Vec::new();
    while let Some(va) = pending.pop_first() {
        cancel.check()?;
        let mut group = vec![va];
        for &candidate in &pending {
            if reaches(sites, va, candidate, cancel)? && reaches(sites, candidate, va, cancel)? {
                group.push(candidate);
            }
        }
        for member in &group[1..] {
            pending.remove(member);
        }
        groups.push(group);
    }
    Ok(groups)
}

fn reaches(
    sites: &Sites,
    start: u64,
    goal: u64,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut pending = vec![start];
    let mut visited = BTreeSet::new();
    while let Some(va) = pending.pop() {
        cancel.check()?;
        if va == goal {
            return Ok(true);
        }
        if visited.insert(va)
            && let Some(edges) = sites.get(&va)
        {
            pending.extend(edges.iter().map(|&(_, target)| target));
        }
    }
    Ok(false)
}

pub(super) fn summarize_callee(
    mut function: LocalFunction,
    sites: &[(usize, u64)],
    callees: &BTreeMap<u64, Callee>,
    cancel: Cancellation<'_>,
) -> Result<Callee, Cancelled> {
    let layout = Layout::new(&function.function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    function.frame.call_sites = recover(
        &layout,
        &ssa,
        sites,
        callees,
        &function.stack_states,
        &mut function.frame,
        cancel,
    )?;
    let result = observed_result(
        &layout,
        &ssa,
        |source| {
            let index = function
                .frame
                .call_sites
                .binary_search_by_key(&source, |site| site.source.va)
                .ok()?;
            Some(CallResultWidth::Local(
                function.frame.call_sites[index]
                    .observed_result
                    .as_ref()?
                    .width,
            ))
        },
        cancel,
    )?
    .integer();
    let inputs = stack::incoming_arguments(
        &layout,
        &ssa,
        &function.stack_states,
        &function.frame.stack_slots,
        &function.frame.call_sites,
        cancel,
    )?;
    let mut leaf_proof = None;
    let mut closed_integer_summary = false;
    if result.is_some() {
        if function
            .function
            .instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, Operation::Call { .. }))
        {
            closed_integer_summary = summary::prove(&function, &layout, &ssa, &inputs, cancel)?;
        } else {
            leaf_proof = leaf::prove(&function, &layout, &ssa, &inputs, None, cancel)?;
        }
    }
    Ok(Callee {
        local: function,
        observed_result: result,
        stack_inputs: inputs,
        leaf_proof,
        closed_integer_summary,
    })
}
