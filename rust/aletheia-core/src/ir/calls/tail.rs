//! Bind a direct terminal jump to a separately proved Win64 integer callee.

use super::{CallFunction, Callee, ValueOrigin, graph, recover};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{Analysis, StackState};
use crate::ir::{Function, Operation, Width};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(crate) struct TailCallees {
    sites: Vec<(usize, u64)>,
    callees: BTreeMap<u64, Callee>,
    functions: BTreeMap<u64, CallFunction>,
}

impl TailCallees {
    pub(crate) fn prove(
        mut sites: Vec<(usize, u64)>,
        functions: BTreeMap<u64, graph::LocalFunction>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut callees = BTreeMap::new();
        for (target, function) in functions {
            cancel.check()?;
            let callee =
                graph::summarize_callee(function, &[], &BTreeMap::new(), &BTreeMap::new(), cancel)?;
            if callee
                .leaf_proof
                .as_ref()
                .is_some_and(|proof| !proof.memory.writes)
                && callee
                    .observed_result
                    .as_ref()
                    .is_some_and(|result| matches!(result.width, Width::W32 | Width::W64))
            {
                callees.insert(target, callee);
            }
        }
        sites.retain(|&(_, target)| callees.contains_key(&target));
        Ok(Self {
            sites,
            callees,
            functions: BTreeMap::new(),
        })
    }

    pub(crate) fn extend_composed<E: From<Cancelled>>(
        &mut self,
        sites: &[(usize, u64)],
        targets: &BTreeSet<u64>,
        mut graph: graph::Graph,
        options: graph::SummaryOptions<
            impl Fn(&graph::LocalFunction) -> Result<Option<graph::LocalFunction>, E>,
        >,
        cancel: Cancellation<'_>,
    ) -> Result<(), E> {
        // The caller may already have written through an entry pointer. A
        // new tail hook requires stable code and cannot depend on a mutable
        // import slot. The ordinary CRT copy proof checks both properties.
        graph
            .imported_thunks
            .retain(|_, effect| *effect == graph::ThunkEffect::ReadOnlyIatCopy);
        let groups = graph::groups(&graph.sites, cancel)?;
        let graph::FunctionSummaries {
            mut callees,
            mut original_sites,
            ..
        } = graph.summarize_functions(groups, options, cancel)?;
        self.functions = callees
            .iter()
            .filter_map(|(&entry_va, callee)| {
                let call_sites = original_sites
                    .remove(&entry_va)
                    .unwrap_or_else(|| callee.local.frame.call_sites.clone());
                (!call_sites.is_empty()).then_some((
                    entry_va,
                    CallFunction {
                        entry_va,
                        entry_rva: callee.local.rva,
                        call_sites,
                    },
                ))
            })
            .collect();
        for &target in targets {
            cancel.check()?;
            let Some(callee) = callees.remove(&target) else {
                continue;
            };
            if callee.closed_integer_summary
                && callee.local.image.code_is_read_only
                && callee.leaf_proof.as_ref().is_none_or(|proof| {
                    !proof.image_memory.writes
                        && (!proof.memory.writes || proof.pointer_effects().is_some())
                })
                && callee
                    .observed_result
                    .as_ref()
                    .is_some_and(|result| matches!(result.width, Width::W32 | Width::W64))
            {
                self.callees.insert(target, callee);
            }
        }
        self.sites
            .extend(sites.iter().copied().filter(|&(_, target)| {
                targets.contains(&target) && self.callees.contains_key(&target)
            }));
        Ok(())
    }

    pub(crate) fn has_target(&self, target: u64) -> bool {
        self.callees.contains_key(&target)
    }

    pub(crate) fn frame_view(&self, original: &Function, view: &mut Option<Function>) {
        for &(index, _) in &self.sites {
            // Only the frame proof needs a return edge. The real jump is
            // retained in the lift, rendering sources and differential replay.
            view.get_or_insert_with(|| original.clone()).instructions[index].operation =
                Operation::Return { stack_adjust: 0 };
        }
    }

    pub(crate) fn bind(
        &self,
        original: &Function,
        frame: &mut Analysis,
        states: &[StackState],
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        if self.sites.is_empty() || frame.partial {
            return Ok(false);
        }
        let layout = Layout::new(original, cancel)?;
        let ssa = Ssa::build(&layout, cancel)?;
        let mut sites = recover(
            &layout,
            &ssa,
            &self.sites,
            &self.callees,
            states,
            frame,
            cancel,
        )?;
        sites.retain(|site| {
            site.has_closed_integer_proof()
                && site
                    .stack_arguments
                    .iter()
                    .all(|arg| arg.value != ValueOrigin::Unknown)
        });
        let complete = sites.len() == self.sites.len();
        let mut pending: Vec<_> = sites.iter().map(|site| site.target_va).collect();
        let mut visited: BTreeSet<_> = frame
            .call_functions
            .iter()
            .map(|body| body.entry_va)
            .collect();
        while let Some(target) = pending.pop() {
            cancel.check()?;
            if visited.insert(target)
                && let Some(body) = self.functions.get(&target)
            {
                pending.extend(body.call_sites.iter().map(|site| site.target_va));
                frame.call_functions.push(body.clone());
            }
        }
        frame
            .call_functions
            .sort_unstable_by_key(|body| body.entry_va);
        frame.call_sites.extend(sites);
        frame.call_sites.sort_unstable_by_key(|site| site.source.va);
        Ok(complete)
    }
}
