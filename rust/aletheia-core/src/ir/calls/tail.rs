//! Bind a direct terminal jump to a separately proved Win64 integer callee.

use super::{Callee, ValueOrigin, graph, recover};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::frame::{Analysis, StackState};
use crate::ir::{Function, Operation, Width};
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct TailCallees {
    sites: Vec<(usize, u64)>,
    callees: BTreeMap<u64, Callee>,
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
            let callee = graph::summarize_callee(function, &[], &BTreeMap::new(), cancel)?;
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
        Ok(Self { sites, callees })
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
        frame.call_sites.extend(sites);
        frame.call_sites.sort_unstable_by_key(|site| site.source.va);
        Ok(complete)
    }
}
