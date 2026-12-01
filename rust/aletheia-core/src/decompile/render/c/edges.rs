//! Edge transfers for register classes that could not be coalesced.

use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{RegisterFlow, VarId};
use crate::ir::liveness::Liveness;
use crate::ir::{Operation, flow::Layout};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::decompile) struct Edge {
    pub(in crate::decompile) from: Option<u64>,
    pub(in crate::decompile) to: u64,
}

pub(in crate::decompile) struct Copies {
    pub(super) assignments: BTreeMap<Edge, Vec<(VarId, VarId)>>,
    pub(in crate::decompile) markers: Vec<Edge>,
}

impl Copies {
    pub(in crate::decompile) fn collect(
        flow: &RegisterFlow,
        layout: &Layout<'_>,
        live: &Liveness,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let mut assignments = BTreeMap::<Edge, Vec<_>>::new();
        for phi in &flow.phis {
            cancel.check()?;
            let Some(target) = layout.index(phi.va) else {
                return Ok(None);
            };
            if !live.live_in(target).contains_gpr(phi.register) {
                continue;
            }
            for input in &phi.inputs {
                cancel.check()?;
                if input.variable != phi.variable {
                    assignments
                        .entry(Edge {
                            from: input.predecessor_va,
                            to: phi.va,
                        })
                        .or_default()
                        .push((phi.variable, input.variable));
                }
            }
        }

        let mut markers = Vec::new();
        for &edge in assignments.keys() {
            cancel.check()?;
            let Some(target) = layout.index(edge.to) else {
                return Ok(None);
            };
            let Some(from) = edge.from else {
                if edge.to != layout.function.entry_va {
                    return Ok(None);
                }
                markers.push(edge);
                continue;
            };
            let Some(source) = layout.index(from) else {
                return Ok(None);
            };
            let successors = layout.successors(source);
            if !successors.contains(&target) {
                return Ok(None);
            }
            // A predicate can run its copy after evaluating the branch but
            // before the selected arm. Other admitted edges have one successor.
            if matches!(
                layout.function.instructions[source].operation,
                Operation::Branch { .. }
            ) {
                continue;
            }
            if successors != [target] {
                return Ok(None);
            }
            markers.push(edge);
        }
        Ok(Some(Self {
            assignments,
            markers,
        }))
    }
}
