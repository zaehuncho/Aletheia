//! Edge transfers for register classes that could not be coalesced.

use super::TableSwitches;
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
        tables: &TableSwitches,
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
            // The predicate runs its copy only after selecting the branch arm.
            if matches!(
                layout.function.instructions[source].operation,
                Operation::Branch { .. }
            ) {
                continue;
            }
            let table_edge = tables.get(from).is_some()
                && layout
                    .function
                    .jump_table(from)
                    .is_some_and(|table| table.cases.iter().any(|case| case.target_va == edge.to));
            if successors != [target] && !table_edge {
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
