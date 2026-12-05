//! Project a closed, read-only table dispatch as a C switch.

use super::calls::Calls;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{
    Case, ExprKind, FunctionAst, NativeIntrinsic, StmtKind, UnresolvedKind,
};
use crate::decompile::table_dispatch;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::liveness::{self, Control, Liveness, RegSet};
use crate::ir::{Gpr, Location, Operation};
use crate::switches::JumpTable;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::decompile) struct TableSwitches {
    tables: BTreeMap<u64, Dispatch>,
    elided: BTreeSet<u64>,
    joint: bool,
    unclosed: bool,
}

pub(super) struct Dispatch {
    pub(super) compare: u64,
    pub(super) selector: Location,
    pub(super) origins: Vec<u64>,
}

struct Candidate {
    dispatch: table_dispatch::Dispatch,
    writes: RegSet,
}

impl Candidate {
    fn closed(&self, live: &Liveness) -> bool {
        !live.live_out(self.dispatch.guard).has_flags()
            && !self.writes.intersects(live.live_out(self.dispatch.end))
    }
}

impl TableSwitches {
    pub(in crate::decompile) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        calls: Option<&Calls>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut candidates = Vec::new();
        if !layout.overlapping {
            for table in &layout.function.jump_tables {
                cancel.check()?;
                candidates.extend(prove(table, layout, ssa));
            }
        }
        if candidates.is_empty() {
            return Ok(Self::new(layout, Vec::new(), false, false));
        }
        let original = Liveness::compute_with_effects(
            layout,
            RegSet::WIN64_RETURN,
            |instruction| calls?.effects_at(instruction.source.va),
            cancel,
        )?;
        let independent: Vec<_> = candidates.iter().filter(|c| c.closed(&original)).collect();
        if candidates.len() > 1
            && independent.len() != candidates.len()
            && let Some(joint) = close_together(layout, &candidates, calls, cancel)?
            && joint.len() > independent.len()
            && independent
                .iter()
                .all(|c| joint.iter().any(|j| j.dispatch.end == c.dispatch.end))
        {
            let unclosed = joint.len() < candidates.len();
            return Ok(Self::new(layout, joint, true, unclosed));
        }
        let unclosed = independent.len() < candidates.len();
        Ok(Self::new(layout, independent, false, unclosed))
    }

    fn new(layout: &Layout<'_>, candidates: Vec<&Candidate>, joint: bool, unclosed: bool) -> Self {
        let mut tables = BTreeMap::new();
        let mut elided = BTreeSet::new();
        for candidate in candidates {
            let table_dispatch::Dispatch {
                compare,
                guard,
                start,
                end,
                selector,
            } = candidate.dispatch;
            let mut origins = vec![layout.va(compare), layout.va(guard)];
            for site in start..=end {
                let va = layout.va(site);
                origins.push(va);
                elided.insert(va);
            }
            tables.insert(
                layout.va(end),
                Dispatch {
                    compare: layout.va(compare),
                    selector,
                    origins,
                },
            );
        }
        Self {
            tables,
            elided,
            joint,
            unclosed,
        }
    }

    pub(super) fn fully_projected(&self, projected: &BTreeSet<u64>) -> bool {
        !self.joint || self.tables.keys().all(|site| projected.contains(site))
    }

    pub(super) fn matches_cases(&self, table: &JumpTable, cases: &[Case]) -> bool {
        self.get(table.dispatch_va).is_some()
            && table_dispatch::covers_cases(cases, table.cases.len())
    }

    pub(in crate::decompile) fn needs_call_proof(
        &self,
        layout: &Layout<'_>,
        has_tail: bool,
    ) -> bool {
        self.unclosed
            && (has_tail
                || layout
                    .function
                    .instructions
                    .iter()
                    .any(|instruction| matches!(instruction.operation, Operation::Call { .. })))
    }

    pub(in crate::decompile) fn extends(&self, other: &Self) -> bool {
        self.tables.len() > other.tables.len()
            && other
                .tables
                .keys()
                .all(|address| self.tables.contains_key(address))
    }

    pub(in crate::decompile) fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    pub(super) fn get(&self, va: u64) -> Option<&Dispatch> {
        self.tables.get(&va)
    }

    pub(super) fn elides(&self, va: u64) -> bool {
        self.elided.contains(&va)
    }

    pub(in crate::decompile) fn close_defaults(
        &self,
        ast: &mut FunctionAst,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        if self.is_empty() {
            return Ok(());
        }
        let mut closed = BTreeSet::new();
        for statement in &ast.stmts {
            cancel.check()?;
            let StmtKind::Switch {
                selector,
                cases,
                default: Some(default),
                guard,
            } = &statement.kind
            else {
                continue;
            };
            let ExprKind::Intrinsic {
                native: Some(NativeIntrinsic::JumpTable { table, .. }),
                ..
            } = &ast.exprs[selector.0 as usize].kind
            else {
                continue;
            };
            if !self.matches_cases(table, cases) {
                continue;
            }
            let unreachable = guard.as_ref().map_or(*default, |guard| guard.unresolved);
            if matches!(
                ast.stmts[unreachable.0 as usize].kind,
                StmtKind::Unresolved { kind: UnresolvedKind::IndirectTransfer, va, .. }
                    if va == table.dispatch_va
            ) {
                closed.insert(unreachable.0 as usize);
            }
        }
        for id in closed {
            ast.stmts[id].kind = StmtKind::Block(Vec::new());
            ast.metrics.unresolved_transfers = ast.metrics.unresolved_transfers.saturating_sub(1);
        }
        Ok(())
    }
}

fn close_together<'a>(
    layout: &Layout<'_>,
    candidates: &'a [Candidate],
    calls: Option<&Calls>,
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<&'a Candidate>>, Cancelled> {
    let mut selected: Vec<_> = candidates.iter().collect();
    // Limit whole-function liveness retries. The caller can still project the
    // independently proved tables when the shared proof exceeds this budget.
    for _ in 0..8 {
        let mut omitted = BTreeMap::new();
        for candidate in &selected {
            cancel.check()?;
            let dispatch = &candidate.dispatch;
            for site in dispatch.start..=dispatch.end {
                let control = if site == dispatch.end {
                    Control::Transfer
                } else {
                    Control::Next
                };
                if omitted.insert(layout.va(site), control).is_some() {
                    return Ok(None);
                }
            }
        }
        let live = Liveness::compute_with_effects(
            layout,
            RegSet::WIN64_RETURN,
            |instruction| {
                if let Some(&control) = omitted.get(&instruction.source.va) {
                    Some(liveness::Effects {
                        control,
                        ..liveness::effects(&Operation::Nop)
                    })
                } else {
                    calls?.effects_at(instruction.source.va)
                }
            },
            cancel,
        )?;
        // Keep the original CFG and guard reads. Removing both reads and kills
        // from the projected setup exposes each case's actual live inputs.
        let before = selected.len();
        selected.retain(|candidate| candidate.closed(&live));
        if selected.len() == before {
            return Ok(Some(selected));
        }
        if selected.is_empty() {
            break;
        }
    }
    Ok(None)
}

fn prove(table: &JumpTable, layout: &Layout<'_>, ssa: &Ssa) -> Option<Candidate> {
    let instructions = &layout.function.instructions;
    // Setup elision still needs one owning guard and one selector snapshot.
    if table.setup_capture_va.is_some() {
        return None;
    }
    let dispatch = table_dispatch::prove(table, layout, ssa)?;
    let table_dispatch::Dispatch { start, end, .. } = dispatch;
    let mut writes = RegSet::EMPTY;
    let symbolic_start = start + usize::from(table.stack_state.is_some());
    for (offset, instruction) in instructions[start..end].iter().enumerate() {
        let at = start + offset;
        let effect = liveness::effects(&instruction.operation);
        if effect.untracked
            || effect.writes_memory
            || effect.defs.contains_gpr(Gpr::Rsp)
            || (at >= symbolic_start && effect.uses.contains_gpr(Gpr::Rsp))
        {
            return None;
        }
        writes = writes.union(effect.defs);
    }
    Some(Candidate { dispatch, writes })
}
