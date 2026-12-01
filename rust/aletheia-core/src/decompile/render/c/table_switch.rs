//! Project a closed, read-only table dispatch as a C switch.

use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{ExprKind, FunctionAst, NativeIntrinsic, StmtKind, UnresolvedKind};
use crate::decompile::table_dispatch;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::liveness::{self, Liveness};
use crate::ir::{Gpr, Location};
use crate::switches::JumpTable;
use std::collections::{BTreeMap, BTreeSet};

pub(in crate::decompile) struct TableSwitches {
    tables: BTreeMap<u64, Dispatch>,
    elided: BTreeSet<u64>,
}

pub(super) struct Dispatch {
    pub(super) compare: u64,
    pub(super) selector: Location,
    pub(super) origins: Vec<u64>,
}

impl TableSwitches {
    pub(in crate::decompile) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut out = Self {
            tables: BTreeMap::new(),
            elided: BTreeSet::new(),
        };
        if layout.function.jump_tables.is_empty() || layout.overlapping {
            return Ok(out);
        }
        let live = Liveness::compute(layout, cancel)?;
        for table in &layout.function.jump_tables {
            cancel.check()?;
            if let Some((dispatch, setup)) = prove(table, layout, ssa, &live) {
                out.elided.extend(setup);
                out.tables.insert(table.dispatch_va, dispatch);
            }
        }
        Ok(out)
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
            if self.get(table.dispatch_va).is_none()
                || cases.len() != table.cases.len()
                || !cases
                    .iter()
                    .zip(&table.cases)
                    .all(|(ast, row)| ast.first == u64::from(row.index) && ast.last.is_none())
            {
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

fn prove(
    table: &JumpTable,
    layout: &Layout<'_>,
    ssa: &Ssa,
    live: &Liveness,
) -> Option<(Dispatch, Vec<u64>)> {
    let instructions = &layout.function.instructions;
    // Setup elision still needs one owning guard and one selector snapshot.
    if table.setup_capture_va.is_some() || live.live_out(layout.index(table.guard_va?)?).has_flags()
    {
        return None;
    }
    let table_dispatch::Dispatch {
        compare,
        guard,
        start,
        end: dispatch,
        selector,
    } = table_dispatch::prove(table, layout, ssa)?;
    let symbolic_start = start + usize::from(table.stack_state.is_some());
    for (offset, instruction) in instructions[start..dispatch].iter().enumerate() {
        let at = start + offset;
        let effect = liveness::effects(&instruction.operation);
        if effect.untracked
            || effect.writes_memory
            || effect.defs.contains_gpr(Gpr::Rsp)
            || (at >= symbolic_start && effect.uses.contains_gpr(Gpr::Rsp))
            || effect.defs.intersects(live.live_out(dispatch))
        {
            return None;
        }
    }
    let elided: Vec<_> = (start..=dispatch).map(|at| layout.va(at)).collect();
    let mut origins = vec![layout.va(compare), layout.va(guard)];
    origins.extend(elided.iter().copied());
    Some((
        Dispatch {
            compare: layout.va(compare),
            selector,
            origins,
        },
        elided,
    ))
}
