//! Move closed, terminal native case bodies under their dispatch.

use super::{Facts, TerminalBody, cfg, leading_label, terminal_end};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::Limits;
use crate::decompile::ast::{
    ExprKind, FallbackReason, FunctionAst, NativeIntrinsic, Role, StmtKind,
};
use crate::ir::flow::Layout;
use std::cmp::Ordering;

pub(in crate::decompile::structure) fn apply(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if layout.function.jump_tables.is_empty() {
        return Ok(false);
    }
    let mut budget = cfg::Budget::new(cancel);
    let mut changed = false;
    loop {
        let plan =
            Facts::collect(ast, layout, Some(Ordering::Less), &mut budget).and_then(|facts| {
                facts.map_or(Ok(None), |facts| facts.table_case(ast, layout, &mut budget))
            });
        match plan {
            Ok(Some(plan)) => {
                plan.install(ast, cancel)?;
                changed = true;
            }
            Err(cfg::Error::Cancelled(error)) => return Err(error),
            _ => return Ok(changed),
        }
    }
}

impl Facts {
    fn table_case(
        &self,
        ast: &FunctionAst,
        layout: &Layout<'_>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<TerminalBody>, cfg::Error> {
        for source in &self.gotos {
            budget.take(1)?;
            let Some(switch) = source.scope.break_owner else {
                continue;
            };
            let StmtKind::Switch {
                selector, cases, ..
            } = &ast.stmts[switch.0 as usize].kind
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
            let Some(va) = ast.labels[source.target.0 as usize].va else {
                continue;
            };
            let jump = &ast.stmts[source.id.0 as usize];
            if va <= table.dispatch_va
                || jump.duplicate_of.is_some()
                || jump.native_stack_adjust.is_some()
                || matches!(
                    jump.kind,
                    StmtKind::Goto {
                        reason: FallbackReason::MultiEntryLoop,
                        ..
                    }
                )
                || !matches!(jump.origins.as_slice(), [origin]
                    if origin.va == table.dispatch_va && origin.role == Role::Controls)
            {
                continue;
            }
            budget.take(cases.len())?;
            let Some(case) = cases.iter().find(|case| case.body == source.id) else {
                continue;
            };
            let index = usize::try_from(case.first).ok();
            if case.last.is_some()
                || !index
                    .and_then(|index| table.cases.get(index))
                    .is_some_and(|entry| {
                        u64::from(entry.index) == case.first && entry.target_va == va
                    })
            {
                continue;
            }
            let (Some(target), Some(dispatch)) =
                (layout.index(va), layout.index(table.dispatch_va))
            else {
                continue;
            };
            // In particular there can be no physical fallthrough into the
            // leading entry at its old position, including from another case.
            if !layout.has_incoming(target, &[dispatch]) {
                continue;
            }
            let label = self.label_sites[source.target.0 as usize].expect("known label");
            let at = self.at(label);
            for &(block, limit, depth) in self.blocks.iter().rev() {
                budget.take(1)?;
                if !(self.at(block)..at).contains(&self.at(switch))
                    || at >= limit
                    || self.max_depth + source.depth.saturating_sub(depth)
                        > Limits::default().max_statement_depth
                {
                    continue;
                }
                let StmtKind::Block(children) = &ast.stmts[block.0 as usize].kind else {
                    unreachable!("collected block");
                };
                let start = self.child(children, at);
                if !leading_label(ast, children[start], budget)?
                    .is_some_and(|site| site.node == label)
                {
                    continue;
                }
                let Some(end) = terminal_end(ast, children, start, budget)? else {
                    continue;
                };
                let interval =
                    self.at(children[start])..children.get(end).map_or(limit, |&id| self.at(id));
                if interval.contains(&self.at(switch))
                    || !self.closed_arm(interval.clone(), Some(source.id), budget)?
                {
                    continue;
                }
                let mut named = Vec::new();
                for &transfer in &self.bound {
                    budget.take(1)?;
                    if !interval.contains(&self.at(transfer.source))
                        || interval.contains(&self.at(transfer.owner))
                    {
                        continue;
                    }
                    match ast.stmts[transfer.source.0 as usize].kind {
                        StmtKind::Continue { .. }
                            if source.scope.loop_owner == Some(transfer.owner) =>
                        {
                            continue;
                        }
                        StmtKind::Break { .. } | StmtKind::Continue { .. } => named.push(transfer),
                        _ => unreachable!("collected loop transfer"),
                    }
                }
                // The shared block keeps these owners ancestral to the switch.
                // Name any transfer the move would bind to a nearer construct.
                if named.iter().any(|transfer| {
                    !matches!(
                        ast.stmts[transfer.owner.0 as usize].kind,
                        StmtKind::While { .. } | StmtKind::DoWhile { .. }
                    )
                }) {
                    continue;
                }
                return Ok(Some(TerminalBody {
                    block,
                    siblings: start..end,
                    source: source.id,
                    named,
                }));
            }
        }
        Ok(None)
    }
}
