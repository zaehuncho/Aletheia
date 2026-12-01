//! Move single-entry terminal bodies to their proved branch or jump.

use super::{Facts, TerminalBody, cfg, ends_in_transfer, leading_label, terminal_end};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::Limits;
use crate::decompile::ast::{FunctionAst, StmtKind};
use crate::ir::flow::Layout;
use std::cmp::Ordering;

pub(in crate::decompile::structure) fn apply(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut budget = cfg::Budget::new(cancel);
    let mut changed = false;
    loop {
        let plan =
            Facts::collect(ast, layout, Some(Ordering::Less), &mut budget).and_then(|facts| {
                facts.map_or(Ok(None), |facts| {
                    facts.terminal_arm(ast, layout, &mut budget)
                })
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
    fn terminal_arm(
        &self,
        ast: &FunctionAst,
        layout: &Layout<'_>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<TerminalBody>, cfg::Error> {
        for (label, sites) in self.sources.iter().enumerate() {
            budget.take(1)?;
            let [site] = sites.as_slice() else { continue };
            let source = &self.gotos[*site];
            let Some(va) = ast.labels[label].va else {
                continue;
            };
            let jump = &ast.stmts[source.id.0 as usize];
            let [origin] = jump.origins.as_slice() else {
                continue;
            };
            if jump.native_stack_adjust.is_some()
                || matches!(
                    jump.kind,
                    StmtKind::Goto {
                        reason: super::FallbackReason::MultiEntryLoop,
                        ..
                    }
                )
            {
                continue;
            }
            let (Some(target), Some(native_source)) = (layout.index(va), layout.index(origin.va))
            else {
                continue;
            };
            if !layout.has_incoming(target, &[native_source]) {
                continue;
            }

            let target_label = self.label_sites[label].expect("known label");
            let at = self.at(target_label);
            for &(block, limit, depth) in self.blocks.iter().rev() {
                budget.take(1)?;
                if !(self.at(block)..at).contains(&self.at(source.id))
                    || at >= limit
                    || self.max_depth + source.depth.saturating_sub(depth)
                        > Limits::default().max_statement_depth
                {
                    continue;
                }
                let StmtKind::Block(siblings) = &ast.stmts[block.0 as usize].kind else {
                    unreachable!("collected block");
                };
                let start = self.child(siblings, at);
                // Native incoming edges and the old statement order must
                // both rule out falling through to this body's old location.
                if start == 0
                    || self.at(source.id) >= self.at(siblings[start])
                    || !leading_label(ast, siblings[start], budget)?
                        .is_some_and(|label| label.node == target_label)
                    || !ends_in_transfer(ast, siblings[start - 1], budget)?
                {
                    continue;
                }
                let Some(end) = terminal_end(ast, siblings, start, budget)? else {
                    continue;
                };
                let interval = self.at(siblings[start])
                    ..siblings.get(end).map_or(limit, |&next| self.at(next));
                if !self.closed_arm(interval.clone(), Some(source.id), budget)? {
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
                    let new_owner = if matches!(
                        ast.stmts[transfer.source.0 as usize].kind,
                        StmtKind::Break { .. }
                    ) {
                        source.scope.break_owner
                    } else {
                        source.scope.loop_owner
                    };
                    if new_owner != Some(transfer.owner) {
                        named.push(transfer);
                    }
                }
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
