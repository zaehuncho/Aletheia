//! Place a terminal continuation after the siblings that jump back to it.

use super::{
    BoundTransfer, Facts, MAX_REGIONS, always, cfg, ends_in_transfer, invert, leading_label,
    rebind_transfers, stmt,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::{Limits, checked_node_count};
use crate::decompile::ast::{ExprId, FunctionAst, Label, LabelId, StmtId, StmtKind};
use crate::ir::flow::Layout;
use std::ops::Range;

struct Plan {
    block: StmtId,
    siblings: Range<usize>,
    tail_count: usize,
    continuation_falls_through: bool,
    sites: Vec<StmtId>,
    preserved_transfers: Vec<BoundTransfer>,
    va: u64,
}

pub(in crate::decompile::structure) fn apply(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let limits = Limits::default();
    let mut changed = false;
    let mut budget = cfg::Budget::new(cancel);
    for _ in 0..MAX_REGIONS {
        if checked_node_count(ast, cancel)?.saturating_add(8) > limits.max_nodes {
            break;
        }
        let plan = Facts::collect(ast, layout, None, &mut budget).and_then(|facts| {
            facts
                .filter(|facts| facts.max_depth + 4 <= limits.max_statement_depth)
                .map_or(Ok(None), |facts| facts.terminal_tail(ast, &mut budget))
        });
        match plan {
            Ok(Some(plan)) => {
                plan.install(ast, cancel)?;
                changed = true;
            }
            Err(cfg::Error::Cancelled(error)) => return Err(error),
            _ => break,
        }
    }
    Ok(changed)
}

impl Facts {
    fn terminal_tail(
        &self,
        ast: &FunctionAst,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Plan>, cfg::Error> {
        let mut best: Option<Plan> = None;
        for &(block, end, _) in &self.blocks {
            let StmtKind::Block(children) = &ast.stmts[block.0 as usize].kind else {
                unreachable!("collected block");
            };
            for (start, &child) in children.iter().enumerate() {
                budget.take(1)?;
                let Some(header) = leading_label(ast, child, budget)? else {
                    continue;
                };
                let confirmed = &self.sources[header.label.0 as usize];
                if confirmed.len() < 2 {
                    continue;
                }
                let Some(va) = ast.labels[header.label.0 as usize].va else {
                    continue;
                };
                let entry = self.at(child);
                budget.take(confirmed.len())?;
                let mut sites: Vec<_> = confirmed
                    .iter()
                    .map(|&index| self.gotos[index].id)
                    .filter(|&id| (entry..end).contains(&self.at(id)))
                    .collect();
                let Some(&last) = sites.last() else { continue };
                let stop = self.child(children, self.at(last)) + 1;
                let mut split = start;
                while split + 1 < stop && !ends_in_transfer(ast, children[split], budget)? {
                    split += 1;
                }
                split += 1;
                if split == stop {
                    continue;
                }
                sites.retain(|&id| self.at(id) >= self.at(children[split]));
                if sites.len() < 2
                    || best.as_ref().is_some_and(|prior| {
                        sites.len() < prior.sites.len()
                            || (sites.len() == prior.sites.len()
                                && stop - start >= prior.siblings.len())
                    })
                {
                    continue;
                }
                let follow = children.get(stop).map_or(end, |&next| self.at(next));
                let Some(closed) = self.closed_start(
                    ast,
                    &children[start..stop],
                    0,
                    follow,
                    Some(self.at(children[0])..end),
                    budget,
                )?
                else {
                    continue;
                };
                best = Some(Plan {
                    block,
                    siblings: start..stop,
                    tail_count: split - start,
                    continuation_falls_through: !ends_in_transfer(ast, children[stop - 1], budget)?,
                    sites,
                    preserved_transfers: closed.preserved_transfers,
                    va,
                });
            }
        }
        Ok(best)
    }
}

impl Plan {
    fn install(self, ast: &mut FunctionAst, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        let StmtKind::Block(children) = &mut ast.stmts[self.block.0 as usize].kind else {
            unreachable!("plan owns a block");
        };
        let start = self.siblings.start;
        let mut tail: Vec<_> = children.drain(self.siblings).collect();
        let continuation = tail.split_off(self.tail_count);
        let truth = always(ast);
        let cond = invert(ast, truth, &[]);

        // Normal entry still takes the original tail. Existing gotos into
        // the continuation bypass this synthetic break via their own labels.
        let entry = stmt(ast, StmtKind::Break { label: None }, Vec::new());
        let body = stmt(
            ast,
            StmtKind::Block(std::iter::once(entry).chain(continuation).collect()),
            Vec::new(),
        );
        let take = LabelId(ast.labels.len() as u32);
        ast.labels.push(Label {
            name: format!("tail_{:x}_{}", self.va, body.0),
            va: Some(self.va),
        });
        let dispatch = once(ast, body, cond, Some(take));
        for site in self.sites {
            cancel.check()?;
            ast.stmts[site.0 as usize].kind = StmtKind::Break { label: Some(take) };
        }
        rebind_transfers(ast, self.preserved_transfers, cancel)?;

        let mut replacement: Vec<_> = std::iter::once(dispatch).chain(tail).collect();
        if self.continuation_falls_through {
            // A path that originally continued beyond both spans must skip
            // the relocated tail.
            let enclosing = stmt(ast, StmtKind::Block(replacement), Vec::new());
            let wrapper = once(ast, enclosing, cond, None);
            let skip = super::enclosing_label(ast, wrapper);
            let leave = stmt(ast, StmtKind::Break { label: Some(skip) }, Vec::new());
            let StmtKind::Block(inner) = &mut ast.stmts[body.0 as usize].kind else {
                unreachable!("dispatch owns a block");
            };
            inner.push(leave);
            replacement = vec![wrapper];
        }
        let StmtKind::Block(children) = &mut ast.stmts[self.block.0 as usize].kind else {
            unreachable!("plan owns a block");
        };
        children.splice(start..start, replacement);
        Ok(())
    }
}

fn once(ast: &mut FunctionAst, body: StmtId, cond: ExprId, label: Option<LabelId>) -> StmtId {
    stmt(
        ast,
        StmtKind::DoWhile {
            label,
            body,
            condition_effects: None,
            cond,
        },
        Vec::new(),
    )
}
