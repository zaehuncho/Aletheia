//! Fuse the proved range guard with its table without speculating on setup.

use super::{Exit, Reducer, Region, elide, invert, stmt, take_entry_labels};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{
    ExprKind, FunctionAst, NativeIntrinsic, StmtId, StmtKind, SwitchGuard,
};
use crate::decompile::cfg::LayoutBlocks;
use crate::ir::flow::Layout;
use crate::switches::guarded_operations;

#[derive(Clone, Copy)]
pub(super) struct Candidate {
    pub(super) dispatch: usize,
    dispatch_va: u64,
    default: usize,
    branch: StmtId,
}

pub(super) fn candidates(
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    owner: &[usize],
    regions: &[Option<Region>],
    cancel: Cancellation<'_>,
) -> Result<Vec<Option<Candidate>>, Cancelled> {
    let mut candidates = vec![None; regions.len()];
    let find = |va| layout.index(va).map(|index| (index, owner[index]));
    for table in &layout.function.jump_tables {
        cancel.check()?;
        let (Some(compare_va), Some(guard_va), Some(default_va)) =
            (table.compare_va, table.guard_va, table.default_va)
        else {
            continue;
        };
        let (
            Some((compare, head)),
            Some((guard, guard_block)),
            Some((dispatch, dispatch_block)),
            Some((default_index, default)),
        ) = (
            find(compare_va),
            find(guard_va),
            find(table.dispatch_va),
            find(default_va),
        )
        else {
            continue;
        };
        if guard != compare + 1
            || guard_block != head
            || blocks.instructions[head].end != guard + 1
            || head >= dispatch_block
            || head >= default
            || default == dispatch_block
            || blocks.instructions[default].start != default_index
            || blocks.instructions[dispatch_block].end != dispatch + 1
            || blocks.graph.predecessors(dispatch_block) != [head]
            || !matches!(
                regions[dispatch_block].as_ref().map(|region| region.exit),
                Some(Exit::Switch {
                    default_block: None,
                    ..
                })
            )
        {
            continue;
        }
        let operations = &layout.function.instructions;
        let Some(range) =
            guarded_operations(&operations[compare].operation, &operations[guard].operation)
        else {
            continue;
        };
        let setup = blocks.instructions[dispatch_block].start;
        if !range.matches_selector(table, &operations[setup])
            || range.default_va != default_va
            || layout.va(setup) != range.setup_va
            || table
                .cases
                .iter()
                .any(|case| case.index as usize >= range.count)
            || !table
                .cases
                .windows(2)
                .all(|pair| pair[0].index < pair[1].index)
        {
            continue;
        }
        let Some(Exit::Branch {
            statement: branch,
            clauses: 1,
            ..
        }) = regions[head].as_ref().map(|region| region.exit)
        else {
            continue;
        };
        candidates[head] = Some(Candidate {
            dispatch: dispatch_block,
            dispatch_va: table.dispatch_va,
            default,
            branch,
        });
    }
    Ok(candidates)
}

impl Reducer<'_> {
    pub(super) fn reduce_guarded_switch(
        &mut self,
        head: usize,
        candidate: Candidate,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some(Exit::Branch {
            statement: branch,
            cond,
            taken,
            fallthrough,
            fallthrough_edge,
            ..
        }) = self.region(head).map(|region| region.exit)
        else {
            return Ok(false);
        };
        if branch != candidate.branch
            || !((taken == candidate.dispatch && fallthrough == candidate.default)
                || (taken == candidate.default && fallthrough == candidate.dispatch))
        {
            return Ok(false);
        }
        let Some(dispatch) = self.region(candidate.dispatch) else {
            return Ok(false);
        };
        let Exit::Switch {
            statement,
            default_block: None,
        } = dispatch.exit
        else {
            return Ok(false);
        };
        if !dispatch
            .statements
            .iter()
            .all(|&id| scoped_setup(self.ast, id, candidate.dispatch_va))
        {
            return Ok(false);
        }
        let dispatch_span = candidate.dispatch..dispatch.end;
        let plan = self.plan_switch(
            head,
            statement,
            Some(candidate.default),
            Some(dispatch_span.clone()),
        );
        let shared = if plan.is_none() {
            self.plan_shared_default(
                head,
                statement,
                candidate.default,
                dispatch_span,
                layout,
                cancel,
            )?
        } else {
            None
        };
        if plan.is_none() && shared.is_none() {
            return Ok(false);
        }

        let mut dispatch = self.regions[candidate.dispatch]
            .take()
            .expect("planned dispatcher");
        take_entry_labels(self.ast, &mut dispatch.statements);
        let setup = (!dispatch.statements.is_empty()).then(|| {
            stmt(
                self.ast,
                StmtKind::Block(dispatch.statements.into()),
                Vec::new(),
            )
        });
        let condition = if taken == candidate.dispatch {
            cond
        } else {
            let origins = self.ast.stmts[branch.0 as usize].origins.clone();
            invert(self.ast, cond, &origins)
        };
        if let Some(edge) = fallthrough_edge {
            elide(self.ast, edge);
        }
        if let Some(plan) = plan {
            let guard = SwitchGuard {
                condition,
                setup,
                unresolved: plan.default.expect("table fallback"),
            };
            self.install_switch(head, statement, plan, Some(guard));
        } else if let Some(shared) = shared {
            self.install_shared_default(head, statement, shared, condition, setup, layout);
        }
        Ok(true)
    }
}

fn scoped_setup(ast: &FunctionAst, id: StmtId, dispatch_va: u64) -> bool {
    match ast.stmts[id.0 as usize].kind {
        StmtKind::Label(_) | StmtKind::Comment(_) => true,
        StmtKind::Eval(expr) => {
            // Setup moves into a selector expression. A declaration made
            // there would no longer be visible in the case bodies.
            let ExprKind::Intrinsic {
                evidence: Some(text),
                native,
                ..
            } = &ast.exprs[expr.0 as usize].kind
            else {
                return false;
            };
            // This declaration is consumed by the selector in the same
            // scope. Case bodies never refer to the captured index.
            matches!(native, Some(NativeIntrinsic::CaptureSwitch { dispatch_va: va, .. }) if *va == dispatch_va)
                || text.starts_with("/*")
                || text.split_once(" = ").is_some_and(|(target, _)| {
                    !target.is_empty()
                        && target
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
        }
        _ => false,
    }
}
