//! Recover post-test loops split around an exit corridor in native layout.

use super::{
    Exit, MAX_REGION_DEPTH, Operation, Reducer, StmtId, StmtKind, cfg, loops, stmt,
    take_entry_labels,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::Limits;
use crate::ir::flow::Layout;
use std::ops::Range;

pub(super) struct Candidate {
    head: usize,
    test: usize,
    gap: Range<usize>,
    end: usize,
}

impl Candidate {
    pub(super) fn find(
        natural: &cfg::NaturalLoop,
        graph: &cfg::BlockGraph,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Self>, cfg::Error> {
        let head = natural.header;
        let [test] = natural.latches.as_slice() else {
            return Ok(None);
        };
        let test = *test;
        let Some(&last) = natural.members.last() else {
            return Ok(None);
        };
        let end = last + 1;
        let follow = test + 1;
        if test <= head || graph.successors(test) != [head, follow] {
            return Ok(None);
        }
        budget.take(natural.members.len())?;
        let mut holes = natural
            .members
            .windows(2)
            .filter(|pair| pair[0] + 1 != pair[1]);
        let Some(&[hot, cold]) = holes.next() else {
            return Ok(None);
        };
        if hot != test || holes.next().is_some() {
            return Ok(None);
        }
        let member = |at| (head..follow).contains(&at) || (cold..end).contains(&at);
        for &at in &natural.members {
            let block = &graph.blocks()[at];
            let incoming = graph.predecessors(at);
            budget.take(incoming.len() + block.successors.len() + 1)?;
            if !block.unresolved.is_empty()
                || at != head && incoming.iter().any(|&from| !member(from))
                || block
                    .successors
                    .iter()
                    .any(|&to| !member(to) && (at, to) != (test, follow))
            {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            head,
            test,
            gap: follow..cold,
            end,
        }))
    }
}

struct Plan<'a> {
    candidate: &'a Candidate,
    hot: Vec<usize>,
    cold: Vec<usize>,
    hot_falls_into_test: bool,
    branch: StmtId,
    depth: usize,
}

impl Reducer<'_> {
    pub(super) fn reduce_sparse_post_test(
        &mut self,
        candidates: &[Candidate],
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Range<usize>>, Cancelled> {
        if candidates.is_empty() {
            return Ok(None);
        }
        // An unresolved transfer outside the loop might enter its body.
        for block in self.blocks.graph.blocks() {
            cancel.check()?;
            if !block.unresolved.is_empty() {
                return Ok(None);
            }
        }
        let mut budget = cfg::Budget::new(cancel);
        for candidate in candidates {
            let plan = match self.plan_sparse_post_test(candidate, layout, &mut budget) {
                Ok(plan) => plan,
                Err(cfg::Error::Cancelled(error)) => return Err(error),
                Err(_) => return Ok(None),
            };
            if let Some(plan) = plan {
                let span = plan.candidate.head..plan.candidate.end;
                self.install_sparse_post_test(plan, layout, cancel)?;
                self.changed = true;
                // Later passes that use physical block ranges must not
                // interpret this span as a contiguous interval in the AST.
                return Ok(Some(span));
            }
        }
        Ok(None)
    }

    fn plan_sparse_post_test<'a>(
        &self,
        candidate: &'a Candidate,
        layout: &Layout<'_>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Plan<'a>>, cfg::Error> {
        let Candidate {
            head,
            test,
            gap,
            end,
        } = candidate;
        let (head, test, end) = (*head, *test, *end);
        if (head + 1..=test).contains(&self.entry) || (gap.end..end).contains(&self.entry) {
            return Ok(None);
        }
        let Some(tail) = self.linear_layout_region(test) else {
            return Ok(None);
        };
        let Exit::Branch {
            statement: branch,
            taken,
            fallthrough,
            fallthrough_edge: None,
            clauses: 1,
            ..
        } = tail.exit
        else {
            return Ok(None);
        };
        if (taken, fallthrough) != (head, gap.start) {
            return Ok(None);
        }
        let branch_instruction =
            &layout.function.instructions[self.blocks.instructions[test].end - 1];
        let address = |block: usize| layout.va(self.blocks.instructions[block].start);
        let StmtKind::If { then, .. } = self.ast.stmts[branch.0 as usize].kind else {
            return Ok(None);
        };
        let branch_origins = &self.ast.stmts[then.0 as usize].origins;
        if !matches!(branch_origins.as_slice(), [origin] if origin.va == branch_instruction.source.va)
            || !matches!(
                branch_instruction.operation,
                Operation::Branch { target_va, fallthrough_va, .. }
                    if target_va == address(taken) && fallthrough_va == address(fallthrough)
            )
        {
            return Ok(None);
        }
        // A simplified jump can retain reads on its edge. Moving the loop
        // test to the continue target would otherwise remove those reads.
        for &from in self.blocks.graph.predecessors(test) {
            budget.take(1)?;
            let va = layout.va(self.blocks.instructions[from].end - 1);
            if layout
                .function
                .shortcut_reads
                .binary_search_by_key(&va, |read| read.jump_va)
                .is_ok()
            {
                return Ok(None);
            }
        }

        let Some(hot) = self.sparse_parts(head..test, budget)? else {
            return Ok(None);
        };
        let Some(corridor) = self.sparse_parts(gap.clone(), budget)? else {
            return Ok(None);
        };
        let Some(cold) = self.sparse_parts(gap.end..end, budget)? else {
            return Ok(None);
        };
        let last_exit = |parts: &[usize]| {
            self.region(*parts.last().expect("nonempty span"))
                .unwrap()
                .exit
        };
        if !explicit_exit(last_exit(&corridor)) || !explicit_exit(last_exit(&cold)) {
            return Ok(None);
        }
        let hot_exit = last_exit(&hot);
        let hot_falls_into_test = matches!(hot_exit, Exit::Next { target, edge: None } if target == test)
            || matches!(hot_exit, Exit::Branch { fallthrough, fallthrough_edge: None, .. } if fallthrough == test);
        if !hot_falls_into_test && !explicit_exit(hot_exit) {
            return Ok(None);
        }
        let depth = hot.iter().chain(&cold).fold(tail.depth, |depth, &start| {
            depth.max(self.region(start).expect("planned part").depth)
        }) + 2;
        let nodes = self.ast.stmts.len().saturating_add(self.ast.exprs.len());
        let reserve = self.regions.len().saturating_add(6);
        if depth > MAX_REGION_DEPTH || nodes.saturating_add(reserve) > Limits::default().max_nodes {
            return Ok(None);
        }
        Ok(Some(Plan {
            candidate,
            hot,
            cold,
            hot_falls_into_test,
            branch,
            depth,
        }))
    }

    fn sparse_parts(
        &self,
        span: Range<usize>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Vec<usize>>, cfg::Error> {
        let mut parts = Vec::new();
        let mut cursor = span.start;
        while cursor < span.end {
            budget.take(1)?;
            let Some(part) = self.region(cursor).filter(|part| part.end <= span.end) else {
                return Ok(None);
            };
            parts.push(cursor);
            cursor = part.end;
        }
        Ok(Some(parts))
    }

    fn install_sparse_post_test(
        &mut self,
        plan: Plan<'_>,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let Candidate {
            head, test, gap, ..
        } = plan.candidate;
        let (head, test, follow) = (*head, *test, gap.start);
        let mut tail = self.regions[test].take().expect("proved loop test");
        let Exit::Branch { cond, .. } = tail.exit else {
            unreachable!("proved branch");
        };
        take_entry_labels(self.ast, &mut tail.statements);
        let effects = (!tail.statements.is_empty()).then(|| {
            stmt(
                self.ast,
                StmtKind::Block(tail.statements.into()),
                Vec::new(),
            )
        });
        let mut header = self.regions[head].take().expect("proved loop header");
        let mut labels = take_entry_labels(self.ast, &mut header.statements);
        header.restore_exit();
        let mut items = header.statements;
        for start in plan.hot.into_iter().skip(1).chain(plan.cold) {
            cancel.check()?;
            if start == gap.end && plan.hot_falls_into_test {
                items.push_back(stmt(
                    self.ast,
                    StmtKind::Continue { label: None },
                    Vec::new(),
                ));
            }
            let mut part = self.regions[start].take().expect("proved loop part");
            part.restore_exit();
            items.append(&mut part.statements);
        }
        let body = stmt(self.ast, StmtKind::Block(items.into()), Vec::new());
        let origins = self.ast.stmts[plan.branch.0 as usize].origins.clone();
        let statement = stmt(
            self.ast,
            StmtKind::DoWhile {
                label: None,
                body,
                condition_effects: effects,
                cond,
            },
            origins,
        );
        self.loop_anchors.insert(
            statement,
            loops::Anchor {
                va: layout.va(self.blocks.instructions[head].start),
                resume: Some(test),
                follow,
                plain_latch: None,
            },
        );
        labels.push_back(statement);
        header.statements = labels;
        header.end = follow;
        header.depth = plan.depth;
        header.exit = Exit::Next {
            target: follow,
            edge: None,
        };
        self.regions[head] = Some(header);
        Ok(())
    }
}

fn explicit_exit(exit: Exit) -> bool {
    matches!(
        exit,
        Exit::Return
            | Exit::Next { edge: Some(_), .. }
            | Exit::Branch {
                fallthrough_edge: Some(_),
                ..
            }
    )
}
