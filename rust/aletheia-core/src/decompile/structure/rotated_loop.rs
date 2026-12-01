//! Recover a pre-test loop with its update laid out before the test.

use super::{
    Exit, ExprId, MAX_REGION_DEPTH, Reducer, StmtId, StmtKind, append_guard_break, concatenate,
    elide, invert, loop_progress, loops, pretest_guard, remove_join_edge, stmt,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::Limits;
use crate::ir::{Operation, flow::Layout};

struct ConditionalArm {
    branch: StmtId,
    condition: ExprId,
    arm: usize,
    latch: usize,
    depth: usize,
}

impl Reducer<'_> {
    pub(super) fn reduce_rotated_loop(&mut self, head: usize, layout: &Layout<'_>) -> bool {
        let Some(entry) = self.region(head) else {
            return false;
        };
        let Exit::Next {
            target: test,
            edge: Some(first_jump),
        } = entry.exit
        else {
            return false;
        };
        let step = entry.end;
        if step.checked_add(1) != Some(test) {
            return false;
        }
        let (Some(update), Some(guard)) = (self.region(step), self.region(test)) else {
            return false;
        };
        let Exit::Branch {
            statement: test_statement,
            cond,
            taken,
            fallthrough,
            fallthrough_edge,
            ..
        } = guard.exit
        else {
            return false;
        };
        let body_index = guard.end;
        let Some(body) = self.region(body_index) else {
            return false;
        };
        let conditional = self.rotated_conditional_arm(layout, head, step, test, body_index);
        let latch = conditional.as_ref().map_or(body_index, |arm| arm.latch);
        let follow = self.region(latch).expect("proved loop latch").end;
        if !self.loop_range_allowed(head, follow)
            || !self.direct_join(layout, head, test)
            || !self.direct_join(layout, latch, step)
            || update.end != test
            || !matches!(update.exit, Exit::Next { target, edge: None } if target == test)
            || !((taken == follow && fallthrough == body_index)
                || (fallthrough == follow && taken == body_index))
        {
            return false;
        }

        // The first entry skips the update. Each back edge reaches it after
        // the body, and no entry can bypass the first test.
        let graph = &self.blocks.graph;
        if (step..follow).contains(&self.entry)
            || graph.predecessors(step) != [latch]
            || graph.predecessors(test) != [head, step]
            || !self.enclosed(body_index, test..body_index)
        {
            return false;
        }
        let body_depth = conditional.as_ref().map_or(body.depth, |arm| arm.depth);
        let depth = entry
            .depth
            .max(update.depth.max(guard.depth).max(body_depth) + 4);
        if depth > MAX_REGION_DEPTH {
            return false;
        }

        let mut entry = self.regions[head].take().expect("loop entry");
        let update = self.regions[step].take().expect("loop update");
        let guard = self.regions[test].take().expect("loop test");
        let mut body = self.regions[body_index].take().expect("loop body");
        elide(self.ast, first_jump);
        if let Some(edge) = fallthrough_edge {
            elide(self.ast, edge);
        }
        if let Some(conditional) = conditional {
            let mut arm = self.regions[conditional.arm]
                .take()
                .expect("proved loop arm");
            // The arm's jumps to the follow become breaks in rewrite_controls.
            // Physical fallthrough leaves the arm without an extra transfer.
            arm.restore_exit();
            let then = stmt(self.ast, StmtKind::Block(arm.statements.into()), Vec::new());
            let branch = conditional.branch;
            let origins = self.ast.stmts[branch.0 as usize].origins.clone();
            let cond = invert(self.ast, conditional.condition, &origins);
            self.ast.stmts[branch.0 as usize].kind = StmtKind::If {
                cond,
                then,
                otherwise: None,
            };
            body.statements.push_back(branch);
            let mut latch = self.regions[latch].take().expect("proved loop latch");
            remove_join_edge(self.ast, &mut latch);
            body.statements.extend(latch.statements);
        } else {
            remove_join_edge(self.ast, &mut body);
        }

        let origins = self.ast.stmts[test_statement.0 as usize].origins.clone();
        let leave = if taken == follow {
            cond
        } else {
            invert(self.ast, cond, &origins)
        };
        let mut prefix = guard.statements;
        let cond = pretest_guard(self.ast, &mut prefix, leave, &origins);
        let items = concatenate(concatenate(prefix, body.statements), update.statements);
        let body = stmt(self.ast, StmtKind::Block(items.into()), Vec::new());
        let loop_stmt = stmt(
            self.ast,
            StmtKind::While {
                label: None,
                cond,
                body,
            },
            origins,
        );
        self.loop_anchors.insert(
            loop_stmt,
            loops::Anchor {
                va: layout.va(self.blocks.instructions[test].start),
                resume: Some(test),
                follow,
                plain_latch: None,
            },
        );
        entry.statements.push_back(loop_stmt);
        entry.depth = depth;
        entry.end = follow;
        entry.exit = Exit::Next {
            target: follow,
            edge: None,
        };
        self.regions[head] = Some(entry);
        true
    }

    pub(super) fn reduce_rotated_region(
        &mut self,
        head: usize,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some(entry) = self.linear_layout_region(head) else {
            return Ok(false);
        };
        let Exit::Next {
            target: test,
            edge: Some(first_jump),
        } = entry.exit
        else {
            return Ok(false);
        };
        let step = entry.end;
        if step.checked_add(1) != Some(test) || !self.direct_join(layout, head, test) {
            return Ok(false);
        }
        let (Some(update), Some(guard)) = (self.linear_layout_region(step), self.region(test))
        else {
            return Ok(false);
        };
        let Exit::Branch {
            statement: branch,
            cond,
            taken: follow,
            fallthrough: body,
            fallthrough_edge: None,
            ..
        } = guard.exit
        else {
            return Ok(false);
        };
        if !matches!(update.exit, Exit::Next { target, edge: None } if target == test)
            || !layout.falls_through(self.blocks.instructions[step].end - 1)
            || guard.end != body
            || follow <= body + 1
            || !self.loop_range_allowed(head, follow)
            || self.region(follow).is_none()
        {
            return Ok(false);
        }
        let latch = follow - 1;

        // Entry reaches the test without executing the update. Only the
        // original body can reach the update or any other interior block.
        let graph = &self.blocks.graph;
        let inside = step..follow;
        if inside.contains(&self.entry) || graph.predecessors(test) != [head, step] {
            return Ok(false);
        }
        for id in inside.clone() {
            cancel.check()?;
            let block = &graph.blocks()[id];
            if !block.unresolved.is_empty()
                || graph
                    .predecessors(id)
                    .iter()
                    .any(|from| !(inside.contains(from) || id == test && *from == head))
                || block.successors.iter().any(|&target| target < step)
            {
                return Ok(false);
            }
        }
        let mut parts = Vec::new();
        let mut depth = guard.depth.max(update.depth);
        let mut cursor = body;
        while cursor < follow {
            cancel.check()?;
            let Some(part) = self.region(cursor) else {
                return Ok(false);
            };
            if part.end > follow {
                return Ok(false);
            }
            parts.push(cursor);
            depth = depth.max(part.depth);
            cursor = part.end;
        }
        let Some(&tail) = parts.last() else {
            return Ok(false);
        };
        let Some(Exit::Next {
            target,
            edge: Some(back_edge),
        }) = self.region(tail).map(|region| region.exit)
        else {
            return Ok(false);
        };
        let jump = &self.ast.stmts[back_edge.0 as usize];
        let step_va = layout.va(self.blocks.instructions[step].start);
        let latch_va = layout.va(self.blocks.instructions[latch].end - 1);
        let depth = entry.depth.max(depth + 3);
        if depth > MAX_REGION_DEPTH
            || target != step
            || !matches!(jump.origins.as_slice(), [origin] if origin.va == latch_va)
            || !super::return_tail::plain_jump(jump, layout, step_va)
        {
            return Ok(false);
        }

        // A do-while continuation reaches the condition effects, so any
        // continue to the old update executes it before the next test.
        let plain_latch = self.plain_resume_latch(layout, latch, step);
        let mut entry = self.regions[head].take().expect("proved loop entry");
        let update = self.regions[step].take().expect("proved loop update");
        let mut guard = self.regions[test].take().expect("proved loop test");
        elide(self.ast, first_jump);
        let origins = self.ast.stmts[branch.0 as usize].origins.clone();
        append_guard_break(self.ast, &mut guard.statements, cond, &origins);
        let mut items = guard.statements;
        for cursor in parts {
            cancel.check()?;
            let mut part = self.regions[cursor].take().expect("proved loop part");
            if cursor == tail {
                remove_join_edge(self.ast, &mut part);
            } else {
                part.restore_exit();
            }
            items = concatenate(items, part.statements);
        }
        let body = stmt(self.ast, StmtKind::Block(items.into()), Vec::new());
        let effects = stmt(
            self.ast,
            StmtKind::Block(update.statements.into()),
            Vec::new(),
        );
        let cond = loop_progress(self.ast);
        let statement = stmt(
            self.ast,
            StmtKind::DoWhile {
                label: None,
                body,
                condition_effects: Some(effects),
                cond,
            },
            origins,
        );
        self.loop_anchors.insert(
            statement,
            loops::Anchor {
                va: layout.va(self.blocks.instructions[test].start),
                resume: Some(step),
                follow,
                plain_latch,
            },
        );
        entry.statements.push_back(statement);
        entry.depth = depth;
        entry.end = follow;
        entry.exit = Exit::Next {
            target: follow,
            edge: None,
        };
        self.regions[head] = Some(entry);
        Ok(true)
    }

    fn rotated_conditional_arm(
        &self,
        layout: &Layout<'_>,
        head: usize,
        step: usize,
        test: usize,
        body: usize,
    ) -> Option<ConditionalArm> {
        let arm = body + 1;
        let latch = arm + 1;
        let follow = latch + 1;
        let Exit::Branch {
            statement: branch,
            cond: condition,
            taken,
            fallthrough,
            fallthrough_edge: None,
            clauses: 1,
        } = self.region(body)?.exit
        else {
            return None;
        };
        if taken != latch || fallthrough != arm || test + 1 != body {
            return None;
        }

        let graph = &self.blocks.graph;
        let arm_region = self.linear_layout_region(arm)?;
        let latch_region = self.linear_layout_region(latch)?;
        self.region(follow)?;
        let last = |at: usize| &layout.function.instructions[self.blocks.instructions[at].end - 1];
        let address = |at: usize| layout.va(self.blocks.instructions[at].start);
        let arm_falls_through = matches!(arm_region.exit, Exit::Next { target, edge: None }
            if target == latch)
            && layout.falls_through(self.blocks.instructions[arm].end - 1)
            && last(arm).source.next_va() == Some(address(latch));
        let latch_predecessors: &[_] = if arm_falls_through {
            &[body, arm]
        } else {
            &[body]
        };
        if graph.predecessors(arm) != [body]
            || graph.predecessors(latch) != latch_predecessors
            || (!arm_falls_through && !self.direct_join(layout, arm, follow))
        {
            return None;
        }
        let body_region = self.linear_layout_region(body)?;
        let guard = self.linear_layout_region(test)?;
        self.linear_layout_region(head)?;
        self.linear_layout_region(step)?;
        if !matches!(guard.exit, Exit::Branch {
            fallthrough, fallthrough_edge: None, clauses: 1, ..
        } if fallthrough == body)
            || last(test).source.next_va() != Some(address(body))
            || last(body).source.next_va() != Some(address(arm))
            || !matches!(last(body).operation, Operation::Branch { target_va, fallthrough_va, .. }
                if target_va == address(latch) && fallthrough_va == address(arm))
        {
            return None;
        }

        let nodes = self.ast.stmts.len().saturating_add(self.ast.exprs.len());
        // Arm block, two predicates and their inversions, loop guard, loop
        // body and statement, and the final region wrappers.
        let reserve = 9 + self.regions.len() + 1;
        (nodes.saturating_add(reserve) <= Limits::default().max_nodes).then_some(ConditionalArm {
            branch,
            condition,
            arm,
            latch,
            depth: body_region
                .depth
                .max(arm_region.depth + 2)
                .max(latch_region.depth),
        })
    }
}
