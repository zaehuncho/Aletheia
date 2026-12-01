//! Structure post-test loops with early exits to a common continuation.

use super::{
    Exit, ExprId, MAX_REGION_DEPTH, Operation, Reducer, Region, StmtId, StmtKind,
    append_guard_break, invert, loop_progress, loops, remove_join_edge, stmt, take_entry_labels,
};
use crate::decompile::ast::check::Limits;
use crate::ir::flow::Layout;
use std::collections::VecDeque;

const MAX_POST_TEST_BLOCKS: usize = 8;

struct ExitProbe {
    branch: StmtId,
    condition: ExprId,
    arm: usize,
}

struct PostTest {
    probes: Vec<ExitProbe>,
    follow: usize,
    depth: usize,
}

impl Reducer<'_> {
    pub(super) fn reduce_two_block_post_test(&mut self, head: usize, layout: &Layout<'_>) -> bool {
        let latch = head + 1;
        let follow = latch + 1;
        if self.loop_ends[head] != Some(follow)
            || !self.loop_range_allowed(head, follow)
            || self.blocks.graph.predecessors(latch) != [head]
        {
            return false;
        }
        let (Some(header), Some(tail)) = (self.region(head), self.region(latch)) else {
            return false;
        };
        let Exit::Branch {
            statement: first_branch,
            cond: first_condition,
            taken: early_exit,
            fallthrough: first_fallthrough,
            fallthrough_edge: None,
            clauses: 1,
        } = header.exit
        else {
            return false;
        };
        let Exit::Branch {
            statement: back_branch,
            cond: back_condition,
            taken: back_taken,
            fallthrough: back_fallthrough,
            fallthrough_edge: None,
            clauses: 1,
        } = tail.exit
        else {
            return false;
        };
        if (header.end, tail.end) != (latch, follow)
            || (first_fallthrough, back_taken, back_fallthrough) != (latch, head, follow)
            || (head..follow).contains(&early_exit)
        {
            return false;
        }
        for (from, to) in [(head, latch), (latch, follow)] {
            let last = self.blocks.instructions[from].end - 1;
            let next = self.blocks.instructions[to].start;
            if layout.function.instructions[last].source.next_va() != Some(layout.va(next)) {
                return false;
            }
        }
        let depth = header.depth.max(tail.depth) + 3;
        if depth > MAX_REGION_DEPTH {
            return false;
        }

        let mut header = self.regions[head].take().expect("loop header");
        let tail = self.regions[latch].take().expect("loop latch");
        let labels = take_entry_labels(self.ast, &mut header.statements);
        if early_exit == follow {
            let origins = self.ast.stmts[first_branch.0 as usize].origins.clone();
            append_guard_break(self.ast, &mut header.statements, first_condition, &origins);
        } else {
            // The early exit skips the instructions at the latch's successor.
            header.statements.push_back(first_branch);
        }

        // No other edge enters the latch, so its effects stay on the header's
        // fallthrough path. The synthetic condition runs only on a back edge.
        header.statements.extend(tail.statements);
        let back_origins = self.ast.stmts[back_branch.0 as usize].origins.clone();
        let leave = invert(self.ast, back_condition, &back_origins);
        append_guard_break(self.ast, &mut header.statements, leave, &back_origins);
        header.depth = depth;
        self.install_post_test(layout, head, follow, header, labels);
        true
    }

    pub(super) fn reduce_post_test_with_exit_arms(
        &mut self,
        head: usize,
        layout: &Layout<'_>,
    ) -> bool {
        let Some(plan) = self.post_test_with_exit_arms(head, layout) else {
            return false;
        };
        let mut header = self.regions[head].take().expect("proved loop header");
        let labels = take_entry_labels(self.ast, &mut header.statements);
        let latch = plan.probes.len() - 1;
        for (offset, probe) in plan.probes.into_iter().enumerate() {
            if offset != 0 {
                let block = self.regions[head + offset]
                    .take()
                    .expect("proved loop block");
                header.statements.extend(block.statements);
            }

            let stop = stmt(self.ast, StmtKind::Break { label: None }, Vec::new());
            let then = if probe.arm == plan.follow {
                stop
            } else {
                // Keep an exit's effects and copy markers on its own path.
                let mut arm = self.regions[probe.arm].take().expect("proved exit arm");
                remove_join_edge(self.ast, &mut arm);
                arm.statements.push_back(stop);
                stmt(self.ast, StmtKind::Block(arm.statements.into()), Vec::new())
            };
            let cond = if offset == latch {
                let origins = self.ast.stmts[probe.branch.0 as usize].origins.clone();
                invert(self.ast, probe.condition, &origins)
            } else {
                probe.condition
            };
            self.ast.stmts[probe.branch.0 as usize].kind = StmtKind::If {
                cond,
                then,
                otherwise: None,
            };
            header.statements.push_back(probe.branch);
        }
        header.depth = plan.depth;
        self.install_post_test(layout, head, plan.follow, header, labels);
        true
    }

    fn post_test_with_exit_arms(&self, head: usize, layout: &Layout<'_>) -> Option<PostTest> {
        let end = self.loop_ends[head]?;
        let length = end - head;
        if !(3..=MAX_POST_TEST_BLOCKS).contains(&length) {
            return None;
        }
        // The latch's false path is the first private exit arm.
        let Exit::Next { target: follow, .. } = self.region(end)?.exit else {
            return None;
        };
        if follow <= end
            || follow - end > length
            || !self.loop_range_allowed(head, follow)
            || !self.direct_join(layout, end, follow)
            || (head + 1..follow).contains(&self.entry)
            || self.loop_ends[head + 1..follow].iter().any(Option::is_some)
        {
            return None;
        }
        self.region(follow)?;

        let graph = &self.blocks.graph;
        let mut owned_arms = vec![false; follow - end];
        let mut probes = Vec::with_capacity(length);
        for at in head..end {
            let latch = at == end - 1;
            let Exit::Branch {
                statement: branch,
                cond: condition,
                taken,
                fallthrough,
                fallthrough_edge: None,
                clauses: 1,
            } = self.region(at)?.exit
            else {
                return None;
            };
            if (at != head && graph.predecessors(at) != [at - 1])
                || fallthrough != at + 1
                || (latch && taken != head)
                || (!latch && !(end..=follow).contains(&taken))
            {
                return None;
            }
            let last = &layout.function.instructions[self.blocks.instructions[at].end - 1];
            let next = layout.va(self.blocks.instructions[fallthrough].start);
            let target = layout.va(self.blocks.instructions[taken].start);
            if last.source.next_va() != Some(next)
                || !matches!(
                    last.operation,
                    Operation::Branch { target_va, fallthrough_va, .. }
                        if target_va == target && fallthrough_va == next
                )
            {
                return None;
            }
            let arm = if latch { fallthrough } else { taken };
            if arm < follow {
                if graph.predecessors(arm) != [at] || !self.exit_arm_joins(layout, arm, follow) {
                    return None;
                }
                owned_arms[arm - end] = true;
            }
            probes.push(ExitProbe {
                branch,
                condition,
                arm,
            });
        }
        if owned_arms.contains(&false) {
            return None;
        }

        let mut depth = 0;
        for at in head..follow {
            depth = depth.max(self.linear_layout_region(at)?.depth);
        }
        depth += 4; // Loop, body, conditional, and arm.
        let nodes = self.ast.stmts.len().saturating_add(self.ast.exprs.len());
        // One break per test, one block per private arm, two expressions,
        // the loop and its body, and the wrappers added by finish.
        let reserve = length + owned_arms.len() + 4 + self.regions.len() + 1;
        (depth <= MAX_REGION_DEPTH && nodes.saturating_add(reserve) <= Limits::default().max_nodes)
            .then_some(PostTest {
                probes,
                follow,
                depth,
            })
    }

    fn exit_arm_joins(&self, layout: &Layout<'_>, arm: usize, follow: usize) -> bool {
        if self.direct_join(layout, arm, follow) {
            return true;
        }
        let index = self.blocks.instructions[arm].end - 1;
        matches!(self.region(arm).map(|region| region.exit),
            Some(Exit::Next { target, edge: None }) if target == follow && arm + 1 == follow)
            && layout.falls_through(index)
            && layout.function.instructions[index].source.next_va()
                == Some(layout.va(self.blocks.instructions[follow].start))
    }

    fn install_post_test(
        &mut self,
        layout: &Layout<'_>,
        head: usize,
        follow: usize,
        mut header: Region,
        labels: VecDeque<StmtId>,
    ) {
        let cond = loop_progress(self.ast);
        let body = stmt(
            self.ast,
            StmtKind::Block(header.statements.into()),
            Vec::new(),
        );
        let loop_stmt = stmt(
            self.ast,
            StmtKind::DoWhile {
                label: None,
                body,
                condition_effects: None,
                cond,
            },
            Vec::new(),
        );
        self.loop_anchors.insert(
            loop_stmt,
            loops::Anchor {
                plain_latch: None,
                va: layout.va(self.blocks.instructions[head].start),
                resume: None,
                follow,
            },
        );
        self.loop_ends[head] = None;
        header.statements = labels;
        header.statements.push_back(loop_stmt);
        header.end = follow;
        header.exit = Exit::Next {
            target: follow,
            edge: None,
        };
        self.regions[head] = Some(header);
    }
}
