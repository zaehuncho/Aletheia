//! Structure two adjacent loop blocks that share an entry branch and an exit.

use super::{
    Exit, FallbackReason, MAX_REGION_DEPTH, Reducer, StmtKind, append_guard_break, invert,
    loop_progress, loops, stmt,
};
use crate::ir::flow::Layout;

impl Reducer<'_> {
    pub(super) fn reduce_multi_entry_loop(&mut self, head: usize, layout: &Layout<'_>) -> bool {
        let first = head + 1;
        let second = first + 1;
        let follow = second + 1;
        let (Some(dispatch), Some(a), Some(b)) =
            (self.region(head), self.region(first), self.region(second))
        else {
            return false;
        };
        let Exit::Branch {
            statement: dispatch_branch,
            taken: dispatch_taken,
            fallthrough: dispatch_fallthrough,
            fallthrough_edge: None,
            ..
        } = dispatch.exit
        else {
            return false;
        };
        let Exit::Branch {
            statement: first_branch,
            cond: first_condition,
            taken: first_taken,
            fallthrough: first_fallthrough,
            fallthrough_edge: None,
            ..
        } = a.exit
        else {
            return false;
        };
        let Exit::Branch {
            statement: back_branch,
            cond: back_condition,
            taken: back_taken,
            fallthrough: back_fallthrough,
            fallthrough_edge: None,
            ..
        } = b.exit
        else {
            return false;
        };
        let graph = &self.blocks.graph;
        if (dispatch.end, a.end, b.end) != (first, second, follow)
            || (dispatch_taken, dispatch_fallthrough) != (second, first)
            || (first_taken, first_fallthrough) != (follow, second)
            || (back_taken, back_fallthrough) != (first, follow)
            || (first..follow).contains(&self.entry)
            || graph.predecessors(first) != [head, second]
            || graph.predecessors(second) != [head, first]
        {
            return false;
        }
        let depth = dispatch.depth.max(a.depth.max(b.depth) + 3);
        if depth > MAX_REGION_DEPTH {
            return false;
        }

        let StmtKind::If {
            then: entry_edge, ..
        } = self.ast.stmts[dispatch_branch.0 as usize].kind
        else {
            unreachable!("a split branch has a taken edge");
        };
        let StmtKind::Goto { reason, .. } = &mut self.ast.stmts[entry_edge.0 as usize].kind else {
            unreachable!("the taken edge of a split branch is a goto");
        };
        *reason = FallbackReason::MultiEntryLoop;

        // The dispatch still jumps straight to B on its taken edge. Normal
        // entry executes A first, and both loop exits reach the same successor.
        let mut dispatch = self.regions[head].take().expect("loop dispatch");
        let mut a = self.regions[first].take().expect("first loop block");
        let b = self.regions[second].take().expect("second loop block");
        let first_origins = self.ast.stmts[first_branch.0 as usize].origins.clone();
        append_guard_break(self.ast, &mut a.statements, first_condition, &first_origins);
        a.statements.extend(b.statements);
        let back_origins = self.ast.stmts[back_branch.0 as usize].origins.clone();
        let leave = invert(self.ast, back_condition, &back_origins);
        append_guard_break(self.ast, &mut a.statements, leave, &back_origins);
        let always = loop_progress(self.ast);
        let body = stmt(self.ast, StmtKind::Block(a.statements.into()), Vec::new());
        let loop_stmt = stmt(
            self.ast,
            StmtKind::DoWhile {
                label: None,
                body,
                condition_effects: None,
                cond: always,
            },
            back_origins,
        );
        self.loop_anchors.insert(
            loop_stmt,
            loops::Anchor {
                va: layout.va(self.blocks.instructions[first].start),
                resume: None,
                follow,
                plain_latch: None,
            },
        );
        dispatch.statements.extend([dispatch_branch, loop_stmt]);
        dispatch.depth = depth;
        dispatch.end = follow;
        dispatch.exit = Exit::Next {
            target: follow,
            edge: None,
        };
        self.regions[head] = Some(dispatch);
        true
    }
}
