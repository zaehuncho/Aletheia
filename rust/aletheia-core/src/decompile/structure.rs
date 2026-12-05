//! Single-entry region reduction over the native block graph.
//!
//! A reduction may hide the entry to an enclosed region only after checking
//! its incoming edges in the CFG. Most regions keep the original block order.

use super::ast::*;
use super::cfg::{self, LayoutBlocks};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{Operation, Target, flow::Layout};
use std::collections::{HashMap, VecDeque};
use std::ops::Range;

mod common_exit;
mod comparison_switch;
mod guarded_switch;
mod join_region;
mod latch_loop;
mod loops;
mod multi_entry_loop;
mod post_test_loop;
mod return_tail;
mod rotated_loop;
mod seh;
mod sparse_loop;
mod stack_ladder;
mod switch;

const MAX_REGION_DEPTH: usize = 60;
const MAX_CONDITION_CLAUSES: u8 = 16;

#[derive(Clone, Copy)]
enum Exit {
    Next {
        target: usize,
        edge: Option<StmtId>,
    },
    Branch {
        statement: StmtId,
        cond: ExprId,
        taken: usize,
        fallthrough: usize,
        fallthrough_edge: Option<StmtId>,
        clauses: u8,
    },
    Switch {
        statement: StmtId,
        /// Layout successor for a comparison switch with an implicit default.
        default_block: Option<usize>,
    },
    Return,
    Opaque,
}

struct Region {
    end: usize,
    depth: usize,
    statements: VecDeque<StmtId>,
    exit: Exit,
}

struct ReducedLoop {
    labels: VecDeque<StmtId>,
    statement: StmtId,
    depth: usize,
    resume: Option<usize>,
    plain_latch: Option<LabelId>,
}

impl Region {
    fn restore_exit(&mut self) {
        match self.exit {
            Exit::Next {
                edge: Some(edge), ..
            } => self.statements.push_back(edge),
            Exit::Branch {
                statement,
                fallthrough_edge,
                ..
            } => {
                self.statements.push_back(statement);
                self.statements.extend(fallthrough_edge);
            }
            Exit::Switch { statement, .. } => self.statements.push_back(statement),
            _ => {}
        }
    }
}

pub(super) fn apply(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    statements: &[StmtId],
    cancel: Cancellation<'_>,
) -> Result<Vec<StmtId>, Cancelled> {
    if blocks.overlapping {
        return Ok(statements.to_vec());
    }
    let mut owner = vec![0; layout.function.instructions.len()];
    for (index, span) in blocks.instructions.iter().enumerate() {
        cancel.check()?;
        owner[span.clone()].fill(index);
    }
    let entry = owner[layout
        .index(layout.function.entry_va)
        .expect("the block graph has an entry")];
    let block_at = |va| layout.index(va).map(|index| owner[index]);
    let mut regions = Vec::with_capacity(statements.len());
    for (index, &statement) in statements.iter().enumerate() {
        cancel.check()?;
        let StmtKind::Block(items) = &ast.stmts[statement.0 as usize].kind else {
            unreachable!("lowering emits one statement block for each CFG block");
        };
        let mut items = VecDeque::from(items.clone());
        let span = &blocks.instructions[index];
        let last = &layout.function.instructions[span.end - 1];
        let flow = &blocks.graph.blocks()[index];
        let exit = if !flow.unresolved.is_empty() {
            Exit::Opaque
        } else if layout.function.jump_table(last.source.va).is_some() {
            let statement = items.pop_back().expect("lowering emits the switch last");
            Exit::Switch {
                statement,
                default_block: None,
            }
        } else if let Operation::Branch {
            target_va,
            fallthrough_va,
            ..
        } = last.operation
        {
            split_branch(
                ast,
                &mut items,
                block_at(target_va),
                block_at(fallthrough_va),
                &block_at,
            )
        } else if let [target] = flow.successors.as_slice() {
            let edge = items
                .back()
                .copied()
                .filter(|&id| goto_target(ast, id, &block_at) == Some(*target));
            if edge.is_some() {
                items.pop_back();
            }
            Exit::Next {
                target: *target,
                edge,
            }
        } else if matches!(last.operation, Operation::Return { .. }) {
            Exit::Return
        } else {
            Exit::Opaque
        };
        regions.push(Some(Region {
            end: index + 1,
            depth: 2,
            statements: items,
            exit,
        }));
    }

    let LoopLayout {
        ends: loop_ends,
        sparse,
    } = match analyze_loops(blocks, cancel) {
        Ok(loops) => loops,
        Err(cfg::Error::Cancelled(error)) => return Err(error),
        Err(error) => {
            ast.metrics.budget_stops += 1;
            ast.diagnostics.push(Diagnostic {
                code: "structure.loop_analysis".into(),
                severity: Severity::Warning,
                va: Some(ast.entry_va),
                message: error.to_string(),
            });
            LoopLayout::empty(statements.len())
        }
    };
    let has_exceptions = layout.function.seh.is_some() || layout.function.cxx_eh.is_some();
    let loop_fences = has_exceptions
        .then(|| seh::LoopFences::new(layout, blocks, cancel))
        .transpose()?;
    let mut post_tests = HashMap::new();
    for (head, &end) in loop_ends.iter().enumerate() {
        cancel.check()?;
        if let Some(end) = end {
            let test = end - 1;
            let region = regions[test].as_ref().expect("initial CFG region");
            if head < test
                && blocks.graph.predecessors(test).len() > 1
                && matches!(region.exit, Exit::Branch { taken, fallthrough, .. }
                    if taken == head && fallthrough == end)
            {
                post_tests.insert(test, head);
            }
        }
    }
    let mut reducer = Reducer {
        label_blocks: ast
            .labels
            .iter()
            .map(|label| label.va.and_then(block_at))
            .collect(),
        ast,
        blocks,
        regions,
        loop_ends,
        loop_fences,
        post_tests,
        loop_anchors: HashMap::new(),
        entry,
        changed: false,
    };
    if has_exceptions {
        for head in (0..statements.len()).rev() {
            cancel.check()?;
            if reducer.reduce_two_block_post_test(head, layout)
                || reducer.reduce_post_test_with_exit_arms(head, layout)
                || reducer.reduce_loop(head, layout, cancel)?
                || reducer.reduce_rotated_region(head, layout, cancel)?
                || reducer.reduce_rotated_loop(head, layout)
            {
                reducer.changed = true;
            }
        }
        if let Some(table) = &layout.function.seh {
            reducer.fold_seh_triangles(layout, table, cancel)?;
        }
        return reducer.finish(statements, layout, cancel);
    }
    for head in (0..statements.len()).rev() {
        cancel.check()?;
        if reducer.reduce_multi_entry_loop(head, layout)
            || reducer.reduce_two_block_post_test(head, layout)
            || reducer.reduce_post_test_with_exit_arms(head, layout)
        {
            reducer.changed = true;
        }
    }
    reducer.recover_comparison_switches(layout, cancel)?;
    reducer.reduce_stack_ladders(layout, cancel)?;
    // Fold decision chains before the ordinary pass consumes the later tests
    // as independent regions. This also reaches chains inside loop bodies.
    for head in (0..statements.len()).rev() {
        cancel.check()?;
        while reducer.fold_short_circuit(head, layout) {
            cancel.check()?;
            reducer.changed = true;
        }
    }
    for head in (0..statements.len()).rev() {
        cancel.check()?;
        if reducer.reduce_rotated_loop(head, layout) {
            reducer.changed = true;
        }
    }
    let guards = guarded_switch::candidates(layout, blocks, &owner, &reducer.regions, cancel)?;
    let mut deferred = vec![false; statements.len()];
    for guard in guards.iter().flatten() {
        deferred[guard.dispatch] = true;
    }
    let mut remaining = statements.len().saturating_mul(4);
    for head in (0..statements.len()).rev() {
        cancel.check()?;
        if deferred[head] {
            continue;
        }
        if let Some(guard) = guards[head] {
            if reducer.reduce_guarded_switch(head, guard, layout, cancel)? {
                reducer.changed = true;
            } else {
                // Try the standalone table again if its default cannot be
                // enclosed by the guard's region.
                while remaining != 0 && reducer.reduce(guard.dispatch) {
                    cancel.check()?;
                    remaining -= 1;
                    reducer.changed = true;
                }
            }
        }
        // At the test block, the later case and loop regions have already
        // been reduced, and the preceding entry and update remain available.
        if let Some(entry) = head.checked_sub(2)
            && reducer.reduce_rotated_region(entry, layout, cancel)?
        {
            reducer.changed = true;
            continue;
        }
        loop {
            cancel.check()?;
            if remaining == 0 {
                reducer.ast.metrics.budget_stops += 1;
                break;
            }
            remaining -= 1;
            if !reducer.reduce_loop(head, layout, cancel)? && !reducer.reduce(head) {
                break;
            }
            reducer.changed = true;
        }
        if remaining == 0 {
            break;
        }
    }
    let moved = reducer.reduce_sparse_post_test(&sparse, layout, cancel)?;
    let latch_loops = reducer.latch_loops(layout, moved.as_ref(), cancel)?;
    let mut output = reducer.finish(statements, layout, cancel)?;
    latch_loop::structure(ast, layout, &latch_loops, &mut output, cancel)?;
    return_tail::duplicate(ast, layout, blocks, statements, &output, cancel)?;
    common_exit::structure(ast, layout, blocks, &mut output, cancel)?;
    Ok(output)
}

struct LoopLayout {
    ends: Vec<Option<usize>>,
    sparse: Vec<sparse_loop::Candidate>,
}

impl LoopLayout {
    fn empty(len: usize) -> Self {
        Self {
            ends: vec![None; len],
            sparse: Vec::new(),
        }
    }
}

fn analyze_loops(
    blocks: &LayoutBlocks,
    cancel: Cancellation<'_>,
) -> Result<LoopLayout, cfg::Error> {
    let graph = &blocks.graph;
    let mut loops = LoopLayout::empty(blocks.instructions.len());
    let mut may_cycle = false;
    for (index, block) in graph.blocks().iter().enumerate() {
        cancel.check()?;
        if block.successors.iter().any(|&target| target <= index) {
            may_cycle = true;
            break;
        }
    }
    if !may_cycle {
        return Ok(loops);
    }
    let mut budget = cfg::Budget::new(cancel);
    let analysis = graph.analyze(&mut budget)?;
    let mut sparse_budget = Some(cfg::Budget::new(cancel));
    for natural in analysis.loops.natural {
        budget.take(1)?;
        let head = natural.header;
        let end = natural.members.last().copied().expect("loop has members") + 1;
        if natural.members.first() != Some(&head) {
            continue;
        }
        let inside = head..end;
        let mut bounded = true;
        for member in inside.clone() {
            let incoming = graph.predecessors(member);
            budget.take(incoming.len() + 1)?;
            let block = &graph.blocks()[member];
            // An exit-only arm can be absent from the natural loop. It can
            // sit inside the structured region if the header owns its entry.
            if !block.unresolved.is_empty()
                || !analysis.dominators.dominates(head, member)
                || member != head && incoming.iter().any(|pred| !inside.contains(pred))
            {
                bounded = false;
                break;
            }
        }
        if bounded {
            loops.ends[head] = Some(end);
        } else if let Some(budget) = &mut sparse_budget {
            match sparse_loop::Candidate::find(&natural, graph, budget) {
                Ok(candidate) => loops.sparse.extend(candidate),
                Err(error @ cfg::Error::Cancelled(_)) => return Err(error),
                Err(_) => sparse_budget = None,
            }
        }
    }
    Ok(loops)
}

fn goto_target(
    ast: &FunctionAst,
    id: StmtId,
    block_at: &impl Fn(u64) -> Option<usize>,
) -> Option<usize> {
    let StmtKind::Goto { label, .. } = ast.stmts[id.0 as usize].kind else {
        return None;
    };
    ast.labels[label.0 as usize].va.and_then(block_at)
}

fn split_branch(
    ast: &FunctionAst,
    items: &mut VecDeque<StmtId>,
    taken: Option<usize>,
    fallthrough: Option<usize>,
    block_at: &impl Fn(u64) -> Option<usize>,
) -> Exit {
    let (Some(taken), Some(fallthrough)) = (taken, fallthrough) else {
        return Exit::Opaque;
    };
    let mut tail = items.iter().rev().copied();
    let Some(mut statement) = tail.next() else {
        return Exit::Opaque;
    };
    let fallthrough_edge = if goto_target(ast, statement, block_at) == Some(fallthrough) {
        let Some(branch) = tail.next() else {
            return Exit::Opaque;
        };
        Some(std::mem::replace(&mut statement, branch))
    } else {
        None
    };
    let StmtKind::If {
        cond,
        then,
        otherwise: None,
    } = ast.stmts[statement.0 as usize].kind
    else {
        return Exit::Opaque;
    };
    if taken == fallthrough || goto_target(ast, then, block_at) != Some(taken) {
        return Exit::Opaque;
    }
    items.pop_back();
    if fallthrough_edge.is_some() {
        items.pop_back();
    }
    Exit::Branch {
        statement,
        cond,
        taken,
        fallthrough,
        fallthrough_edge,
        clauses: 1,
    }
}

struct Reducer<'a> {
    ast: &'a mut FunctionAst,
    blocks: &'a LayoutBlocks,
    regions: Vec<Option<Region>>,
    label_blocks: Vec<Option<usize>>,
    loop_ends: Vec<Option<usize>>,
    loop_fences: Option<seh::LoopFences>,
    post_tests: HashMap<usize, usize>,
    loop_anchors: HashMap<StmtId, loops::Anchor>,
    entry: usize,
    changed: bool,
}

impl Reducer<'_> {
    fn loop_range_allowed(&self, head: usize, follow: usize) -> bool {
        self.loop_fences
            .as_ref()
            .is_none_or(|fences| fences.allows(head, follow))
    }

    fn linear_layout_region(&self, at: usize) -> Option<&Region> {
        let region = self.region(at)?;
        // Keep the reduction on an original block with no enclosed control.
        (region.end == at + 1
            && region.statements.iter().all(|id| {
                matches!(
                    self.ast.stmts[id.0 as usize].kind,
                    StmtKind::Eval(_) | StmtKind::Label(_) | StmtKind::Comment(_)
                )
            }))
        .then_some(region)
    }

    fn direct_join(&self, layout: &Layout<'_>, from: usize, to: usize) -> bool {
        let Some(Exit::Next {
            target,
            edge: Some(edge),
        }) = self.region(from).map(|region| region.exit)
        else {
            return false;
        };
        let jump = &layout.function.instructions[self.blocks.instructions[from].end - 1];
        let target_va = layout.va(self.blocks.instructions[to].start);
        let statement = &self.ast.stmts[edge.0 as usize];
        target == to
            && matches!(jump.operation, Operation::Jump { target: Target::Direct { va } } if va == target_va)
            && matches!(statement.kind, StmtKind::Goto { label, .. } if self.ast.labels[label.0 as usize].va == Some(target_va))
            && matches!(statement.origins.as_slice(), [origin] if origin.va == jump.source.va)
            && layout
                .function
                .shortcut_reads
                .binary_search_by_key(&jump.source.va, |read| read.jump_va)
                .is_err()
    }

    fn finish(
        self,
        original: &[StmtId],
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<StmtId>, Cancelled> {
        if !self.changed {
            return Ok(original.to_vec());
        }
        let mut output = Vec::new();
        for mut region in self.regions.into_iter().flatten() {
            cancel.check()?;
            region.restore_exit();
            output.push(stmt(
                self.ast,
                StmtKind::Block(region.statements.into()),
                Vec::new(),
            ));
        }
        loops::rewrite_controls(
            self.ast,
            &output,
            &self.loop_anchors,
            &self.label_blocks,
            layout,
            cancel,
        )?;
        Ok(output)
    }

    fn region(&self, head: usize) -> Option<&Region> {
        self.regions.get(head)?.as_ref()
    }

    fn enclosed(&self, head: usize, inside: Range<usize>) -> bool {
        head != self.entry
            && self
                .blocks
                .graph
                .predecessors(head)
                .iter()
                .all(|from| inside.contains(from))
    }

    fn enters_post_test(&self, from: usize, target: usize) -> bool {
        self.post_tests
            .get(&target)
            .is_some_and(|&head| self.loop_ends[head].is_some() && (head..target).contains(&from))
    }

    fn fold_short_circuit(&mut self, head: usize, layout: &Layout<'_>) -> bool {
        let Some(left) = self.region(head) else {
            return false;
        };
        let Exit::Branch {
            statement: first,
            cond: first_test,
            taken: shared,
            fallthrough: next,
            fallthrough_edge: first_fallthrough,
            clauses: left_clauses,
        } = left.exit
        else {
            return false;
        };
        if next != left.end
            || self.enters_post_test(head, next)
            || !self.enclosed(next, head..left.end)
        {
            return false;
        }
        let Some(right) = self.region(next) else {
            return false;
        };
        let Exit::Branch {
            statement: second,
            cond: second_test,
            taken,
            fallthrough,
            fallthrough_edge,
            clauses: right_clauses,
        } = right.exit
        else {
            return false;
        };
        let clauses = left_clauses + right_clauses;
        if clauses > MAX_CONDITION_CLAUSES {
            return false;
        }
        let end = right.end;
        let (other, shared_is_taken) = if shared == taken {
            (fallthrough, true)
        } else if shared == fallthrough {
            (taken, false)
        } else {
            return false;
        };
        if ((head + 1)..end).contains(&shared)
            || ((head + 1)..end).contains(&other)
            || (shared != end && other != end)
        {
            return false;
        }
        let Some(effect) = comparison_effect(self.ast, &right.statements, layout) else {
            return false;
        };
        let shared_is_adjacent = shared == end;
        let distant = if shared_is_adjacent { other } else { shared };
        let edge = if !shared_is_adjacent {
            Some(taken_edge(self.ast, first))
        } else if shared_is_taken {
            fallthrough_edge
        } else {
            Some(taken_edge(self.ast, second))
        };
        let Some(edge) = edge else { return false };
        let mut left = self.regions[head].take().expect("first decision");
        self.regions[next] = None;
        for discarded in [first_fallthrough, fallthrough_edge].into_iter().flatten() {
            if discarded != edge {
                elide(self.ast, discarded);
            }
        }

        let first_origins = self.ast.stmts[first.0 as usize].origins.clone();
        let second_origins = self.ast.stmts[second.0 as usize].origins.clone();
        let (op, lhs) = if shared_is_adjacent {
            (
                BinaryOperator::LogicalAnd,
                invert(self.ast, first_test, &first_origins),
            )
        } else {
            (BinaryOperator::LogicalOr, first_test)
        };
        let rhs = if shared_is_taken == shared_is_adjacent {
            invert(self.ast, second_test, &second_origins)
        } else {
            second_test
        };
        // A comma expression keeps the flag definition on the right-hand
        // path. The left-hand decision can skip both the definition and test.
        let rhs = effect.map_or(rhs, |effect| {
            condition(
                self.ast,
                ExprKind::Comma(vec![effect, rhs]),
                second_origins.clone(),
            )
        });
        let cond = condition(
            self.ast,
            ExprKind::Binary { op, a: lhs, b: rhs },
            first_origins.clone(),
        );
        let statement = stmt(
            self.ast,
            StmtKind::If {
                cond,
                then: edge,
                otherwise: None,
            },
            first_origins,
        );
        left.end = end;
        left.exit = Exit::Branch {
            statement,
            cond,
            taken: distant,
            fallthrough: end,
            fallthrough_edge: None,
            clauses,
        };
        self.regions[head] = Some(left);
        true
    }

    fn reduce(&mut self, head: usize) -> bool {
        let Some(region) = self.region(head) else {
            return false;
        };
        match region.exit {
            Exit::Switch {
                statement,
                default_block,
            } => self.reduce_switch(head, statement, default_block),
            Exit::Next { target, edge } if target == region.end => {
                let Some(next) = self.region(target) else {
                    return false;
                };
                if self.enters_post_test(head, target) || !self.enclosed(target, head..next.end) {
                    return false;
                }
                let left = self.regions[head].take().expect("active region");
                let mut right = self.regions[target].take().expect("adjacent active region");
                if let Some(edge) = edge {
                    elide(self.ast, edge);
                }
                right.depth = right.depth.max(left.depth);
                right.statements = concatenate(left.statements, right.statements);
                self.regions[head] = Some(right);
                true
            }
            Exit::Branch {
                statement,
                cond,
                taken,
                fallthrough,
                fallthrough_edge,
                ..
            } if fallthrough == region.end && fallthrough < taken => {
                let Some(first) = self.region(fallthrough) else {
                    return false;
                };
                if first.end != taken
                    || self.enters_post_test(head, taken)
                    || !self.enclosed(fallthrough, head..first.end)
                {
                    return false;
                }
                let depth = region.depth.max(first.depth + 2);
                let pair_exit = self.region(taken).and_then(|second| {
                    if !self.enclosed(taken, head..second.end)
                        || first.depth.max(second.depth) + 2 > MAX_REGION_DEPTH
                    {
                        return None;
                    }
                    joined_exit(first.exit, second.exit, second.end)
                });
                if pair_exit.is_none()
                    && (depth > MAX_REGION_DEPTH
                        || !can_flow_to(first.exit, taken)
                            && !matches!(first.exit, Exit::Next { edge: Some(_), .. }))
                {
                    return false;
                }
                let mut region = self.regions[head].take().expect("conditional head");
                let mut arm = self.regions[fallthrough].take().expect("conditional arm");
                if let Some(edge) = fallthrough_edge {
                    elide(self.ast, edge);
                }
                if pair_exit.is_some() || can_flow_to(arm.exit, taken) {
                    remove_join_edge(self.ast, &mut arm);
                } else {
                    arm.restore_exit();
                }
                let (otherwise, end, exit, depth) = if let Some(exit) = pair_exit {
                    let mut second = self.regions[taken].take().expect("second conditional arm");
                    remove_join_edge(self.ast, &mut second);
                    (
                        Some(stmt(
                            self.ast,
                            StmtKind::Block(second.statements.into()),
                            Vec::new(),
                        )),
                        second.end,
                        exit,
                        depth.max(second.depth + 2),
                    )
                } else {
                    (
                        None,
                        taken,
                        Exit::Next {
                            target: taken,
                            edge: None,
                        },
                        depth,
                    )
                };
                let origins = self.ast.stmts[statement.0 as usize].origins.clone();
                let inverted = invert(self.ast, cond, &origins);
                let then = stmt(self.ast, StmtKind::Block(arm.statements.into()), Vec::new());
                region.statements.push_back(stmt(
                    self.ast,
                    StmtKind::If {
                        cond: inverted,
                        then,
                        otherwise,
                    },
                    origins,
                ));
                region.end = end;
                region.exit = exit;
                region.depth = depth;
                self.regions[head] = Some(region);
                true
            }
            _ => false,
        }
    }

    fn reduce_loop(
        &mut self,
        head: usize,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some(end) = self.loop_ends[head] else {
            return Ok(false);
        };
        if !self.loop_range_allowed(head, end) {
            return Ok(false);
        }
        let reduced = match self.reduce_post_test(head, end, cancel)? {
            Some(reduced) => reduced,
            None => {
                let Some(reduced) = self.reduce_tested_loop(head, end, layout, cancel)? else {
                    return Ok(false);
                };
                reduced
            }
        };
        let ReducedLoop {
            mut labels,
            statement,
            depth,
            resume,
            plain_latch,
        } = reduced;
        self.loop_anchors.insert(
            statement,
            loops::Anchor {
                va: layout.va(self.blocks.instructions[head].start),
                resume,
                follow: end,
                plain_latch,
            },
        );
        self.loop_ends[head] = None;
        labels.push_back(statement);
        self.regions[head] = Some(Region {
            end,
            depth,
            statements: labels,
            exit: Exit::Next {
                target: end,
                edge: None,
            },
        });
        Ok(true)
    }

    fn reduce_post_test(
        &mut self,
        head: usize,
        end: usize,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ReducedLoop>, Cancelled> {
        let test = end - 1;
        if self.post_tests.get(&test) != Some(&head) {
            return Ok(None);
        }
        let Some(tail) = self.region(test) else {
            return Ok(None);
        };
        let Exit::Branch {
            statement,
            cond,
            taken,
            fallthrough,
            fallthrough_edge,
            ..
        } = tail.exit
        else {
            return Ok(None);
        };
        if tail.end != end || taken != head || fallthrough != end {
            return Ok(None);
        }

        // The loop's entry proof covers the test as well as the body. Its
        // incoming edges can be represented by falling through or continuing.
        let mut parts = Vec::new();
        let mut next = head;
        let mut depth = tail.depth;
        while next < test {
            cancel.check()?;
            let Some(part) = self.region(next) else {
                return Ok(None);
            };
            depth = depth.max(part.depth);
            if part.end > test || depth + 2 > MAX_REGION_DEPTH {
                return Ok(None);
            }
            parts.push(next);
            next = part.end;
        }
        let mut items = VecDeque::new();
        for start in parts {
            cancel.check()?;
            let mut part = self.regions[start].take().expect("planned loop body");
            if part.end == test && matches!(part.exit, Exit::Next { target, .. } if target == test)
            {
                remove_join_edge(self.ast, &mut part);
            } else {
                part.restore_exit();
            }
            items = concatenate(items, part.statements);
        }
        let labels = take_entry_labels(self.ast, &mut items);
        let body = stmt(self.ast, StmtKind::Block(items.into()), Vec::new());
        let mut tail = self.regions[test].take().expect("planned loop test");
        take_entry_labels(self.ast, &mut tail.statements);
        let condition_effects = (!tail.statements.is_empty()).then(|| {
            stmt(
                self.ast,
                StmtKind::Block(tail.statements.into()),
                Vec::new(),
            )
        });
        if let Some(edge) = fallthrough_edge {
            elide(self.ast, edge);
        }
        let origins = self.ast.stmts[statement.0 as usize].origins.clone();
        let statement = stmt(
            self.ast,
            StmtKind::DoWhile {
                label: None,
                body,
                condition_effects,
                cond,
            },
            origins,
        );
        Ok(Some(ReducedLoop {
            labels,
            statement,
            depth: depth + 2,
            resume: Some(test),
            plain_latch: None,
        }))
    }

    fn reduce_tested_loop(
        &mut self,
        head: usize,
        end: usize,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<ReducedLoop>, Cancelled> {
        let Some(region) = self.region(head) else {
            return Ok(None);
        };
        let Exit::Branch {
            statement,
            cond,
            taken,
            fallthrough,
            fallthrough_edge,
            ..
        } = region.exit
        else {
            return Ok(None);
        };
        let mut plain_latch = None;
        let origins = self.ast.stmts[statement.0 as usize].origins.clone();
        let loop_head = if taken == head
            && fallthrough == end
            && region.end == end
            && region.depth + 2 <= MAX_REGION_DEPTH
        {
            let mut region = self.regions[head].take().expect("post-test loop header");
            let labels = take_entry_labels(self.ast, &mut region.statements);
            let body = stmt(
                self.ast,
                StmtKind::Block(region.statements.into()),
                Vec::new(),
            );
            let id = stmt(
                self.ast,
                StmtKind::DoWhile {
                    label: None,
                    body,
                    condition_effects: None,
                    cond,
                },
                origins,
            );
            (labels, id, region.depth + 2, None)
        } else {
            let body_index = region.end;
            if !((taken == end && fallthrough == body_index)
                || (fallthrough == end && taken == body_index))
                || body_index >= end
            {
                return Ok(None);
            }
            // Leave non-latch transfers intact until their lexical loop
            // scopes are known. Several regions may comprise the body.
            let mut part = body_index;
            let mut depth = region.depth;
            while part < end {
                cancel.check()?;
                let Some(body) = self.region(part) else {
                    return Ok(None);
                };
                depth = depth.max(body.depth);
                if body.end > end
                    || depth + 4 > MAX_REGION_DEPTH
                    || (body.end == end
                        && !matches!(body.exit, Exit::Next { target, .. } if target == head))
                {
                    return Ok(None);
                }
                part = body.end;
            }

            plain_latch = self.plain_resume_latch(layout, end - 1, head);
            let mut header = self.regions[head].take().expect("pre-test loop header");
            let labels = take_entry_labels(self.ast, &mut header.statements);
            let (condition, prefix) = if header.statements.is_empty() {
                let stay = if taken == end {
                    invert(self.ast, cond, &origins)
                } else {
                    cond
                };
                (stay, header.statements)
            } else {
                // Header effects, including flag definitions, run before each
                // test. Retain them inside the loop with an explicit guard.
                let leave = if taken == end {
                    cond
                } else {
                    invert(self.ast, cond, &origins)
                };
                let always = pretest_guard(self.ast, &mut header.statements, leave, &origins);
                (always, header.statements)
            };
            let mut body_items = prefix;
            let mut part = body_index;
            while part < end {
                cancel.check()?;
                let mut body = self.regions[part].take().expect("planned loop body");
                if body.end == end {
                    remove_join_edge(self.ast, &mut body);
                } else {
                    body.restore_exit();
                }
                part = body.end;
                body_items = concatenate(body_items, body.statements);
            }
            let body = stmt(self.ast, StmtKind::Block(body_items.into()), Vec::new());
            let id = stmt(
                self.ast,
                StmtKind::While {
                    label: None,
                    cond: condition,
                    body,
                },
                origins,
            );
            (labels, id, depth + 4, Some(head))
        };
        if let Some(edge) = fallthrough_edge {
            elide(self.ast, edge);
        }
        let (labels, statement, depth, resume) = loop_head;
        Ok(Some(ReducedLoop {
            labels,
            statement,
            depth,
            resume,
            plain_latch,
        }))
    }

    fn plain_resume_latch(
        &self,
        layout: &Layout<'_>,
        latch: usize,
        head: usize,
    ) -> Option<LabelId> {
        let region = self.region(latch)?;
        if region.end != latch + 1
            || self.blocks.instructions[latch].len() != 1
            || !self.direct_join(layout, latch, head)
        {
            return None;
        }
        // An incoming continue skips the tail. The native entry label must
        // be its only node before the jump. Edge copies veto this alias.
        if region.statements.len() != 1 {
            return None;
        }
        let StmtKind::Label(label) = self.ast.stmts[region.statements[0].0 as usize].kind else {
            return None;
        };
        let va = layout.va(self.blocks.instructions[latch].start);
        (self.ast.labels[label.0 as usize].va == Some(va)).then_some(label)
    }
}

fn taken_edge(ast: &FunctionAst, branch: StmtId) -> StmtId {
    let StmtKind::If { then, .. } = ast.stmts[branch.0 as usize].kind else {
        unreachable!("the branch exit owns an if statement");
    };
    then
}

/// Admit only an optional comparison from the right-hand block. Other
/// statements may carry effects or annotations that need their own scope.
fn comparison_effect(
    ast: &FunctionAst,
    statements: &VecDeque<StmtId>,
    layout: &Layout<'_>,
) -> Option<Option<ExprId>> {
    let mut comparison = None;
    for id in statements {
        let stmt = &ast.stmts[id.0 as usize];
        match stmt.kind {
            StmtKind::Label(_) => {}
            StmtKind::Eval(expr) if comparison.is_none() => {
                let [origin] = stmt.origins.as_slice() else {
                    return None;
                };
                let at = layout.index(origin.va)?;
                if !matches!(
                    layout.function.instructions[at].operation,
                    Operation::Compare { .. }
                ) {
                    return None;
                }
                comparison = Some(expr);
            }
            _ => return None,
        }
    }
    Some(comparison)
}

fn condition(ast: &mut FunctionAst, kind: ExprKind, origins: Vec<Origin>) -> ExprId {
    let id = ExprId(ast.exprs.len() as u32);
    ast.exprs.push(Expr {
        kind,
        width: None,
        ty: None,
        origins,
    });
    id
}

fn invert(ast: &mut FunctionAst, cond: ExprId, origins: &[Origin]) -> ExprId {
    condition(
        ast,
        ExprKind::Unary {
            op: UnaryOperator::LogicalNot,
            a: cond,
        },
        origins.to_vec(),
    )
}

fn pretest_guard(
    ast: &mut FunctionAst,
    prefix: &mut VecDeque<StmtId>,
    leave: ExprId,
    origins: &[Origin],
) -> ExprId {
    append_guard_break(ast, prefix, leave, origins);
    always(ast)
}

fn always(ast: &mut FunctionAst) -> ExprId {
    condition(
        ast,
        ExprKind::Intrinsic {
            name: "win64_loop_test".into(),
            args: Vec::new(),
            evidence: Some("true".into()),
            native: Some(NativeIntrinsic::Always),
        },
        Vec::new(),
    )
}

fn loop_progress(ast: &mut FunctionAst) -> ExprId {
    condition(
        ast,
        ExprKind::Intrinsic {
            name: "win64_loop_progress".into(),
            args: Vec::new(),
            evidence: Some("true".into()),
            native: Some(NativeIntrinsic::LoopProgress),
        },
        Vec::new(),
    )
}

fn append_guard_break(
    ast: &mut FunctionAst,
    body: &mut VecDeque<StmtId>,
    leave: ExprId,
    origins: &[Origin],
) {
    let stop = stmt(ast, StmtKind::Break { label: None }, Vec::new());
    body.push_back(stmt(
        ast,
        StmtKind::If {
            cond: leave,
            then: stop,
            otherwise: None,
        },
        origins.to_vec(),
    ));
}

fn take_entry_labels(ast: &FunctionAst, statements: &mut VecDeque<StmtId>) -> VecDeque<StmtId> {
    let mut labels = VecDeque::new();
    while let Some(id) = statements.front()
        && matches!(ast.stmts[id.0 as usize].kind, StmtKind::Label(_))
    {
        labels.push_back(statements.pop_front().expect("front is a label"));
    }
    labels
}

fn joined_exit(first: Exit, second: Exit, join: usize) -> Option<Exit> {
    if matches!((first, second), (Exit::Return, Exit::Return)) {
        Some(Exit::Return)
    } else if can_flow_to(first, join) && can_flow_to(second, join) {
        Some(Exit::Next {
            target: join,
            edge: None,
        })
    } else {
        None
    }
}

fn can_flow_to(exit: Exit, join: usize) -> bool {
    matches!(exit, Exit::Return) || matches!(exit, Exit::Next { target, .. } if target == join)
}

fn remove_join_edge(ast: &mut FunctionAst, arm: &mut Region) {
    if let Exit::Next {
        target,
        edge: Some(edge),
    } = arm.exit
    {
        elide(ast, edge);
        arm.exit = Exit::Next { target, edge: None };
    }
}

fn elide(ast: &mut FunctionAst, id: StmtId) {
    ast.elided.extend(
        ast.stmts[id.0 as usize]
            .origins
            .iter()
            .map(|origin| Elided {
                va: origin.va,
                reason: ElisionReason::EncodedByStructure,
            }),
    );
}

fn concatenate(mut left: VecDeque<StmtId>, mut right: VecDeque<StmtId>) -> VecDeque<StmtId> {
    if left.len() <= right.len() {
        for id in left.into_iter().rev() {
            right.push_front(id);
        }
        right
    } else {
        left.append(&mut right);
        left
    }
}

fn stmt(ast: &mut FunctionAst, kind: StmtKind, origins: Vec<Origin>) -> StmtId {
    let id = StmtId(ast.stmts.len() as u32);
    ast.stmts.push(Stmt {
        kind,
        origins,
        duplicate_of: None,
        native_stack_adjust: None,
    });
    id
}

pub(super) fn join_regions(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    evidence_tables: bool,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if ast.metrics.gotos == 0
        || blocks.overlapping
        || layout.function.seh.is_some()
        || layout.function.cxx_eh.is_some()
    {
        return Ok(false);
    }
    for block in blocks.graph.blocks() {
        cancel.check()?;
        if !block.unresolved.is_empty() {
            return Ok(false);
        }
    }
    let joined = ast.metrics.gotos >= 2
        && join_region::apply(ast, layout, join_region::ExitSearch::Shared, cancel)?;
    let conditional = join_region::enclose_conditional_arms(ast, layout, cancel)?;
    let backward = join_region::enclose_backward_loops(
        ast,
        layout,
        join_region::BackEdgeSearch::Native,
        cancel,
    )?;
    let cases = evidence_tables && join_region::table_cases::apply(ast, layout, cancel)?;
    let nested = join_region::apply(ast, layout, join_region::ExitSearch::Nested, cancel)?;
    Ok(joined || conditional || backward || cases || nested)
}

pub(super) fn finish_c_tail_conditionals(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if ast.metrics.gotos == 0
        || ast.metrics.unresolved_transfers != 0
        || layout.overlapping
        || layout.function.seh.is_some()
        || layout.function.cxx_eh.is_some()
    {
        return Ok(false);
    }
    // The raw CFG has an external edge at the typed tail jump. The
    // lowered C tree already represents that edge as a terminal return.
    if join_region::enclose_conditional_arms(ast, layout, cancel)? {
        clean_labels(ast, cancel)?;
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn finish_evidence_structure(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    table_closed: bool,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if ast.metrics.gotos == 0 || ast.metrics.unresolved_transfers != 0 {
        return Ok(false);
    }
    let mut joined = false;
    if table_closed {
        // The earlier join pass stopped at the unresolved table default.
        match cfg::BlockGraph::from_layout(layout, &mut cfg::Budget::new(cancel)) {
            Ok(blocks) => {
                joined = join_regions(ast, layout, &blocks, true, cancel)?;
                if joined {
                    clean_labels(ast, cancel)?;
                }
            }
            Err(cfg::Error::Cancelled(error)) => return Err(error),
            Err(_) => {}
        }
    }
    let epilogue = common_exit::reorder_epilogue(ast, layout, cancel)?;
    let eligible =
        !layout.overlapping && layout.function.seh.is_none() && layout.function.cxx_eh.is_none();
    let exits = eligible
        && ast.metrics.gotos >= 2
        && join_region::apply(ast, layout, join_region::ExitSearch::Evidence, cancel)?;
    if exits {
        clean_labels(ast, cancel)?;
    }
    let repeats = eligible
        && ast.metrics.gotos >= 2
        && join_region::enclose_backward_loops(
            ast,
            layout,
            join_region::BackEdgeSearch::Evidence,
            cancel,
        )?;
    if repeats {
        clean_labels(ast, cancel)?;
    }
    let tails = eligible
        && ast.metrics.gotos >= 2
        && join_region::terminal_tail::apply(ast, layout, cancel)?;
    if tails {
        clean_labels(ast, cancel)?;
    }
    let arms = eligible
        && ast.metrics.gotos != 0
        && join_region::terminal_arms::apply(ast, layout, cancel)?;
    if arms {
        clean_labels(ast, cancel)?;
    }
    // Evidence exit and loop wrappers can make a previously split diamond
    // local to one statement list. Reuse the entry and transfer checks there.
    let conditional = eligible
        && ast.metrics.gotos != 0
        && join_region::enclose_conditional_arms(ast, layout, cancel)?;
    if conditional {
        clean_labels(ast, cancel)?;
    }
    Ok(joined || epilogue || exits || repeats || tails || arms || conditional)
}

/// Count reachable transfers and remove labels with no remaining references.
pub(super) fn clean_labels(
    ast: &mut FunctionAst,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut used = vec![false; ast.labels.len()];
    let mut blocks = Vec::new();
    let mut pending = vec![(ast.body, 1u32)];
    let mut gotos = 0;
    let mut unresolved = 0;
    let mut max_depth = 0;
    let mut loop_labels = 0;
    while let Some((id, depth)) = pending.pop() {
        cancel.check()?;
        max_depth = max_depth.max(depth);
        let mut push = |child| pending.push((child, depth + 1));
        match &ast.stmts[id.0 as usize].kind {
            StmtKind::Block(items) => {
                blocks.push(id);
                items.iter().copied().for_each(push);
            }
            StmtKind::Goto { label, .. } => {
                used[label.0 as usize] = true;
                gotos += 1;
            }
            StmtKind::If {
                then, otherwise, ..
            } => {
                push(*then);
                if let Some(otherwise) = otherwise {
                    push(*otherwise);
                }
            }
            StmtKind::Switch {
                cases,
                default,
                guard,
                ..
            } => {
                cases.iter().map(|case| case.body).for_each(&mut push);
                if let Some(default) = default {
                    push(*default);
                }
                if let Some(guard) = guard {
                    guard.setup.into_iter().for_each(&mut push);
                    push(guard.unresolved);
                }
            }
            StmtKind::While { label, body, .. } | StmtKind::DoWhile { label, body, .. } => {
                loop_labels += u32::from(label.is_some());
                push(*body);
                if let StmtKind::DoWhile {
                    condition_effects: Some(effects),
                    ..
                } = ast.stmts[id.0 as usize].kind
                {
                    push(effects);
                }
            }
            StmtKind::Break { label: Some(label) } | StmtKind::Continue { label: Some(label) } => {
                used[label.0 as usize] = true;
            }
            StmtKind::Try { body, handlers } => {
                push(*body);
                for handler in handlers {
                    push(handler.body);
                    if let Some(filter) = handler
                        .native
                        .as_ref()
                        .and_then(|native| native.filter.as_ref())
                    {
                        push(filter.body);
                    }
                }
            }
            StmtKind::Unresolved { .. } => unresolved += 1,
            _ => {}
        }
    }
    let mut remove = vec![false; ast.stmts.len()];
    let mut labels = 0;
    for (index, stmt) in ast.stmts.iter().enumerate() {
        if let StmtKind::Label(label) = stmt.kind {
            remove[index] = !used[label.0 as usize];
            labels += u32::from(!remove[index]);
        }
    }
    for id in blocks {
        cancel.check()?;
        if let StmtKind::Block(items) = &mut ast.stmts[id.0 as usize].kind {
            items.retain(|id| !remove[id.0 as usize]);
        }
    }
    ast.elided.sort_unstable_by_key(|entry| entry.va);
    ast.elided.dedup_by_key(|entry| entry.va);
    ast.metrics.elided = ast.elided.len() as u32;
    ast.metrics.gotos = gotos;
    ast.metrics.labels = labels + loop_labels;
    ast.metrics.unresolved_transfers = unresolved;
    ast.metrics.max_depth = max_depth;
    if gotos == 0 {
        ast.metrics.fallback_regions.clear();
    }
    Ok(())
}
