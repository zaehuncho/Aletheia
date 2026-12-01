//! Structure switch arms that share a continuation.

use super::{Exit, MAX_REGION_DEPTH, Reducer, common_exit, elide, return_tail, stmt, taken_edge};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{Case, ExprId, FunctionAst, StmtId, StmtKind, SwitchGuard};
use crate::ir::{Operation, flow::Layout};
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

#[derive(Clone, Copy)]
enum CaseExit {
    Break(Option<StmtId>),
    Fallthrough(Option<StmtId>),
    Return,
}

struct Arm {
    start: usize,
    labels: Vec<Case>,
    is_default: bool,
    exit: CaseExit,
}

pub(super) struct Switch {
    arms: Vec<Arm>,
    selector: ExprId,
    pub(super) default: Option<StmtId>,
    end: usize,
    depth: usize,
    join: Option<usize>,
    join_edge: Option<StmtId>,
}

pub(super) struct SharedDefault {
    arms: Vec<(Range<usize>, Vec<Case>)>,
    aliases: Vec<Case>,
    selector: ExprId,
    unresolved: StmtId,
    continuation: usize,
    depth: usize,
}

impl Reducer<'_> {
    pub(super) fn plan_switch(
        &self,
        head: usize,
        statement: StmtId,
        default_block: Option<usize>,
        dispatch: Option<Range<usize>>,
    ) -> Option<Switch> {
        let StmtKind::Switch {
            selector,
            cases,
            default,
            guard: None,
        } = &self.ast.stmts[statement.0 as usize].kind
        else {
            return None;
        };
        match (default, default_block, &dispatch) {
            (Some(unresolved), None, None) | (Some(unresolved), Some(_), Some(_))
                if matches!(
                    self.ast.stmts[unresolved.0 as usize].kind,
                    StmtKind::Unresolved { .. }
                ) => {}
            (None, Some(_), None) => {}
            _ => return None,
        }
        let mut groups = self.case_groups(cases)?;
        if let Some(default) = default_block
            && groups.insert(default, Vec::new()).is_some()
        {
            return None;
        }
        let switch = self.region(head)?;
        let mut end = switch.end;
        let mut depth = dispatch.as_ref().map_or(switch.depth, |span| {
            switch
                .depth
                .max(self.region(span.start).expect("planned dispatcher").depth + 1)
        });
        let mut join = None;
        let mut join_edge = None;
        let mut arms = Vec::with_capacity(groups.len());
        let mut groups = groups.into_iter().peekable();
        while let Some((start, labels)) = groups.next() {
            if let Some(span) = &dispatch
                && end == span.start
            {
                end = span.end;
            }
            let is_default = default_block == Some(start);
            let body = self.region(start)?;
            if start != end
                || start == self.entry
                || dispatch.as_ref().is_some_and(|span| {
                    span.contains(&start) || (start..body.end).contains(&span.start)
                })
                || !self.blocks.graph.predecessors(start).iter().all(|from| {
                    (head..body.end).contains(from)
                        || dispatch.as_ref().is_some_and(|span| span.contains(from))
                })
            {
                return None;
            }
            end = body.end;
            depth = depth.max(body.depth + 2);
            if depth > MAX_REGION_DEPTH {
                return None;
            }
            let exit = match body.exit {
                Exit::Return => CaseExit::Return,
                Exit::Next { target, edge }
                    if groups.peek().is_some_and(|(next, _)| *next == target) =>
                {
                    // The renderer places default last. Moving a default arm
                    // is safe only when it has no fallthrough in either direction.
                    if is_default || default_block == Some(target) {
                        return None;
                    }
                    CaseExit::Fallthrough(edge)
                }
                Exit::Next { target, edge } => {
                    if join.replace(target).is_some_and(|old| old != target) {
                        return None;
                    }
                    join_edge = join_edge.or(edge);
                    CaseExit::Break(edge)
                }
                _ => return None,
            };
            arms.push(Arm {
                start,
                labels,
                is_default,
                exit,
            });
        }
        if let Some(span) = &dispatch {
            if end == span.start {
                end = span.end;
            } else if end < span.end {
                return None;
            }
        }
        if let Some(join) = join
            && (join < end || (join != end && join_edge.is_none()))
        {
            return None;
        }
        Some(Switch {
            arms,
            selector: *selector,
            default: *default,
            end,
            depth,
            join,
            join_edge,
        })
    }

    pub(super) fn reduce_switch(
        &mut self,
        head: usize,
        statement: StmtId,
        default_block: Option<usize>,
    ) -> bool {
        let Some(plan) = self.plan_switch(head, statement, default_block, None) else {
            return false;
        };
        self.install_switch(head, statement, plan, None);
        true
    }

    pub(super) fn install_switch(
        &mut self,
        head: usize,
        statement: StmtId,
        plan: Switch,
        guard: Option<SwitchGuard>,
    ) {
        let mut region = self.regions[head].take().expect("planned switch");
        let mut cases = Vec::new();
        let mut default = plan.default;
        for arm in plan.arms {
            let mut body = self.regions[arm.start].take().expect("planned case body");
            match arm.exit {
                CaseExit::Break(edge) => {
                    let origins = edge
                        .map_or_else(Vec::new, |id| self.ast.stmts[id.0 as usize].origins.clone());
                    body.statements.push_back(stmt(
                        self.ast,
                        StmtKind::Break { label: None },
                        origins,
                    ));
                }
                CaseExit::Fallthrough(Some(edge)) => elide(self.ast, edge),
                CaseExit::Fallthrough(None) | CaseExit::Return => {}
            }
            if arm.is_default {
                default = Some(stmt(
                    self.ast,
                    StmtKind::Block(body.statements.into()),
                    Vec::new(),
                ));
                continue;
            }
            append_cases(self.ast, &mut cases, arm.labels, body.statements);
        }
        let origins = self.ast.stmts[statement.0 as usize].origins.clone();
        region.statements.push_back(stmt(
            self.ast,
            StmtKind::Switch {
                selector: plan.selector,
                cases,
                default,
                guard,
            },
            origins,
        ));
        region.end = plan.end;
        region.depth = plan.depth;
        region.exit = if let Some(target) = plan.join {
            // If another block lies between the switch and its continuation
            // (often an outer guard's default), describe that transfer once.
            let edge = if target == plan.end {
                None
            } else {
                let edge = plan.join_edge.expect("non-adjacent join has a mapped edge");
                let kind = self.ast.stmts[edge.0 as usize].kind.clone();
                Some(stmt(self.ast, kind, Vec::new()))
            };
            Exit::Next { target, edge }
        } else {
            Exit::Return
        };
        self.regions[head] = Some(region);
    }

    fn case_groups(&self, cases: &[Case]) -> Option<BTreeMap<usize, Vec<Case>>> {
        // Keep related labels together and order the bodies by native address.
        let mut groups = BTreeMap::<usize, Vec<Case>>::new();
        let mut labels = Vec::new();
        for case in cases {
            labels.push(case.clone());
            match &self.ast.stmts[case.body.0 as usize].kind {
                StmtKind::Goto { label, .. } => {
                    let target = self.label_blocks[label.0 as usize]?;
                    groups.entry(target).or_default().append(&mut labels);
                }
                StmtKind::Block(items) if items.is_empty() => {}
                _ => return None,
            }
        }
        (!groups.is_empty() && labels.is_empty()).then_some(groups)
    }

    pub(super) fn plan_shared_default(
        &self,
        head: usize,
        statement: StmtId,
        continuation: usize,
        dispatch: Range<usize>,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<SharedDefault>, Cancelled> {
        let StmtKind::Switch {
            selector,
            cases,
            default: Some(unresolved),
            guard: None,
        } = &self.ast.stmts[statement.0 as usize].kind
        else {
            return Ok(None);
        };
        if !matches!(
            self.ast.stmts[unresolved.0 as usize].kind,
            StmtKind::Unresolved { .. }
        ) || !self
            .region(head)
            .is_some_and(|head| head.end == dispatch.start)
            || self.region(continuation).is_none()
        {
            return Ok(None);
        }
        let Some(mut groups) = self.case_groups(cases) else {
            return Ok(None);
        };
        let Some(aliases) = groups.remove(&continuation) else {
            return Ok(None);
        };
        if groups.first_key_value().map(|(&start, _)| start) != Some(dispatch.end)
            || groups
                .last_key_value()
                .is_none_or(|(&start, _)| start >= continuation)
        {
            return Ok(None);
        }

        // Each arm occupies its own forward-only native region. Outgoing
        // edges may leave the switch without running the default. Keep
        // their explicit targets, such as a shared stack epilogue.
        let mut arms = Vec::with_capacity(groups.len());
        let mut groups = groups.into_iter().peekable();
        let mut depth = self.region(head).expect("planned guard").depth.max(
            self.region(dispatch.start)
                .expect("planned dispatcher")
                .depth
                + 1,
        );
        while let Some((start, labels)) = groups.next() {
            let end = groups.peek().map_or(continuation, |(next, _)| *next);
            let arm = start..end;
            if arm.contains(&self.entry)
                || !self.closed_switch_arm(
                    arm.clone(),
                    dispatch.end - 1,
                    continuation,
                    layout,
                    cancel,
                )?
            {
                return Ok(None);
            }
            let mut cursor = start;
            while cursor < end {
                cancel.check()?;
                let Some(region) = self.region(cursor) else {
                    return Ok(None);
                };
                let valid_exit = match region.exit {
                    Exit::Return => true,
                    Exit::Next { target, edge } => edge.is_some() || target == region.end,
                    Exit::Branch {
                        fallthrough,
                        fallthrough_edge,
                        ..
                    } => fallthrough_edge.is_some() || fallthrough == region.end,
                    Exit::Opaque | Exit::Switch { .. } => false,
                };
                if region.end > end || !valid_exit {
                    return Ok(None);
                }
                depth = depth.max(region.depth + 2);
                cursor = region.end;
            }
            arms.push((arm, labels));
        }
        Ok((depth <= MAX_REGION_DEPTH).then_some(SharedDefault {
            arms,
            aliases,
            selector: *selector,
            unresolved: *unresolved,
            continuation,
            depth,
        }))
    }

    fn closed_switch_arm(
        &self,
        arm: Range<usize>,
        dispatch: usize,
        continuation: usize,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let graph = &self.blocks.graph;
        for block in arm.clone() {
            cancel.check()?;
            let row = &graph.blocks()[block];
            if !row.unresolved.is_empty()
                || graph
                    .predecessors(block)
                    .iter()
                    .any(|from| !(arm.contains(from) || block == arm.start && *from == dispatch))
                || row
                    .successors
                    .iter()
                    .any(|to| *to <= block || *to < continuation && !arm.contains(to))
                || row.successors.is_empty()
                    && !matches!(
                        layout.function.instructions[self.blocks.instructions[block].end - 1]
                            .operation,
                        Operation::Return { .. }
                    )
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn install_shared_default(
        &mut self,
        head: usize,
        statement: StmtId,
        plan: SharedDefault,
        condition: ExprId,
        setup: Option<StmtId>,
        layout: &Layout<'_>,
    ) {
        let mut cases = Vec::new();
        let target = layout.va(self.blocks.instructions[plan.continuation].start);
        for (arm, labels) in plan.arms {
            let mut statements = VecDeque::new();
            let mut block = arm.start;
            while block < arm.end {
                let mut region = self.regions[block].take().expect("planned case region");
                region.restore_exit();
                let continues = match region.exit {
                    Exit::Next { target: next, edge } if next == plan.continuation => {
                        if let Some(edge) = edge {
                            let jump = &mut self.ast.stmts[edge.0 as usize];
                            if return_tail::plain_forward_jump(jump, layout, target) {
                                jump.kind = StmtKind::Break { label: None };
                            }
                        }
                        edge.is_none()
                    }
                    Exit::Branch {
                        statement,
                        cond,
                        taken,
                        fallthrough,
                        fallthrough_edge,
                        ..
                    } => {
                        let edge = if taken == plan.continuation {
                            Some((taken_edge(self.ast, statement), true))
                        } else {
                            fallthrough_edge
                                .filter(|_| fallthrough == plan.continuation)
                                .map(|edge| (edge, false))
                        };
                        if let Some((edge, taken)) = edge
                            && common_exit::conditional_edge(
                                self.ast,
                                layout,
                                &self.ast.stmts[edge.0 as usize],
                                (cond, taken),
                                target,
                            )
                        {
                            self.ast.stmts[edge.0 as usize].kind = StmtKind::Break { label: None };
                        }
                        fallthrough == plan.continuation && fallthrough_edge.is_none()
                    }
                    _ => false,
                };
                statements.append(&mut region.statements);
                if continues {
                    statements.push_back(stmt(
                        self.ast,
                        StmtKind::Break { label: None },
                        Vec::new(),
                    ));
                }
                block = region.end;
            }
            append_cases(self.ast, &mut cases, labels, statements);
        }
        let origins = self.ast.stmts[statement.0 as usize].origins.clone();
        let alias = stmt(self.ast, StmtKind::Break { label: None }, origins.clone());
        append_cases(self.ast, &mut cases, plan.aliases, VecDeque::from([alias]));
        let default = stmt(self.ast, StmtKind::Break { label: None }, Vec::new());
        let switch = stmt(
            self.ast,
            StmtKind::Switch {
                selector: plan.selector,
                cases,
                default: Some(default),
                guard: Some(SwitchGuard {
                    condition,
                    setup,
                    unresolved: plan.unresolved,
                }),
            },
            origins,
        );
        let region = self.regions[head].as_mut().expect("planned guard");
        region.statements.push_back(switch);
        region.end = plan.continuation;
        region.depth = plan.depth;
        region.exit = Exit::Next {
            target: plan.continuation,
            edge: None,
        };
    }
}

fn append_cases(
    ast: &mut FunctionAst,
    cases: &mut Vec<Case>,
    labels: Vec<Case>,
    statements: VecDeque<StmtId>,
) {
    let mut labels = labels.into_iter().peekable();
    let mut statements = Vec::from(statements);
    while let Some(mut case) = labels.next() {
        let body = if labels.peek().is_none() {
            std::mem::take(&mut statements)
        } else {
            Vec::new()
        };
        case.body = stmt(ast, StmtKind::Block(body), Vec::new());
        cases.push(case);
    }
}
