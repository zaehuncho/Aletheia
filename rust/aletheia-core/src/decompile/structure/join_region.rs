//! Structure shared forward exits and backward entries in closed statement regions.

use super::{
    always, cfg,
    common_exit::conditional_transfer,
    invert,
    loops::{enclosing_label, join_label, loop_label},
    return_tail::plain_jump,
    stmt,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::{
    Limits, Reference, checked_node_count, expression_refs, statement_refs,
};
use crate::decompile::ast::{ExprId, FallbackReason, FunctionAst, LabelId, StmtId, StmtKind};
use crate::ir::flow::Layout;
use std::{cmp::Ordering, ops::Range};

const MAX_REGIONS: usize = 8;

pub(super) mod table_cases;
pub(super) mod terminal_arms;
pub(super) mod terminal_tail;

#[derive(Clone, Copy, Default)]
struct Scope {
    break_owner: Option<StmtId>,
    loop_owner: Option<StmtId>,
}

struct Visit {
    id: StmtId,
    scope: Scope,
    branch_arm: Option<(ExprId, bool)>,
    depth: usize,
}

struct Goto {
    id: StmtId,
    target: LabelId,
    scope: Scope,
    depth: usize,
}

#[derive(Clone, Copy)]
struct BoundTransfer {
    source: StmtId,
    owner: StmtId,
}

struct ClosedRegion {
    start: usize,
    entry: Option<LabelSite>,
    preserved_transfers: Vec<BoundTransfer>,
}

struct Facts {
    max_depth: usize,
    positions: Vec<usize>,
    label_sites: Vec<Option<StmtId>>,
    blocks: Vec<(StmtId, usize, usize)>,
    gotos: Vec<Goto>,
    sources: Vec<Vec<usize>>,
    bound: Vec<BoundTransfer>,
}

impl Facts {
    fn collect(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        direction: Option<Ordering>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Self>, cfg::Error> {
        let mut facts = Self {
            max_depth: 0,
            positions: vec![0; ast.stmts.len()],
            label_sites: vec![None; ast.labels.len()],
            blocks: Vec::new(),
            gotos: Vec::new(),
            sources: vec![Vec::new(); ast.labels.len()],
            bound: Vec::new(),
        };
        let mut next = 1;
        let mut open_blocks: Vec<(usize, usize)> = Vec::new();
        let mut pending = vec![Visit {
            id: ast.body,
            scope: Scope::default(),
            branch_arm: None,
            depth: 1,
        }];
        while let Some(Visit {
            id,
            scope,
            branch_arm,
            depth,
        }) = pending.pop()
        {
            budget.take(1)?;
            let position = &mut facts.positions[id.0 as usize];
            if *position != 0 || depth + 2 > Limits::default().max_statement_depth {
                return Ok(None);
            }
            while let Some(&(parent_depth, index)) = open_blocks.last()
                && parent_depth >= depth
            {
                facts.blocks[index].1 = next;
                open_blocks.pop();
            }
            *position = next;
            next += 1;
            facts.max_depth = facts.max_depth.max(depth);
            let statement = &ast.stmts[id.0 as usize];
            let kind = &statement.kind;
            match *kind {
                StmtKind::Block(_) => {
                    open_blocks.push((depth, facts.blocks.len()));
                    facts.blocks.push((id, 0, depth));
                }
                StmtKind::Label(label) => {
                    if facts.label_sites[label.0 as usize].replace(id).is_some() {
                        return Ok(None);
                    }
                }
                StmtKind::Goto { label, reason } => {
                    if !(direction != Some(Ordering::Less)
                        && reason == FallbackReason::MultiEntryLoop)
                        && let Some(va) = ast.labels[label.0 as usize].va
                        && let [origin] = statement.origins.as_slice()
                        && direction.is_none_or(|direction| origin.va.cmp(&va) == direction)
                        && (plain_jump(statement, layout, va)
                            || branch_arm.is_some_and(|arm| {
                                conditional_transfer(ast, layout, statement, arm, va)
                            }))
                    {
                        facts.sources[label.0 as usize].push(facts.gotos.len());
                    }
                    facts.gotos.push(Goto {
                        id,
                        target: label,
                        scope,
                        depth,
                    });
                }
                StmtKind::Break { label: None } | StmtKind::Continue { label: None } => {
                    let owner = if matches!(kind, StmtKind::Break { .. }) {
                        scope.break_owner
                    } else {
                        scope.loop_owner
                    };
                    let Some(owner) = owner else { return Ok(None) };
                    facts.bound.push(BoundTransfer { source: id, owner });
                }
                // Explicit function exits are leaves. Unknown transfers and
                // exception regions still prevent proving entry ownership.
                StmtKind::Try { .. } | StmtKind::Unresolved { .. } | StmtKind::Asm { .. } => {
                    return Ok(None);
                }
                _ => {}
            }
            let first_child = pending.len();
            statement_refs(kind, |reference| {
                if let Reference::Statement(child) = reference {
                    let scope = match kind {
                        StmtKind::While { body, .. }
                        | StmtKind::DoWhile { body, .. }
                        | StmtKind::For { body, .. }
                        | StmtKind::Loop { body }
                            if *body == child =>
                        {
                            Scope {
                                break_owner: Some(id),
                                loop_owner: Some(id),
                            }
                        }
                        StmtKind::Switch { guard, .. }
                            if guard.as_ref().and_then(|guard| guard.setup) != Some(child) =>
                        {
                            Scope {
                                break_owner: Some(id),
                                ..scope
                            }
                        }
                        _ => scope,
                    };
                    let branch_arm = match kind {
                        StmtKind::If { then, cond, .. } if *then == child => Some((*cond, true)),
                        StmtKind::If {
                            otherwise: Some(otherwise),
                            cond,
                            ..
                        } if *otherwise == child => Some((*cond, false)),
                        _ => None,
                    };
                    pending.push(Visit {
                        id: child,
                        scope,
                        branch_arm,
                        depth: depth + 1,
                    });
                }
                Ok(())
            })?;
            pending[first_child..].reverse();
        }
        for (_, index) in open_blocks {
            facts.blocks[index].1 = next;
        }
        budget.take(facts.gotos.len())?;
        if facts
            .gotos
            .iter()
            .any(|jump| facts.label_sites[jump.target.0 as usize].is_none())
        {
            return Ok(None);
        }
        Ok(Some(facts))
    }

    fn at(&self, id: StmtId) -> usize {
        self.positions[id.0 as usize]
    }

    fn best(
        &self,
        ast: &FunctionAst,
        keep_later_entries: bool,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Plan>, cfg::Error> {
        let mut best: Option<Plan> = None;
        let mut best_count = 1;
        for &(block, end, _) in &self.blocks {
            let StmtKind::Block(children) = &ast.stmts[block.0 as usize].kind else {
                unreachable!("collected block");
            };
            for cut in 1..children.len() {
                budget.take(1)?;
                let Some(join) = leading_label(ast, children[cut], budget)? else {
                    continue;
                };
                let confirmed = &self.sources[join.label.0 as usize];
                if confirmed.len() <= best_count {
                    continue;
                }
                let hi = self.at(children[cut]);
                let from_first = self.at(children[0]);
                let chosen: Vec<_> = confirmed
                    .iter()
                    .map(|&idx| &self.gotos[idx])
                    .filter(|jump| (from_first..hi).contains(&self.at(jump.id)))
                    .collect();
                budget.take(confirmed.len())?;
                let Some(va) = ast.labels[join.label.0 as usize].va else {
                    continue;
                };
                let mut previous_start = None;
                for jump in chosen.iter().take(chosen.len().saturating_sub(best_count)) {
                    let start = self.child(&children[..cut], self.at(jump.id));
                    if previous_start.replace(start) == Some(start) {
                        continue;
                    }
                    let Some(closed) = self.closed_start(
                        ast,
                        &children[..cut],
                        start,
                        hi,
                        keep_later_entries.then_some(hi..end),
                        budget,
                    )?
                    else {
                        continue;
                    };
                    let range = self.at(children[closed.start])..hi;
                    let sites: Vec<_> = chosen
                        .iter()
                        .filter(|jump| range.contains(&self.at(jump.id)))
                        .map(|jump| {
                            (
                                jump.id,
                                jump.scope
                                    .break_owner
                                    .is_some_and(|owner| range.contains(&self.at(owner))),
                            )
                        })
                        .collect();
                    if sites.len() > best_count {
                        best_count = sites.len();
                        best = Some(Plan {
                            block,
                            siblings: closed.start..cut,
                            entry: closed.entry,
                            preserved_transfers: closed.preserved_transfers,
                            sites,
                            va,
                            action: JoinAction::Exit,
                        });
                    }
                    break;
                }
            }
        }
        Ok(best)
    }

    fn nested_exit(
        &self,
        ast: &FunctionAst,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Plan>, cfg::Error> {
        let mut best = None;
        let mut best_span = usize::MAX;
        for &index in self.sources.iter().flatten() {
            budget.take(1)?;
            let jump = &self.gotos[index];
            if matches!(
                ast.stmts[jump.id.0 as usize].kind,
                StmtKind::Goto {
                    reason: FallbackReason::MultiEntryLoop,
                    ..
                }
            ) {
                continue;
            }
            let entry = self.label_sites[jump.target.0 as usize].expect("known label");
            let from = self.at(jump.id);
            let to = self.at(entry);
            if from >= to {
                continue;
            }
            for &(block, end, _) in self.blocks.iter().rev() {
                budget.take(1)?;
                if from <= self.at(block) || to >= end {
                    continue;
                }
                let StmtKind::Block(children) = &ast.stmts[block.0 as usize].kind else {
                    unreachable!("collected block");
                };
                let start = self.child(children, from);
                let cut = self.child(children, to);
                let hi = self.at(children[cut]);
                if start >= cut
                    || hi - self.at(children[start]) >= best_span
                    || !leading_label(ast, children[cut], budget)?
                        .is_some_and(|site| site.node == entry)
                {
                    continue;
                }
                // A terminal transfer in a single statement list belongs to
                // its local reducer. A nested exit can skip the rest of an arm
                // as well as the following siblings.
                let (tail, _) = trailing_statement(ast, children[start], budget)?;
                if tail == jump.id
                    || matches!(ast.stmts[tail.0 as usize].kind,
                        StmtKind::If { then, otherwise, .. }
                            if then == jump.id || otherwise == Some(jump.id))
                {
                    continue;
                }
                let Some(closed) =
                    self.closed_start(ast, &children[..cut], start, hi, None, budget)?
                else {
                    continue;
                };
                let range = self.at(children[closed.start])..hi;
                if range.len() >= best_span {
                    continue;
                }
                let named = jump
                    .scope
                    .break_owner
                    .is_some_and(|owner| range.contains(&self.at(owner)));
                let va = ast.labels[jump.target.0 as usize]
                    .va
                    .expect("verified native target");
                best_span = range.len();
                best = Some(Plan {
                    block,
                    siblings: closed.start..cut,
                    entry: closed.entry,
                    preserved_transfers: closed.preserved_transfers,
                    sites: vec![(jump.id, named)],
                    va,
                    action: JoinAction::Exit,
                });
            }
        }
        Ok(best)
    }

    fn child(&self, children: &[StmtId], position: usize) -> usize {
        children.partition_point(|&child| self.at(child) <= position) - 1
    }

    fn closed_start(
        &self,
        ast: &FunctionAst,
        prefix: &[StmtId],
        mut start: usize,
        hi: usize,
        sibling_entries: Option<Range<usize>>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<ClosedRegion>, cfg::Error> {
        loop {
            let range = self.at(prefix[start])..hi;
            let entry = leading_label(ast, prefix[start], budget)?;
            let mut external_entry = false;
            let mut earliest = range.start;
            for jump in &self.gotos {
                budget.take(1)?;
                let target = self.label_sites[jump.target.0 as usize].expect("known label");
                let from = self.at(jump.id);
                if range.contains(&self.at(target)) && !range.contains(&from) {
                    if entry.is_some_and(|entry| entry.label == jump.target) {
                        external_entry = true;
                    } else if sibling_entries
                        .as_ref()
                        .is_some_and(|entries| entries.contains(&from))
                        && leading_label(ast, prefix[self.child(prefix, self.at(target))], budget)?
                            .is_some_and(|site| site.node == target)
                    {
                        // The Evidence wrapper has no entry effects. The jump
                        // still lands at the start of its original sibling.
                    } else if (self.at(prefix[0])..range.start).contains(&from) {
                        earliest = earliest.min(from);
                    } else {
                        return Ok(None);
                    }
                }
            }
            if earliest < range.start {
                start = self.child(prefix, earliest);
                continue;
            }
            let mut preserved_transfers = Vec::new();
            for &transfer in &self.bound {
                budget.take(1)?;
                if range.contains(&self.at(transfer.source))
                    && !range.contains(&self.at(transfer.owner))
                {
                    // The wrapper would catch this transfer. An explicit
                    // owner retains the original loop's exit or resume point.
                    if !matches!(
                        ast.stmts[transfer.owner.0 as usize].kind,
                        StmtKind::While { .. } | StmtKind::DoWhile { .. }
                    ) {
                        return Ok(None);
                    }
                    preserved_transfers.push(transfer);
                }
            }
            return Ok(Some(ClosedRegion {
                start,
                entry: entry.filter(|_| external_entry),
                preserved_transfers,
            }));
        }
    }
}

#[derive(Clone, Copy)]
struct LabelSite {
    node: StmtId,
    label: LabelId,
    parent: Option<StmtId>,
}

fn leading_label(
    ast: &FunctionAst,
    mut id: StmtId,
    budget: &mut cfg::Budget<'_>,
) -> Result<Option<LabelSite>, cfg::Error> {
    let mut parent = None;
    loop {
        budget.take(1)?;
        match &ast.stmts[id.0 as usize].kind {
            StmtKind::Block(children) if !children.is_empty() => {
                parent = Some(id);
                id = children[0];
            }
            StmtKind::Label(label) => {
                return Ok(Some(LabelSite {
                    node: id,
                    label: *label,
                    parent,
                }));
            }
            _ => return Ok(None),
        }
    }
}

enum JoinAction {
    Exit,
    Repeat {
        fallthrough: bool,
    },
    TailRepeat {
        statement: StmtId,
        condition: Option<ExprId>,
    },
}

struct Plan {
    block: StmtId,
    siblings: Range<usize>,
    entry: Option<LabelSite>,
    preserved_transfers: Vec<BoundTransfer>,
    sites: Vec<(StmtId, bool)>,
    va: u64,
    action: JoinAction,
}

impl Plan {
    fn install(self, ast: &mut FunctionAst, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        let StmtKind::Block(children) = &mut ast.stmts[self.block.0 as usize].kind else {
            unreachable!("plan owns a block");
        };
        let start = self.siblings.start;
        let mut prefix: Vec<_> = children.drain(self.siblings).collect();
        if let Some(entry) = self.entry {
            if let Some(parent) = entry.parent {
                let StmtKind::Block(children) = &mut ast.stmts[parent.0 as usize].kind else {
                    unreachable!("entry is the first statement of a block");
                };
                assert_eq!(children.remove(0), entry.node);
            } else {
                assert_eq!(prefix.remove(0), entry.node);
            }
        }
        if matches!(self.action, JoinAction::Repeat { fallthrough: true }) {
            // A path that reached the original next sibling leaves this loop.
            prefix.push(stmt(ast, StmtKind::Break { label: None }, Vec::new()));
        }
        let body = stmt(ast, StmtKind::Block(prefix), Vec::new());
        let mut origins = Vec::new();
        let kind = match self.action {
            JoinAction::Exit => {
                let truth = always(ast);
                StmtKind::DoWhile {
                    label: None,
                    body,
                    condition_effects: None,
                    cond: invert(ast, truth, &[]),
                }
            }
            JoinAction::Repeat { .. } => StmtKind::While {
                label: None,
                cond: always(ast),
                body,
            },
            JoinAction::TailRepeat {
                statement,
                condition,
            } => {
                let last = &mut ast.stmts[statement.0 as usize];
                origins = last.origins.clone();
                last.kind = StmtKind::Block(Vec::new());
                for &(site, _) in &self.sites {
                    for &origin in &ast.stmts[site.0 as usize].origins {
                        if !origins.contains(&origin) {
                            origins.push(origin);
                        }
                    }
                }
                if let Some(cond) = condition {
                    StmtKind::DoWhile {
                        label: None,
                        body,
                        condition_effects: None,
                        cond,
                    }
                } else {
                    StmtKind::While {
                        label: None,
                        cond: always(ast),
                        body,
                    }
                }
            }
        };
        let wrapper = stmt(ast, kind, origins);
        for (site, named) in self.sites {
            cancel.check()?;
            ast.stmts[site.0 as usize].kind = match self.action {
                JoinAction::Exit => {
                    let label = named.then(|| join_label(ast, wrapper, self.va));
                    StmtKind::Break { label }
                }
                JoinAction::Repeat { .. } => {
                    let label = named.then(|| loop_label(ast, wrapper, self.va));
                    StmtKind::Continue { label }
                }
                JoinAction::TailRepeat { .. } => continue,
            };
        }
        rebind_transfers(ast, self.preserved_transfers, cancel)?;
        let StmtKind::Block(children) = &mut ast.stmts[self.block.0 as usize].kind else {
            unreachable!("plan owns a block");
        };
        children.splice(
            start..start,
            self.entry
                .map(|entry| entry.node)
                .into_iter()
                .chain([wrapper]),
        );
        Ok(())
    }
}

fn rebind_transfers(
    ast: &mut FunctionAst,
    transfers: Vec<BoundTransfer>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    for transfer in transfers {
        cancel.check()?;
        let owner_label = enclosing_label(ast, transfer.owner);
        let (StmtKind::Break { label } | StmtKind::Continue { label }) =
            &mut ast.stmts[transfer.source.0 as usize].kind
        else {
            unreachable!("collected an unlabeled loop transfer");
        };
        *label = Some(owner_label);
    }
    Ok(())
}

pub(super) enum ExitSearch {
    Shared,
    Nested,
    Evidence,
}

pub(super) fn apply(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    search: ExitSearch,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut changed = false;
    let mut budget = cfg::Budget::new(cancel);
    for _ in 0..MAX_REGIONS {
        if checked_node_count(ast, cancel)?.saturating_add(4) > Limits::default().max_nodes {
            break;
        }
        // In the finished Evidence tree a native backward jump can precede
        // its label after block reordering. Choose exits by that tree order.
        let direction = (!matches!(search, ExitSearch::Evidence)).then_some(Ordering::Less);
        let plan = Facts::collect(ast, layout, direction, &mut budget).and_then(|facts| {
            facts.map_or(Ok(None), |facts| match search {
                ExitSearch::Shared => facts.best(ast, false, &mut budget),
                ExitSearch::Nested => facts.nested_exit(ast, &mut budget),
                ExitSearch::Evidence => facts.best(ast, true, &mut budget),
            })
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

struct ConditionalArm {
    block: StmtId,
    siblings: Range<usize>,
    branch: StmtId,
    jump: StmtId,
    condition: ExprId,
    following: Option<FollowingArm>,
}

struct FollowingArm {
    join: usize,
    skip: StmtId,
}

impl Facts {
    fn conditional_arm(
        &self,
        ast: &FunctionAst,
        layout: &Layout<'_>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<ConditionalArm>, cfg::Error> {
        for &(block, end, _) in &self.blocks {
            let StmtKind::Block(children) = &ast.stmts[block.0 as usize].kind else {
                unreachable!("collected block");
            };
            for (index, &child) in children.iter().enumerate() {
                let (branch, wrappers) = trailing_statement(ast, child, budget)?;
                if self.max_depth + wrappers + 2 > Limits::default().max_statement_depth {
                    continue;
                }
                let StmtKind::If {
                    cond,
                    then,
                    otherwise: None,
                } = ast.stmts[branch.0 as usize].kind
                else {
                    continue;
                };
                let StmtKind::Goto { label, reason } = ast.stmts[then.0 as usize].kind else {
                    continue;
                };
                let sources = &self.sources[label.0 as usize];
                budget.take(sources.len())?;
                if !sources.iter().any(|&i| self.gotos[i].id == then) {
                    continue;
                }
                let target = self.label_sites[label.0 as usize].expect("known label");
                if self.at(target) <= self.at(branch) {
                    continue;
                }
                let cut = self.child(children, self.at(target));
                if index + 1 >= cut
                    || !leading_label(ast, children[cut], budget)?
                        .is_some_and(|site| site.node == target)
                {
                    continue;
                }
                let interval = self.at(children[index + 1])..self.at(children[cut]);
                let (tail, _) = trailing_statement(ast, children[cut - 1], budget)?;
                let following = match ast.stmts[tail.0 as usize].kind {
                    StmtKind::Eval(_) | StmtKind::Assign { .. } => None,
                    // Adding an if introduces no new break or continue owner.
                    // Paths that reach the end still fall through to the old target.
                    StmtKind::If { .. }
                    | StmtKind::Return(_)
                    | StmtKind::Break { .. }
                    | StmtKind::Continue { .. }
                    | StmtKind::TailTransfer { .. }
                    | StmtKind::ProcedureJump { .. }
                    | StmtKind::CallbackTailTransfer { .. }
                    | StmtKind::ImportTailTransfer { .. }
                        if reason != FallbackReason::MultiEntryLoop =>
                    {
                        None
                    }
                    StmtKind::Goto { label, .. } => {
                        let skip = &ast.stmts[tail.0 as usize];
                        let Some(va) = ast.labels[label.0 as usize].va else {
                            continue;
                        };
                        let site = self.label_sites[label.0 as usize].expect("known label");
                        if !(self.at(children[cut])..end).contains(&self.at(site))
                            || skip.origins.first().is_none_or(|origin| origin.va >= va)
                            || !plain_jump(skip, layout, va)
                        {
                            continue;
                        }
                        let join = self.child(children, self.at(site));
                        if join <= cut
                            || !leading_label(ast, children[join], budget)?
                                .is_some_and(|entry| entry.node == site)
                            || !self.closed_arm(
                                self.at(children[cut])..self.at(children[join]),
                                Some(then),
                                budget,
                            )?
                        {
                            continue;
                        }
                        Some(FollowingArm { join, skip: tail })
                    }
                    _ => continue,
                };
                if self.closed_arm(interval, None, budget)?
                    && (following.is_some() || fits_inverted_condition(ast, cond, budget)?)
                {
                    return Ok(Some(ConditionalArm {
                        block,
                        siblings: index + 1..cut,
                        branch,
                        jump: then,
                        condition: cond,
                        following,
                    }));
                }
            }
        }
        Ok(None)
    }

    fn closed_arm(
        &self,
        interval: Range<usize>,
        entry: Option<StmtId>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<bool, cfg::Error> {
        // Check the arms independently, including transfers between them.
        for jump in &self.gotos {
            budget.take(1)?;
            let target = self.label_sites[jump.target.0 as usize].expect("known label");
            if interval.contains(&self.at(target))
                && !interval.contains(&self.at(jump.id))
                && Some(jump.id) != entry
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn trailing_statement(
    ast: &FunctionAst,
    mut id: StmtId,
    budget: &mut cfg::Budget<'_>,
) -> Result<(StmtId, usize), cfg::Error> {
    let mut wrappers = 0;
    loop {
        budget.take(1)?;
        let StmtKind::Block(children) = &ast.stmts[id.0 as usize].kind else {
            break;
        };
        let Some(&last) = children.last() else { break };
        id = last;
        wrappers += 1;
    }
    Ok((id, wrappers))
}

fn ends_in_transfer(
    ast: &FunctionAst,
    child: StmtId,
    budget: &mut cfg::Budget<'_>,
) -> Result<bool, cfg::Error> {
    // Every path through a final two-arm conditional must transfer.
    // Loops and switches have their own scope and continuation rules.
    let mut pending = Vec::new();
    let mut current = child;
    loop {
        let (last, _) = trailing_statement(ast, current, budget)?;
        let kind = &ast.stmts[last.0 as usize].kind;
        if let StmtKind::If {
            then,
            otherwise: Some(otherwise),
            ..
        } = *kind
        {
            pending.push(otherwise);
            current = then;
        } else if !is_terminal_transfer(kind) {
            return Ok(false);
        } else if let Some(next) = pending.pop() {
            current = next;
        } else {
            return Ok(true);
        }
    }
}

fn is_terminal_transfer(kind: &StmtKind) -> bool {
    matches!(
        kind,
        StmtKind::Goto { .. }
            | StmtKind::Break { .. }
            | StmtKind::Continue { .. }
            | StmtKind::Return(_)
            | StmtKind::TailTransfer { .. }
            | StmtKind::ProcedureJump { .. }
            | StmtKind::CallbackTailTransfer { .. }
            | StmtKind::ImportTailTransfer { .. }
    )
}

fn terminal_end(
    ast: &FunctionAst,
    siblings: &[StmtId],
    start: usize,
    budget: &mut cfg::Budget<'_>,
) -> Result<Option<usize>, cfg::Error> {
    for (index, &item) in siblings.iter().enumerate().skip(start) {
        if index != start && leading_label(ast, item, budget)?.is_some() {
            break;
        }
        if ends_in_transfer(ast, item, budget)? {
            return Ok(Some(index + 1));
        }
    }
    Ok(None)
}

struct TerminalBody {
    block: StmtId,
    siblings: Range<usize>,
    source: StmtId,
    named: Vec<BoundTransfer>,
}

impl TerminalBody {
    fn install(self, ast: &mut FunctionAst, cancel: Cancellation<'_>) -> Result<(), Cancelled> {
        let StmtKind::Block(children) = &mut ast.stmts[self.block.0 as usize].kind else {
            unreachable!("plan owns a block");
        };
        let body = children.drain(self.siblings).collect();
        ast.stmts[self.source.0 as usize].kind = StmtKind::Block(body);
        rebind_transfers(ast, self.named, cancel)
    }
}

fn fits_inverted_condition(
    ast: &FunctionAst,
    condition: ExprId,
    budget: &mut cfg::Budget<'_>,
) -> Result<bool, cfg::Error> {
    let mut todo = vec![(condition, 2)];
    while let Some((id, depth)) = todo.pop() {
        budget.take(1)?;
        if depth > Limits::default().max_expression_depth {
            return Ok(false);
        }
        expression_refs(&ast.exprs[id.0 as usize].kind, |reference| {
            if let Reference::Expression(child) = reference {
                todo.push((child, depth + 1));
            }
            Ok(())
        })?;
    }
    Ok(true)
}

impl ConditionalArm {
    fn install(self, ast: &mut FunctionAst) {
        let StmtKind::Block(children) = &mut ast.stmts[self.block.0 as usize].kind else {
            unreachable!("plan owns a block");
        };
        let following = self.following.map(|arm| {
            let items = children.drain(self.siblings.end..arm.join).collect();
            (items, arm.skip)
        });
        let body = children.drain(self.siblings).collect();
        let mut origins = ast.stmts[self.branch.0 as usize].origins.clone();
        for origin in &ast.stmts[self.jump.0 as usize].origins {
            if !origins.contains(origin) {
                origins.push(*origin);
            }
        }
        let body = stmt(ast, StmtKind::Block(body), Vec::new());
        let (cond, then, otherwise) = if let Some((items, skip)) = following {
            // Falling out of the false arm now reaches the original join.
            // Keep the jump's origin at that exact point in the arm.
            ast.stmts[skip.0 as usize].kind = StmtKind::Block(Vec::new());
            let then = stmt(ast, StmtKind::Block(items), Vec::new());
            (self.condition, then, Some(body))
        } else {
            (invert(ast, self.condition, &origins), body, None)
        };
        let branch = &mut ast.stmts[self.branch.0 as usize];
        branch.kind = StmtKind::If {
            cond,
            then,
            otherwise,
        };
        branch.origins = origins;
    }
}

pub(super) fn enclose_conditional_arms(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut changed = false;
    let mut budget = cfg::Budget::new(cancel);
    for _ in 0..MAX_REGIONS {
        if checked_node_count(ast, cancel)?.saturating_add(2) > Limits::default().max_nodes {
            break;
        }
        let plan =
            Facts::collect(ast, layout, Some(Ordering::Less), &mut budget).and_then(|facts| {
                facts.map_or(Ok(None), |facts| {
                    facts.conditional_arm(ast, layout, &mut budget)
                })
            });
        match plan {
            Ok(Some(plan)) => {
                plan.install(ast);
                changed = true;
            }
            Err(cfg::Error::Cancelled(error)) => return Err(error),
            _ => break,
        }
    }
    Ok(changed)
}

impl Facts {
    fn backward_loop(
        &self,
        ast: &FunctionAst,
        layout: &Layout<'_>,
        components: Option<&[usize]>,
        budget: &mut cfg::Budget<'_>,
    ) -> Result<Option<Plan>, cfg::Error> {
        let mut best: Option<(Plan, usize)> = None;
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
                if confirmed.is_empty() {
                    continue;
                }
                let Some(va) = ast.labels[header.label.0 as usize].va else {
                    continue;
                };
                let cycle = if let Some(ids) = components {
                    let Some(header) = layout.index(va) else {
                        continue;
                    };
                    Some((ids, ids[header]))
                } else {
                    None
                };
                let entry = self.at(child);
                budget.take(confirmed.len())?;
                let sources: Vec<_> = confirmed
                    .iter()
                    .map(|&index| &self.gotos[index])
                    .filter(|jump| {
                        (entry..end).contains(&self.at(jump.id))
                            && cycle.is_none_or(|(ids, header)| {
                                // A shared epilogue can have backward jumps but no cycle.
                                let origin = ast.stmts[jump.id.0 as usize].origins[0].va;
                                layout.index(origin).is_some_and(|at| ids[at] == header)
                            })
                    })
                    .collect();
                // Prefer the innermost interval when two candidates remove
                // the same number of back edges.
                if sources.len() < if components.is_some() { 2 } else { 1 } {
                    continue;
                }
                let last = self.at(sources.last().expect("proved sources").id);
                let stop = self.child(children, last) + 1;
                let follow = children.get(stop).map_or(end, |&next| self.at(next));
                let size = follow - entry;
                if best.as_ref().is_some_and(|(prior, span)| {
                    sources.len() < prior.sites.len()
                        || (sources.len() == prior.sites.len() && size >= *span)
                }) {
                    continue;
                }
                let Some(closed) = self.closed_start(
                    ast,
                    &children[start..stop],
                    0,
                    follow,
                    components.is_some().then_some(self.at(children[0])..end),
                    budget,
                )?
                else {
                    continue;
                };
                let (tail, _) = trailing_statement(ast, children[stop - 1], budget)?;
                let fallthrough = !is_terminal_transfer(&ast.stmts[tail.0 as usize].kind);
                let action = if let [jump] = sources.as_slice() {
                    let condition = match ast.stmts[tail.0 as usize].kind {
                        StmtKind::Goto { .. } if tail == jump.id => None,
                        StmtKind::If {
                            cond,
                            then,
                            otherwise: None,
                        } if then == jump.id => Some(cond),
                        _ => continue,
                    };
                    JoinAction::TailRepeat {
                        statement: tail,
                        condition,
                    }
                } else {
                    JoinAction::Repeat { fallthrough }
                };
                let sites = sources
                    .into_iter()
                    .map(|jump| {
                        let named = jump
                            .scope
                            .loop_owner
                            .is_some_and(|owner| (entry..follow).contains(&self.at(owner)));
                        (jump.id, named)
                    })
                    .collect();
                best = Some((
                    Plan {
                        block,
                        siblings: start..stop,
                        entry: closed.entry,
                        preserved_transfers: closed.preserved_transfers,
                        sites,
                        va,
                        action,
                    },
                    size,
                ));
            }
        }
        Ok(best.map(|(plan, _)| plan))
    }
}

pub(super) fn enclose_backward_loops(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    search: BackEdgeSearch,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let evidence = matches!(search, BackEdgeSearch::Evidence);
    let limit = if evidence { MAX_REGIONS } else { 32 };
    let direction = (!evidence).then_some(Ordering::Greater);
    let mut changed = false;
    let mut budget = cfg::Budget::new(cancel);
    let components = if evidence {
        match cfg::instruction_components(layout, &mut budget) {
            Ok(ids) => Some(ids),
            Err(cfg::Error::Cancelled(error)) => return Err(error),
            Err(_) => return Ok(false),
        }
    } else {
        None
    };
    for _ in 0..limit {
        if checked_node_count(ast, cancel)?.saturating_add(4) > Limits::default().max_nodes {
            break;
        }
        let plan = Facts::collect(ast, layout, direction, &mut budget).and_then(|facts| {
            facts.map_or(Ok(None), |facts| {
                facts.backward_loop(ast, layout, components.as_deref(), &mut budget)
            })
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

pub(super) enum BackEdgeSearch {
    Native,
    Evidence,
}

#[cfg(test)]
mod tests;
