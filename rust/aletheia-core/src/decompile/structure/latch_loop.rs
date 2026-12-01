//! Enclose a single-entry loop whose final block jumps directly to its header.

use super::{
    Reducer, always, cfg,
    common_exit::conditional_edge,
    elide, invert, loop_progress,
    loops::{join_label, loop_label},
    return_tail::{plain_forward_jump, plain_jump},
    stmt,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::{Limits, Reference, statement_refs};
use crate::decompile::ast::{ExprId, FunctionAst, LabelId, StmtId, StmtKind};
use crate::ir::flow::Layout;
use std::ops::Range;

pub(super) struct Candidate {
    roots: Range<usize>,
    latch: usize,
    header_va: u64,
    latch_va: u64,
    follow_va: u64,
}

impl Reducer<'_> {
    pub(super) fn latch_loops(
        &self,
        layout: &Layout<'_>,
        moved: Option<&Range<usize>>,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<Candidate>, Cancelled> {
        let mut root = vec![None; self.regions.len()];
        let mut next = 0;
        for (block, part) in self.regions.iter().enumerate() {
            cancel.check()?;
            if part.is_some() {
                root[block] = Some(next);
                next += 1;
            }
        }
        let mut candidates = Vec::new();
        // loop_ends already checks dominance, resolved exits, and all
        // native entries into the body after the header.
        for (head, &end) in self.loop_ends.iter().enumerate() {
            cancel.check()?;
            let Some(end) = end.filter(|&end| end > head + 1 && end < root.len()) else {
                continue;
            };
            if (head + 1..end).contains(&self.entry)
                || moved.is_some_and(|span| head < span.end && span.start < end)
            {
                continue;
            }
            let latch = end - 1;
            let (Some(first), Some(last), Some(follow)) = (root[head], root[latch], root[end])
            else {
                continue;
            };
            if !self.direct_join(layout, latch, head) {
                continue;
            }
            let address = |block: usize| layout.va(self.blocks.instructions[block].start);
            candidates.push(Candidate {
                roots: first..follow,
                latch: last,
                header_va: address(head),
                latch_va: address(latch),
                follow_va: address(end),
            });
        }
        Ok(candidates)
    }
}

#[derive(Clone, Copy, Default)]
struct Scope {
    loop_inside: bool,
    switch_inside: bool,
}

struct Transfer {
    root: usize,
    id: StmtId,
    label: LabelId,
    scope: Scope,
    edge: Option<(ExprId, bool)>,
}

struct Facts {
    owners: Vec<Option<usize>>,
    leading: Vec<bool>,
    depths: Vec<usize>,
    transfers: Vec<Transfer>,
    unresolved: bool,
}

impl Facts {
    fn inspect(
        ast: &FunctionAst,
        roots: &[StmtId],
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let mut out = Self {
            owners: vec![None; ast.labels.len()],
            leading: vec![false; ast.labels.len()],
            depths: vec![0; roots.len()],
            transfers: Vec::new(),
            unresolved: false,
        };
        let mut seen = vec![false; ast.stmts.len()];
        let mut pending = Vec::new();
        for (root, &id) in roots.iter().enumerate() {
            for &label in entry_labels(ast, id) {
                cancel.check()?;
                let StmtKind::Label(label) = ast.stmts[label.0 as usize].kind else {
                    unreachable!("leading label");
                };
                out.leading[label.0 as usize] = true;
            }
            pending.push((id, 2, Scope::default(), None));
            while let Some((id, depth, mut scope, edge)) = pending.pop() {
                cancel.check()?;
                if std::mem::replace(&mut seen[id.0 as usize], true) {
                    return Ok(None);
                }
                out.depths[root] = out.depths[root].max(depth);
                let kind = &ast.stmts[id.0 as usize].kind;
                match kind {
                    StmtKind::Label(label) => {
                        if out.owners[label.0 as usize].replace(root).is_some() {
                            return Ok(None);
                        }
                    }
                    StmtKind::Goto { label, .. } => {
                        out.transfers.push(Transfer {
                            root,
                            id,
                            label: *label,
                            scope,
                            edge,
                        });
                    }
                    StmtKind::Switch { .. } => scope.switch_inside = true,
                    StmtKind::While { .. }
                    | StmtKind::DoWhile { .. }
                    | StmtKind::For { .. }
                    | StmtKind::Loop { .. } => scope.loop_inside = true,
                    StmtKind::Unresolved { .. }
                    | StmtKind::TailTransfer { .. }
                    | StmtKind::ProcedureJump { .. }
                    | StmtKind::CallbackTailTransfer { .. }
                    | StmtKind::ImportTailTransfer { .. } => {
                        out.unresolved = true;
                    }
                    StmtKind::Try { .. } => return Ok(None),
                    _ => {}
                }
                statement_refs(kind, |reference| {
                    cancel.check()?;
                    if let Reference::Statement(child) = reference {
                        let edge = match kind {
                            StmtKind::If { cond, then, .. } if child == *then => {
                                Some((*cond, true))
                            }
                            StmtKind::If {
                                cond,
                                otherwise: Some(otherwise),
                                ..
                            } if child == *otherwise => Some((*cond, false)),
                            _ => None,
                        };
                        pending.push((child, depth + 1, scope, edge));
                    }
                    Ok(())
                })?;
            }
        }
        Ok(Some(out))
    }
}

struct Rewrite {
    root: usize,
    id: StmtId,
    resume: bool,
    named: bool,
}

struct TailJoin {
    cut: usize,
    va: u64,
    sites: Vec<(StmtId, Scope)>,
}

#[derive(Clone, Default)]
struct Entry {
    latest_incoming: usize,
    resume_sources: usize,
    va: Option<u64>,
    sites: Vec<(StmtId, Scope)>,
}

struct Plan<'a> {
    candidate: &'a Candidate,
    back_edge: StmtId,
    rewrites: Vec<Rewrite>,
    tail: Option<TailJoin>,
}

impl Plan<'_> {
    fn improvement(&self) -> usize {
        self.rewrites.len() + self.tail.as_ref().map_or(0, |tail| tail.sites.len())
    }
}

pub(super) fn structure(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    candidates: &[Candidate],
    roots: &mut Vec<StmtId>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let limits = Limits::default();
    // Body, loop, condition, label wrapper, and final function root.
    if candidates.is_empty()
        || ast
            .stmts
            .len()
            .saturating_add(ast.exprs.len())
            .saturating_add(5)
            > limits.max_nodes
    {
        return Ok(());
    }
    let Some(facts) = Facts::inspect(ast, roots, cancel)? else {
        return Ok(());
    };
    let mut budget = cfg::Budget::new(cancel);
    let mut best: Option<Plan<'_>> = None;
    for candidate in candidates {
        let found = match plan(ast, layout, roots, &facts, candidate, &mut budget) {
            Ok(plan) => plan,
            Err(cfg::Error::Cancelled(error)) => return Err(error),
            Err(_) => break,
        };
        if let Some(found) = found
            && best
                .as_ref()
                .is_none_or(|old| found.improvement() > old.improvement())
        {
            best = Some(found);
        }
    }
    if let Some(plan) = best {
        plan.install(ast, roots, cancel)?;
    }
    Ok(())
}

fn entry_labels(ast: &FunctionAst, root: StmtId) -> &[StmtId] {
    let StmtKind::Block(items) = &ast.stmts[root.0 as usize].kind else {
        return &[];
    };
    let count = items
        .iter()
        .take_while(|id| matches!(ast.stmts[id.0 as usize].kind, StmtKind::Label(_)))
        .count();
    &items[..count]
}

fn plan<'a>(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    roots: &[StmtId],
    facts: &Facts,
    candidate: &'a Candidate,
    budget: &mut cfg::Budget<'_>,
) -> Result<Option<Plan<'a>>, cfg::Error> {
    let inside = &candidate.roots;
    budget.take(inside.len())?;
    if facts.depths[inside.clone()]
        .iter()
        .any(|&depth| depth + 3 > Limits::default().max_statement_depth)
    {
        return Ok(None);
    }
    let StmtKind::Block(latch_items) = &ast.stmts[roots[candidate.latch].0 as usize].kind else {
        return Ok(None);
    };
    // A continue at the end of the whole loop can skip only a pure jump.
    // Keep an effectful latch in the body and look for its shared entry.
    let effects = &latch_items[entry_labels(ast, roots[candidate.latch]).len()..];
    let Some((&back_edge, prior_effects)) = effects.split_last() else {
        return Ok(None);
    };
    let pure_latch = prior_effects.is_empty();
    let jump = &ast.stmts[back_edge.0 as usize];
    let StmtKind::Goto { label, .. } = jump.kind else {
        return Ok(None);
    };
    let label = label.0 as usize;
    if facts.owners[label] != Some(inside.start)
        || !facts.leading[label]
        || ast.labels[label].va != Some(candidate.header_va)
        || !plain_jump(jump, layout, candidate.header_va)
    {
        return Ok(None);
    }

    let may_wrap = !facts.unresolved
        && facts.depths[inside.clone()]
            .iter()
            .all(|&depth| depth + 5 <= Limits::default().max_statement_depth)
        && ast
            .stmts
            .len()
            .saturating_add(ast.exprs.len())
            .saturating_add(9)
            <= Limits::default().max_nodes;
    let mut entries = vec![Entry::default(); if may_wrap { inside.len() } else { 0 }];
    let mut rewrites = Vec::new();
    for transfer in &facts.transfers {
        budget.take(1)?;
        let label = transfer.label.0 as usize;
        let Some(target) = facts.owners[label] else {
            return Ok(None);
        };
        let va = ast.labels[label].va;
        if !inside.contains(&transfer.root) {
            if inside.contains(&target)
                && !(target == inside.start
                    && va == Some(candidate.header_va)
                    && facts.leading[label])
            {
                return Ok(None);
            }
            continue;
        }
        let resume = pure_latch && target == candidate.latch && va == Some(candidate.latch_va);
        let leave = target == inside.end && va == Some(candidate.follow_va);
        let jump = &ast.stmts[transfer.id.0 as usize];
        if (leave || resume && !transfer.scope.loop_inside)
            && facts.leading[label]
            && plain_jump(
                jump,
                layout,
                if resume {
                    candidate.latch_va
                } else {
                    candidate.follow_va
                },
            )
        {
            rewrites.push(Rewrite {
                root: transfer.root,
                id: transfer.id,
                resume,
                named: leave && (transfer.scope.loop_inside || transfer.scope.switch_inside),
            });
            if resume && let Some(entry) = entries.get_mut(transfer.root - inside.start) {
                entry.resume_sources += 1;
            }
        }
        if let Some(entry) = target
            .checked_sub(inside.start)
            .and_then(|index| entries.get_mut(index))
        {
            if target != inside.start || va != Some(candidate.header_va) || !facts.leading[label] {
                entry.latest_incoming = entry.latest_incoming.max(transfer.root);
            }
            if target > transfer.root
                && !resume
                && facts.leading[label]
                && let Some(va) = va
                && (plain_forward_jump(jump, layout, va)
                    || transfer
                        .edge
                        .is_some_and(|edge| conditional_edge(ast, layout, jump, edge, va)))
            {
                entry.va = Some(entry.va.map_or(va, |prior| prior.min(va)));
                entry.sites.push((transfer.id, transfer.scope));
            }
        }
    }
    let mut tail = None;
    let mut latest = inside.start;
    let mut skipped = 0;
    for (offset, entry) in entries.into_iter().enumerate() {
        budget.take(1)?;
        let cut = inside.start + offset;
        if latest < cut
            && entry.sites.len() >= 2
            && let Some(va) = entry.va
        {
            let gain = entry.sites.len().saturating_sub(skipped);
            if gain > tail.as_ref().map_or(0, |(gain, _)| *gain) {
                tail = Some((
                    gain,
                    TailJoin {
                        cut,
                        va,
                        sites: entry.sites,
                    },
                ));
            }
        }
        latest = latest.max(entry.latest_incoming);
        skipped += entry.resume_sources;
    }
    let tail = tail.map(|(_, tail)| tail);
    if let Some(tail) = &tail {
        // An unlabeled continue inside the added wrapper would resume
        // that wrapper. Leave those original jumps to the pure latch.
        rewrites.retain(|rewrite| !rewrite.resume || rewrite.root >= tail.cut);
    }
    // A wrapper with no useful interior reductions adds noise.
    let plan = Plan {
        candidate,
        back_edge,
        rewrites,
        tail,
    };
    Ok((plan.improvement() >= 2).then_some(plan))
}

impl Plan<'_> {
    fn install(
        self,
        ast: &mut FunctionAst,
        roots: &mut Vec<StmtId>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let range = self.candidate.roots.clone();
        let header = roots[range.start];
        let leading = entry_labels(ast, header).len();
        let StmtKind::Block(items) = &mut ast.stmts[header.0 as usize].kind else {
            unreachable!("proved loop header");
        };
        let mut prefix: Vec<_> = items.drain(..leading).collect();
        let StmtKind::Block(items) = &mut ast.stmts[roots[self.candidate.latch].0 as usize].kind
        else {
            unreachable!("proved jump latch");
        };
        assert_eq!(items.pop(), Some(self.back_edge));
        elide(ast, self.back_edge);

        let mut loop_items = roots[range.clone()].to_vec();
        if let Some(tail) = &self.tail {
            let wrapped = stmt(
                ast,
                StmtKind::Block(loop_items.drain(..tail.cut - range.start).collect()),
                Vec::new(),
            );
            let truth = always(ast);
            let once = invert(ast, truth, &[]);
            let prefix = stmt(
                ast,
                StmtKind::DoWhile {
                    label: None,
                    body: wrapped,
                    condition_effects: None,
                    cond: once,
                },
                Vec::new(),
            );
            for &(id, scope) in &tail.sites {
                cancel.check()?;
                let label = (scope.loop_inside || scope.switch_inside)
                    .then(|| join_label(ast, prefix, tail.va));
                ast.stmts[id.0 as usize].kind = StmtKind::Break { label };
            }
            loop_items.insert(0, prefix);
        }
        let body = stmt(ast, StmtKind::Block(loop_items), Vec::new());
        let cond = loop_progress(ast);
        let owner = stmt(
            ast,
            StmtKind::DoWhile {
                label: None,
                body,
                condition_effects: None,
                cond,
            },
            Vec::new(),
        );
        for rewrite in self.rewrites {
            cancel.check()?;
            ast.stmts[rewrite.id.0 as usize].kind = if rewrite.resume {
                StmtKind::Continue { label: None }
            } else {
                // A nested loop or switch would catch an unlabeled break.
                let named = rewrite.named
                    || self
                        .tail
                        .as_ref()
                        .is_some_and(|tail| rewrite.root < tail.cut);
                let label = named.then(|| loop_label(ast, owner, self.candidate.header_va));
                StmtKind::Break { label }
            };
        }
        prefix.push(owner);
        let wrapper = stmt(ast, StmtKind::Block(prefix), Vec::new());
        roots.splice(range, [wrapper]);
        Ok(())
    }
}
