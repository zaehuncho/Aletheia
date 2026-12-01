//! Refine resolved edges after the enclosing loop scopes are known.

use super::return_tail::plain_jump;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{FunctionAst, Label, LabelId, StmtId, StmtKind};
use crate::ir::flow::Layout;
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(super) struct Anchor {
    pub(super) va: u64,
    pub(super) resume: Option<usize>,
    pub(super) follow: usize,
    pub(super) plain_latch: Option<LabelId>,
}

#[derive(Clone, Copy)]
enum Scope {
    Loop(StmtId, Anchor),
    Switch,
}

enum Visit {
    Statement(StmtId),
    ExitScope,
}

pub(super) fn rewrite_controls(
    ast: &mut FunctionAst,
    roots: &[StmtId],
    anchors: &HashMap<StmtId, Anchor>,
    label_blocks: &[Option<usize>],
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    if anchors.is_empty() {
        return Ok(());
    }
    let mut pending: Vec<_> = roots.iter().rev().copied().map(Visit::Statement).collect();
    let mut scopes = Vec::new();
    while let Some(visit) = pending.pop() {
        cancel.check()?;
        let Visit::Statement(id) = visit else {
            scopes.pop();
            continue;
        };
        match &ast.stmts[id.0 as usize].kind {
            StmtKind::Block(items) => {
                pending.extend(items.iter().rev().copied().map(Visit::Statement));
            }
            StmtKind::If {
                then, otherwise, ..
            } => {
                pending.extend(otherwise.map(Visit::Statement));
                pending.push(Visit::Statement(*then));
            }
            StmtKind::Switch {
                cases,
                default,
                guard,
                ..
            } => {
                scopes.push(Scope::Switch);
                pending.push(Visit::ExitScope);
                pending.extend(default.map(Visit::Statement));
                pending.extend(cases.iter().rev().map(|case| Visit::Statement(case.body)));
                if let Some(guard) = guard {
                    pending.push(Visit::Statement(guard.unresolved));
                    pending.extend(guard.setup.map(Visit::Statement));
                }
            }
            StmtKind::While { body, .. } | StmtKind::DoWhile { body, .. } => {
                scopes.push(Scope::Loop(id, anchors[&id]));
                pending.push(Visit::ExitScope);
                if let StmtKind::DoWhile {
                    condition_effects: Some(effects),
                    ..
                } = ast.stmts[id.0 as usize].kind
                {
                    pending.push(Visit::Statement(effects));
                }
                pending.push(Visit::Statement(*body));
            }
            StmtKind::Goto { label, .. } => {
                if let Some(target) = label_blocks[label.0 as usize] {
                    rewrite_edge(ast, id, *label, target, &scopes, layout);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn rewrite_edge(
    ast: &mut FunctionAst,
    id: StmtId,
    destination: LabelId,
    target: usize,
    scopes: &[Scope],
    layout: &Layout<'_>,
) {
    let mut inside_switch = false;
    let mut inside_loop = false;
    for &scope in scopes.iter().rev() {
        let Scope::Loop(owner, anchor) = scope else {
            inside_switch = true;
            continue;
        };
        let resumes = anchor.resume == Some(target);
        if resumes || target == anchor.follow {
            let named = inside_loop || (inside_switch && !resumes);
            let label = named.then(|| loop_label(ast, owner, anchor.va));
            ast.stmts[id.0 as usize].kind = if resumes {
                StmtKind::Continue { label }
            } else {
                StmtKind::Break { label }
            };
            return;
        }
        if anchor.plain_latch == Some(destination) {
            // An unlabeled continue crosses switches but would resume an
            // inner loop. Preserve the goto in that scope or with edge reads.
            if !inside_loop
                && ast.labels[destination.0 as usize]
                    .va
                    .is_some_and(|va| plain_jump(&ast.stmts[id.0 as usize], layout, va))
            {
                ast.stmts[id.0 as usize].kind = StmtKind::Continue { label: None };
            }
            return;
        }
        inside_loop = true;
    }
}

pub(super) fn loop_label(ast: &mut FunctionAst, owner: StmtId, va: u64) -> LabelId {
    label_loop(ast, owner, || Label {
        name: format!("loop_{va:x}"),
        va: Some(va),
    })
}

pub(super) fn join_label(ast: &mut FunctionAst, owner: StmtId, va: u64) -> LabelId {
    label_loop(ast, owner, || Label {
        name: format!("join_{va:x}"),
        va: Some(va),
    })
}

pub(super) fn enclosing_label(ast: &mut FunctionAst, owner: StmtId) -> LabelId {
    let va = ast.stmts[owner.0 as usize]
        .origins
        .first()
        .map(|source| source.va);
    label_loop(ast, owner, || Label {
        name: format!("enclosing_loop_{}", owner.0),
        va,
    })
}

fn label_loop(ast: &mut FunctionAst, owner: StmtId, make_label: impl FnOnce() -> Label) -> LabelId {
    let (StmtKind::While { label, .. } | StmtKind::DoWhile { label, .. }) =
        &mut ast.stmts[owner.0 as usize].kind
    else {
        unreachable!("the owner of a loop label is a loop statement");
    };
    *label.get_or_insert_with(|| {
        let id = LabelId(ast.labels.len() as u32);
        ast.labels.push(make_label());
        id
    })
}
