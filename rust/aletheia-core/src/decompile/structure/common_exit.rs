//! Share a returning continuation by enclosing its single-entry prefix.

use super::{
    LayoutBlocks, always, clean_labels, invert,
    return_tail::{plain_forward_jump, plain_jump},
    stmt,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::{
    Limits, Reference, checked_node_count, statement_refs, validate_with_limits,
};
use crate::decompile::ast::{
    BinaryOperator, ExprId, ExprKind, FunctionAst, Label, LabelId, NativeIntrinsic, Stmt, StmtId,
    StmtKind, UnaryOperator,
};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Gpr, Location, Operation, Register, RegisterPart, Value,
    Width, flow::Layout,
};

#[derive(Clone, Copy)]
struct Tail {
    label: LabelId,
    address: u64,
}

#[derive(Clone, Default)]
struct Root {
    tail: Option<Tail>,
    latest_incoming: usize,
    depth: usize,
    sites: Vec<StmtId>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    None,
    Switch,
    Loop,
}

pub(super) fn structure(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    roots: &mut Vec<StmtId>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let limits = Limits::default();
    // The new loop and block, its two condition nodes, and the function root.
    if roots.len() < 2
        || layout.va(0) != layout.function.entry_va
        || layout.function.seh.is_some()
        || ast
            .stmts
            .len()
            .saturating_add(ast.exprs.len())
            .saturating_add(5)
            > limits.max_nodes
    {
        return Ok(());
    }

    let mut candidates = Vec::new();
    for (index, &root) in roots.iter().enumerate().skip(1) {
        cancel.check()?;
        let Some(tail) = leading_label(ast, root, cancel)? else {
            continue;
        };
        let Some(at) = layout.index(tail.address) else {
            continue;
        };
        let Ok(block) = blocks
            .instructions
            .binary_search_by_key(&at, |span| span.start)
        else {
            continue;
        };
        if block == 0 || blocks.graph.predecessors(block).len() < 2 {
            continue;
        }
        candidates.push((index, block, tail));
    }
    if candidates.is_empty() {
        return Ok(());
    }

    let mut closed = Vec::with_capacity(blocks.instructions.len());
    let mut latest_incoming = 0;
    for (index, block) in blocks.graph.blocks().iter().enumerate() {
        cancel.check()?;
        if !block.unresolved.is_empty() {
            return Ok(());
        }
        closed.push(latest_incoming < index);
        for &predecessor in blocks.graph.predecessors(index) {
            cancel.check()?;
            latest_incoming = latest_incoming.max(predecessor);
        }
    }
    let returning = forward_returns(layout, blocks, cancel)?;
    candidates.retain(|&(_, block, _)| closed[block] && returning[block]);
    if candidates.is_empty() {
        return Ok(());
    }
    let mut facts = vec![Root::default(); roots.len()];
    for (index, _, tail) in candidates {
        facts[index].tail = Some(tail);
    }
    if !inspect_roots(ast, layout, roots, &mut facts, cancel)? {
        return Ok(());
    }

    let mut best = None;
    let mut best_count = 1; // A wrapper should replace multiple transfers.
    let mut deepest = 0;
    latest_incoming = 0;
    for (index, root) in facts.iter().enumerate() {
        cancel.check()?;
        if root.sites.len() > best_count
            && latest_incoming < index
            && deepest + 2 <= limits.max_statement_depth
        {
            best = Some(index);
            best_count = root.sites.len();
        }
        latest_incoming = latest_incoming.max(root.latest_incoming);
        deepest = deepest.max(root.depth);
    }
    let Some(cut) = best else {
        return Ok(());
    };

    // The actual AST and native CFG both have no entry from the suffix
    // into this prefix. An exiting break reaches the old target label
    // as the first statement after the single-iteration loop.
    for &id in &facts[cut].sites {
        cancel.check()?;
        ast.stmts[id.0 as usize].kind = StmtKind::Break { label: None };
    }
    let prefix = roots.drain(..cut).collect();
    let body = stmt(ast, StmtKind::Block(prefix), Vec::new());
    let truth = always(ast);
    let cond = invert(ast, truth, &[]);
    let scoped = stmt(
        ast,
        StmtKind::DoWhile {
            label: None,
            body,
            condition_effects: None,
            cond,
        },
        Vec::new(),
    );
    roots.insert(0, scoped);
    Ok(())
}

/// Move a terminal restore below the result stubs that jump back to it.
pub(super) fn reorder_epilogue(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let limits = Limits::default();
    if ast.metrics.gotos < 2
        || ast.metrics.unresolved_transfers != 0
        || ast.metrics.budget_stops != 0
        || layout.overlapping
        || layout.function.seh.is_some()
        || layout.function.cxx_eh.is_some()
        || checked_node_count(ast, cancel)?.saturating_add(5) > limits.max_nodes
    {
        return Ok(false);
    }
    let StmtKind::Block(roots) = &ast.stmts[ast.body.0 as usize].kind else {
        return Ok(false);
    };
    let [declaration, prefix @ .., last] = roots.as_slice() else {
        return Ok(false);
    };
    let StmtKind::Eval(decl) = ast.stmts[declaration.0 as usize].kind else {
        return Ok(false);
    };
    if !matches!(&ast.exprs[decl.0 as usize].kind,
        ExprKind::Intrinsic { name, args, native: None, .. }
        if name == "win64_declaration" && args.is_empty())
    {
        return Ok(false);
    }
    let Some((tail, _)) = result_stub(ast, layout, *last) else {
        return Ok(false);
    };
    let Some(cut) = prefix
        .iter()
        .position(|&id| {
            block_items(ast, id)
                .and_then(|items| items.first())
                .is_some_and(|id| ast.stmts[id.0 as usize].kind == StmtKind::Label(tail.label))
        })
        .map(|at| at + 1)
    else {
        return Ok(false);
    };
    if cut < 2 {
        return Ok(false);
    }
    let Some((restore, ret)) = restore_range(ast, layout, roots[cut], tail) else {
        return Ok(false);
    };
    let Some(previous) = restore.checked_sub(1) else {
        return Ok(false);
    };
    if !layout.falls_through(previous)
        || block_items(ast, roots[cut - 1])
            .and_then(|items| items.last())
            .and_then(|&id| native_effect(ast, layout, id))
            != Some(previous)
    {
        return Ok(false);
    }
    for &root in &roots[cut + 1..] {
        cancel.check()?;
        if !result_stub(ast, layout, root)
            .is_some_and(|(target, start)| target.label == tail.label && start > ret)
        {
            return Ok(false);
        }
    }
    let mut pending: Vec<_> = roots[1..cut]
        .iter()
        .chain(&roots[cut + 1..])
        .map(|&id| (id, None))
        .collect();
    let mut sites = Vec::new();
    while let Some((id, edge)) = pending.pop() {
        cancel.check()?;
        let statement = &ast.stmts[id.0 as usize];
        let kind = &statement.kind;
        if matches!(kind, StmtKind::Goto { label, .. } if *label == tail.label) {
            if !plain_jump(statement, layout, tail.address)
                && !edge.is_some_and(|edge| {
                    conditional_transfer(ast, layout, statement, edge, tail.address)
                })
            {
                return Ok(false);
            }
            sites.push(id);
        }
        statement_refs(kind, |reference| {
            cancel.check()?;
            if let Reference::Statement(child) = reference {
                pending.push((child, branch_arm(kind, child)));
            }
            Ok(())
        })?;
    }
    if sites.len() < 2 {
        return Ok(false);
    }

    let mut candidate = ast.clone();
    let label = LabelId(candidate.labels.len() as u32);
    candidate.labels.push(Label {
        name: format!("epilogue_{:x}", tail.address),
        va: None,
    });
    let exit = StmtKind::Break { label: Some(label) };
    for id in sites {
        cancel.check()?;
        candidate.stmts[id.0 as usize].kind = exit.clone();
    }
    // Normal fallthrough used to reach the restore before the error stubs.
    // Exiting here preserves that edge after moving the restore.
    let normal_exit = stmt(&mut candidate, exit, Vec::new());
    let body = roots[1..cut]
        .iter()
        .copied()
        .chain([normal_exit])
        .chain(roots[cut + 1..].iter().copied())
        .collect();
    let body = stmt(&mut candidate, StmtKind::Block(body), Vec::new());
    let truth = always(&mut candidate);
    let cond = invert(&mut candidate, truth, &[]);
    let wrapper = stmt(
        &mut candidate,
        StmtKind::DoWhile {
            label: Some(label),
            body,
            condition_effects: None,
            cond,
        },
        Vec::new(),
    );
    candidate.stmts[candidate.body.0 as usize].kind =
        StmtKind::Block(vec![*declaration, wrapper, roots[cut]]);
    clean_labels(&mut candidate, cancel)?;
    if !validate_with_limits(&candidate, Some(layout.function), limits, cancel)?.is_empty() {
        return Ok(false);
    }
    *ast = candidate;
    Ok(true)
}

fn block_items(ast: &FunctionAst, id: StmtId) -> Option<&[StmtId]> {
    let StmtKind::Block(items) = &ast.stmts[id.0 as usize].kind else {
        return None;
    };
    Some(items)
}

fn result_stub(ast: &FunctionAst, layout: &Layout<'_>, id: StmtId) -> Option<(Tail, usize)> {
    let [entry, effect, jump] = *block_items(ast, id)? else {
        return None;
    };
    let StmtKind::Label(entry) = ast.stmts[entry.0 as usize].kind else {
        return None;
    };
    let jump = &ast.stmts[jump.0 as usize];
    let StmtKind::Goto { label, .. } = jump.kind else {
        return None;
    };
    let address = ast.labels[label.0 as usize].va?;
    let at = native_effect(ast, layout, effect)?;
    if ast.labels[entry.0 as usize].va != Some(layout.va(at))
        || !matches!(
            layout.function.instructions[at].operation,
            Operation::Move {
                destination: Location::Register {
                    register: Register {
                        parent: Gpr::Rax,
                        part: RegisterPart::Low32 | RegisterPart::Full64,
                    }
                },
                source: Value::Immediate { .. },
                extend: Extend::None,
            }
        )
        || !plain_jump(jump, layout, address)
        || !layout.straight(at, layout.index(jump.origins[0].va)?)
        || jump.origins[0].va != layout.function.instructions[at].source.next_va()?
    {
        return None;
    }
    Some((Tail { label, address }, at))
}

fn restore_range(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    id: StmtId,
    tail: Tail,
) -> Option<(usize, usize)> {
    let [_, effects @ .., ret] = block_items(ast, id)? else {
        return None;
    };
    if !(1..=8).contains(&effects.len()) {
        return None;
    }
    let start = layout.index(tail.address)?;
    let end = start.checked_add(effects.len())?;
    let return_insn = layout.function.instructions.get(end)?;
    if !layout.straight(start, end) {
        return None;
    }
    let result = &ast.stmts[ret.0 as usize];
    let StmtKind::Return(value) = result.kind else {
        return None;
    };
    if !matches!(return_insn.operation, Operation::Return { stack_adjust: 0 })
        || result.native_stack_adjust != Some(0)
        || result.duplicate_of.is_some()
        || !matches!(result.origins.as_slice(), [origin] if origin.va == return_insn.source.va)
        || value.is_some_and(|id| {
            !matches!(&ast.exprs[id.0 as usize].kind,
            ExprKind::Intrinsic { native: Some(NativeIntrinsic::ReturnValue { .. }), args, .. }
            if args.is_empty())
        })
    {
        return None;
    }
    for (at, &effect) in (start..end).zip(effects) {
        if native_effect(ast, layout, effect) != Some(at)
            || !stack_restore(&layout.function.instructions[at].operation)
        {
            return None;
        }
    }
    Some((start, end))
}

fn native_effect(ast: &FunctionAst, layout: &Layout<'_>, id: StmtId) -> Option<usize> {
    let statement = &ast.stmts[id.0 as usize];
    let StmtKind::Eval(expr) = statement.kind else {
        return None;
    };
    let ExprKind::Intrinsic {
        native: Some(NativeIntrinsic::IntegerEffect { source, operation }),
        args,
        ..
    } = &ast.exprs[expr.0 as usize].kind
    else {
        return None;
    };
    let at = layout.index(source.va)?;
    let instruction = &layout.function.instructions[at];
    (args.is_empty()
        && *source == instruction.source
        && operation.as_ref() == &instruction.operation
        && statement.duplicate_of.is_none()
        && statement.native_stack_adjust.is_none()
        && matches!(statement.origins.as_slice(), [origin] if origin.va == source.va))
    .then_some(at)
}

fn stack_restore(op: &Operation) -> bool {
    let saved = |register: Register| {
        register.part == RegisterPart::Full64
            && matches!(
                register.parent,
                Gpr::Rbx
                    | Gpr::Rbp
                    | Gpr::Rsi
                    | Gpr::Rdi
                    | Gpr::R12
                    | Gpr::R13
                    | Gpr::R14
                    | Gpr::R15
            )
    };
    match *op {
        Operation::Pop { destination } => saved(destination),
        Operation::Move {
            destination: Location::Register { register },
            source:
                Value::Read {
                    location:
                        Location::Memory {
                            address:
                                Address {
                                    width: AddressWidth::W64,
                                    base: Some(Gpr::Rsp),
                                    index: None,
                                    ..
                                },
                            width: Width::W64,
                        },
                },
            extend: Extend::None,
        } => saved(register),
        Operation::Update {
            destination:
                Location::Register {
                    register:
                        Register {
                            parent: Gpr::Rsp,
                            part: RegisterPart::Full64,
                        },
                },
            operator: Alu::Add,
            source:
                Value::Immediate {
                    width: Width::W64,
                    bits,
                },
            ..
        } => (8..=i32::MAX as u64).contains(&bits) && bits.is_multiple_of(8),
        _ => false,
    }
}

fn branch_arm(kind: &StmtKind, child: StmtId) -> Option<(ExprId, bool)> {
    match kind {
        StmtKind::If { cond, then, .. } if child == *then => Some((*cond, true)),
        StmtKind::If {
            cond,
            otherwise: Some(otherwise),
            ..
        } if child == *otherwise => Some((*cond, false)),
        _ => None,
    }
}

fn forward_returns(
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut returning = vec![false; blocks.instructions.len()];
    for (index, block) in blocks.graph.blocks().iter().enumerate().rev() {
        cancel.check()?;
        if block.successors.is_empty() {
            let last = blocks.instructions[index].end - 1;
            returning[index] = matches!(
                layout.function.instructions[last].operation,
                Operation::Return { .. }
            );
            continue;
        }
        // A shared target may do work or branch before returning. Scan in
        // reverse layout order so each forward successor is proved once.
        let mut all_return = true;
        for &successor in &block.successors {
            cancel.check()?;
            if successor <= index || !returning[successor] {
                all_return = false;
                break;
            }
        }
        returning[index] = all_return;
    }
    Ok(returning)
}

fn leading_label(
    ast: &FunctionAst,
    mut id: StmtId,
    cancel: Cancellation<'_>,
) -> Result<Option<Tail>, Cancelled> {
    for _ in 0..Limits::default().max_statement_depth {
        cancel.check()?;
        match &ast.stmts[id.0 as usize].kind {
            StmtKind::Block(children) if !children.is_empty() => id = children[0],
            StmtKind::Label(label) => {
                return Ok(ast.labels[label.0 as usize].va.map(|address| Tail {
                    label: *label,
                    address,
                }));
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn inspect_roots(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    roots: &[StmtId],
    facts: &mut [Root],
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let mut owners = vec![None; ast.labels.len()];
    let mut seen = vec![false; ast.stmts.len()];
    let mut transfers = Vec::new();
    let mut pending = Vec::new();
    for (root, &id) in roots.iter().enumerate() {
        pending.push((id, 2, Scope::None, None));
        while let Some((id, depth, scope, edge)) = pending.pop() {
            cancel.check()?;
            if std::mem::replace(&mut seen[id.0 as usize], true) {
                return Ok(false);
            }
            facts[root].depth = facts[root].depth.max(depth);
            let kind = &ast.stmts[id.0 as usize].kind;
            match kind {
                StmtKind::Label(label) => {
                    if owners[label.0 as usize].replace(root).is_some() {
                        return Ok(false);
                    }
                }
                StmtKind::Goto { label, .. } => transfers.push((id, root, *label, scope, edge)),
                StmtKind::Break { label: None } if scope == Scope::None => return Ok(false),
                StmtKind::Continue { label: None } if scope != Scope::Loop => return Ok(false),
                StmtKind::Try { .. }
                | StmtKind::Unresolved { .. }
                | StmtKind::TailTransfer { .. }
                | StmtKind::ProcedureJump { .. }
                | StmtKind::CallbackTailTransfer { .. }
                | StmtKind::ImportTailTransfer { .. } => {
                    return Ok(false);
                }
                _ => {}
            }
            let child_scope = match kind {
                StmtKind::While { .. }
                | StmtKind::DoWhile { .. }
                | StmtKind::For { .. }
                | StmtKind::Loop { .. } => Scope::Loop,
                StmtKind::Switch { .. } if scope == Scope::None => Scope::Switch,
                _ => scope,
            };
            statement_refs(kind, |reference| {
                cancel.check()?;
                if let Reference::Statement(child) = reference {
                    pending.push((child, depth + 1, child_scope, branch_arm(kind, child)));
                }
                Ok(())
            })?;
        }
    }
    for (id, from, label, scope, edge) in transfers {
        cancel.check()?;
        let Some(to) = owners[label.0 as usize] else {
            return Ok(false);
        };
        let destination = &mut facts[to];
        destination.latest_incoming = destination.latest_incoming.max(from);
        if scope == Scope::None
            && from < to
            && let Some(tail) = destination.tail
            && label == tail.label
        {
            let jump = &ast.stmts[id.0 as usize];
            if plain_forward_jump(jump, layout, tail.address)
                || edge.is_some_and(|edge| conditional_edge(ast, layout, jump, edge, tail.address))
            {
                destination.sites.push(id);
            }
        }
    }
    Ok(true)
}

pub(super) fn conditional_edge(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    jump: &Stmt,
    arm: (ExprId, bool),
    target: u64,
) -> bool {
    jump.origins
        .first()
        .is_some_and(|origin| origin.va < target)
        && conditional_transfer(ast, layout, jump, arm, target)
}

pub(super) fn conditional_transfer(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    jump: &Stmt,
    (cond, when_true): (ExprId, bool),
    target: u64,
) -> bool {
    let [origin] = jump.origins.as_slice() else {
        return false;
    };
    if jump.duplicate_of.is_some() {
        return false;
    }
    // The condition still runs in place. For this arm, every branch that
    // can finish the test must select the same native destination.
    let mut pending = vec![(cond, when_true)];
    let mut anchored = false;
    for _ in 0..64 {
        let Some((id, result)) = pending.pop() else {
            return anchored;
        };
        let expr = &ast.exprs[id.0 as usize];
        match &expr.kind {
            ExprKind::Unary {
                op: UnaryOperator::LogicalNot,
                a,
            } => pending.push((*a, !result)),
            ExprKind::Binary {
                op: BinaryOperator::LogicalAnd,
                a,
                b,
            } => {
                pending.push((*b, result));
                if !result {
                    pending.push((*a, false));
                }
            }
            ExprKind::Binary {
                op: BinaryOperator::LogicalOr,
                a,
                b,
            } => {
                pending.push((*b, result));
                if result {
                    pending.push((*a, true));
                }
            }
            ExprKind::Comma(items) => {
                let Some((last, effects)) = items.split_last() else {
                    return false;
                };
                if !effects.iter().all(|id| {
                    matches!(&ast.exprs[id.0 as usize].kind,
                        ExprKind::Intrinsic {
                            native: Some(NativeIntrinsic::IntegerEffect { operation, .. }), ..
                        } if matches!(operation.as_ref(), Operation::Compare { .. })
                    )
                }) {
                    return false;
                }
                pending.push((*last, result));
            }
            ExprKind::Intrinsic {
                native:
                    Some(NativeIntrinsic::Branch {
                        condition,
                        target_va,
                        fallthrough_va,
                        ..
                    }),
                args,
                ..
            } if args.is_empty() => {
                let [site] = expr.origins.as_slice() else {
                    return false;
                };
                let selected = if result { *target_va } else { *fallthrough_va };
                if selected != target
                    || layout
                        .function
                        .shortcut_reads
                        .binary_search_by_key(&site.va, |read| read.jump_va)
                        .is_ok()
                    || !layout.index(site.va).is_some_and(|at| {
                        matches!(
                            layout.function.instructions[at].operation,
                            Operation::Branch {
                                condition: native_condition,
                                target_va: native_target,
                                fallthrough_va: native_next,
                            } if native_condition == *condition
                                && native_target == *target_va
                                && native_next == *fallthrough_va
                        )
                    })
                {
                    return false;
                }
                anchored |= site == origin;
            }
            _ => return false,
        }
    }
    false
}
