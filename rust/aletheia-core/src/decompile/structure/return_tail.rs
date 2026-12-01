//! Duplicate only the fixed Win64 stack-restore and return tail.

use super::{LayoutBlocks, elide};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::check::{Limits, Reference, statement_refs};
use crate::decompile::ast::{
    ExprKind, FunctionAst, LabelId, NativeIntrinsic, Stmt, StmtId, StmtKind,
};
use crate::ir::flow::Layout;
use crate::ir::{
    Alu, FlagEffects, Gpr, Location, Operation, Register, RegisterPart, Target, Value, Width,
};

const MAX_COPIED_STATEMENTS: usize = 64;

struct Tail {
    address: u64,
    label: LabelId,
    label_statement: StmtId,
    statements: [StmtId; 2],
}

fn fixed_tail(
    ast: &FunctionAst,
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    original: StmtId,
) -> Option<Tail> {
    let span = blocks.instructions.last()?;
    let [restore, leave] = &layout.function.instructions[span.clone()] else {
        return None;
    };
    let predecessor = span.start.checked_sub(1)?;
    if !layout.falls_through(predecessor)
        || !layout.has_incoming(span.start + 1, &[span.start])
        || restore.source.va == layout.function.entry_va
    {
        return None;
    }
    let Operation::Update {
        destination:
            Location::Register {
                register:
                    Register {
                        parent: Gpr::Rsp,
                        part: RegisterPart::Full64,
                    },
            },
        operator: Alu::Add,
        source: Value::Immediate {
            width: Width::W64,
            bits,
        },
        flags: FlagEffects::Arithmetic,
    } = restore.operation
    else {
        return None;
    };
    if bits == 0
        || bits > i32::MAX as u64
        || !bits.is_multiple_of(8)
        || !matches!(leave.operation, Operation::Return { stack_adjust: 0 })
    {
        return None;
    }

    let StmtKind::Block(items) = &ast.stmts[original.0 as usize].kind else {
        return None;
    };
    let [label_statement, add, ret] = *items.as_slice() else {
        return None;
    };
    let StmtKind::Label(label) = ast.stmts[label_statement.0 as usize].kind else {
        return None;
    };
    let add_statement = &ast.stmts[add.0 as usize];
    let ret_statement = &ast.stmts[ret.0 as usize];
    let StmtKind::Eval(expr) = add_statement.kind else {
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
    if ast.labels[label.0 as usize].va != Some(restore.source.va)
        || !args.is_empty()
        || *source != restore.source
        || operation.as_ref() != &restore.operation
        || !matches!(ret_statement.kind, StmtKind::Return(_))
        || ret_statement.native_stack_adjust != Some(0)
        || add_statement.duplicate_of.is_some()
        || ret_statement.duplicate_of.is_some()
        || !matches!(add_statement.origins.as_slice(), [origin] if origin.va == restore.source.va)
        || !matches!(ret_statement.origins.as_slice(), [origin] if origin.va == leave.source.va)
    {
        return None;
    }
    Some(Tail {
        address: restore.source.va,
        label,
        label_statement,
        statements: [add, ret],
    })
}

pub(super) fn duplicate(
    ast: &mut FunctionAst,
    layout: &Layout<'_>,
    blocks: &LayoutBlocks,
    original: &[StmtId],
    roots: &[StmtId],
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let Some(&last) = original.last() else {
        return Ok(());
    };
    let Some(tail) = fixed_tail(ast, layout, blocks, last) else {
        return Ok(());
    };
    let limits = Limits::default();
    // Leave space for the function body's final block, added by the lowerer.
    let available = limits
        .max_nodes
        .saturating_sub(ast.stmts.len() + ast.exprs.len() + 1)
        .min(MAX_COPIED_STATEMENTS);
    let mut sites = Vec::new();
    let mut seen = vec![false; ast.stmts.len()];
    let mut pending: Vec<_> = roots.iter().rev().map(|&root| (root, 2)).collect();
    while let Some((id, depth)) = pending.pop() {
        cancel.check()?;
        if std::mem::replace(&mut seen[id.0 as usize], true) {
            continue;
        }
        let statement = &ast.stmts[id.0 as usize];
        if let StmtKind::Goto { label, .. } = statement.kind
            && depth < limits.max_statement_depth
            && (sites.len() + 1) * tail.statements.len() <= available
            && label == tail.label
            && plain_forward_jump(statement, layout, tail.address)
        {
            sites.push(id);
        }
        statement_refs(&statement.kind, |reference| {
            cancel.check()?;
            if let Reference::Statement(child) = reference {
                pending.push((child, depth + 1));
            }
            Ok(())
        })?;
    }
    if !seen[tail.label_statement.0 as usize]
        || !tail.statements.iter().all(|id| seen[id.0 as usize])
    {
        return Ok(());
    }

    for site in sites {
        cancel.check()?;
        let mut copies = Vec::with_capacity(tail.statements.len());
        for original in tail.statements {
            let mut copy = ast.stmts[original.0 as usize].clone();
            copy.duplicate_of = Some(original);
            copies.push(StmtId(ast.stmts.len() as u32));
            ast.stmts.push(copy);
        }
        ast.metrics.duplicated_stmts += copies.len() as u32;
        elide(ast, site);
        let statement = &mut ast.stmts[site.0 as usize];
        statement.origins.clear();
        statement.kind = StmtKind::Block(copies);
    }
    Ok(())
}

pub(super) fn plain_forward_jump(statement: &Stmt, layout: &Layout<'_>, target: u64) -> bool {
    statement
        .origins
        .first()
        .is_some_and(|origin| origin.va < target)
        && plain_jump(statement, layout, target)
}

pub(super) fn plain_jump(statement: &Stmt, layout: &Layout<'_>, target: u64) -> bool {
    let [origin] = statement.origins.as_slice() else {
        return false;
    };
    statement.duplicate_of.is_none()
        // A simplified hop can still read and check memory.
        && layout
            .function
            .shortcut_reads
            .binary_search_by_key(&origin.va, |check| check.jump_va)
            .is_err()
        && layout.index(origin.va).is_some_and(|at| {
            matches!(
                layout.function.instructions[at].operation,
                Operation::Jump { target: Target::Direct { va } } if va == target
            )
        })
}
