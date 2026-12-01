//! Prepare an oversized Evidence tree for serialization.

use super::check::{Reference, expression_refs, statement_refs};
use super::{Callee, ExprId, ExprKind, FunctionAst, LabelId, StmtId, StmtKind};
use crate::cancellation::{Cancellation, Cancelled};

/// Copy the body and each node it references, including provenance originals.
/// Preserve label and variable IDs because they are shared with other report
/// features. Statement and expression IDs are local to the returned tree.
pub(in crate::decompile) fn reachable(
    ast: &FunctionAst,
    cancel: Cancellation<'_>,
) -> Result<Option<FunctionAst>, Cancelled> {
    let mut statements = vec![false; ast.stmts.len()];
    let mut expressions = vec![false; ast.exprs.len()];
    let mut pending = vec![Reference::Statement(ast.body)];
    while let Some(reference) = pending.pop() {
        cancel.check()?;
        let mut visit = |reference| {
            cancel.check()?;
            if matches!(
                reference,
                Reference::Statement(_) | Reference::Expression(_)
            ) {
                pending.push(reference);
            }
            Ok(())
        };
        match reference {
            Reference::Statement(id) => {
                let index = id.0 as usize;
                let Some(seen) = statements.get_mut(index) else {
                    return Ok(None);
                };
                if !std::mem::replace(seen, true) {
                    let statement = &ast.stmts[index];
                    if let Some(original) = statement.duplicate_of {
                        visit(Reference::Statement(original))?;
                    }
                    statement_refs(&statement.kind, visit)?;
                }
            }
            Reference::Expression(id) => {
                let index = id.0 as usize;
                let Some(seen) = expressions.get_mut(index) else {
                    return Ok(None);
                };
                if !std::mem::replace(seen, true) {
                    expression_refs(&ast.exprs[index].kind, visit)?;
                }
            }
            Reference::Label(_) | Reference::Variable(_) => {}
        }
    }
    if statements.iter().all(|&seen| seen) && expressions.iter().all(|&seen| seen) {
        return Ok(None);
    }
    let remap = Remap {
        statements: indices(&statements, StmtId),
        expressions: indices(&expressions, ExprId),
        label_offset: 0,
        cancel,
    };
    let mut stmts = Vec::new();
    for (node, keep) in ast.stmts.iter().zip(statements) {
        cancel.check()?;
        if keep {
            let mut node = node.clone();
            if let Some(original) = &mut node.duplicate_of {
                remap.statement(original)?;
            }
            remap.statement_kind(&mut node.kind)?;
            stmts.push(node);
        }
    }
    let mut exprs = Vec::new();
    for (node, keep) in ast.exprs.iter().zip(expressions) {
        cancel.check()?;
        if keep {
            let mut node = node.clone();
            remap.expression_kind(&mut node.kind)?;
            exprs.push(node);
        }
    }
    let mut body = ast.body;
    remap.statement(&mut body)?;
    Ok(Some(FunctionAst {
        schema_version: ast.schema_version,
        ir_schema_version: ast.ir_schema_version,
        entry_va: ast.entry_va,
        signature: ast.signature.clone(),
        variables: ast.variables.clone(),
        register_flow: ast.register_flow.clone(),
        labels: ast.labels.clone(),
        stmts,
        exprs,
        body,
        elided: ast.elided.clone(),
        metrics: ast.metrics.clone(),
        passes: ast.passes.clone(),
        diagnostics: ast.diagnostics.clone(),
    }))
}

/// Insert an independently lowered Evidence body with no recovered variables.
/// Every copy gets its own labels, including repeated entries under different
/// handler records.
pub(in crate::decompile) fn append_fragment(
    target: &mut FunctionAst,
    fragment: &FunctionAst,
    cancel: Cancellation<'_>,
) -> Result<StmtId, Cancelled> {
    debug_assert!(fragment.variables.is_empty() && fragment.register_flow.is_none());
    let stmt_offset = target.stmts.len() as u32;
    let expr_offset = target.exprs.len() as u32;
    let remap = Remap {
        statements: (0..fragment.stmts.len() as u32)
            .map(|id| Some(StmtId(stmt_offset + id)))
            .collect(),
        expressions: (0..fragment.exprs.len() as u32)
            .map(|id| Some(ExprId(expr_offset + id)))
            .collect(),
        label_offset: target.labels.len() as u32,
        cancel,
    };
    for label in &fragment.labels {
        cancel.check()?;
        let mut label = label.clone();
        label.name = format!("H_{stmt_offset:x}_{}", label.name);
        target.labels.push(label);
    }
    for statement in &fragment.stmts {
        cancel.check()?;
        let mut statement = statement.clone();
        if let Some(original) = &mut statement.duplicate_of {
            remap.statement(original)?;
        }
        remap.statement_kind(&mut statement.kind)?;
        target.stmts.push(statement);
    }
    for expression in &fragment.exprs {
        cancel.check()?;
        let mut expression = expression.clone();
        remap.expression_kind(&mut expression.kind)?;
        target.exprs.push(expression);
    }
    target.elided.extend_from_slice(&fragment.elided);
    target.diagnostics.extend_from_slice(&fragment.diagnostics);
    Ok(StmtId(stmt_offset + fragment.body.0))
}

fn indices<Id>(seen: &[bool], id: impl Fn(u32) -> Id) -> Vec<Option<Id>> {
    let mut next = 0;
    seen.iter()
        .map(|&keep| {
            keep.then(|| {
                let current = id(next);
                next += 1;
                current
            })
        })
        .collect()
}

struct Remap<'a> {
    statements: Vec<Option<StmtId>>,
    expressions: Vec<Option<ExprId>>,
    label_offset: u32,
    cancel: Cancellation<'a>,
}

impl Remap<'_> {
    fn statement(&self, id: &mut StmtId) -> Result<(), Cancelled> {
        self.cancel.check()?;
        *id = self.statements[id.0 as usize].expect("retained statement reference");
        Ok(())
    }

    fn expression(&self, id: &mut ExprId) -> Result<(), Cancelled> {
        self.cancel.check()?;
        *id = self.expressions[id.0 as usize].expect("retained expression reference");
        Ok(())
    }

    fn statement_kind(&self, kind: &mut StmtKind) -> Result<(), Cancelled> {
        use StmtKind::*;
        let statement = |id: &mut StmtId| self.statement(id);
        let expression = |id: &mut ExprId| self.expression(id);
        let label_ref = |id: &mut LabelId| id.0 += self.label_offset;
        match kind {
            Block(children) => children.iter_mut().try_for_each(statement)?,
            Assign { target, value } => {
                expression(target)?;
                expression(value)?;
            }
            Eval(id) => expression(id)?,
            If {
                cond,
                then,
                otherwise,
            } => {
                expression(cond)?;
                statement(then)?;
                otherwise.iter_mut().try_for_each(statement)?;
            }
            While { label, cond, body } => {
                label.iter_mut().for_each(label_ref);
                expression(cond)?;
                statement(body)?;
            }
            DoWhile {
                cond,
                body,
                condition_effects,
                label,
            } => {
                label.iter_mut().for_each(label_ref);
                expression(cond)?;
                statement(body)?;
                condition_effects.iter_mut().try_for_each(statement)?;
            }
            For {
                init,
                cond,
                step,
                body,
            } => {
                init.iter_mut().chain(step).try_for_each(statement)?;
                cond.iter_mut().try_for_each(expression)?;
                statement(body)?;
            }
            Loop { body } => statement(body)?,
            Switch {
                selector,
                cases,
                default,
                guard,
            } => {
                expression(selector)?;
                if let Some(guard) = guard {
                    expression(&mut guard.condition)?;
                    guard.setup.iter_mut().try_for_each(statement)?;
                    statement(&mut guard.unresolved)?;
                }
                for case in cases {
                    statement(&mut case.body)?;
                }
                default.iter_mut().try_for_each(statement)?;
            }
            Return(value) => value.iter_mut().try_for_each(expression)?,
            Try { body, handlers } => {
                statement(body)?;
                for handler in handlers {
                    handler.filter.iter_mut().try_for_each(expression)?;
                    if let Some(filter) = handler
                        .native
                        .as_mut()
                        .and_then(|native| native.filter.as_mut())
                    {
                        statement(&mut filter.body)?;
                    }
                    statement(&mut handler.body)?;
                }
            }
            Break { label } | Continue { label } => label.iter_mut().for_each(label_ref),
            Goto { label, .. } | Label(label) => label_ref(label),
            Asm { .. }
            | Unresolved { .. }
            | TailTransfer { .. }
            | ProcedureJump { .. }
            | CallbackTailTransfer { .. }
            | ImportTailTransfer { .. }
            | ExceptionTransfer(_)
            | Comment(_) => {}
        }
        Ok(())
    }

    fn expression_kind(&self, kind: &mut ExprKind) -> Result<(), Cancelled> {
        use ExprKind::*;
        let expression = |id: &mut ExprId| self.expression(id);
        match kind {
            Var(_) | Const { .. } | Str { .. } => {}
            Unary { a, .. }
            | Cast { a, .. }
            | Load { address: a, .. }
            | AddressOf(a)
            | Field { base: a, .. } => expression(a)?,
            Binary { a, b, .. }
            | Compare { a, b, .. }
            | Index {
                base: a, index: b, ..
            } => {
                expression(a)?;
                expression(b)?;
            }
            Call { target, args } => {
                if let Callee::Indirect { address } = target {
                    expression(address)?;
                }
                args.iter_mut().try_for_each(expression)?;
            }
            Ternary {
                cond,
                then,
                otherwise,
            } => {
                expression(cond)?;
                expression(then)?;
                expression(otherwise)?;
            }
            Comma(args) | Intrinsic { args, .. } => args.iter_mut().try_for_each(expression)?,
            Idiom { args, original, .. } => {
                expression(original)?;
                args.iter_mut().try_for_each(expression)?;
            }
        }
        Ok(())
    }
}
