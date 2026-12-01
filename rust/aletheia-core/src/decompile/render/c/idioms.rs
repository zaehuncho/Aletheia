//! Attach a proved presentation idiom while preserving the original AST effect.

use super::Projection;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{Expr, ExprId, ExprKind, FunctionAst, Proof};
use crate::ir::Width;

pub(super) struct Display {
    pub(super) expression: ExprId,
    pub(super) address: u64,
    pub(super) rule: &'static str,
    pub(super) proof: &'static str,
    pub(super) width: Width,
    pub(super) operands: Vec<ExprKind>,
}

impl Projection {
    pub(in crate::decompile) fn has_idioms(&self) -> bool {
        self.idiom_displays
            .iter()
            .any(|display| self.text(display.expression).is_some())
    }

    pub(in crate::decompile) fn attach_idioms(
        &self,
        ast: &mut FunctionAst,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        for display in &self.idiom_displays {
            cancel.check()?;
            if self.text(display.expression).is_none() {
                continue;
            }
            let at = display.expression.0 as usize;
            let original = ExprId(ast.exprs.len() as u32);
            ast.exprs.push(ast.exprs[at].clone());
            let args = display
                .operands
                .iter()
                .map(|kind| {
                    let id = ExprId(ast.exprs.len() as u32);
                    ast.exprs.push(Expr {
                        kind: kind.clone(),
                        width: Some(display.width),
                        ty: None,
                        origins: Vec::new(),
                    });
                    id
                })
                .collect();
            ast.exprs[at].kind = ExprKind::Idiom {
                rule: display.rule.into(),
                args,
                original,
                proof: Proof::ClosedForm {
                    rule: display.proof.into(),
                },
            };
        }
        Ok(())
    }
}
