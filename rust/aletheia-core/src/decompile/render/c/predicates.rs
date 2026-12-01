use super::memory_operand;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{BranchPredicate, ExprId, ExprKind, FunctionAst, NativeIntrinsic};
use crate::decompile::native::comparison_predicate;
use crate::ir::Width;
use crate::ir::flow::{Definition, Layout, Ssa};
use std::collections::{BTreeMap, HashMap};

#[derive(Default)]
pub(super) struct Captures {
    pub(super) branches: HashMap<ExprId, BranchPredicate>,
    pub(super) definitions: BTreeMap<u64, Width>,
}

impl Captures {
    pub(super) fn collect(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut result = Self::default();
        for (index, expr) in ast.exprs.iter().enumerate() {
            cancel.check()?;
            let ExprKind::Intrinsic {
                native:
                    Some(NativeIntrinsic::Branch {
                        condition,
                        predicate: None,
                        ..
                    }),
                ..
            } = &expr.kind
            else {
                continue;
            };
            let Some(Definition::Write(definition)) = expr
                .origins
                .first()
                .and_then(|origin| layout.index(origin.va))
                .and_then(|branch| ssa.flags(branch))
            else {
                continue;
            };
            let instruction = &layout.function.instructions[definition];
            let Some(predicate) = comparison_predicate(instruction, *condition) else {
                continue;
            };
            if memory_operand(predicate.left, predicate.right).is_some() {
                result
                    .definitions
                    .insert(instruction.source.va, predicate.left.width());
                result.branches.insert(ExprId(index as u32), predicate);
            }
        }
        Ok(result)
    }
}
