use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{ElisionReason, ExprId, VarId};
use std::collections::BTreeSet;

use super::{LiteralLink, OperandDisplay, Projection};

#[derive(Default)]
pub(super) struct References {
    pub(super) variables: Vec<VarId>,
    pub(super) assignment: Option<(VarId, u64)>,
    pub(super) folded: Vec<u64>,
    pub(super) literals: Vec<LiteralLink>,
    pub(super) operands: Vec<OperandDisplay>,
    pub(super) uses_image_address: bool,
    /// Keep operations with effects even when no C reader uses the result.
    pub(super) required: bool,
}

/// Keep assignments that feed observable C reads, writes, and control flow.
/// Coalesced definitions share a variable, so a read keeps every assignment
/// to that variable. The worklist also handles loop-carried dependencies.
pub(super) fn retain_used(
    projection: &mut Projection,
    references: Vec<References>,
    variable_count: usize,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut dependencies = vec![Vec::new(); variable_count];
    let mut pending = Vec::new();
    for node in &references {
        cancel.check()?;
        if let Some((destination, _)) = node.assignment {
            dependencies[destination.0 as usize].push(node.variables.as_slice());
            if node.required {
                pending.push(destination);
            }
        } else {
            pending.extend_from_slice(&node.variables);
        }
    }
    let mut used = vec![false; variable_count];
    while let Some(id) = pending.pop() {
        cancel.check()?;
        let at = id.0 as usize;
        if !std::mem::replace(&mut used[at], true) {
            for inputs in &dependencies[at] {
                pending.extend_from_slice(inputs);
            }
        }
    }

    let mut removed = Vec::new();
    let mut cited = BTreeSet::new();
    for (index, node) in references.into_iter().enumerate() {
        cancel.check()?;
        if let Some((destination, va)) = node.assignment
            && !used[destination.0 as usize]
        {
            projection.text[index] = None;
            removed.push(va);
        } else {
            projection.uses_image_address |= node.uses_image_address;
            let id = ExprId(index as u32);
            if !node.folded.is_empty() {
                cited.extend(node.folded.iter().copied());
                projection.folded_origins.push((id, node.folded));
            }
            if !node.literals.is_empty() {
                projection.literal_links.insert(id, node.literals);
            }
            if !node.operands.is_empty() {
                projection.operands.insert(id, node.operands);
            }
        }
    }
    for va in removed {
        cancel.check()?;
        projection.elided.insert(
            va,
            if cited.contains(&va) {
                ElisionReason::Folded
            } else {
                ElisionReason::DeadRegister
            },
        );
    }
    Ok(used)
}
