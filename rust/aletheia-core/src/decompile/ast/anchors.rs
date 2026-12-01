//! Resolve a persisted variable anchor against a freshly lowered AST.

use super::{FunctionAst, VarAnchor, VarId};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::Function;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "variable", rename_all = "snake_case")]
pub enum VariableResolution {
    Exact(VarId),
    RecoveredDefinition(VarId),
    Missing,
    Ambiguous,
}

impl FunctionAst {
    /// Prefer the current anchor. A register class may acquire an earlier
    /// definition when reanalysis recovers more code. Match its old defining
    /// instruction through the original lift and the current register flow.
    pub fn resolve_variable(
        &self,
        anchor: VarAnchor,
        original: Option<&Function>,
        cancel: Cancellation<'_>,
    ) -> Result<VariableResolution, Cancelled> {
        cancel.check()?;
        let mut exact = None;
        for (index, variable) in self.variables.iter().enumerate() {
            cancel.check()?;
            if variable.anchor == Some(anchor) && exact.replace(VarId(index as u32)).is_some() {
                return Ok(VariableResolution::Ambiguous);
            }
        }
        if let Some(id) = exact {
            return Ok(VariableResolution::Exact(id));
        }
        let VarAnchor::Register { gpr, first_def_rva } = anchor else {
            return Ok(VariableResolution::Missing);
        };
        let Some(original) = original.filter(|original| original.entry_va == self.entry_va) else {
            return Ok(VariableResolution::Missing);
        };
        let Some(flow) = &self.register_flow else {
            return Ok(VariableResolution::Missing);
        };
        let mut address = None;
        for instruction in &original.instructions {
            cancel.check()?;
            if instruction.source.rva == Some(first_def_rva)
                && address
                    .replace(instruction.source.va)
                    .is_some_and(|previous| previous != instruction.source.va)
            {
                return Ok(VariableResolution::Ambiguous);
            }
        }
        let Some(va) = address else {
            return Ok(VariableResolution::Missing);
        };
        let mut found = None;
        for access in &flow.accesses {
            cancel.check()?;
            if access.va == va
                && access.register == gpr
                && let Some(id) = access.write
                && self.variables.get(id.0 as usize).is_some()
                && found.replace(id).is_some_and(|previous| previous != id)
            {
                return Ok(VariableResolution::Ambiguous);
            }
        }
        Ok(found.map_or(
            VariableResolution::Missing,
            VariableResolution::RecoveredDefinition,
        ))
    }
}
