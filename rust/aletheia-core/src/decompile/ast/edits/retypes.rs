//! Resolve analyst type hints through the currently loaded type store.

use super::annotations::{Annotation, insert_annotations};
use super::variable_target;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{self, VarAnchor, VarId, VariableResolution};
use crate::decompile::{DecompiledFunction, render};
use crate::ir::Function;
use crate::journal::{ExtEntry, Target};
use crate::types::{self, TypeIdentity, TypeIdentityError, TypeRef, TypeStore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_VARIABLE_RETYPES: usize = 512;
pub const VARIABLE_TYPE_KIND: &str = "ast.var_type";
// A name byte can expand to six bytes as a JSON escape. The allowance
// covers the enclosing fields, including the architecture and digest.
pub(crate) const VARIABLE_TYPE_VALUE_CAP: usize = 6 * TypeIdentity::MAX_NAME_BYTES + 256;

/// A type selected from a live store. TypeRef indices are scoped to that
/// store's current library assignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariableRetype {
    pub anchor: VarAnchor,
    pub ty: TypeRef,
}

impl VariableRetype {
    /// Capture the selected type as an identity suitable for a saved edit.
    pub fn identify(
        self,
        store: &TypeStore,
        cancel: Cancellation<'_>,
    ) -> Result<SavedVariableRetype, TypeIdentityError> {
        Ok(SavedVariableRetype {
            anchor: self.anchor,
            identity: store.type_identity(self.ty, cancel)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedVariableRetype {
    pub anchor: VarAnchor,
    pub identity: TypeIdentity,
}

impl SavedVariableRetype {
    /// Read one settled type edit for a function in the journal's bound sample.
    pub fn from_journal(function_rva: u32, entry: &ExtEntry) -> Option<Self> {
        if entry.kind != VARIABLE_TYPE_KIND || !entry.known || entry.conflicted {
            return None;
        }
        let (rva, anchor) = variable_target(&entry.target)?;
        if rva != function_rva {
            return None;
        }
        Some(Self {
            anchor,
            identity: type_value(&entry.value)?,
        })
    }
}

fn type_value(value: &serde_json::Value) -> Option<TypeIdentity> {
    let fields = value.as_object()?;
    if fields.len() != 1 {
        return None;
    }
    let identity = TypeIdentity::deserialize(fields.get("type")?).ok()?;
    identity.is_valid().then_some(identity)
}

pub(crate) fn validate_variable_type(
    target: &Target,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    variable_target(target).ok_or("variable type needs a function and a variable anchor")?;
    type_value(value).ok_or("variable type needs one valid type identity")?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RetypeOutcome {
    Applied {
        variable: VarId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        annotation_line: Option<usize>,
    },
    MissingAnchor,
    AmbiguousAnchor,
    RepeatedTarget,
    MissingType,
    UnprintableType,
    RenderUnavailable,
    DisplayLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetypeReport {
    pub decompiled: DecompiledFunction,
    pub outcomes: Vec<RetypeOutcome>,
}

pub(crate) fn apply_variable_retypes(
    view: &mut DecompiledFunction,
    original: Option<&Function>,
    store: &TypeStore,
    requests: &[VariableRetype],
    cancel: Cancellation<'_>,
) -> Result<Vec<RetypeOutcome>, Cancelled> {
    let mut outcomes = vec![RetypeOutcome::RenderUnavailable; requests.len()];
    if requests.is_empty() {
        return Ok(outcomes);
    }
    let Some(ast) = view.ast.as_ref() else {
        return Ok(outcomes);
    };
    let mut resolved = Vec::new();
    let mut counts = HashMap::new();
    for (index, request) in requests.iter().enumerate() {
        cancel.check()?;
        match ast.resolve_variable(request.anchor, original, cancel)? {
            VariableResolution::Exact(id) | VariableResolution::RecoveredDefinition(id) => {
                resolved.push((index, id));
                *counts.entry(id).or_insert(0usize) += 1;
            }
            VariableResolution::Missing => outcomes[index] = RetypeOutcome::MissingAnchor,
            VariableResolution::Ambiguous => outcomes[index] = RetypeOutcome::AmbiguousAnchor,
        }
    }
    if resolved.is_empty() {
        return Ok(outcomes);
    }
    let mut edited = ast.clone();
    let mut labels = Vec::new();
    let mut accepted = Vec::new();
    let mut display_bytes = 0;
    for (index, id) in resolved {
        cancel.check()?;
        let ty = requests[index].ty;
        if counts[&id] > 1 {
            outcomes[index] = RetypeOutcome::RepeatedTarget;
            continue;
        }
        let display = match types::print::declaration(store, ty, None) {
            Ok(display) => display,
            Err(types::print::PrintError::Missing(_)) => {
                outcomes[index] = RetypeOutcome::MissingType;
                continue;
            }
            Err(types::print::PrintError::Budget) => {
                outcomes[index] = RetypeOutcome::DisplayLimit;
                continue;
            }
            Err(_) => {
                outcomes[index] = RetypeOutcome::UnprintableType;
                continue;
            }
        };
        if display_bytes + display.len() > render::MAX_OUTPUT_BYTES {
            outcomes[index] = RetypeOutcome::DisplayLimit;
            continue;
        }
        display_bytes += display.len();
        let variable = &mut edited.variables[id.0 as usize];
        labels.push(format!("Analyst type for {} is {display}", variable.name));
        variable.ty = Some(ast::TypeRef {
            library: ty.library.0,
            id: ty.id.0,
            display: Some(display),
        });
        accepted.push((index, id));
    }
    if accepted.is_empty() {
        return Ok(outcomes);
    }
    if !render::fits_json_budget(&edited, cancel)? {
        for (index, _) in accepted {
            outcomes[index] = RetypeOutcome::DisplayLimit;
        }
        return Ok(outcomes);
    }

    let mut wanted: HashMap<_, _> = accepted
        .iter()
        .enumerate()
        .map(|(position, &(_, id))| (id, position))
        .collect();
    let mut annotations = Vec::new();
    let mut positions = Vec::new();
    let mut line_ends = view.source.match_indices('\n').map(|(at, _)| at).peekable();
    let mut line = 1usize;
    for token in &view.tokens {
        cancel.check()?;
        while line_ends.next_if(|&end| end < token.start).is_some() {
            line += 1;
        }
        if token.kind == render::TokenKind::Identifier
            && let Some(position) = token.var.and_then(|id| wanted.remove(&id))
        {
            // Parameter identifiers are on the header. Place their notes
            // inside the function before its first existing body line.
            annotations.push(Annotation {
                line: line.max(2),
                text: &labels[position],
                address: None,
                stmt: token.stmt,
                expr: token.expr,
            });
            positions.push(position);
            if wanted.is_empty() {
                break;
            }
        }
    }
    let Some(lines) = insert_annotations(view, &annotations, cancel)? else {
        for (index, _) in accepted {
            outcomes[index] = RetypeOutcome::DisplayLimit;
        }
        return Ok(outcomes);
    };
    for &(index, variable) in &accepted {
        outcomes[index] = RetypeOutcome::Applied {
            variable,
            annotation_line: None,
        };
    }
    for (position, line) in positions.into_iter().zip(lines) {
        let (index, variable) = accepted[position];
        outcomes[index] = RetypeOutcome::Applied {
            variable,
            annotation_line: Some(line),
        };
    }
    view.ast = Some(edited);
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchId;
    use crate::journal::{self, ActorId, AnnotationKey, Op, OpId, Origin, Reason, Value, kinds};
    use serde_json::json;

    #[test]
    fn journal_cap_allows_the_most_escaped_valid_name() {
        let identity = TypeIdentity {
            version: types::TYPE_IDENTITY_VERSION,
            arch: ArchId::Aarch64,
            name: Some("\0".repeat(TypeIdentity::MAX_NAME_BYTES)),
            sha256: "0".repeat(64),
        };
        let op = |seq, value| Op {
            id: OpId {
                actor: ActorId([0x31; 16]),
                seq,
            },
            lamport: u64::from(seq),
            parents: Vec::new(),
            key: AnnotationKey::Ext {
                ext: VARIABLE_TYPE_KIND.into(),
                target: Target::Function {
                    rva: 0x1000,
                    anchor: Some(VarAnchor::Argument { position: 1 }),
                },
            },
            value: Some(Value::Ext(value)),
            origin: Origin::Manual,
            confidence: None,
            wall_time: None,
            signature: None,
        };
        let valid = [op(1, json!({"type":identity}))];
        let too_large = [op(
            2,
            json!({"type":{"name":"x".repeat(VARIABLE_TYPE_VALUE_CAP)}}),
        )];
        let merged = journal::merge(&valid, &too_large, kinds::KNOWN, Cancellation::NEVER).unwrap();
        assert_eq!(
            merged.report.rejected,
            [journal::Rejection {
                id: too_large[0].id,
                reason: Reason::ValueTooLarge
            }]
        );
        let [entry] = merged.view.ext.as_slice() else {
            panic!("expected the maximum-length type identity");
        };
        assert_eq!(
            SavedVariableRetype::from_journal(0x1000, entry)
                .unwrap()
                .identity,
            identity
        );
    }
}
