//! Apply analyst edits to an anchored AST view.

use super::{VarAnchor, VarId, VariableResolution};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::DecompiledFunction;
use crate::decompile::{present, render};
use crate::ir::Function;
use crate::journal::{ExtEntry, Target};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

mod annotations;
mod comments;
mod constant_formats;
mod replay;
mod retypes;
pub use comments::{
    CommentOutcome, CommentReport, INSTRUCTION_COMMENT_KIND, InstructionAnchor, InstructionComment,
    MAX_INSTRUCTION_COMMENTS,
};
pub(crate) use comments::{apply_instruction_comments, validate_instruction_comment};
pub use constant_formats::{
    CONSTANT_FORMAT_KIND, ConstantFormat, ConstantFormatEdit, ConstantFormatOutcome,
    ConstantFormatReport, MAX_CONSTANT_FORMATS, OperandAnchor,
};
pub(crate) use constant_formats::{
    CONSTANT_FORMAT_VALUE_CAP, apply_constant_formats, validate_constant_format,
};
pub(crate) use replay::Replay;
pub use replay::{AstJournal, JournalReplayReport, MAX_JOURNAL_EDITS, OrphanEdit, OrphanReason};
pub use retypes::{
    MAX_VARIABLE_RETYPES, RetypeOutcome, RetypeReport, SavedVariableRetype, VARIABLE_TYPE_KIND,
    VariableRetype,
};
pub(crate) use retypes::{VARIABLE_TYPE_VALUE_CAP, apply_variable_retypes, validate_variable_type};

pub const MAX_VARIABLE_RENAMES: usize = 512;
pub const VARIABLE_NAME_KIND: &str = "ast.var_name";
const MAX_NAME_BYTES: usize = 128;
pub(crate) const VARIABLE_NAME_VALUE_CAP: usize = MAX_NAME_BYTES + br#"{"name":""}"#.len();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariableRename {
    pub anchor: VarAnchor,
    pub name: String,
}

impl VariableRename {
    /// Read one settled variable name from a journal's materialized view.
    /// The caller supplies the function RVA in the journal's bound sample.
    pub fn from_journal(function_rva: u32, entry: &ExtEntry) -> Option<Self> {
        if entry.kind != VARIABLE_NAME_KIND || !entry.known || entry.conflicted {
            return None;
        }
        let (rva, anchor) = variable_target(&entry.target)?;
        if rva != function_rva {
            return None;
        }
        Some(Self {
            anchor,
            name: variable_name(&entry.value)?.into(),
        })
    }
}

fn variable_target(target: &Target) -> Option<(u32, VarAnchor)> {
    match *target {
        Target::Function {
            anchor:
                Some(VarAnchor::Argument { position: 0 } | VarAnchor::Stack { width_bits: 0, .. }),
            ..
        } => None,
        Target::Function {
            rva,
            anchor: Some(anchor),
        } => Some((rva, anchor)),
        _ => None,
    }
}

fn valid_identifier(name: &str) -> bool {
    crate::project::is_identifier(name, MAX_NAME_BYTES) && present::identifier(name) == name
}

fn variable_name(value: &serde_json::Value) -> Option<&str> {
    let fields = value.as_object()?;
    if fields.len() != 1 {
        return None;
    }
    fields
        .get("name")?
        .as_str()
        .filter(|name| valid_identifier(name))
}

pub(crate) fn validate_variable_name(
    target: &Target,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    variable_target(target).ok_or("variable name needs a function and a variable anchor")?;
    variable_name(value).ok_or("variable name needs one C identifier")?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RenameOutcome {
    Applied { variable: VarId, occurrences: usize },
    MissingAnchor,
    AmbiguousAnchor,
    InvalidIdentifier,
    RepeatedTarget,
    IdentifierInUse,
    RenderUnavailable,
    DisplayLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameReport {
    pub decompiled: DecompiledFunction,
    pub outcomes: Vec<RenameOutcome>,
}

pub(crate) fn apply_variable_renames(
    view: &mut DecompiledFunction,
    original: Option<&Function>,
    requests: &[VariableRename],
    cancel: Cancellation<'_>,
) -> Result<Vec<RenameOutcome>, Cancelled> {
    if requests.is_empty() {
        return Ok(Vec::new());
    }
    let mut outcomes = vec![RenameOutcome::RenderUnavailable; requests.len()];
    let Some(ast) = view.ast.as_ref().filter(|_| !view.tokens.is_empty()) else {
        return Ok(outcomes);
    };
    let mut protected = HashSet::new();
    for token in &view.tokens {
        cancel.check()?;
        if token.kind == render::TokenKind::Identifier && token.var.is_none() {
            protected.insert(&view.source[token.start..token.start + token.len]);
        }
    }
    let owners: HashMap<_, _> = ast
        .variables
        .iter()
        .enumerate()
        .map(|(index, variable)| (variable.name.as_str(), VarId(index as u32)))
        .collect();
    let mut assignments = vec![None; requests.len()];
    let mut target_counts = HashMap::new();
    for (index, request) in requests.iter().enumerate() {
        cancel.check()?;
        let name = request.name.as_str();
        if !valid_identifier(name) {
            outcomes[index] = RenameOutcome::InvalidIdentifier;
            continue;
        }
        let id = match ast.resolve_variable(request.anchor, original, cancel)? {
            VariableResolution::Exact(id) | VariableResolution::RecoveredDefinition(id) => id,
            VariableResolution::Missing => {
                outcomes[index] = RenameOutcome::MissingAnchor;
                continue;
            }
            VariableResolution::Ambiguous => {
                outcomes[index] = RenameOutcome::AmbiguousAnchor;
                continue;
            }
        };
        assignments[index] = Some(id);
        *target_counts.entry(id).or_insert(0usize) += 1;
    }
    let mut name_counts = HashMap::new();
    for (index, assignment) in assignments.iter_mut().enumerate() {
        let Some(id) = *assignment else { continue };
        let name = requests[index].name.as_str();
        if target_counts[&id] > 1 {
            outcomes[index] = RenameOutcome::RepeatedTarget;
        } else if protected.contains(name) {
            outcomes[index] = RenameOutcome::IdentifierInUse;
        } else {
            *name_counts.entry(name).or_insert(0usize) += 1;
            continue;
        }
        *assignment = None;
    }
    for (index, assignment) in assignments.iter_mut().enumerate() {
        if assignment.is_some() && name_counts[requests[index].name.as_str()] > 1 {
            outcomes[index] = RenameOutcome::IdentifierInUse;
            *assignment = None;
        }
    }
    let accepted = loop {
        cancel.check()?;
        let changing: HashMap<_, _> = assignments
            .iter()
            .enumerate()
            .filter_map(|(index, assignment)| assignment.map(|id| (id, index)))
            .collect();
        let mut removed = false;
        for (index, assignment) in assignments.iter_mut().enumerate() {
            let Some(id) = *assignment else { continue };
            if owners
                .get(requests[index].name.as_str())
                .is_some_and(|owner| *owner != id && !changing.contains_key(owner))
            {
                *assignment = None;
                outcomes[index] = RenameOutcome::IdentifierInUse;
                removed = true;
            }
        }
        // A failed rename leaves its original identifier occupied. Resolve
        // those dependencies while allowing a set of names to swap together.
        if !removed {
            break changing;
        }
    };
    if accepted.is_empty() {
        return Ok(outcomes);
    }
    let mut edited = ast.clone();
    for (&id, &index) in &accepted {
        edited.variables[id.0 as usize]
            .name
            .clone_from(&requests[index].name);
    }
    let mut source = String::with_capacity(view.source.len());
    let mut tokens = view.tokens.clone();
    let mut occurrences = vec![0; requests.len()];
    let mut previous_end = 0;
    for (original, token) in view.tokens.iter().zip(&mut tokens) {
        cancel.check()?;
        source.push_str(&view.source[previous_end..original.start]);
        token.start = source.len();
        previous_end = original.start + original.len;
        let text = if let Some(index) = original.var.and_then(|id| accepted.get(&id)).copied() {
            occurrences[index] += 1;
            &requests[index].name
        } else {
            &view.source[original.start..previous_end]
        };
        source.push_str(text);
        token.len = text.len();
    }
    source.push_str(&view.source[previous_end..]);
    if source.len() > render::MAX_OUTPUT_BYTES
        || !render::fits_json_budget(&edited, cancel)?
        || !render::fits_json_budget(&tokens, cancel)?
    {
        for index in accepted.into_values() {
            outcomes[index] = RenameOutcome::DisplayLimit;
        }
        return Ok(outcomes);
    }
    for (id, index) in accepted {
        outcomes[index] = RenameOutcome::Applied {
            variable: id,
            occurrences: occurrences[index],
        };
    }
    view.source = source;
    view.ast = Some(edited);
    view.tokens = tokens;
    Ok(outcomes)
}
