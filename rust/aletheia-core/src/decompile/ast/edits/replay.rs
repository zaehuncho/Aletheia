use super::{
    CONSTANT_FORMAT_KIND, CommentOutcome, ConstantFormatEdit, ConstantFormatOutcome,
    INSTRUCTION_COMMENT_KIND, InstructionComment, RenameOutcome, RetypeOutcome,
    SavedVariableRetype, VARIABLE_NAME_KIND, VARIABLE_TYPE_KIND, VariableRename, VariableRetype,
    apply_constant_formats, apply_instruction_comments, apply_variable_renames,
    apply_variable_retypes,
};
use crate::analysis::AnalysisError;
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::DecompiledFunction;
use crate::ir::Function;
use crate::journal::{AnnotationKey, ExtEntry, Target, View};
use crate::types::{Lookup, TypeIdentityError, TypeStore};
use serde::{Deserialize, Serialize};

pub const MAX_JOURNAL_EDITS: usize = 512;

/// Materialized annotations for one function in the project's saved sample.
pub struct AstJournal<'a> {
    pub sample_sha256: &'a str,
    pub function_rva: u32,
    pub view: &'a View,
    pub types: &'a TypeStore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanEdit {
    pub key: AnnotationKey,
    pub reason: OrphanReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "outcome", rename_all = "snake_case")]
pub enum OrphanReason {
    SampleMismatch,
    FunctionMismatch,
    Conflict,
    InvalidValue,
    MissingType,
    AmbiguousType,
    TypeResolutionLimit,
    Rename(RenameOutcome),
    Retype(RetypeOutcome),
    Comment(CommentOutcome),
    ConstantFormat(ConstantFormatOutcome),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalReplayReport {
    pub decompiled: DecompiledFunction,
    pub orphan_edits: Vec<OrphanEdit>,
}

pub(crate) struct Replay<'a> {
    types: &'a TypeStore,
    orphan_edits: Vec<OrphanEdit>,
    renames: Vec<(&'a ExtEntry, VariableRename)>,
    retypes: Vec<(&'a ExtEntry, VariableRetype)>,
    comments: Vec<(&'a ExtEntry, InstructionComment)>,
    formats: Vec<(&'a ExtEntry, ConstantFormatEdit)>,
}

impl<'a> Replay<'a> {
    pub(crate) fn collect(
        journal: AstJournal<'a>,
        current_sha256: &str,
        current_rva: u32,
        cancel: Cancellation<'_>,
    ) -> Result<Self, AnalysisError> {
        let AstJournal {
            sample_sha256,
            function_rva,
            view,
            types,
        } = journal;
        let mismatch = if sample_sha256 != current_sha256 {
            Some(OrphanReason::SampleMismatch)
        } else if function_rva != current_rva {
            Some(OrphanReason::FunctionMismatch)
        } else {
            None
        };
        let mut replay = Self {
            types,
            orphan_edits: Vec::new(),
            renames: Vec::new(),
            retypes: Vec::new(),
            comments: Vec::new(),
            formats: Vec::new(),
        };
        let mut count = 0;
        // This list also includes conflicts whose winning head is a deletion.
        for key in &view.conflicted {
            cancel.check()?;
            if let AnnotationKey::Ext { ext, target } = key
                && belongs_to(ext, target, function_rva)
            {
                count_edit(&mut count)?;
                replay.orphan_edits.push(OrphanEdit {
                    key: key.clone(),
                    reason: mismatch.unwrap_or(OrphanReason::Conflict),
                });
            }
        }
        let mut entries = Vec::new();
        for entry in &view.ext {
            cancel.check()?;
            if !belongs_to(&entry.kind, &entry.target, function_rva) {
                continue;
            }
            if entry.conflicted
                && replay.orphan_edits.iter().any(|orphan| {
                    matches!(&orphan.key, AnnotationKey::Ext { ext, target }
                    if *ext == entry.kind && *target == entry.target)
                })
            {
                continue;
            }
            count_edit(&mut count)?;
            entries.push(entry);
        }
        for entry in entries {
            cancel.check()?;
            if let Some(reason) = mismatch.or(entry.conflicted.then_some(OrphanReason::Conflict)) {
                replay.orphan_edits.push(orphan(entry, reason));
                continue;
            }
            match entry.kind.as_str() {
                VARIABLE_NAME_KIND => save(
                    &mut replay.renames,
                    &mut replay.orphan_edits,
                    entry,
                    VariableRename::from_journal(function_rva, entry)
                        .ok_or(OrphanReason::InvalidValue),
                ),
                VARIABLE_TYPE_KIND => save(
                    &mut replay.retypes,
                    &mut replay.orphan_edits,
                    entry,
                    resolve_type(function_rva, entry, types, cancel)?,
                ),
                INSTRUCTION_COMMENT_KIND => save(
                    &mut replay.comments,
                    &mut replay.orphan_edits,
                    entry,
                    InstructionComment::from_journal(function_rva, entry)
                        .ok_or(OrphanReason::InvalidValue),
                ),
                CONSTANT_FORMAT_KIND => save(
                    &mut replay.formats,
                    &mut replay.orphan_edits,
                    entry,
                    ConstantFormatEdit::from_journal(function_rva, entry)
                        .ok_or(OrphanReason::InvalidValue),
                ),
                _ => unreachable!("the function filter selects only registered AST edit kinds"),
            }
        }
        Ok(replay)
    }

    pub(crate) fn track_operands(&self) -> bool {
        !self.formats.is_empty()
    }

    pub(crate) fn apply(
        self,
        mut decompiled: DecompiledFunction,
        original: Option<&Function>,
        cancel: Cancellation<'_>,
    ) -> Result<JournalReplayReport, Cancelled> {
        let Self {
            types,
            mut orphan_edits,
            renames,
            retypes,
            comments,
            formats,
        } = self;
        // Format literals before modifying their rendered offsets. Add type
        // notes after renames so they find the current declaration tokens.
        record(
            &mut orphan_edits,
            formats,
            |edits| apply_constant_formats(&mut decompiled, original, edits, cancel),
            |outcome| match outcome {
                ConstantFormatOutcome::Applied { .. } => None,
                other => Some(OrphanReason::ConstantFormat(other)),
            },
        )?;
        record(
            &mut orphan_edits,
            renames,
            |edits| apply_variable_renames(&mut decompiled, original, edits, cancel),
            |outcome| match outcome {
                RenameOutcome::Applied { .. } => None,
                other => Some(OrphanReason::Rename(other)),
            },
        )?;
        record(
            &mut orphan_edits,
            retypes,
            |edits| apply_variable_retypes(&mut decompiled, original, types, edits, cancel),
            |outcome| match outcome {
                RetypeOutcome::Applied { .. } => None,
                other => Some(OrphanReason::Retype(other)),
            },
        )?;
        record(
            &mut orphan_edits,
            comments,
            |edits| apply_instruction_comments(&mut decompiled, original, edits, cancel),
            |outcome| match outcome {
                CommentOutcome::Applied { .. } => None,
                other => Some(OrphanReason::Comment(other)),
            },
        )?;
        Ok(JournalReplayReport {
            decompiled,
            orphan_edits,
        })
    }
}

fn belongs_to(kind: &str, target: &Target, function_rva: u32) -> bool {
    match (kind, target) {
        (VARIABLE_NAME_KIND | VARIABLE_TYPE_KIND, Target::Function { rva, .. })
        | (
            INSTRUCTION_COMMENT_KIND,
            Target::Instruction {
                function_rva: rva, ..
            },
        )
        | (
            CONSTANT_FORMAT_KIND,
            Target::Operand {
                function_rva: rva, ..
            },
        ) => *rva == function_rva,
        _ => false,
    }
}

fn count_edit(count: &mut usize) -> Result<(), AnalysisError> {
    *count += 1;
    if *count > MAX_JOURNAL_EDITS {
        return Err(AnalysisError::AstJournalEditLimit {
            limit: MAX_JOURNAL_EDITS,
        });
    }
    Ok(())
}

fn orphan(entry: &ExtEntry, reason: OrphanReason) -> OrphanEdit {
    OrphanEdit {
        key: AnnotationKey::Ext {
            ext: entry.kind.clone(),
            target: entry.target.clone(),
        },
        reason,
    }
}

fn save<'a, T>(
    edits: &mut Vec<(&'a ExtEntry, T)>,
    orphans: &mut Vec<OrphanEdit>,
    entry: &'a ExtEntry,
    request: Result<T, OrphanReason>,
) {
    match request {
        Ok(request) => edits.push((entry, request)),
        Err(reason) => orphans.push(orphan(entry, reason)),
    }
}

fn resolve_type(
    function_rva: u32,
    entry: &ExtEntry,
    types: &TypeStore,
    cancel: Cancellation<'_>,
) -> Result<Result<VariableRetype, OrphanReason>, Cancelled> {
    let Some(SavedVariableRetype { anchor, identity }) =
        SavedVariableRetype::from_journal(function_rva, entry)
    else {
        return Ok(Err(OrphanReason::InvalidValue));
    };
    let result = match types.resolve_type_identity(&identity, cancel) {
        Ok(Lookup::Found { selected, .. }) => Ok(VariableRetype {
            anchor,
            ty: selected,
        }),
        Ok(Lookup::Missing) => Err(OrphanReason::MissingType),
        Ok(Lookup::Ambiguous { .. }) => Err(OrphanReason::AmbiguousType),
        Err(TypeIdentityError::Cancelled(error)) => return Err(error),
        Err(TypeIdentityError::Budget) => Err(OrphanReason::TypeResolutionLimit),
        Err(_) => Err(OrphanReason::InvalidValue),
    };
    Ok(result)
}

fn record<T, R>(
    orphans: &mut Vec<OrphanEdit>,
    pending: Vec<(&ExtEntry, T)>,
    apply: impl FnOnce(&[T]) -> Result<Vec<R>, Cancelled>,
    unresolved: impl Fn(R) -> Option<OrphanReason>,
) -> Result<(), Cancelled> {
    if pending.is_empty() {
        return Ok(());
    }
    let (entries, edits): (Vec<_>, Vec<_>) = pending.into_iter().unzip();
    for (entry, outcome) in entries.into_iter().zip(apply(&edits)?) {
        if let Some(reason) = unresolved(outcome) {
            orphans.push(orphan(entry, reason));
        }
    }
    Ok(())
}
