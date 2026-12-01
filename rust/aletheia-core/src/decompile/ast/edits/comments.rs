//! Present comments on rendered lines linked to original instructions.

use super::annotations::{Annotation, insert_annotations};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::DecompiledFunction;
use crate::decompile::ast::{ExprId, Origin, Role, StmtId};
use crate::ir::Function;
use crate::journal::{ExtEntry, Target};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_INSTRUCTION_COMMENTS: usize = 512;
pub const INSTRUCTION_COMMENT_KIND: &str = "ast.comment";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionAnchor {
    pub rva: u32,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionComment {
    pub anchor: InstructionAnchor,
    pub text: String,
}

impl InstructionComment {
    /// Read one settled comment for a function in the journal's bound sample.
    pub fn from_journal(function_rva: u32, entry: &ExtEntry) -> Option<Self> {
        if entry.kind != INSTRUCTION_COMMENT_KIND || !entry.known || entry.conflicted {
            return None;
        }
        let Target::Instruction {
            function_rva: target,
            rva,
            role,
        } = entry.target
        else {
            return None;
        };
        (target == function_rva).then_some(())?;
        Some(Self {
            anchor: InstructionAnchor { rva, role },
            text: comment_text(&entry.value)?.into(),
        })
    }
}

fn comment_text(value: &serde_json::Value) -> Option<&str> {
    let fields = value.as_object()?;
    if fields.len() != 1 {
        return None;
    }
    fields
        .get("text")?
        .as_str()
        .filter(|text| crate::project::valid_comment(text))
}

pub(crate) fn validate_instruction_comment(
    target: &Target,
    value: &serde_json::Value,
) -> Result<(), &'static str> {
    if !matches!(target, Target::Instruction { .. }) {
        return Err("AST comment needs an instruction anchor");
    }
    comment_text(value).ok_or("AST comment needs one bounded text field")?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CommentOutcome {
    Applied { line: usize },
    InvalidText,
    RepeatedTarget,
    MissingInstruction,
    UnrenderedAnchor,
    RenderUnavailable,
    DisplayLimit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentReport {
    pub decompiled: DecompiledFunction,
    pub outcomes: Vec<CommentOutcome>,
}

struct Placement {
    index: usize,
    line: usize,
    address: u64,
    stmt: Option<StmtId>,
    expr: Option<ExprId>,
}

pub(crate) fn apply_instruction_comments(
    view: &mut DecompiledFunction,
    original: Option<&Function>,
    requests: &[InstructionComment],
    cancel: Cancellation<'_>,
) -> Result<Vec<CommentOutcome>, Cancelled> {
    let mut outcomes = vec![CommentOutcome::RenderUnavailable; requests.len()];
    if requests.is_empty() {
        return Ok(outcomes);
    }
    let Some(ast) = view.ast.as_ref().filter(|_| !view.tokens.is_empty()) else {
        return Ok(outcomes);
    };
    let Some(original) = original.filter(|function| function.entry_va == ast.entry_va) else {
        return Ok(outcomes);
    };
    let mut addresses = HashMap::new();
    for instruction in &original.instructions {
        cancel.check()?;
        if let Some(rva) = instruction.source.rva {
            addresses.insert(rva, instruction.source.va);
        }
    }
    let mut counts = HashMap::new();
    for request in requests {
        if crate::project::valid_comment(&request.text) {
            *counts.entry(request.anchor).or_insert(0usize) += 1;
        }
    }
    let mut wanted = HashMap::new();
    for (index, request) in requests.iter().enumerate() {
        cancel.check()?;
        outcomes[index] = if !crate::project::valid_comment(&request.text) {
            CommentOutcome::InvalidText
        } else if counts[&request.anchor] > 1 {
            CommentOutcome::RepeatedTarget
        } else if let Some(&va) = addresses.get(&request.anchor.rva) {
            wanted.insert((va, request.anchor.role), index);
            CommentOutcome::UnrenderedAnchor
        } else {
            CommentOutcome::MissingInstruction
        };
    }
    if wanted.is_empty() {
        return Ok(outcomes);
    }

    let mut line_ends = view.source.match_indices('\n').map(|(at, _)| at).peekable();
    let mut line = 1;
    let mut seen_stmts = vec![false; ast.stmts.len()];
    let mut seen_exprs = vec![false; ast.exprs.len()];
    let mut placements = Vec::new();
    for token in &view.tokens {
        cancel.check()?;
        while line_ends.next_if(|&end| end < token.start).is_some() {
            line += 1;
        }
        // The first token for a node identifies its earliest displayed line.
        // Removing a key chooses one line even for a duplicated statement.
        let mut locate = |origins: &[Origin], stmt, expr| {
            for &Origin { va, role } in origins {
                if let Some(index) = wanted.remove(&(va, role)) {
                    placements.push(Placement {
                        index,
                        line,
                        address: va,
                        stmt,
                        expr,
                    });
                }
            }
        };
        if let Some(id) = token.stmt
            && !std::mem::replace(&mut seen_stmts[id.0 as usize], true)
        {
            locate(&ast.stmts[id.0 as usize].origins, Some(id), None);
        }
        if let Some(id) = token.expr
            && !std::mem::replace(&mut seen_exprs[id.0 as usize], true)
        {
            locate(&ast.exprs[id.0 as usize].origins, token.stmt, Some(id));
        }
        if wanted.is_empty() {
            break;
        }
    }
    if placements.is_empty() {
        return Ok(outcomes);
    }
    placements.sort_unstable_by_key(|placement| placement.index);
    let annotations: Vec<_> = placements
        .iter()
        .map(|placement| Annotation {
            line: placement.line,
            text: &requests[placement.index].text,
            address: Some(placement.address),
            stmt: placement.stmt,
            expr: placement.expr,
        })
        .collect();
    let lines = insert_annotations(view, &annotations, cancel)?;
    for (index, placement) in placements.iter().enumerate() {
        outcomes[placement.index] = lines
            .as_ref()
            .map_or(CommentOutcome::DisplayLimit, |lines| {
                CommentOutcome::Applied { line: lines[index] }
            });
    }
    Ok(outcomes)
}
