//! Insert presentation-only comments and adjust source links.

use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{ExprId, StmtId};
use crate::decompile::{DecompiledFunction, SourceLocation, present, render};

pub(super) struct Annotation<'a> {
    pub(super) line: usize,
    pub(super) text: &'a str,
    pub(super) address: Option<u64>,
    pub(super) stmt: Option<StmtId>,
    pub(super) expr: Option<ExprId>,
}

/// Return the final line of each annotation in input order, or decline the
/// insertion if the edited report would exceed the rendering budget.
pub(super) fn insert_annotations(
    view: &mut DecompiledFunction,
    annotations: &[Annotation<'_>],
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<usize>>, Cancelled> {
    if annotations.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if view.tokens.len() + annotations.len() > render::MAX_TOKENS {
        return Ok(None);
    }
    let mut source = String::with_capacity(view.source.len());
    let mut tokens = Vec::with_capacity(view.tokens.len() + annotations.len());
    let mut locations = Vec::with_capacity(view.source_locations.len() + annotations.len());
    let mut annotation_lines = vec![0; annotations.len()];
    let mut original_tokens = view.tokens.iter().copied().peekable();
    let mut original_locations = view.source_locations.iter().copied().peekable();
    let mut ordered: Vec<_> = annotations.iter().enumerate().collect();
    ordered.sort_unstable_by_key(|(index, annotation)| (annotation.line, *index));
    let mut pending = ordered.into_iter().peekable();
    let mut original_start = 0;
    let mut inserted = 0;

    for (index, text) in view.source.split_inclusive('\n').enumerate() {
        cancel.check()?;
        let line = index + 1;
        while let Some((index, annotation)) = pending.next_if(|(_, item)| item.line == line) {
            let indent = text.len() - text.trim_start_matches([' ', '\t']).len();
            source.push_str(&text[..indent]);
            let comment = format!("/* {} */", present::comment_text(annotation.text));
            tokens.push(render::Token {
                operand: None,
                start: source.len(),
                len: comment.len(),
                kind: render::TokenKind::Comment,
                stmt: annotation.stmt,
                expr: annotation.expr,
                var: None,
                target_va: annotation.address,
            });
            source.push_str(&comment);
            source.push('\n');
            let comment_line = line + inserted;
            if let Some(address) = annotation.address {
                locations.push(SourceLocation {
                    line: comment_line,
                    address,
                });
            }
            annotation_lines[index] = comment_line;
            inserted += 1;
        }
        let shift = source.len() - original_start;
        source.push_str(text);
        original_start += text.len();
        while let Some(mut token) = original_tokens.next_if(|token| token.start < original_start) {
            token.start += shift;
            tokens.push(token);
        }
        while let Some(mut location) = original_locations.next_if(|location| location.line == line)
        {
            location.line += inserted;
            locations.push(location);
        }
        if source.len() > render::MAX_OUTPUT_BYTES || line + inserted > render::MAX_OUTPUT_LINES {
            return Ok(None);
        }
    }
    if pending.peek().is_some() || !render::fits_json_budget(&tokens, cancel)? {
        return Ok(None);
    }
    view.source = source;
    view.tokens = tokens;
    view.source_locations = locations;
    Ok(Some(annotation_lines))
}
