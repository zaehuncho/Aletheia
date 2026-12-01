use crate::decompile::ast::{ExprId, StmtId, VarId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenKind {
    Keyword,
    Identifier,
    Number,
    String,
    Comment,
    Punctuation,
}

pub(super) struct LiteralLink {
    pub(super) va: u64,
    pub(super) comment: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    /// UTF-8 byte offset and length in the rendered source.
    pub start: usize,
    pub len: usize,
    pub kind: TokenKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stmt: Option<StmtId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expr: Option<ExprId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var: Option<VarId>,
    /// Image data or a contributing instruction referenced by an annotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_va: Option<u64>,
    /// The decoded immediate displayed by this token, when requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operand: Option<super::OperandLink>,
}

pub(super) fn append(
    tokens: &mut Vec<Token>,
    text: &str,
    offset: usize,
    stmt: Option<StmtId>,
    expr: Option<ExprId>,
    in_comment: &mut bool,
    limit: usize,
) -> bool {
    let mut chars = text.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        let kind = match ch {
            ch if *in_comment => {
                let closed = ch == '*' && chars.next_if(|&(_, ch)| ch == '/').is_some();
                *in_comment = !(closed || end_block_comment(&mut chars));
                TokenKind::Comment
            }
            ch if ch.is_whitespace() => continue,
            '/' if chars.next_if(|&(_, ch)| ch == '/').is_some() => {
                while chars.next_if(|&(_, ch)| ch != '\n').is_some() {}
                TokenKind::Comment
            }
            '/' if chars.next_if(|&(_, ch)| ch == '*').is_some() => {
                *in_comment = !end_block_comment(&mut chars);
                TokenKind::Comment
            }
            quote @ ('"' | '\'') => {
                while let Some((_, ch)) = chars.next() {
                    if ch == quote {
                        break;
                    }
                    if ch == '\\' {
                        chars.next();
                    }
                }
                TokenKind::String
            }
            ch if ch.is_ascii_digit() => {
                while chars
                    .next_if(|&(_, ch)| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.'))
                    .is_some()
                {}
                TokenKind::Number
            }
            ch if ch == '_' || ch.is_alphabetic() => {
                while chars
                    .next_if(|&(_, ch)| ch == '_' || ch.is_alphanumeric())
                    .is_some()
                {}
                let end = chars.peek().map_or(text.len(), |&(at, _)| at);
                match &text[start..end] {
                    "if" | "else" | "while" | "do" | "for" | "switch" | "case" | "default"
                    | "break" | "continue" | "goto" | "return" | "try" | "catch" | "const"
                    | "void" | "int" | "float" | "double" | "true" | "false" => TokenKind::Keyword,
                    _ => TokenKind::Identifier,
                }
            }
            _ => TokenKind::Punctuation,
        };
        let end = chars.peek().map_or(text.len(), |&(at, _)| at);
        if tokens.len() >= limit {
            return false;
        }
        tokens.push(Token {
            start: start + offset,
            len: end - start,
            kind,
            stmt,
            expr,
            var: None,
            target_va: None,
            operand: None,
        });
    }
    true
}

fn end_block_comment(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) -> bool {
    while let Some((_, ch)) = chars.next() {
        if ch == '*' && chars.next_if(|&(_, ch)| ch == '/').is_some() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_spans_keep_quoted_and_commented_control_flow_separate() {
        let text = r#"  if (é == 0x14) goto L_10; /* goto L_20; */ "雪\"goto" // goto L_30"#;
        let mut tokens = Vec::new();
        assert!(append(
            &mut tokens,
            text,
            20,
            Some(StmtId(3)),
            Some(ExprId(9)),
            &mut false,
            usize::MAX,
        ));
        let slices = tokens
            .iter()
            .map(|token| {
                let start = token.start - 20;
                (token.kind, &text[start..start + token.len])
            })
            .collect::<Vec<_>>();
        assert!(slices.contains(&(TokenKind::Identifier, "é")));
        assert!(slices.contains(&(TokenKind::Number, "0x14")));
        assert!(slices.contains(&(TokenKind::String, r#""雪\"goto""#)));
        assert!(slices.contains(&(TokenKind::Comment, "/* goto L_20; */")));
        assert!(slices.contains(&(TokenKind::Comment, "// goto L_30")));
        assert_eq!(
            slices
                .iter()
                .filter(|&&pair| pair == (TokenKind::Keyword, "goto"))
                .count(),
            1
        );
        assert!(
            tokens
                .iter()
                .all(|token| token.stmt == Some(StmtId(3)) && token.expr == Some(ExprId(9)))
        );
    }

    #[test]
    fn block_comment_state_spans_evidence_lines() {
        let mut tokens = Vec::new();
        let mut in_comment = false;
        assert!(append(
            &mut tokens,
            "/* SEH scopes",
            0,
            None,
            None,
            &mut in_comment,
            10
        ));
        assert!(in_comment);
        assert!(append(
            &mut tokens,
            " * __try */ return;",
            14,
            None,
            None,
            &mut in_comment,
            10
        ));
        assert!(!in_comment);
        assert_eq!(
            tokens.iter().map(|token| token.kind).collect::<Vec<_>>(),
            [
                TokenKind::Comment,
                TokenKind::Comment,
                TokenKind::Keyword,
                TokenKind::Punctuation
            ]
        );
    }
}
