use super::{Rendered, Token, TokenKind, c};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{ExprKind, FunctionAst, NativeIntrinsic, edits::OperandAnchor};
use crate::disasm;
use crate::ir::{self, Operation, Source, Value, Width};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperandLink {
    pub anchor: OperandAnchor,
    pub width: Width,
}

#[derive(Clone, Copy)]
pub(super) struct OperandDisplay {
    va: u64,
    link: OperandLink,
    bits: u64,
}

impl OperandDisplay {
    pub(super) fn new(source: Source, operand: u8, value: Value) -> Option<Self> {
        let Value::Immediate { width, bits } = value else {
            return None;
        };
        Some(Self {
            va: source.va,
            link: OperandLink {
                anchor: OperandAnchor {
                    rva: source.rva?,
                    operand,
                },
                width,
            },
            bits: bits & width.mask(),
        })
    }

    fn confirmed(self, decoded: &[disasm::Instruction]) -> bool {
        let Ok(index) = decoded.binary_search_by_key(&self.va, |instruction| instruction.address)
        else {
            return false;
        };
        ir::immediate_operand(&decoded[index], self.link.anchor.operand)
            == Some(Value::Immediate {
                width: self.link.width,
                bits: self.bits,
            })
    }
}

fn evidence(kind: &ExprKind) -> Option<OperandDisplay> {
    let ExprKind::Intrinsic {
        native: Some(NativeIntrinsic::IntegerEffect { source, operation }),
        ..
    } = kind
    else {
        return None;
    };
    // These Evidence forms print their operands directly. Folded expressions
    // and synthesized case values have separate origins and no editable literal.
    let (index, value) = match **operation {
        Operation::Move { source, .. } | Operation::Update { source, .. } => (1, source),
        Operation::Compare { right, .. } => (1, right),
        Operation::Multiply { right, .. } => (2, right),
        _ => return None,
    };
    OperandDisplay::new(*source, index, value)
}

pub(super) fn link(
    out: &mut Rendered,
    ast: &FunctionAst,
    projection: Option<&c::Projection>,
    decoded: &[disasm::Instruction],
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut start = 0;
    let mut tokens = out.tokens.as_mut_slice();
    for line in out.source.text.split_inclusive('\n') {
        cancel.check()?;
        let end = start + line.len();
        let count = tokens.partition_point(|token| token.start < end);
        let (line_tokens, remaining) = tokens.split_at_mut(count);
        tokens = remaining;
        for group in line_tokens.chunk_by_mut(|a, b| a.expr == b.expr) {
            let Some(id) = group[0].expr else { continue };
            let display = match projection {
                Some(c) => match c.operands.get(&id).map(Vec::as_slice) {
                    Some([display]) => Some(*display),
                    _ => None,
                },
                None => evidence(&ast.exprs[id.0 as usize].kind),
            };
            if let Some(display) = display.filter(|display| display.confirmed(decoded)) {
                link_unique(group, line, start, display, projection.is_some());
            }
        }
        start = end;
    }
    Ok(())
}

fn link_unique(tokens: &mut [Token], line: &str, start: usize, display: OperandDisplay, c: bool) {
    let bits = display.bits;
    let (literal, cast) = if c {
        (
            format!("{bits:#x}ULL"),
            format!("(uint{}_t)", display.link.width.bits()),
        )
    } else {
        (format!("{bits:#x}"), String::new())
    };
    let mut matches = tokens.iter_mut().filter(|token| {
        let offset = token.start - start;
        token.kind == TokenKind::Number
            && line[offset..offset + token.len] == literal
            && line[..offset].ends_with(&cast)
    });
    if let Some(token) = matches.next()
        && matches.next().is_none()
    {
        token.operand = Some(display.link);
    }
}
