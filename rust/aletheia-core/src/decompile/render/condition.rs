use super::{Rendered, c};
use crate::decompile::ast::{
    BinaryOperator, ExprId, ExprKind, FunctionAst, NativeIntrinsic, StmtId, UnaryOperator,
};

#[derive(Clone, Copy)]
pub(super) enum Rendering<'a> {
    Evidence(&'a dyn Fn(u64) -> Option<String>),
    C(&'a c::Projection),
}

enum Part {
    Test(ExprId, bool),
    Effect(ExprId),
    Text(&'static str),
    NewLine(&'static str),
}

/// Render the logical tree iteratively. Line splits give the condition and
/// each lazy flag definition a distinct source location and expression token.
pub(super) fn header(
    out: &mut Rendered,
    ast: &FunctionAst,
    stmt: StmtId,
    cond: ExprId,
    indent: usize,
    (prefix, suffix): (&str, &str),
    rendering: Rendering<'_>,
) {
    let c = match rendering {
        Rendering::Evidence(_) => None,
        Rendering::C(projection) => Some(projection),
    };
    let mut pending = vec![Part::Test(cond, false)];
    let mut text = prefix.to_owned();
    let mut line_indent = indent;
    let mut expr = cond;
    let mut va = ast.stmts[stmt.0 as usize]
        .origins
        .first()
        .map(|origin| origin.va);
    while let Some(part) = pending.pop() {
        match part {
            Part::Test(id, negated) => {
                let node = &ast.exprs[id.0 as usize];
                match &node.kind {
                    ExprKind::Intrinsic {
                        evidence: Some(evidence),
                        native,
                        ..
                    } => {
                        let site = node.origins.first().map(|origin| origin.va);
                        let inverse = match (rendering, native) {
                            (
                                Rendering::Evidence(invert),
                                Some(NativeIntrinsic::Branch {
                                    predicate: Some(_), ..
                                }),
                            ) if negated => site.and_then(invert),
                            (Rendering::C(projection), _) if negated => projection
                                .text(id)
                                .and_then(negated_identifier)
                                .map(str::to_owned),
                            _ => None,
                        };
                        if let Some(inverse) = inverse {
                            text.push_str(&inverse);
                        } else {
                            if negated {
                                text.push_str("!(");
                            }
                            text.push_str(match rendering {
                                Rendering::Evidence(_) => evidence,
                                Rendering::C(c) => {
                                    c.text(id).expect("the C projection covers each condition")
                                }
                            });
                            if negated {
                                text.push(')');
                            }
                        }
                        expr = id;
                        va = site.or(va);
                    }
                    ExprKind::Unary {
                        op: UnaryOperator::LogicalNot,
                        a,
                    } => {
                        pending.push(Part::Test(*a, !negated));
                    }
                    ExprKind::Binary {
                        op: op @ (BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr),
                        a,
                        b,
                    } => {
                        let and = (*op == BinaryOperator::LogicalAnd) != negated;
                        text.push('(');
                        pending.push(Part::Text(")"));
                        pending.push(Part::Test(*b, negated));
                        pending.push(Part::NewLine(if and { "&& " } else { "|| " }));
                        pending.push(Part::Test(*a, negated));
                    }
                    ExprKind::Comma(items) => {
                        let (last, effects) = items
                            .split_last()
                            .expect("the comma expression ends in a condition");
                        let visible =
                            |effect| c.is_none_or(|projection| projection.text(effect).is_some());
                        if !effects.iter().copied().any(visible) {
                            pending.push(Part::Test(*last, negated));
                            continue;
                        }
                        text.push('(');
                        pending.push(Part::Text(")"));
                        pending.push(Part::Test(*last, negated));
                        for effect in effects
                            .iter()
                            .rev()
                            .copied()
                            .filter(|&effect| visible(effect))
                        {
                            pending.push(Part::NewLine(""));
                            pending.push(Part::Effect(effect));
                        }
                    }
                    _ => unreachable!("native condition nodes use recorded evidence"),
                }
            }
            Part::Effect(id) => {
                let node = &ast.exprs[id.0 as usize];
                let ExprKind::Intrinsic {
                    evidence: Some(evidence),
                    ..
                } = &node.kind
                else {
                    unreachable!("the condition effect is a comparison");
                };
                let evidence = c.map_or(evidence.as_str(), |projection| {
                    projection
                        .text(id)
                        .expect("only visible C effects are queued")
                });
                text.push_str(evidence.strip_suffix(';').unwrap_or(evidence));
                text.push(',');
                expr = id;
                va = node.origins.first().map(|origin| origin.va);
            }
            Part::Text(part) => text.push_str(part),
            Part::NewLine(prefix) => {
                if !out.write_line(line_indent, &text, va, Some(stmt), Some(expr)) {
                    return;
                }
                line_indent = indent + 1;
                text.clear();
                text.push_str(prefix);
                va = None;
            }
        }
    }
    text.push_str(suffix);
    out.write_line(line_indent, &text, va, Some(stmt), Some(expr));
}

fn negated_identifier(text: &str) -> Option<&str> {
    let identifier = text.strip_prefix('!')?;
    let mut bytes = identifier.bytes();
    (bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some(identifier)
}
