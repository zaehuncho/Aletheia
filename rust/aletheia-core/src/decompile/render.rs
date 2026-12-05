//! Render the native AST with instruction-linked text and tokens.

use super::MappedSource;
use super::ast::{
    Case, ExceptionFilter, ExprId, ExprKind, FallbackReason, FunctionAst, Handler, HandlerKind,
    LabelId, NativeIntrinsic, Role, StmtId, StmtKind, TypeRef,
};
use crate::cancellation::{Cancellation, Cancelled};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Write};

pub(super) mod c;
pub(crate) use c::image::Image;
pub(crate) use c::imports::frame_contract;
mod condition;
mod modeled_strings;
mod operands;
mod tokens;

pub use operands::OperandLink;
pub use tokens::{Token, TokenKind};

pub(super) const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
pub(super) const MAX_OUTPUT_LINES: usize = 100_000;
pub(super) const MAX_TOKENS: usize = 100_000;

pub(super) fn append_operand_tokens(tokens: &mut Vec<Token>, text: &str, original: Token) -> bool {
    let start = tokens.len();
    if !tokens::append(
        tokens,
        text,
        original.start,
        original.stmt,
        original.expr,
        &mut false,
        MAX_TOKENS,
    ) {
        return false;
    }
    if let Some(token) = tokens[start..]
        .iter_mut()
        .find(|token| matches!(token.kind, TokenKind::Number | TokenKind::String))
    {
        token.operand = original.operand;
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dialect {
    Evidence,
    C,
}

pub(super) struct Rendered {
    pub(super) source: MappedSource,
    pub(super) tokens: Vec<Token>,
    pub(super) limited: bool,
    pub(super) tokens_limited: bool,
    include_tokens: bool,
    in_comment: bool,
}

impl Rendered {
    fn write_line(
        &mut self,
        indent: usize,
        text: &str,
        address: Option<u64>,
        stmt: Option<StmtId>,
        expr: Option<ExprId>,
    ) -> bool {
        let padding = indent * 4;
        if self.source.line >= MAX_OUTPUT_LINES - 2
            || self.source.text.len() + padding + text.len() + 64 > MAX_OUTPUT_BYTES
        {
            self.limited = true;
            return false;
        }
        let start = self.source.text.len() + padding;
        if self.include_tokens && !self.tokens_limited {
            self.tokens_limited = !tokens::append(
                &mut self.tokens,
                text,
                start,
                stmt,
                expr,
                &mut self.in_comment,
                MAX_TOKENS,
            );
        }
        let mut line = String::with_capacity(padding + text.len());
        line.extend(std::iter::repeat_n(' ', padding));
        line.push_str(text);
        self.source.push_line(&line, address);
        true
    }
}

pub(super) fn declaration(ty: &str, name: &str) -> String {
    let separator = if ty.ends_with('*') { "" } else { " " };
    format!("{ty}{separator}{name}")
}

fn display(ty: Option<&TypeRef>) -> Option<&str> {
    ty.and_then(|ty| ty.display.as_deref())
}

fn expression(ast: &FunctionAst, id: ExprId) -> &str {
    let ExprKind::Intrinsic {
        evidence: Some(text),
        ..
    } = &ast.exprs[id.0 as usize].kind
    else {
        unreachable!("the native renderer receives evidence expressions");
    };
    text
}

enum Line<'a> {
    Statement(StmtId, usize),
    Case(&'a Case, usize, StmtId),
    Handler(&'a Handler, usize, StmtId),
    Filter(&'a ExceptionFilter, usize, StmtId),
    Default(StmtId, usize, StmtId),
    GuardedDefault {
        body: StmtId,
        unresolved: StmtId,
        indent: usize,
        owner: StmtId,
        site: u64,
    },
    GuardedSwitchHeader {
        selector: ExprId,
        indent: usize,
        owner: StmtId,
        site: u64,
    },
    Else(StmtId, usize),
    LoopTail(StmtId, ExprId, usize),
    OpenLoopTest(StmtId, usize),
    LoopTest(StmtId, ExprId, usize),
    LoopEffect(StmtId, ExprId, usize),
    LoopExit(StmtId, LabelId),
    LoopResume(StmtId, LabelId),
    CloseLoopTest(StmtId, usize),
    Close(usize, StmtId),
}

fn c_loop_exit(label: LabelId) -> String {
    format!("loop_exit_{:x}", label.0)
}

fn c_loop_resume(label: LabelId) -> String {
    format!("loop_resume_{:x}", label.0)
}

fn label_ends_scope(ast: &FunctionAst, pending: &[Line<'_>], c: &c::Projection) -> bool {
    let mut nested = Vec::new();
    for line in pending.iter().rev() {
        match line {
            Line::Statement(id, _) => nested.push(*id),
            Line::Close(..)
            | Line::Else(..)
            | Line::LoopTail(..)
            | Line::OpenLoopTest(..)
            | Line::CloseLoopTest(..) => return true,
            _ => return false,
        }
        while let Some(id) = nested.pop() {
            match &ast.stmts[id.0 as usize].kind {
                StmtKind::Block(items) => nested.extend(items.iter().rev().copied()),
                StmtKind::Comment(_) => {}
                StmtKind::Eval(expression) if c.text(*expression).is_none() => {}
                _ => return false,
            }
        }
    }
    true
}

pub(super) struct EvidenceAnnotations<'a> {
    pub(super) strings: Option<&'a crate::ir::strings::Report>,
    pub(super) virtual_calls: &'a [super::VirtualCall],
    pub(super) resolved_virtual_calls: &'a [super::ResolvedVirtualCall],
    pub(super) destructor: Option<&'a str>,
}

pub(super) fn function(
    ast: &FunctionAst,
    include_tokens: bool,
    c: Option<&c::Projection>,
    annotations: EvidenceAnnotations<'_>,
    invert_evidence: &dyn Fn(u64) -> Option<String>,
    decoded: Option<&[crate::disasm::Instruction]>,
    cancel: Cancellation<'_>,
) -> Result<Rendered, Cancelled> {
    let modeled_strings = modeled_strings::CallStrings::collect(annotations.strings, cancel)?;
    let virtual_calls: BTreeMap<_, _> = annotations
        .virtual_calls
        .iter()
        .map(|call| (call.call.va, call))
        .collect();
    let resolved_virtual_calls: BTreeMap<_, _> = annotations
        .resolved_virtual_calls
        .iter()
        .map(|call| (call.call.va, call))
        .collect();
    let condition = c.map_or(
        condition::Rendering::Evidence(invert_evidence),
        condition::Rendering::C,
    );
    let mut out = Rendered {
        source: MappedSource::default(),
        tokens: Vec::new(),
        limited: false,
        tokens_limited: false,
        include_tokens,
        in_comment: false,
    };
    let result =
        display(ast.signature.result.as_ref()).unwrap_or(if ast.signature.unresolved_result {
            "unknown"
        } else {
            "void"
        });
    let parameters = if ast.signature.parameters.is_empty() {
        "void".into()
    } else {
        ast.signature
            .parameters
            .iter()
            .map(|parameter| {
                let variable = &ast.variables[parameter.0 as usize];
                let ty = match c {
                    Some(_) => c::parameter_type(variable),
                    None => display(variable.ty.as_ref()),
                };
                let ty = ty.unwrap_or("unknown_t");
                if c.is_some() && c::parameter_carrier(variable).is_some() {
                    // The ABI formal is reserved. Variable edits apply to the
                    // bit carrier and its uses through the existing VarId.
                    declaration(ty, &format!("in_{}", variable.name))
                } else {
                    declaration(ty, &variable.name)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut signature = format!("{result} {}({parameters}) {{", ast.signature.name);
    if let Some(destructor) = annotations.destructor.filter(|_| c.is_none()) {
        signature.push_str(&format!(" /* {destructor} */"));
    }
    out.write_line(0, &signature, None, None, None);
    for token in &mut out.tokens {
        if token.kind == TokenKind::Identifier {
            let text = &out.source.text[token.start..token.start + token.len];
            token.var = ast
                .signature
                .parameters
                .iter()
                .copied()
                .find(|parameter| ast.variables[parameter.0 as usize].name == text);
        }
    }
    if let Some(c) = c {
        for parameter in &ast.signature.parameters {
            cancel.check()?;
            let variable = &ast.variables[parameter.0 as usize];
            if let Some(carrier) = c::parameter_carrier(variable) {
                let name = &variable.name;
                if !out.write_line(
                    1,
                    &format!("{carrier} {name} = ({carrier})in_{name};"),
                    None,
                    None,
                    None,
                ) {
                    break;
                }
            }
        }
        for declaration in &c.declarations {
            cancel.check()?;
            if !out.write_line(1, declaration, None, None, None) {
                break;
            }
        }
    }
    let mut pending = Vec::new();
    if let Some(expression) = c.and_then(|projection| projection.folded_body)
        && let Some(text) = c.and_then(|projection| projection.text(expression))
    {
        out.write_line(
            1,
            text,
            Some(ast.entry_va),
            Some(ast.body),
            Some(expression),
        );
    } else {
        pending.push(Line::Statement(ast.body, 1));
    }
    while let Some(line) = pending.pop() {
        cancel.check()?;
        if out.limited {
            break;
        }
        let (id, indent) = match line {
            Line::Close(indent, id) => {
                out.write_line(indent, "}", None, Some(id), None);
                continue;
            }
            Line::Else(id, indent) => {
                out.write_line(indent, "} else {", None, Some(id), None);
                continue;
            }
            Line::LoopTail(id, cond, indent) => {
                condition::header(
                    &mut out,
                    ast,
                    id,
                    cond,
                    indent,
                    ("} while (", ");"),
                    condition,
                );
                continue;
            }
            Line::OpenLoopTest(id, indent) => {
                // A statement expression places the original latch effects on
                // both the body's fallthrough and the continue path.
                let open = if c.is_some() {
                    "} while (("
                } else {
                    "} while (({"
                };
                out.write_line(indent, open, None, Some(id), None);
                continue;
            }
            Line::LoopTest(id, cond, indent) => {
                let end = if c.is_some() { "" } else { ";" };
                condition::header(&mut out, ast, id, cond, indent, ("", end), condition);
                continue;
            }
            Line::LoopEffect(id, expr, indent) => {
                let projected = c.and_then(|c| c.text(expr));
                if let Some(text) = projected.and_then(c::loop_effect_text) {
                    let address = ast.stmts[id.0 as usize]
                        .origins
                        .first()
                        .filter(|origin| origin.role != Role::Scaffolding)
                        .map(|origin| origin.va);
                    out.write_line(indent, &format!("({text}),"), address, Some(id), Some(expr));
                }
                continue;
            }
            Line::LoopExit(id, label) => {
                out.write_line(
                    0,
                    &format!("{}: ;", c_loop_exit(label)),
                    None,
                    Some(id),
                    None,
                );
                continue;
            }
            Line::LoopResume(id, label) => {
                out.write_line(
                    0,
                    &format!("{}: ;", c_loop_resume(label)),
                    None,
                    Some(id),
                    None,
                );
                continue;
            }
            Line::CloseLoopTest(id, indent) => {
                let close = if c.is_some() { "));" } else { "}));" };
                out.write_line(indent, close, None, Some(id), None);
                continue;
            }
            Line::Case(case, indent, id) => {
                let scoped = matches!(
                    &ast.stmts[case.body.0 as usize].kind,
                    StmtKind::Block(items) if !items.is_empty()
                );
                let value = if c.is_some() && case.first > i64::MAX as u64 {
                    format!("{:#x}ULL", case.first)
                } else {
                    case.first.to_string()
                };
                out.write_line(
                    indent,
                    &format!("case {value}:{}", if scoped { " {" } else { "" }),
                    None,
                    Some(id),
                    None,
                );
                if scoped {
                    pending.push(Line::Close(indent, id));
                }
                pending.push(Line::Statement(case.body, indent + 1));
                continue;
            }
            Line::Default(default, indent, id) => {
                out.write_line(indent, "default:", None, Some(id), None);
                pending.push(Line::Statement(default, indent + 1));
                continue;
            }
            Line::GuardedDefault {
                body,
                unresolved,
                indent,
                owner,
                site,
            } => {
                out.write_line(indent, "default:", None, Some(owner), None);
                out.write_line(
                    indent + 1,
                    &format!("if (in_range_{site:x}) {{"),
                    None,
                    Some(owner),
                    None,
                );
                pending.push(Line::Close(indent + 1, owner));
                pending.push(Line::Statement(body, indent + 2));
                pending.push(Line::Else(owner, indent + 1));
                pending.push(Line::Statement(unresolved, indent + 2));
                continue;
            }
            Line::GuardedSwitchHeader {
                selector,
                indent,
                owner,
                site,
            } => {
                out.write_line(
                    indent + 1,
                    &format!("{};", expression(ast, selector)),
                    None,
                    Some(owner),
                    Some(selector),
                );
                out.write_line(
                    indent,
                    "}) : 0xffffffffffffffffULL;",
                    None,
                    Some(owner),
                    None,
                );
                out.write_line(
                    indent,
                    &format!("switch (index_{site:x}_guarded) {{"),
                    Some(site),
                    Some(owner),
                    Some(selector),
                );
                continue;
            }
            Line::Statement(id, indent) => (id, indent),
            Line::Handler(handler, indent, owner) => {
                let native = handler.native.as_ref();
                let filter = native.and_then(|info| info.filter.as_ref());
                let heading = match &handler.kind {
                    HandlerKind::Except => {
                        let test = if let Some(filter) = filter {
                            format!("filter_funclet({:#x})", filter.entry_va)
                        } else if let Some(expr) = handler.filter {
                            expression(ast, expr).to_owned()
                        } else {
                            "EXCEPTION_EXECUTE_HANDLER".into()
                        };
                        format!("__except ({test}) {{")
                    }
                    HandlerKind::Finally => "__finally {".into(),
                    HandlerKind::Catch { ty } => {
                        format!("catch ({}) {{", display(ty.as_ref()).unwrap_or("..."))
                    }
                    HandlerKind::Unwind => "unwind_cleanup {".into(),
                };
                out.write_line(
                    indent,
                    &heading,
                    native.map(|info| info.record_va),
                    Some(owner),
                    handler.filter,
                );
                if let Some(info) = native {
                    let kind = if matches!(handler.kind, HandlerKind::Finally | HandlerKind::Unwind)
                    {
                        "Unwind entry"
                    } else {
                        "Handler entry"
                    };
                    out.write_line(
                        indent + 1,
                        &format!("/* {kind} at {:#x} */", info.entry_va),
                        Some(info.entry_va),
                        Some(owner),
                        None,
                    );
                }
                if let Some(filter) = filter {
                    pending.push(Line::Filter(filter, indent, owner));
                }
                pending.push(Line::Close(indent, owner));
                pending.push(Line::Statement(handler.body, indent + 1));
                continue;
            }
            Line::Filter(filter, indent, owner) => {
                out.write_line(
                    indent,
                    &format!("filter_funclet({:#x}) {{", filter.entry_va),
                    Some(filter.entry_va),
                    Some(owner),
                    None,
                );
                pending.push(Line::Close(indent, owner));
                pending.push(Line::Statement(filter.body, indent + 1));
                continue;
            }
        };
        let stmt = &ast.stmts[id.0 as usize];
        let address = stmt
            .origins
            .first()
            .filter(|origin| origin.role != Role::Scaffolding)
            .map(|origin| origin.va);
        let mut write = |text: &str, expr| out.write_line(indent, text, address, Some(id), expr);
        match &stmt.kind {
            StmtKind::Block(statements) => {
                pending.extend(
                    statements
                        .iter()
                        .rev()
                        .map(|&id| Line::Statement(id, indent)),
                );
            }
            StmtKind::Eval(expr) => {
                let text = c.map_or_else(|| Some(expression(ast, *expr)), |c| c.text(*expr));
                if let Some(text) = text {
                    let kind = &ast.exprs[expr.0 as usize].kind;
                    let links = modeled_strings.links(kind);
                    let (virtual_call, resolved_call) = match kind {
                        ExprKind::Intrinsic {
                            native: Some(NativeIntrinsic::Call { source, .. }),
                            ..
                        } if c.is_none() => (
                            virtual_calls
                                .get(&source.va)
                                .filter(|call| call.call == *source),
                            resolved_virtual_calls
                                .get(&source.va)
                                .filter(|call| call.call == *source),
                        ),
                        _ => (None, None),
                    };
                    if links.is_empty() && virtual_call.is_none() && resolved_call.is_none() {
                        write(text, Some(*expr));
                    } else {
                        let member_call = virtual_call.and_then(|call| call.member_call.as_deref());
                        let mut annotated = member_call.unwrap_or(text).to_owned();
                        for link in links {
                            annotated.push(' ');
                            annotated.push_str(&link.comment);
                        }
                        if let Some(call) = virtual_call {
                            let adjustment = call
                                .nullable_base_cast
                                .map_or("", |_| ", null-preserving base cast");
                            annotated.push_str(&format!(
                                " /* {}::{}, virtual slot {}{adjustment} */",
                                call.declaring_type, call.method, call.slot_index,
                            ));
                        }
                        if let Some(call) = resolved_call {
                            annotated.push_str(&format!(
                                " /* vtable slot {} resolves to RVA {:#x} */",
                                call.slot_index, call.target_rva
                            ));
                        }
                        if member_call.is_some() {
                            annotated.push_str(&format!(" // {text}"));
                        }
                        write(&annotated, Some(*expr));
                    }
                }
            }
            StmtKind::Label(label) => {
                // C requires a statement after a label, even at the end of a block.
                let suffix = if c.is_some_and(|c| label_ends_scope(ast, &pending, c)) {
                    " ;"
                } else {
                    ""
                };
                let text = format!("{}:{suffix}", ast.labels[label.0 as usize].name);
                out.write_line(0, &text, address, Some(id), None);
            }
            StmtKind::Goto { label, reason } => {
                let reason = match reason {
                    FallbackReason::FlatRendering => "flat control flow",
                    FallbackReason::MultiEntryLoop => "multi-entry loop",
                    FallbackReason::OverlappingInstructions => "overlapping instructions",
                    _ => "unstructured edge",
                };
                let label = &ast.labels[label.0 as usize].name;
                if write(&format!("goto {label}; /* {reason} */"), None) {
                    out.source.control_flow.gotos += 1;
                }
            }
            StmtKind::If {
                cond,
                then,
                otherwise,
            } => {
                condition::header(&mut out, ast, id, *cond, indent, ("if (", ") {"), condition);
                pending.push(Line::Close(indent, id));
                if let Some(otherwise) = otherwise {
                    pending.push(Line::Statement(*otherwise, indent + 1));
                    pending.push(Line::Else(id, indent));
                }
                pending.push(Line::Statement(*then, indent + 1));
            }
            StmtKind::While { label, cond, body } => {
                if let Some(label) = label {
                    if let Some(c) = c {
                        if c.loop_exits.contains(label) {
                            pending.push(Line::LoopExit(id, *label));
                        }
                        if c.loop_resumes.contains(label) {
                            out.write_line(
                                0,
                                &format!("{}: ;", c_loop_resume(*label)),
                                None,
                                Some(id),
                                None,
                            );
                        }
                    } else {
                        let name = &ast.labels[label.0 as usize].name;
                        out.write_line(indent, &format!("{name}:"), None, Some(id), None);
                    }
                }
                condition::header(
                    &mut out,
                    ast,
                    id,
                    *cond,
                    indent,
                    ("while (", ") {"),
                    condition,
                );
                pending.push(Line::Close(indent, id));
                pending.push(Line::Statement(*body, indent + 1));
            }
            StmtKind::DoWhile {
                label,
                body,
                condition_effects,
                cond,
            } => {
                if let Some(label) = label {
                    if c.is_some_and(|c| c.loop_exits.contains(label)) {
                        pending.push(Line::LoopExit(id, *label));
                    } else if c.is_none() {
                        let name = &ast.labels[label.0 as usize].name;
                        out.write_line(indent, &format!("{name}:"), None, Some(id), None);
                    }
                }
                out.write_line(indent, "do {", None, Some(id), None);
                if let Some(effects) = condition_effects {
                    pending.push(Line::CloseLoopTest(id, indent));
                    pending.push(Line::LoopTest(id, *cond, indent + 1));
                    if c.is_some() {
                        let steps = c::loop_effects(ast, *effects).expect("projected loop effects");
                        pending.extend(steps.iter().rev().filter_map(|&id| {
                            match ast.stmts[id.0 as usize].kind {
                                StmtKind::Eval(expr) => {
                                    Some(Line::LoopEffect(id, expr, indent + 1))
                                }
                                _ => None,
                            }
                        }));
                    } else {
                        pending.push(Line::Statement(*effects, indent + 1));
                    }
                    pending.push(Line::OpenLoopTest(id, indent));
                } else {
                    pending.push(Line::LoopTail(id, *cond, indent));
                }
                if let Some(label) = label
                    && c.is_some_and(|c| c.loop_resumes.contains(label))
                {
                    // Enter the original latch, including any effects in its condition.
                    pending.push(Line::LoopResume(id, *label));
                }
                pending.push(Line::Statement(*body, indent + 1));
            }
            StmtKind::Break { label: Some(label) } | StmtKind::Continue { label: Some(label) }
                if c.is_some() =>
            {
                let target = if matches!(stmt.kind, StmtKind::Break { .. }) {
                    c_loop_exit(*label)
                } else {
                    c_loop_resume(*label)
                };
                if write(&format!("goto {target};"), None) {
                    out.source.control_flow.gotos += 1;
                }
            }
            StmtKind::Break { label } | StmtKind::Continue { label } => {
                let keyword = if matches!(stmt.kind, StmtKind::Break { .. }) {
                    "break"
                } else {
                    "continue"
                };
                let text = label.map_or_else(
                    || format!("{keyword};"),
                    |label| format!("{keyword} {};", ast.labels[label.0 as usize].name),
                );
                write(&text, None);
            }
            StmtKind::Switch {
                selector,
                cases,
                default,
                guard,
            } => {
                pending.push(Line::Close(indent, id));
                let site = address.unwrap_or(ast.entry_va);
                let projected_table = c.is_some_and(|c| c.projects_table(*selector));
                let c_guard = if projected_table {
                    None
                } else {
                    guard.as_ref()
                };
                if let Some(body) = default
                    && (!projected_table || guard.is_some())
                {
                    let missing = guard.as_ref().map_or(*body, |guard| guard.unresolved);
                    let closed_table = matches!(
                        &ast.exprs[selector.0 as usize].kind,
                        ExprKind::Intrinsic {
                            native: Some(NativeIntrinsic::JumpTable { .. }),
                            ..
                        }
                    ) && matches!(
                        &ast.stmts[missing.0 as usize].kind,
                        StmtKind::Block(items) if items.is_empty()
                    );
                    match c_guard {
                        Some(guard) if !closed_table => pending.push(Line::GuardedDefault {
                            body: *body,
                            unresolved: guard.unresolved,
                            indent: indent + 1,
                            owner: id,
                            site,
                        }),
                        _ if guard.is_some() || !closed_table => {
                            pending.push(Line::Default(*body, indent + 1, id));
                        }
                        _ => {}
                    }
                }
                pending.extend(
                    cases
                        .iter()
                        .rev()
                        .map(|case| Line::Case(case, indent + 1, id)),
                );
                if let Some(guard) = c_guard {
                    let capture = format!("const bool in_range_{site:x} = ");
                    condition::header(
                        &mut out,
                        ast,
                        id,
                        guard.condition,
                        indent,
                        (&capture, ";"),
                        condition,
                    );
                    let index =
                        format!("const uint64_t index_{site:x}_guarded = in_range_{site:x} ? ");
                    if let Some(setup) = guard.setup {
                        out.write_line(
                            indent,
                            &format!("{index}(uint64_t)({{"),
                            None,
                            Some(id),
                            None,
                        );
                        pending.push(Line::GuardedSwitchHeader {
                            selector: *selector,
                            indent,
                            owner: id,
                            site,
                        });
                        pending.push(Line::Statement(setup, indent + 1));
                    } else {
                        out.write_line(
                            indent,
                            &format!(
                                "{index}(uint64_t){} : 0xffffffffffffffffULL;",
                                expression(ast, *selector)
                            ),
                            None,
                            Some(id),
                            Some(*selector),
                        );
                        out.write_line(
                            indent,
                            &format!("switch (index_{site:x}_guarded) {{"),
                            Some(site),
                            Some(id),
                            Some(*selector),
                        );
                    }
                } else {
                    let selector_text = c.map_or_else(
                        || expression(ast, *selector),
                        |c| {
                            c.text(*selector)
                                .expect("the C projection covers the switch selector")
                        },
                    );
                    write(&format!("switch ({selector_text}) {{"), Some(*selector));
                }
            }
            StmtKind::Return(Some(value)) => {
                let value_text = c.map_or_else(
                    || expression(ast, *value),
                    |c| {
                        c.text(*value)
                            .expect("the C projection covers the return value")
                    },
                );
                write(&format!("return {value_text};"), Some(*value));
            }
            StmtKind::Return(None) => {
                write("return;", None);
            }
            StmtKind::TailTransfer { target_va } => {
                write(&format!("tail_transfer({target_va:#x});"), None);
            }
            StmtKind::ProcedureJump { target_va } => {
                write(&format!("jump_to_procedure({target_va:#x});"), None);
            }
            StmtKind::CallbackTailTransfer { register, incoming } => {
                let target = super::native::register_name(*register);
                let input = super::native::register_name(crate::ir::Register {
                    parent: *incoming,
                    part: crate::ir::RegisterPart::Full64,
                });
                write(
                    &format!("tail_transfer({target}); /* callback from {input} */"),
                    None,
                );
            }
            StmtKind::ImportTailTransfer {
                slot_va,
                library,
                symbol,
            } => {
                write(
                    &format!("tail_import({slot_va:#x}, {library:?}, {symbol:?});"),
                    None,
                );
            }
            StmtKind::ExceptionTransfer(transfer) => {
                use super::ast::ExceptionTransfer;

                let text = match *transfer {
                    ExceptionTransfer::Return { stack_adjust: 0 } => {
                        "return_from_funclet();".into()
                    }
                    ExceptionTransfer::Return { stack_adjust } => {
                        format!("return_from_funclet(); /* ret pops {stack_adjust} extra bytes */")
                    }
                    ExceptionTransfer::Jump { target_va } => {
                        format!("transfer_from_handler({target_va:#x});")
                    }
                };
                write(&text, None);
            }
            StmtKind::Try { body, handlers } => {
                let heading = if handlers
                    .iter()
                    .any(|handler| matches!(handler.kind, HandlerKind::Catch { .. }))
                {
                    "try {"
                } else {
                    "__try {"
                };
                write(heading, None);
                pending.extend(
                    handlers
                        .iter()
                        .rev()
                        .map(|handler| Line::Handler(handler, indent, id)),
                );
                pending.push(Line::Close(indent, id));
                pending.push(Line::Statement(*body, indent + 1));
            }
            StmtKind::Comment(text) => {
                write(
                    &format!("/* {} */", super::present::comment_text(text)),
                    None,
                );
            }
            StmtKind::Asm { evidence, .. } => {
                write(
                    evidence.as_deref().unwrap_or("unresolved_assembly();"),
                    None,
                );
            }
            StmtKind::Unresolved { va, evidence, .. } => {
                let fallback = format!("unresolved_target({va:#x});");
                if write(evidence.as_deref().unwrap_or(&fallback), None) {
                    out.source.control_flow.unresolved_transfers += 1;
                }
            }
            _ => unreachable!("native lowering emits only evidence statements"),
        }
    }
    if out.limited {
        out.source
            .push_line("    /* AST rendering limit reached. */", None);
        out.source.push_line("}", None);
    } else {
        out.write_line(0, "}", None, None, None);
    }
    if include_tokens && (c.is_some() || !modeled_strings.is_empty()) {
        let variables: BTreeMap<_, _> = if c.is_some() {
            ast.variables
                .iter()
                .enumerate()
                .map(|(index, var)| (var.name.as_str(), super::ast::VarId(index as u32)))
                .collect()
        } else {
            BTreeMap::new()
        };
        for token in &mut out.tokens {
            cancel.check()?;
            let text = &out.source.text[token.start..token.start + token.len];
            match token.kind {
                TokenKind::Identifier if c.is_some() => token.var = variables.get(text).copied(),
                TokenKind::Comment => {
                    if let Some(id) = token.expr {
                        let fixed = c
                            .and_then(|c| c.literal_links.get(&id))
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let modeled = modeled_strings.links(&ast.exprs[id.0 as usize].kind);
                        token.target_va = fixed
                            .iter()
                            .chain(modeled)
                            .find(|link| link.comment == text)
                            .map(|link| link.va);
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(decoded) = decoded.filter(|_| !out.tokens_limited) {
        operands::link(&mut out, ast, c, decoded, cancel)?;
    }
    Ok(out)
}

pub(super) fn fits_json_budget(
    value: &impl Serialize,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    struct Budget<'a> {
        remaining: usize,
        cancel: Cancellation<'a>,
    }
    impl Write for Budget<'_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.cancel.check().map_err(io::Error::other)?;
            self.remaining = self
                .remaining
                .checked_sub(bytes.len())
                .ok_or_else(|| io::Error::other("AST report size limit"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let result = serde_json::to_writer_pretty(
        Budget {
            remaining: MAX_OUTPUT_BYTES,
            cancel,
        },
        value,
    );
    cancel.check()?;
    Ok(result.is_ok())
}
