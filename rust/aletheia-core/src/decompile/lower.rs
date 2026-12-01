//! Lower v1 instructions to a flat, address-linked statement arena.

use super::MappedSource;
use super::ast::*;
use super::cfg;
use super::structure;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir;
use crate::ir::flow::Layout;
use std::collections::BTreeMap;

pub(super) struct Lowerer<'a> {
    ast: FunctionAst,
    layout: &'a Layout<'a>,
    labels: BTreeMap<u64, LabelId>,
    prologue: Vec<StmtId>,
    rows: Vec<(u64, Vec<StmtId>)>,
    row: Vec<StmtId>,
    fallback: FallbackReason,
    exception_fragment: bool,
}

pub(super) fn display_type(display: String) -> TypeRef {
    TypeRef {
        library: 0,
        id: 0,
        display: Some(display),
    }
}

impl<'a> Lowerer<'a> {
    pub(super) fn new(
        layout: &'a Layout<'a>,
        name: &str,
        result: &str,
        integer_result: Option<ir::Width>,
        scalar_result: Option<ir::ScalarWidth>,
        unresolved_result: bool,
        parameters: Vec<(String, String, Option<ir::Width>)>,
    ) -> Self {
        let variables: Vec<_> = parameters
            .into_iter()
            .enumerate()
            .map(|(index, (name, ty, width))| Variable {
                name,
                anchor: width.map(|_| VarAnchor::Argument {
                    position: (index + 1) as u8,
                }),
                width,
                ty: Some(display_type(ty)),
            })
            .collect();
        let signature = Signature {
            name: name.into(),
            result: (!unresolved_result && result != "void").then(|| display_type(result.into())),
            unresolved_result,
            integer_result,
            scalar_result,
            parameters: (0..variables.len() as u32).map(VarId).collect(),
        };
        let metrics = Metrics {
            variables: variables.len() as u32,
            ..Metrics::default()
        };
        let ast = FunctionAst {
            schema_version: AST_SCHEMA_VERSION,
            ir_schema_version: layout.function.schema_version,
            entry_va: layout.function.entry_va,
            signature,
            variables,
            register_flow: None,
            labels: Vec::new(),
            stmts: Vec::new(),
            exprs: Vec::new(),
            body: StmtId(0),
            elided: Vec::new(),
            metrics,
            passes: Vec::new(),
            diagnostics: Vec::new(),
        };
        Self {
            ast,
            layout,
            labels: BTreeMap::new(),
            prologue: Vec::new(),
            rows: Vec::with_capacity(layout.function.instructions.len()),
            row: Vec::new(),
            exception_fragment: false,
            fallback: if layout.overlapping {
                FallbackReason::OverlappingInstructions
            } else {
                FallbackReason::FlatRendering
            },
        }
    }

    pub(super) fn exception_fragment(mut self) -> Self {
        self.exception_fragment = true;
        self
    }

    pub(super) fn diagnostic(
        &mut self,
        code: &str,
        severity: Severity,
        va: Option<u64>,
        message: impl Into<String>,
    ) {
        self.ast.diagnostics.push(Diagnostic {
            code: code.into(),
            severity,
            va,
            message: message.into(),
        });
    }

    pub(super) fn stmt(&mut self, kind: StmtKind, origin: Option<Origin>) -> StmtId {
        let id = StmtId(self.ast.stmts.len() as u32);
        self.ast.stmts.push(Stmt {
            kind,
            origins: origin.into_iter().collect(),
            duplicate_of: None,
            native_stack_adjust: None,
        });
        id
    }

    pub(super) fn push(&mut self, kind: StmtKind, va: u64, role: Role) {
        let id = self.stmt(kind, Some(Origin { va, role }));
        self.row.push(id);
    }

    pub(super) fn native_return(&mut self, value: Option<ExprId>, va: u64, stack_adjust: u16) {
        let id = self.stmt(
            StmtKind::Return(value),
            Some(Origin {
                va,
                role: Role::Controls,
            }),
        );
        self.ast.stmts[id.0 as usize].native_stack_adjust = Some(stack_adjust);
        self.row.push(id);
    }

    pub(super) fn expr(&mut self, name: &str, evidence: &str, origin: Option<Origin>) -> ExprId {
        self.intrinsic(name, evidence, origin, None)
    }

    pub(super) fn intrinsic(
        &mut self,
        name: &str,
        evidence: &str,
        origin: Option<Origin>,
        native: Option<NativeIntrinsic>,
    ) -> ExprId {
        let id = ExprId(self.ast.exprs.len() as u32);
        self.ast.exprs.push(Expr {
            kind: ExprKind::Intrinsic {
                name: name.into(),
                args: Vec::new(),
                evidence: Some(evidence.into()),
                native,
            },
            width: None,
            ty: None,
            origins: origin.into_iter().collect(),
        });
        id
    }

    pub(super) fn prelude(&mut self, source: &MappedSource) {
        for (line, origin) in evidence_lines(source).skip(1) {
            let text = line.strip_prefix("    ").unwrap_or(line);
            let expr = self.expr("win64_declaration", text, origin);
            let id = self.stmt(StmtKind::Eval(expr), origin);
            self.prologue.push(id);
        }
        if !self.layout.function.instructions.is_empty()
            && self.layout.function.entry_va != self.layout.va(0)
        {
            let id = self.edge(self.layout.function.entry_va, None);
            self.prologue.push(id);
        }
    }

    pub(super) fn effects(
        &mut self,
        evidence: &MappedSource,
        va: u64,
        mut native: Option<(usize, NativeIntrinsic)>,
        mut capture: Option<(usize, NativeIntrinsic)>,
    ) {
        let primary = native.as_ref().map(|(line, _)| *line);
        for (index, (text, origin)) in evidence_lines(evidence).enumerate() {
            let line = index + 1;
            let semantics = if capture.as_ref().is_some_and(|(at, _)| *at == line) {
                capture.take().map(|(_, semantics)| semantics)
            } else {
                match primary {
                    Some(main) if main == line => native.take().map(|(_, semantics)| semantics),
                    Some(main) if main < line => Some(NativeIntrinsic::Annotation),
                    _ => None,
                }
            };
            let expr = self.intrinsic("win64_effect", text, origin, semantics);
            let id = self.stmt(
                StmtKind::Eval(expr),
                origin.or(Some(Origin {
                    va,
                    role: Role::Scaffolding,
                })),
            );
            self.row.push(id);
        }
    }

    pub(super) fn edge(&mut self, target: u64, origin: Option<Origin>) -> StmtId {
        if self.layout.index(target).is_none() {
            if self.exception_fragment {
                return self.stmt(
                    StmtKind::ExceptionTransfer(ExceptionTransfer::Jump { target_va: target }),
                    origin,
                );
            }
            return self.unresolved(UnresolvedKind::MissingTarget, target, None, origin);
        }
        let label = *self.labels.entry(target).or_insert_with(|| {
            let id = LabelId(self.ast.labels.len() as u32);
            self.ast.labels.push(Label {
                name: format!("L_{target:x}"),
                va: Some(target),
            });
            id
        });
        self.ast.metrics.gotos += 1;
        self.stmt(
            StmtKind::Goto {
                label,
                reason: self.fallback,
            },
            origin,
        )
    }

    pub(super) fn unresolved(
        &mut self,
        kind: UnresolvedKind,
        va: u64,
        evidence: Option<String>,
        origin: Option<Origin>,
    ) -> StmtId {
        self.ast.metrics.unresolved_transfers += 1;
        self.stmt(StmtKind::Unresolved { kind, va, evidence }, origin)
    }

    pub(super) fn append(&mut self, id: StmtId) {
        self.row.push(id);
    }

    pub(super) fn finish_row(&mut self, va: u64) {
        self.rows.push((va, std::mem::take(&mut self.row)));
    }

    /// Place a renderer-only action after the effect and before any transfer.
    /// The action stays in the block when structuring elides its goto.
    pub(super) fn edge_action(&mut self, predecessor: Option<u64>) -> ExprId {
        let origin = predecessor.map(|va| Origin {
            va,
            role: Role::Evidence,
        });
        let expr = self.intrinsic(
            "win64_edge_copy",
            "",
            origin,
            Some(NativeIntrinsic::Annotation),
        );
        let statement = self.stmt(StmtKind::Eval(expr), origin);
        let items = match predecessor {
            Some(va) => {
                let at = self
                    .layout
                    .index(va)
                    .expect("the copy edge has a verified predecessor");
                &mut self.rows[at].1
            }
            None => &mut self.prologue,
        };
        let before_transfer = items.last().is_some_and(|last| {
            matches!(self.ast.stmts[last.0 as usize].kind, StmtKind::Goto { .. })
        });
        items.insert(items.len() - usize::from(before_transfer), statement);
        expr
    }

    pub(super) fn finish(
        mut self,
        multi_entry_targets: &[usize],
        cancel: Cancellation<'_>,
    ) -> Result<FunctionAst, Cancelled> {
        if !self.layout.overlapping && !multi_entry_targets.is_empty() {
            for statement in &mut self.ast.stmts {
                cancel.check()?;
                if let StmtKind::Goto { label, reason } = &mut statement.kind
                    && self.ast.labels[label.0 as usize]
                        .va
                        .and_then(|va| self.layout.index(va))
                        .is_some_and(|at| multi_entry_targets.binary_search(&at).is_ok())
                {
                    *reason = FallbackReason::MultiEntryLoop;
                }
            }
        }
        let blocks = if self.rows.is_empty() {
            None
        } else {
            let mut budget = cfg::Budget::new(cancel);
            match cfg::BlockGraph::from_layout(self.layout, &mut budget) {
                Ok(blocks) => Some(blocks),
                Err(cfg::Error::Cancelled(error)) => return Err(error),
                Err(error) => {
                    self.ast.metrics.budget_stops += 1;
                    self.diagnostic("cfg.partial", Severity::Warning, None, error.to_string());
                    None
                }
            }
        };
        let mut body = std::mem::take(&mut self.prologue);
        let mut rows = std::mem::take(&mut self.rows).into_iter();
        let whole = 0..rows.len();
        let ranges = blocks
            .as_ref()
            .map_or(std::slice::from_ref(&whole), |blocks| &blocks.instructions);
        let mut statements = Vec::with_capacity(ranges.len());
        for block in ranges.iter().filter(|span| !span.is_empty()) {
            cancel.check()?;
            let mut items = Vec::new();
            for (va, mut statements) in rows.by_ref().take(block.len()) {
                cancel.check()?;
                if let Some(&label) = self.labels.get(&va) {
                    self.ast.metrics.labels += 1;
                    items.push(self.stmt(StmtKind::Label(label), None));
                }
                items.append(&mut statements);
            }
            statements.push(self.stmt(StmtKind::Block(items), None));
        }
        if self.ast.metrics.gotos != 0 {
            self.ast.metrics.fallback_regions.push(FallbackRegion {
                entry_va: self.ast.entry_va,
                reason: self.fallback,
            });
        }
        if let Some(blocks) = &blocks {
            statements = structure::apply(&mut self.ast, self.layout, blocks, &statements, cancel)?;
        }
        body.extend(statements);
        self.ast.body = self.stmt(StmtKind::Block(body), None);
        structure::clean_labels(&mut self.ast, cancel)?;
        if let Some(blocks) = &blocks
            && structure::join_regions(&mut self.ast, self.layout, blocks, false, cancel)?
        {
            structure::clean_labels(&mut self.ast, cancel)?;
        }
        Ok(self.ast)
    }
}

fn evidence_lines(source: &MappedSource) -> impl Iterator<Item = (&str, Option<Origin>)> {
    let mut positions = source.locations.iter().peekable();
    source.text.lines().enumerate().map(move |(index, text)| {
        // Metadata and import annotations can link to a different instruction.
        let origin = positions
            .next_if(|position| position.line == index + 1)
            .map(|position| Origin {
                va: position.address,
                role: Role::Evidence,
            });
        (text, origin)
    })
}
