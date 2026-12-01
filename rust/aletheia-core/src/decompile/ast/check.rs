//! Validate arena references, structural ownership, and instruction coverage.

use super::*;
use crate::{
    cancellation::{Cancellation, Cancelled},
    ir,
};
use std::collections::{BTreeSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_nodes: usize,
    pub max_statement_depth: usize,
    pub max_expression_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_nodes: 262_144,
            max_statement_depth: 64,
            max_expression_depth: 48,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Reference {
    Statement(StmtId),
    Expression(ExprId),
    Variable(VarId),
    Label(LabelId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Violation {
    SchemaVersion {
        found: u32,
        expected: u32,
    },
    IrSchemaVersion {
        found: u32,
        expected: u32,
    },
    EntryAddress {
        found: u64,
        expected: u64,
    },
    NodeLimit {
        actual: usize,
        limit: usize,
    },
    Dangling {
        from: Option<Reference>,
        target: Reference,
    },
    MultipleParents {
        statement: StmtId,
    },
    Cycle {
        blocked: Reference,
    },
    DuplicateCycle {
        statement: StmtId,
    },
    StatementDepth {
        actual: usize,
        limit: usize,
    },
    ExpressionDepth {
        actual: usize,
        limit: usize,
    },
    MissingCoverage {
        va: u64,
    },
}

/// Check against the default structural limits and optional native IR.
pub fn validate(ast: &FunctionAst, ir: Option<&ir::Function>) -> Vec<Violation> {
    validate_with_limits(ast, ir, Limits::default(), Cancellation::NEVER)
        .expect("the non-canceling validator always returns a result")
}

pub(in crate::decompile) fn checked_node_count(
    ast: &FunctionAst,
    cancel: Cancellation<'_>,
) -> Result<usize, Cancelled> {
    let mut count = ast.stmts.len().saturating_add(ast.exprs.len());
    if let Some(flow) = &ast.register_flow {
        count = count
            .saturating_add(flow.inputs.len())
            .saturating_add(flow.accesses.len())
            .saturating_add(flow.phis.len());
        for phi in &flow.phis {
            cancel.check()?;
            count = count.saturating_add(phi.inputs.len());
        }
    }
    Ok(count)
}

/// Check every arena reference and structural edge. Ownership, depth, and
/// instruction coverage refer to the tree rooted at the function body.
/// A pass may keep unused arena rows while replacing a subtree.
pub fn validate_with_limits(
    ast: &FunctionAst,
    ir: Option<&ir::Function>,
    limits: Limits,
    cancel: Cancellation<'_>,
) -> Result<Vec<Violation>, Cancelled> {
    cancel.check()?;
    let mut violations = Vec::new();
    if ast.schema_version != AST_SCHEMA_VERSION {
        violations.push(Violation::SchemaVersion {
            found: ast.schema_version,
            expected: AST_SCHEMA_VERSION,
        });
    }
    if let Some(ir) = ir {
        if ast.ir_schema_version != ir.schema_version {
            violations.push(Violation::IrSchemaVersion {
                found: ast.ir_schema_version,
                expected: ir.schema_version,
            });
        }
        if ast.entry_va != ir.entry_va {
            violations.push(Violation::EntryAddress {
                found: ast.entry_va,
                expected: ir.entry_va,
            });
        }
    }
    let statement_count = ast.stmts.len();
    let node_count = statement_count.saturating_add(ast.exprs.len());
    let checked_count = checked_node_count(ast, cancel)?;
    if checked_count > limits.max_nodes {
        violations.push(Violation::NodeLimit {
            actual: checked_count,
            limit: limits.max_nodes,
        });
        return Ok(violations);
    }

    let mut edges = vec![Vec::new(); node_count];
    let mut parents = vec![0usize; node_count];
    let root = index_of(ast, None, Reference::Statement(ast.body), &mut violations);
    for &parameter in &ast.signature.parameters {
        cancel.check()?;
        index_of(ast, None, Reference::Variable(parameter), &mut violations);
    }
    if let Some(flow) = &ast.register_flow {
        check_register_flow(ast, flow, &mut violations, cancel)?;
    }
    for (index, children) in edges.iter_mut().enumerate() {
        cancel.check()?;
        let from = reference(index, statement_count);
        let add_edge = |target| {
            cancel.check()?;
            if let Some(child) = index_of(ast, Some(from), target, &mut violations) {
                children.push(child);
                parents[child] += 1;
            }
            Ok(())
        };
        match from {
            Reference::Statement(id) => statement_refs(&ast.stmts[id.0 as usize].kind, add_edge)?,
            Reference::Expression(id) => expression_refs(&ast.exprs[id.0 as usize].kind, add_edge)?,
            _ => unreachable!("graph nodes belong to the statement or expression arena"),
        }
    }
    for (index, statement) in ast.stmts.iter().enumerate() {
        cancel.check()?;
        if let Some(original) = statement.duplicate_of {
            index_of(
                ast,
                Some(Reference::Statement(StmtId(index as u32))),
                Reference::Statement(original),
                &mut violations,
            );
        }
    }
    check_duplicate_cycles(ast, &mut violations, cancel)?;

    // A topological walk visits each arena row once, even when a shared
    // expression has many uses. The maximum rooted path is the render depth.
    let mut ready = VecDeque::new();
    for (index, &parents) in parents.iter().enumerate() {
        cancel.check()?;
        if parents == 0 {
            ready.push_back(index);
        }
    }
    let mut depth = vec![0usize; node_count];
    let mut statement_uses = vec![0u8; statement_count];
    if let Some(root) = root {
        depth[root] = 1;
    }
    while let Some(index) = ready.pop_front() {
        cancel.check()?;
        for &child in &edges[index] {
            cancel.check()?;
            parents[child] -= 1;
            if parents[child] == 0 {
                ready.push_back(child);
            }
            if depth[index] != 0 {
                if let Some(uses) = statement_uses.get_mut(child) {
                    *uses = uses.saturating_add(1);
                }
                let same_arena = (index < statement_count) == (child < statement_count);
                let next_depth = if same_arena { depth[index] + 1 } else { 1 };
                depth[child] = depth[child].max(next_depth);
            }
        }
    }
    if let Some(index) = parents.iter().position(|&pending| pending != 0) {
        violations.push(Violation::Cycle {
            blocked: reference(index, statement_count),
        });
        return Ok(violations);
    }
    for (index, uses) in statement_uses.into_iter().enumerate() {
        cancel.check()?;
        if uses > 1 && ast.stmts[index].duplicate_of.is_none() {
            violations.push(Violation::MultipleParents {
                statement: StmtId(index as u32),
            });
        }
    }

    let (statement_depth, expression_depth) = depth.split_at(statement_count);
    let max_statement_depth = statement_depth.iter().copied().max().unwrap_or(0);
    let max_expression_depth = expression_depth.iter().copied().max().unwrap_or(0);
    if max_statement_depth > limits.max_statement_depth {
        violations.push(Violation::StatementDepth {
            actual: max_statement_depth,
            limit: limits.max_statement_depth,
        });
    }
    if max_expression_depth > limits.max_expression_depth {
        violations.push(Violation::ExpressionDepth {
            actual: max_expression_depth,
            limit: limits.max_expression_depth,
        });
    }
    if let Some(ir) = ir {
        check_coverage(ast, ir, &depth, &mut violations, cancel)?;
    }
    Ok(violations)
}

fn reference(index: usize, statement_count: usize) -> Reference {
    if index < statement_count {
        Reference::Statement(StmtId(index as u32))
    } else {
        Reference::Expression(ExprId((index - statement_count) as u32))
    }
}

fn check_register_flow(
    ast: &FunctionAst,
    flow: &RegisterFlow,
    violations: &mut Vec<Violation>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut check = |variable| -> Result<(), Cancelled> {
        cancel.check()?;
        index_of(ast, None, Reference::Variable(variable), violations);
        Ok(())
    };
    for input in &flow.inputs {
        check(input.variable)?;
        if let Some(parameter) = input.parameter {
            check(parameter)?;
        }
    }
    for access in &flow.accesses {
        cancel.check()?;
        for variable in [access.read, access.write].into_iter().flatten() {
            check(variable)?;
        }
    }
    for phi in &flow.phis {
        check(phi.variable)?;
        for input in &phi.inputs {
            check(input.variable)?;
        }
    }
    Ok(())
}

fn index_of(
    ast: &FunctionAst,
    from: Option<Reference>,
    target: Reference,
    violations: &mut Vec<Violation>,
) -> Option<usize> {
    match target {
        Reference::Statement(id) if (id.0 as usize) < ast.stmts.len() => Some(id.0 as usize),
        Reference::Expression(id) if (id.0 as usize) < ast.exprs.len() => {
            Some(ast.stmts.len() + id.0 as usize)
        }
        Reference::Variable(id) if (id.0 as usize) < ast.variables.len() => None,
        Reference::Label(id) if (id.0 as usize) < ast.labels.len() => None,
        _ => {
            violations.push(Violation::Dangling { from, target });
            None
        }
    }
}

fn check_duplicate_cycles(
    ast: &FunctionAst,
    violations: &mut Vec<Violation>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Visit {
        New,
        Active,
        Done,
    }
    let mut visited = vec![Visit::New; ast.stmts.len()];
    for start in 0..ast.stmts.len() {
        cancel.check()?;
        let mut current = start;
        while let Some(state) = visited.get_mut(current) {
            cancel.check()?;
            match *state {
                Visit::New => *state = Visit::Active,
                Visit::Done => break,
                Visit::Active => {
                    violations.push(Violation::DuplicateCycle {
                        statement: StmtId(current as u32),
                    });
                    break;
                }
            }
            let Some(next) = ast.stmts[current].duplicate_of else {
                break;
            };
            current = next.0 as usize;
        }
        current = start;
        while let Some(state @ Visit::Active) = visited.get_mut(current) {
            cancel.check()?;
            *state = Visit::Done;
            let Some(next) = ast.stmts[current].duplicate_of else {
                break;
            };
            current = next.0 as usize;
        }
    }
    Ok(())
}

fn check_coverage(
    ast: &FunctionAst,
    ir: &ir::Function,
    depth: &[usize],
    violations: &mut Vec<Violation>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let mut missing = BTreeSet::new();
    for instruction in &ir.instructions {
        cancel.check()?;
        missing.insert(instruction.source.va);
    }
    let origins = ast
        .stmts
        .iter()
        .map(|stmt| &stmt.origins)
        .chain(ast.exprs.iter().map(|expr| &expr.origins));
    for (&depth, origins) in depth.iter().zip(origins) {
        cancel.check()?;
        if depth != 0 {
            for origin in origins {
                cancel.check()?;
                missing.remove(&origin.va);
            }
        }
    }
    for entry in &ast.elided {
        cancel.check()?;
        missing.remove(&entry.va);
    }
    for va in missing {
        cancel.check()?;
        violations.push(Violation::MissingCoverage { va });
    }
    Ok(())
}

pub(in crate::decompile) fn statement_refs(
    kind: &StmtKind,
    mut visit: impl FnMut(Reference) -> Result<(), Cancelled>,
) -> Result<(), Cancelled> {
    use Reference::{Expression, Label, Statement};
    use StmtKind::*;
    match kind {
        Block(children) => children
            .iter()
            .copied()
            .map(Statement)
            .try_for_each(visit)?,
        Assign { target, value } => {
            visit(Expression(*target))?;
            visit(Expression(*value))?;
        }
        Eval(expr) => visit(Expression(*expr))?,
        If {
            cond,
            then,
            otherwise,
        } => {
            visit(Expression(*cond))?;
            visit(Statement(*then))?;
            if let Some(otherwise) = otherwise {
                visit(Statement(*otherwise))?;
            }
        }
        While { label, cond, body }
        | DoWhile {
            label, cond, body, ..
        } => {
            if let Some(label) = label {
                visit(Label(*label))?;
            }
            visit(Expression(*cond))?;
            visit(Statement(*body))?;
            if let DoWhile {
                condition_effects: Some(effects),
                ..
            } = kind
            {
                visit(Statement(*effects))?;
            }
        }
        For {
            init,
            cond,
            step,
            body,
        } => {
            for id in [*init, *step, Some(*body)].into_iter().flatten() {
                visit(Statement(id))?;
            }
            if let Some(cond) = cond {
                visit(Expression(*cond))?;
            }
        }
        Loop { body } => visit(Statement(*body))?,
        Switch {
            selector,
            cases,
            default,
            guard,
        } => {
            visit(Expression(*selector))?;
            if let Some(guard) = guard {
                visit(Expression(guard.condition))?;
                if let Some(setup) = guard.setup {
                    visit(Statement(setup))?;
                }
                visit(Statement(guard.unresolved))?;
            }
            for case in cases {
                visit(Statement(case.body))?;
            }
            if let Some(default) = default {
                visit(Statement(*default))?;
            }
        }
        Break { label } | Continue { label } => {
            if let Some(label) = label {
                visit(Label(*label))?;
            }
        }
        Goto { label, .. } | StmtKind::Label(label) => visit(Label(*label))?,
        Return(expr) => {
            if let Some(expr) = expr {
                visit(Expression(*expr))?;
            }
        }
        Try { body, handlers } => {
            visit(Statement(*body))?;
            for handler in handlers {
                if let Some(filter) = handler.filter {
                    visit(Expression(filter))?;
                }
                if let Some(filter) = handler
                    .native
                    .as_ref()
                    .and_then(|native| native.filter.as_ref())
                {
                    visit(Statement(filter.body))?;
                }
                visit(Statement(handler.body))?;
            }
        }
        Asm { .. }
        | Unresolved { .. }
        | TailTransfer { .. }
        | ProcedureJump { .. }
        | CallbackTailTransfer { .. }
        | ImportTailTransfer { .. }
        | ExceptionTransfer(_)
        | Comment(_) => {}
    }
    Ok(())
}

pub(in crate::decompile) fn expression_refs(
    kind: &ExprKind,
    mut visit: impl FnMut(Reference) -> Result<(), Cancelled>,
) -> Result<(), Cancelled> {
    use ExprKind::*;
    use Reference::Expression;
    match kind {
        Var(id) => visit(Reference::Variable(*id))?,
        Const { .. } | Str { .. } => {}
        Unary { a, .. }
        | Cast { a, .. }
        | Load { address: a, .. }
        | AddressOf(a)
        | Field { base: a, .. } => visit(Expression(*a))?,
        Binary { a, b, .. }
        | Compare { a, b, .. }
        | Index {
            base: a, index: b, ..
        } => {
            visit(Expression(*a))?;
            visit(Expression(*b))?;
        }
        Call { target, args } => {
            if let Callee::Indirect { address } = target {
                visit(Expression(*address))?;
            }
            args.iter().copied().map(Expression).try_for_each(visit)?;
        }
        Ternary {
            cond,
            then,
            otherwise,
        } => {
            [*cond, *then, *otherwise]
                .into_iter()
                .map(Expression)
                .try_for_each(visit)?;
        }
        Comma(args) | Intrinsic { args, .. } => {
            args.iter().copied().map(Expression).try_for_each(visit)?;
        }
        Idiom { args, original, .. } => {
            visit(Expression(*original))?;
            args.iter().copied().map(Expression).try_for_each(visit)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm;

    const BASE: u64 = 0x1_4000_0000;
    const ENTRY: u64 = BASE + 0x1000;

    fn fixture() -> ir::Function {
        let code = [0xb8, 42, 0, 0, 0, 0x90, 0xc3]; // mov eax, 42; nop; ret
        let decoded = disasm::disassemble_recursive(&code, ENTRY, &[ENTRY], 64);
        ir::lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), Cancellation::NEVER).unwrap()
    }

    fn statement(kind: StmtKind) -> Stmt {
        Stmt {
            kind,
            origins: Vec::new(),
            duplicate_of: None,
            native_stack_adjust: None,
        }
    }

    fn expression(kind: ExprKind) -> Expr {
        Expr {
            kind,
            width: Some(Width::W32),
            ty: None,
            origins: Vec::new(),
        }
    }

    fn sample() -> FunctionAst {
        let mut ret = statement(StmtKind::Return(Some(ExprId(0))));
        ret.origins.push(Origin {
            va: ENTRY + 6,
            role: Role::Controls,
        });
        let mut value = expression(ExprKind::Const {
            bits: 42,
            present: Presentation::UnsignedDecimal,
        });
        value.origins.push(Origin {
            va: ENTRY,
            role: Role::Defines,
        });
        FunctionAst {
            schema_version: AST_SCHEMA_VERSION,
            ir_schema_version: ir::SCHEMA_VERSION,
            entry_va: ENTRY,
            signature: Signature {
                name: "func_1000".into(),
                result: Some(TypeRef {
                    library: 0,
                    id: 1,
                    display: Some("uint32_t".into()),
                }),
                unresolved_result: false,
                integer_result: None,
                scalar_result: None,
                parameters: Vec::new(),
            },
            variables: Vec::new(),
            register_flow: None,
            labels: Vec::new(),
            stmts: vec![statement(StmtKind::Block(vec![StmtId(1)])), ret],
            exprs: vec![value],
            body: StmtId(0),
            elided: vec![Elided {
                va: ENTRY + 5,
                reason: ElisionReason::Nop,
            }],
            metrics: Metrics::default(),
            passes: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn compact_evidence_preserves_instruction_coverage_and_provenance_links() {
        let ir = fixture();
        let mut ast = sample();
        let constant = |bits| {
            expression(ExprKind::Const {
                bits,
                present: Presentation::UnsignedDecimal,
            })
        };
        ast.exprs.extend([
            constant(99), // unused expression
            constant(42), // proof's original expression
            expression(ExprKind::Idiom {
                rule: "sample_identity".into(),
                args: vec![ExprId(0)],
                original: ExprId(2),
                proof: Proof::ClosedForm {
                    rule: "identity".into(),
                },
            }),
        ]);
        let original_return = ast.stmts[1].clone();
        ast.stmts.extend([
            statement(StmtKind::Eval(ExprId(1))), // unused statement
            statement(StmtKind::Eval(ExprId(2))), // retained provenance original
            Stmt {
                kind: StmtKind::Return(Some(ExprId(3))),
                duplicate_of: Some(StmtId(3)),
                ..original_return
            },
        ]);
        ast.stmts[0].kind = StmtKind::Block(vec![StmtId(4)]);
        assert!(validate(&ast, Some(&ir)).is_empty());

        let compact = super::super::compact::reachable(&ast, Cancellation::NEVER)
            .unwrap()
            .unwrap();
        assert!(validate(&compact, Some(&ir)).is_empty());
        assert_eq!(compact.stmts.len(), 3);
        assert_eq!(compact.exprs.len(), 3);
        assert_eq!(compact.stmts[0].kind, StmtKind::Block(vec![StmtId(2)]));
        assert_eq!(compact.stmts[1].kind, StmtKind::Eval(ExprId(1)));
        assert_eq!(compact.stmts[2].kind, StmtKind::Return(Some(ExprId(2))));
        assert_eq!(compact.stmts[2].duplicate_of, Some(StmtId(1)));
        assert!(matches!(
            compact.exprs[2].kind,
            ExprKind::Idiom {
                original: ExprId(1),
                ..
            }
        ));
        assert_eq!(compact.elided, ast.elided);
        assert_eq!(compact.metrics, ast.metrics);
        assert!(
            super::super::compact::reachable(&compact, Cancellation::NEVER)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn round_trips_the_ast_and_checks_origins_against_lifted_code() {
        let ir = fixture();
        assert_eq!(ir.instructions.len(), 3);
        let ast = sample();
        let json = serde_json::to_vec(&ast).unwrap();
        let read: FunctionAst = serde_json::from_slice(&json).unwrap();
        assert_eq!(read, ast);
        assert!(validate(&read, Some(&ir)).is_empty());
        assert_eq!(serde_json::to_vec(&read).unwrap(), json);

        let mut incomplete = read;
        // A pass can keep a detached block while its child is still live.
        incomplete
            .stmts
            .push(statement(StmtKind::Block(vec![StmtId(1)])));
        assert!(validate(&incomplete, Some(&ir)).is_empty());
        // An unused statement's origin cannot satisfy the body's coverage.
        incomplete.stmts[0].kind = StmtKind::Block(vec![]);
        incomplete.elided.clear();
        assert_eq!(
            validate(&incomplete, Some(&ir)),
            vec![
                Violation::MissingCoverage { va: ENTRY },
                Violation::MissingCoverage { va: ENTRY + 5 },
                Violation::MissingCoverage { va: ENTRY + 6 },
            ]
        );
    }

    #[test]
    fn identifies_invalid_references_by_arena_and_owner() {
        let mut ast = sample();
        ast.body = StmtId(4);
        ast.signature.parameters.push(VarId(3));
        ast.stmts[0].kind = StmtKind::Goto {
            label: LabelId(2),
            reason: FallbackReason::Irreducible,
        };
        ast.stmts[1].kind = StmtKind::Return(Some(ExprId(7)));
        ast.exprs[0].kind = ExprKind::Var(VarId(6));
        assert_eq!(
            validate(&ast, None),
            vec![
                Violation::Dangling {
                    from: None,
                    target: Reference::Statement(StmtId(4))
                },
                Violation::Dangling {
                    from: None,
                    target: Reference::Variable(VarId(3))
                },
                Violation::Dangling {
                    from: Some(Reference::Statement(StmtId(0))),
                    target: Reference::Label(LabelId(2)),
                },
                Violation::Dangling {
                    from: Some(Reference::Statement(StmtId(1))),
                    target: Reference::Expression(ExprId(7)),
                },
                Violation::Dangling {
                    from: Some(Reference::Expression(ExprId(0))),
                    target: Reference::Variable(VarId(6)),
                },
            ]
        );
    }

    #[test]
    fn checks_shared_statement_ownership_and_cycles() {
        let mut ast = sample();
        ast.stmts[0].kind = StmtKind::Block(vec![StmtId(1), StmtId(2)]);
        ast.stmts
            .push(statement(StmtKind::Loop { body: StmtId(1) }));
        assert_eq!(
            validate(&ast, None),
            vec![Violation::MultipleParents {
                statement: StmtId(1)
            }]
        );
        ast.stmts.push(statement(StmtKind::Return(None)));
        ast.stmts[1].duplicate_of = Some(StmtId(3));
        assert!(validate(&ast, None).is_empty());
        ast.stmts[3].duplicate_of = Some(StmtId(1));
        assert_eq!(
            validate(&ast, None),
            vec![Violation::DuplicateCycle {
                statement: StmtId(1)
            }]
        );

        ast.stmts[3].duplicate_of = None;
        ast.exprs[0].kind = ExprKind::AddressOf(ExprId(0));
        assert_eq!(
            validate(&ast, None),
            vec![Violation::Cycle {
                blocked: Reference::Expression(ExprId(0))
            }]
        );
    }

    #[test]
    fn deep_arenas_round_trip_and_report_depth_without_recursion() {
        let mut ast = sample();
        ast.stmts = (0..1_000)
            .map(|index| statement(StmtKind::Block(vec![StmtId(index + 1)])))
            .collect();
        ast.stmts.push(statement(StmtKind::Return(Some(ExprId(0)))));
        ast.exprs = (0..1_000)
            .map(|index| {
                expression(ExprKind::Unary {
                    op: UnaryOperator::Negate,
                    a: ExprId(index + 1),
                })
            })
            .collect();
        ast.exprs.push(expression(ExprKind::Const {
            bits: 1,
            present: Presentation::Hex,
        }));
        let read: FunctionAst = serde_json::from_slice(&serde_json::to_vec(&ast).unwrap()).unwrap();
        assert_eq!(ast, read);
        assert_eq!(
            validate(&read, None),
            vec![
                Violation::StatementDepth {
                    actual: 1001,
                    limit: 64
                },
                Violation::ExpressionDepth {
                    actual: 1001,
                    limit: 48
                },
            ]
        );
    }

    #[test]
    fn validation_honors_the_budget_and_cancellation() {
        let ast = sample();
        let limits = Limits {
            max_nodes: 2,
            ..Limits::default()
        };
        assert_eq!(
            validate_with_limits(&ast, None, limits, Cancellation::NEVER).unwrap(),
            vec![Violation::NodeLimit {
                actual: 3,
                limit: 2
            }]
        );
        let checkpoints = std::cell::Cell::new(0);
        let stop = || {
            checkpoints.set(checkpoints.get() + 1);
            checkpoints.get() > 5
        };
        assert!(
            validate_with_limits(&ast, None, Limits::default(), Cancellation::new(&stop)).is_err()
        );
    }
}
