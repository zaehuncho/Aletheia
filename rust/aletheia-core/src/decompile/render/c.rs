//! C text for functions whose scalar register effects and branches are represented.

use super::{operands::OperandDisplay, tokens::LiteralLink};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::CRefusal;
use crate::decompile::ast::{
    BinaryOperator, BranchPredicate, CompareOperator, ElisionReason, ExprId, ExprKind, FunctionAst,
    LabelId, NativeIntrinsic, PredicateOperation, RegisterAccess, RegisterFlow, StmtId, StmtKind,
    StringEncoding, UnaryOperator, VarId, Variable,
    check::{Reference, expression_refs, statement_refs},
};
use crate::ir::{
    Address, AddressWidth, Alu, BitwiseUnary, Extend, Function, Gpr, Location, Operation, Register,
    RegisterPart, Shift, ShiftCount, Source, Target, Value, Width,
    calls::{CallSite, proven_constant, stack::Incoming},
    flow::{Definition, Layout, Ssa},
    frame::{IndexedStackAccess, MAX_FIXED_STACK_BYTES, StackProbe, StackSlot, StackState},
    liveness::{self, Liveness, RegSet},
};
use crate::win32_api::ImportCall;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

mod calls;
mod definitions;
mod division;
mod edges;
mod idioms;
pub(in crate::decompile) mod image;
pub(in crate::decompile) mod imports;
mod predicates;
mod scalar;
mod selection;
mod setcc;
mod stack;
mod strings;
mod table_switch;
pub(in crate::decompile) use calls::ARGUMENT_REGISTERS;
pub(in crate::decompile) use calls::local_tail_signature;
use division::Divisions;
use edges::Copies;
pub(in crate::decompile) use edges::Edge;
pub(in crate::decompile) use table_switch::TableSwitches;
pub(in crate::decompile) type Markers = HashMap<ExprId, Edge>;

pub(in crate::decompile) struct Projection {
    pub(super) declarations: Vec<String>,
    pub(in crate::decompile) elided: BTreeMap<u64, ElisionReason>,
    pub(in crate::decompile) folded_origins: Vec<(ExprId, Vec<u64>)>,
    pub(super) literal_links: HashMap<ExprId, Vec<LiteralLink>>,
    pub(super) operands: HashMap<ExprId, Vec<OperandDisplay>>,
    pub(super) folded_body: Option<ExprId>,
    uses_image_address: bool,
    idiom_displays: Vec<idioms::Display>,
    text: Vec<Option<String>>,
    table_selectors: HashSet<ExprId>,
    pub(super) loop_exits: HashSet<LabelId>,
    pub(super) loop_resumes: HashSet<LabelId>,
}

pub(in crate::decompile) struct StackEvidence<'a> {
    pub(in crate::decompile) states: &'a [StackState],
    pub(in crate::decompile) frame_register: Gpr,
    pub(in crate::decompile) slots: &'a [StackSlot],
    pub(in crate::decompile) indexed: &'a [IndexedStackAccess],
    pub(in crate::decompile) arguments: &'a [Incoming],
    pub(in crate::decompile) calls: &'a [CallSite],
    pub(in crate::decompile) imports: &'a BTreeMap<u64, ImportCall>,
    pub(in crate::decompile) import_signatures: &'a BTreeMap<u64, imports::Signature>,
    pub(in crate::decompile) tail_arguments: &'a BTreeMap<u64, RegSet>,
    pub(in crate::decompile) tail_stack: &'a [Width],
    pub(in crate::decompile) image: Option<image::Image<'a>>,
    pub(in crate::decompile) probe: Option<&'a StackProbe>,
    pub(in crate::decompile) scaffolding: &'a [Source],
    pub(in crate::decompile) tables: &'a TableSwitches,
    pub(in crate::decompile) track_operands: bool,
}

impl StackEvidence<'_> {
    fn frame_limit(&self) -> i64 {
        self.probe
            .map_or(MAX_FIXED_STACK_BYTES, |probe| i64::from(probe.size))
    }
}

pub(in crate::decompile) struct Plan {
    calls: calls::Calls,
    liveness: Liveness,
    divisions: Divisions,
    pub(in crate::decompile) copies: Copies,
}

impl Plan {
    pub(in crate::decompile) fn prepare(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        ssa: &Ssa,
        stack_evidence: &StackEvidence<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Result<Self, CRefusal>, Cancelled> {
        let ir = layout.function;
        if let Some(reason) = Projection::structural_refusal(ast, ir, stack_evidence, cancel)? {
            return Ok(Err(reason));
        }
        let calls = match calls::Calls::collect(
            layout,
            stack_evidence.calls,
            stack_evidence.imports,
            stack_evidence.import_signatures,
            stack_evidence.states,
            stack_evidence.tail_arguments,
            cancel,
        )? {
            Ok(calls) => {
                let live = calls.liveness(layout, ast.signature.integer_result, cancel)?;
                Ok((calls, live))
            }
            Err(reason) => Err(reason),
        };
        let call_liveness = calls
            .as_ref()
            .ok()
            .and_then(|(calls, live)| (!calls.is_empty()).then_some(live));
        let divisions = Divisions::collect(layout, ssa, call_liveness, cancel)?;
        if let Some(reason) =
            Projection::instruction_refusal(ir, stack_evidence, &divisions, cancel)?
        {
            return Ok(Err(reason));
        }
        let Some(flow) = &ast.register_flow else {
            return Ok(Err(CRefusal::MissingRegisterFlow));
        };
        let (calls, liveness) = match calls {
            Ok(plan) => plan,
            Err(reason) => return Ok(Err(reason)),
        };
        if let Some(address) = calls.unsafe_live_state(layout, &liveness) {
            return Ok(Err(CRefusal::UnsupportedInstruction { address }));
        }
        for (at, instruction) in layout.function.instructions.iter().enumerate() {
            cancel.check()?;
            let address = instruction.source.va;
            let live = liveness.live_out(at);
            if matches!(instruction.operation, Operation::BitTest { .. })
                && live
                    .difference(RegSet::flag(liveness::Flag::Carry))
                    .has_flags()
            {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
            if matches!(
                instruction.operation,
                Operation::Shift { .. } | Operation::BitSet { .. }
            ) && live.has_flags()
                && !divisions.represents(address)
            {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
        }
        let Some(copies) = Copies::collect(flow, layout, &liveness, cancel)? else {
            return Ok(Err(CRefusal::UnsupportedJoin));
        };
        Ok(Ok(Self {
            calls,
            liveness,
            divisions,
            copies,
        }))
    }
}

pub(super) fn loop_effects(ast: &FunctionAst, id: StmtId) -> Option<&[StmtId]> {
    let StmtKind::Block(items) = &ast.stmts[id.0 as usize].kind else {
        return None;
    };
    items
        .iter()
        .all(|id| {
            matches!(
                ast.stmts[id.0 as usize].kind,
                StmtKind::Eval(_) | StmtKind::Comment(_)
            )
        })
        .then_some(items)
}

pub(super) fn loop_effect_text(text: &str) -> Option<&str> {
    let expression = text.trim().strip_suffix(';')?.trim_end();
    (!expression.is_empty() && !expression.contains([';', '\n', '\r'])).then_some(expression)
}

impl Projection {
    fn structural_refusal(
        ast: &FunctionAst,
        ir: &Function,
        stack: &StackEvidence<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<CRefusal>, Cancelled> {
        if ast.metrics.unresolved_transfers != 0 {
            return Ok(Some(CRefusal::UnresolvedTransfer));
        }
        // When the entry is a lone jump above the rest of the lift, a
        // separate function can own the bytes and its return convention.
        if let Some(entry) = ir.instructions.last()
            && entry.source.va == ir.entry_va
            && !stack.tail_arguments.contains_key(&entry.source.va)
            && let Operation::Jump {
                target: Target::Direct { va },
            } = entry.operation
            && va < ir.entry_va
        {
            return Ok(Some(CRefusal::UnprovenTailTransfer {
                address: ir.entry_va,
                target: va,
            }));
        }
        if ir.seh.is_some() || ir.cxx_eh.is_some() {
            return Ok(Some(CRefusal::ExceptionHandling));
        }
        if ast.signature.scalar_result.is_some()
            || ast
                .signature
                .parameters
                .iter()
                .any(|id| parameter_type(&ast.variables[id.0 as usize]).is_none())
        {
            return Ok(Some(CRefusal::UnsupportedSignature));
        }
        if let Some(refusal) = scalar::refusal(ir, cancel)? {
            return Ok(Some(refusal));
        }
        Ok(None)
    }

    fn instruction_refusal(
        ir: &Function,
        stack: &StackEvidence<'_>,
        divisions: &Divisions,
        cancel: Cancellation<'_>,
    ) -> Result<Option<CRefusal>, Cancelled> {
        for instruction in &ir.instructions {
            cancel.check()?;
            if !supported(&instruction.operation, stack.frame_register)
                && !stack.tail_arguments.contains_key(&instruction.source.va)
                && !stack.tables.elides(instruction.source.va)
                && stack::probed_adjustment(instruction, stack.probe).is_none()
                && !divisions.represents(instruction.source.va)
            {
                return Ok(Some(CRefusal::UnsupportedInstruction {
                    address: instruction.source.va,
                }));
            }
        }
        Ok(None)
    }

    /// The decompiler validates the AST and prepares its register flow before projection.
    pub(in crate::decompile) fn build(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        ssa: &Ssa,
        plan: &Plan,
        markers: &Markers,
        stack_evidence: &StackEvidence<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Result<Self, CRefusal>, Cancelled> {
        let Some(flow) = &ast.register_flow else {
            return Ok(Err(CRefusal::MissingRegisterFlow));
        };
        let Plan {
            calls,
            liveness,
            divisions,
            copies,
        } = plan;
        let Some(stack) =
            stack::Stack::prove(layout, ssa, stack_evidence, calls, liveness, cancel)?
        else {
            return Ok(Err(CRefusal::UnsupportedProjection));
        };
        if flow.phis.iter().any(|phi| {
            stack.omits_register(phi.register)
                && phi
                    .inputs
                    .iter()
                    .any(|input| input.variable != phi.variable)
        }) {
            return Ok(Err(CRefusal::UnsupportedJoin));
        }
        let mut out = Self {
            declarations: Vec::new(),
            elided: BTreeMap::new(),
            folded_origins: Vec::new(),
            literal_links: HashMap::new(),
            operands: HashMap::new(),
            folded_body: None,
            uses_image_address: false,
            idiom_displays: Vec::new(),
            text: vec![None; ast.exprs.len()],
            table_selectors: HashSet::new(),
            loop_exits: HashSet::new(),
            loop_resumes: HashSet::new(),
        };
        if markers.is_empty()
            && copies.assignments.is_empty()
            && out.fold_terminal_remainder(ast, layout, flow, cancel)?
        {
            return Ok(Ok(out));
        }
        let mut builder = Builder {
            ast,
            flow,
            layout,
            ssa,
            liveness,
            stack,
            calls,
            divisions,
            selections: selection::Selections::collect(layout, ssa, liveness, cancel)?,
            idiom_displays: Vec::new(),
            imports: stack_evidence.imports,
            image: stack_evidence.image,
            scaffolding: stack_evidence.scaffolding,
            tables: stack_evidence.tables,
            track_operands: stack_evidence.track_operands,
            copies,
            captures: predicates::Captures::collect(ast, layout, ssa, cancel)?,
            conditions: setcc::Conditions::collect(ast, layout, ssa, cancel)?,
            scalars: scalar::Lanes::collect(layout.function, cancel)?,
            seen_edges: BTreeSet::new(),
            emitted_captures: BTreeSet::new(),
            needed_captures: BTreeSet::new(),
            copy_temporaries: 0,
            references: definitions::References::default(),
            loads: BTreeSet::new(),
            stores: BTreeSet::new(),
        };
        let mut statements = vec![false; ast.stmts.len()];
        let mut expressions = vec![false; ast.exprs.len()];
        let mut references: Vec<_> = std::iter::repeat_with(definitions::References::default)
            .take(ast.exprs.len())
            .collect();
        let mut pending = vec![Reference::Statement(ast.body)];
        let mut loop_expressions = Vec::new();
        let mut projected_loops = HashSet::new();
        let mut jump_labels = HashSet::new();
        while let Some(reference) = pending.pop() {
            cancel.check()?;
            let mut enqueue = |child| {
                cancel.check()?;
                pending.push(child);
                Ok(())
            };
            match reference {
                Reference::Statement(id)
                    if !std::mem::replace(&mut statements[id.0 as usize], true) =>
                {
                    let kind = &ast.stmts[id.0 as usize].kind;
                    if let StmtKind::Switch {
                        selector,
                        cases,
                        default,
                        guard,
                    } = kind
                        && let ExprKind::Intrinsic {
                            native: Some(NativeIntrinsic::JumpTable { table, .. }),
                            ..
                        } = &ast.exprs[selector.0 as usize].kind
                        && stack_evidence.tables.get(table.dispatch_va).is_some()
                        && cases.iter().all(|case| case.last.is_none())
                    {
                        out.table_selectors.insert(*selector);
                        enqueue(Reference::Expression(*selector))?;
                        for case in cases {
                            enqueue(Reference::Statement(case.body))?;
                        }
                        if guard.is_some()
                            && let Some(default) = default
                        {
                            enqueue(Reference::Statement(*default))?;
                        }
                        continue;
                    }
                    let supported = match kind {
                        StmtKind::Switch {
                            selector,
                            cases,
                            guard: None,
                            ..
                        } => {
                            cases.iter().all(|case| case.last.is_none())
                                && matches!(
                                    &ast.exprs[selector.0 as usize].kind,
                                    ExprKind::Intrinsic {
                                        native: Some(NativeIntrinsic::ComparisonSwitch { .. }),
                                        ..
                                    }
                                )
                        }
                        StmtKind::DoWhile {
                            label,
                            condition_effects,
                            ..
                        } => {
                            if let Some(id) = condition_effects {
                                // An update before the next iteration is a
                                // comma expression in the portable C tail.
                                let Some(items) = loop_effects(ast, *id) else {
                                    return Ok(Err(CRefusal::UnsupportedProjection));
                                };
                                loop_expressions.extend(items.iter().filter_map(|id| {
                                    match ast.stmts[id.0 as usize].kind {
                                        StmtKind::Eval(expr) => Some(expr),
                                        _ => None,
                                    }
                                }));
                            }
                            label.is_none_or(|label| projected_loops.insert(label))
                        }
                        StmtKind::While { label, .. } => {
                            label.is_none_or(|label| projected_loops.insert(label))
                        }
                        StmtKind::Break { label } => {
                            out.loop_exits.extend(*label);
                            true
                        }
                        StmtKind::Continue { label } => {
                            out.loop_resumes.extend(*label);
                            true
                        }
                        StmtKind::Goto { label, .. } => {
                            jump_labels.insert(*label);
                            true
                        }
                        _ => matches!(
                            kind,
                            StmtKind::Block(_)
                                | StmtKind::Eval(_)
                                | StmtKind::If { .. }
                                | StmtKind::Return(_)
                                | StmtKind::Label(_)
                                | StmtKind::Comment(_)
                        ),
                    };
                    if !supported {
                        return Ok(Err(CRefusal::UnsupportedProjection));
                    }
                    statement_refs(kind, enqueue)?;
                }
                Reference::Expression(id)
                    if !std::mem::replace(&mut expressions[id.0 as usize], true) =>
                {
                    let expr = &ast.exprs[id.0 as usize];
                    let text = if let Some(&edge) = markers.get(&id) {
                        Some(builder.edge_assignments(edge).join(", ") + ";")
                    } else {
                        let Some(text) = builder.expression(id, &mut out.elided) else {
                            let refusal = match &expr.kind {
                                ExprKind::Intrinsic {
                                    native:
                                        Some(NativeIntrinsic::IntegerEffect { source, operation }),
                                    ..
                                } => builder.conditions.refusal(source.va, operation),
                                _ => None,
                            };
                            return Ok(Err(refusal.unwrap_or(CRefusal::UnsupportedProjection)));
                        };
                        text
                    };
                    out.text[id.0 as usize] = text;
                    references[id.0 as usize] = std::mem::take(&mut builder.references);
                    // These probes replay the old comparison chain in the AST
                    // evaluator. C emits only the selector, so their pending
                    // edge copies must still fail the completeness check.
                    if !matches!(
                        &expr.kind,
                        ExprKind::Intrinsic {
                            native: Some(NativeIntrinsic::ComparisonSwitch { .. }),
                            ..
                        }
                    ) {
                        expression_refs(&expr.kind, &mut enqueue)?;
                    }
                }
                _ => {}
            }
        }
        if !out.loop_exits.is_subset(&projected_loops)
            || !out.loop_resumes.is_subset(&projected_loops)
            || !jump_labels.is_disjoint(&projected_loops)
            || loop_expressions
                .iter()
                .filter_map(|&expr| out.text(expr))
                .any(|text| loop_effect_text(text).is_none())
            || builder.seen_edges.len() != copies.assignments.len()
            || !builder.needed_captures.is_subset(&builder.emitted_captures)
            || !builder.conditions_complete()
            || !builder.scalars_complete()
            || !divisions.complete(&builder.idiom_displays)
            || !builder.selections.complete(&builder.idiom_displays)
        {
            return Ok(Err(CRefusal::UnsupportedProjection));
        }
        let used = definitions::retain_used(&mut out, references, ast.variables.len(), cancel)?;
        let Some(declarations) = builder.declarations(&used, out.uses_image_address, cancel)?
        else {
            return Ok(Err(CRefusal::UnsupportedProjection));
        };
        out.declarations = declarations;
        out.idiom_displays = builder.idiom_displays;
        Ok(Ok(out))
    }

    pub(super) fn text(&self, id: ExprId) -> Option<&str> {
        self.text[id.0 as usize].as_deref()
    }

    pub(super) fn projects_table(&self, selector: ExprId) -> bool {
        self.table_selectors.contains(&selector)
    }
}

pub(super) fn parameter_type(parameter: &Variable) -> Option<&str> {
    let width = parameter.width?;
    let ty = parameter.ty.as_ref()?.display.as_deref()?;
    if ty == unsigned_type(width) {
        Some(ty)
    } else if width == Width::W64
        && ty
            .strip_prefix("struct ")
            .and_then(|tag| tag.strip_suffix("_layout *"))
            == Some(parameter.name.as_str())
    {
        Some("void *")
    } else {
        None
    }
}

fn valid_address(address: Address) -> bool {
    matches!(address.scale, 1 | 2 | 4 | 8)
}

fn memory_operand(left: Value, right: Value) -> Option<Value> {
    [left, right].into_iter().find(|value| {
        matches!(
            value,
            Value::Read {
                location: Location::Memory { .. }
            }
        )
    })
}

fn supported(operation: &Operation, frame_register: Gpr) -> bool {
    if stack::operation(operation, frame_register).is_some() {
        return true;
    }
    let scalar = |value| {
        matches!(
            value,
            Value::Immediate { .. }
                | Value::Read {
                    location: Location::Register { .. }
                }
        )
    };
    let readable = |value| {
        scalar(value)
            || matches!(value, Value::Read { location: Location::Memory { address, .. } } if valid_address(address))
    };
    match *operation {
        Operation::Nop
        | Operation::Branch { .. }
        | Operation::Jump {
            target: Target::Direct { .. },
        }
        | Operation::Call { .. }
        | Operation::Return { stack_adjust: 0 } => true,
        Operation::Move {
            destination,
            source,
            ..
        }
        | Operation::Update {
            destination,
            source,
            ..
        } => match destination {
            Location::Register { register } => register.parent != Gpr::Rsp && readable(source),
            Location::Memory { address, .. } => valid_address(address) && scalar(source),
        },
        Operation::Negate { destination } => match destination {
            Location::Register { register } => register.parent != Gpr::Rsp,
            Location::Memory { address, .. } => valid_address(address),
        },
        Operation::BitTest {
            base: destination,
            bit,
        }
        | Operation::BitSet { destination, bit } => {
            let width = destination.part.width();
            destination.parent != Gpr::Rsp
                && width != Width::W8
                && match bit {
                    Value::Immediate {
                        width: index_width, ..
                    } => index_width == Width::W8 || index_width == width,
                    Value::Read {
                        location: Location::Register { register },
                    } => register.parent != Gpr::Rsp && register.part.width() == width,
                    Value::Read { .. } => false,
                }
        }
        // A CL count needs an explicit mask in C. Only 32- and 64-bit
        // registers are admitted: their masked count stays below the width.
        Operation::Shift {
            destination: Location::Register { register },
            count,
            ..
        } => {
            register.parent != Gpr::Rsp
                && match count {
                    ShiftCount::Immediate(count) => {
                        (1..register.part.width().bits()).contains(&u32::from(count))
                    }
                    ShiftCount::Cl => {
                        matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64)
                    }
                }
        }
        Operation::Address {
            destination,
            address,
        } => destination.parent != Gpr::Rsp && valid_address(address),
        Operation::BitNot {
            destination,
            operator: BitwiseUnary::ByteSwap,
        } => {
            destination.parent != Gpr::Rsp
                && matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64)
        }
        Operation::Compare { left, right, .. } => {
            (scalar(left) && readable(right)) || (scalar(right) && readable(left))
        }
        Operation::Multiply {
            destination,
            left,
            right,
        } => {
            let width = destination.part.width();
            destination.parent != Gpr::Rsp
                && width != Width::W8
                && left.width() == width
                && right.width() == width
                && ((scalar(left) && readable(right)) || (scalar(right) && readable(left)))
        }
        Operation::SetCondition { destination, .. } => setcc::admits(destination),
        Operation::ScalarMove { .. }
        | Operation::MergeAvxScalar { .. }
        | Operation::LoadAvxScalar { .. }
        | Operation::ZeroVectorUpper => scalar::admits(operation),
        // A memory-source CMOV reads the operand even when the condition is
        // false. A C conditional expression would skip that read.
        Operation::ConditionalMove {
            destination,
            source: Location::Register { register },
            ..
        } => {
            destination.parent != Gpr::Rsp
                && matches!(
                    destination.part,
                    RegisterPart::Low16 | RegisterPart::Low32 | RegisterPart::Full64
                )
                && destination.part == register.part
        }
        _ => false,
    }
}

struct Builder<'a> {
    ast: &'a FunctionAst,
    flow: &'a RegisterFlow,
    layout: &'a Layout<'a>,
    ssa: &'a Ssa,
    liveness: &'a Liveness,
    stack: stack::Stack,
    calls: &'a calls::Calls,
    divisions: &'a Divisions,
    selections: selection::Selections,
    idiom_displays: Vec<idioms::Display>,
    imports: &'a BTreeMap<u64, ImportCall>,
    image: Option<image::Image<'a>>,
    scaffolding: &'a [Source],
    tables: &'a TableSwitches,
    track_operands: bool,
    copies: &'a Copies,
    captures: predicates::Captures,
    conditions: setcc::Conditions,
    scalars: scalar::Lanes,
    seen_edges: BTreeSet<Edge>,
    emitted_captures: BTreeSet<u64>,
    needed_captures: BTreeSet<u64>,
    copy_temporaries: usize,
    references: definitions::References,
    loads: BTreeSet<u32>,
    stores: BTreeSet<u32>,
}

impl Builder<'_> {
    fn expression(
        &mut self,
        id: ExprId,
        elided: &mut BTreeMap<u64, ElisionReason>,
    ) -> Option<Option<String>> {
        let expr = &self.ast.exprs[id.0 as usize];
        let ExprKind::Intrinsic {
            native, name, args, ..
        } = &expr.kind
        else {
            return match &expr.kind {
                ExprKind::Unary {
                    op: UnaryOperator::LogicalNot,
                    ..
                }
                | ExprKind::Binary {
                    op: BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr,
                    ..
                } => Some(None),
                ExprKind::Comma(items)
                    if items.split_last().is_some_and(|(_, effects)| {
                        effects.iter().all(|item| matches!(
                        &self.ast.exprs[item.0 as usize].kind,
                        ExprKind::Intrinsic {
                            native: Some(NativeIntrinsic::IntegerEffect { operation, .. }), ..
                        } if matches!(operation.as_ref(), Operation::Compare { .. })
                    ))
                    }) =>
                {
                    Some(None)
                }
                _ => None,
            };
        };
        match native {
            Some(NativeIntrinsic::Annotation) => Some(None),
            None if name == "win64_declaration" => Some(None),
            Some(NativeIntrinsic::Always) => Some(Some("1".into())),
            Some(NativeIntrinsic::LoopProgress) => {
                Some(Some("((void)(volatile unsigned char){0}, 1)".into()))
            }
            Some(NativeIntrinsic::CaptureSwitch { dispatch_va, .. })
                if self.tables.get(*dispatch_va).is_some() =>
            {
                Some(None)
            }
            Some(NativeIntrinsic::JumpTable { table, .. }) => {
                let proof = self.tables.get(table.dispatch_va)?;
                self.references.folded.extend_from_slice(&proof.origins);
                self.value(
                    proof.compare,
                    Value::Read {
                        location: proof.selector,
                    },
                )
                .map(Some)
            }
            Some(NativeIntrinsic::ComparisonSwitch { register }) => {
                let first_compare = &self.ast.exprs[args.first()?.0 as usize];
                let ExprKind::Intrinsic {
                    native: Some(NativeIntrinsic::IntegerEffect { source, .. }),
                    ..
                } = &first_compare.kind
                else {
                    return None;
                };
                self.value(
                    source.va,
                    Value::Read {
                        location: Location::Register {
                            register: *register,
                        },
                    },
                )
                .map(Some)
            }
            Some(NativeIntrinsic::Branch {
                predicate,
                target_va,
                fallthrough_va,
                ..
            }) => {
                let from = Some(expr.origins.first()?.va);
                let test = if let Some(predicate) = predicate {
                    self.predicate(predicate)?
                } else {
                    let predicate = self.captures.branches.get(&id)?;
                    let va = predicate.source.va;
                    self.needed_captures.insert(va);
                    Self::comparison_text(
                        predicate,
                        format!("cmp_{va:x}_left"),
                        format!("cmp_{va:x}_right"),
                    )
                };
                Some(Some(self.branch_test(
                    test,
                    from,
                    *target_va,
                    *fallthrough_va,
                )))
            }
            Some(NativeIntrinsic::ReturnValue { width }) => {
                let part = match width {
                    Width::W8 => RegisterPart::Low8,
                    Width::W16 => RegisterPart::Low16,
                    Width::W32 => RegisterPart::Low32,
                    Width::W64 => RegisterPart::Full64,
                };
                self.value(
                    expr.origins.first()?.va,
                    Value::Read {
                        location: Location::Register {
                            register: Register {
                                parent: Gpr::Rax,
                                part,
                            },
                        },
                    },
                )
                .map(Some)
            }
            Some(NativeIntrinsic::Call { source, .. }) => {
                if self.stack.elides(source.va) || self.scaffolding.contains(source) {
                    elided.insert(source.va, ElisionReason::Scaffolding);
                    Some(None)
                } else {
                    self.call(source.va).map(Some)
                }
            }
            Some(NativeIntrinsic::ImportTailCall { source, width, .. }) => {
                if width.is_none() {
                    self.call(source.va).map(Some)
                } else {
                    self.call_value(source.va).map(Some)
                }
            }
            Some(NativeIntrinsic::LocalTailCall { source, .. }) => {
                self.call_value(source.va).map(Some)
            }
            Some(NativeIntrinsic::VectorEffect { source, operation }) => {
                self.scalar_effect(source.va, operation, elided)
            }
            Some(NativeIntrinsic::IntegerEffect { source, operation }) => {
                if self.scaffolding.contains(source) {
                    elided.insert(source.va, ElisionReason::Scaffolding);
                    return Some(None);
                }
                if self.tables.elides(source.va) {
                    elided.insert(source.va, ElisionReason::Folded);
                    return Some(None);
                }
                if self.divisions.removes(source.va) || self.selections.removes(source.va) {
                    elided.insert(source.va, ElisionReason::Folded);
                    return Some(None);
                }
                if let Some(assignment) = self.division_assignment(id, source.va)? {
                    return Some(Some(assignment));
                }
                if let Some(assignment) = self.selection_assignment(id, source.va)? {
                    return Some(Some(assignment));
                }
                if let Some(capture) = self.condition_capture(source.va, operation) {
                    return capture.map(Some);
                }
                if let Operation::Compare { left, right, .. } = **operation
                    && let Some(memory) = memory_operand(left, right)
                {
                    return self
                        .capture_comparison(source.va, left, right, memory)
                        .map(Some);
                }
                if let Some(reason) = self.elision(source.va, operation) {
                    elided.insert(source.va, reason);
                    return Some(None);
                }
                if let Some(bits) = self.calls.pointer_load(source.va)
                    && let Operation::Move {
                        destination: Location::Register { register },
                        ..
                    } = **operation
                {
                    return self
                        .assign(source.va, register, format!("(uint64_t){bits:#x}ULL"))
                        .map(Some);
                }
                self.references.required = liveness::effects(operation).reads_memory;
                self.assignment(source.va, operation).map(Some)
            }
            _ => None,
        }
    }

    fn call(&mut self, va: u64) -> Option<String> {
        let call = self.calls.get(va)?;
        let text = self.call_value(va)?;
        let Some(part) = call.result else {
            return Some(format!("{text};"));
        };
        if self.live_out(va).contains_gpr(Gpr::Rax) {
            self.references.required = true;
            self.assign(
                va,
                Register {
                    parent: Gpr::Rax,
                    part,
                },
                text,
            )
        } else {
            Some(format!("(void){text};"))
        }
    }

    fn call_value(&mut self, va: u64) -> Option<String> {
        let call = self.calls.get(va)?;
        self.references
            .folded
            .extend(call.target_setup.iter().copied());
        if !call.imported
            && let Some(proof) = self.layout.function.indirect_target(va)
        {
            self.references.folded.extend(
                proof
                    .definitions
                    .iter()
                    .map(|source| source.va)
                    .filter(|&va| self.layout.index(va).is_some()),
            );
        }
        let mut values = Vec::with_capacity(call.arguments.len());
        for (position, &argument) in call.arguments.iter().enumerate() {
            let mut value = match argument {
                calls::Argument::Hole => "(uint64_t)0".into(),
                calls::Argument::Pointer { register, .. } => {
                    if let Some((value, definitions)) = self.stack.pointer_argument(va, position) {
                        self.references.folded.extend_from_slice(definitions);
                        value
                    } else {
                        let value = self.call_register_argument(va, register, None)?;
                        format!("(void *){value}")
                    }
                }
                calls::Argument::Register(register) => {
                    let encoding = self
                        .imports
                        .get(&va)
                        .and_then(|import| import.prototype.parameters.get(position))
                        .and_then(|parameter| strings::encoding(&parameter.ty));
                    self.call_register_argument(va, register, encoding)?
                }
                calls::Argument::Stack { offset, width } => {
                    let (value, origins) = self.stack.outgoing(offset, width, call.tail)?;
                    for origin in origins.into_iter().flatten() {
                        if !self.references.folded.contains(&origin) {
                            self.references.folded.push(origin);
                        }
                    }
                    value
                }
            };
            if call.imported
                && let Some(symbolic) = self
                    .imports
                    .get(&va)?
                    .symbolic_arguments
                    .iter()
                    .find(|item| item.position == position + 1)
                && symbolic.names.iter().all(|name| imports::identifier(name))
            {
                value.push_str(&format!(" /* {} */", symbolic.names.join(" | ")));
                if !self.references.folded.contains(&symbolic.definition.va) {
                    self.references.folded.push(symbolic.definition.va);
                }
            }
            values.push(value);
        }
        Some(format!("{}({})", call.name, values.join(", ")))
    }

    fn call_register_argument(
        &mut self,
        va: u64,
        mut register: Register,
        encoding: Option<StringEncoding>,
    ) -> Option<String> {
        const MAX_COPIES: usize = 16;
        let call = self.layout.index(va)?;
        let mut use_at = call;
        if matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64) {
            for _ in 0..MAX_COPIES {
                let Some(Definition::Write(definition)) =
                    self.ssa.register(use_at, register.parent)
                else {
                    break;
                };
                let instruction = &self.layout.function.instructions[definition];
                let Operation::Move {
                    destination:
                        Location::Register {
                            register: destination,
                        },
                    source:
                        Value::Read {
                            location: Location::Register { register: source },
                        },
                    extend: Extend::None,
                } = instruction.operation
                else {
                    break;
                };
                // A coalesced C variable may have been overwritten since the copy.
                // Only forward a source definition that is also live at the call.
                if destination != register
                    || source.part != register.part
                    || !self.layout.straight(definition, use_at)
                    || self
                        .ssa
                        .register(definition, source.parent)
                        .is_none_or(|reaching| {
                            self.ssa.register(call, source.parent) != Some(reaching)
                        })
                {
                    break;
                }
                if !self.references.folded.contains(&instruction.source.va) {
                    self.references.folded.push(instruction.source.va);
                }
                use_at = definition;
                register = source;
            }
        }
        if let (Some(encoding), Some(image)) = (encoding, self.image)
            && register.part == RegisterPart::Full64
            && let Some(Definition::Write(definition)) = self.ssa.register(use_at, register.parent)
        {
            let instruction = &self.layout.function.instructions[definition];
            if let Operation::Address {
                destination,
                address:
                    address @ Address {
                        width: AddressWidth::W64,
                        base: None,
                        index: None,
                        displacement,
                        ..
                    },
            } = instruction.operation
                && destination == register
                && let Some(link) = image.literal(displacement, encoding)
            {
                let source = instruction.source;
                let value = self
                    .image_address_value(source, address)
                    .unwrap_or_else(|| format!("(uint64_t){displacement:#x}ULL"));
                let argument = format!("{value} {}", link.comment);
                self.references.literals.push(link);
                if !self.references.folded.contains(&source.va) {
                    self.references.folded.push(source.va);
                }
                return Some(argument);
            }
        }
        self.value(
            self.layout.va(use_at),
            Value::Read {
                location: Location::Register { register },
            },
        )
    }

    fn capture_comparison(
        &mut self,
        va: u64,
        left: Value,
        right: Value,
        memory: Value,
    ) -> Option<String> {
        if self.captures.definitions.contains_key(&va) {
            let left = self.operand_value(va, 0, left)?;
            let right = self.operand_value(va, 1, right)?;
            self.emitted_captures.insert(va);
            Some(format!(
                "cmp_{va:x}_left = {left}, cmp_{va:x}_right = {right};"
            ))
        } else {
            Some(format!("(void){};", self.value(va, memory)?))
        }
    }

    fn elision(&self, va: u64, operation: &Operation) -> Option<ElisionReason> {
        if self.stack.elides(va) || self.calls.folds_target_setup(va) {
            return Some(ElisionReason::Folded);
        }
        if matches!(operation, Operation::Nop) {
            return Some(ElisionReason::Nop);
        }
        let effect = liveness::effects(operation);
        let live = self.live_out(va);
        let dead = !effect.reads_memory
            && !effect.writes_memory
            && !effect.untracked
            && !effect.defs.is_empty()
            && !effect.defs.intersects(live);
        match operation {
            Operation::Compare { .. } | Operation::BitTest { .. } if dead => {
                Some(ElisionReason::DeadFlags)
            }
            Operation::Compare { .. } | Operation::BitTest { .. } => Some(ElisionReason::Folded),
            Operation::Move { .. }
            | Operation::Update { .. }
            | Operation::Address { .. }
            | Operation::Multiply { .. }
            | Operation::Shift { .. }
            | Operation::BitSet { .. }
            | Operation::BitNot { .. }
                if dead =>
            {
                Some(ElisionReason::DeadRegister)
            }
            _ => None,
        }
    }

    fn live_out(&self, va: u64) -> RegSet {
        self.layout
            .index(va)
            .map_or(RegSet::ALL, |at| self.liveness.live_out(at))
    }

    fn assignment(&mut self, va: u64, operation: &Operation) -> Option<String> {
        match *operation {
            Operation::Move {
                destination,
                source: value,
                extend,
            } => {
                let mut value_text = self.operand_value(va, 1, value)?;
                if extend == Extend::Sign {
                    value_text = format!("(int{}_t)({value_text})", value.width().bits());
                }
                self.write(va, destination, value_text)
            }
            Operation::Negate { destination } if !self.live_out(va).has_flags() => {
                let value = self.value(
                    va,
                    Value::Read {
                        location: destination,
                    },
                )?;
                self.write(va, destination, format!("0ULL - (uint64_t)({value})"))
            }
            Operation::BitSet { destination, bit } => {
                let value = self.value(
                    va,
                    Value::Read {
                        location: Location::Register {
                            register: destination,
                        },
                    },
                )?;
                let index = self.operand_value(va, 1, bit)?;
                let mask = destination.part.width().bits() - 1;
                self.assign(
                    va,
                    destination,
                    format!("{value} | (1ULL << ((uint64_t)({index}) & {mask}ULL))"),
                )
            }
            Operation::Shift {
                destination: Location::Register { register },
                operator,
                count,
            } => {
                let value = self.value(
                    va,
                    Value::Read {
                        location: Location::Register { register },
                    },
                )?;
                let bits = register.part.width().bits();
                let immediate = count.immediate();
                let count = match count {
                    ShiftCount::Immediate(count) => count.to_string(),
                    // C leaves a shift by the width or more undefined, so the
                    // hardware mask is explicit. It keeps the count below `bits`.
                    ShiftCount::Cl => {
                        let cl = self.value(
                            va,
                            Value::Read {
                                location: Location::Register {
                                    register: ShiftCount::REGISTER,
                                },
                            },
                        )?;
                        let mask = ShiftCount::mask(register.part.width());
                        if u32::from(mask) >= bits {
                            return None;
                        }
                        format!("((uint64_t)({cl}) & {mask}ULL)")
                    }
                };
                let value = match operator {
                    Shift::Left => format!("(uint64_t)({value}) << {count}"),
                    Shift::RightLogical => format!("(uint64_t)({value}) >> {count}"),
                    Shift::RightArithmetic => {
                        // Flipping the sign bit adds a bias to the signed value.
                        // Subtract the shifted bias using unsigned C arithmetic.
                        let bias = 1u64 << (bits - 1);
                        let shifted_bias = match immediate {
                            Some(count) => format!("{:#x}ULL", bias >> count),
                            None => format!("({bias:#x}ULL >> {count})"),
                        };
                        format!(
                            "(((uint64_t)({value}) ^ {bias:#x}ULL) >> {count}) - {shifted_bias}"
                        )
                    }
                    // Both shift amounts stay below the width, and a zero
                    // count ORs the value with itself.
                    Shift::RotateLeft | Shift::RotateRight => {
                        let (first, second) = if operator == Shift::RotateLeft {
                            ("<<", ">>")
                        } else {
                            (">>", "<<")
                        };
                        let complement = bits - 1;
                        format!(
                            "((uint64_t)({value}) {first} {count}) | ((uint64_t)({value}) {second} (({bits}ULL - {count}) & {complement}ULL))"
                        )
                    }
                };
                self.assign(va, register, value)
            }
            Operation::Update {
                destination,
                source: value,
                operator,
                ..
            } => {
                let lhs = Value::Read {
                    location: destination,
                };
                let value_text = if lhs == value
                    && matches!(destination, Location::Register { .. })
                    && matches!(operator, Alu::Xor | Alu::Subtract)
                {
                    "0".into()
                } else {
                    let lhs = self.value(va, lhs)?;
                    let rhs = self.operand_value(va, 1, value)?;
                    let op = match operator {
                        Alu::Add => "+",
                        Alu::Subtract => "-",
                        Alu::And => "&",
                        Alu::Or => "|",
                        Alu::Xor => "^",
                    };
                    format!("{lhs} {op} {rhs}")
                };
                self.write(va, destination, value_text)
            }
            Operation::Address {
                destination,
                address,
            } => {
                let value = if destination.part == RegisterPart::Full64 {
                    let source = self.layout.function.instructions[self.layout.index(va)?].source;
                    self.image_address_value(source, address)
                } else {
                    None
                };
                let value = value.or_else(|| self.address(va, address))?;
                self.assign(va, destination, value)
            }
            Operation::BitNot {
                destination,
                operator: BitwiseUnary::ByteSwap,
            } => {
                let value = self.value(
                    va,
                    Value::Read {
                        location: Location::Register {
                            register: destination,
                        },
                    },
                )?;
                let value = byte_swap(&value, destination.part.width())?;
                self.assign(va, destination, value)
            }
            Operation::Multiply {
                destination,
                left,
                right,
            } if !self.live_out(va).has_flags() => {
                let left = self.value(va, left)?;
                // Only the three-operand IMUL form can have an immediate.
                let right = self.operand_value(va, 2, right)?;
                // The low bits agree for signed and unsigned multiplication.
                // Widen before multiplying so C integer promotions cannot
                // turn a 16-bit operand into a signed overflow.
                self.assign(
                    va,
                    destination,
                    format!("(uint64_t)({left}) * (uint64_t)({right})"),
                )
            }
            Operation::SetCondition { destination, .. } => {
                let value = self.condition_value(va)?;
                self.write(va, destination, value)
            }
            Operation::ConditionalMove {
                destination,
                source,
                ..
            } => {
                let condition = self.condition_value(va)?;
                let moved = self.value(va, Value::Read { location: source })?;
                let previous = self.value(
                    va,
                    Value::Read {
                        location: Location::Register {
                            register: destination,
                        },
                    },
                )?;
                // Both outcomes go through the destination width. In particular,
                // a 32-bit conditional move clears the high half on either path.
                self.assign(
                    va,
                    destination,
                    format!("({condition}) ? {moved} : {previous}"),
                )
            }
            _ => None,
        }
    }

    fn image_address_value(&mut self, source: Source, address: Address) -> Option<String> {
        let rva = self.image?.pc_relative_data_rva(source, address)?;
        self.references.uses_image_address = true;
        Some(format!("aletheia_image_address((uint32_t){rva:#x}ULL)"))
    }

    fn address(&mut self, va: u64, address: Address) -> Option<String> {
        if let Some(buffer) = self
            .layout
            .index(va)
            .and_then(|at| self.stack.buffer_address(at, address))
        {
            let displacement = buffer.displacement as i64;
            let offset = if let Some((parent, scale)) = buffer.index {
                let index = self.value(
                    va,
                    Value::Read {
                        location: Location::Register {
                            register: Register {
                                parent,
                                part: RegisterPart::Full64,
                            },
                        },
                    },
                )?;
                let mut offset = if scale == 1 {
                    index
                } else {
                    format!("{index} * {scale}ULL")
                };
                if displacement < 0 {
                    offset.push_str(&format!(" - {:#x}ULL", displacement.unsigned_abs()));
                } else if displacement > 0 {
                    offset.push_str(&format!(" + {displacement:#x}ULL"));
                }
                offset
            } else {
                displacement.to_string()
            };
            return Some(format!(
                "(uint64_t)(&local_{:x}[{offset}])",
                buffer.buffer_start.unsigned_abs()
            ));
        }
        let part = match address.width {
            AddressWidth::W32 => RegisterPart::Low32,
            AddressWidth::W64 => RegisterPart::Full64,
        };
        let width = part.width();
        let ty = unsigned_type(width);
        let mut component = |parent| {
            self.value(
                va,
                Value::Read {
                    location: Location::Register {
                        register: Register { parent, part },
                    },
                },
            )
        };
        let mut terms = Vec::with_capacity(3);
        if let Some(base) = address.base {
            terms.push(component(base)?);
        }
        if let Some(index) = address.index {
            terms.push(format!("{} * {}ULL", component(index)?, address.scale));
        }
        let displacement = address.displacement & width.mask();
        if displacement != 0 || terms.is_empty() {
            terms.push(format!("({ty}){displacement:#x}ULL"));
        }
        Some(format!("(uint64_t)({ty})({})", terms.join(" + ")))
    }

    fn write(&mut self, va: u64, destination: Location, value: String) -> Option<String> {
        match destination {
            Location::Register { register } => self.assign(va, register, value),
            Location::Memory { address, width } => {
                if let Some((local, storage)) = self
                    .layout
                    .index(va)
                    .and_then(|at| self.stack.local(at, width))
                {
                    let ty = unsigned_type(width);
                    if width == storage {
                        return Some(format!("{local} = ({ty})({value});"));
                    }
                    let retained = storage.mask() & !width.mask();
                    let storage = unsigned_type(storage);
                    return Some(format!(
                        "{local} = ({storage})(({local} & {retained:#x}ULL) | ({ty})({value}));"
                    ));
                }
                let address = self.address(va, address)?;
                let bits = width.bits();
                let ty = unsigned_type(width);
                self.stores.insert(bits);
                Some(format!("store_u{bits}({address}, ({ty})({value}));"))
            }
        }
    }

    fn access(&self, va: u64, register: Gpr) -> Option<RegisterAccess> {
        let at = self
            .flow
            .accesses
            .binary_search_by_key(&(va, register as u8), |access| {
                (access.va, access.register as u8)
            })
            .ok()?;
        Some(self.flow.accesses[at])
    }

    fn name(&mut self, id: VarId) -> &str {
        self.references.variables.push(id);
        &self.ast.variables[id.0 as usize].name
    }

    fn operand_value(&mut self, va: u64, operand: u8, value: Value) -> Option<String> {
        if self.track_operands
            && let Some(at) = self.layout.index(va)
            && let Some(display) =
                OperandDisplay::new(self.layout.function.instructions[at].source, operand, value)
        {
            self.references.operands.push(display);
        }
        self.value(va, value)
    }

    fn value(&mut self, va: u64, value: Value) -> Option<String> {
        let ty = unsigned_type(value.width());
        match value {
            Value::Immediate { width, bits } => {
                Some(format!("({ty}){:#x}ULL", bits & width.mask()))
            }
            Value::Read {
                location: Location::Register { register },
            } => {
                if let Some((bits, definition)) = self
                    .layout
                    .index(va)
                    .and_then(|at| proven_constant(self.layout, self.ssa, at, register))
                {
                    if !self.references.folded.contains(&definition.va) {
                        self.references.folded.push(definition.va);
                    }
                    return Some(format!("({ty}){bits:#x}ULL"));
                }
                let variable = self.access(va, register.parent)?.read?;
                let name = self.name(variable);
                if register.part == RegisterPart::High8 {
                    Some(format!("(uint8_t)((uint64_t){name} >> 8)"))
                } else {
                    Some(format!("({ty}){name}"))
                }
            }
            Value::Read {
                location: Location::Memory { address, width },
            } => {
                if let Some((local, storage)) = self
                    .layout
                    .index(va)
                    .and_then(|at| self.stack.local(at, width))
                {
                    return Some(if width == storage {
                        local.to_owned()
                    } else {
                        format!("({ty}){local}")
                    });
                }
                let address = self.address(va, address)?;
                let bits = width.bits();
                self.loads.insert(bits);
                Some(format!("load_u{bits}({address})"))
            }
        }
    }

    fn assign(&mut self, va: u64, register: Register, value: String) -> Option<String> {
        let binding = self.access(va, register.parent)?;
        let written = binding.write?;
        let width = register.part.width();
        let ty = unsigned_type(width);
        let value = match register.part {
            RegisterPart::Low32 | RegisterPart::Full64 => format!("({ty})({value})"),
            RegisterPart::Low8 | RegisterPart::High8 | RegisterPart::Low16 => {
                let shift = if register.part == RegisterPart::High8 {
                    8
                } else {
                    0
                };
                let updated = format!("((uint64_t)({ty})({value}) << {shift})");
                // An artificial read of the whole C variable could otherwise
                // refer to an eliminated write when the untouched lanes are dead.
                let preserved =
                    RegSet::gpr(register.parent).difference(RegSet::register_write(register));
                if self.live_out(va).intersects(preserved) {
                    let mask = !(width.mask() << shift);
                    let old = self.name(binding.read?);
                    format!("((uint64_t){old} & {mask:#x}ULL) | {updated}")
                } else {
                    updated
                }
            }
        };
        self.references.assignment = Some((written, va));
        let name = &self.ast.variables[written.0 as usize].name;
        Some(format!("{name} = {value};"))
    }

    fn predicate(&mut self, predicate: &BranchPredicate) -> Option<String> {
        let va = predicate.source.va;
        if predicate.operation == PredicateOperation::Result {
            let Value::Read {
                location: Location::Register { register },
            } = predicate.left
            else {
                return None;
            };
            if self.stack.elides(va)
                || self.stack.omits_register(register.parent)
                || self.scaffolding.contains(&predicate.source)
                || self.divisions.removes(va)
                || self.selections.removes(va)
            {
                return None;
            }
            let variable = self.access(va, register.parent)?.write?;
            let ty = unsigned_type(register.part.width());
            let left = format!("({ty}){}", self.name(variable));
            return Some(Self::comparison_text(predicate, left, "0".into()));
        }
        let left = self.operand_value(va, 0, predicate.left)?;
        let right = self.operand_value(va, 1, predicate.right)?;
        Some(Self::comparison_text(predicate, left, right))
    }

    fn comparison_text(predicate: &BranchPredicate, mut left: String, mut right: String) -> String {
        if predicate.operation == PredicateOperation::SelectedBit {
            let mask = predicate.left.width().bits() - 1;
            left = format!("(((uint64_t)({left}) >> ((uint64_t)({right}) & {mask}ULL)) & 1ULL)");
            right = "0".into();
        }
        if predicate.operation == PredicateOperation::BitTest {
            if predicate.left != predicate.right {
                left = format!("({left} & {right})");
            }
            right = "0".into();
        }
        if predicate.signed {
            let width = predicate.left.width().bits();
            left = format!("(int{width}_t)({left})");
            if predicate.operation == PredicateOperation::Compare {
                right = format!("(int{width}_t)({right})");
            }
        }
        let operator = match predicate.comparison {
            CompareOperator::Equal => "==",
            CompareOperator::NotEqual => "!=",
            CompareOperator::Less => "<",
            CompareOperator::LessOrEqual => "<=",
            CompareOperator::Greater => ">",
            CompareOperator::GreaterOrEqual => ">=",
        };
        format!("{left} {operator} {right}")
    }

    fn branch_test(&mut self, test: String, from: Option<u64>, taken: u64, next: u64) -> String {
        let mut yes = self.edge_assignments(Edge { from, to: taken });
        let mut no = self.edge_assignments(Edge { from, to: next });
        if yes.is_empty() && no.is_empty() {
            return test;
        }
        // A lazy condition can contain several native branches. Evaluate each
        // predicate first, then copy on its actual edge before the next test.
        let sequence = |items: &mut Vec<String>, result: &str| {
            if items.is_empty() {
                return result.to_owned();
            }
            items.push(result.into());
            format!("({})", items.join(", "))
        };
        format!(
            "(({test}) ? {} : {})",
            sequence(&mut yes, "1"),
            sequence(&mut no, "0")
        )
    }

    fn edge_assignments(&mut self, edge: Edge) -> Vec<String> {
        let Some(assignments) = self.copies.assignments.get(&edge) else {
            return Vec::new();
        };
        self.seen_edges.insert(edge);
        let aliases = assignments.iter().any(|&(_, source)| {
            assignments
                .iter()
                .any(|&(destination, _)| source == destination)
        });
        let mut text = Vec::new();
        if aliases {
            self.copy_temporaries = self.copy_temporaries.max(assignments.len());
            for (index, &(_, source)) in assignments.iter().enumerate() {
                text.push(format!("edge_tmp_{index} = {}", self.name(source)));
            }
        }
        for (index, &(destination, source)) in assignments.iter().enumerate() {
            let source = if aliases {
                format!("edge_tmp_{index}")
            } else {
                self.name(source).to_owned()
            };
            text.push(format!("{} = {source}", self.name(destination)));
        }
        text
    }

    fn declarations(
        &self,
        used: &[bool],
        uses_image_address: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Vec<String>>, Cancelled> {
        // Register-flow recovery also serves the Evidence renderer. It may
        // leave synthetic edge copies of values that the C hook cannot supply.
        for access in &self.flow.accesses {
            cancel.check()?;
            if self.calls.clobbers_register(access.va, access.register)
                && access.write.is_some_and(|id| used[id.0 as usize])
            {
                return Ok(None);
            }
        }
        let mut declarations: Vec<_> = self.stack.declarations().collect();
        declarations.extend(self.calls.declarations());
        if uses_image_address {
            declarations.push("extern uint64_t aletheia_image_address(uint32_t rva);".to_owned());
        }
        for &bits in &self.loads {
            declarations.push(format!(
                "extern uint{bits}_t load_u{bits}(uint64_t address);"
            ));
        }
        for &bits in &self.stores {
            declarations.push(format!(
                "extern void store_u{bits}(uint64_t address, uint{bits}_t value);"
            ));
        }
        for &va in &self.emitted_captures {
            let ty = unsigned_type(self.captures.definitions[&va]);
            declarations.push(format!("{ty} cmp_{va:x}_left, cmp_{va:x}_right;"));
        }
        declarations.extend(self.condition_declarations());
        declarations.extend(self.scalar_declarations());
        declarations
            .extend((0..self.copy_temporaries).map(|index| format!("uint64_t edge_tmp_{index};")));
        let entry_live = self
            .layout
            .index(self.layout.function.entry_va)
            .map_or(RegSet::ALL, |entry| self.liveness.live_in(entry));
        for (index, &used) in used.iter().enumerate() {
            cancel.check()?;
            let id = VarId(index as u32);
            if !used || self.ast.signature.parameters.contains(&id) {
                continue;
            }
            let name = &self.ast.variables[index].name;
            match self.flow.inputs.iter().find(|input| input.variable == id) {
                Some(input) => match input.parameter {
                    Some(parameter) => {
                        let parameter = &self.ast.variables[parameter.0 as usize].name;
                        declarations.push(format!("uint64_t {name} = (uint64_t){parameter};"));
                    }
                    None if !entry_live.intersects(RegSet::gpr(input.register)) => {
                        // Narrow writes share their register's entry variable. A dead
                        // entry value can initialize the C local without affecting the
                        // program, and synthetic edge copies can read it safely.
                        declarations.push(format!("uint64_t {name} = 0;"));
                    }
                    None => return Ok(None),
                },
                None => declarations.push(format!("uint64_t {name};")),
            }
        }
        Ok(Some(declarations))
    }
}

/// Reverse the bytes of a zero-extended `width`-bit value with shifts and
/// masks, so the C text needs no compiler intrinsic.
fn byte_swap(value: &str, width: Width) -> Option<String> {
    let bytes = match width {
        Width::W32 => 4,
        Width::W64 => 8,
        Width::W8 | Width::W16 => return None,
    };
    let terms: Vec<_> = (0..bytes)
        .map(|byte| {
            let from = 8 * byte;
            let to = 8 * (bytes - 1 - byte);
            let picked = if from == 0 {
                format!("((uint64_t)({value}) & 0xffULL)")
            } else {
                format!("(((uint64_t)({value}) >> {from}) & 0xffULL)")
            };
            if to == 0 {
                picked
            } else {
                format!("({picked} << {to})")
            }
        })
        .collect();
    Some(terms.join(" | "))
}

fn unsigned_type(width: Width) -> &'static str {
    match width {
        Width::W8 => "uint8_t",
        Width::W16 => "uint16_t",
        Width::W32 => "uint32_t",
        Width::W64 => "uint64_t",
    }
}
