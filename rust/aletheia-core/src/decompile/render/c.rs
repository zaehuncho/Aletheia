//! C text for functions whose scalar register effects and branches are represented.

use super::{operands::OperandDisplay, tokens::LiteralLink};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{
    BinaryOperator, BranchPredicate, CompareOperator, ElisionReason, ExprId, ExprKind, FunctionAst,
    LabelId, NativeIntrinsic, Origin, PredicateOperation, RegisterAccess, RegisterFlow, StmtId,
    StmtKind, StringEncoding, UnaryOperator, VarAnchor, VarId, Variable,
    check::{Reference, expression_refs, statement_refs},
};
use crate::decompile::native::shift_zero_branch_register;
use crate::decompile::{CRefusal, ProjectionStage};
use crate::ir::{
    Address, AddressWidth, Alu, BitwiseUnary, CallEffectKind, DoubleShiftDirection, Extend,
    Function, Gpr, Location, Operation, Register, RegisterPart, Shift, ShiftCount, Source, Target,
    Value, Width, accumulator_halves,
    calls::{CallSite, proven_constant, stack::Incoming},
    flow::{Definition, Layout, Ssa},
    frame::{
        IndexedStackAccess, MAX_FIXED_STACK_BYTES, StackProbe, StackSlot, StackState, UnwindReport,
    },
    liveness::{self, Liveness, RegSet},
};
use crate::win32_api::ImportCall;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

mod bitscan;
mod calls;
mod carry;
mod definitions;
mod division;
mod double_shift;
mod edges;
mod fill;
mod idioms;
pub(crate) mod image;
pub(in crate::decompile) mod imports;
mod packed;
mod predicates;
mod repeat;
mod scalar;
mod selection;
mod setcc;
mod stack;
mod strings;
mod table_switch;
mod zero;
pub(in crate::decompile) use calls::ARGUMENT_REGISTERS;
pub(in crate::decompile) use calls::local_tail_signature;
use division::Divisions;
use edges::Copies;
pub(in crate::decompile) use edges::Edge;
#[cfg(test)]
pub(in crate::decompile) use stack::provenance_admissions;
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
    pub(in crate::decompile) unwind: &'a UnwindReport,
    pub(in crate::decompile) slots: &'a [StackSlot],
    pub(in crate::decompile) indexed: &'a [IndexedStackAccess],
    pub(in crate::decompile) arguments: &'a [Incoming],
    pub(in crate::decompile) scalar_arguments: [Option<crate::ir::ScalarWidth>; 4],
    pub(in crate::decompile) calls: &'a [CallSite],
    /// The frame's proved calls (`ir::frame::Analysis::proved_calls`).
    pub(in crate::decompile) proved_calls: &'a BTreeMap<u64, crate::ir::frame::ProvedCall>,
    pub(in crate::decompile) imports: &'a BTreeMap<u64, ImportCall>,
    pub(in crate::decompile) import_signatures: &'a BTreeMap<u64, imports::Signature>,
    pub(in crate::decompile) tail_arguments: &'a BTreeMap<u64, RegSet>,
    pub(in crate::decompile) tail_stack: &'a [Width],
    pub(in crate::decompile) image: Option<image::Image<'a>>,
    pub(in crate::decompile) probe: Option<&'a StackProbe>,
    pub(in crate::decompile) scaffolding: &'a [Source],
    pub(in crate::decompile) tables: &'a TableSwitches,
    pub(in crate::decompile) track_operands: bool,
    pub(in crate::decompile) cleanup: bool,
    pub(in crate::decompile) declared_result: Option<Width>,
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
    repeats: repeat::Repeats,
    zeroes: zero::Zeroes,
    packed: packed::Packed,
    carry_inputs: carry::ArithmeticInputs,
    pub(in crate::decompile) copies: Copies,
}

impl Plan {
    pub(in crate::decompile) fn collect_calls(
        layout: &Layout<'_>,
        ssa: &Ssa,
        stack_evidence: &StackEvidence<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Result<calls::Calls, CRefusal>, Cancelled> {
        let mut calls = match calls::Calls::collect(
            layout,
            stack_evidence.calls,
            stack_evidence.imports,
            stack_evidence.import_signatures,
            stack_evidence.states,
            stack_evidence.tail_arguments,
            cancel,
        )? {
            Ok(calls) => calls,
            Err(reason) => return Ok(Err(reason)),
        };
        if let Some(image) = stack_evidence.image {
            calls.prove_stable_read_calls(
                layout,
                ssa,
                image,
                stack_evidence.states,
                stack_evidence.imports,
                cancel,
            )?;
            calls.prove_entry_fills(
                layout,
                ssa,
                image,
                stack_evidence.states,
                stack_evidence.imports,
                cancel,
            )?;
        }
        if let Some(address) = calls.cursor_binding_refusal(layout, cancel)? {
            return Ok(Err(CRefusal::UnsupportedInstruction { address }));
        }
        if let Some(image) = stack_evidence.image {
            calls.prove_mapped_copies(layout, ssa, image, stack_evidence.states, cancel)?;
        }
        Ok(Ok(calls))
    }

    pub(in crate::decompile) fn prepare(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        ssa: &Ssa,
        stack_evidence: &StackEvidence<'_>,
        call_proof: Option<Result<calls::Calls, CRefusal>>,
        cancel: Cancellation<'_>,
    ) -> Result<Result<Self, CRefusal>, Cancelled> {
        let ir = layout.function;
        if let Some(reason) = Projection::structural_refusal(ast, ir, stack_evidence) {
            return Ok(Err(reason));
        }
        let calls = match call_proof {
            Some(proof) => proof,
            None => Self::collect_calls(layout, ssa, stack_evidence, cancel)?,
        };
        let packed = packed::Packed::collect(
            layout,
            ssa,
            stack_evidence,
            ast,
            calls.as_ref().ok(),
            cancel,
        )?;
        if let Some(reason) = Projection::signature_refusal(ast, ir, &packed, cancel)? {
            return Ok(Err(reason));
        }
        let calls = match calls {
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
        let repeats = match &calls {
            Ok((_, live)) => repeat::Repeats::collect(layout, ssa, stack_evidence, live, cancel)?,
            Err(_) => repeat::Repeats::default(),
        };
        let integer_abi = stack_evidence.declared_result.is_some()
            && stack_evidence.declared_result == ast.signature.integer_result;
        let zeroes = zero::Zeroes::collect(layout, stack_evidence, integer_abi, cancel)?;
        if let Some(reason) = Projection::instruction_refusal(
            ir,
            stack_evidence,
            &divisions,
            &repeats,
            &zeroes,
            &packed,
            cancel,
        )? {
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
        if let Some(address) = bitscan::refusal(layout, ssa, &liveness, cancel)? {
            return Ok(Err(CRefusal::UnsupportedInstruction { address }));
        }
        if let Some(address) = unproved_short_double_shift(layout, ssa, cancel)? {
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
            if matches!(instruction.operation, Operation::BitComplement { .. }) && live.has_flags()
            {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
            let carry_input = match instruction.operation {
                Operation::CarryRotate {
                    destination, count, ..
                } => {
                    let effects = liveness::effects(&instruction.operation);
                    if live
                        .intersection(effects.defs)
                        .intersects(RegSet::flag(liveness::Flag::Overflow))
                    {
                        return Ok(Err(CRefusal::UnsupportedInstruction { address }));
                    }
                    count.immediate().is_none_or(|count| {
                        ShiftCount::carry_rotation_distance(destination.width(), count) != 0
                    }) && (effects.reads_memory || live.intersects(effects.defs))
                }
                Operation::CarryControl {
                    control: crate::ir::CarryControl::Complement,
                } => live.intersects(carry::CARRY),
                _ => false,
            };
            if carry_input && carry::incoming(layout, ssa, at).is_none() {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
            let uses_supported_shift_flags =
                matches!(instruction.operation, Operation::DoubleShift { .. })
                    && !live
                        .difference(double_shift::defined_flags(layout, ssa, at))
                        .has_flags();
            if matches!(
                instruction.operation,
                Operation::Shift { .. } | Operation::DoubleShift { .. } | Operation::BitSet { .. }
            ) && live
                .intersection(liveness::effects(&instruction.operation).defs)
                .has_flags()
                && !divisions.represents(address)
                && !uses_supported_shift_flags
                && (live
                    .difference(RegSet::flag(liveness::Flag::Zero))
                    .has_flags()
                    || shift_zero_branch_register(layout, at).is_none())
            {
                return Ok(Err(CRefusal::UnsupportedInstruction { address }));
            }
        }
        let carry_inputs = match carry::ArithmeticInputs::collect(layout, ssa, cancel)? {
            Ok(inputs) => inputs,
            Err(address) => return Ok(Err(CRefusal::UnsupportedInstruction { address })),
        };
        let Some(copies) = Copies::collect(flow, layout, &liveness, stack_evidence.tables, cancel)?
        else {
            return Ok(Err(CRefusal::UnsupportedJoin));
        };
        Ok(Ok(Self {
            calls,
            liveness,
            divisions,
            repeats,
            zeroes,
            packed,
            carry_inputs,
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

fn projection_refusal(stage: ProjectionStage, origins: &[Origin]) -> CRefusal {
    let address = origins
        .first()
        .map(|origin| origin.va)
        .filter(|address| origins.iter().all(|origin| origin.va == *address));
    CRefusal::UnsupportedProjection { stage, address }
}

impl Projection {
    fn structural_refusal(
        ast: &FunctionAst,
        ir: &Function,
        stack: &StackEvidence<'_>,
    ) -> Option<CRefusal> {
        if ast.metrics.unresolved_transfers != 0 {
            return Some(CRefusal::UnresolvedTransfer);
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
            return Some(CRefusal::UnprovenTailTransfer {
                address: ir.entry_va,
                target: va,
            });
        }
        if ir.seh.is_some()
            || ir.cxx_eh.as_ref().is_some_and(|table| {
                !table.try_blocks.is_empty()
                    || table
                        .unwind_map
                        .iter()
                        .any(|step| step.action_rva.is_some())
            })
        {
            return Some(CRefusal::ExceptionHandling);
        }
        None
    }

    fn signature_refusal(
        ast: &FunctionAst,
        ir: &Function,
        packed: &packed::Packed,
        cancel: Cancellation<'_>,
    ) -> Result<Option<CRefusal>, Cancelled> {
        let scalar_signature_ok = ast.signature.scalar_result.is_none_or(|width| {
            let result = ast
                .signature
                .result
                .as_ref()
                .and_then(|ty| ty.display.as_deref());
            packed.proves_scalar_result()
                && matches!(
                    (width.width(), result),
                    (Width::W32, Some("float")) | (Width::W64, Some("double"))
                )
        });
        if !scalar_signature_ok
            || ast.signature.parameters.iter().any(|id| {
                let variable = &ast.variables[id.0 as usize];
                parameter_type(variable).is_none()
                    || (scalar_parameter(variable).is_some() && !packed.enabled())
            })
        {
            return Ok(Some(CRefusal::UnsupportedSignature));
        }
        if !packed.enabled()
            && let Some(refusal) = scalar::refusal(ir, cancel)?
        {
            return Ok(Some(refusal));
        }
        Ok(None)
    }

    fn instruction_refusal(
        ir: &Function,
        stack: &StackEvidence<'_>,
        divisions: &Divisions,
        repeats: &repeat::Repeats,
        zeroes: &zero::Zeroes,
        packed: &packed::Packed,
        cancel: Cancellation<'_>,
    ) -> Result<Option<CRefusal>, Cancelled> {
        for (at, instruction) in ir.instructions.iter().enumerate() {
            cancel.check()?;
            if !supported(&instruction.operation, stack.frame_register)
                && !stack.tail_arguments.contains_key(&instruction.source.va)
                && !stack.tables.elides(instruction.source.va)
                && stack::probed_adjustment(instruction, stack.probe).is_none()
                && !divisions.represents(instruction.source.va)
                && !repeats.represents(at, instruction.source.va)
                && !zeroes.represents(at, instruction.source.va)
                && !packed.represents(instruction.source.va)
                && !ir
                    .call_effect(instruction.source.va)
                    .is_some_and(|effect| effect.kind == CallEffectKind::Terminator)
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
            repeats,
            zeroes,
            packed,
            carry_inputs,
            copies,
        } = plan;
        let mut stack = match stack::Stack::prove(
            layout,
            ssa,
            stack_evidence,
            calls,
            liveness,
            (repeats, zeroes, packed),
            cancel,
        )? {
            Ok(stack) => stack,
            Err(refusal) => return Ok(Err(refusal)),
        };
        let selections = selection::Selections::collect(layout, ssa, liveness, cancel)?;
        let materializes = |source: Source| {
            !stack_evidence.scaffolding.contains(&source)
                && !stack_evidence.tables.elides(source.va)
                && !divisions.removes(source.va)
                && !repeats.removes(source.va)
                && !selections.removes(source.va)
        };
        if !stack.prove_joins(flow, layout, calls, materializes, cancel)? {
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
        let mut captures = predicates::Captures::collect(ast, layout, ssa, cancel)?;
        captures
            .definitions
            .extend(carry_inputs.memory_comparisons(layout));
        let mut builder = Builder {
            ast,
            flow,
            layout,
            ssa,
            liveness,
            stack,
            calls,
            divisions,
            repeats,
            zeroes,
            packed,
            selections,
            idiom_displays: Vec::new(),
            imports: stack_evidence.imports,
            image: stack_evidence.image,
            scaffolding: stack_evidence.scaffolding,
            tables: stack_evidence.tables,
            track_operands: stack_evidence.track_operands,
            copies,
            captures,
            carry_inputs,
            conditions: setcc::Conditions::collect(ast, layout, ssa, cancel)?,
            scalars: if packed.enabled() {
                scalar::Lanes::default()
            } else {
                scalar::Lanes::collect(layout.function, cancel)?
            },
            seen_edges: BTreeSet::new(),
            emitted_captures: BTreeSet::new(),
            needed_captures: BTreeSet::new(),
            copy_temporaries: 0,
            references: definitions::References::default(),
            loads: BTreeSet::new(),
            stores: BTreeSet::new(),
            memory_shifts: BTreeSet::new(),
            carry_result: false,
            carry_operands: false,
            carry_arithmetic_result: false,
            double_shift_result: false,
            uses_rorx_source: false,
            vector_hooks: BTreeSet::new(),
            wide_products: BTreeMap::new(),
            bit_scans: BTreeMap::new(),
            captured_divisions: BTreeMap::new(),
            uses_divide_error: false,
            uses_udiv128: false,
        };
        let mut statements = vec![false; ast.stmts.len()];
        let mut expressions = vec![false; ast.exprs.len()];
        let mut references: Vec<_> = std::iter::repeat_with(definitions::References::default)
            .take(ast.exprs.len())
            .collect();
        let mut pending = vec![Reference::Statement(ast.body)];
        let mut loop_expressions = Vec::new();
        let mut projected_loops = HashSet::new();
        let mut projected_tables = BTreeSet::new();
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
                        && stack_evidence.tables.matches_cases(table, cases)
                    {
                        projected_tables.insert(table.dispatch_va);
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
                                    let origins = &ast.stmts[id.0 as usize].origins;
                                    return Ok(Err(projection_refusal(
                                        ProjectionStage::Loop,
                                        origins,
                                    )));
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
                        return Ok(Err(projection_refusal(
                            ProjectionStage::Statement,
                            &ast.stmts[id.0 as usize].origins,
                        )));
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
                            return Ok(Err(refusal.unwrap_or_else(|| {
                                projection_refusal(ProjectionStage::Expression, &expr.origins)
                            })));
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
        if !stack_evidence.tables.fully_projected(&projected_tables) {
            return Ok(Err(CRefusal::UnresolvedTransfer));
        }
        let failure = if !out.loop_exits.is_subset(&projected_loops)
            || !out.loop_resumes.is_subset(&projected_loops)
            || !jump_labels.is_disjoint(&projected_loops)
            || loop_expressions
                .iter()
                .filter_map(|&expr| out.text(expr))
                .any(|text| loop_effect_text(text).is_none())
        {
            Some(ProjectionStage::Loop)
        } else if builder.seen_edges.len() != copies.assignments.len() {
            Some(ProjectionStage::EdgeAssignments)
        } else if !builder.needed_captures.is_subset(&builder.emitted_captures)
            || !builder.captures.joined_complete()
        {
            Some(ProjectionStage::PredicateCaptures)
        } else if !builder.conditions_complete() {
            Some(ProjectionStage::Conditions)
        } else if !builder.scalars_complete() {
            Some(ProjectionStage::Scalars)
        } else if !divisions.complete(&builder.idiom_displays) {
            Some(ProjectionStage::Divisions)
        } else if !builder.selections.complete(&builder.idiom_displays) {
            Some(ProjectionStage::Selections)
        } else {
            None
        };
        if let Some(stage) = failure {
            return Ok(Err(projection_refusal(stage, &[])));
        }
        let used = definitions::retain_used(&mut out, references, ast.variables.len(), cancel)?;
        let Some(declarations) = builder.declarations(&used, out.uses_image_address, cancel)?
        else {
            return Ok(Err(projection_refusal(ProjectionStage::Declarations, &[])));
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
    if ty == unsigned_type(width)
        || parameter_carrier(parameter).is_some()
        || scalar_parameter(parameter).is_some()
    {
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

fn scalar_parameter(parameter: &Variable) -> Option<(usize, crate::ir::ScalarWidth)> {
    use crate::ir::ScalarWidth;
    let Some(VarAnchor::Argument {
        position: position @ 1..=4,
    }) = parameter.anchor
    else {
        return None;
    };
    let ty = parameter.ty.as_ref()?.display.as_deref()?;
    let width = match (parameter.width?, ty) {
        (Width::W32, "float") => ScalarWidth::W32,
        (Width::W64, "double") => ScalarWidth::W64,
        _ => return None,
    };
    Some((usize::from(position - 1), width))
}

pub(super) fn parameter_carrier(parameter: &Variable) -> Option<&'static str> {
    use crate::ir::types::solve::ValueType;
    let width = parameter.width?;
    let display = parameter.ty.as_ref()?.display.as_deref()?;
    (Some(display) == ValueType::Signed.spelling(width)
        || Some(display) == ValueType::Pointer.spelling(width))
    .then(|| unsigned_type(width))
}

fn valid_address(address: Address) -> bool {
    matches!(address.scale, 1 | 2 | 4 | 8)
}

fn unproved_short_double_shift(
    layout: &Layout<'_>,
    ssa: &Ssa,
    cancel: Cancellation<'_>,
) -> Result<Option<u64>, Cancelled> {
    let mut requests = Vec::new();
    let mask = u64::from(ShiftCount::mask(Width::W16));
    let maximum = u64::from(Width::W16.bits());
    for (index, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::DoubleShift {
            destination,
            count: ShiftCount::Cl,
            ..
        } = instruction.operation
        else {
            continue;
        };
        if destination.width() != Width::W16 {
            continue;
        }
        let proven_constant = proven_constant(layout, ssa, index, ShiftCount::REGISTER)
            .is_some_and(|(count, _)| count & mask <= maximum);
        let masked_count = matches!(
            ssa.register(index, Gpr::Rcx),
            Some(Definition::Write(at))
                if matches!(
                    layout.function.instructions[at].operation,
                    Operation::Update {
                        destination: Location::Register { register },
                        operator: Alu::And,
                        source: Value::Immediate { bits, width },
                        ..
                    } if register.parent == Gpr::Rcx
                        && register.part != RegisterPart::High8
                        && width == register.part.width()
                        && bits & mask <= maximum
                )
        );
        if !proven_constant && !masked_count {
            requests.push((index, Gpr::Rcx));
        }
    }
    if requests.is_empty() {
        return Ok(None);
    }
    let ranges = crate::ir::selfcheck::prove_relocation_independent_ranges(
        layout.function,
        &requests,
        cancel,
    )?;
    Ok(requests
        .into_iter()
        .zip(ranges)
        .find_map(|((index, _), range)| {
            let proven =
                range.is_some_and(|(min, max)| min & !mask == max & !mask && max & mask <= maximum);
            (!proven).then(|| layout.va(index))
        }))
}

fn memory_step(operation: &Operation) -> Option<&'static str> {
    match *operation {
        Operation::Update {
            destination: Location::Memory { width, .. },
            source:
                Value::Immediate {
                    width: source_width,
                    bits: 1,
                },
            operator,
            flags: crate::ir::FlagEffects::PreserveCarry,
        } if width == source_width => match operator {
            Alu::Add => Some("inc"),
            Alu::Subtract => Some("dec"),
            _ => None,
        },
        _ => None,
    }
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
        Operation::CarryArithmetic {
            destination,
            source,
            ..
        } => {
            destination.width() == source.width()
                && match destination {
                    Location::Register { register } => {
                        register.parent != Gpr::Rsp && readable(source)
                    }
                    Location::Memory { address, .. } => valid_address(address) && scalar(source),
                }
        }
        Operation::Negate { destination } => match destination {
            Location::Register { register } => register.parent != Gpr::Rsp,
            Location::Memory { address, .. } => valid_address(address),
        },
        Operation::BitTest {
            base: destination,
            bit,
        }
        | Operation::BitComplement { destination, bit }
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
        Operation::Shift {
            destination,
            operator,
            count,
        } => {
            let valid_destination = match destination {
                Location::Register { register } => register.parent != Gpr::Rsp,
                Location::Memory { address, .. } => valid_address(address),
            };
            valid_destination
                && match count {
                    ShiftCount::Immediate(count) => {
                        ShiftCount::valid_immediate(count, destination, operator)
                    }
                    ShiftCount::Cl => true,
                }
        }
        Operation::FlaglessShift {
            destination,
            source,
            operator,
            count,
        } => {
            destination.parent != Gpr::Rsp
                && operator.valid_flagless(destination, source, count)
                && readable(Value::Read { location: source })
        }
        Operation::FlaglessRotateRight {
            destination,
            source,
            count,
        } => {
            destination.parent != Gpr::Rsp
                && ShiftCount::valid_rotate_right_immediate(destination, source, count)
                && readable(Value::Read { location: source })
        }
        Operation::DoubleShift {
            destination,
            source,
            count,
            ..
        } => {
            let valid_destination = match destination {
                Location::Register { register } => register.parent != Gpr::Rsp,
                Location::Memory { address, .. } => valid_address(address),
            };
            valid_destination
                && count.valid_double_shift(destination, source)
                && count
                    .immediate()
                    .is_none_or(|count| u32::from(count) <= destination.width().bits())
        }
        Operation::CarryRotate {
            destination, count, ..
        } => {
            let valid_destination = match destination {
                Location::Register { register } => register.parent != Gpr::Rsp,
                Location::Memory { address, .. } => valid_address(address),
            };
            valid_destination
                && count
                    .immediate()
                    .is_none_or(|count| count <= ShiftCount::mask(destination.width()))
        }
        Operation::CarryControl { .. } => true,
        Operation::SignExtendDividend { .. } => true,
        Operation::Address {
            destination,
            address,
        } => destination.parent != Gpr::Rsp && valid_address(address),
        Operation::BitNot {
            destination,
            operator,
        } => {
            destination.parent != Gpr::Rsp
                && match operator {
                    BitwiseUnary::ByteSwap => {
                        matches!(destination.part, RegisterPart::Low32 | RegisterPart::Full64)
                    }
                    // High-byte registers have no direct C name.
                    BitwiseUnary::Not => !matches!(destination.part, RegisterPart::High8),
                }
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
        Operation::WideMultiply { factor, .. } => readable(Value::Read { location: factor }),
        Operation::BitScanForward {
            destination,
            source,
        }
        | Operation::BitScanReverse {
            destination,
            source,
        } => {
            let width = destination.part.width();
            destination.parent != Gpr::Rsp
                && width != Width::W8
                && width == source.width()
                && readable(Value::Read { location: source })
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
    repeats: &'a repeat::Repeats,
    zeroes: &'a zero::Zeroes,
    packed: &'a packed::Packed,
    selections: selection::Selections,
    idiom_displays: Vec<idioms::Display>,
    imports: &'a BTreeMap<u64, ImportCall>,
    image: Option<image::Image<'a>>,
    scaffolding: &'a [Source],
    tables: &'a TableSwitches,
    track_operands: bool,
    copies: &'a Copies,
    captures: predicates::Captures,
    carry_inputs: &'a carry::ArithmeticInputs,
    conditions: setcc::Conditions,
    scalars: scalar::Lanes,
    seen_edges: BTreeSet<Edge>,
    emitted_captures: BTreeSet<u64>,
    needed_captures: BTreeSet<u64>,
    copy_temporaries: usize,
    references: definitions::References,
    loads: BTreeSet<u32>,
    stores: BTreeSet<u32>,
    memory_shifts: BTreeSet<String>,
    carry_result: bool,
    carry_operands: bool,
    carry_arithmetic_result: bool,
    double_shift_result: bool,
    uses_rorx_source: bool,
    vector_hooks: BTreeSet<(bool, u32)>,
    wide_products: BTreeMap<u64, Width>,
    bit_scans: BTreeMap<u64, bool>,
    captured_divisions: BTreeMap<u64, (Width, bool, bool)>,
    uses_divide_error: bool,
    uses_udiv128: bool,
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
                for &arg in args {
                    if let ExprKind::Intrinsic {
                        native: Some(NativeIntrinsic::IntegerEffect { source, .. }),
                        ..
                    } = &self.ast.exprs[arg.0 as usize].kind
                        && self.captures.uses_joined_capture(source.va)
                    {
                        self.captures.suppressed.insert(source.va);
                    }
                }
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
                let branch = expr.origins.first()?.va;
                let test = if let Some(test) = self.captured_flag_condition(branch) {
                    test
                } else if let Some(predicate) = predicate {
                    self.predicate(predicate)?
                } else if let Some(test) = self.joined_branch_value(branch) {
                    test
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
                    Some(branch),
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
            Some(NativeIntrinsic::ScalarReturnValue { width }) => {
                self.packed.scalar_result_value(*width).map(Some)
            }
            Some(NativeIntrinsic::Call { source, .. }) => {
                if self.stack.is_private_fill(source.va) {
                    self.write_fill(self.layout.index(source.va)?).map(Some)
                } else if self.stack.elides(source.va) || self.scaffolding.contains(source) {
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
                if self.packed.represents(source.va) {
                    let text = self.packed_effect(source.va)?;
                    if text.is_none() && self.packed.saves_or_restores(source.va) {
                        elided.insert(source.va, ElisionReason::Scaffolding);
                    }
                    Some(text)
                } else if self.zeroes.elides(source.va) {
                    elided.insert(source.va, ElisionReason::Folded);
                    Some(None)
                } else if let Some((buffer, start)) = self
                    .layout
                    .index(source.va)
                    .and_then(|at| self.stack.zero_store(at))
                {
                    let buffer = stack::buffer_name(buffer);
                    let next = start + 8;
                    self.stores.insert(64);
                    Some(Some(format!(
                        "store_u64((uint64_t)(&{buffer}[{start}]), 0ULL), store_u64((uint64_t)(&{buffer}[{next}]), 0ULL);"
                    )))
                } else {
                    self.scalar_effect(source.va, operation, elided)
                }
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
                if self.divisions.removes(source.va)
                    || self.selections.removes(source.va)
                    || self.repeats.removes(source.va)
                {
                    elided.insert(source.va, ElisionReason::Folded);
                    return Some(None);
                }
                if let Some(copy) = self.repeats.copies.get(&source.va) {
                    return self.repeat_assignment(source.va, copy).map(Some);
                }
                if let Some(at) = self.layout.index(source.va)
                    && self.repeats.fills.contains_key(&at)
                {
                    return self.repeat_fill(at).map(Some);
                }
                if let Some(assignment) = self.division_assignment(id, source.va)? {
                    return Some(Some(assignment));
                }
                if let Some(assignment) = self.selection_assignment(id, source.va)? {
                    return Some(Some(assignment));
                }
                let carry = match self.register_carry_capture(source.va, operation) {
                    Some(capture) => Some(capture?),
                    None => None,
                };
                let with_carry = |text: String| match &carry {
                    Some(carry) => format!("{carry}, {text}"),
                    None => text,
                };
                if self.captures.uses_joined_capture(source.va) {
                    let joined = self.joined_capture(source.va)?;
                    let capture = match self.condition_capture(source.va, operation) {
                        Some(other) => format!("{}, {}", joined.strip_suffix(';')?, other?),
                        None => joined,
                    };
                    return Some(Some(with_carry(capture)));
                }
                if let Some(capture) = self.condition_capture(source.va, operation) {
                    return capture.map(with_carry).map(Some);
                }
                if let Some(carry) = carry {
                    return Some(Some(format!("{carry};")));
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
        // A proven terminal call never returns, so its result is unobservable
        // — and unreachable successors leave no register binding to assign.
        let terminal = self.layout.function.call_effect(va).is_some_and(|effect| {
            matches!(
                effect.kind,
                crate::ir::CallEffectKind::NoReturn | crate::ir::CallEffectKind::Terminator
            )
        });
        let Some(part) = call.result.filter(|_| !terminal) else {
            return Some(format!("{text};"));
        };
        if !self.live_out(va).contains_gpr(Gpr::Rax) {
            return Some(format!("(void){text};"));
        }
        self.references.required = true;
        match self.assign(
            va,
            Register {
                parent: Gpr::Rax,
                part,
            },
            text.clone(),
        ) {
            Some(statement) => Some(statement),
            // A call with no CFG successor never returns along any path, so
            // its result is unobservable even when no terminal call effect
            // was proven (unresolved return edge in unreachable tail code).
            None if self
                .layout
                .index(va)
                .is_some_and(|at| self.layout.successors(at).is_empty()) =>
            {
                Some(format!("{text};"))
            }
            None => None,
        }
    }

    fn call_value(&mut self, va: u64) -> Option<String> {
        let call = self.calls.get(va)?;
        self.references
            .folded
            .extend(call.target_setup.iter().copied());
        if !call.imported()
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
                    if let Some((value, definitions)) =
                        self.stack.scalar_copy_argument(va, position)
                    {
                        self.references.folded.extend_from_slice(definitions);
                        value
                    } else {
                        let encoding = self
                            .imports
                            .get(&va)
                            .and_then(|import| import.prototype.parameters.get(position))
                            .and_then(|parameter| strings::encoding(&parameter.ty));
                        self.call_register_argument(va, register, encoding)?
                    }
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
            if call.imported()
                && let Some(symbolic) = self.imports.get(&va).and_then(|import| {
                    import
                        .symbolic_arguments
                        .iter()
                        .find(|item| item.position == position + 1)
                })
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
            let mut text = format!("cmp_{va:x}_left = {left}, cmp_{va:x}_right = {right}");
            if self.carry_inputs.publishes(va) {
                let at = self.layout.index(va)?;
                let Operation::Compare { flags, .. } =
                    self.layout.function.instructions[at].operation
                else {
                    return None;
                };
                let value = if flags == crate::ir::FlagEffects::Logical {
                    "0u".to_owned()
                } else {
                    format!("cmp_{va:x}_left < cmp_{va:x}_right")
                };
                text.push_str(", ");
                text.push_str(&self.publish_carry(va, &value));
            }
            text.push(';');
            Some(text)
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
            Operation::Compare { .. }
            | Operation::BitTest { .. }
            | Operation::CarryControl { .. }
                if dead =>
            {
                Some(ElisionReason::DeadFlags)
            }
            Operation::Compare { .. } | Operation::BitTest { .. } => Some(ElisionReason::Folded),
            Operation::Move { .. }
            | Operation::Update { .. }
            | Operation::Address { .. }
            | Operation::Multiply { .. }
            | Operation::WideMultiply { .. }
            | Operation::BitScanForward { .. }
            | Operation::BitScanReverse { .. }
            | Operation::Shift { .. }
            | Operation::FlaglessShift { .. }
            | Operation::FlaglessRotateRight { .. }
            | Operation::DoubleShift { .. }
            | Operation::CarryRotate { .. }
            | Operation::BitComplement { .. }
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
            Operation::Negate { destination } => {
                let captures_carry = self.carry_inputs.publishes(va);
                let flags = if captures_carry {
                    self.live_out(va).difference(carry::CARRY)
                } else {
                    self.live_out(va)
                };
                if flags.has_flags() {
                    return None;
                }
                let value = self.value(
                    va,
                    Value::Read {
                        location: destination,
                    },
                )?;
                if captures_carry {
                    let carry = self.publish_carry(va, &format!("((uint64_t)({value}) != 0u)"));
                    if matches!(destination, Location::Register { register } if !self.live_out(va).intersects(RegSet::register_write(register)))
                    {
                        return Some(format!("{carry};"));
                    }
                    let assignment =
                        self.write(va, destination, format!("0ULL - (uint64_t)({value})"))?;
                    Some(format!("{carry}, {assignment}"))
                } else {
                    self.write(va, destination, format!("0ULL - (uint64_t)({value})"))
                }
            }
            Operation::CarryArithmetic {
                destination,
                operator,
                source,
            } => self.arithmetic(va, destination, operator, source),
            Operation::BitComplement { destination, bit }
            | Operation::BitSet { destination, bit } => {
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
                let operator = if matches!(operation, Operation::BitComplement { .. }) {
                    "^"
                } else {
                    "|"
                };
                self.assign(
                    va,
                    destination,
                    format!("{value} {operator} (1ULL << ((uint64_t)({index}) & {mask}ULL))"),
                )
            }
            Operation::Shift {
                destination,
                operator,
                count,
            } => self.shift(va, destination, operator, count),
            Operation::DoubleShift {
                destination,
                source,
                direction,
                count,
            } => self.double_shift(va, destination, source, direction, count),
            Operation::CarryRotate {
                destination,
                direction,
                count,
            } => self.carry_rotate(va, destination, direction, count),
            Operation::CarryControl { control } => self.carry_control(va, control),
            Operation::FlaglessShift {
                destination,
                source,
                operator,
                count,
            } => {
                let value = self.value(va, Value::Read { location: source })?;
                let count = self.value(
                    va,
                    Value::Read {
                        location: Location::Register { register: count },
                    },
                )?;
                let width = destination.part.width();
                let mask = ShiftCount::mask(width);
                let count = format!("((uint64_t)({count}) & {mask}ULL)");
                let value = Self::shift_expression(&value, width.bits(), operator, &count, None);
                self.assign(va, destination, value)
            }
            Operation::FlaglessRotateRight {
                destination,
                source,
                count,
            } => {
                let value = self.value(va, Value::Read { location: source })?;
                if count == 0 {
                    return self.assign(va, destination, value);
                }
                let bits = destination.part.width().bits();
                let count = u32::from(count);
                let reads_memory = matches!(source, Location::Memory { .. });
                let operand = if reads_memory { "rorx_source" } else { &value };
                let rotated = Self::shift_expression(
                    operand,
                    bits,
                    Shift::RotateRight,
                    &count.to_string(),
                    Some(count),
                );
                let assignment = self.assign(va, destination, rotated)?;
                if reads_memory {
                    // Both shifts use the same value from one load.
                    self.uses_rorx_source = true;
                    Some(format!("rorx_source = (uint64_t)({value}), {assignment}"))
                } else {
                    Some(assignment)
                }
            }
            Operation::SignExtendDividend { width } => {
                let (low, high) = accumulator_halves(width);
                let low_value = self.value(
                    va,
                    Value::Read {
                        location: Location::Register { register: low },
                    },
                )?;
                let sign_bits = format!("0ULL - ((uint64_t)({low_value}) >> {})", width.bits() - 1);
                if width == Width::W8 {
                    let ax = Register {
                        part: RegisterPart::Low16,
                        ..low
                    };
                    self.assign(
                        va,
                        ax,
                        format!("(uint64_t)({low_value}) | (({sign_bits}) << 8)"),
                    )
                } else {
                    self.assign(va, high, sign_bits)
                }
            }
            Operation::Update {
                destination,
                source: value,
                operator,
                flags,
            } => {
                if self.carry_inputs.publishes(va) || self.captures.publishes_update_carry(va) {
                    return self.update_carry(va, destination, operator, value, flags);
                }
                if let Location::Memory { address, width } = destination
                    && let Some(instruction) = self.stack.cleanup_step(va).or_else(|| {
                        self.packed.image_operand(va, address)?;
                        if self.live_out(va).has_flags() {
                            return None;
                        }
                        memory_step(operation)
                    })
                {
                    let address = self.address(va, address)?;
                    let hook = format!("aletheia_mem_{instruction}_u{}", width.bits());
                    self.memory_shifts
                        .insert(format!("extern void {hook}(uint64_t address);"));
                    self.references.required = true;
                    return Some(format!("{hook}({address});"));
                }
                self.assignment_without_carry_update(va, destination, operator, value)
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
                operator: BitwiseUnary::Not,
            } => {
                let value = self.value(
                    va,
                    Value::Read {
                        location: Location::Register {
                            register: destination,
                        },
                    },
                )?;
                let width = destination.part.width();
                let value = if width == Width::W64 {
                    format!("~(uint64_t)({value})")
                } else {
                    format!("(~(uint64_t)({value}) & {:#x}ULL)", width.mask())
                };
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
            Operation::WideMultiply { factor, signed }
                if !self
                    .live_out(va)
                    .difference(predicates::PRODUCT_FLAGS)
                    .has_flags() =>
            {
                self.wide_product(va, factor, signed)
            }
            Operation::BitScanForward {
                destination,
                source,
            } => self.scan_assignment(va, destination, source, false),
            Operation::BitScanReverse {
                destination,
                source,
            } => self.scan_assignment(va, destination, source, true),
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

    fn assignment_without_carry_update(
        &mut self,
        va: u64,
        destination: Location,
        operator: Alu,
        value: Value,
    ) -> Option<String> {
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

    fn shift(
        &mut self,
        va: u64,
        destination: Location,
        operator: Shift,
        count: ShiftCount,
    ) -> Option<String> {
        let width = destination.width();
        let bits = width.bits();
        let raw_count = self.shift_count(va, count)?;
        if let Location::Memory { address, .. } = destination
            && self.stack.local(self.layout.index(va)?, width).is_none()
        {
            // A read followed by a store can fault as a read where the
            // machine instruction faults as a write, even at count zero.
            let address = self.address(va, address)?;
            let hook = format!("aletheia_mem_{}_u{bits}", operator.mnemonic());
            self.memory_shifts.insert(format!(
                "extern void {hook}(uint64_t address, uint32_t count);"
            ));
            self.references.required = true;
            return Some(format!("{hook}({address}, (uint32_t)({raw_count}));"));
        }
        let value = self.value(
            va,
            Value::Read {
                location: destination,
            },
        )?;
        let immediate = count.immediate().map(|count| {
            let count = u32::from(count);
            if operator.rotates() {
                count % bits
            } else if operator == Shift::RightArithmetic {
                count.min(bits - 1)
            } else {
                count
            }
        });
        let count = match immediate {
            Some(count) => count.to_string(),
            None => {
                let mask = if operator.rotates() {
                    bits - 1
                } else {
                    u32::from(ShiftCount::mask(width))
                };
                let count = format!("((uint64_t)({raw_count}) & {mask}ULL)");
                if operator == Shift::RightArithmetic && mask >= bits {
                    // Larger counts replicate the sign bit of a narrow operand.
                    format!("({count} < {bits}ULL ? {count} : {}ULL)", bits - 1)
                } else {
                    count
                }
            }
        };
        let value = Self::shift_expression(&value, bits, operator, &count, immediate);
        self.write(va, destination, value)
    }

    fn shift_count(&mut self, va: u64, count: ShiftCount) -> Option<String> {
        match count {
            ShiftCount::Immediate(count) => Some(count.to_string()),
            ShiftCount::Cl => self.value(
                va,
                Value::Read {
                    location: Location::Register {
                        register: ShiftCount::REGISTER,
                    },
                },
            ),
        }
    }

    fn double_shift(
        &mut self,
        va: u64,
        destination: Location,
        source: Register,
        direction: DoubleShiftDirection,
        count: ShiftCount,
    ) -> Option<String> {
        let width = destination.width();
        let bits = width.bits();
        let at = self.layout.index(va)?;
        let live = self.live_out(va).intersection(RegSet::FLAGS);
        let preserve_legacy_zero = live == RegSet::flag(liveness::Flag::Zero)
            && shift_zero_branch_register(self.layout, at).is_some()
            && !self.captures.uses_double_shift_flags(va);
        let captures_flags =
            live.has_flags() && count != ShiftCount::Immediate(0) && !preserve_legacy_zero;
        let captured = predicates::CapturedFlag::DoubleShift;
        let raw_count = self.shift_count(va, count)?;
        let source = if count == ShiftCount::Immediate(0) {
            "0ULL".to_owned()
        } else {
            self.value(
                va,
                Value::Read {
                    location: Location::Register { register: source },
                },
            )?
        };
        if let Location::Memory { address, .. } = destination
            && self.stack.local(at, width).is_none()
        {
            let address = self.address(va, address)?;
            let variant = if captures_flags { "_flags" } else { "" };
            let result = if captures_flags { "uint32_t" } else { "void" };
            let hook = format!("aletheia_mem_{}{variant}_u{bits}", direction.mnemonic());
            self.memory_shifts.insert(format!(
                "extern {result} {hook}(uint64_t address, uint64_t source, uint32_t count);"
            ));
            self.references.required = true;
            let call = format!("{hook}({address}, (uint64_t)({source}), (uint32_t)({raw_count}));");
            if captures_flags {
                double_shift::distance(self.layout, self.ssa, at)?;
                self.captures.emit_flag(va, captured);
                if self.carry_inputs.publishes(va) {
                    let carry = self.publish_carry(va, &format!("{} & 1u", captured.name()));
                    return Some(format!(
                        "{} = {}, {carry};",
                        captured.name(),
                        call.strip_suffix(';')?
                    ));
                }
                return Some(format!("{} = {call}", captured.name()));
            }
            return Some(call);
        }
        let original = self.value(
            va,
            Value::Read {
                location: destination,
            },
        )?;
        if count == ShiftCount::Immediate(0) {
            return self.write(va, destination, original);
        }
        let mask = ShiftCount::mask(width);
        let count_text;
        let complement;
        match count {
            ShiftCount::Immediate(count) => {
                count_text = raw_count;
                complement = (bits - u32::from(count)).to_string();
            }
            ShiftCount::Cl => {
                count_text = format!("((uint64_t)({raw_count}) & {mask}ULL)");
                complement = format!("({bits}ULL - {count_text})");
            }
        }
        let (shift, fill) = match direction {
            DoubleShiftDirection::Left => ("<<", ">>"),
            DoubleShiftDirection::Right => (">>", "<<"),
        };
        let value = format!(
            "((uint64_t)({original}) {shift} {count_text}) | ((uint64_t)({source}) {fill} {complement})"
        );
        // For W64 the complementary shift would have a count of 64 at
        // masked zero. The conditional only evaluates the original value.
        let value = if count == ShiftCount::Cl {
            format!("({count_text} == 0 ? (uint64_t)({original}) : ({value}))")
        } else {
            value
        };
        if captures_flags {
            let distance = double_shift::distance(self.layout, self.ssa, at)?;
            let flags = double_shift::flag_word(&original, bits, direction, distance, live);
            let result = double_shift::RESULT;
            let assignment = self.write(va, destination, result.into())?;
            self.double_shift_result = true;
            self.references.required = true;
            self.captures.emit_flag(va, captured);
            let carry = if self.carry_inputs.publishes(va) {
                let capture = self.publish_carry(va, &format!("{} & 1u", captured.name()));
                format!("{capture}, ")
            } else {
                String::new()
            };
            return Some(format!(
                "{result} = ({})({value}), {} = (uint32_t)({flags}), {carry}{assignment}",
                unsigned_type(width),
                captured.name(),
            ));
        }
        self.write(va, destination, value)
    }

    fn shift_expression(
        value: &str,
        bits: u32,
        operator: Shift,
        count: &str,
        immediate: Option<u32>,
    ) -> String {
        match operator {
            Shift::Left => format!("(uint64_t)({value}) << {count}"),
            Shift::RightLogical => format!("(uint64_t)({value}) >> {count}"),
            Shift::RightArithmetic => {
                // Subtract the shifted bias using unsigned C arithmetic.
                let bias = 1u64 << (bits - 1);
                let shifted_bias = match immediate {
                    Some(count) => format!("{:#x}ULL", bias >> count),
                    None => format!("({bias:#x}ULL >> {count})"),
                };
                format!("(((uint64_t)({value}) ^ {bias:#x}ULL) >> {count}) - {shifted_bias}")
            }
            Shift::RotateLeft | Shift::RotateRight => {
                let (first, second) = if operator == Shift::RotateLeft {
                    ("<<", ">>")
                } else {
                    (">>", "<<")
                };
                // A zero count ORs the value with itself.
                let complement = bits - 1;
                format!(
                    "((uint64_t)({value}) {first} {count}) | ((uint64_t)({value}) {second} (({bits}ULL - {count}) & {complement}ULL))"
                )
            }
        }
    }

    fn image_address_value(&mut self, source: Source, address: Address) -> Option<String> {
        let rva = self.image?.pc_relative_data_rva(source, address)?;
        Some(self.mapped_image_address(rva))
    }

    fn mapped_image_address(&mut self, rva: u32) -> String {
        self.references.uses_image_address = true;
        format!("aletheia_image_address((uint32_t){rva:#x}ULL)")
    }

    fn address(&mut self, va: u64, address: Address) -> Option<String> {
        if let Some(rva) = self.packed.image_operand(va, address) {
            return Some(self.mapped_image_address(rva));
        }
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
                "(uint64_t)(&{}[{offset}])",
                stack::buffer_name(buffer.buffer_start)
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
                if let Some(joined) = self
                    .layout
                    .index(va)
                    .and_then(|at| self.stack.joined_value(at, width))
                {
                    return Some(joined);
                }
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

    fn wide_product(&mut self, va: u64, factor: Location, signed: bool) -> Option<String> {
        let width = factor.width();
        let bits = width.bits();
        let (low, high) = accumulator_halves(width);
        let left = self.value(
            va,
            Value::Read {
                location: Location::Register { register: low },
            },
        )?;
        let right = self.value(va, Value::Read { location: factor })?;
        let prefix = format!("mul_{va:x}");
        let product = format!("{prefix}_p");
        let (mut operations, upper) = if width == Width::W64 {
            let a = format!("{prefix}_a");
            let b = format!("{prefix}_b");
            let cross = format!("{prefix}_cross");
            // Split at bit 32. The low-by-low product and each cross term
            // fit in 64 bits, including the carry from the lower limb.
            let high = format!(
                "({a} >> 32) * ({b} >> 32) + ({cross} >> 32) + (((uint64_t)(uint32_t){a} * ({b} >> 32) + (uint32_t){cross}) >> 32)"
            );
            let high = if signed {
                // The unsigned result differs by a copy of the other input
                // in the upper half for each negative signed operand.
                format!("({high}) - ({a} >> 63) * {b} - ({b} >> 63) * {a}")
            } else {
                high
            };
            (
                vec![
                    format!("{a} = {left}"),
                    format!("{b} = {right}"),
                    format!(
                        "{cross} = ({a} >> 32) * (uint32_t){b} + (((uint64_t)(uint32_t){a} * (uint32_t){b}) >> 32)"
                    ),
                    format!("{product} = {a} * {b}"),
                ],
                high,
            )
        } else {
            let expression = if signed {
                format!(
                    "(uint64_t)((int64_t)(int{bits}_t)({left}) * (int64_t)(int{bits}_t)({right}))"
                )
            } else {
                format!("(uint64_t)({left}) * (uint64_t)({right})")
            };
            (
                vec![format!("{product} = {expression}")],
                format!("{product} >> {bits}"),
            )
        };
        let upper = if self.live_out(va).intersects(predicates::PRODUCT_FLAGS) {
            let upper_half = format!("{prefix}_high");
            let ty = unsigned_type(width);
            operations.push(format!("{upper_half} = ({ty})({upper})"));
            // Signed multiplication overflows precisely when the upper half
            // differs from a sign extension of the low half.
            let expected = if signed {
                format!("({ty})(0ULL - (({product} >> {}) & 1ULL))", bits - 1)
            } else {
                "0".into()
            };
            operations.push(format!(
                "{} = ({upper_half} != {expected})",
                predicates::CapturedFlag::ProductOverflow.name()
            ));
            self.captures
                .emit_flag(va, predicates::CapturedFlag::ProductOverflow);
            upper_half
        } else {
            upper
        };
        let writes = if width == Width::W8 {
            // Both byte results replace AX together.
            [
                Some((
                    Register {
                        part: RegisterPart::Low16,
                        ..low
                    },
                    product,
                )),
                None,
            ]
        } else {
            [Some((low, product)), Some((high, upper))]
        };
        for (register, value) in writes.into_iter().flatten() {
            let statement = self.assign(va, register, value)?;
            let (destination, _) = self.references.assignment.take()?;
            // Keep both definitions and the single factor read as one effect.
            self.references.variables.push(destination);
            operations.push(statement.strip_suffix(';')?.to_owned());
        }
        self.wide_products.insert(va, width);
        Some(operations.join(", ") + ";")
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
        let operation = &self.layout.function.instructions[self.layout.index(va)?].operation;
        if matches!(
            operation,
            Operation::BitScanForward { .. } | Operation::BitScanReverse { .. }
        ) {
            // A bit scan operand may alias the destination or be a volatile read.
            // Its condition must use the zero flag captured at the scan.
            return None;
        }
        if predicate.operation == PredicateOperation::Result {
            let Value::Read {
                location: Location::Register { register },
            } = predicate.left
            else {
                return None;
            };
            if self.elision(va, operation).is_some()
                || self.scaffolding.contains(&predicate.source)
                || self.tables.elides(va)
                || self.divisions.removes(va)
                || self.repeats.removes(va)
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
        declarations.extend(
            self.calls
                .declarations(|va| !self.stack.is_private_fill(va)),
        );
        if uses_image_address {
            declarations.push("extern uint64_t aletheia_image_address(uint32_t rva);".to_owned());
        }
        if self.uses_divide_error {
            declarations
                .push("extern void aletheia_x64_divide_error(uint32_t overflow);".to_owned());
        }
        if self.uses_udiv128 {
            declarations.push(
                "extern uint64_t aletheia_x64_udiv128(uint64_t low, uint64_t high, uint64_t divisor, uint32_t remainder);"
                    .to_owned(),
            );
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
        declarations.extend(self.memory_shifts.iter().cloned());
        if self.carry_result {
            declarations.push(format!("uint64_t {};", carry::ROTATE_RESULT));
        }
        if self.carry_operands {
            declarations.push(format!("uint64_t {}, {};", carry::LEFT, carry::RIGHT));
        }
        if self.carry_arithmetic_result {
            declarations.push(format!("uint64_t {};", carry::RESULT));
        }
        if self.double_shift_result {
            declarations.push(format!("uint64_t {};", double_shift::RESULT));
        }
        if self.uses_rorx_source {
            declarations.push("uint64_t rorx_source;".to_owned());
        }
        for &(store, bits) in &self.vector_hooks {
            let operation = if store { "store" } else { "load" };
            declarations.push(format!(
                "extern void {operation}_v{bits}(uint64_t address, void *lanes, uint32_t aligned);"
            ));
        }
        declarations.extend(self.packed.declarations());
        for (&va, &width) in &self.wide_products {
            cancel.check()?;
            let prefix = format!("mul_{va:x}");
            let extra = if width == Width::W64 {
                format!(", {prefix}_a, {prefix}_b, {prefix}_cross")
            } else {
                String::new()
            };
            declarations.push(format!("uint64_t {prefix}_p{extra};"));
            if self
                .captures
                .emitted_flag(va, predicates::CapturedFlag::ProductOverflow)
            {
                let ty = unsigned_type(width);
                declarations.push(format!("{ty} {prefix}_high;"));
            }
        }
        declarations.extend(self.scan_declarations());
        for (&va, &(width, signed, explicit_high)) in &self.captured_divisions {
            cancel.check()?;
            let unsigned = if signed { "" } else { "u" };
            declarations.push(format!(
                "{unsigned}int{}_t div_{va:x}_dividend, div_{va:x}_divisor;",
                width.bits()
            ));
            if explicit_high {
                declarations.push(format!("uint{}_t div_{va:x}_high;", width.bits()));
            }
        }
        for &va in &self.emitted_captures {
            let ty = unsigned_type(self.captures.definitions[&va]);
            declarations.push(format!("{ty} cmp_{va:x}_left, cmp_{va:x}_right;"));
        }
        declarations.extend(self.captures.declarations());
        declarations.extend(self.condition_declarations());
        declarations.extend(self.scalar_declarations());
        declarations
            .extend((0..self.copy_temporaries).map(|index| format!("uint64_t edge_tmp_{index};")));
        let entry_live = self
            .layout
            .index(self.layout.function.entry_va)
            .map_or(RegSet::ALL, |entry| self.liveness.live_in(entry));
        let narrow = crate::ir::types::solve::low32_locals(
            self.layout,
            self.flow,
            self.ast.variables.len(),
            cancel,
        )?;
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
                    // Any other live entry register, callee-saved or not, is
                    // an input the C signature cannot express. An
                    // uninitialized local would silently stand in for the
                    // caller's value, so the function stays Evidence. Proved
                    // saves never reach here: their reads are elided.
                    None => return Ok(None),
                },
                None => {
                    let ty = if narrow[index] {
                        "uint32_t"
                    } else {
                        "uint64_t"
                    };
                    declarations.push(format!("{ty} {name};"));
                }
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
