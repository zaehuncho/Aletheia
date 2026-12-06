//! Render the bounded native integer IR and its recovered control flow.
//!
//! Integer predicate recovery consulted Ghidra 12.2's `RuleRangeMeld` in
//! `Ghidra/Features/Decompiler/src/decompile/cpp/ruleaction.cc`. The `TEST`
//! relations in [`comparison_predicate`] follow from the x86 flag effects.

use super::{CRefusal, DecompiledFunction, MappedSource, Renderer, ast, lower::Lowerer, render};
use crate::cancellation::{Cancellation, Cancelled};
use crate::disasm;
use crate::ir::calls::narrow_integer_result_defined;
use crate::ir::calls::stack::Accesses;
use crate::ir::flow::{Definition, Layout, Ssa, constant_written};
use crate::ir::liveness::RegSet;
use crate::ir::simplify::{MbaChange, MbaOperand, MbaOperator, MbaReport};
use crate::ir::*;
use crate::pe::seh::Action;
use crate::win32_api::{self, ImportCall, SymbolicArgument};
use std::collections::BTreeMap;

#[cfg(test)]
#[path = "../../../test-support/ast_constant_folding.rs"]
mod constant_folding_fixtures;
mod cookie;
#[cfg(test)]
#[path = "../../../test-support/evidence.rs"]
mod evidence_checks;
pub(super) mod import_targets;
mod irreducible;
#[cfg(test)]
#[path = "../../../test-support/ast_memory.rs"]
mod memory_fixtures;
mod receiver;
mod short_circuit;
#[cfg(test)]
#[path = "../../../test-support/ast_split_joins.rs"]
mod split_join_fixtures;
mod switch_loop;
mod terminal_switch;

#[derive(Default)]
pub(crate) struct ImportSlots {
    pub(crate) slots: BTreeMap<u64, NamedImport>,
    /// File-backed import thunks and the IAT slots they read.
    pub(crate) thunks: BTreeMap<u64, (Source, u64)>,
    pub(crate) forwarders: BTreeMap<u64, ImportForwarder>,
    pub(crate) tail_wrappers: BTreeMap<u64, ImportTailWrapper>,
}

pub(crate) struct ImportForwarder {
    pub(crate) rva: u32,
    pub(crate) import: NamedImport,
}

/// A validated local C interface with ordinary ABI clobbers.
pub(crate) struct ImportTailWrapper {
    pub(crate) rva: u32,
    pub(crate) confines_private_frame: bool,
    pub(crate) result: RegisterPart,
    pub(crate) parameters: Vec<RegisterPart>,
}

pub(crate) struct NamedImport {
    pub(crate) library: String,
    pub(crate) symbol: String,
    pub(crate) prototype: Option<win32_api::Prototype>,
}

#[derive(Clone, Copy)]
pub(crate) struct ImageEvidence<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) pe: &'a crate::pe::PeInfo,
    pub(crate) exception_ranges: Option<&'a [crate::pe::X64FunctionRange]>,
    pub(crate) strings: Option<&'a crate::ir::strings::Report>,
    pub(crate) track_operands: bool,
    pub(crate) narrow_integer_result: Option<Width>,
    pub(crate) declared_signature: Option<&'a crate::ir::types::solve::DeclaredSignature>,
    pub(crate) member_types: Option<&'a crate::debug_types::Report>,
    pub(crate) prove_image_dispatch: bool,
    pub(crate) local_tail_transfers: Option<&'a BTreeMap<u64, u64>>,
    pub(crate) procedure_jumps: Option<&'a BTreeMap<u64, u64>>,
    pub(crate) import_tail_transfers: Option<&'a BTreeMap<u64, u64>>,
    pub(crate) stack_tail_dispatch: Option<&'a crate::switches::stack::tail::Proof>,
    pub(crate) callback_tail: Option<&'a crate::analysis::CallbackTail>,
    pub(crate) cleanup_funclet: Option<crate::analysis::CleanupFunclet>,
    pub(crate) switch_call_image: Option<crate::switches::CallImage<'a>>,
}

/// Locate the exact named import slots read by terminal indirect jumps.
pub(crate) fn import_tail_targets(
    function: &Function,
    imports: &ImportSlots,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, u64>, Cancelled> {
    let mut targets = BTreeMap::new();
    if imports.slots.is_empty() || function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(targets);
    }
    let mut layout = None;
    for at in 0..function.instructions.len() {
        cancel.check()?;
        let Some(operand) = import_targets::tail_location(function, at) else {
            continue;
        };
        let slot = match operand {
            Location::Memory { .. } => import_targets::slot(operand),
            Location::Register { .. } => {
                if layout.is_none() {
                    layout = Some(Layout::new(function, cancel)?);
                }
                layout.as_ref().and_then(|layout| {
                    import_targets::from_operand(layout, at, operand).map(|target| target.slot_va)
                })
            }
        };
        if let Some(slot) = slot.filter(|slot| imports.slots.contains_key(slot)) {
            targets.insert(function.instructions[at].source.va, slot);
        }
    }
    Ok(targets)
}

pub(crate) fn ordinary_import_slot(
    layout: &Layout<'_>,
    at: usize,
    imports: &ImportSlots,
) -> Option<(u64, Option<Source>)> {
    if let Operation::Call {
        target: Target::Direct { va },
        ..
    } = layout.function.instructions[at].operation
        && layout.index(va).is_none()
        && let Some(&(source, slot)) = imports.thunks.get(&va)
    {
        return Some((slot, Some(source)));
    }
    import_targets::at_call(layout, at).map(|target| (target.slot_va, None))
}

/// A frame-only view for existing C import proofs. The original lift
/// remains the source for AST and replay.
pub(crate) fn import_tail_frame_view(
    function: &Function,
    imports: &ImportSlots,
    targets: &BTreeMap<u64, u64>,
) -> Option<Function> {
    if targets.is_empty() {
        return None;
    }
    let mut view = None;
    for (at, instruction) in function.instructions.iter().enumerate() {
        if let Some(slot) = targets.get(&instruction.source.va)
            && let Some(NamedImport {
                library,
                symbol,
                prototype: Some(prototype),
            }) = imports.slots.get(slot)
            && render::c::imports::Signature::for_prototype(library, symbol, prototype).is_some()
        {
            view.get_or_insert_with(|| function.clone()).instructions[at].operation =
                Operation::Return { stack_adjust: 0 };
        }
    }
    view
}

struct RenderInputs<'a> {
    original: &'a [disasm::Instruction],
    description: &'a str,
    mba: Option<&'a MbaReport>,
    imports: Option<&'a ImportSlots>,
    image: Option<render::c::image::Image<'a>>,
    exception_ranges: Option<&'a [crate::pe::X64FunctionRange]>,
    modeled_strings: Option<&'a crate::ir::strings::Report>,
    stack_states: &'a [frame::StackState],
    renderer: Renderer,
    include_ast: bool,
    track_operands: bool,
    narrow_integer_result: Option<Width>,
    declared_signature: Option<&'a crate::ir::types::solve::DeclaredSignature>,
    member_types: Option<&'a crate::debug_types::Report>,
    prove_image_dispatch: bool,
    local_tail_transfers: Option<&'a BTreeMap<u64, u64>>,
    procedure_jumps: Option<&'a BTreeMap<u64, u64>>,
    import_tail_transfers: Option<&'a BTreeMap<u64, u64>>,
    stack_tail_dispatch: Option<&'a crate::switches::stack::tail::Proof>,
    callback_tail: Option<&'a crate::analysis::CallbackTail>,
    cleanup_funclet: Option<crate::analysis::CleanupFunclet>,
    switch_call_image: Option<crate::switches::CallImage<'a>>,
}

pub(crate) fn render(
    name: &str,
    function: &Function,
    frame: &frame::Analysis,
    original: &[disasm::Instruction],
    mba: Option<&MbaReport>,
    cancel: Cancellation<'_>,
) -> Result<DecompiledFunction, Cancelled> {
    render_with_inputs(
        name,
        function,
        frame,
        RenderInputs {
            original,
            description: "Win64 register inputs",
            mba,
            imports: None,
            image: None,
            modeled_strings: None,
            stack_states: &[],
            renderer: Renderer::Legacy,
            include_ast: false,
            track_operands: false,
            narrow_integer_result: None,
            declared_signature: None,
            member_types: None,
            prove_image_dispatch: false,
            local_tail_transfers: None,
            procedure_jumps: None,
            import_tail_transfers: None,
            stack_tail_dispatch: None,
            callback_tail: None,
            cleanup_funclet: None,
            switch_call_image: None,
            exception_ranges: None,
        },
        cancel,
    )
    .map(|(source, _)| source)
}

pub(crate) fn render_with_imports(
    name: &str,
    function: &Function,
    (frame, stack_states): (&frame::Analysis, &[frame::StackState]),
    original: &[disasm::Instruction],
    mba: Option<&MbaReport>,
    (imports, renderer, image): (&ImportSlots, Option<Renderer>, Option<ImageEvidence<'_>>),
    cancel: Cancellation<'_>,
) -> Result<(DecompiledFunction, Option<CRefusal>), Cancelled> {
    render_with_inputs(
        name,
        function,
        frame,
        RenderInputs {
            original,
            description: "Win64 register inputs",
            mba,
            imports: Some(imports),
            image: image.map(|image| render::c::image::Image(image.bytes, image.pe)),
            exception_ranges: image.and_then(|image| image.exception_ranges),
            modeled_strings: image.and_then(|image| image.strings),
            stack_states,
            renderer: renderer.unwrap_or_default(),
            include_ast: matches!(renderer, Some(Renderer::Ast | Renderer::C)),
            track_operands: image.is_some_and(|image| image.track_operands),
            narrow_integer_result: image.and_then(|image| image.narrow_integer_result),
            declared_signature: image.and_then(|image| image.declared_signature),
            member_types: image.and_then(|image| image.member_types),
            prove_image_dispatch: image.is_some_and(|image| image.prove_image_dispatch),
            local_tail_transfers: image.and_then(|image| image.local_tail_transfers),
            procedure_jumps: image.and_then(|image| image.procedure_jumps),
            import_tail_transfers: image.and_then(|image| image.import_tail_transfers),
            stack_tail_dispatch: image.and_then(|image| image.stack_tail_dispatch),
            callback_tail: image.and_then(|image| image.callback_tail),
            cleanup_funclet: image.and_then(|image| image.cleanup_funclet),
            switch_call_image: image.and_then(|image| image.switch_call_image),
        },
        cancel,
    )
}

pub(crate) fn render_fixture_vm(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<DecompiledFunction, Cancelled> {
    let (frame, _) = frame::recover(function, Ok(None), cancel)?;
    render_with_inputs(
        "fixture_vm",
        function,
        &frame,
        RenderInputs {
            original: &[],
            description: "Fixture input registers",
            mba: None,
            imports: None,
            image: None,
            modeled_strings: None,
            stack_states: &[],
            renderer: Renderer::Legacy,
            include_ast: false,
            track_operands: false,
            narrow_integer_result: None,
            declared_signature: None,
            member_types: None,
            prove_image_dispatch: false,
            local_tail_transfers: None,
            procedure_jumps: None,
            import_tail_transfers: None,
            stack_tail_dispatch: None,
            callback_tail: None,
            switch_call_image: None,
            exception_ranges: None,
            cleanup_funclet: None,
        },
        cancel,
    )
    .map(|(source, _)| source)
}

/// Lower a separately decoded Win64 exception fragment with its own entry.
/// The normal control-flow reducer can structure its closed local regions.
pub(super) fn lift_handler(
    image_base: u64,
    decoded: &[disasm::Instruction],
    cancel: Cancellation<'_>,
) -> Result<Option<ast::FunctionAst>, Cancelled> {
    let function = crate::ir::lift_function(
        Some(image_base),
        decoded[0].address,
        decoded,
        Vec::new(),
        cancel,
    )?;
    let layout = Layout::new(&function, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    let imports = BTreeMap::new();
    let emitter = Emitter::new(layout, ssa, decoded, &imports);
    let mut lower = Lowerer::new(&emitter.layout, "", "void", None, None, false, Vec::new())
        .exception_fragment();
    emitter.lower_body(&mut lower, None, cancel)?;
    let mut fragment = lower.finish(&[], cancel)?;
    for statement in &mut fragment.stmts {
        cancel.check()?;
        if matches!(statement.kind, ast::StmtKind::Return(None)) {
            let stack_adjust = statement.native_stack_adjust.take().unwrap_or(0);
            statement.kind =
                ast::StmtKind::ExceptionTransfer(ast::ExceptionTransfer::Return { stack_adjust });
        }
    }
    if !ast::check::validate_with_limits(
        &fragment,
        Some(&function),
        ast::check::Limits::default(),
        cancel,
    )?
    .is_empty()
    {
        return Ok(None);
    }
    Ok(Some(
        ast::compact::reachable(&fragment, cancel)?.unwrap_or(fragment),
    ))
}

fn render_with_inputs(
    name: &str,
    function: &Function,
    frame: &frame::Analysis,
    inputs: RenderInputs<'_>,
    cancel: Cancellation<'_>,
) -> Result<(DecompiledFunction, Option<CRefusal>), Cancelled> {
    let layout = Layout::new(function, cancel)?;
    let irreducible = irreducible::analyze(&layout, cancel)?;
    let ssa = Ssa::build(&layout, cancel)?;
    let import_calls = inspect_import_calls(&layout, &ssa, frame, &inputs, cancel)?;
    let mut import_signatures = BTreeMap::new();
    let mut import_frame = None;
    let mut tail_arguments = BTreeMap::new();
    let mut tail_results = BTreeMap::new();
    if inputs.renderer != Renderer::Legacy && !frame.partial && !layout.overlapping {
        for (at, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            let va = instruction.source.va;
            let (signature, tail) = if let Some(import) = import_calls.get(&va) {
                let Some(signature) = render::c::imports::Signature::recover(import) else {
                    continue;
                };
                (signature, import_targets::at_tail(&layout, at).is_some())
            } else if inputs.renderer == Renderer::C
                && let Operation::Call {
                    target: Target::Direct { va: target },
                    ..
                } = instruction.operation
                && let Some(signature) = inputs.imports.and_then(|imports| {
                    imports
                        .forwarders
                        .get(&target)
                        .and_then(|forwarder| {
                            render::c::imports::Signature::forwarded(target, forwarder)
                        })
                        .or_else(|| {
                            imports.tail_wrappers.get(&target).map(|wrapper| {
                                render::c::imports::Signature::tail_wrapper(target, wrapper)
                            })
                        })
                })
            {
                (signature, false)
            } else {
                continue;
            };
            if inputs.renderer != Renderer::C && !tail && signature.result.is_some() {
                continue;
            }
            let mut uses = RegSet::EMPTY;
            for (&parent, &part) in render::c::ARGUMENT_REGISTERS
                .iter()
                .zip(&signature.parameters)
            {
                let register = Register { parent, part };
                uses = uses.union(RegSet::register(register));
                let forwarded = match calls::value_origin(&layout, &ssa, at, register) {
                    calls::ValueOrigin::Forwarded => register,
                    calls::ValueOrigin::ForwardedRegister { input, .. } => input,
                    _ => continue,
                };
                calls::add_forwarded_use(
                    import_frame.get_or_insert_with(|| frame.clone()),
                    forwarded,
                    instruction.source,
                );
            }
            if tail {
                tail_arguments.insert(va, uses);
                tail_results.insert(va, signature.result.map(RegisterPart::width));
            }
            import_signatures.insert(va, signature);
        }
        for site in &frame.call_sites {
            if let Some((uses, width)) = render::c::local_tail_signature(site) {
                tail_arguments.insert(site.source.va, uses);
                tail_results.insert(site.source.va, Some(width));
            }
        }
    }
    if let Some(frame) = &mut import_frame {
        frame.arguments.sort_by_key(|argument| argument.position);
    }
    let frame = import_frame.as_ref().unwrap_or(frame);
    let stack = frame
        .stack_slots
        .iter()
        .filter(|slot| slot.region != frame::StackRegion::Unclassified)
        .filter_map(|slot| {
            let bits = slot.bytes()? * 8;
            Some(
                slot.accesses
                    .iter()
                    .map(move |access| ((access.source.va, bits), slot.entry_offset)),
            )
        })
        .flatten()
        .collect();
    let vtable_writes = if let (Some(types), Some(image)) = (inputs.member_types, inputs.image) {
        receiver::lifetime_vtable_writes(
            types,
            image,
            &layout,
            &ssa,
            (inputs.original, frame.partial),
            cancel,
        )?
    } else {
        Vec::new()
    };
    let mut emitter = Emitter {
        explicit: irreducible.explicit,
        stack,
        typed_memory: typed_memory_operands(frame),
        receiver: inputs.member_types.and_then(|types| {
            receiver::Receiver::recover(types, frame, types.destructor && !vtable_writes.is_empty())
        }),
        call_sites: frame
            .call_sites
            .iter()
            .map(|site| (site.source.va, site))
            .collect(),
        duplicated_scalar_arguments: &frame.duplicated_scalar_arguments,
        named_imports: inputs.imports,
        image: inputs.image,
        local_tail_transfers: inputs.local_tail_transfers,
        procedure_jumps: inputs.procedure_jumps,
        import_tail_transfers: inputs.import_tail_transfers,
        stack_tail_dispatch: inputs.stack_tail_dispatch,
        callback_tail: inputs.callback_tail,
        mba: MbaPresentation::new(inputs.mba),
        switch_captures: function
            .jump_tables
            .iter()
            .filter_map(|table| Some((table.selector_va()?, table)))
            .collect(),
        ..Emitter::new(layout, ssa, inputs.original, &import_calls)
    };
    let virtual_calls = if !frame.partial
        && let (Some(types), Some(image)) = (inputs.member_types, inputs.image)
    {
        receiver::recover_virtual_calls(types, image, &emitter.layout, &emitter.ssa, frame, cancel)?
    } else {
        Vec::new()
    };
    let resolved_virtual_calls = if inputs.prove_image_dispatch
        && !frame.partial
        && !matches!(inputs.renderer, Renderer::C | Renderer::Legacy)
        && let Some(image) = inputs.image
    {
        receiver::recover_resolved_virtual_calls(
            image,
            &emitter.layout,
            &emitter.ssa,
            inputs.original,
            cancel,
        )?
    } else {
        Vec::new()
    };
    let mut warnings = function.warnings.clone();
    warnings.extend(frame.warnings.iter().cloned());
    match &frame.unwind {
        frame::UnwindReport::Unavailable { reason }
        | frame::UnwindReport::Incomplete { reason, .. }
        | frame::UnwindReport::Conflict { reason, .. } => warnings.push(reason.clone()),
        _ => {}
    }
    if emitter.layout.overlapping {
        warnings.push("Overlapping instruction ranges limit control-flow structuring.".into());
    }
    let call_result_width = |va| {
        if frame.partial || emitter.layout.overlapping {
            return None;
        }
        emitter
            .call_sites
            .get(&va)
            .and_then(|site| site.observed_result.as_ref())
            .map(|result| calls::CallResultWidth::Local(result.width))
            .or_else(|| {
                import_signatures.get(&va).map(|signature| {
                    signature
                        .result
                        .map_or(calls::CallResultWidth::Void, |part| {
                            calls::CallResultWidth::Imported(part.width())
                        })
                })
            })
    };
    let result = calls::observed_result(&emitter.layout, &emitter.ssa, call_result_width, cancel)?;
    let mut unresolved_return = matches!(result, calls::ReturnObservation::Unresolved);
    let mut return_width = result.integer().map(|result| result.width);
    let scoped_cleanup = inputs.cleanup_funclet.filter(|_| {
        inputs.renderer == Renderer::C
            && tail_results.is_empty()
            && frame.scalar_result.is_none()
            && matches!(frame.unwind, frame::UnwindReport::Matched { .. })
            && !frame.partial
            && !emitter.layout.overlapping
            && function
                .instructions
                .iter()
                .any(|inst| matches!(inst.operation, Operation::Return { stack_adjust: 0 }))
    });
    if scoped_cleanup.is_some() {
        unresolved_return = false;
        return_width = None;
    }
    if tail_results.is_empty()
        && frame.scalar_result.is_none()
        && let Some(width) = inputs.narrow_integer_result
    {
        let defined = !frame.partial
            && !emitter.layout.overlapping
            && narrow_integer_result_defined(
                &emitter.layout,
                width,
                |va| {
                    call_result_width(va).or_else(|| {
                        emitter
                            .call_sites
                            .get(&va)
                            .and_then(|site| site.projected_result)
                            .map(calls::CallResultWidth::Local)
                    })
                },
                cancel,
            )?;
        if defined {
            return_width = Some(width);
            unresolved_return = false;
        } else if return_width.is_none() {
            unresolved_return = true;
        }
    }
    let mut tail_widths = tail_results.values().copied();
    if let Some(width) = tail_widths.next()
        && tail_widths.all(|other| width == other)
    {
        let ordinary_return = function
            .instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, Operation::Return { .. }));
        if !ordinary_return
            || (!unresolved_return
                && return_width == width
                && (width.is_some() || frame.scalar_result.is_none()))
        {
            emitter.tail_width = width;
            emitter.tail_arguments = tail_arguments;
            return_width = width;
        }
    }
    if return_width.is_none() && emitter.tail_arguments.is_empty() && !emitter.layout.overlapping {
        emitter.scalar_result = frame.scalar_result;
    }
    let unmodeled_tail = emitter
        .procedure_jumps
        .and_then(|sites| sites.first_key_value())
        .map(|(&address, &target)| CRefusal::UnprovenProcedureJump { address, target })
        .or_else(|| {
            emitter
                .local_tail_transfers?
                .iter()
                .find(|(address, _)| !emitter.tail_arguments.contains_key(address))
                .map(|(&address, &target)| CRefusal::UnprovenTailTransfer { address, target })
        })
        .or_else(|| {
            emitter
                .import_tail_transfers?
                .iter()
                .find(|(address, _)| !emitter.tail_arguments.contains_key(address))
                .map(|(&address, &slot)| CRefusal::UnprovenImportTailTransfer { address, slot })
        })
        .or_else(|| {
            emitter
                .stack_tail_dispatch
                .map(|dispatch| CRefusal::UnprovenTailDispatch {
                    address: dispatch.source.va,
                })
        })
        .or_else(|| {
            emitter
                .callback_tail
                .map(|proof| CRefusal::UnprovenCallbackTail {
                    address: proof.source.va,
                })
        });
    let mut source = MappedSource::default();
    let mut recovered_parameters = parameters(frame);
    if let Some(receiver) = &emitter.receiver {
        recovered_parameters[0] = (
            "this".into(),
            receiver.declaration.clone(),
            Some(Width::W64),
        );
    }
    let arguments = signature(&recovered_parameters);
    let return_type = if unmodeled_tail.is_some() {
        "unknown".into()
    } else {
        return_width.map_or_else(
            || {
                emitter
                    .scalar_result
                    .map_or(
                        if unresolved_return { "unknown" } else { "void" },
                        scalar_type,
                    )
                    .into()
            },
            |width| format!("uint{}_t", width.bits()),
        )
    };
    source.push_line(&format!("{return_type} {name}({arguments}) {{"), None);
    let input_registers = (1..=4)
        .filter_map(|position| {
            if let Some(argument) = frame.arguments.iter().find(|arg| arg.position == position) {
                Some(format!("{position} in {}", gpr(argument.register)))
            } else {
                let argument = frame::confirmed_scalar_argument(frame, position)?;
                Some(format!("{position} in {}", xmm(argument.register)))
            }
        })
        .collect::<Vec<_>>();
    if !input_registers.is_empty() {
        let input_registers = input_registers.join(", ");
        source.push_line(
            &format!("    /* {}: {input_registers} */", inputs.description),
            None,
        );
    }
    emit_layouts(&mut source, frame, emitter.receiver.is_some());
    let outline_start = source.line - 1;
    emit_seh_regions(&mut source, function, cancel)?;
    if let Some(table) = &function.cxx_eh
        && !table.regions.is_empty()
    {
        source.push_line(
            "    /* C++ exception regions are shown in References. */",
            None,
        );
    }
    let exception_outline = outline_start..source.line - 1;
    let mut ast = None;
    let mut tokens = Vec::new();
    let mut dialect = None;
    let mut c_refusal = None;
    if inputs.renderer != Renderer::Legacy {
        let lower_ast = |parameters,
                         edges: &[render::c::Edge],
                         result: Option<Width>|
         -> Result<_, Cancelled> {
            let projected_type = result.map(|width| format!("uint{}_t", width.bits()));
            let unknown_tail = unmodeled_tail.is_some();
            let unresolved_result = unknown_tail
                || (unresolved_return
                    && result.or(return_width).is_none()
                    && emitter.scalar_result.is_none());
            let mut lower = Lowerer::new(
                &emitter.layout,
                name,
                projected_type.as_deref().unwrap_or(&return_type),
                if unknown_tail {
                    None
                } else {
                    result.or(return_width)
                },
                if result.is_some() || unknown_tail {
                    None
                } else {
                    emitter.scalar_result
                },
                unresolved_result,
                parameters,
            );
            lower.prelude(&source);
            if inputs.mba.is_some_and(|report| !report.changes.is_empty()) {
                lower.diagnostic(
                    "lower.mba_evidence",
                    ast::Severity::Info,
                    None,
                    "MBA captures preserve values at their definition addresses.",
                );
            }
            if !import_calls.is_empty() {
                lower.diagnostic(
                    "lower.import_evidence",
                    ast::Severity::Info,
                    None,
                    "Import argument annotations link to the instruction defining the argument.",
                );
            }
            emitter.lower_body(&mut lower, result.or(return_width), cancel)?;
            let mut markers = render::c::Markers::with_capacity(edges.len());
            for &edge in edges {
                cancel.check()?;
                if let Some(expr) = lower.edge_action(edge) {
                    markers.insert(expr, edge);
                }
            }
            Ok((lower.finish(&emitter.explicit, cancel)?, markers))
        };
        let (mut lowered, _) = lower_ast(recovered_parameters, &[], None)?;
        let violations = ast::check::validate_with_limits(
            &lowered,
            Some(function),
            ast::check::Limits::default(),
            cancel,
        )?;
        if violations.is_empty() {
            let register_flow_requested =
                inputs.include_ast && render::fits_json_budget(&lowered, cancel)?;
            let mut include_ast = register_flow_requested;
            let native_variables = lowered.variables.len();
            if include_ast
                && let Some(warning) = attach_register_flow(
                    &mut lowered,
                    &emitter.layout,
                    &emitter.ssa,
                    frame,
                    &emitter.tail_arguments,
                    cancel,
                )?
            {
                warnings.push(warning.into());
            }
            let c = if inputs.renderer == Renderer::C {
                let attempt = if let Some(refusal) = unmodeled_tail {
                    Err(refusal)
                } else if frame.partial {
                    Err(CRefusal::PartialFrame)
                } else if inputs.mba.is_some_and(|report| !report.changes.is_empty()) {
                    Err(CRefusal::ArithmeticSimplification)
                } else if !include_ast {
                    Err(CRefusal::ReportLimit)
                } else {
                    let cookie = if scoped_cleanup.is_none()
                        && let Some(image) = inputs.image
                    {
                        cookie::prove(&emitter.layout, frame, image, cancel)?
                    } else {
                        None
                    };
                    let result = cookie.as_ref().map(|proof| proof.result);
                    let mut protected = if result.is_some() {
                        Some(lower_ast(parameters(frame), &[], result)?.0)
                    } else {
                        None
                    };
                    let variables = protected
                        .as_ref()
                        .map_or(native_variables, |candidate| candidate.variables.len());
                    let attempt = project_c_ast(
                        protected.as_mut().unwrap_or(&mut lowered),
                        &emitter,
                        (
                            inputs.stack_states,
                            frame,
                            inputs.track_operands,
                            scoped_cleanup.is_some(),
                        ),
                        (
                            &import_signatures,
                            cookie.as_ref(),
                            inputs
                                .declared_signature
                                .and_then(|signature| signature.result)
                                .map(|result| result.width),
                        ),
                        variables,
                        |edges| lower_ast(parameters(frame), edges, result),
                        cancel,
                    )?;
                    if attempt.is_ok()
                        && let Some(candidate) = protected
                    {
                        lowered = candidate;
                        warnings.push("C shows the normal return of the verified MSVC stack-cookie sequence. The check remains in Evidence.".into());
                    }
                    attempt
                };
                match attempt {
                    Ok(projection) => Some(projection),
                    Err(reason) => {
                        c_refusal = Some(reason);
                        None
                    }
                }
            } else {
                None
            };
            if let Some(c) = &c {
                if let Some(cleanup) = scoped_cleanup {
                    warnings.push(format!(
                        "C preview uses the C++ cleanup interface from unwind action {:#x} in parent {:#x}.",
                        cleanup.record_rva, cleanup.parent_rva
                    ));
                }
                for (id, sites) in &c.folded_origins {
                    let origins = &mut lowered.exprs[id.0 as usize].origins;
                    for &va in sites {
                        cancel.check()?;
                        origins.push(ast::Origin {
                            va,
                            role: ast::Role::Folded,
                        });
                    }
                }
                for (&va, &reason) in &c.elided {
                    cancel.check()?;
                    lowered.elided.push(ast::Elided { va, reason });
                    if reason == ast::ElisionReason::Folded {
                        lowered.metrics.folded += 1;
                    }
                }
                lowered.metrics.elided = lowered.elided.len() as u32;
                include_ast = include_ast && render::fits_json_budget(&lowered, cancel)?;
            } else if inputs.renderer == Renderer::C {
                warnings.push(
                    "The current C renderer cannot represent this function. Showing Evidence."
                        .into(),
                );
            }
            if c.is_none() {
                let table_closed = super::table_dispatch::finish_evidence_tables(
                    &mut lowered,
                    &emitter.layout,
                    &emitter.ssa,
                    inputs.switch_call_image,
                    cancel,
                )?;
                if super::structure::finish_evidence_structure(
                    &mut lowered,
                    &emitter.layout,
                    table_closed,
                    cancel,
                )? {
                    include_ast = include_ast && render::fits_json_budget(&lowered, cancel)?;
                }
                if !exception_outline.is_empty()
                    && let Some((render::c::image::Image(raw, pe), ranges)) =
                        inputs.image.zip(inputs.exception_ranges)
                    && super::exception::structure(
                        &mut lowered,
                        &emitter.layout,
                        (raw, pe, ranges),
                        exception_outline.clone(),
                        cancel,
                    )?
                {
                    include_ast = include_ast && render::fits_json_budget(&lowered, cancel)?;
                }
                // The structurer retains replaced arena rows. Compact only
                // the oversized Evidence report, before assigning token IDs.
                if inputs.include_ast
                    && !include_ast
                    && let Some(mut compacted) = ast::compact::reachable(&lowered, cancel)?
                    && render::fits_json_budget(&compacted, cancel)?
                {
                    let warning = if register_flow_requested {
                        None
                    } else {
                        attach_register_flow(
                            &mut compacted,
                            &emitter.layout,
                            &emitter.ssa,
                            frame,
                            &emitter.tail_arguments,
                            cancel,
                        )?
                    };
                    if ast::check::validate_with_limits(
                        &compacted,
                        Some(function),
                        ast::check::Limits::default(),
                        cancel,
                    )?
                    .is_empty()
                    {
                        if let Some(warning) = warning {
                            warnings.push(warning.into());
                        }
                        lowered = compacted;
                        include_ast = true;
                    }
                }
            }
            recover_types(
                &mut lowered,
                &emitter,
                frame,
                &import_calls,
                inputs.declared_signature,
                (include_ast, c.is_some()),
                cancel,
            )?;
            let invert_evidence = |va| {
                emitter
                    .layout
                    .index(va)
                    .map(|index| emitter.branch_condition(index, true))
            };
            let mut rendered = render::function(
                &lowered,
                include_ast,
                c.as_ref(),
                render::EvidenceAnnotations {
                    strings: inputs.modeled_strings,
                    virtual_calls: &virtual_calls,
                    resolved_virtual_calls: &resolved_virtual_calls,
                    destructor: inputs
                        .member_types
                        .filter(|types| types.destructor && emitter.receiver.is_some())
                        .map(|types| types.procedure.name.as_str()),
                },
                &invert_evidence,
                inputs.track_operands.then_some(inputs.original),
                cancel,
            )?;
            if rendered.limited {
                warnings.push("AST rendering reached its output limit.".into());
                if c.is_some() {
                    c_refusal = Some(CRefusal::OutputLimit);
                }
            }
            if include_ast {
                if !rendered.tokens_limited && render::fits_json_budget(&rendered.tokens, cancel)? {
                    tokens = std::mem::take(&mut rendered.tokens);
                } else {
                    warnings.push("AST tokens exceeded the report size limit.".into());
                }
                ast = Some(lowered);
            } else if inputs.include_ast {
                warnings.push("AST exceeded the report size limit.".into());
            }
            source = rendered.source;
            dialect = Some(if c.is_some() {
                render::Dialect::C
            } else {
                render::Dialect::Evidence
            });
        } else {
            warnings.push(format!("AST validation failed: {:?}.", violations[0]));
            if inputs.renderer == Renderer::C {
                c_refusal = Some(CRefusal::InvalidAst);
            }
        }
    }
    if dialect.is_none() {
        if !function.instructions.is_empty() && emitter.layout.va(0) != function.entry_va {
            source.control_flow.gotos += 1;
            source.push_line(&format!("    goto L_{:x};", function.entry_va), None);
        }
        emitter.body(&mut source, return_width, cancel)?;
        source.push_line("}", None);
    }
    let vtable_writes = if dialect == Some(render::Dialect::Evidence) && emitter.receiver.is_some()
    {
        vtable_writes
    } else {
        Vec::new()
    };
    let (hash_loops, crc_loops, murmur_loops, memory_loops) = if dialect.is_some() {
        (
            super::idioms::hash::recognize(&emitter.layout, cancel)?
                .into_iter()
                .collect(),
            super::idioms::crc::recognize(&emitter.layout, cancel)?
                .into_iter()
                .collect(),
            super::idioms::murmur::recognize(&emitter.layout, cancel)?
                .into_iter()
                .collect(),
            super::idioms::memory::recognize(&emitter.layout, cancel)?
                .into_iter()
                .collect(),
        )
    } else {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new())
    };
    let result = DecompiledFunction {
        name: name.into(),
        source: source.text,
        warnings,
        source_locations: source.locations,
        control_flow: Some(source.control_flow),
        irreducible_flow: (irreducible.report.scan_limited
            || !irreducible.report.regions.is_empty())
        .then_some(irreducible.report),
        predicate_reduction: None,
        dispatcher_reduction: None,
        mba_reduction: None,
        string_recovery: None,
        import_calls: import_calls.into_values().collect(),
        vtable_writes,
        virtual_calls: if dialect == Some(render::Dialect::Evidence) {
            virtual_calls
        } else {
            Vec::new()
        },
        resolved_virtual_calls: if dialect == Some(render::Dialect::Evidence) {
            resolved_virtual_calls
        } else {
            Vec::new()
        },
        hash_loops,
        crc_loops,
        murmur_loops,
        memory_loops,
        ast,
        tokens,
        dialect,
    };
    Ok((result, c_refusal))
}

fn project_c_ast(
    ast: &mut ast::FunctionAst,
    emitter: &Emitter<'_>,
    (stack_states, frame, track_operands, cleanup): (
        &[frame::StackState],
        &frame::Analysis,
        bool,
        bool,
    ),
    (import_signatures, cookie, declared_result): (
        &BTreeMap<u64, render::c::imports::Signature>,
        Option<&cookie::Proof>,
        Option<Width>,
    ),
    native_variables: usize,
    lower_marked: impl FnOnce(
        &[render::c::Edge],
    ) -> Result<(ast::FunctionAst, render::c::Markers), Cancelled>,
    cancel: Cancellation<'_>,
) -> Result<Result<render::c::Projection, CRefusal>, Cancelled> {
    let original = emitter.layout.function;
    let probe = frame
        .stack_probe
        .filter(|_| matches!(frame.unwind, frame::UnwindReport::Matched { .. }));
    let mut model = probe.and_then(|probe| probe.frame_view(original));
    if let Some(cookie) = cookie
        && let Some(model) = &mut model
    {
        cookie.apply(model);
    }
    let probe = probe.as_ref().filter(|_| model.is_some());
    let c_layout = model
        .as_ref()
        .map(|function| Layout::new(function, cancel))
        .transpose()?;
    let c_ssa = c_layout
        .as_ref()
        .map(|layout| Ssa::build(layout, cancel))
        .transpose()?;
    let layout = c_layout.as_ref().unwrap_or(&emitter.layout);
    let ssa = c_ssa.as_ref().unwrap_or(&emitter.ssa);
    let tail_arguments = &emitter.tail_arguments;
    let cookie_sources = cookie.map_or(&[][..], |proof| proof.sources.as_slice());
    let slots;
    let stack_slots = if cookie_sources.is_empty() {
        frame.stack_slots.as_slice()
    } else {
        slots = frame
            .stack_slots
            .iter()
            .filter(|slot| {
                !slot
                    .accesses
                    .iter()
                    .all(|access| cookie_sources.contains(&access.source))
            })
            .cloned()
            .collect::<Vec<_>>();
        &slots
    };
    let arguments = if stack_states.len() == layout.function.instructions.len() {
        calls::stack::incoming_arguments(
            layout,
            ssa,
            stack_states,
            stack_slots,
            &frame.call_sites,
            cancel,
        )?
    } else {
        Vec::new()
    };
    let original_tables = render::c::TableSwitches::collect(layout, ssa, None, cancel)?;
    let tail_stack = tail_stack_parameters(tail_arguments, import_signatures, frame);
    let mut stack = render::c::StackEvidence {
        states: stack_states,
        frame_register: frame.unwind.stack_base_register(),
        unwind: &frame.unwind,
        slots: stack_slots,
        indexed: &frame.indexed_stack_accesses,
        arguments: &arguments,
        scalar_arguments: std::array::from_fn(|slot| {
            let position = (slot + 1) as u8;
            if frame
                .arguments
                .iter()
                .any(|argument| argument.position == position)
            {
                return None;
            }
            frame::confirmed_scalar_argument(frame, position).map(|argument| argument.width)
        }),
        calls: &frame.call_sites,
        proved_calls: &frame.proved_calls,
        imports: emitter.import_calls,
        import_signatures,
        tail_arguments,
        tail_stack: &tail_stack,
        image: emitter.image,
        probe,
        scaffolding: cookie_sources,
        tables: &original_tables,
        track_operands,
        cleanup,
        declared_result,
    };
    // Call-independent tables take the existing path. Reuse the exact
    // call contracts from the C plan when opaque call barriers keep a
    // recovered table's setup live.
    let call_proof = original_tables
        .needs_call_proof(layout, !tail_arguments.is_empty())
        .then(|| render::c::Plan::collect_calls(layout, ssa, &stack, cancel))
        .transpose()?;
    let refined_tables = match &call_proof {
        Some(Ok(calls)) => {
            let tables = render::c::TableSwitches::collect(layout, ssa, Some(calls), cancel)?;
            tables.extends(&original_tables).then_some(tables)
        }
        _ => None,
    };
    let tables = refined_tables.as_ref().unwrap_or(&original_tables);
    stack.tables = tables;

    // Keep the Evidence AST intact until the extended C signature has passed
    // both the stack proof and projection.
    let needs_placeholders = ast
        .signature
        .parameters
        .iter()
        .any(|id| ast.variables[id.0 as usize].width.is_none());
    let augmented = if probe.is_none()
        && !needs_placeholders
        && arguments.is_empty()
        && tail_stack.is_empty()
        && tables.is_empty()
    {
        None
    } else {
        let mut candidate = ast.clone();
        if probe.is_some() {
            candidate.variables.truncate(native_variables);
            candidate.register_flow = None;
            candidate.metrics.variables = native_variables as u32;
            if attach_register_flow(&mut candidate, layout, ssa, frame, tail_arguments, cancel)?
                .is_some()
            {
                return Ok(Err(CRefusal::MissingRegisterFlow));
            }
        }
        if !extend_c_signature(&mut candidate, &arguments, &tail_stack) {
            return Ok(Err(CRefusal::UnsupportedSignature));
        }
        tables.close_defaults(&mut candidate, cancel)?;
        let violations = ast::check::validate_with_limits(
            &candidate,
            Some(original),
            ast::check::Limits::default(),
            cancel,
        )?;
        if !violations.is_empty() {
            return Ok(Err(CRefusal::InvalidAst));
        }
        if !render::fits_json_budget(&candidate, cancel)? {
            return Ok(Err(CRefusal::ReportLimit));
        }
        Some(candidate)
    };
    let base = augmented.as_ref().unwrap_or(&*ast);
    let plan = match render::c::Plan::prepare(base, layout, ssa, &stack, call_proof, cancel)? {
        Ok(plan) => plan,
        Err(reason) => return Ok(Err(reason)),
    };
    let (candidate, markers) = if plan.copies.markers.is_empty() {
        (augmented, render::c::Markers::new())
    } else {
        let (mut candidate, markers) = lower_marked(&plan.copies.markers)?;
        // Structuring can remove transfers from the display, so lower again with
        // edge actions already present. Keep the original AST for fallback.
        candidate.variables.clone_from(&base.variables);
        candidate
            .signature
            .parameters
            .clone_from(&base.signature.parameters);
        candidate.register_flow.clone_from(&base.register_flow);
        candidate.metrics.variables = base.metrics.variables;
        tables.close_defaults(&mut candidate, cancel)?;
        let violations = ast::check::validate_with_limits(
            &candidate,
            Some(original),
            ast::check::Limits::default(),
            cancel,
        )?;
        if !violations.is_empty() {
            return Ok(Err(CRefusal::InvalidAst));
        }
        if !render::fits_json_budget(&candidate, cancel)? {
            return Ok(Err(CRefusal::ReportLimit));
        }
        (Some(candidate), markers)
    };
    let project = |mut candidate: Option<ast::FunctionAst>| {
        let body = candidate.as_ref().unwrap_or(&*ast);
        let projection =
            match render::c::Projection::build(body, layout, ssa, &plan, &markers, &stack, cancel)?
            {
                Ok(projection) => projection,
                Err(reason) => return Ok(Err(reason)),
            };
        if projection.has_idioms() {
            let candidate = candidate.get_or_insert_with(|| ast.clone());
            projection.attach_idioms(candidate, cancel)?;
            let violations = ast::check::validate_with_limits(
                candidate,
                Some(original),
                ast::check::Limits::default(),
                cancel,
            )?;
            if !violations.is_empty() {
                return Ok(Err(CRefusal::InvalidAst));
            }
            if !render::fits_json_budget(candidate, cancel)? {
                return Ok(Err(CRefusal::ReportLimit));
            }
        }
        Ok::<_, Cancelled>(Ok((projection, candidate)))
    };
    let base = candidate.as_ref().unwrap_or(&*ast);
    let mut structured_projection = None;
    if !tail_arguments.is_empty() && base.metrics.gotos != 0 {
        // Keep the original projection available if the structured tree
        // crosses a node, source-mapping, or C projection limit.
        let mut structured = base.clone();
        if super::structure::finish_c_tail_conditionals(&mut structured, layout, cancel)?
            && ast::check::validate_with_limits(
                &structured,
                Some(original),
                ast::check::Limits::default(),
                cancel,
            )?
            .is_empty()
            && render::fits_json_budget(&structured, cancel)?
            && let Ok(projection) = project(Some(structured))?
        {
            structured_projection = Some(projection);
        }
    }
    let (projection, candidate) = if let Some(projection) = structured_projection {
        projection
    } else {
        match project(candidate)? {
            Ok(projection) => projection,
            Err(reason) => return Ok(Err(reason)),
        }
    };
    if ast.signature.unresolved_result {
        return Ok(Err(CRefusal::UnresolvedReturn));
    }
    if let Some(candidate) = candidate {
        *ast = candidate;
    }
    Ok(Ok(projection))
}

fn tail_stack_parameters(
    tail_arguments: &BTreeMap<u64, RegSet>,
    signatures: &BTreeMap<u64, render::c::imports::Signature>,
    frame: &frame::Analysis,
) -> Vec<Width> {
    let registers = render::c::ARGUMENT_REGISTERS.len();
    let mut widths: Vec<Option<Width>> = Vec::new();
    let imported = tail_arguments
        .keys()
        .filter_map(|va| signatures.get(va))
        .flat_map(|signature| {
            signature
                .parameters
                .iter()
                .skip(registers)
                .enumerate()
                .map(|(index, part)| (index, part.width()))
        });
    let local = frame
        .call_sites
        .iter()
        .filter(|site| site.tail && tail_arguments.contains_key(&site.source.va))
        .flat_map(|site| &site.stack_arguments)
        .filter_map(|argument| {
            Some((
                usize::try_from(argument.position)
                    .ok()?
                    .checked_sub(registers + 1)?,
                argument.width,
            ))
        });
    for (index, width) in imported.chain(local) {
        if widths.len() <= index {
            widths.resize(index + 1, None);
        }
        let prior = &mut widths[index];
        if prior.is_none_or(|prior| width.bits() > prior.bits()) {
            *prior = Some(width);
        }
    }
    let mut widths: Vec<_> = widths
        .into_iter()
        .map(|width| width.unwrap_or(Width::W64))
        .collect();
    for slot in &frame.stack_slots {
        if let frame::StackRegion::IncomingArgument { position } = slot.region
            && let Some(width) = slot.width
            && let Some(index) = usize::try_from(position)
                .ok()
                .and_then(|position| position.checked_sub(registers + 1))
            && let Some(parameter) = widths.get_mut(index)
            && slot.entry_offset == position as i64 * 8
            && width.bits() > parameter.bits()
        {
            *parameter = width;
        }
    }
    widths
}

fn extend_c_signature(
    ast: &mut ast::FunctionAst,
    arguments: &[calls::stack::Incoming],
    tail_stack: &[Width],
) -> bool {
    const REGISTER_ARGUMENTS: usize = render::c::ARGUMENT_REGISTERS.len();
    const MAX_ARGUMENTS: usize =
        REGISTER_ARGUMENTS + crate::ir::evaluate::differential::MAX_STACK_ARGUMENTS as usize;
    let mut widths = [None; MAX_ARGUMENTS];
    let mut last = ast.signature.parameters.len();
    if last > MAX_ARGUMENTS || tail_stack.len() > MAX_ARGUMENTS - REGISTER_ARGUMENTS {
        return false;
    }
    for argument in arguments {
        let Ok(position) = usize::try_from(argument.position) else {
            return false;
        };
        if !(REGISTER_ARGUMENTS + 1..=MAX_ARGUMENTS).contains(&position)
            || argument.offset != 8 * position as i64
            || widths[position - 1].replace(argument.width).is_some()
        {
            return false;
        }
        last = last.max(position);
    }
    for (index, &width) in tail_stack.iter().enumerate() {
        widths[REGISTER_ARGUMENTS + index] = Some(width);
        last = last.max(REGISTER_ARGUMENTS + index + 1);
    }
    for (index, inferred_width) in widths[..last].iter().enumerate() {
        let width = inferred_width.unwrap_or(Width::W64);
        let anchor = inferred_width.map(|_| ast::VarAnchor::Argument {
            position: (index + 1) as u8,
        });
        let ty = || super::lower::display_type(format!("uint{}_t", width.bits()));
        if let Some(id) = ast.signature.parameters.get(index) {
            let variable = &mut ast.variables[id.0 as usize];
            if variable.width.is_none() {
                // An unused ABI position still needs a formal parameter so
                // that later arguments keep their register or stack slot.
                variable.width = Some(width);
                variable.ty = Some(ty());
                variable.anchor = anchor;
            }
        } else {
            let id = ast::VarId(ast.variables.len() as u32);
            ast.variables.push(ast::Variable {
                name: format!("arg{}", index + 1),
                anchor,
                width: Some(width),
                ty: Some(ty()),
            });
            ast.signature.parameters.push(id);
        }
    }
    ast.metrics.variables = ast.variables.len() as u32;
    true
}

fn recover_types(
    ast: &mut ast::FunctionAst,
    emitter: &Emitter<'_>,
    frame: &frame::Analysis,
    imports: &BTreeMap<u64, ImportCall>,
    declared: Option<&crate::ir::types::solve::DeclaredSignature>,
    (include_ast, c_preview): (bool, bool),
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    use crate::ir::types::{facts_with_flow, solve};
    let layout = &emitter.layout;
    if frame.partial || layout.overlapping {
        return Ok(());
    }
    let types = if c_preview && imports.is_empty() && declared.is_none() {
        solve::Types::default()
    } else {
        let report = facts_with_flow(layout, &emitter.ssa, frame, cancel);
        solve::recover(&report, layout, &emitter.ssa, imports, declared, cancel)?
    };
    let narrow = ast
        .register_flow
        .as_ref()
        .map(|flow| solve::low32_locals(layout, flow, ast.variables.len(), cancel))
        .transpose()?;
    let mut changes = Vec::new();
    for (index, variable) in ast.variables.iter_mut().enumerate() {
        cancel.check()?;
        let Some(anchor) = variable.anchor else {
            continue;
        };
        let (width, ty) = match anchor {
            ast::VarAnchor::Argument { position } => {
                let Some(width) = variable.width else {
                    continue;
                };
                if variable.ty.as_ref().and_then(|ty| ty.display.as_deref())
                    != solve::ValueType::Unsigned.spelling(width)
                {
                    continue;
                }
                let typed = position.checked_sub(1).and_then(|position| {
                    let value = declared?.parameters.get(usize::from(position))?.as_ref()?;
                    (width == value.width).then_some(value.ty)
                });
                (
                    width,
                    typed.or_else(|| types.get(anchor.into(), width, !c_preview)),
                )
            }
            ast::VarAnchor::Register { .. }
                if variable.ty.is_none() && narrow.as_ref().is_some_and(|narrow| narrow[index]) =>
            {
                // The variable's architectural width stays 64. Only its
                // zero-extended C storage and presentation use 32 bits.
                (Width::W32, Some(solve::ValueType::Unsigned))
            }
            _ => continue,
        };
        if let Some(ty) = ty.and_then(|ty| ty.spelling(width))
            && variable.ty.as_ref().and_then(|ty| ty.display.as_deref()) != Some(ty)
        {
            let old = variable.ty.replace(super::lower::display_type(ty.into()));
            changes.push((index, old));
        }
    }
    let mut old_result = None;
    if let Some(width) = ast.signature.integer_result
        && declared
            .and_then(|declared| declared.result)
            .filter(|value| value.width == width)
            .map(|value| value.ty)
            .or_else(|| types.result(width, !c_preview))
            == Some(solve::ValueType::Signed)
        && let Some(spelling) = solve::ValueType::Signed.spelling(width)
    {
        old_result = Some(
            ast.signature
                .result
                .replace(super::lower::display_type(spelling.into())),
        );
    }
    if include_ast
        && (!changes.is_empty() || old_result.is_some())
        && !render::fits_json_budget(ast, cancel)?
    {
        for (index, old) in changes {
            ast.variables[index].ty = old;
        }
        if let Some(old) = old_result {
            ast.signature.result = old;
        }
    }
    Ok(())
}

fn attach_register_flow(
    ast: &mut ast::FunctionAst,
    layout: &Layout<'_>,
    ssa: &Ssa,
    frame: &frame::Analysis,
    tail_arguments: &BTreeMap<u64, RegSet>,
    cancel: Cancellation<'_>,
) -> Result<Option<&'static str>, Cancelled> {
    let Some(bindings) =
        super::vars::bindings::collect(layout, ssa, frame, ast, tail_arguments, cancel)?
    else {
        return Ok(Some(
            "Register variable recovery could not resolve the function flow.",
        ));
    };
    let previous_count = ast.variables.len();
    ast.variables.extend(bindings.variables);
    ast.register_flow = Some(bindings.flow);
    ast.metrics.variables = ast.variables.len() as u32;
    if !render::fits_json_budget(ast, cancel)? {
        ast.variables.truncate(previous_count);
        ast.register_flow = None;
        ast.metrics.variables = previous_count as u32;
        return Ok(Some(
            "Recovered register variables exceeded the AST report size limit.",
        ));
    }
    Ok(None)
}

fn emit_seh_regions(
    source: &mut MappedSource,
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let Some(table) = &function.seh else {
        return Ok(());
    };
    if table.scopes.is_empty() {
        return Ok(());
    }
    let image_base = function.instructions.iter().find_map(|instruction| {
        let origin = instruction.source;
        origin.va.checked_sub(u64::from(origin.rva?))
    });
    let va = |rva| image_base?.checked_add(u64::from(rva));
    source.push_line(
        "    /* C structured exception regions in scope-table order.",
        None,
    );
    for scope in &table.scopes {
        cancel.check()?;
        let begin = scope.begin_rva;
        let end = scope.end_rva;
        let record = scope.record_rva;
        source.push_line(
            &format!("     * __try [RVA {begin:#x}, {end:#x}) (scope record RVA {record:#x})"),
            va(begin),
        );
        match scope.action {
            Action::Except {
                filter_rva,
                landing_rva,
            } => {
                let filter = filter_rva.map_or_else(
                    || "EXCEPTION_EXECUTE_HANDLER".into(),
                    |rva| format!("filter at RVA {rva:#x}"),
                );
                source.push_line(
                    &format!("     * __except ({filter})"),
                    filter_rva.and_then(va),
                );
                source.push_line(
                    &format!("     *     landing at RVA {landing_rva:#x}"),
                    va(landing_rva),
                );
            }
            Action::Finally { funclet_rva } => source.push_line(
                &format!("     * __finally (cleanup at RVA {funclet_rva:#x})"),
                va(funclet_rva),
            ),
        }
    }
    source.push_line("     */", None);
    Ok(())
}

fn inspect_import_calls(
    layout: &Layout<'_>,
    ssa: &Ssa,
    frame: &frame::Analysis,
    inputs: &RenderInputs<'_>,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, ImportCall>, Cancelled> {
    let mut result = BTreeMap::new();
    let Some(imports) = inputs.imports.filter(|imports| !imports.slots.is_empty()) else {
        return Ok(result);
    };
    let registers = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];
    let can_prove_values = !frame.partial && !layout.overlapping;
    let stack = (can_prove_values
        && imports
            .slots
            .values()
            .filter_map(|import| import.prototype.as_ref())
            .any(|prototype| {
                prototype
                    .parameters
                    .iter()
                    .skip(registers.len())
                    .any(|parameter| parameter.enum_key.is_some())
            }))
    .then(|| Accesses::new(layout, ssa, inputs.stack_states, &frame.stack_slots, cancel))
    .transpose()?;
    for (index, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        let (slot_va, thunk, tail) =
            if let Some((slot_va, thunk)) = ordinary_import_slot(layout, index, imports) {
                (slot_va, thunk, false)
            } else if inputs.renderer != Renderer::Legacy
                && can_prove_values
                && inputs.stack_states.get(index).and_then(|state| state.rsp) == Some(0)
                && let Some(target) = import_targets::at_tail(layout, index)
            {
                (target.slot_va, None, true)
            } else {
                continue;
            };
        let Some(NamedImport {
            library,
            symbol,
            prototype: Some(prototype),
        }) = imports.slots.get(&slot_va)
        else {
            continue;
        };
        if tail
            && (layout.function.seh.is_some()
                || layout.function.cxx_eh.is_some()
                || render::c::imports::Signature::for_prototype(library, symbol, prototype)
                    .is_none())
        {
            continue;
        }
        let mut symbolic_arguments = Vec::new();
        if can_prove_values {
            for (position, parameter) in prototype.parameters.iter().enumerate() {
                cancel.check()?;
                let Some(enumeration) = parameter
                    .enum_key
                    .as_deref()
                    .and_then(|key| win32_api::associated_enum(0x8664, key))
                else {
                    continue;
                };
                let part = match enumeration.width {
                    8 => RegisterPart::Low8,
                    16 => RegisterPart::Low16,
                    32 => RegisterPart::Low32,
                    64 => RegisterPart::Full64,
                    _ => continue,
                };
                let value = if let Some(&parent) = registers.get(position) {
                    calls::proven_constant(layout, ssa, index, Register { parent, part })
                } else if let Some(stack) = &stack {
                    // The four register home slots precede eight-byte stack slots.
                    let Some(offset) = i64::try_from(position)
                        .ok()
                        .and_then(|slot| slot.checked_mul(8))
                    else {
                        continue;
                    };
                    let origin = if tail {
                        stack.tail_slot_value(index, offset + 8, part.width(), cancel)?
                    } else {
                        stack.outgoing_slice(index, offset, part.width(), cancel)?.1
                    };
                    match origin {
                        calls::ValueOrigin::Constant { bits, definition } => {
                            Some((bits, definition))
                        }
                        _ => None,
                    }
                } else {
                    continue;
                };
                let Some((bits, definition)) = value else {
                    continue;
                };
                let names = enumeration.names(bits);
                if !names.is_empty() {
                    symbolic_arguments.push(SymbolicArgument {
                        position: position + 1,
                        name: parameter.name.clone(),
                        bits: format!("{bits:#x}"),
                        names,
                        definition,
                    });
                }
            }
        }
        result.insert(
            instruction.source.va,
            ImportCall {
                source: instruction.source,
                slot_va,
                thunk,
                library: library.clone(),
                symbol: symbol.clone(),
                prototype: prototype.clone(),
                symbolic_arguments,
            },
        );
    }
    Ok(result)
}

fn scalar_type(width: ScalarWidth) -> &'static str {
    match width {
        ScalarWidth::W32 => "float",
        ScalarWidth::W64 => "double",
    }
}

fn xmm(register: Xmm) -> String {
    format!("xmm{}", register as usize)
}

fn vector_register_name(register: Xmm, width: VectorWidth) -> String {
    match width {
        VectorWidth::W128 => xmm(register),
        VectorWidth::W256 => format!("ymm{}", register as usize),
    }
}

fn scalar_operator_name(operator: ScalarOperator) -> &'static str {
    match operator {
        ScalarOperator::Add => "add",
        ScalarOperator::Subtract => "sub",
        ScalarOperator::Multiply => "mul",
        ScalarOperator::Divide => "div",
        ScalarOperator::Minimum => "min_sse",
        ScalarOperator::Maximum => "max_sse",
    }
}

fn fma_name(operator: FmaOperator) -> &'static str {
    match operator {
        FmaOperator::MultiplyAdd => "fmadd",
        FmaOperator::MultiplySubtract => "fmsub",
        FmaOperator::NegativeMultiplyAdd => "fnmadd",
        FmaOperator::NegativeMultiplySubtract => "fnmsub",
        FmaOperator::MultiplyAddSubtract => "fmaddsub",
        FmaOperator::MultiplySubtractAdd => "fmsubadd",
    }
}

fn evex_mask_policy(mask: Option<VectorMask>, destination: Xmm, bits: u32) -> String {
    match mask {
        Some(mask) if mask.zeroing => format!("zero_mask(k{})", mask.register as usize),
        Some(mask) => {
            let register = mask.register as usize;
            let destination = destination as usize;
            let previous = if bits == 512 {
                format!("zmm{destination}")
            } else {
                format!("low{bits}(zmm{destination})")
            };
            format!("merge_mask(k{register}, {previous})")
        }
        None => "all_lanes".into(),
    }
}

fn embedded_rounding_name(rounding: EmbeddedRounding) -> &'static str {
    match rounding {
        EmbeddedRounding::NearestEven => "nearest_even_sae",
        EmbeddedRounding::Down => "down_sae",
        EmbeddedRounding::Up => "up_sae",
        EmbeddedRounding::TowardZero => "toward_zero_sae",
    }
}

fn float_to_integer_rounding_name(rounding: FloatToIntegerRounding) -> &'static str {
    match rounding {
        FloatToIntegerRounding::Mxcsr => "mxcsr_rounding",
        FloatToIntegerRounding::Embedded { rounding } => embedded_rounding_name(rounding),
        FloatToIntegerRounding::Truncate {
            suppress_exceptions: false,
        } => "truncate",
        FloatToIntegerRounding::Truncate {
            suppress_exceptions: true,
        } => "truncate_sae",
    }
}

fn vector_result_assignment(destination: Xmm, bits: u32, value: &str) -> String {
    let register = destination as usize;
    if bits == 512 {
        format!("zmm{register} = {value};")
    } else {
        format!("zmm{register} = zero_extend{bits}({value});")
    }
}

fn scalar_result_assignment(
    destination: Xmm,
    merge: Option<Xmm>,
    bits: u32,
    value: &str,
) -> String {
    if let Some(merge) = merge {
        let value = format!("with_low{bits}({}, {value})", xmm(merge));
        vector_result_assignment(destination, 128, &value)
    } else {
        let destination = xmm(destination);
        format!("{destination} = with_low{bits}({destination}, {value});")
    }
}

fn signature(parameters: &[(String, String, Option<Width>)]) -> String {
    if parameters.is_empty() {
        return "void".into();
    }
    parameters
        .iter()
        .map(|(name, ty, _)| render::declaration(ty, name))
        .collect::<Vec<_>>()
        .join(", ")
}

fn parameters(frame: &frame::Analysis) -> Vec<(String, String, Option<Width>)> {
    let Some(last) = frame
        .arguments
        .last()
        .map(|argument| argument.position)
        .into_iter()
        .chain(
            (1..=4).filter(|position| frame::confirmed_scalar_argument(frame, *position).is_some()),
        )
        .max()
    else {
        return Vec::new();
    };
    (1..=last)
        .map(|position| {
            if frame
                .argument_layouts
                .iter()
                .any(|layout| layout.position == position)
            {
                return (
                    format!("arg{position}"),
                    format!("struct arg{position}_layout *"),
                    Some(Width::W64),
                );
            }
            let argument = frame
                .arguments
                .iter()
                .find(|argument| argument.position == position);
            let width = argument.and_then(|argument| {
                argument
                    .uses
                    .iter()
                    .map(|use_| {
                        if use_.part == RegisterPart::High8 {
                            Width::W16
                        } else {
                            use_.part.width()
                        }
                    })
                    .max_by_key(|width| width.bits())
            });
            let (ty, width) = if let Some(width) = width {
                (format!("uint{}_t", width.bits()), Some(width))
            } else if let Some(argument) = frame::confirmed_scalar_argument(frame, position) {
                (
                    scalar_type(argument.width).into(),
                    Some(argument.width.width()),
                )
            } else {
                ("unknown_t".into(), None)
            };
            (format!("arg{position}"), ty, width)
        })
        .collect()
}

fn emit_layouts(source: &mut MappedSource, frame: &frame::Analysis, has_receiver: bool) {
    for layout in &frame.argument_layouts {
        let Some(argument) = frame
            .arguments
            .iter()
            .find(|argument| argument.position == layout.position)
        else {
            continue;
        };
        let position = layout.position;
        source.push_line(
            &format!(
                "    /* Observed arg{position} fields, at least {:#x} bytes. */",
                layout.minimum_size
            ),
            None,
        );
        emit_regions(source, &format!("arg{position}_layout"), &layout.regions);
        let base = if position == 1 && has_receiver {
            "this"
        } else {
            gpr(argument.register)
        };
        source.push_line(&format!("    struct arg{position}_layout *arg{position}_view = (struct arg{position}_layout *){base};"), None);
    }
    for layout in &frame.pointer_layouts {
        let Some(last) = layout.path.last() else {
            continue;
        };
        let path = layout
            .path
            .iter()
            .map(|step| format!("+{:#x} at {:#x}", step.offset, step.source.va))
            .collect::<Vec<_>>()
            .join(", then ");
        source.push_line(
            &format!(
                "    /* Pointer loaded from arg{} via {path}. At least {:#x} observed bytes. */",
                layout.position, layout.minimum_size
            ),
            None,
        );
        emit_regions(
            source,
            &format!("ptr_{:x}_layout", last.source.va),
            &layout.regions,
        );
    }
    for layout in &frame.stack_layouts {
        source.push_line(
            &format!(
                "    /* Stack local formed at {:#x}. Entry RSP - {:#x}. */",
                layout.base.va,
                layout.entry_offset.unsigned_abs()
            ),
            None,
        );
        emit_regions(
            source,
            &format!("local_{:x}_layout", layout.base.va),
            &layout.regions,
        );
    }
}

fn emit_regions(source: &mut MappedSource, name: &str, regions: &[frame::LayoutRegion]) {
    source.push_line(&format!("    struct {name} {{"), None);
    for region in regions {
        let offset = region.offset;
        let text = match region.evidence {
            frame::RegionEvidence::Field { width, .. } => {
                format!("uint{}_t field_{offset:02x};", width.bits())
            }
            frame::RegionEvidence::Unobserved => {
                format!("uint8_t unknown_{offset:02x}[{}];", region.size)
            }
            frame::RegionEvidence::Overlap { .. } => {
                format!("uint8_t overlap_{offset:02x}[{}];", region.size)
            }
        };
        source.push_line(&format!("        {text} /* +{offset:#x} */"), None);
    }
    source.push_line("    };", None);
}

struct TypedMemoryOperand {
    address: Address,
    width: Width,
    kind: MemoryType,
}

enum MemoryType {
    Field {
        position: u8,
        offset: u32,
    },
    BasedField {
        prefix: &'static str,
        anchor_va: u64,
        offset: u32,
    },
    Element,
}

fn typed_memory_operands(frame: &frame::Analysis) -> BTreeMap<u64, Vec<TypedMemoryOperand>> {
    let mut operands = BTreeMap::<_, Vec<_>>::new();
    for layout in &frame.argument_layouts {
        add_field_operands(&mut operands, &layout.regions, |offset| MemoryType::Field {
            position: layout.position,
            offset,
        });
    }
    for layout in &frame.pointer_layouts {
        if let Some(load) = layout.path.last() {
            add_field_operands(&mut operands, &layout.regions, |offset| {
                MemoryType::BasedField {
                    prefix: "ptr",
                    anchor_va: load.source.va,
                    offset,
                }
            });
        }
    }
    for layout in &frame.stack_layouts {
        add_field_operands(&mut operands, &layout.regions, |offset| {
            MemoryType::BasedField {
                prefix: "local",
                anchor_va: layout.base.va,
                offset,
            }
        });
    }
    for element in &frame.indexed_arguments {
        let Some(width) = element.element_width else {
            continue;
        };
        for access in &element.accesses {
            operands
                .entry(access.access.source.va)
                .or_default()
                .push(TypedMemoryOperand {
                    address: access.access.address,
                    width,
                    kind: MemoryType::Element,
                });
        }
    }
    operands
}

fn add_field_operands(
    operands: &mut BTreeMap<u64, Vec<TypedMemoryOperand>>,
    regions: &[frame::LayoutRegion],
    kind: impl Fn(u32) -> MemoryType,
) {
    for region in regions {
        let frame::RegionEvidence::Field { width, accesses } = &region.evidence else {
            continue;
        };
        for access in accesses {
            operands
                .entry(access.source.va)
                .or_default()
                .push(TypedMemoryOperand {
                    address: access.address,
                    width: *width,
                    kind: kind(region.offset),
                });
        }
    }
}

struct Emitter<'a> {
    layout: Layout<'a>,
    explicit: Vec<usize>,
    ssa: Ssa,
    original: &'a [disasm::Instruction],
    stack: BTreeMap<(u64, u32), i64>,
    typed_memory: BTreeMap<u64, Vec<TypedMemoryOperand>>,
    receiver: Option<receiver::Receiver>,
    call_sites: BTreeMap<u64, &'a calls::CallSite>,
    duplicated_scalar_arguments: &'a [calls::DuplicatedScalarArgument],
    import_calls: &'a BTreeMap<u64, ImportCall>,
    named_imports: Option<&'a ImportSlots>,
    image: Option<render::c::image::Image<'a>>,
    tail_width: Option<Width>,
    tail_arguments: BTreeMap<u64, RegSet>,
    local_tail_transfers: Option<&'a BTreeMap<u64, u64>>,
    procedure_jumps: Option<&'a BTreeMap<u64, u64>>,
    import_tail_transfers: Option<&'a BTreeMap<u64, u64>>,
    stack_tail_dispatch: Option<&'a crate::switches::stack::tail::Proof>,
    callback_tail: Option<&'a crate::analysis::CallbackTail>,
    switch_captures: BTreeMap<u64, &'a crate::switches::JumpTable>,
    mba: MbaPresentation<'a>,
    scalar_result: Option<ScalarWidth>,
}

impl<'a> Emitter<'a> {
    fn new(
        layout: Layout<'a>,
        ssa: Ssa,
        original: &'a [disasm::Instruction],
        import_calls: &'a BTreeMap<u64, ImportCall>,
    ) -> Self {
        Self {
            layout,
            ssa,
            original,
            import_calls,
            explicit: Vec::new(),
            stack: BTreeMap::new(),
            typed_memory: BTreeMap::new(),
            receiver: None,
            call_sites: BTreeMap::new(),
            duplicated_scalar_arguments: &[],
            named_imports: None,
            image: None,
            tail_width: None,
            tail_arguments: BTreeMap::new(),
            local_tail_transfers: None,
            procedure_jumps: None,
            import_tail_transfers: None,
            stack_tail_dispatch: None,
            callback_tail: None,
            switch_captures: BTreeMap::new(),
            mba: MbaPresentation::default(),
            scalar_result: None,
        }
    }
}

fn native_effect(instruction: &crate::ir::Instruction) -> Option<ast::NativeIntrinsic> {
    use crate::ir::evaluate::{supports_integer_effect, supports_vector_effect};
    use ast::NativeIntrinsic;

    let source = instruction.source;
    let native = match instruction.operation {
        ref operation if supports_integer_effect(operation) => NativeIntrinsic::IntegerEffect {
            source,
            operation: Box::new(operation.clone()),
        },
        ref operation if supports_vector_effect(operation) => NativeIntrinsic::VectorEffect {
            source,
            operation: Box::new(operation.clone()),
        },
        Operation::Call { target, return_va } => NativeIntrinsic::Call {
            source,
            target,
            return_va,
        },
        _ => return None,
    };
    Some(native)
}

#[derive(Default)]
struct MbaPresentation<'a> {
    changes: BTreeMap<u64, &'a MbaChange>,
    captures: BTreeMap<u64, Vec<(&'a MbaChange, usize, Register)>>,
}

impl<'a> MbaPresentation<'a> {
    fn new(report: Option<&'a MbaReport>) -> Self {
        let mut view = Self::default();
        for change in report.into_iter().flat_map(|report| &report.changes) {
            view.changes.insert(change.source.va, change);
            for (index, operand) in change.operands.iter().enumerate() {
                if let MbaOperand::Register { at, register } = *operand
                    && at.va != change.source.va
                {
                    view.captures
                        .entry(at.va)
                        .or_default()
                        .push((change, index, register));
                }
            }
        }
        view
    }

    fn capture_name(change: &MbaChange, index: usize) -> String {
        format!("mba_{:x}_{index}", change.source.va)
    }
}

impl Emitter<'_> {
    fn lower_body(
        &self,
        lower: &mut Lowerer<'_>,
        return_width: Option<Width>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        use ast::{Case, NativeIntrinsic, Origin, Role, StmtKind, UnresolvedKind};

        let function = self.layout.function;
        let mut scratch = MappedSource::default();
        let mut compound_comparisons = std::collections::BTreeSet::new();
        for (index, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            scratch.clear();
            let va = instruction.source.va;
            let origin = Some(Origin {
                va,
                role: Role::Controls,
            });
            if let Some(table) = function.jump_table(va) {
                self.emit_mba_captures(&mut scratch, 0, va);
                lower.effects(&scratch, va, None, None);
                let selector_text = table.selector_va().map_or_else(
                    || register_name(table.selector).into(),
                    |_| format!("index_{va:x}"),
                );
                let native = match instruction.operation {
                    Operation::Jump {
                        target: Target::Indirect { location },
                    } => Some(NativeIntrinsic::JumpTable {
                        table: Box::new(table.clone()),
                        destination: location,
                    }),
                    _ => None,
                };
                let selector =
                    lower.intrinsic("win64_switch_selector", &selector_text, origin, native);
                let mut cases = Vec::with_capacity(table.cases.len());
                for case in &table.cases {
                    cancel.check()?;
                    cases.push(Case {
                        first: u64::from(case.index),
                        last: None,
                        body: lower.edge(case.target_va, origin),
                    });
                }
                let default = lower.unresolved(
                    UnresolvedKind::IndirectTransfer,
                    va,
                    Some("unresolved_switch_index();".into()),
                    origin,
                );
                lower.push(
                    StmtKind::Switch {
                        selector,
                        cases,
                        default: Some(default),
                        guard: None,
                    },
                    va,
                    Role::Dispatch,
                );
                lower.finish_row(va);
                continue;
            }
            if let Some(dispatch) = self
                .stack_tail_dispatch
                .filter(|dispatch| dispatch.source.va == va)
            {
                self.emit_mba_captures(&mut scratch, 0, va);
                lower.effects(&scratch, va, None, None);
                let selector = lower.intrinsic(
                    "win64_stack_tail_target",
                    register_name(dispatch.register),
                    origin,
                    Some(NativeIntrinsic::StackTailTarget {
                        source: dispatch.source,
                        load_va: dispatch.load_va,
                        register: dispatch.register,
                        targets: dispatch.targets.clone(),
                    }),
                );
                let mut targets = dispatch.targets.clone();
                targets.sort_unstable();
                targets.dedup();
                let cases = targets
                    .into_iter()
                    .map(|target_va| Case {
                        first: target_va,
                        last: None,
                        body: lower.stmt(StmtKind::TailTransfer { target_va }, origin),
                    })
                    .collect();
                lower.push(
                    StmtKind::Switch {
                        selector,
                        cases,
                        default: None,
                        guard: None,
                    },
                    va,
                    Role::Dispatch,
                );
                lower.finish_row(va);
                continue;
            }
            if matches!(
                instruction.operation,
                Operation::Jump { .. }
                    | Operation::Branch { .. }
                    | Operation::Return { .. }
                    | Operation::Unknown { .. },
            ) {
                self.emit_mba_captures(&mut scratch, 0, va);
                let capture = self.emit_switch_capture(&mut scratch, 0, va);
                lower.effects(
                    &scratch,
                    va,
                    None,
                    self.switch_capture_semantics(va, capture),
                );
            }
            match &instruction.operation {
                Operation::Jump {
                    target: Target::Direct { va: target_va },
                } if self.tail_arguments.contains_key(&va) => {
                    let width = self.tail_width.expect("a local tail has an integer result");
                    let value = lower.intrinsic(
                        "win64_local_tail_call",
                        &format!("tail_call({target_va:#x})"),
                        origin,
                        Some(NativeIntrinsic::LocalTailCall {
                            source: instruction.source,
                            target_va: *target_va,
                            width,
                        }),
                    );
                    lower.native_return(Some(value), va, 0);
                }
                Operation::Jump {
                    target: Target::Direct { va: target_va },
                } if self
                    .local_tail_transfers
                    .is_some_and(|sites| sites.get(&va) == Some(target_va)) =>
                {
                    lower.push(
                        StmtKind::TailTransfer {
                            target_va: *target_va,
                        },
                        va,
                        Role::Controls,
                    );
                }
                Operation::Jump {
                    target: Target::Indirect { location },
                } if self.tail_arguments.contains_key(&va) => {
                    let import = &self.import_calls[&va];
                    let register = match *location {
                        Location::Register { register } => Some(register),
                        Location::Memory { .. } => None,
                    };
                    let statement_end = if self.tail_width.is_some() { "" } else { ";" };
                    let value = lower.intrinsic(
                        "win64_import_tail_call",
                        &format!(
                            "tail_import({:#x}){statement_end} /* {}!{} */",
                            import.slot_va, import.library, import.symbol
                        ),
                        origin,
                        Some(NativeIntrinsic::ImportTailCall {
                            source: instruction.source,
                            slot_va: import.slot_va,
                            width: self.tail_width,
                            register,
                        }),
                    );
                    if self.tail_width.is_some() {
                        lower.native_return(Some(value), va, 0);
                    } else {
                        lower.push(StmtKind::Eval(value), va, Role::Controls);
                        lower.native_return(None, va, 0);
                    }
                }
                Operation::Jump {
                    target: Target::Indirect { .. },
                } if let Some(slot) =
                    self.import_tail_transfers.and_then(|sites| sites.get(&va))
                    && let Some(import) = self
                        .named_imports
                        .and_then(|imports| imports.slots.get(slot)) =>
                {
                    lower.push(
                        StmtKind::ImportTailTransfer {
                            slot_va: *slot,
                            library: import.library.clone(),
                            symbol: import.symbol.clone(),
                        },
                        va,
                        Role::Controls,
                    );
                }
                Operation::Jump {
                    target:
                        Target::Indirect {
                            location: Location::Register { register },
                        },
                } if let Some(proof) = self.callback_tail
                    && proof.source == instruction.source
                    && proof.register == *register =>
                {
                    lower.push(
                        StmtKind::CallbackTailTransfer {
                            register: *register,
                            incoming: proof.incoming,
                        },
                        va,
                        Role::Controls,
                    );
                }
                Operation::Jump {
                    target: Target::Direct { va: target_va },
                } if self
                    .procedure_jumps
                    .is_some_and(|sites| sites.get(&va) == Some(target_va)) =>
                {
                    lower.push(
                        StmtKind::ProcedureJump {
                            target_va: *target_va,
                        },
                        va,
                        Role::Controls,
                    );
                }
                Operation::Jump { target } => {
                    let id = match target {
                        Target::Direct { va } => lower.edge(*va, origin),
                        Target::Indirect { location } => match function.indirect_target(va) {
                            Some(proof) => {
                                lower.push(
                                    StmtKind::Comment(format!(
                                        "indirect via {}",
                                        self.location(index, *location)
                                    )),
                                    va,
                                    Role::Evidence,
                                );
                                lower.edge(proof.target_va, origin)
                            }
                            None => lower.unresolved(
                                UnresolvedKind::IndirectTransfer,
                                va,
                                Some(format!(
                                    "unresolved_jump({});",
                                    self.location(index, *location)
                                )),
                                origin,
                            ),
                        },
                    };
                    lower.append(id);
                }
                Operation::Branch {
                    condition,
                    target_va,
                    fallthrough_va,
                } => {
                    if let Some(chain) = self.short_circuit(index) {
                        for comparison in chain.comparisons().map(|at| self.layout.va(at)) {
                            if compound_comparisons.insert(comparison) {
                                lower.diagnostic(
                                    "lower.short_circuit_evidence",
                                    ast::Severity::Info,
                                    Some(comparison),
                                    "This comparison may be shown as a standalone effect or inside a short-circuit condition.",
                                );
                            }
                        }
                    }
                    let predicate = self.branch_predicate(index, *condition);
                    let cond = lower.intrinsic(
                        "win64_condition",
                        &self.condition_text(index, *condition, predicate.as_ref()),
                        origin,
                        Some(NativeIntrinsic::Branch {
                            condition: *condition,
                            target_va: *target_va,
                            fallthrough_va: *fallthrough_va,
                            predicate: predicate.map(Box::new),
                        }),
                    );
                    let then = lower.edge(*target_va, origin);
                    lower.push(
                        StmtKind::If {
                            cond,
                            then,
                            otherwise: None,
                        },
                        va,
                        Role::Controls,
                    );
                }
                Operation::Return { stack_adjust } => {
                    let value = self.return_value(return_width).map(|value| {
                        lower.intrinsic(
                            "win64_return_value",
                            value,
                            origin,
                            return_width
                                .map(|width| NativeIntrinsic::ReturnValue { width })
                                .or_else(|| {
                                    self.scalar_result
                                        .map(|width| NativeIntrinsic::ScalarReturnValue { width })
                                }),
                        )
                    });
                    lower.native_return(value, va, *stack_adjust);
                    if *stack_adjust != 0 {
                        lower.push(
                            StmtKind::Comment(format!("ret pops {stack_adjust} extra bytes")),
                            va,
                            Role::Evidence,
                        );
                    }
                }
                Operation::Unknown {
                    mnemonic,
                    direct_target,
                } => {
                    let asm = self.asm_text(va, mnemonic, *direct_target);
                    lower.push(
                        StmtKind::Asm {
                            va,
                            evidence: Some(asm),
                        },
                        va,
                        Role::Evidence,
                    );
                    if !self.is_trap(va) {
                        let id = lower.unresolved(
                            UnresolvedKind::UnsupportedEffect,
                            va,
                            Some("unresolved_continuation();".into()),
                            origin,
                        );
                        lower.append(id);
                    }
                }
                _ => {
                    let main = self.emit_effects(&mut scratch, index, 0, return_width);
                    let effect = main.and_then(|(line, _)| {
                        native_effect(instruction).map(|semantics| (line, semantics))
                    });
                    let capture =
                        self.switch_capture_semantics(va, main.and_then(|(_, capture)| capture));
                    lower.effects(&scratch, va, effect, capture);
                }
            }
            if let Some(next) = continuation(instruction)
                && self.layout.index(next) != Some(index + 1)
            {
                let id = lower.edge(
                    next,
                    Some(Origin {
                        va,
                        role: Role::Scaffolding,
                    }),
                );
                lower.append(id);
            }
            lower.finish_row(va);
        }
        Ok(())
    }

    fn operation(&self, index: usize) -> &Operation {
        &self.layout.function.instructions[index].operation
    }

    fn value(&self, index: usize, value: Value) -> String {
        match value {
            Value::Immediate { width, bits } => format!("{:#x}", bits & width.mask()),
            Value::Read {
                location: Location::Register { register },
            } => self.constant(index, register).map_or_else(
                || register_name(register).into(),
                |bits| format!("{bits:#x}"),
            ),
            Value::Read { location } => self.location(index, location),
        }
    }

    fn constant(&self, index: usize, register: Register) -> Option<u64> {
        let Definition::Write(definition) = self.ssa.register(index, register.parent)? else {
            return None;
        };
        constant_written(self.operation(definition), register)
    }

    fn direct_call(&self, source_va: u64, target: u64) -> String {
        let mut text = format!("call(fn_{target:x});");
        let Some(site) = self.call_sites.get(&source_va) else {
            return text;
        };
        let mut evidence = Vec::new();
        if !site.arguments.is_empty() {
            let arguments = site
                .arguments
                .iter()
                .map(|arg| {
                    let register = register_name(arg.register);
                    let value = match arg.value {
                        calls::ValueOrigin::Constant { bits, .. } => {
                            format!("{register}={bits:#x}")
                        }
                        calls::ValueOrigin::ForwardedRegister { input, .. } => {
                            format!("{register} from {}", register_name(input))
                        }
                        _ => register.into(),
                    };
                    format!("arg{} {value}", arg.position)
                })
                .collect::<Vec<_>>()
                .join(", ");
            evidence.push(format!("callee reads {arguments}"));
        }
        if !site.scalar_arguments.is_empty() {
            let arguments = site
                .scalar_arguments
                .iter()
                .map(|argument| {
                    let register = xmm(argument.register);
                    let origin = match argument.value {
                        calls::ScalarValueOrigin::Forwarded => " forwarded".into(),
                        calls::ScalarValueOrigin::ForwardedRegister { input, .. } => {
                            format!(" from {}", xmm(input))
                        }
                        calls::ScalarValueOrigin::CallResult { definition } => {
                            format!(" from call at {:#x}", definition.va)
                        }
                        calls::ScalarValueOrigin::Merged => " from merged paths".into(),
                        calls::ScalarValueOrigin::Unknown => " with unknown origin".into(),
                        calls::ScalarValueOrigin::Computed { .. } => String::new(),
                    };
                    format!(
                        "arg{} {} {register}{origin}",
                        argument.position,
                        scalar_type(argument.width)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            evidence.push(format!("callee reads scalar {arguments}"));
        }
        if !site.stack_arguments.is_empty() {
            let arguments = site
                .stack_arguments
                .iter()
                .map(|arg| {
                    let mut operand =
                        format!("arg{} [rsp+{:#x}]", arg.position, arg.caller_rsp_offset);
                    if let calls::ValueOrigin::Constant { bits, .. } = arg.value {
                        operand.push_str(&format!("={bits:#x}"));
                    }
                    operand
                })
                .collect::<Vec<_>>()
                .join(", ");
            evidence.push(format!("callee reads stack {arguments}"));
        }
        if let Some(result) = &site.observed_result {
            evidence.push(format!(
                "observed {}-bit accumulator result",
                result.width.bits()
            ));
        }
        if let Some(width) = site.observed_scalar_result {
            evidence.push(format!("observed {}-bit XMM0 result", width.width().bits()));
        }
        if !evidence.is_empty() {
            text.push_str(&format!(" /* {} */", evidence.join(". ")));
        }
        text
    }

    fn location(&self, index: usize, location: Location) -> String {
        match location {
            Location::Register { register } => register_name(register).into(),
            Location::Memory { address, width } => {
                if let Some(operand) =
                    self.typed_memory
                        .get(&self.layout.va(index))
                        .and_then(|operands| {
                            operands.iter().find(|operand| {
                                operand.address == address && operand.width == width
                            })
                        })
                {
                    return match operand.kind {
                        MemoryType::Field { position, offset } => {
                            if position == 1
                                && let Some(name) = self
                                    .receiver
                                    .as_ref()
                                    .and_then(|receiver| receiver.field(offset, width))
                            {
                                return format!("this->{name}");
                            }
                            format!("arg{position}_view->field_{offset:02x}")
                        }
                        MemoryType::BasedField {
                            prefix,
                            anchor_va,
                            offset,
                        } => {
                            let base = address_text(Address {
                                displacement: address.displacement.wrapping_sub(u64::from(offset)),
                                ..address
                            });
                            format!(
                                "((struct {prefix}_{anchor_va:x}_layout *)({base}))->field_{offset:02x}"
                            )
                        }
                        MemoryType::Element => indexed_operand(address, width),
                    };
                }
                // A tail-call frame probe can record a return-address read
                // at this instruction's origin. An absolute operand still
                // denotes its own address.
                let offset = self
                    .stack
                    .get(&(self.layout.va(index), width.bits()))
                    .filter(|_| address.base.is_some() || address.index.is_some());
                match offset {
                    Some(offset) => format!(
                        "stack{}({}{:#x})",
                        width.bits(),
                        if *offset < 0 { "-" } else { "+" },
                        offset.unsigned_abs()
                    ),
                    None => format!("mem{}({})", width.bits(), address_text(address)),
                }
            }
        }
    }

    fn scalar_source(&self, index: usize, source: ScalarLocation, width: ScalarWidth) -> String {
        self.scalar_bits_source(index, source, width.width())
    }

    fn scalar_bits_source(&self, index: usize, source: ScalarLocation, width: Width) -> String {
        match source {
            ScalarLocation::Xmm { register } => format!("low{}({})", width.bits(), xmm(register)),
            ScalarLocation::Memory { address } => {
                self.location(index, Location::Memory { address, width })
            }
        }
    }

    fn packed_address(&self, index: usize, address: Address, bytes: u8) -> String {
        let bits = u32::from(bytes) * 8;
        match self.stack.get(&(self.layout.va(index), bits)) {
            Some(offset) => format!(
                "stack_addr({}{:#x})",
                if *offset < 0 { "-" } else { "+" },
                offset.unsigned_abs()
            ),
            None => address_text(address),
        }
    }

    fn packed_source(
        &self,
        index: usize,
        source: PackedLocation,
        bytes: u8,
        aligned: bool,
    ) -> String {
        match source {
            PackedLocation::Register { register } => match bytes {
                2 | 4 | 8 => format!("low{}({})", u32::from(bytes) * 8, xmm(register)),
                32 => vector_register_name(register, VectorWidth::W256),
                64 => format!("zmm{}", register as usize),
                _ => xmm(register),
            },
            PackedLocation::Memory { address } => {
                let address = self.packed_address(index, address, bytes);
                let bits = u32::from(bytes) * 8;
                let alignment = if aligned { "aligned" } else { "unaligned" };
                format!("load{bits}_{alignment}({address})")
            }
        }
    }

    fn evex_source(
        &self,
        index: usize,
        source: PackedLocation,
        width: Width,
        lanes: u8,
        mask: Option<VectorMask>,
        broadcast: bool,
    ) -> String {
        let bits = width.bits();
        let element_bytes = (bits / 8) as u8;
        let bytes = element_bytes.saturating_mul(lanes);
        match source {
            PackedLocation::Memory { address } if broadcast || mask.is_some() => {
                let address = self.packed_address(
                    index,
                    address,
                    if broadcast { element_bytes } else { bytes },
                );
                let load = if broadcast { "broadcast" } else { "lanes" };
                if let Some(mask) = mask {
                    let register = mask.register as usize;
                    format!("masked_load_{load}{bits}x{lanes}({address}, k{register})")
                } else {
                    format!("load_{load}{bits}x{lanes}({address})")
                }
            }
            _ if lanes == 1 => self.scalar_bits_source(index, source.scalar(), width),
            _ => self.packed_source(index, source, bytes, false),
        }
    }

    fn condition(&self, index: usize, condition: Condition) -> String {
        // Keep the legacy listing's comparison-only, straight-line display.
        let predicate = self.branch_predicate(index, condition).filter(|predicate| {
            predicate.operation != ast::PredicateOperation::Result
                && self
                    .layout
                    .index(predicate.source.va)
                    .is_some_and(|definition| {
                        self.layout.has_incoming(index, &[index - 1])
                            && (definition + 1 == index
                                || (self.layout.straight(definition + 1, index)
                                    && self.layout.has_incoming(definition + 1, &[definition])))
                    })
        });
        self.condition_text(index, condition, predicate.as_ref())
    }

    fn condition_text(
        &self,
        index: usize,
        condition: Condition,
        predicate: Option<&ast::BranchPredicate>,
    ) -> String {
        if let Some(predicate) = predicate {
            return self.predicate_text(index, predicate);
        }
        use Condition::*;
        if let Some(Definition::Write(definition)) = self.ssa.flags(index)
            && matches!(self.operation(definition), Operation::ScalarCompare { .. })
        {
            // Use the latched flags. Evaluating the operands again could reread memory or fault.
            let relation = match condition {
                Below => Some("fp_less_or_unordered"),
                AboveOrEqual => Some("fp_greater_or_equal"),
                Equal => Some("fp_equal_or_unordered"),
                NotEqual => Some("fp_ordered_not_equal"),
                BelowOrEqual => Some("fp_less_equal_or_unordered"),
                Above => Some("fp_greater"),
                Parity => Some("fp_unordered"),
                NoParity => Some("fp_ordered"),
                _ => None,
            };
            if let Some(relation) = relation {
                return format!("{relation}(flags)");
            }
        }
        match condition {
            Overflow => "flags.OF",
            NoOverflow => "!flags.OF",
            Below => "flags.CF",
            AboveOrEqual => "!flags.CF",
            Equal => "flags.ZF",
            NotEqual => "!flags.ZF",
            BelowOrEqual => "flags.CF || flags.ZF",
            Above => "!flags.CF && !flags.ZF",
            Sign => "flags.SF",
            NoSign => "!flags.SF",
            Parity => "flags.PF",
            NoParity => "!flags.PF",
            Less => "flags.SF != flags.OF",
            GreaterOrEqual => "flags.SF == flags.OF",
            LessOrEqual => "flags.ZF || flags.SF != flags.OF",
            Greater => "!flags.ZF && flags.SF == flags.OF",
        }
        .into()
    }

    fn branch_predicate(
        &self,
        branch: usize,
        condition: Condition,
    ) -> Option<ast::BranchPredicate> {
        let Definition::Write(definition) = self.ssa.flags(branch)? else {
            return None;
        };
        if definition >= branch {
            return None;
        }
        let instruction = &self.layout.function.instructions[definition];
        if branch == definition + 1
            && let Some(register) = shift_zero_branch_register(&self.layout, definition)
            && self.ssa.register(branch, register.parent) == Some(Definition::Write(definition))
        {
            return zero_result_predicate(instruction.source, register, condition, false);
        }
        if let Some((predicate, register)) = result_predicate(instruction, condition) {
            return (self.ssa.register(branch, register.parent)
                == Some(Definition::Write(definition)))
            .then_some(predicate);
        }
        if let Operation::BitTest { base, bit } = instruction.operation {
            use ast::CompareOperator::{Equal, NotEqual};
            let comparison = match condition {
                Condition::Below => NotEqual,
                Condition::AboveOrEqual => Equal,
                _ => return None,
            };
            // Adjacent reads also avoid changes to a coalesced C variable.
            if branch != definition + 1 || !self.layout.has_incoming(branch, &[definition]) {
                return None;
            }
            return Some(ast::BranchPredicate {
                source: instruction.source,
                left: Value::Read {
                    location: Location::Register { register: base },
                },
                right: bit,
                operation: ast::PredicateOperation::SelectedBit,
                comparison,
                signed: false,
            });
        }
        // An exact flag write reaches across single-predecessor edges. The
        // compared register definitions must reach both instructions too.
        let predicate = comparison_predicate(instruction, condition)?;
        for operand in [predicate.left, predicate.right] {
            match operand {
                Value::Read {
                    location: Location::Register { register },
                } if self.ssa.register(definition, register.parent)
                    == self.ssa.register(branch, register.parent) => {}
                Value::Immediate { .. } => {}
                _ => return None,
            }
        }
        Some(predicate)
    }

    fn predicate_text(&self, index: usize, predicate: &ast::BranchPredicate) -> String {
        use ast::CompareOperator::*;
        let mut left = self.value(index, predicate.left);
        let right = self.value(index, predicate.right);
        let bits = predicate.left.width().bits();
        let operator = match predicate.comparison {
            Equal => "==",
            NotEqual => "!=",
            Less => "<",
            LessOrEqual => "<=",
            Greater => ">",
            GreaterOrEqual => ">=",
        };
        if predicate.operation == ast::PredicateOperation::SelectedBit {
            return format!("bit{bits}({left}, {right}) {operator} 0");
        }
        if matches!(
            predicate.operation,
            ast::PredicateOperation::BitTest | ast::PredicateOperation::Result
        ) {
            if predicate.operation == ast::PredicateOperation::BitTest
                && predicate.left != predicate.right
            {
                left = format!("({left} & {right})");
            }
            if predicate.signed {
                left = format!("i{bits}({left})");
            }
            return format!("{left} {operator} 0");
        }
        if matches!(predicate.comparison, Equal | NotEqual) {
            format!("{left} {operator} {right}")
        } else {
            let prefix = if predicate.signed { 'i' } else { 'u' };
            format!("{prefix}{bits}({left}) {operator} {prefix}{bits}({right})")
        }
    }
}

fn gpr(register: Gpr) -> &'static str {
    register_name(Register {
        parent: register,
        part: RegisterPart::Full64,
    })
}

pub(super) fn register_name(register: Register) -> &'static str {
    const FULL: [&str; 16] = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    const LOW32: [&str; 16] = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "r8d", "r9d", "r10d", "r11d",
        "r12d", "r13d", "r14d", "r15d",
    ];
    const LOW16: [&str; 16] = [
        "ax", "cx", "dx", "bx", "sp", "bp", "si", "di", "r8w", "r9w", "r10w", "r11w", "r12w",
        "r13w", "r14w", "r15w",
    ];
    const LOW8: [&str; 16] = [
        "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil", "r8b", "r9b", "r10b", "r11b", "r12b",
        "r13b", "r14b", "r15b",
    ];
    let index = register.parent as usize;
    match register.part {
        RegisterPart::Full64 => FULL[index],
        RegisterPart::Low32 => LOW32[index],
        RegisterPart::Low16 => LOW16[index],
        RegisterPart::Low8 => LOW8[index],
        RegisterPart::High8 => ["ah", "ch", "dh", "bh"]
            .get(index)
            .copied()
            .unwrap_or("unknown_reg"),
    }
}

/// Relate the result of a native comparison to a condition code.
/// The caller must prove that these operands reach the use or capture them.
pub(super) fn comparison_predicate(
    instruction: &Instruction,
    condition: Condition,
) -> Option<ast::BranchPredicate> {
    use ast::{CompareOperator, PredicateOperation};
    if let Operation::BitScanForward { source, .. } | Operation::BitScanReverse { source, .. } =
        instruction.operation
    {
        return Some(ast::BranchPredicate {
            source: instruction.source,
            left: Value::Read { location: source },
            right: Value::Immediate {
                width: source.width(),
                bits: 0,
            },
            operation: PredicateOperation::Compare,
            comparison: match condition {
                Condition::Equal => CompareOperator::Equal,
                Condition::NotEqual => CompareOperator::NotEqual,
                _ => return None,
            },
            signed: false,
        });
    }
    let Operation::Compare {
        left,
        right,
        operator,
        flags,
    } = instruction.operation
    else {
        return None;
    };
    if left.width() != right.width() {
        return None;
    }
    use Condition::*;
    let (operation, comparison, signed) = match (operator, flags) {
        (Alu::And, FlagEffects::Logical) => {
            // TEST clears CF and OF. The remaining conditions compare the
            // bitwise result with zero at the width of the original operands.
            let (test, signed) = zero_comparison(condition, true)?;
            (PredicateOperation::BitTest, test, signed)
        }
        (Alu::Subtract, FlagEffects::Arithmetic) => {
            let (test, signed) = match condition {
                Equal => (CompareOperator::Equal, false),
                NotEqual => (CompareOperator::NotEqual, false),
                Below => (CompareOperator::Less, false),
                AboveOrEqual => (CompareOperator::GreaterOrEqual, false),
                BelowOrEqual => (CompareOperator::LessOrEqual, false),
                Above => (CompareOperator::Greater, false),
                Less => (CompareOperator::Less, true),
                GreaterOrEqual => (CompareOperator::GreaterOrEqual, true),
                LessOrEqual => (CompareOperator::LessOrEqual, true),
                Greater => (CompareOperator::Greater, true),
                _ => return None,
            };
            (PredicateOperation::Compare, test, signed)
        }
        _ => return None,
    };
    Some(ast::BranchPredicate {
        source: instruction.source,
        left,
        right,
        operation,
        comparison,
        signed,
    })
}

fn result_predicate(
    instruction: &Instruction,
    condition: Condition,
) -> Option<(ast::BranchPredicate, Register)> {
    let Operation::Update {
        destination: Location::Register { register },
        operator,
        flags,
        ..
    } = instruction.operation
    else {
        return None;
    };
    if register.part == RegisterPart::High8 || register.parent == Gpr::Rsp {
        return None;
    }
    let logical = match (operator, flags) {
        (Alu::Add | Alu::Subtract, FlagEffects::Arithmetic | FlagEffects::PreserveCarry) => false,
        (Alu::And | Alu::Or | Alu::Xor, FlagEffects::Logical) => true,
        _ => return None,
    };
    Some((
        zero_result_predicate(instruction.source, register, condition, logical)?,
        register,
    ))
}

/// A supported immediate shift defines ZF from the written result. Require a single,
/// immediately following consumer so C variable coalescing cannot change it.
pub(in crate::decompile) fn shift_zero_branch_register(
    layout: &Layout<'_>,
    at: usize,
) -> Option<Register> {
    let shift = layout.function.instructions.get(at)?;
    let register = match shift.operation {
        Operation::Shift {
            destination: Location::Register { register },
            operator: Shift::RightArithmetic,
            count: ShiftCount::Immediate(1),
        } if matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64) => register,
        Operation::DoubleShift {
            destination: destination @ Location::Register { register },
            source,
            count: count @ ShiftCount::Immediate(distance),
            ..
        } if count.valid_double_shift(destination, source)
            && (1..=register.part.width().bits()).contains(&u32::from(distance)) =>
        {
            register
        }
        _ => return None,
    };
    if register.parent == Gpr::Rsp {
        return None;
    }
    let branch = layout.function.instructions.get(at + 1)?;
    (Some(branch.source.va) == shift.source.next_va()
        && layout.has_incoming(at + 1, &[at])
        && matches!(
            branch.operation,
            Operation::Branch {
                condition: Condition::Equal | Condition::NotEqual,
                ..
            }
        ))
    .then_some(register)
}

fn zero_result_predicate(
    source: Source,
    register: Register,
    condition: Condition,
    logical: bool,
) -> Option<ast::BranchPredicate> {
    let (comparison, signed) = zero_comparison(condition, logical)?;
    Some(ast::BranchPredicate {
        source,
        left: Value::Read {
            location: Location::Register { register },
        },
        right: Value::Immediate {
            width: register.part.width(),
            bits: 0,
        },
        operation: ast::PredicateOperation::Result,
        comparison,
        signed,
    })
}

fn zero_comparison(condition: Condition, logical: bool) -> Option<(ast::CompareOperator, bool)> {
    use Condition::*;
    use ast::CompareOperator as Op;
    Some(match condition {
        Equal => (Op::Equal, false),
        NotEqual => (Op::NotEqual, false),
        Sign => (Op::Less, true),
        NoSign => (Op::GreaterOrEqual, true),
        BelowOrEqual if logical => (Op::Equal, false),
        Above if logical => (Op::NotEqual, false),
        Less if logical => (Op::Less, true),
        GreaterOrEqual if logical => (Op::GreaterOrEqual, true),
        LessOrEqual if logical => (Op::LessOrEqual, true),
        Greater if logical => (Op::Greater, true),
        _ => return None,
    })
}

fn address_text(address: Address) -> String {
    let base = address.base.map(gpr);
    let index = address
        .index
        .map(|register| format!("{}*{}", gpr(register), address.scale));
    let mut address_text = match (base, index) {
        (None, None) => return format!("{:#x}", address.displacement),
        (Some(base), Some(index)) => format!("{base} + {index}"),
        (Some(base), None) => base.into(),
        (None, Some(index)) => index,
    };
    let displacement = if address.width == AddressWidth::W32 {
        i64::from(address.displacement as i32)
    } else {
        address.displacement as i64
    };
    if displacement != 0 {
        address_text.push_str(&format!(
            " {} {:#x}",
            if displacement < 0 { "-" } else { "+" },
            displacement.unsigned_abs()
        ));
    }
    if address.width == AddressWidth::W32 {
        format!("u32({address_text})")
    } else {
        address_text
    }
}

fn indexed_operand(mut address: Address, width: Width) -> String {
    let bits = width.bits();
    let index = address.index.take();
    let base = address_text(address);
    if let Some(index) = index {
        format!("((uint{bits}_t *)({base}))[{}]", gpr(index))
    } else {
        format!("*(uint{bits}_t *)({base})")
    }
}

enum Shape {
    If {
        end: usize,
    },
    IfElse {
        otherwise: usize,
        end: usize,
    },
    DoWhile {
        latch: usize,
    },
    GuardedDoWhile {
        latch: usize,
    },
    LoopWithStep {
        condition: usize,
        branch: usize,
        latch: usize,
    },
    While {
        branch: usize,
        latch: usize,
    },
}

impl Shape {
    fn end(&self) -> usize {
        match *self {
            Self::If { end } | Self::IfElse { end, .. } => end,
            Self::DoWhile { latch }
            | Self::GuardedDoWhile { latch }
            | Self::LoopWithStep { latch, .. }
            | Self::While { latch, .. } => latch + 1,
        }
    }
}

#[derive(Clone, Copy)]
struct LoopEdges {
    exit: u64,
    resume: Option<u64>,
}

enum LoopControl {
    Break,
    Continue,
}

impl Emitter<'_> {
    fn body(
        &self,
        output: &mut MappedSource,
        return_width: Option<Width>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let mut index = 0;
        while index < self.layout.function.instructions.len() {
            cancel.check()?;
            if self.layout.needs_label(index) {
                output.push_line(&format!("L_{:x}:", self.layout.va(index)), None);
            }
            let boundary = self.explicit.partition_point(|&at| at < index);
            let limit = self
                .explicit
                .get(boundary)
                .copied()
                .unwrap_or(self.layout.function.instructions.len());
            if index == limit {
                self.emit_operation(output, index, 1, return_width);
                index += 1;
            } else if let Some(loop_plan) = self
                .switch_loop(index, cancel)?
                .filter(|plan| plan.end() <= limit)
            {
                index = self.emit_switch_loop(output, index, &loop_plan, cancel)?;
            } else if let Some(switch) = self.terminal_switch(index, limit, 0, cancel)? {
                self.emit_terminal_switch(output, &switch, 1, return_width, cancel)?;
                index = switch.end;
            } else if let Some(chain) = self
                .short_circuit(index)
                .filter(|chain| chain.end() <= limit)
            {
                index = self.emit_short_circuit(output, &chain, return_width, cancel)?;
            } else if let Some(shape) = self.shape(index).filter(|shape| shape.end() <= limit) {
                index = self.emit_shape(output, index, shape, cancel)?;
            } else {
                self.emit_operation(output, index, 1, return_width);
                index += 1;
            }
        }
        Ok(())
    }

    fn shape(&self, index: usize) -> Option<Shape> {
        if self.layout.overlapping {
            return None;
        }
        if let Operation::Branch {
            target_va,
            fallthrough_va,
            ..
        } = *self.operation(index)
            && let Some(target) = self.layout.index(target_va)
            && target > index + 1
            && self.layout.index(fallthrough_va) == Some(index + 1)
        {
            let first = index + 1;
            let last = target - 1;
            if self.layout.has_incoming(first, &[index, last]) && self.is_do_while(first, last) {
                return Some(Shape::GuardedDoWhile { latch: last });
            }
            if self.layout.has_incoming(first, &[index]) {
                if let Operation::Jump {
                    target: Target::Direct { va },
                } = *self.operation(last)
                    && let Some(join) = self.layout.index(va)
                    && join > target
                    && self.layout.straight(first, last)
                    && self.layout.has_incoming(last, &[last - 1])
                    && self.layout.has_incoming(target, &[index])
                    && self.layout.straight(target, join)
                {
                    return Some(Shape::IfElse {
                        otherwise: target,
                        end: join,
                    });
                }
                if self.layout.straight(first, target) {
                    return Some(Shape::If { end: target });
                }
            }
        }
        if let Operation::Jump {
            target: Target::Direct { va },
        } = *self.operation(index)
            && let Some(condition) = self.layout.index(va)
            && condition > index + 1
            && self.layout.straight(index + 1, condition)
            && self.layout.has_incoming(condition, &[index, condition - 1])
        {
            let branch = self.layout.straight_end(condition);
            if let Some(instruction) = self.layout.function.instructions.get(branch)
                && let Operation::Branch {
                    target_va,
                    fallthrough_va,
                    ..
                } = instruction.operation
                && let Some(exit) = self.layout.index(target_va)
                && exit > branch + 2
                && self.layout.index(fallthrough_va) == Some(branch + 1)
            {
                let latch = exit - 1;
                let step = index + 1;
                if matches!(*self.operation(latch), Operation::Jump { target: Target::Direct { va } } if va == self.layout.va(step))
                    && self.layout.has_incoming(step, &[latch])
                    && (branch == condition || self.layout.has_incoming(branch, &[branch - 1]))
                    && self.layout.has_incoming(branch + 1, &[branch])
                    && self.loop_body_is_sequential(branch + 1..latch, self.loop_edges(latch, None))
                    && self.layout.has_incoming(latch, &[latch - 1])
                {
                    return Some(Shape::LoopWithStep {
                        condition,
                        branch,
                        latch,
                    });
                }
            }
        }
        if let Some(shape) = self.while_at(index) {
            return Some(shape);
        }
        self.layout.predecessors[index]
            .iter()
            .copied()
            .find(|&last| self.is_do_while(index, last))
            .map(|latch| Shape::DoWhile { latch })
    }

    fn while_at(&self, head: usize) -> Option<Shape> {
        let (branch, latch) = self.pretest_loop_bounds(head)?;
        (self.loop_body_is_sequential(branch + 1..latch, self.loop_edges(latch, Some(head)))
            && self.layout.has_incoming(latch, &[latch - 1]))
        .then_some(Shape::While { branch, latch })
    }

    fn pretest_loop_bounds(&self, head: usize) -> Option<(usize, usize)> {
        let branch = self.layout.straight_end(head);
        let test = self.layout.function.instructions.get(branch)?;
        let Operation::Branch {
            target_va,
            fallthrough_va,
            ..
        } = test.operation
        else {
            return None;
        };
        let exit = self.layout.index(target_va)?;
        if exit <= branch + 2 || self.layout.index(fallthrough_va) != Some(branch + 1) {
            return None;
        }
        let latch = exit - 1;
        (matches!(self.operation(latch), Operation::Jump { target: Target::Direct { va } } if *va == self.layout.va(head))
            && (branch == head || self.layout.has_incoming(branch, &[branch - 1]))
            && self.layout.has_incoming(branch + 1, &[branch])).then_some((branch, latch))
    }

    fn is_do_while(&self, head: usize, latch: usize) -> bool {
        latch > head
            && matches!(*self.operation(latch), Operation::Branch { target_va, fallthrough_va, .. }
            if target_va == self.layout.va(head) && self.layout.index(fallthrough_va) == Some(latch + 1))
            && self.loop_body_is_sequential(head..latch, self.loop_edges(latch, Some(latch)))
            // A branch to the latch runs the do-while condition. At a
            // pre-tested loop, a continue instead returns to the header.
            && self.layout.va(latch) != self.layout.function.entry_va
            && self.layout.predecessors[latch].contains(&(latch - 1))
            && self.layout.predecessors[latch].iter().all(|&from| (head..latch).contains(&from))
    }

    fn loop_edges(&self, latch: usize, resume: Option<usize>) -> LoopEdges {
        LoopEdges {
            exit: self.layout.va(latch + 1),
            resume: resume.map(|index| self.layout.va(index)),
        }
    }

    fn loop_body_is_sequential(&self, body: std::ops::Range<usize>, edges: LoopEdges) -> bool {
        let start = body.start;
        body.into_iter().all(|index| {
            (index == start || self.layout.has_incoming(index, &[index - 1]))
                && (self.layout.falls_through(index) || self.loop_control(index, edges).is_some())
        })
    }

    fn loop_control(&self, index: usize, edges: LoopEdges) -> Option<LoopControl> {
        let Operation::Branch {
            target_va,
            fallthrough_va,
            ..
        } = *self.operation(index)
        else {
            return None;
        };
        if self.layout.index(fallthrough_va) != Some(index + 1)
            || self.layout.function.seh.is_some()
            || self.layout.function.cxx_eh.is_some()
            || self.has_annotation(index)
        {
            return None;
        }
        if target_va == edges.exit {
            Some(LoopControl::Break)
        } else if Some(target_va) == edges.resume {
            Some(LoopControl::Continue)
        } else {
            None
        }
    }

    fn emit_shape(
        &self,
        output: &mut MappedSource,
        index: usize,
        shape: Shape,
        cancel: Cancellation<'_>,
    ) -> Result<usize, Cancelled> {
        let single = |out: &mut MappedSource, at: usize, text: &str, indent| {
            line(out, indent, text, Some(self.layout.va(at)));
        };
        let inverted = |at| format!("if ({}) {{", self.branch_condition(at, true));
        let loop_end = |at| format!("}} while ({});", self.branch_condition(at, false));
        let result = match shape {
            Shape::If { end } => {
                single(output, index, &inverted(index), 1);
                self.emit_range(output, index + 1..end, 2, cancel)?;
                line(output, 1, "}", None);
                end
            }
            Shape::IfElse { otherwise, end } => {
                single(output, index, &inverted(index), 1);
                self.emit_range(output, index + 1..otherwise - 1, 2, cancel)?;
                single(output, otherwise - 1, "/* join after else */", 2);
                line(output, 1, "} else {", None);
                self.emit_range(output, otherwise..end, 2, cancel)?;
                line(output, 1, "}", None);
                end
            }
            Shape::DoWhile { latch } => {
                line(output, 1, "do {", None);
                self.emit_loop_body(
                    output,
                    index..latch,
                    self.loop_edges(latch, Some(latch)),
                    2,
                    cancel,
                )?;
                single(output, latch, &loop_end(latch), 1);
                latch + 1
            }
            Shape::GuardedDoWhile { latch } => {
                single(output, index, &inverted(index), 1);
                line(output, 2, "do {", None);
                self.emit_loop_body(
                    output,
                    index + 1..latch,
                    self.loop_edges(latch, Some(latch)),
                    3,
                    cancel,
                )?;
                single(output, latch, &loop_end(latch), 2);
                line(output, 1, "}", None);
                latch + 1
            }
            Shape::LoopWithStep {
                condition,
                branch,
                latch,
            } => {
                single(output, index, "while (true) {", 1);
                self.emit_range(output, condition..branch, 2, cancel)?;
                single(
                    output,
                    branch,
                    &format!("if ({}) break;", self.branch_condition(branch, false)),
                    2,
                );
                self.emit_loop_body(
                    output,
                    branch + 1..latch,
                    self.loop_edges(latch, None),
                    2,
                    cancel,
                )?;
                single(output, latch, "/* loop step */", 2);
                self.emit_range(output, index + 1..condition, 2, cancel)?;
                line(output, 1, "}", None);
                latch + 1
            }
            Shape::While { branch, latch } => {
                self.emit_while_head(output, index, branch, cancel)?;
                self.emit_loop_body(
                    output,
                    branch + 1..latch,
                    self.loop_edges(latch, Some(index)),
                    2,
                    cancel,
                )?;
                self.emit_while_end(output, latch);
                latch + 1
            }
        };
        Ok(result)
    }

    fn emit_while_head(
        &self,
        output: &mut MappedSource,
        head: usize,
        branch: usize,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        line(output, 1, "while (true) {", None);
        self.emit_range(output, head..branch, 2, cancel)?;
        line(
            output,
            2,
            &format!("if ({}) break;", self.branch_condition(branch, false)),
            Some(self.layout.va(branch)),
        );
        Ok(())
    }

    fn emit_while_end(&self, output: &mut MappedSource, latch: usize) {
        line(output, 2, "/* loop back */", Some(self.layout.va(latch)));
        line(output, 1, "}", None);
    }

    fn has_annotation(&self, at: usize) -> bool {
        let va = self.layout.va(at);
        self.switch_captures.contains_key(&va)
            || self.mba.changes.contains_key(&va)
            || self.mba.captures.contains_key(&va)
    }

    fn emit_range(
        &self,
        output: &mut MappedSource,
        range: std::ops::Range<usize>,
        indent: usize,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        for index in range {
            cancel.check()?;
            self.emit_operation(output, index, indent, None);
        }
        Ok(())
    }

    fn flag_assignment(&self, index: usize, operator: Alu, left: Value, right: Value) -> String {
        let name = if operator == Alu::Subtract {
            "cmp"
        } else {
            "test"
        };
        format!(
            "flags = {name}{}({}, {})",
            left.width().bits(),
            self.value(index, left),
            self.value(index, right)
        )
    }

    fn emit_loop_body(
        &self,
        output: &mut MappedSource,
        range: std::ops::Range<usize>,
        edges: LoopEdges,
        indent: usize,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        for index in range {
            cancel.check()?;
            if let Some(control) = self.loop_control(index, edges) {
                let keyword = match control {
                    LoopControl::Break => "break",
                    LoopControl::Continue => "continue",
                };
                line(
                    output,
                    indent,
                    &format!("if ({}) {keyword};", self.branch_condition(index, false)),
                    Some(self.layout.va(index)),
                );
            } else {
                self.emit_operation(output, index, indent, None);
            }
        }
        Ok(())
    }

    fn branch_condition(&self, index: usize, invert: bool) -> String {
        let Operation::Branch { condition, .. } = *self.operation(index) else {
            unreachable!("shape has a branch")
        };
        self.condition(
            index,
            if invert {
                opposite(condition)
            } else {
                condition
            },
        )
    }

    fn target(&self, output: &mut MappedSource, address: u64) -> String {
        if self.layout.index(address).is_some() {
            output.control_flow.gotos += 1;
            format!("goto L_{address:x};")
        } else {
            output.control_flow.unresolved_transfers += 1;
            format!("unresolved_target({address:#x});")
        }
    }

    fn update_expression(
        &self,
        index: usize,
        destination: Location,
        operator: Alu,
        source: Value,
        flags: FlagEffects,
    ) -> String {
        let lhs = self.value(
            index,
            Value::Read {
                location: destination,
            },
        );
        let rhs = self.value(index, source);
        let name = alu_name(operator);
        let suffix = if flags == FlagEffects::PreserveCarry {
            "_keep_cf"
        } else {
            ""
        };
        format!(
            "{name}{}{suffix}({lhs}, {rhs}, &flags)",
            destination.width().bits()
        )
    }

    fn emit_mba(&self, output: &mut MappedSource, index: usize, indent: usize, change: &MbaChange) {
        let va = self.layout.va(index);
        if let Operation::Update {
            destination,
            operator,
            source,
            flags,
        } = *self.operation(index)
        {
            let flags_update = self.update_expression(index, destination, operator, source, flags);
            line(
                output,
                indent,
                &format!("(void){flags_update}; /* original flags */"),
                Some(va),
            );
        }
        let operand = |position| match change.operands[position] {
            MbaOperand::Immediate { bits } => format!("{bits:#x}u"),
            MbaOperand::Register { at, register } if at.va == va => register_name(register).into(),
            MbaOperand::Register { .. } => MbaPresentation::capture_name(change, position),
        };
        let left = operand(0);
        let expression = match change.rule.operator() {
            MbaOperator::Negate => format!("0u - {left}"),
            operator => {
                let symbol = match operator {
                    MbaOperator::Add => "+",
                    MbaOperator::Subtract => "-",
                    MbaOperator::Or => "|",
                    MbaOperator::Xor => "^",
                    MbaOperator::And => "&",
                    MbaOperator::Negate => unreachable!(),
                };
                format!("{left} {symbol} {}", operand(1))
            }
        };
        line(
            output,
            indent,
            &format!(
                "{} = (uint{}_t)({expression});",
                register_name(change.destination),
                change.width.bits()
            ),
            Some(va),
        );
    }

    fn emit_operation(
        &self,
        output: &mut MappedSource,
        index: usize,
        indent: usize,
        return_width: Option<Width>,
    ) {
        if self
            .emit_effects(output, index, indent, return_width)
            .is_some()
            && let Some(next) = continuation(&self.layout.function.instructions[index])
            && self.layout.index(next) != Some(index + 1)
        {
            let target = self.target(output, next);
            line(output, indent, &target, None);
        }
    }

    fn emit_mba_captures(&self, output: &mut MappedSource, indent: usize, va: u64) {
        if let Some(captures) = self.mba.captures.get(&va) {
            for &(change, operand, register) in captures {
                line(
                    output,
                    indent,
                    &format!(
                        "const uint{}_t {} = {};",
                        change.width.bits(),
                        MbaPresentation::capture_name(change, operand),
                        register_name(register)
                    ),
                    Some(va),
                );
            }
        }
    }

    fn emit_switch_capture(
        &self,
        output: &mut MappedSource,
        indent: usize,
        va: u64,
    ) -> Option<usize> {
        self.switch_captures.get(&va).map(|table| {
            line(
                output,
                indent,
                &format!(
                    "uint{}_t index_{:x} = {};",
                    table.selector.part.width().bits(),
                    table.dispatch_va,
                    register_name(table.selector)
                ),
                None,
            );
            output.line
        })
    }

    fn switch_capture_semantics(
        &self,
        va: u64,
        line: Option<usize>,
    ) -> Option<(usize, ast::NativeIntrinsic)> {
        let table = self.switch_captures.get(&va)?;
        Some((
            line?,
            ast::NativeIntrinsic::CaptureSwitch {
                dispatch_va: table.dispatch_va,
                register: table.selector,
            },
        ))
    }

    fn return_value(&self, return_width: Option<Width>) -> Option<&'static str> {
        match (return_width, self.scalar_result) {
            (Some(Width::W8), _) => Some("al"),
            (Some(Width::W16), _) => Some("ax"),
            (Some(Width::W32), _) => Some("eax"),
            (Some(Width::W64), _) => Some("rax"),
            (_, Some(ScalarWidth::W32)) => Some("f32_from_bits(low32(xmm0))"),
            (_, Some(ScalarWidth::W64)) => Some("f64_from_bits(low64(xmm0))"),
            _ => None,
        }
    }

    fn is_trap(&self, va: u64) -> bool {
        self.layout
            .function
            .call_effect(va)
            .is_some_and(|effect| effect.kind == CallEffectKind::Terminator)
    }

    fn asm_text(&self, va: u64, mnemonic: &str, direct_target: Option<u64>) -> String {
        let original = self
            .original
            .binary_search_by_key(&va, |record| record.address)
            .ok()
            .map(|index| &self.original[index]);
        let assembly = original.map_or_else(
            || mnemonic.to_owned(),
            |original| format!("{} {}", original.mnemonic, original.op_str),
        );
        let target = direct_target.map_or_else(String::new, |address| {
            format!("; observed target {address:#x}")
        });
        let effect = if self.is_trap(va) {
            "trap terminates this path"
        } else {
            "effects and continuation unresolved"
        };
        format!("__asm({assembly:?}); /* {effect}{target} */")
    }

    /// Emit the instruction's lines and return its primary line. Recovered
    /// effects that already account for control flow return no primary line.
    fn emit_effects(
        &self,
        output: &mut MappedSource,
        index: usize,
        indent: usize,
        return_width: Option<Width>,
    ) -> Option<(usize, Option<usize>)> {
        let instruction = &self.layout.function.instructions[index];
        let va = instruction.source.va;
        self.emit_mba_captures(output, indent, va);
        if let Some(change) = self.mba.changes.get(&va) {
            self.emit_mba(output, index, indent, change);
            return None;
        }
        if let Some(table) = self.layout.function.jump_table(va) {
            self.emit_switch_header(output, indent, va);
            for case in &table.cases {
                let target = self.target(output, case.target_va);
                line(
                    output,
                    indent + 1,
                    &format!("case {}: {target}", case.index),
                    None,
                );
            }
            self.emit_switch_end(output, indent);
            return None;
        }
        let capture = self.emit_switch_capture(output, indent, va);
        let loc = |location| self.location(index, location);
        let read = |value| self.value(index, value);
        let mut text = match instruction.operation {
            Operation::Nop => "/* nop */".into(),
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                let src = read(source);
                let src = match extend {
                    Extend::None => src,
                    Extend::Zero => format!("u{}({src})", source.width().bits()),
                    Extend::Sign => format!("i{}({src})", source.width().bits()),
                };
                format!("{} = {src};", loc(destination))
            }
            Operation::ScalarMove {
                destination,
                source,
                width,
            } => {
                let width = width.width();
                let bits = width.bits();
                match (destination, source) {
                    (
                        ScalarLocation::Xmm {
                            register: destination,
                        },
                        ScalarLocation::Xmm { register: source },
                    ) => format!(
                        "{destination} = with_low{bits}({destination}, low{bits}({source}));",
                        destination = xmm(destination),
                        source = xmm(source),
                    ),
                    (ScalarLocation::Xmm { register }, ScalarLocation::Memory { address }) => {
                        let source = loc(Location::Memory { address, width });
                        format!("{} = zero_extend128({source});", xmm(register))
                    }
                    (ScalarLocation::Memory { address }, ScalarLocation::Xmm { register }) => {
                        let destination = loc(Location::Memory { address, width });
                        format!("{destination} = low{bits}({});", xmm(register))
                    }
                    _ => "/* invalid scalar move */".into(),
                }
            }
            Operation::BitsToXmm {
                destination,
                source,
                zero_above_xmm,
            } => {
                let value = loc(source);
                if zero_above_xmm {
                    vector_result_assignment(destination, source.width().bits(), &value)
                } else {
                    format!("{} = zero_extend128({value});", xmm(destination))
                }
            }
            Operation::XmmToBits {
                destination,
                source,
            } => {
                format!(
                    "{} = low{}({});",
                    loc(destination),
                    destination.width().bits(),
                    xmm(source)
                )
            }
            Operation::CopyLow64BitsXmm {
                destination,
                source,
                zero_above_xmm,
            } => {
                let value = format!("low64({})", xmm(source));
                if zero_above_xmm {
                    vector_result_assignment(destination, 64, &value)
                } else {
                    format!("{} = zero_extend128({value});", xmm(destination))
                }
            }
            Operation::MergeAvxScalar {
                destination,
                merge,
                source,
                width,
            } => {
                let bits = width.width().bits();
                let value = format!("low{bits}({})", xmm(source));
                scalar_result_assignment(destination, Some(merge), bits, &value)
            }
            Operation::LoadAvxScalar {
                destination,
                address,
                width,
            } => {
                let source = loc(Location::Memory {
                    address,
                    width: width.width(),
                });
                vector_result_assignment(destination, width.width().bits(), &source)
            }
            Operation::ScalarArithmetic {
                destination,
                source,
                width,
                operator,
            }
            | Operation::AvxScalarArithmetic {
                destination,
                source,
                width,
                operator,
                ..
            } => {
                let merge = match instruction.operation {
                    Operation::AvxScalarArithmetic { left, .. } => Some(left),
                    _ => None,
                };
                let left = xmm(merge.unwrap_or(destination));
                let source = self.scalar_source(index, source, width);
                let bits = width.width().bits();
                let op = scalar_operator_name(operator);
                let result = format!("f{bits}_{op}(low{bits}({left}), {source}, &mxcsr)");
                scalar_result_assignment(destination, merge, bits, &result)
            }
            Operation::ScalarSqrt {
                destination,
                source,
                width,
            }
            | Operation::AvxScalarSqrt {
                destination,
                source,
                width,
                ..
            } => {
                let merge = match instruction.operation {
                    Operation::AvxScalarSqrt { merge, .. } => Some(merge),
                    _ => None,
                };
                let source = self.scalar_source(index, source, width);
                let bits = width.width().bits();
                let result = format!("f{bits}_sqrt({source}, &mxcsr)");
                scalar_result_assignment(destination, merge, bits, &result)
            }
            Operation::ScalarCompare {
                left,
                right,
                width,
                mode,
            } => {
                let right = self.scalar_source(index, right, width);
                let bits = width.width().bits();
                let mode = match mode {
                    ScalarCompareMode::Quiet => "quiet",
                    ScalarCompareMode::Signaling => "signaling",
                };
                format!(
                    "flags = f{bits}_compare_{mode}(low{bits}({}), {right}, &mxcsr);",
                    xmm(left)
                )
            }
            Operation::AvxPackedArithmetic {
                destination,
                source,
                width,
                element_width,
                ..
            }
            | Operation::AvxPackedSqrt {
                destination,
                source,
                width,
                element_width,
            } => {
                let source = self.packed_source(index, source, width.bytes(), false);
                let bits = element_width.width().bits();
                let lanes = u32::from(width.bytes()) * 8 / bits;
                let result = if let Operation::AvxPackedArithmetic { left, operator, .. } =
                    instruction.operation
                {
                    let left = vector_register_name(left, width);
                    let op = scalar_operator_name(operator);
                    format!("packed_f{bits}x{lanes}_{op}({left}, {source}, &mxcsr)")
                } else {
                    format!("packed_f{bits}x{lanes}_sqrt({source}, &mxcsr)")
                };
                vector_result_assignment(destination, u32::from(width.bytes()) * 8, &result)
            }
            Operation::FusedMultiplyAdd {
                destination,
                second,
                third,
                order,
                operator,
                element_width,
                vector_width,
            } => {
                let operation = fma_name(operator);
                let bits = element_width.width().bits();
                if let Some(width) = vector_width {
                    let lanes = u32::from(width.bytes()) * 8 / bits;
                    let inputs = [
                        vector_register_name(destination, width),
                        vector_register_name(second, width),
                        self.packed_source(index, third, width.bytes(), false),
                    ];
                    let [left, right, addend] = order.operands().map(|operand| &inputs[operand]);
                    let result = format!(
                        "packed_f{bits}x{lanes}_{operation}({left}, {right}, {addend}, &mxcsr)"
                    );
                    vector_result_assignment(destination, u32::from(width.bytes()) * 8, &result)
                } else {
                    let inputs = [
                        format!("low{bits}({})", xmm(destination)),
                        format!("low{bits}({})", xmm(second)),
                        self.scalar_source(index, third.scalar(), element_width),
                    ];
                    let [left, right, addend] = order.operands().map(|operand| &inputs[operand]);
                    let result = format!("f{bits}_{operation}({left}, {right}, {addend}, &mxcsr)");
                    scalar_result_assignment(destination, Some(destination), bits, &result)
                }
            }
            Operation::EvexFusedMultiplyAdd {
                destination,
                second,
                third,
                order,
                operator,
                element_width,
                lanes,
                mask,
                broadcast,
                rounding,
            } => {
                let operation = fma_name(operator);
                let width = element_width.width();
                let bits = width.bits();
                let result_bits = bits * u32::from(lanes);
                let bytes = element_width.bytes().saturating_mul(lanes);
                let inputs = [
                    self.packed_source(
                        index,
                        PackedLocation::Register {
                            register: destination,
                        },
                        bytes,
                        false,
                    ),
                    self.packed_source(
                        index,
                        PackedLocation::Register { register: second },
                        bytes,
                        false,
                    ),
                    self.evex_source(index, third, width, lanes, mask, broadcast),
                ];
                let [left, right, addend] = order.operands().map(|operand| &inputs[operand]);
                let policy = evex_mask_policy(mask, destination, result_bits);
                let rounding = rounding.map_or("mxcsr_rounding", embedded_rounding_name);
                if lanes == 1 {
                    let result = format!(
                        "f{bits}_{operation}({left}, {right}, {addend}, {rounding}, {policy}, &mxcsr)"
                    );
                    scalar_result_assignment(destination, Some(destination), bits, &result)
                } else {
                    let result = format!(
                        "packed_f{bits}x{lanes}_{operation}({left}, {right}, {addend}, {rounding}, {policy}, &mxcsr)"
                    );
                    vector_result_assignment(destination, result_bits, &result)
                }
            }
            Operation::FloatMaskCompare {
                destination,
                lhs,
                rhs,
                predicate,
                element_width,
                vector_width,
                vex,
            } => {
                let bits = element_width.width().bits();
                let predicate = predicate.name();
                if let Some(width) = vector_width {
                    let lanes = u32::from(width.bytes()) * 8 / bits;
                    let lhs = vector_register_name(lhs, width);
                    let rhs = self.packed_source(index, rhs, width.bytes(), !vex);
                    let result =
                        format!("packed_f{bits}x{lanes}_mask_{predicate}({lhs}, {rhs}, &mxcsr)");
                    if vex {
                        vector_result_assignment(destination, u32::from(width.bytes()) * 8, &result)
                    } else {
                        format!("{} = {result};", xmm(destination))
                    }
                } else {
                    let left = format!("low{bits}({})", xmm(lhs));
                    let right = self.scalar_source(index, rhs.scalar(), element_width);
                    let result = format!("f{bits}_mask_{predicate}({left}, {right}, &mxcsr)");
                    scalar_result_assignment(destination, vex.then_some(lhs), bits, &result)
                }
            }
            Operation::PackedConvert {
                destination,
                source,
                conversion,
                lanes,
                vex,
            } => {
                if let Some((input_bytes, output_bytes)) = conversion.byte_widths(lanes, vex) {
                    let operation = match conversion {
                        PackedConversion::DqToPs => "cvtdq2ps",
                        PackedConversion::DqToPd => "cvtdq2pd",
                        PackedConversion::PsToPd => "cvtps2pd",
                        PackedConversion::PdToPs => "cvtpd2ps",
                        PackedConversion::PsToDq => "cvtps2dq",
                        PackedConversion::TruncatePsToDq => "cvttps2dq",
                        PackedConversion::PdToDq => "cvtpd2dq",
                        PackedConversion::TruncatePdToDq => "cvttpd2dq",
                    };
                    let source =
                        self.packed_source(index, source, input_bytes, !vex && input_bytes == 16);
                    let result = format!("{operation}({source}, {lanes}, &mxcsr)");
                    if vex {
                        vector_result_assignment(destination, u32::from(output_bytes) * 8, &result)
                    } else {
                        let low = if output_bytes == 8 {
                            format!("zero_extend64({result})")
                        } else {
                            result
                        };
                        format!("{} = {low};", xmm(destination))
                    }
                } else {
                    "unknown_packed_conversion();".into()
                }
            }
            Operation::EvexPackedUnsigned {
                destination,
                source,
                lanes,
                mask,
                broadcast,
                ..
            }
            | Operation::PackedHalfInteger {
                destination,
                source,
                lanes,
                mask,
                broadcast,
                ..
            } => {
                let (input, output, input_kind, output_kind, rounding) = match instruction.operation
                {
                    Operation::EvexPackedUnsigned {
                        conversion:
                            PackedUnsignedConversion::ToFloat {
                                input,
                                output,
                                rounding,
                            },
                        ..
                    } => (
                        input.width(),
                        output.width(),
                        'u',
                        'f',
                        rounding.map_or("mxcsr_rounding", embedded_rounding_name),
                    ),
                    Operation::EvexPackedUnsigned {
                        conversion:
                            PackedUnsignedConversion::ToUnsigned {
                                input,
                                output,
                                rounding,
                            },
                        ..
                    } => (
                        input.width(),
                        output.width(),
                        'f',
                        'u',
                        float_to_integer_rounding_name(rounding),
                    ),
                    Operation::PackedHalfInteger {
                        conversion:
                            PackedHalfConversion::ToHalf {
                                integer_width,
                                signed,
                                rounding,
                            },
                        ..
                    } => (
                        integer_width,
                        Width::W16,
                        if signed { 'i' } else { 'u' },
                        'f',
                        rounding.map_or("mxcsr_rounding", embedded_rounding_name),
                    ),
                    Operation::PackedHalfInteger {
                        conversion:
                            PackedHalfConversion::ToInteger {
                                integer_width,
                                signed,
                                rounding,
                            },
                        ..
                    } => (
                        Width::W16,
                        integer_width,
                        'f',
                        if signed { 'i' } else { 'u' },
                        float_to_integer_rounding_name(rounding),
                    ),
                    _ => unreachable!(),
                };
                let input_bits = input.bits();
                let output_bits = output.bits();
                let result_bits = output_bits * u32::from(lanes);
                let source = self.evex_source(index, source, input, lanes, mask, broadcast);
                let policy = evex_mask_policy(mask, destination, result_bits);
                let result = format!(
                    "packed_{output_kind}{output_bits}x{lanes}_from_{input_kind}{input_bits}({source}, {rounding}, {policy}, &mxcsr)"
                );
                vector_result_assignment(destination, result_bits, &result)
            }
            Operation::WidenF16 {
                destination,
                source,
                width,
            } => {
                let source = self.packed_source(index, source, width.bytes() / 2, false);
                let lanes = width.bytes() / 4;
                let conversion = format!("vcvtph2ps({source}, {lanes}, &mxcsr)");
                vector_result_assignment(destination, u32::from(width.bytes()) * 8, &conversion)
            }
            Operation::NarrowF16 {
                destination,
                source,
                width,
                rounding,
            } => {
                let source = vector_register_name(source, width);
                let lanes = width.bytes() / 4;
                let rounding = match rounding {
                    F16Rounding::NearestEven => "nearest_even",
                    F16Rounding::Down => "down",
                    F16Rounding::Up => "up",
                    F16Rounding::TowardZero => "toward_zero",
                    F16Rounding::Mxcsr => "mxcsr_rounding",
                };
                let conversion = format!("vcvtps2ph({source}, {lanes}, {rounding}, &mxcsr)");
                match destination {
                    PackedLocation::Register { register } => vector_result_assignment(
                        register,
                        u32::from(width.bytes()) * 4,
                        &conversion,
                    ),
                    PackedLocation::Memory { address } => {
                        let bytes = width.bytes() / 2;
                        let address = self.packed_address(index, address, bytes);
                        format!(
                            "store{}_unaligned({address}, {conversion});",
                            u32::from(bytes) * 8
                        )
                    }
                }
            }
            Operation::EstimateFloat {
                destination,
                source,
                operation,
                vector_width,
                merge,
                vex,
            } => {
                let operation = match operation {
                    FloatEstimate::Reciprocal => "rcp",
                    FloatEstimate::ReciprocalSquareRoot => "rsqrt",
                };
                if let Some(width) = vector_width {
                    let source = self.packed_source(index, source, width.bytes(), !vex);
                    let lanes = width.bytes() / 4;
                    let value = format!("packed_f32x{lanes}_{operation}_estimate({source})");
                    if vex {
                        vector_result_assignment(destination, u32::from(width.bytes()) * 8, &value)
                    } else {
                        format!("{} = {value};", xmm(destination))
                    }
                } else {
                    let source = self.scalar_source(index, source.scalar(), ScalarWidth::W32);
                    let value = format!("f32_{operation}_estimate({source})");
                    scalar_result_assignment(destination, merge, 32, &value)
                }
            }
            Operation::SignedToScalar {
                destination,
                source,
                width,
            } => {
                let destination = xmm(destination);
                let from = source.width().bits();
                let to = width.width().bits();
                let source = loc(source);
                format!(
                    "{destination} = with_low{to}({destination}, f{to}_from_i{from}(i{from}({source}), &mxcsr));"
                )
            }
            Operation::ScalarToSigned {
                destination,
                source,
                width,
                truncate,
            } => {
                let to = destination.part.width().bits();
                let from = width.width().bits();
                let source = self.scalar_source(index, source, width);
                let mode = if truncate { "trunc" } else { "round" };
                format!(
                    "{} = i{to}_from_f{from}_{mode}({source}, &mxcsr);",
                    register_name(destination)
                )
            }
            Operation::UnsignedToScalar {
                destination,
                merge,
                source,
                width,
                rounding,
            } => {
                let from = source.width().bits();
                let to = width.width().bits();
                let source = loc(source);
                let rounding = rounding.map_or("mxcsr_rounding", embedded_rounding_name);
                let result = format!("f{to}_from_u{from}(u{from}({source}), {rounding}, &mxcsr)");
                scalar_result_assignment(destination, Some(merge), to, &result)
            }
            Operation::ScalarToUnsigned {
                destination,
                source,
                width,
                rounding,
            } => {
                let to = destination.part.width().bits();
                let from = width.width().bits();
                let source = self.scalar_source(index, source, width);
                let rounding = float_to_integer_rounding_name(rounding);
                format!(
                    "{} = u{to}_from_f{from}({source}, {rounding}, &mxcsr);",
                    register_name(destination)
                )
            }
            Operation::IntegerToHalf {
                destination,
                merge,
                source,
                signed,
                rounding,
            } => {
                let from = source.width().bits();
                let source = loc(source);
                let kind = if signed { 'i' } else { 'u' };
                let rounding = rounding.map_or("mxcsr_rounding", embedded_rounding_name);
                let value =
                    format!("f16_from_{kind}{from}({kind}{from}({source}), {rounding}, &mxcsr)");
                scalar_result_assignment(destination, Some(merge), 16, &value)
            }
            Operation::HalfToInteger {
                destination,
                source,
                signed,
                rounding,
            } => {
                let to = destination.part.width().bits();
                let source = self.scalar_bits_source(index, source, Width::W16);
                let kind = if signed { 'i' } else { 'u' };
                let rounding = float_to_integer_rounding_name(rounding);
                format!(
                    "{} = {kind}{to}_from_f16({source}, {rounding}, &mxcsr);",
                    register_name(destination)
                )
            }
            Operation::ConvertScalar {
                destination,
                source,
                from,
                to,
                merge,
            } => {
                let source = self.scalar_source(index, source, from);
                let from = from.width().bits();
                let to = to.width().bits();
                let value = format!("f{to}_from_f{from}({source}, &mxcsr)");
                scalar_result_assignment(destination, merge, to, &value)
            }
            Operation::ZeroXmm { destination } => format!("{} = 0;", xmm(destination)),
            Operation::CopyXmm {
                destination,
                source,
            } => {
                format!("{} = {};", xmm(destination), xmm(source))
            }
            Operation::PackedDword {
                destination,
                source,
                operator,
            } => {
                let name = match operator {
                    PackedDwordOperator::AddWrapping => "add_wrap",
                    PackedDwordOperator::MultiplyLow => "mul_low",
                    PackedDwordOperator::SignedMinimum => "min_signed",
                    PackedDwordOperator::SignedMaximum => "max_signed",
                };
                let target = xmm(destination);
                let source = self.packed_source(index, source, 16, true);
                format!("{target} = packed_dword_{name}({target}, {source});")
            }
            Operation::ShiftXmmBytesRight { destination, count } => {
                let target = xmm(destination);
                format!("{target} = shift_bytes_right128({target}, {count});")
            }
            Operation::LoadXmm {
                destination,
                address,
                aligned,
            } => {
                let address = self.packed_address(index, address, 16);
                let alignment = if aligned { "aligned" } else { "unaligned" };
                format!("{} = load128_{alignment}({address});", xmm(destination))
            }
            Operation::StoreXmm {
                source,
                address,
                aligned,
            } => {
                let address = self.packed_address(index, address, 16);
                let alignment = if aligned { "aligned" } else { "unaligned" };
                format!("store128_{alignment}({address}, {});", xmm(source))
            }
            Operation::CopyVector {
                destination,
                source,
                width,
            } => {
                let source = vector_register_name(source, width);
                vector_result_assignment(destination, u32::from(width.bytes()) * 8, &source)
            }
            Operation::LoadVector {
                destination,
                address,
                width,
                aligned,
            } => {
                let address = self.packed_address(index, address, width.bytes());
                let alignment = if aligned { "aligned" } else { "unaligned" };
                let bits = u32::from(width.bytes()) * 8;
                let value = format!("load{bits}_{alignment}({address})");
                vector_result_assignment(destination, bits, &value)
            }
            Operation::StoreVector {
                source,
                address,
                width,
                aligned,
            } => {
                let address = self.packed_address(index, address, width.bytes());
                let alignment = if aligned { "aligned" } else { "unaligned" };
                let (bits, source) = match width {
                    VectorWidth::W128 => (128, xmm(source)),
                    VectorWidth::W256 => (256, format!("ymm{}", source as usize)),
                };
                format!("store{bits}_{alignment}({address}, {source});")
            }
            Operation::ZeroVector { destination } => {
                vector_result_assignment(destination, 512, "0")
            }
            Operation::ZeroVectorUpper => "zero_legacy_vector_bits_above_127();".into(),
            Operation::ZeroVectors => "zero_legacy_vector_registers();".into(),
            Operation::MoveMask {
                destination,
                source,
                width,
            } => {
                let operand = |operand| match operand {
                    MaskLocation::Register { register } => format!("k{}", register as usize),
                    MaskLocation::Gpr { register } => register_name(register).into(),
                    MaskLocation::Memory { address } => loc(Location::Memory { address, width }),
                };
                let bits = width.bits();
                let value = format!("u{bits}({})", operand(source));
                let value = if bits < 64 && matches!(destination, MaskLocation::Register { .. }) {
                    format!("u64({value})")
                } else {
                    value
                };
                format!("{} = {value};", operand(destination))
            }
            Operation::LoadMxcsr { address } => {
                let source = loc(Location::Memory {
                    address,
                    width: Width::W32,
                });
                format!("mxcsr = load_mxcsr({source});")
            }
            Operation::StoreMxcsr { address } => {
                let destination = loc(Location::Memory {
                    address,
                    width: Width::W32,
                });
                format!("{destination} = mxcsr;")
            }
            Operation::ConditionalMove {
                destination,
                source,
                condition,
            } => {
                let name = register_name(destination);
                format!(
                    "{name} = cmov{}({}, {name}, {});",
                    destination.part.width().bits(),
                    self.condition(index, condition),
                    loc(source)
                )
            }
            Operation::SetCondition {
                destination,
                condition,
            } => {
                format!(
                    "{} = {};",
                    loc(destination),
                    self.condition(index, condition)
                )
            }
            Operation::Address {
                destination,
                address,
            } => format!(
                "{} = {};",
                register_name(destination),
                address_text(address)
            ),
            Operation::Update {
                destination,
                operator,
                source,
                flags,
            } => {
                format!(
                    "{} = {};",
                    loc(destination),
                    self.update_expression(index, destination, operator, source, flags)
                )
            }
            Operation::Compare {
                left,
                operator,
                right,
                ..
            } => format!("{};", self.flag_assignment(index, operator, left, right)),
            Operation::Multiply {
                destination,
                left,
                right,
            } => format!(
                "{} = imul{}({}, {}, &flags);",
                register_name(destination),
                destination.part.width().bits(),
                read(left),
                read(right)
            ),
            Operation::WideMultiply { factor, signed } => {
                let width = factor.width();
                let (low, high) = accumulator_halves(width);
                let mnemonic = if signed { "imul" } else { "mul" };
                format!(
                    "{mnemonic}_wide{}(&{}, &{}, {}, &flags);",
                    width.bits(),
                    register_name(low),
                    register_name(high),
                    loc(factor)
                )
            }
            Operation::SignExtendDividend { width } => {
                let (low, high) = accumulator_halves(width);
                format!(
                    "{} = sign_half{}({});",
                    register_name(high),
                    width.bits(),
                    read(Value::Read {
                        location: Location::Register { register: low }
                    })
                )
            }
            Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
                let width = divisor.width();
                let (low, high) = accumulator_halves(width);
                let mnemonic = if matches!(instruction.operation, Operation::SignedDivide { .. }) {
                    "idiv"
                } else {
                    "div"
                };
                format!(
                    "{mnemonic}{}(&{}, &{}, {}, &flags);",
                    width.bits(),
                    register_name(low),
                    register_name(high),
                    loc(divisor)
                )
            }
            Operation::Negate { destination } => format!(
                "{} = neg{}({}, &flags);",
                loc(destination),
                destination.width().bits(),
                read(Value::Read {
                    location: destination
                }),
            ),
            Operation::CarryArithmetic {
                destination,
                operator,
                source,
            } => {
                let mnemonic = match operator {
                    crate::ir::CarryOp::Add => "adc",
                    crate::ir::CarryOp::Subtract => "sbb",
                };
                format!(
                    "{} = {mnemonic}{}({}, {}, &flags);",
                    loc(destination),
                    destination.width().bits(),
                    loc(destination),
                    read(source),
                )
            }
            Operation::SetDirection { backwards } => {
                format!("flags.DF = {};", u8::from(backwards))
            }
            Operation::RepeatByte { operator } => match operator {
                RepeatByteOperator::Copy => "rep_movsb(&rdi, &rsi, &rcx, flags.DF);".into(),
                RepeatByteOperator::Fill => "rep_stosb(&rdi, al, &rcx, flags.DF);".into(),
            },
            Operation::BitTest { base, bit } => format!(
                "flags.CF = bit{}({}, {}); /* other arithmetic flags unknown */",
                base.part.width().bits(),
                register_name(base),
                read(bit),
            ),
            Operation::BitScanForward {
                destination,
                source,
            }
            | Operation::BitScanReverse {
                destination,
                source,
            } => {
                let mnemonic = if matches!(instruction.operation, Operation::BitScanReverse { .. })
                {
                    "bsr"
                } else {
                    "bsf"
                };
                format!(
                    "{} = {mnemonic}{}({}, &flags); /* destination undefined on zero */",
                    register_name(destination),
                    destination.part.width().bits(),
                    read(Value::Read { location: source }),
                )
            }
            Operation::BitComplement { destination, bit }
            | Operation::BitReset { destination, bit }
            | Operation::BitSet { destination, bit } => format!(
                "{} = {}{}({}, {}, &flags);",
                register_name(destination),
                match instruction.operation {
                    Operation::BitReset { .. } => "btr",
                    Operation::BitSet { .. } => "bts",
                    _ => "btc",
                },
                destination.part.width().bits(),
                read(Value::Read {
                    location: Location::Register {
                        register: destination
                    }
                }),
                read(bit)
            ),
            Operation::BitNot {
                destination,
                operator: BitwiseUnary::Not,
            } => format!(
                "{} = (uint{}_t)~{};",
                register_name(destination),
                destination.part.width().bits(),
                read(Value::Read {
                    location: Location::Register {
                        register: destination
                    }
                })
            ),
            Operation::BitNot {
                destination,
                operator: BitwiseUnary::ByteSwap,
            } => format!(
                "{} = bswap{}({});",
                register_name(destination),
                destination.part.width().bits(),
                read(Value::Read {
                    location: Location::Register {
                        register: destination
                    }
                })
            ),
            Operation::Shift {
                destination,
                operator,
                count,
            } => {
                let name = operator.mnemonic();
                let count = match count {
                    ShiftCount::Immediate(count) => count.to_string(),
                    ShiftCount::Cl => read(Value::Read {
                        location: Location::Register {
                            register: ShiftCount::REGISTER,
                        },
                    }),
                };
                format!(
                    "{} = {name}{}({}, {count}, &flags);",
                    loc(destination),
                    destination.width().bits(),
                    read(Value::Read {
                        location: destination
                    })
                )
            }
            Operation::FlaglessShift {
                destination,
                source,
                operator,
                count,
            } => format!(
                "{} = {}x{}({}, {});",
                register_name(destination),
                operator.mnemonic(),
                destination.part.width().bits(),
                read(Value::Read { location: source }),
                register_name(count)
            ),
            Operation::DoubleShift {
                destination,
                source,
                direction,
                count,
            } => {
                let name = direction.mnemonic();
                let bits = destination.width().bits();
                let count = match count {
                    ShiftCount::Immediate(count) => count.to_string(),
                    ShiftCount::Cl => read(Value::Read {
                        location: Location::Register {
                            register: ShiftCount::REGISTER,
                        },
                    }),
                };
                format!(
                    "{} = {name}{bits}({}, {}, {count}, &flags);",
                    loc(destination),
                    read(Value::Read {
                        location: destination
                    }),
                    read(Value::Read {
                        location: Location::Register { register: source }
                    }),
                )
            }
            Operation::CarryRotate {
                destination,
                direction,
                count,
            } => {
                let count = match count {
                    ShiftCount::Immediate(count) => count.to_string(),
                    ShiftCount::Cl => read(Value::Read {
                        location: Location::Register {
                            register: ShiftCount::REGISTER,
                        },
                    }),
                };
                format!(
                    "{} = {}{}({}, {count}, &flags);",
                    loc(destination),
                    direction.mnemonic(),
                    destination.width().bits(),
                    read(Value::Read {
                        location: destination
                    })
                )
            }
            Operation::CarryControl { control } => match control {
                CarryControl::Clear => "flags.CF = 0;".into(),
                CarryControl::Set => "flags.CF = 1;".into(),
                CarryControl::Complement => "flags.CF = !flags.CF;".into(),
            },
            Operation::FlaglessRotateRight {
                destination,
                source,
                count,
            } => format!(
                "{} = rorx{}({}, {count});",
                register_name(destination),
                destination.part.width().bits(),
                read(Value::Read { location: source })
            ),
            Operation::Push { source } => format!("push({});", register_name(source)),
            Operation::Pop { destination } => format!("{} = pop();", register_name(destination)),
            Operation::Call {
                target: Target::Direct { va },
                ..
            } => self.direct_call(instruction.source.va, va),
            Operation::Call {
                target: Target::Indirect { location },
                ..
            } => match self.layout.function.indirect_target(instruction.source.va) {
                Some(proof) => format!(
                    "{} /* indirect via {} */",
                    self.direct_call(instruction.source.va, proof.target_va),
                    loc(location)
                ),
                None => format!("unresolved_call({});", loc(location)),
            },
            Operation::Jump {
                target: Target::Direct { va },
            } => self.target(output, va),
            Operation::Jump {
                target: Target::Indirect { location },
            } => match self.layout.function.indirect_target(instruction.source.va) {
                Some(proof) => format!(
                    "{} /* indirect via {} */",
                    self.target(output, proof.target_va),
                    loc(location)
                ),
                None => {
                    output.control_flow.unresolved_transfers += 1;
                    format!("unresolved_jump({});", loc(location))
                }
            },
            Operation::Branch {
                condition,
                target_va,
                ..
            } => format!(
                "if ({}) {}",
                self.condition(index, condition),
                self.target(output, target_va)
            ),
            Operation::Return { stack_adjust } => {
                let mut text = self
                    .return_value(return_width)
                    .map_or_else(|| "return;".into(), |value| format!("return {value};"));
                if stack_adjust != 0 {
                    text.push_str(&format!(" /* ret pops {stack_adjust} extra bytes */"));
                }
                text
            }
            Operation::Unknown {
                ref mnemonic,
                direct_target,
            } => self.asm_text(va, mnemonic, direct_target),
        };
        if matches!(instruction.operation, Operation::Call { .. }) {
            let copies = self
                .duplicated_scalar_arguments
                .iter()
                .filter(|argument| argument.call.va == instruction.source.va)
                .map(|argument| {
                    format!(
                        "arg{} low{}({}) = {}",
                        argument.position,
                        argument.width.width().bits(),
                        xmm(argument.xmm),
                        register_name(argument.gpr)
                    )
                })
                .collect::<Vec<_>>();
            if !copies.is_empty() {
                text.push_str(&format!(
                    " /* duplicated register bits: {} */",
                    copies.join(", ")
                ));
            }
        }
        let import = self.import_calls.get(&instruction.source.va);
        if let Some(call) = import {
            let source = if call.prototype.method_token.is_some() {
                "Win32"
            } else {
                "CRT"
            };
            text.push_str(&format!(
                " /* {source} {}!{} */",
                call.library,
                call.prototype.declaration(&call.symbol)
            ));
        }
        line(output, indent, &text, Some(instruction.source.va));
        let main = output.line;
        if let Some(call) = import {
            for argument in &call.symbolic_arguments {
                line(
                    output,
                    indent,
                    &format!("/* {} = {} */", argument.name, argument.names.join(" | ")),
                    Some(argument.definition.va),
                );
            }
        }
        if matches!(instruction.operation, Operation::Unknown { .. }) && !self.is_trap(va) {
            output.control_flow.unresolved_transfers += 1;
            line(output, indent, "unresolved_continuation();", None);
        }
        Some((main, capture))
    }

    fn emit_switch_header(&self, output: &mut MappedSource, indent: usize, va: u64) {
        line(
            output,
            indent,
            &format!("switch (index_{va:x}) {{"),
            Some(va),
        );
    }

    fn emit_switch_end(&self, output: &mut MappedSource, indent: usize) {
        output.control_flow.unresolved_transfers += 1;
        line(
            output,
            indent + 1,
            "default: unresolved_switch_index();",
            None,
        );
        line(output, indent, "}", None);
    }
}

fn continuation(instruction: &Instruction) -> Option<u64> {
    match instruction.operation {
        Operation::Branch { fallthrough_va, .. }
        | Operation::Call {
            return_va: fallthrough_va,
            ..
        } => Some(fallthrough_va),
        Operation::Return { .. } | Operation::Jump { .. } | Operation::Unknown { .. } => None,
        _ => instruction.source.next_va(),
    }
}

fn line(output: &mut MappedSource, indent: usize, text: &str, address: Option<u64>) {
    output.push_line(&format!("{}{text}", "    ".repeat(indent)), address);
}

fn alu_name(operator: Alu) -> &'static str {
    match operator {
        Alu::Add => "add",
        Alu::Subtract => "sub",
        Alu::And => "and",
        Alu::Or => "or",
        Alu::Xor => "xor",
    }
}

fn opposite(condition: Condition) -> Condition {
    use Condition::*;
    match condition {
        Overflow => NoOverflow,
        NoOverflow => Overflow,
        Below => AboveOrEqual,
        AboveOrEqual => Below,
        Equal => NotEqual,
        NotEqual => Equal,
        BelowOrEqual => Above,
        Above => BelowOrEqual,
        Sign => NoSign,
        NoSign => Sign,
        Parity => NoParity,
        NoParity => Parity,
        Less => GreaterOrEqual,
        GreaterOrEqual => Less,
        LessOrEqual => Greater,
        Greater => LessOrEqual,
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    mod lifted_integers;
    mod pointer_provenance;
    mod register_bindings;
    mod semantic_validation;
    mod structuring_matrix;

    use crate::ir::evaluate::{EvalError, Machine};
    pub(in crate::decompile) use semantic_validation::{
        ReplayEnd, assert_seeded_execution, seeded_machine,
    };

    const ENTRY: u64 = 0x1_4000_1000;

    #[track_caller]
    fn replay_bytes(
        code: &[u8],
        view: &DecompiledFunction,
        state: impl Fn(u32) -> Machine,
        end: impl Fn(u32) -> ReplayEnd,
    ) {
        let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
        assert_seeded_execution(&ir, view, state, end);
    }

    #[track_caller]
    fn replay_returning_bytes(
        code: &[u8],
        view: &DecompiledFunction,
        state: impl Fn(u32) -> Machine,
    ) {
        replay_bytes(code, view, state, |_| ReplayEnd::Return);
    }

    fn nested_loop_input(seed: u32) -> Machine {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, 1 + u64::from(seed % 8));
        machine
    }

    fn render_code(code: &[u8]) -> (DecompiledFunction, Vec<disasm::Instruction>) {
        let (legacy, _, decoded) = render_pair(code);
        (legacy, decoded)
    }

    fn render_c_code(code: &[u8]) -> DecompiledFunction {
        let (ir, decoded) = lift_bytes(code, &[ENTRY], Vec::new());
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        render_with_imports(
            "func_1000",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::C), None),
            Cancellation::NEVER,
        )
        .unwrap()
        .0
    }

    fn render_pair(
        code: &[u8],
    ) -> (
        DecompiledFunction,
        DecompiledFunction,
        Vec<disasm::Instruction>,
    ) {
        render_pair_with_tables(code, &[ENTRY], Vec::new())
    }

    fn render_pair_with_tables(
        code: &[u8],
        roots: &[u64],
        tables: Vec<crate::switches::JumpTable>,
    ) -> (
        DecompiledFunction,
        DecompiledFunction,
        Vec<disasm::Instruction>,
    ) {
        let (ir, decoded) = lift_bytes(code, roots, tables);
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let legacy = render(
            "func_1000",
            &ir,
            &frame,
            &decoded,
            None,
            Cancellation::NEVER,
        )
        .unwrap();
        let evidence = render_with_imports(
            "func_1000",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::Ast), None),
            Cancellation::NEVER,
        )
        .unwrap()
        .0;
        assert_evidence_parity(&ir, &legacy, &evidence);
        (legacy, evidence, decoded)
    }

    fn lift_bytes(
        code: &[u8],
        roots: &[u64],
        tables: Vec<crate::switches::JumpTable>,
    ) -> (Function, Vec<disasm::Instruction>) {
        let decoded = disasm::disassemble_recursive(code, ENTRY, roots, 64);
        let mut ir = crate::ir::lift_function(
            Some(0x1_4000_0000),
            ENTRY,
            &decoded,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap();
        ir.jump_tables = tables;
        (ir, decoded)
    }

    #[test]
    fn declared_narrow_returns_require_the_lanes_on_every_path() {
        let defined = |code: &[u8], width| {
            let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
            let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
            narrow_integer_result_defined(&layout, width, |_| None, Cancellation::NEVER).unwrap()
        };
        assert!(defined(&[0xb0, 1, 0xc3][..], Width::W8)); // mov al, 1
        assert!(!defined(&[0xb4, 1, 0xc3], Width::W8)); // mov ah, 1
        assert!(defined(&[0x30, 0xc0, 0xc3], Width::W8)); // xor al, al
        assert!(!defined(&[0xfe, 0xc0, 0xc3], Width::W8)); // inc al
        assert!(!defined(&[0xb0, 1, 0xc3], Width::W16));
        assert!(defined(&[0xb0, 1, 0xb4, 2, 0xc3], Width::W16));
        assert!(!defined(&[0xc3], Width::W8));
        let condition = [0x85, 0xc9, 0x0f, 0x94, 0xc0, 0xc3]; // test ecx; sete al; ret
        assert!(defined(&condition, Width::W8));
        assert!(!defined(&condition, Width::W16));
        let seeded_ah = [&[0xb4, 1][..], &condition].concat();
        assert!(defined(&seeded_ah, Width::W16));
        let divide = [0x31, 0xc0, 0x31, 0xd2, 0xf7, 0xf1, 0xc3]; // xor eax; xor edx; div ecx; ret
        // Liveness tracks division's outputs and separately flags its possible trap.
        assert!(!defined(&divide, Width::W8));

        let mut join = [
            0x85, 0xc9, 0x74, 4, // test ecx, ecx; je alternate
            0xb0, 1, 0xeb, 2, // mov al, 1; jmp return
            0xb4, 2,    // alternate: mov ah, 2
            0xc3, // return
        ];
        assert!(!defined(&join, Width::W8));
        join[8] = 0xb0;
        assert!(defined(&join, Width::W8));
        let external_edge = [0xb0, 1, 0x85, 0xc9, 0x74, 0x20, 0xc3];
        assert!(!defined(&external_edge, Width::W8));

        let code = [0xe8, 0x0b, 0, 0, 0, 0xc3]; // call outside the lift; ret
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        let layout = Layout::new(&ir, Cancellation::NEVER).unwrap();
        let imported_byte = |_| Some(calls::CallResultWidth::Imported(Width::W8));
        assert!(!defined(&code, Width::W8));
        assert!(
            narrow_integer_result_defined(&layout, Width::W8, imported_byte, Cancellation::NEVER)
                .unwrap()
        );
        assert!(
            !narrow_integer_result_defined(&layout, Width::W16, imported_byte, Cancellation::NEVER)
                .unwrap()
        );
        let local_word = |_| Some(calls::CallResultWidth::Local(Width::W16));
        assert!(
            narrow_integer_result_defined(&layout, Width::W16, local_word, Cancellation::NEVER)
                .unwrap()
        );

        let mut loop_code = [
            0xb0, 1, // mov al, 1
            0x85, 0xc9, 0x74, 7, // test ecx, ecx; je return
            0xe8, 0x20, 0, 0, 0, // call with an unknown result
            0xeb, 0xf5, // back to the test
            0xc3, // return
        ];
        assert!(!defined(&loop_code, Width::W8));
        loop_code[6..11].fill(0x90); // every back edge preserves AL
        assert!(defined(&loop_code, Width::W8));
    }

    #[test]
    fn ast_shares_case_bodies_and_preserves_case_fallthrough() {
        use crate::switches;

        let code = [
            0xff, 0xe0, // jmp rax
            0xb8, 1, 0, 0, 0,    // cases 0 and 1: mov eax, 1
            0x90, // fall through
            0x83, 0xc0, 2, // case 2: add eax, 2
            0xeb, 5, // jmp join
            0xb8, 9, 0, 0, 0,    // case 3: mov eax, 9
            0xc3, // join: ret
        ];
        let table = switches::JumpTable {
            dispatch_va: ENTRY,
            compare_va: None,
            guard_va: None,
            default_va: None,
            stack_state: None,
            setup_capture_va: None,
            selector: Register {
                parent: Gpr::Rcx,
                part: RegisterPart::Low32,
            },
            table_va: ENTRY + 0x100,
            encoding: switches::Encoding::PreferredVa64,
            cases: [2, 2, 8, 13]
                .into_iter()
                .enumerate()
                .map(|(index, target)| {
                    let target_va = ENTRY + target;
                    switches::Case {
                        index: index as u32,
                        entry_va: ENTRY + 0x100 + index as u64 * 8,
                        entry_rva: 0x1100 + index as u32 * 8,
                        file_offset: 0x100 + index * 8,
                        bytes: target_va.to_le_bytes().to_vec(),
                        target_va,
                        remap: None,
                    }
                })
                .collect(),
            outside_loader_slots: false,
        };
        let roots = [ENTRY, ENTRY + 2, ENTRY + 8, ENTRY + 13];
        let (_, view, _) = render_pair_with_tables(&code, &roots, vec![table.clone()]);
        let (ir, _) = lift_bytes(&code, &roots, vec![table.clone()]);
        assert_seeded_execution(
            &ir,
            &view,
            |seed| switch_input(&table, seed),
            |_| ReplayEnd::Return,
        );
        assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
        assert_eq!(view.control_flow.unwrap().unresolved_transfers, 1);
        let cases = view.source.split("case ").skip(1).collect::<Vec<_>>();
        assert_eq!(cases.len(), 4);
        assert_eq!(cases[0].trim(), "0:");
        assert!(cases[1].contains("eax = 0x1;"));
        assert!(!cases[1].contains("break;"));
        assert_eq!(view.source.matches("eax = 0x1;").count(), 1);
        assert_eq!(view.source.matches("break;").count(), 2);
        let site = view
            .source_locations
            .iter()
            .find(|site| site.address == ENTRY + 11)
            .unwrap();
        assert_eq!(
            view.source.lines().nth(site.line - 1).unwrap().trim(),
            "break;"
        );
    }

    #[test]
    fn ast_structures_nested_conditionals_and_shared_join() {
        let code = [
            0x31, 0xc0, // xor eax, eax
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x14, // je outer else
            0x85, 0xd2, // test edx, edx
            0x74, 0x07, // je inner else
            0xb8, 1, 0, 0, 0, // mov eax, 1
            0xeb, 0x05, // jmp inner join
            0xb8, 2, 0, 0, 0, // mov eax, 2
            0xff, 0xc0, // inc eax
            0xeb, 0x05, // jmp outer join
            0xb8, 3, 0, 0, 0, // mov eax, 3
            0xc3,
        ];
        let (legacy, evidence, _) = render_pair(&code);
        replay_returning_bytes(&code, &evidence, seeded_machine);
        assert_eq!(
            evidence.control_flow.unwrap().gotos,
            0,
            "{}",
            evidence.source
        );
        assert_eq!(
            evidence.control_flow.unwrap().unresolved_transfers,
            legacy.control_flow.unwrap().unresolved_transfers
        );
        assert!(
            evidence.source.contains("\n        if ("),
            "{}",
            evidence.source
        );
        assert_eq!(evidence.source.matches("} else {").count(), 2);
        let ast = evidence.ast.unwrap();
        assert_eq!(ast.metrics.labels, 0);
        assert_eq!(ast.metrics.gotos, 0);
        assert!(ast.elided.iter().any(|entry| entry.va == ENTRY + 15));
        assert!(ast.elided.iter().any(|entry| entry.va == ENTRY + 24));
    }

    #[test]
    fn ast_structures_if_in_while_in_do_while() {
        let code = [
            0x31, 0xc0, // xor eax, eax
            0x89, 0xca, // outer: mov edx, ecx
            0x85, 0xd2, // inner: test edx, edx
            0x74, 0x0a, // je outer latch
            0x85, 0xc0, // test eax, eax
            0x74, 0x02, // je skip increment
            0xff, 0xc0, // inc eax
            0xff, 0xca, // dec edx
            0xeb, 0xf2, // jmp inner
            0xff, 0xc9, // outer latch: dec ecx
            0x75, 0xec, // jne outer
            0xc3,
        ];
        let (_, evidence, _) = render_pair(&code);
        replay_returning_bytes(&code, &evidence, nested_loop_input);
        assert_eq!(
            evidence.control_flow.unwrap().gotos,
            0,
            "{}",
            evidence.source
        );
        assert!(
            evidence.source.contains("\n    do {"),
            "{}",
            evidence.source
        );
        assert!(
            evidence.source.contains("\n        while ("),
            "{}",
            evidence.source
        );
        assert!(
            evidence.source.contains("\n            if ("),
            "{}",
            evidence.source
        );
        assert_eq!(evidence.source.matches("\n            if (").count(), 2);
        let ast = evidence.ast.unwrap();
        assert_eq!(ast.metrics.unresolved_transfers, 0);
        assert!(ast.metrics.max_depth >= 7);
    }

    #[test]
    fn ast_breaks_from_an_inner_while_to_the_outer_do_while_follow() {
        let code = [
            0x31, 0xc0, // xor eax, eax
            0x89, 0xca, // outer: mov edx, ecx
            0x85, 0xd2, // inner: test edx, edx
            0x74, 0x11, // je outer latch
            0x83, 0xfa, 1, // cmp edx, 1
            0x75, 2, // jne past break
            0xeb, 0x0e, // jmp outer exit
            0x85, 0xc0, // test eax, eax
            0x74, 2, // je skip increment
            0xff, 0xc0, // inc eax
            0xff, 0xca, // dec edx
            0xeb, 0xeb, // jmp inner
            0xff, 0xc9, // outer latch: dec ecx
            0x75, 0xe5, // jne outer
            0xc3, // outer exit: ret
        ];
        let (_, evidence, _) = render_pair(&code);
        replay_returning_bytes(&code, &evidence, nested_loop_input);
        assert_named_loop_transfer(&evidence, 2, 13, "break", "do {");
        assert!(evidence.source.contains("\n        while ("));
        assert!(evidence.source.contains("\n            if ("));
    }

    #[test]
    fn ast_continues_from_an_inner_while_to_the_outer_while_test() {
        let code = [
            0x85, 0xc9, // outer: test ecx, ecx
            0x74, 0x13, // je outer exit
            0x89, 0xca, // mov edx, ecx
            0x85, 0xd2, // inner: test edx, edx
            0x74, 0x09, // je outer latch
            0x83, 0xfa, 1, // cmp edx, 1
            0x74, 0xf1, // je outer header
            0xff, 0xca, // dec edx
            0xeb, 0xf3, // jmp inner
            0xff, 0xc9, // outer latch: dec ecx
            0xeb, 0xe9, // jmp outer
            0xc3, // outer exit: ret
        ];
        let (_, evidence, _) = render_pair(&code);
        replay_bytes(&code, &evidence, seeded_machine, |seed| {
            if seed == 0 {
                ReplayEnd::Return
            } else {
                ReplayEnd::Budget
            }
        });
        assert_named_loop_transfer(&evidence, 0, 13, "continue", "while (");
        assert!(evidence.source.contains("\n        while ("));
    }

    #[test]
    fn ast_continues_to_the_outer_post_test_with_its_effects() {
        let code = [
            0x31, 0xc0, // xor eax, eax
            0x89, 0xca, // outer body: mov edx, ecx
            0x85, 0xd2, // inner: test edx, edx
            0x74, 9, // je outer body step
            0x83, 0xfa, 1, // cmp edx, 1
            0x74, 6, // je outer test, skipping inc eax
            0xff, 0xca, // dec edx
            0xeb, 0xf3, // jmp inner
            0xff, 0xc0, // outer body step: inc eax
            0xff, 0xc9, // outer test: dec ecx
            0x75, 0xeb, // jne outer
            0xc3,
        ];
        let (_, evidence, _) = render_pair(&code);
        replay_returning_bytes(&code, &evidence, nested_loop_input);
        assert_named_loop_transfer(&evidence, 2, 11, "continue", "do {");
        let lines: Vec<_> = evidence.source.lines().collect();
        let test = lines
            .iter()
            .position(|line| line.contains("} while (({"))
            .unwrap();
        let mapped = |offset| {
            evidence
                .source_locations
                .iter()
                .find(|row| row.address == ENTRY + offset)
                .unwrap()
                .line
                - 1
        };
        assert!(mapped(17) < test && test < mapped(19) && mapped(19) < mapped(21));
        assert!(lines[mapped(17)].contains("eax = add32"));
        assert!(lines[mapped(19)].contains("ecx = sub32"));

        let ast = evidence.ast.unwrap();
        let test = ast
            .stmts
            .iter()
            .find_map(|statement| match statement.kind {
                ast::StmtKind::DoWhile {
                    condition_effects: Some(test),
                    ..
                } => Some(test),
                _ => None,
            })
            .expect("post-test node retains the effect block");
        let ast::StmtKind::Block(effects) = &ast.stmts[test.0 as usize].kind else {
            panic!("expected a test effect block");
        };
        assert_eq!(effects.len(), 1);
        assert_eq!(ast.stmts[effects[0].0 as usize].origins[0].va, ENTRY + 19);
    }

    #[test]
    fn ast_post_test_continue_distinguishes_the_exact_latch_entry() {
        let mut code = [
            0x31, 0xc0, 0xff, 0xc9, 0x39, 0xd1, 0x74, 0x0c, // loop body and break
            0x83, 0xf9, 1, 0x74, 2, // branch at 11 to test at 15
            0x01, 0xc8, 0x83, 0xf9, 1, 0x77, 0xee, 0xc3,
        ];
        for displacement in [2, 5] {
            code[12] = displacement;
            let (_, view, _) = render_pair(&code);
            replay_returning_bytes(&code, &view, nested_loop_input);
            assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
            let lines: Vec<_> = view.source.lines().collect();
            assert!(
                view.source_locations.iter().any(|row| {
                    row.address == ENTRY + 11 && lines[row.line - 1].trim() == "continue;"
                }),
                "{}",
                view.source
            );
            // With an edge to the branch alone, the original comparison stays
            // in the body, so continue skips it exactly as the machine did.
            assert_eq!(view.source.contains("} while (({"), displacement == 2);
        }

        code[12] = 0xf5; // Both back edges now return to the body header.
        let (_, view, _) = render_pair(&code);
        replay_returning_bytes(&code, &view, nested_loop_input);
        let lines: Vec<_> = view.source.lines().map(str::trim).collect();
        let header = lines
            .iter()
            .position(|line| *line == "while (true) {")
            .unwrap_or_else(|| panic!("{}", view.source));
        assert!(
            view.source_locations
                .iter()
                .any(|row| { row.address == ENTRY + 2 && row.line == header + 2 }),
            "{}",
            view.source
        );
        for offset in [11, 18] {
            assert!(
                view.source_locations.iter().any(|row| {
                    row.address == ENTRY + offset && lines[row.line - 1] == "continue;"
                }),
                "{}",
                view.source
            );
        }

        code[12] = 2;
        let mut bypass = vec![0x74, 15]; // An external entry to the loop test.
        bypass.extend_from_slice(&code);
        let (_, view, _) = render_pair(&bypass);
        replay_returning_bytes(&bypass, &view, nested_loop_input);
        assert!(!view.source.contains("continue;"), "{}", view.source);
        assert!(view.control_flow.unwrap().gotos > 0);
    }

    fn assert_named_loop_transfer(
        evidence: &DecompiledFunction,
        header: u64,
        transfer: u64,
        keyword: &str,
        loop_header: &str,
    ) {
        let ast = evidence.ast.as_ref().unwrap();
        assert_eq!(ast.metrics.gotos, 0, "{}", evidence.source);
        assert_eq!(ast.metrics.labels, 1, "{}", evidence.source);
        assert_eq!(ast.metrics.unresolved_transfers, 0, "{}", evidence.source);
        let name = format!("loop_{:x}", ENTRY + header);
        assert!(
            evidence
                .source
                .contains(&format!("{name}:\n    {loop_header}"))
        );
        let source_lines: Vec<_> = evidence.source.lines().collect();
        let expected = format!("{keyword} {name};");
        assert!(
            evidence.source_locations.iter().any(|row| {
                row.address == ENTRY + transfer && source_lines[row.line - 1].trim() == expected
            }),
            "{}",
            evidence.source
        );
    }

    #[test]
    fn ast_retains_a_branch_arm_with_an_alternate_entry() {
        let code = [
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x0a, // je alternate entry
            0x85, 0xd2, // test edx, edx
            0x74, 0x05, // je join
            0xb8, 1, 0, 0, 0,    // arm: mov eax, 1
            0xc3, // join: ret
            0xeb, 0xf8, // alternate entry: jmp arm
        ];
        let (_, evidence, _) = render_pair(&code);
        replay_returning_bytes(&code, &evidence, seeded_machine);
        assert!(
            evidence.source.contains("L_140001008:"),
            "{}",
            evidence.source
        );
        assert!(
            evidence.source.contains("goto L_140001008;"),
            "{}",
            evidence.source
        );
        assert_eq!(evidence.control_flow.unwrap().unresolved_transfers, 0);
    }

    const GUARDED_TABLE_DEFAULT_TAKEN: [u8; 39] = [
        0x48, 0x83, 0xf9, 2, // cmp rcx, 2
        0x77, 27, // ja default at 33
        0x48, 0x83, 0xc2, 1, // add rdx, 1, only on the dispatch path
        0xff, 0xe0, // jmp rax, table at dispatch offset 10
        0xb8, 1, 0, 0, 0, 0xeb, 19, // case 0 at 12
        0xb8, 2, 0, 0, 0, 0xeb, 12, // case 1 at 19
        0xb8, 3, 0, 0, 0, 0xeb, 5, // case 2 at 26
        0xb8, 9, 0, 0, 0,    // default at 33
        0xc3, // join at 38
    ];

    const GUARDED_TABLE_SETUP_TAKEN: [u8; 39] = [
        0x48, 0x83, 0xf9, 2, // cmp rcx, 2
        0x76, 7, // jbe setup at 13
        0xb8, 9, 0, 0, 0, 0xeb, 25, // default at 6
        0x48, 0x83, 0xc2, 1, // add rdx, 1
        0xff, 0xe0, // jmp rax, table at dispatch offset 17
        0xb8, 1, 0, 0, 0, 0xeb, 12, // case 0 at 19
        0xb8, 2, 0, 0, 0, 0xeb, 5, // case 1 at 26
        0xb8, 3, 0, 0, 0,    // case 2 at 33
        0xc3, // join at 38
    ];

    fn guarded_table(
        prefix: u64,
        dispatch: u64,
        default: u64,
        targets: [u64; 3],
    ) -> crate::switches::JumpTable {
        let mut table = fixture_jump_table(
            prefix + dispatch,
            Gpr::Rcx,
            &targets.map(|target| prefix + target),
        );
        table.compare_va = Some(ENTRY + prefix);
        table.guard_va = Some(ENTRY + prefix + 4);
        table.default_va = Some(ENTRY + prefix + default);
        table
    }

    fn fixture_jump_table(
        dispatch: u64,
        index_register: Gpr,
        targets: &[u64],
    ) -> crate::switches::JumpTable {
        use crate::switches;

        switches::JumpTable {
            dispatch_va: ENTRY + dispatch,
            compare_va: None,
            guard_va: None,
            default_va: None,
            stack_state: None,
            setup_capture_va: None,
            selector: Register {
                parent: index_register,
                part: RegisterPart::Full64,
            },
            table_va: ENTRY + 0x100,
            encoding: switches::Encoding::PreferredVa64,
            cases: targets
                .iter()
                .enumerate()
                .map(|(index, &target)| {
                    let target_va = ENTRY + target;
                    switches::Case {
                        index: index as u32,
                        entry_va: ENTRY + 0x100 + index as u64 * 8,
                        entry_rva: 0x1100 + index as u32 * 8,
                        file_offset: 0x100 + index * 8,
                        bytes: target_va.to_le_bytes().to_vec(),
                        target_va,
                        remap: None,
                    }
                })
                .collect(),
            outside_loader_slots: false,
        }
    }

    fn switch_input(table: &crate::switches::JumpTable, seed: u32) -> Machine {
        let mut machine = seeded_machine(seed);
        let slots = table.cases.len() + usize::from(table.default_va.is_some());
        let selector = seed as usize % slots;
        let case = table.cases.get(selector).unwrap_or(&table.cases[0]);
        machine.set_register(table.selector.parent, selector as u64);
        machine.set_register(Gpr::Rax, case.target_va);
        machine
    }

    #[test]
    fn ast_combines_guard_and_table_with_ordered_setup_and_default() {
        for (bytes, dispatch, default, targets) in [
            (&GUARDED_TABLE_DEFAULT_TAKEN, 10, 33, [12, 19, 26]),
            (&GUARDED_TABLE_SETUP_TAKEN, 17, 6, [19, 26, 33]),
        ] {
            let table = guarded_table(0, dispatch, default, targets);
            let roots: Vec<_> = std::iter::once(ENTRY)
                .chain(table.cases.iter().map(|row| row.target_va))
                .collect();
            let (legacy, view, _) = render_pair_with_tables(bytes, &roots, vec![table.clone()]);
            let (ir, _) = lift_bytes(bytes, &roots, vec![table.clone()]);
            assert_seeded_execution(
                &ir,
                &view,
                |seed| switch_input(&table, seed),
                |_| ReplayEnd::Return,
            );
            assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
            assert_eq!(
                view.control_flow.unwrap().unresolved_transfers,
                legacy.control_flow.unwrap().unresolved_transfers
            );
            let ast = view.ast.unwrap();
            let (cases, guard, default_node) = ast
                .stmts
                .iter()
                .find_map(|node| match &node.kind {
                    ast::StmtKind::Switch {
                        cases,
                        guard: Some(guard),
                        default: Some(default),
                        ..
                    } => Some((cases, guard, default)),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{}", view.source));
            assert_eq!(
                cases.iter().map(|case| case.first).collect::<Vec<_>>(),
                [0, 1, 2]
            );
            let ast::StmtKind::Block(setup) = &ast.stmts[guard.setup.unwrap().0 as usize].kind
            else {
                panic!("guarded setup has a block");
            };
            assert_eq!(setup.len(), 1);
            assert_eq!(
                ast.stmts[setup[0].0 as usize].origins[0].va,
                ENTRY + dispatch - 4
            );
            assert!(matches!(
                ast.stmts[guard.unresolved.0 as usize].kind,
                ast::StmtKind::Unresolved { .. }
            ));
            let ast::StmtKind::Block(default_body) = &ast.stmts[default_node.0 as usize].kind
            else {
                panic!("the real default has a body");
            };
            assert!(default_body.iter().any(|id| {
                ast.stmts[id.0 as usize]
                    .origins
                    .iter()
                    .any(|origin| origin.va == ENTRY + default)
            }));

            let location = |offset| {
                view.source_locations
                    .iter()
                    .find(|row| row.address == ENTRY + offset)
                    .unwrap()
                    .line
            };
            assert!(
                location(4) < location(dispatch - 4) && location(dispatch - 4) < location(dispatch)
            );
            assert!(location(dispatch) < location(default));
            assert_eq!(view.source.matches("default:").count(), 1);
        }
    }

    #[test]
    fn ast_keeps_the_guard_when_the_table_has_an_alternate_entry() {
        let mut bytes = vec![0x85, 0xd2, 0x74, 6]; // je directly to the table setup
        bytes.extend_from_slice(&GUARDED_TABLE_DEFAULT_TAKEN);
        let table = guarded_table(4, 10, 33, [12, 19, 26]);
        let roots: Vec<_> = std::iter::once(ENTRY)
            .chain(table.cases.iter().map(|row| row.target_va))
            .collect();
        let (_, view, _) = render_pair_with_tables(&bytes, &roots, vec![table.clone()]);
        let (ir, _) = lift_bytes(&bytes, &roots, vec![table.clone()]);
        assert_seeded_execution(
            &ir,
            &view,
            |seed| switch_input(&table, seed),
            |seed| {
                if seed.is_multiple_of(17) {
                    let slot = seed as usize % 4;
                    let case = table.cases.get(slot).unwrap_or(&table.cases[0]);
                    ReplayEnd::Fault(EvalError::UnverifiedSwitchTarget {
                        source_va: table.dispatch_va,
                        target_va: case.target_va,
                    })
                } else {
                    ReplayEnd::Return
                }
            },
        );
        assert!(view.source.contains("switch ("), "{}", view.source);
        assert!(!view.source.contains("in_range_"), "{}", view.source);
        assert!(view.control_flow.unwrap().gotos > 0, "{}", view.source);
    }

    const COMPARISON_SWITCH: [u8; 30] = [
        0x83, 0xf9, 10, // cmp ecx, 10
        0x74, 12, // je case 10 at 17
        0x83, 0xf9, 20, // cmp ecx, 20
        0x74, 14, // je case 20 at 24
        0xb8, 0, 0, 0, 0, // default: mov eax, 0
        0xeb, 12, // jmp join at 29
        0xb8, 1, 0, 0, 0, // case 10: mov eax, 1
        0xeb, 5, // jmp join
        0xb8, 2, 0, 0, 0,    // case 20: mov eax, 2
        0xc3, // join: ret
    ];

    #[test]
    fn ast_recovers_comparison_switch_values_and_default() {
        let (legacy, evidence, _) = render_pair(&COMPARISON_SWITCH);
        assert!(
            evidence.source.contains("switch (ecx) {"),
            "{}",
            evidence.source
        );
        for case in ["case 10:", "case 20:", "default:"] {
            assert_eq!(
                evidence.source.matches(case).count(),
                1,
                "{}",
                evidence.source
            );
        }
        let flow = evidence.control_flow.unwrap();
        assert_eq!(flow.gotos, 0, "{}", evidence.source);
        assert_eq!(
            flow.unresolved_transfers,
            legacy.control_flow.unwrap().unresolved_transfers
        );

        let ast = evidence.ast.unwrap();
        let dead_flags: Vec<_> = ast
            .elided
            .iter()
            .filter(|entry| entry.reason == ast::ElisionReason::DeadFlags)
            .map(|entry| entry.va)
            .collect();
        assert_eq!(dead_flags, [ENTRY, ENTRY + 5]);
        let (switch, default) = ast
            .stmts
            .iter()
            .find_map(|node| match &node.kind {
                ast::StmtKind::Switch {
                    cases,
                    default: Some(default),
                    ..
                } => Some((cases, default)),
                _ => None,
            })
            .expect("structured comparison switch with a default");
        for (case, (value, va)) in switch.iter().zip([(10, ENTRY + 17), (20, ENTRY + 24)]) {
            assert_eq!(case.first, value);
            let ast::StmtKind::Block(items) = &ast.stmts[case.body.0 as usize].kind else {
                panic!("the case body is inlined");
            };
            assert!(items.iter().any(|id| {
                ast.stmts[id.0 as usize]
                    .origins
                    .iter()
                    .any(|origin| origin.va == va)
            }));
        }
        let ast::StmtKind::Block(items) = &ast.stmts[default.0 as usize].kind else {
            panic!("the default is inlined");
        };
        assert!(items.iter().any(|id| {
            ast.stmts[id.0 as usize]
                .origins
                .iter()
                .any(|origin| origin.va == ENTRY + 10)
        }));
    }

    #[test]
    fn ast_comparison_switch_shares_cases_with_one_destination() {
        let mut code = COMPARISON_SWITCH;
        code[9] = 7; // Both comparisons now jump to offset 17.
        let (_, view, _) = render_pair(&code);
        assert!(
            view.source.contains("case 10:\n        case 20: {"),
            "{}",
            view.source
        );
        assert_eq!(
            view.source.matches("eax = 0x1;").count(),
            1,
            "{}",
            view.source
        );
        assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
        assert!(view.source.contains("default:"), "{}", view.source);
    }

    #[test]
    fn c_comparison_switch_uses_recovered_selector_and_shared_cases() {
        let mut shared = COMPARISON_SWITCH;
        shared[9] = 7; // Both comparisons jump to offset 17.
        for code in [&COMPARISON_SWITCH, &shared] {
            let view = render_c_code(code);
            assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
            assert!(
                view.source.contains("switch ((uint32_t)"),
                "{}",
                view.source
            );
            assert!(!view.source.contains("ecx"), "{}", view.source);
            assert!(!view.source.contains("flags"), "{}", view.source);
            assert!(view.source.contains("case 10:"), "{}", view.source);
            assert!(view.source.contains("case 20:"), "{}", view.source);
            assert!(view.source.contains("default:"), "{}", view.source);
            replay_returning_bytes(code, &view, |seed| {
                let mut state = seeded_machine(seed);
                state.set_register(Gpr::Rcx, [0x1_0000_000a, 20, 42][seed as usize % 3]);
                state
            });
        }
        let view = render_c_code(&shared);
        assert!(
            view.source.contains("case 10:\n        case 20: {"),
            "{}",
            view.source
        );
    }

    #[test]
    fn c_comparison_switch_uses_unsigned_literals_for_high_64_bit_cases() {
        let code = [
            0x48, 0x83, 0xf9, 0xff, // cmp rcx, -1
            0x74, 13, // je first case
            0x48, 0x83, 0xf9, 20, // cmp rcx, 20
            0x74, 14, // je second case
            0xb8, 0, 0, 0, 0, // default: mov eax, 0
            0xeb, 12, // jmp join
            0xb8, 1, 0, 0, 0, // first case: mov eax, 1
            0xeb, 5, // jmp join
            0xb8, 2, 0, 0, 0,    // second case: mov eax, 2
            0xc3, // join: ret
        ];
        let view = render_c_code(&code);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(
            view.source.contains("switch ((uint64_t)"),
            "{}",
            view.source
        );
        assert!(
            view.source.contains("case 0xffffffffffffffffULL:"),
            "{}",
            view.source
        );
        replay_returning_bytes(&code, &view, |seed| {
            let mut state = seeded_machine(seed);
            state.set_register(Gpr::Rcx, [u64::MAX, 20, 0xffff_ffff][seed as usize % 3]);
            state
        });
    }

    #[test]
    fn c_promotes_private_stack_and_register_home_slots() {
        let code = [
            0x48, 0x83, 0xec, 0x18, // sub rsp, 24
            0x89, 0x4c, 0x24, 0x20, // mov [rsp+32], ecx (entry+8)
            0x89, 0x4c, 0x24, 0x04, // mov [rsp+4], ecx (entry-20)
            0x85, 0xd2, // test edx, edx
            0x74, 4, // je load
            0x01, 0x54, 0x24, 0x04, // add [rsp+4], edx
            0x8b, 0x44, 0x24, 0x04, // load: mov eax, [rsp+4]
            0x03, 0x44, 0x24, 0x20, // add eax, [rsp+32]
            0x48, 0x83, 0xc4, 0x18, // add rsp, 24
            0xc3, // ret
        ];
        let view = render_c_code(&code);
        assert_eq!(
            view.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            view.warnings,
            view.source
        );
        for expected in ["uint32_t local_14;", "uint32_t local_home_8;"] {
            assert!(view.source.contains(expected), "{}", view.source);
        }
        for machine_reference in ["rsp", "load_u", "store_u"] {
            assert!(!view.source.contains(machine_reference), "{}", view.source);
        }
        replay_returning_bytes(&code, &view, seeded_machine);
    }

    #[test]
    fn c_stack_projection_requires_proven_private_initialized_slots() {
        let prologue = &[0x48, 0x83, 0xec, 0x18][..];
        let epilogue = &[0x48, 0x83, 0xc4, 0x18, 0xc3][..];
        for body in [
            &[0x85, 0xc9, 0x74, 3, 0x89, 0x0c, 0x24, 0x8b, 0x04, 0x24][..], // bypasses write
            &[0x89, 0x0c, 0x24, 0x0f, 0xb7, 0x44, 0x24, 2][..], // starts inside a wider slot
            &[0x48, 0x8d, 0x04, 0x24][..],                      // returns the slot's address
            &[0x74, 3, 0x89, 0x0c, 0x24, 0x89, 0xc8][..],       // reads adjustment flags
        ] {
            let code = [prologue, body, epilogue].concat();
            let view = render_c_code(&code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{body:x?}\n{}",
                view.source
            );
        }
        let unbalanced = [prologue, &[0x89, 0xc8, 0xc3]].concat();
        let view = render_c_code(&unbalanced);
        assert_eq!(
            view.dialect,
            Some(render::Dialect::Evidence),
            "{}",
            view.source
        );
    }

    const SAVED_FRAME: &[u8] = &[
        0x53, // push rbx
        0x55, // push rbp
        0x48, 0x83, 0xec, 0x20, // sub rsp, 32
        0x48, 0x8d, 0x6c, 0x24, 0x10, // lea rbp, [rsp+16]
        0x89, 0xcb, // mov ebx, ecx
        0x89, 0x5d, 0xf8, // mov [rbp-8], ebx
        0x85, 0xd2, // test edx, edx
        0x74, 3, // je load
        0x01, 0x55, 0xf8, // add [rbp-8], edx
        0x8b, 0x45, 0xf8, // load: mov eax, [rbp-8]
        0x48, 0x8d, 0x65, 0x10, // lea rsp, [rbp+16]
        0x5d, // pop rbp
        0x5b, // pop rbx
        0xc3, // ret
    ];

    #[test]
    fn c_promotes_frame_pointer_locals_and_proves_nonvolatile_restoration() {
        let view = render_c_code(SAVED_FRAME);
        assert_eq!(
            view.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            view.warnings,
            view.source
        );
        assert!(
            view.source.contains("uint32_t local_28;"),
            "{}",
            view.source
        );
        for machine_reference in ["rbx", "ebx", "rbp", "rsp", "push(", "pop("] {
            assert!(!view.source.contains(machine_reference), "{}", view.source);
        }
        replay_returning_bytes(SAVED_FRAME, &view, |seed| {
            let mut state = seeded_machine(seed);
            state.set_register(Gpr::Rbp, 0x1234_5678);
            state
        });
    }

    #[test]
    fn c_refuses_unproved_nonvolatile_saves_and_frame_pointer_escapes() {
        let mut wrong_restore = SAVED_FRAME.to_vec();
        wrong_restore[SAVED_FRAME.len() - 2] = 0x5f; // pop rdi instead of rbx
        let mut overwrite = SAVED_FRAME.to_vec();
        overwrite[15] = 0x10; // Store into the saved RBP slot.
        let mut frame_escape = SAVED_FRAME.to_vec();
        frame_escape[23..26].copy_from_slice(&[0x48, 0x89, 0xe8]); // mov rax, rbp
        let unsaved = [0x89, 0xcb, 0x89, 0xd8, 0xc3]; // mov ebx,ecx; mov eax,ebx; ret
        for code in [&wrong_restore[..], &overwrite, &frame_escape, &unsaved] {
            let view = render_c_code(code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{code:x?}\n{}",
                view.source
            );
        }
    }

    #[test]
    fn c_checks_argument_object_aliases_with_promoted_stack_slots() {
        const DATA: u64 = 0x4000;
        let read_only = [
            0x8b, 0x44, 0x24, 0x28, // mov eax, [rsp+40]
            0x33, 0x01, 0xc3, // xor eax, [rcx]; ret
        ];
        let view = render_c_code(&read_only);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(view.source.contains("uint32_t arg5") && view.source.contains("load_u32("));
        replay_returning_bytes(&read_only, &view, |seed| {
            let mut machine = seeded_machine(seed);
            let mut stack = vec![0; 0x100];
            stack[0x80..0x88].copy_from_slice(&(ENTRY - 1).to_le_bytes());
            stack[0xa8..0xac].copy_from_slice(&seed.to_le_bytes());
            machine.map_memory(0x8000, stack, true).unwrap();
            machine.set_register(Gpr::Rsp, 0x8080);
            machine.set_register(Gpr::Rcx, DATA);
            machine
                .map_memory(DATA, seed.reverse_bits().to_le_bytes().to_vec(), true)
                .unwrap();
            machine
        });

        let read_only_pointee = [
            0x48, 0x83, 0xec, 8, // sub rsp, 8
            0x89, 0x14, 0x24, // mov [rsp], edx
            0x48, 0x8b, 0x01, // mov rax, [rcx]
            0x8b, 0x08, // mov ecx, [rax]
            0x8b, 0x04, 0x24, // mov eax, [rsp]
            0x48, 0x83, 0xc4, 8, // add rsp, 8
            0x31, 0xc8, 0xc3, // xor eax, ecx; ret
        ];
        let view = render_c_code(&read_only_pointee);
        // A2 excludes frame pointers from entry memory, and this body
        // neither forms nor publishes a frame address.
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(view.source.contains("load_u64(") && view.source.contains("load_u32("));
        replay_returning_bytes(&read_only_pointee, &view, |seed| {
            let mut machine = seeded_machine(seed);
            let mut stack = vec![0; 0x100];
            stack[0x80..0x88].copy_from_slice(&(ENTRY - 1).to_le_bytes());
            machine.map_memory(0x8000, stack, true).unwrap();
            machine.set_register(Gpr::Rsp, 0x8080);
            machine.set_register(Gpr::Rcx, DATA);
            let pointee = if seed & 1 == 0 { DATA + 0x100 } else { DATA };
            machine
                .map_memory(DATA, pointee.to_le_bytes().to_vec(), false)
                .unwrap();
            if pointee != DATA {
                machine
                    .map_memory(pointee, seed.reverse_bits().to_le_bytes().to_vec(), false)
                    .unwrap();
            }
            machine
        });

        let publishes_frame_address = [
            0x48, 0x83, 0xec, 8, // sub rsp, 8
            0x89, 0x14, 0x24, // mov [rsp], edx
            0x48, 0x8d, 0x04, 0x24, // lea rax, [rsp]
            0x48, 0x89, 0x01, // mov [rcx], rax
            0x48, 0x8b, 0x01, // mov rax, [rcx]
            0x8b, 0x08, // mov ecx, [rax]
            0x8b, 0x04, 0x24, // mov eax, [rsp]
            0x48, 0x83, 0xc4, 8, // add rsp, 8
            0x31, 0xc8, 0xc3, // xor eax, ecx; ret
        ];
        let publishes_to_second_argument = [
            0x48, 0x83, 0xec, 8, // sub rsp, 8
            0x89, 0x14, 0x24, // mov [rsp], edx
            0x48, 0x8d, 0x04, 0x24, // lea rax, [rsp]
            0x48, 0x89, 0x02, // mov [rdx], rax; rdx can alias rcx
            0x48, 0x8b, 0x01, // mov rax, [rcx]
            0x8b, 0x08, // mov ecx, [rax]
            0x8b, 0x04, 0x24, // mov eax, [rsp]
            0x48, 0x83, 0xc4, 8, // add rsp, 8
            0x31, 0xc8, 0xc3, // xor eax, ecx; ret
        ];
        let writes_pointee = [
            0x48, 0x83, 0xec, 8, // sub rsp, 8
            0x89, 0x14, 0x24, // mov [rsp], edx
            0x48, 0x8b, 0x01, // mov rax, [rcx]
            0x89, 0x10, // mov [rax], edx
            0x8b, 0x04, 0x24, // mov eax, [rsp]
            0x48, 0x83, 0xc4, 8, // add rsp, 8
            0xc3,
        ];
        let aliases_incoming_slot = [
            0x8b, 0x54, 0x24, 0x28, // mov edx, [rsp+40]
            0xff, 0xc2, // inc edx
            0x89, 0x11, // mov [rcx], edx
            0x8b, 0x44, 0x24, 0x28, // mov eax, [rsp+40]
            0xc3,
        ];
        for code in [
            &publishes_frame_address[..],
            &publishes_to_second_argument,
            &writes_pointee,
            &aliases_incoming_slot,
        ] {
            let view = render_c_code(code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{}",
                view.source
            );
        }
    }

    #[test]
    fn c_projects_stack_arguments_at_their_abi_positions() {
        let fifth = &[0x8b, 0x44, 0x24, 0x28, 0xc3][..]; // mov eax, [rsp+40]; ret
        let seventh = &[
            0x48, 0x83, 0xec, 0x18, // sub rsp, 24
            0x89, 0x0c, 0x24, // mov [rsp], ecx
            0x0f, 0xb7, 0x44, 0x24, 0x50, // movzx eax, word [rsp+80] (entry+56)
            0x33, 0x04, 0x24, // xor eax, [rsp]
            0x48, 0x83, 0xc4, 0x18, // add rsp, 24
            0xc3,
        ][..];
        let ninth = &[0x48, 0x8b, 0x44, 0x24, 0x48, 0xc3][..]; // mov rax, [rsp+72]; ret
        for (code, position, width) in [
            (fifth, 5, Width::W32),
            (seventh, 7, Width::W16),
            (ninth, 9, Width::W64),
        ] {
            let view = render_c_code(code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::C),
                "{:?}\n{}",
                view.warnings,
                view.source
            );
            let tree = view.ast.as_ref().unwrap();
            let parameters: Vec<_> = tree
                .signature
                .parameters
                .iter()
                .map(|id| &tree.variables[id.0 as usize])
                .collect();
            assert_eq!(parameters.len(), position);
            for (index, parameter) in parameters.iter().enumerate() {
                assert_eq!(parameter.name, format!("arg{}", index + 1));
            }
            assert_eq!(parameters[position - 1].width, Some(width));
            assert_eq!(
                parameters[position - 1].anchor,
                Some(ast::VarAnchor::Argument {
                    position: position as u8
                })
            );
            assert_eq!(parameters[position - 2].anchor, None);
            assert_eq!(parameters[position - 2].width, Some(Width::W64));
            assert!(
                view.source
                    .contains(&format!("uint{}_t arg{position}", width.bits()))
            );
            assert!(!view.source.contains("load_u"), "{}", view.source);
            let (ir, _) = lift_bytes(code, &[ENTRY], Vec::new());
            let validation =
                crate::decompile::eval::validate(tree, &ir, 8, Cancellation::NEVER).unwrap();
            assert_eq!(validation.outcome, crate::decompile::eval::Outcome::Matched);
            replay_returning_bytes(code, &view, |seed| {
                let mut machine = seeded_machine(seed);
                let mut stack = vec![0; 0x100];
                stack[0x80..0x88].copy_from_slice(&(ENTRY - 1).to_le_bytes());
                let offset = 0x80 + position * 8;
                let argument = u64::from(seed.wrapping_mul(0x8739_175d));
                stack[offset..offset + 8].copy_from_slice(&argument.to_le_bytes());
                machine.map_memory(0x8000, stack, true).unwrap();
                machine.set_register(Gpr::Rsp, 0x8080);
                machine
            });
        }
    }

    #[test]
    fn c_shares_fixed_and_indexed_stack_bytes_in_one_buffer() {
        let code = [
            0x48, 0x83, 0xec, 32, // sub rsp, 32
            0xc7, 0x44, 0x24, 8, 0x44, 0x33, 0x22, 0x11, // mov dword [rsp+8], 0x11223344
            0x31, 0xc9, // xor ecx, ecx
            0x88, 0x54, 0x0c, 8, // loop: mov [rsp+rcx+8], dl
            0xff, 0xc1, // inc ecx
            0x83, 0xf9, 3, // cmp ecx, 3
            0x72, 0xf5, // jb loop
            0x8b, 0x44, 0x24, 8, // mov eax, [rsp+8]
            0x48, 0x83, 0xc4, 32, 0xc3, // add rsp, 32; ret
        ];
        let c = render_c_code(&code);
        assert_eq!(c.dialect, Some(render::Dialect::C), "{}", c.source);
        assert!(c.source.contains("uint8_t local_18[4];"), "{}", c.source);
        assert!(
            c.source.contains("store_u8((uint64_t)(&local_18["),
            "{}",
            c.source
        );
        assert!(
            c.source.contains("load_u32((uint64_t)(&local_18[0])"),
            "{}",
            c.source
        );
        replay_returning_bytes(&code, &c, seeded_machine);

        let uninitialized = [&code[..4], &code[12..]].concat();
        let view = render_c_code(&uninitialized);
        assert_eq!(
            view.dialect,
            Some(render::Dialect::Evidence),
            "{}",
            view.source
        );
    }

    #[test]
    fn c_keeps_the_index_sampled_by_a_private_stack_lea() {
        let code = [
            0x48, 0x83, 0xec, 32, // sub rsp, 32
            0x48, 0xc7, 0x04, 0x24, 0x11, 0, 0, 0, // mov qword [rsp], 17
            0x48, 0xc7, 0x44, 0x24, 8, 0x23, 0, 0, 0, // mov qword [rsp+8], 35
            0x83, 0xe1, 1, // and ecx, 1
            0x48, 0x8d, 0x14, 0x24, // lea rdx, [rsp]
            0x48, 0x8d, 0x14, 0xca, // lea rdx, [rdx+rcx*8]
            0x48, 0xc7, 0xc1, 0xff, 0xff, 0xff, 0xff, // mov rcx, -1
            0x48, 0x8b, 0x02, // mov rax, [rdx]
            0x48, 0x83, 0xc0, 3, // add rax, 3
            0x48, 0x89, 0x02, // mov [rdx], rax
            0x48, 0x8b, 0x44, 0x24, 8, // mov rax, [rsp+8]
            0x48, 0x83, 0xc4, 32, 0xc3, // add rsp, 32; ret
        ];
        let c = render_c_code(&code);
        assert_eq!(c.dialect, Some(render::Dialect::C), "{}", c.source);
        assert!(c.source.contains("uint8_t local_20[16];"), "{}", c.source);
        replay_returning_bytes(&code, &c, seeded_machine);

        let mut returning_pointer = code;
        returning_pointer[49..54].copy_from_slice(&[0x48, 0x89, 0xd0, 0x90, 0x90]);
        let mut spilling_pointer = code;
        spilling_pointer[48] = 0x12; // mov [rdx], rdx
        for escape in [returning_pointer, spilling_pointer] {
            let view = render_c_code(&escape);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{}",
                view.source
            );
        }
    }

    #[test]
    fn c_lowers_bounded_private_repeat_fills() {
        let entry = [0x57, 0x48, 0x83, 0xec, 64]; // push rdi; sub rsp, 64
        let destination = [0x48, 0x8d, 0x7c, 0x24, 32]; // lea rdi, [rsp+32]
        let byte = [0xb8, 0xab, 0, 0, 0]; // mov eax, 0xab
        let count = [0xb9, 11, 0, 0, 0]; // mov ecx, 11
        let fill = [0xf3, 0xaa]; // rep stosb
        let branches = [
            0x85, 0xd2, 0x74, 7, // test edx, edx; jz first
            0x0f, 0xb6, 0x44, 0x24, 42, // movzx eax, byte [rsp+42]
            0xeb, 5, // jmp exit
            0x0f, 0xb6, 0x44, 0x24, 32, // first: movzx eax, byte [rsp+32]
        ];
        let exit = [0x48, 0x83, 0xc4, 64, 0x5f, 0xc3]; // add rsp, 64; pop rdi; ret
        let assemble =
            |direction: &[u8], destination: &[u8], count: &[u8], before: &[u8], after: &[u8]| {
                [
                    &entry[..],
                    direction,
                    destination,
                    &byte,
                    count,
                    before,
                    &fill,
                    after,
                    &exit,
                ]
                .concat()
            };
        for direction in [&[][..], &[0xfc][..]] {
            // no flag write or explicit CLD
            let code = assemble(direction, &destination, &count, &[], &branches);
            let view = render_c_code(&code);
            assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
            assert!(
                view.source.contains("0xababababababababULL"),
                "{}",
                view.source
            );
            assert!(
                view.source
                    .contains("store_u8((uint64_t)(&local_28[10]), 0xabU)"),
                "{}",
                view.source
            );
            replay_returning_bytes(&code, &view, |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_direction_flag(false);
                machine.set_register(Gpr::Rdx, u64::from(seed % 2));
                machine
            });
        }

        let skipped_clear = [0x85, 0xd2, 0x74, 1, 0xfc]; // test edx, edx; jz setup; cld
        let overlaps_save = [0x48, 0x8d, 0x7c, 0x24, 56]; // lea rdi, [rsp+56]
        let skip_fill = [0x85, 0xd2, 0x74, 2]; // test edx, edx; jz after the fill
        let read_past_end = [0x0f, 0xb6, 0x44, 0x24, 43]; // movzx eax, byte [rsp+43]
        let live_destination = [0x0f, 0xb6, 0x47, 0xff]; // movzx eax, byte [rdi-1]
        for code in [
            assemble(&[0xfd], &destination, &count, &[], &branches), // STD
            assemble(&skipped_clear, &destination, &count, &[], &branches),
            assemble(&[], &destination, &[], &[], &branches), // unproved RCX
            assemble(&[], &overlaps_save, &count, &[], &branches),
            assemble(&[], &destination, &count, &skip_fill, &branches),
            assemble(&[], &destination, &count, &[], &read_past_end),
            assemble(&[], &destination, &count, &[], &live_destination),
        ] {
            let view = render_c_code(&code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{}",
                view.source
            );
        }
    }

    #[test]
    fn c_preserves_only_proven_private_xmm_zero_stores() {
        let stack = |size, initialize: &[u8], store: &[u8], load: &[u8]| {
            [
                &[0x48, 0x83, 0xec, size][..], // sub rsp, size
                initialize,
                store,
                load,
                &[0x48, 0x83, 0xc4, size, 0xc3], // add rsp, size; ret
            ]
            .concat()
        };
        let zero = [0x0f, 0x57, 0xc9]; // xorps xmm1, xmm1
        let unaligned = [0x0f, 0x11, 0x0c, 0x24]; // movups [rsp], xmm1
        let aligned = [0x0f, 0x29, 0x0c, 0x24]; // movaps [rsp], xmm1
        let last_bytes = [0x8b, 0x44, 0x24, 12]; // mov eax, [rsp+12]
        for store in [unaligned, aligned] {
            let code = stack(24, &zero, &store, &last_bytes);
            let c = render_c_code(&code);
            assert_eq!(c.dialect, Some(render::Dialect::C), "{}", c.source);
            assert!(c.source.contains("uint8_t local_18[16];"), "{}", c.source);
            for offset in [0, 8] {
                assert!(
                    c.source
                        .contains(&format!("store_u64((uint64_t)(&local_18[{offset}]), 0ULL)")),
                    "{}",
                    c.source
                );
            }
            replay_returning_bytes(&code, &c, |seed| {
                let mut machine = seeded_machine(seed);
                let old = machine.register(Gpr::Rsp);
                let return_pc = machine.read_memory(old, Width::W64).unwrap();
                machine
                    .write_memory(old + 8, Width::W64, return_pc)
                    .unwrap();
                machine.set_register(Gpr::Rsp, old + 8);
                machine
            });
        }

        let path_dependent = [0x85, 0xc9, 0x74, 3, 0x0f, 0x57, 0xc9]; // test ecx,ecx; jz store
        let beyond = [0x0f, 0x11, 0x4c, 0x24, 16]; // movups [rsp+16], xmm1
        let next_bytes = [0x8b, 0x44, 0x24, 16]; // mov eax, [rsp+16]
        let nonvolatile_zero = [0x0f, 0x57, 0xf6]; // xorps xmm6, xmm6
        let nonvolatile_store = [0x0f, 0x11, 0x34, 0x24]; // movups [rsp], xmm6
        let possible_return = [0x0f, 0x57, 0xc0]; // xorps xmm0, xmm0
        let return_store = [0x0f, 0x11, 0x04, 0x24]; // movups [rsp], xmm0
        for code in [
            stack(24, &path_dependent, &unaligned, &last_bytes),
            stack(32, &zero, &aligned, &last_bytes),
            stack(24, &zero, &beyond, &last_bytes),
            stack(24, &zero, &unaligned, &next_bytes),
            stack(24, &nonvolatile_zero, &nonvolatile_store, &last_bytes),
            stack(24, &possible_return, &return_store, &last_bytes),
        ] {
            let view = render_c_code(&code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{}",
                view.source
            );
        }
    }

    #[test]
    fn c_preserves_unused_positions_before_live_win64_arguments() {
        let cases: [(&[u8], usize); 2] = [
            (&[0x8b, 0xc2, 0xc3], 2),       // mov eax, edx; ret
            (&[0x41, 0x8b, 0xc1, 0xc3], 4), // mov eax, r9d; ret
        ];
        for (code, last) in cases {
            let c = render_c_code(code);
            assert_eq!(c.dialect, Some(render::Dialect::C), "{}", c.source);
            let tree = c.ast.as_ref().unwrap();
            let (_, evidence, _) = render_pair(code);
            let evidence = evidence.ast.as_ref().unwrap();
            assert_eq!(tree.signature.parameters, evidence.signature.parameters);
            assert_eq!(tree.signature.parameters.len(), last);
            assert_eq!(tree.register_flow, evidence.register_flow);
            let bindings = &tree.register_flow.as_ref().unwrap().inputs;
            for (index, &id) in tree.signature.parameters.iter().enumerate() {
                let variable = &tree.variables[id.0 as usize];
                assert_eq!(variable.name, format!("arg{}", index + 1));
                if index + 1 < last {
                    assert_eq!(variable.width, Some(Width::W64));
                    assert_eq!(variable.anchor, None);
                    assert_eq!(evidence.variables[id.0 as usize].width, None);
                    assert!(bindings.iter().all(|input| input.parameter != Some(id)));
                } else {
                    assert_eq!(variable.width, Some(Width::W32));
                    assert_eq!(
                        variable.anchor,
                        Some(ast::VarAnchor::Argument {
                            position: (index + 1) as u8
                        })
                    );
                    assert!(bindings.iter().any(|input| input.parameter == Some(id)));
                }
            }
            replay_returning_bytes(code, &c, seeded_machine);
        }
    }

    #[test]
    fn c_renders_truncated_integer_products_only_with_dead_flags() {
        let cases: [&[u8]; 3] = [
            &[
                0x48, 0x89, 0xc8, 0x66, 0x0f, 0xaf, 0xc2, 0x48, 0x83, 0xf0, 0x01, 0xc3,
            ],
            &[0x6b, 0xc1, 0xfd, 0xc3], // imul eax, ecx, -3; ret
            &[0x48, 0x6b, 0x44, 0x24, 0x28, 0xfd, 0xc3], // imul rax, [rsp+40], -3; ret
        ];
        for code in cases {
            let c = render_c_code(code);
            assert_eq!(c.dialect, Some(render::Dialect::C), "{}", c.source);
            assert!(c.source.contains(" * (uint64_t)"), "{}", c.source);
            assert!(!c.source.contains("load_u"), "{}", c.source);
            replay_returning_bytes(code, &c, |seed| {
                let mut machine = seeded_machine(seed);
                let value = u64::MAX - u64::from(seed);
                machine.set_register(Gpr::Rcx, value ^ 0x1234_5678_0000_0000);
                machine.set_register(Gpr::Rdx, 0xffff);
                let mut stack = vec![0; 0x100];
                stack[0x80..0x88].copy_from_slice(&(ENTRY - 1).to_le_bytes());
                stack[0xa8..0xb0].copy_from_slice(&value.to_le_bytes());
                machine.map_memory(0x8000, stack, true).unwrap();
                machine.set_register(Gpr::Rsp, 0x8080);
                machine
            });
        }

        // imul eax, ecx, -3; seto al; movzx eax, al; ret
        let flags = render_c_code(&[0x6b, 0xc1, 0xfd, 0x0f, 0x90, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3]);
        assert_eq!(
            flags.dialect,
            Some(render::Dialect::Evidence),
            "{}",
            flags.source
        );
    }

    #[test]
    fn c_refuses_stack_argument_slices_and_writes_to_caller_slots() {
        for code in [
            &[0x0f, 0xb6, 0x44, 0x24, 0x29, 0xc3][..], // movzx eax, byte [rsp+41]
            &[0x8b, 0x44, 0x24, 0x28, 0x89, 0x4c, 0x24, 0x28, 0xc3][..], // read and write [rsp+40]
        ] {
            let view = render_c_code(code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{code:x?}\n{}",
                view.source
            );
            assert!(
                view.ast.as_ref().unwrap().signature.parameters.len() < 5,
                "{}",
                view.source
            );
        }
    }

    #[test]
    fn ast_preserves_comparisons_with_live_flags_or_alternate_entries() {
        let mut live_flags = COMPARISON_SWITCH;
        live_flags[17..22].copy_from_slice(&[0x0f, 0x94, 0xc0, 0x90, 0x90]); // sete al
        let mut default_flags = COMPARISON_SWITCH;
        default_flags[10..15].copy_from_slice(&[0x0f, 0x95, 0xc0, 0x90, 0x90]); // setne al
        let mut changed_register = COMPARISON_SWITCH;
        changed_register[6] = 0xfa; // cmp edx, 20
        let mut alternate = vec![0x85, 0xd2, 0x74, 5]; // je second compare
        alternate.extend_from_slice(&COMPARISON_SWITCH);
        let single = [
            0x83, 0xf9, 10, 0x74, 6, 0xb8, 2, 0, 0, 0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3,
        ];
        for code in [
            live_flags.as_slice(),
            &default_flags,
            &changed_register,
            &alternate,
            &single,
        ] {
            let (_, view, _) = render_pair(code);
            replay_returning_bytes(code, &view, seeded_machine);
            assert!(view.source.contains("if ("), "{}", view.source);
            assert!(!view.source.contains("switch ("), "{}", view.source);
            assert!(
                view.ast
                    .unwrap()
                    .elided
                    .iter()
                    .all(|row| row.reason != ast::ElisionReason::DeadFlags)
            );
        }
    }

    fn assert_evidence_parity(
        ir: &Function,
        legacy: &DecompiledFunction,
        evidence: &DecompiledFunction,
    ) {
        let ast = evidence
            .ast
            .as_ref()
            .unwrap_or_else(|| panic!("{:?}", evidence.warnings));
        assert!(ast::check::validate(ast, Some(ir)).is_empty());
        let legacy_lines: Vec<_> = legacy.source.lines().collect();
        let evidence_lines: Vec<_> = evidence.source.lines().collect();
        for instruction in &ir.instructions {
            if matches!(
                instruction.operation,
                Operation::Jump { .. }
                    | Operation::Branch { .. }
                    | Operation::Return { .. }
                    | Operation::Unknown { .. }
            ) {
                continue;
            }
            let va = instruction.source.va;
            let legacy: Vec<_> = legacy
                .source_locations
                .iter()
                .filter(|origin| origin.address == va)
                .map(|origin| legacy_lines[origin.line - 1].trim())
                .collect();
            let evidence: Vec<_> = evidence
                .source_locations
                .iter()
                .filter(|origin| origin.address == va)
                .map(|origin| evidence_lines[origin.line - 1].trim())
                .collect();
            if matches!(instruction.operation, Operation::Compare { .. })
                && ast
                    .elided
                    .iter()
                    .any(|entry| entry.va == va && entry.reason == ast::ElisionReason::DeadFlags)
            {
                assert!(
                    matches!(legacy.as_slice(), [line] if evidence_checks::is_comparison_definition(line)),
                    "{va:#x}"
                );
                assert!(evidence.is_empty(), "{va:#x}");
                continue;
            }
            let normalized: Vec<_> = legacy
                .iter()
                .map(|line| {
                    if let Some(effect) = evidence_checks::comparison_effect(line) {
                        assert!(ast.diagnostics.iter().any(|note| note.va == Some(va)
                            && note.code == "lower.short_circuit_evidence"));
                        effect
                    } else {
                        (*line).into()
                    }
                })
                .collect();
            if !legacy.is_empty() {
                let evidence: Vec<_> = evidence
                    .iter()
                    .map(|line| {
                        evidence_checks::comparison_effect(line).unwrap_or_else(|| (*line).into())
                    })
                    .collect();
                let copies = ast
                    .stmts
                    .iter()
                    .filter(|statement| {
                        statement.duplicate_of.is_some()
                            && matches!(statement.origins.as_slice(), [origin] if origin.va == va)
                    })
                    .count();
                if copies == 0 {
                    assert_eq!(normalized, evidence, "{va:#x}");
                } else {
                    assert_eq!(normalized.len(), 1, "{va:#x}");
                    assert_eq!(evidence.len(), 1 + copies, "{va:#x}");
                    assert!(
                        evidence.iter().all(|line| line == &normalized[0]),
                        "{va:#x}"
                    );
                }
            }
        }
        let rendered_gotos = evidence
            .tokens
            .iter()
            .filter(|token| {
                token.kind == render::TokenKind::Keyword
                    && &evidence.source[token.start..token.start + token.len] == "goto"
            })
            .count();
        assert_eq!(evidence.control_flow.unwrap().gotos, rendered_gotos);
        assert!(
            evidence
                .source_locations
                .windows(2)
                .all(|pair| pair[0].line < pair[1].line)
        );
    }

    #[test]
    fn evex_pseudocode_shows_masked_reads_and_full_vector_writes() {
        let code = [
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0xc5, 0xf9, 0x92, 0xd9, // kmovb k3, ecx
            0x62, 0xe1, 0xfc, 0xdb, 0x79, 0x74, 0x24,
            0x01, // vcvtpd2udq ymm22{k3}{z}, [rsp+8]{1to8}
            0x62, 0xb1, 0x7c, 0x0b, 0x79, 0xc5, // vcvtps2udq xmm0{k3}, xmm21
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ];
        let (result, view, _) = render_pair(&code);
        replay_returning_bytes(&code, &view, seeded_machine);

        assert!(
            result.source.contains("k3 = u64(u8(ecx));"),
            "{}",
            result.source
        );
        assert!(result.source.contains("zmm22 = zero_extend256(packed_u32x8_from_f64(masked_load_broadcast64x8(stack_addr(-0x20), k3), mxcsr_rounding, zero_mask(k3), &mxcsr));"), "{}", result.source);
        assert!(result.source.contains("zmm0 = zero_extend128(packed_u32x4_from_f32(xmm21, mxcsr_rounding, merge_mask(k3, low128(zmm0)), &mxcsr));"), "{}", result.source);
    }

    #[test]
    fn evex_fma_pseudocode_shows_orders_rounding_and_mask_policy() {
        let code = [
            0x62, 0xe2, 0x55, 0x83, 0x99, 0x1a, // vfmadd132ss xmm19{k3}{z}, xmm21, [rdx]
            0x62, 0x82, 0xd5, 0x53, 0xa9,
            0xde, // vfmadd213sd xmm19{k3}, xmm21, xmm30, {ru-sae}
            0x62, 0xe2, 0x55, 0x53, 0xb8, 0x5a,
            0x10, // vfmadd231ps zmm19{k3}, zmm21, [rdx+64]{1to16}
            0x62, 0x86, 0x55, 0x13, 0x98,
            0xde, // vfmadd132ph zmm19{k3}, zmm21, zmm30, {rn-sae}
            0xc3,
        ];
        let (result, view, _) = render_pair(&code);
        let state = |seed| {
            const DATA: u64 = 0xa000;
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rdx, DATA);
            if seed != 0 {
                let mut bytes = vec![0; 68];
                bytes[..4].copy_from_slice(&(0x3f80_0000u32 + seed).to_le_bytes());
                bytes[64..].copy_from_slice(&(0x4000_0000u32 + seed).to_le_bytes());
                machine.map_memory(DATA, bytes, false).unwrap();
            }
            machine
        };
        replay_bytes(&code, &view, state, |_| ReplayEnd::Unavailable {
            ir: EvalError::Unsupported(ENTRY + 19),
            at: ENTRY + 19,
        });
        let mut modeled_prefix = code[..19].to_vec();
        modeled_prefix.push(0xc3);
        let (_, modeled_view, _) = render_pair(&modeled_prefix);
        replay_returning_bytes(&modeled_prefix, &modeled_view, state);

        for expected in [
            "zmm19 = zero_extend128(with_low32(xmm19, f32_fmadd(low32(xmm19), masked_load_lanes32x1(rdx, k3), low32(xmm21), mxcsr_rounding, zero_mask(k3), &mxcsr)));",
            "zmm19 = zero_extend128(with_low64(xmm19, f64_fmadd(low64(xmm21), low64(xmm19), low64(xmm30), up_sae, merge_mask(k3, low64(zmm19)), &mxcsr)));",
            "zmm19 = packed_f32x16_fmadd(zmm21, masked_load_broadcast32x16(rdx + 0x40, k3), zmm19, mxcsr_rounding, merge_mask(k3, zmm19), &mxcsr);",
            "vfmadd132ph",
        ] {
            assert!(result.source.contains(expected), "{}", result.source);
        }
    }

    #[test]
    fn half_integer_pseudocode_shows_lane_width_merge_and_mask_policy() {
        let code = [
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0x62, 0xf5, 0x7e, 0x08, 0x78, 0x44, 0x24, 0x04, // vcvttsh2usi eax, [rsp+8]
            0x62, 0xf5, 0x76, 0x08, 0x2a, 0xc1, // vcvtsi2sh xmm0, xmm1, ecx
            0x62, 0xb5, 0xfc, 0x0b, 0x5b, 0xd5, // vcvtqq2ph xmm2{k3}, xmm21
            0x62, 0xe5, 0x7d, 0xdc, 0x79, 0x74, 0x24,
            0x08, // vcvtph2uqq zmm22{k4}{z}, [rsp+16]{1to8}
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ];
        let (result, view, _) = render_pair(&code);
        replay_returning_bytes(&code, &view, seeded_machine);

        for expected in [
            "eax = u32_from_f16(stack16(-0x20), truncate, &mxcsr);",
            "zmm0 = zero_extend128(with_low16(xmm1, f16_from_i32(i32(ecx), mxcsr_rounding, &mxcsr)));",
            "zmm2 = zero_extend32(packed_f16x2_from_i64(xmm21, mxcsr_rounding, merge_mask(k3, low32(zmm2)), &mxcsr));",
            "zmm22 = packed_u64x8_from_f16(masked_load_broadcast16x8(stack_addr(-0x18), k4), mxcsr_rounding, zero_mask(k4), &mxcsr);",
        ] {
            assert!(result.source.contains(expected), "{}", result.source);
        }
    }

    #[test]
    fn import_enum_uses_exact_bits_from_register_copies_and_flag_updates() {
        use crate::decompile::eval;
        use crate::ir::deobf::{Input, InputOrigin, MemoryInput, RegisterInput};

        let code = [
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0xb8, 0x20, 0, 0, 0, // mov eax, 0x20
            0x83, 0xc8, 1, // or eax, 1
            0x25, 0xff, 0, 0, 0, // and eax, 0xff
            0x35, 0, 4, 0, 0, // xor eax, 0x400
            0x44, 0x8b, 0xd0, // mov r10d, eax
            0x44, 0x89, 0x54, 0x24, 0x20, // mov [rsp+0x20], r10d
            0xff, 0x15, 0x80, 0, 0, 0, // call [rip+0x80]
            0x48, 0x83, 0xc4, 0x28, // add rsp, 0x28
            0xc3,
        ];
        let slot_va = ENTRY + 36 + 0x80;
        let imports = ImportSlots {
            slots: BTreeMap::from([(
                slot_va,
                NamedImport {
                    library: "USER32.dll".into(),
                    symbol: "DrawTextW".into(),
                    prototype: win32_api::prototype(0x8664, "USER32.dll", "DrawTextW"),
                },
            )]),
            ..ImportSlots::default()
        };
        let render = |code: &[u8]| {
            let decoded = disasm::disassemble_recursive(code, ENTRY, &[ENTRY], 64);
            let ir = crate::ir::lift_function(
                Some(0x1_4000_0000),
                ENTRY,
                &decoded,
                Vec::new(),
                Cancellation::NEVER,
            )
            .unwrap();
            let (frame, stack) = frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
            let ast = render_with_imports(
                "func_1000",
                &ir,
                (&frame, &stack),
                &decoded,
                None,
                (&imports, Some(Renderer::Ast), None),
                Cancellation::NEVER,
            )
            .unwrap()
            .0
            .ast
            .unwrap();
            let inputs = (0..64_u32)
                .map(|seed| Input {
                    index: seed,
                    origin: InputOrigin::Supplied,
                    registers: vec![RegisterInput {
                        register: Gpr::Rcx,
                        value: u64::from(seed.wrapping_mul(0x9e37_79b9)),
                    }],
                    xmm: Vec::new(),
                    memory: Vec::new(),
                })
                .collect();
            let report = eval::validate_inputs(
                &ast,
                &ir,
                inputs,
                vec![MemoryInput {
                    va: slot_va,
                    bytes: (ENTRY + 0x2000).to_le_bytes().to_vec(),
                }],
                Cancellation::NEVER,
            )
            .unwrap();
            assert_eq!(report.outcome, eval::Outcome::Matched, "{report:?}");
            assert_eq!(report.matched_inputs, 64);
            render_with_imports(
                "func_1000",
                &ir,
                (&frame, &stack),
                &decoded,
                None,
                (&imports, Some(Renderer::Legacy), None),
                Cancellation::NEVER,
            )
            .unwrap()
            .0
            .import_calls
            .pop()
            .unwrap()
            .symbolic_arguments
        };
        let arguments = render(&code);
        let [argument] = arguments.as_slice() else {
            panic!("{arguments:?}")
        };
        assert_eq!(argument.bits, "0x421");
        assert_eq!(argument.definition.va, ENTRY + 25);
        let mut unknown_input = code;
        unknown_input[4..9].copy_from_slice(&[0x8b, 0xc1, 0x90, 0x90, 0x90]); // mov eax, ecx
        assert!(render(&unknown_input).is_empty());
        let mut offset_store = code;
        offset_store[29] = 0x24;
        assert!(render(&offset_store).is_empty());
    }

    #[test]
    fn structured_snapshot_covers_if_else_and_while() {
        let code = [
            0x8b, 0xc1, // mov eax, ecx
            0x85, 0xc9, // test ecx, ecx
            0x79, 5, // jns else
            0x83, 0xc0, 7, // add eax, 7
            0xeb, 3, // jmp loop_test
            0x83, 0xf0, 9, // else: xor eax, 9
            0x85, 0xd2, // loop_test: test edx, edx
            0x74, 6, // jz exit
            0x01, 0xd0, // add eax, edx
            0xff, 0xca, // dec edx
            0xeb, 0xf6, // jmp loop_test
            0xc3,
        ];
        let (function, view, decoded) = render_pair(&code);
        replay_returning_bytes(&code, &view, |seed| {
            let mut machine = seeded_machine(seed);
            let bits = if seed.is_multiple_of(2) {
                seed
            } else {
                seed | 0x8000_0000
            };
            machine.set_register(Gpr::Rcx, u64::from(bits));
            machine
        });
        let expected =
            include_str!("../../tests/fixtures/ir_structured.golden.c").replace("\r\n", "\n");
        assert_eq!(function.source, expected);
        assert_eq!(function.control_flow, Some(Default::default()));
        assert!(view.source.contains("if (i32(ecx) < 0)"), "{}", view.source);
        assert!(view.ast.as_ref().unwrap().elided.iter().any(|entry| {
            entry.va == ENTRY + 9 && entry.reason == ast::ElisionReason::EncodedByStructure
        }));
        let c = render_c_code(&code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        let expected_c =
            include_str!("../../tests/fixtures/ast_structured.golden.c").replace("\r\n", "\n");
        assert_eq!(c.source, expected_c);
        let folded: Vec<_> = c
            .ast
            .as_ref()
            .unwrap()
            .elided
            .iter()
            .filter(|entry| entry.reason == ast::ElisionReason::Folded)
            .map(|entry| entry.va)
            .collect();
        assert_eq!(folded, [ENTRY + 2, ENTRY + 14]);
        assert!(
            c.source_locations
                .windows(2)
                .all(|pair| pair[0].line < pair[1].line)
        );
        replay_returning_bytes(&code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed | (seed % 2) << 31));
            machine
        });
        let mut locations: Vec<_> = function
            .source_locations
            .iter()
            .map(|location| location.address)
            .collect();
        locations.sort_unstable();
        assert_eq!(
            locations,
            decoded
                .iter()
                .map(|instruction| instruction.address)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn c_falls_back_to_evidence_for_an_unsupported_memory_condition() {
        let memory = [
            0x83, 0x39, 0, // cmp dword ptr [rcx], 0
            0x7a, 6, // jp other
            0xb8, 1, 0, 0, 0, 0xc3, // mov eax,1; ret
            0xb8, 2, 0, 0, 0, 0xc3, // other: mov eax,2; ret
        ];
        let c = render_c_code(&memory);
        let (_, evidence, _) = render_pair(&memory);
        assert_eq!(c.dialect, Some(render::Dialect::Evidence), "{}", c.source);
        assert_eq!(c.source, evidence.source);
        assert_eq!(c.ast, evidence.ast);
        assert!(
            c.warnings
                .iter()
                .any(|warning| warning.contains("current C renderer"))
        );
    }

    #[test]
    fn c_captures_memory_predicate_operands_before_later_writes() {
        const DATA: u64 = 0x4000;
        let code = memory_fixtures::COMPARE_THEN_WRITE;
        let c = render_c_code(code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert_eq!(c.source.matches("load_u32(").count(), 2, "{}", c.source);
        let lines: Vec<_> = c.source.lines().collect();
        let comparison = c
            .source_locations
            .iter()
            .find(|loc| loc.address == ENTRY)
            .unwrap();
        assert!(
            lines[comparison.line - 1].contains(" = load_u32("),
            "{}",
            c.source
        );
        let store = c
            .source_locations
            .iter()
            .find(|loc| loc.address == ENTRY + 2)
            .unwrap();
        let branch = c
            .source_locations
            .iter()
            .find(|loc| loc.address == ENTRY + 13)
            .unwrap();
        assert!(
            comparison.line < store.line && store.line < branch.line,
            "{}",
            c.source
        );
        assert!(
            lines[branch.line - 1].contains(&format!("cmp_{ENTRY:x}_left")),
            "{}",
            c.source
        );
        replay_returning_bytes(code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, DATA);
            machine.set_register(Gpr::Rdx, u64::from(seed % 2));
            machine.map_memory(DATA, vec![0; 4], true).unwrap();
            machine
        });
    }

    #[test]
    fn c_preserves_a_lazy_memory_comparison() {
        const DATA: u64 = 0x4000;
        let code = memory_fixtures::LAZY_MEMORY_PREDICATE;
        let c = render_c_code(code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert_eq!(c.source.matches("load_u32(").count(), 2, "{}", c.source);
        assert!(
            c.source.contains("&&") || c.source.contains("||"),
            "{}",
            c.source
        );
        replay_returning_bytes(code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed % 3));
            machine.set_register(Gpr::Rdx, DATA);
            if !seed.is_multiple_of(3) {
                let word = if seed.is_multiple_of(2) { 7u32 } else { 6 };
                machine
                    .map_memory(DATA, word.to_le_bytes().to_vec(), false)
                    .unwrap();
            }
            machine
        });
    }

    #[test]
    fn c_keeps_a_memory_comparison_with_dead_flags() {
        let code = [0x83, 0x39, 0, 0x31, 0xc0, 0xc3]; // cmp dword [rcx],0; xor eax,eax; ret
        let c = render_c_code(&code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("(void)load_u32("), "{}", c.source);
        assert!(
            !c.ast
                .as_ref()
                .unwrap()
                .elided
                .iter()
                .any(|item| item.va == ENTRY)
        );
    }

    #[test]
    fn c_renders_scaled_addresses_and_memory_effects() {
        const DATA: u64 = 0x4000;
        let code = memory_fixtures::SCALED_READ_WRITE;
        let c = render_c_code(code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("* 4ULL"), "{}", c.source);
        assert_eq!(c.source.matches("load_u32(").count(), 4, "{}", c.source);
        assert_eq!(c.source.matches("store_u32(").count(), 3, "{}", c.source);
        replay_returning_bytes(code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, DATA);
            machine.set_register(Gpr::Rdx, u64::from(seed % 4));
            let bytes = (0..24u32)
                .map(|index| index.wrapping_add(seed) as u8)
                .collect();
            machine.map_memory(DATA, bytes, true).unwrap();
            machine
        });
    }

    #[test]
    fn c_keeps_an_unused_load_that_can_fault() {
        const DATA: u64 = 0x4000;
        let code = memory_fixtures::DISCARDED_READ;
        let c = render_c_code(code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert_eq!(c.source.matches("load_u32(").count(), 2, "{}", c.source);
        assert!(
            !c.ast
                .as_ref()
                .unwrap()
                .elided
                .iter()
                .any(|item| item.va == ENTRY)
        );
        replay_bytes(
            code,
            &c,
            |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_register(Gpr::Rcx, DATA);
                if seed.is_multiple_of(2) {
                    machine.map_memory(DATA, vec![0; 4], false).unwrap();
                }
                machine
            },
            |seed| {
                if seed.is_multiple_of(2) {
                    ReplayEnd::Return
                } else {
                    ReplayEnd::Fault(EvalError::Memory {
                        access: "read",
                        address: DATA,
                        bytes: 4,
                    })
                }
            },
        );
    }

    #[test]
    fn c_wraps_32_bit_effective_addresses_before_widening() {
        let code = [0x67, 0x48, 0x8d, 0x44, 0x91, 0xf8, 0xc3]; // lea rax,[ecx+edx*4-8]; ret
        let c = render_c_code(&code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("(uint64_t)(uint32_t)("), "{}", c.source);
        assert!(c.source.contains("0xfffffff8ULL"), "{}", c.source);
        replay_returning_bytes(&code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, 0x2233_4455_ffff_fff0 + u64::from(seed % 16));
            machine.set_register(Gpr::Rdx, 0x7788_99aa_0000_0000 + u64::from(seed % 8));
            machine
        });
    }

    #[test]
    fn c_places_split_join_assignments_on_their_incoming_edges() {
        for fixture in split_join_fixtures::swap_loops() {
            let c = render_c_code(&fixture.code);
            assert_eq!(
                c.dialect,
                Some(render::Dialect::C),
                "{}: {:?}\n{}",
                fixture.name,
                c.warnings,
                c.source
            );
            let ast = c.ast.as_ref().unwrap();
            let phis = &ast.register_flow.as_ref().unwrap().phis;
            let name = |id: ast::VarId| &ast.variables[id.0 as usize].name;
            let lines: Vec<_> = c.source.lines().collect();
            for &offset in fixture.predecessors {
                let address = ENTRY + offset;
                let mut expected = Vec::new();
                for phi in phis {
                    for incoming in &phi.inputs {
                        if incoming.predecessor_va == Some(address)
                            && incoming.variable != phi.variable
                        {
                            expected.push(format!(
                                "{} = {}",
                                name(phi.variable),
                                name(incoming.variable)
                            ));
                        }
                    }
                }
                assert!(
                    !expected.is_empty(),
                    "{} must require copies at {address:#x}",
                    fixture.name
                );
                for assignment in expected {
                    assert!(
                        c.source_locations.iter().any(|location| {
                            location.address == address
                                && lines[location.line - 1].contains(&assignment)
                        }),
                        "{} at {address:#x}: {assignment}\n{}",
                        fixture.name,
                        c.source
                    );
                }
            }
            replay_returning_bytes(&fixture.code, &c, |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_register(
                    Gpr::R8,
                    u64::from(seed % 16) + u64::from(!fixture.allows_zero),
                );
                machine
            });
        }
    }

    #[test]
    fn c_records_dead_register_and_flag_origins() {
        let code = [
            0x41, 0xba, 99, 0, 0, 0, // mov r10d,99
            0x83, 0xf9, 0, // cmp ecx,0
            0x83, 0xf9, 1, // cmp ecx,1
            0x74, 6, // je other
            0xb8, 1, 0, 0, 0, 0xc3, // mov eax,1; ret
            0xb8, 2, 0, 0, 0, 0xc3, // other: mov eax,2; ret
        ];
        let c = render_c_code(&code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        let ast = c.ast.as_ref().unwrap();
        let reasons: Vec<_> = ast
            .elided
            .iter()
            .filter_map(|entry| {
                matches!(
                    entry.reason,
                    ast::ElisionReason::DeadRegister
                        | ast::ElisionReason::DeadFlags
                        | ast::ElisionReason::Folded
                )
                .then_some((entry.va, entry.reason))
            })
            .collect();
        assert_eq!(
            reasons,
            [
                (ENTRY, ast::ElisionReason::DeadRegister),
                (ENTRY + 6, ast::ElisionReason::DeadFlags),
                (ENTRY + 9, ast::ElisionReason::Folded),
                (ENTRY + 14, ast::ElisionReason::Folded),
                (ENTRY + 20, ast::ElisionReason::Folded),
            ]
        );
        assert_eq!(ast.metrics.folded, 3);
        assert!(!c.source.contains("0x63"), "{}", c.source);
        assert!(c.source.contains("== (uint32_t)0x1ULL"), "{}", c.source);
        replay_returning_bytes(&code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed % 3));
            machine
        });
    }

    #[test]
    fn c_folds_proven_register_reads_and_keeps_the_definition_origin() {
        let code = constant_folding_fixtures::BITWISE_CHAIN;
        let c = render_c_code(code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("+ (uint32_t)0xddULL"), "{}", c.source);
        assert!(!c.source.contains("0x12345678"), "{}", c.source);
        let ast = c.ast.as_ref().unwrap();
        assert!(ast.exprs.iter().any(|expr| {
            expr.origins
                .first()
                .is_some_and(|origin| origin.va == ENTRY + 25)
                && expr.origins.contains(&ast::Origin {
                    va: ENTRY + 16,
                    role: ast::Role::Folded,
                })
        }));
        for offset in [0, 6, 9, 16] {
            assert!(ast.elided.iter().any(|item| item.va == ENTRY + offset));
        }
        replay_returning_bytes(code, &c, seeded_machine);
    }

    #[test]
    fn c_retains_a_value_with_different_reaching_join_inputs() {
        let code = constant_folding_fixtures::DIFFERENT_JOIN_INPUTS;
        let c = render_c_code(code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(
            c.source.contains("0x7ULL") && c.source.contains("0x9ULL"),
            "{}",
            c.source
        );
        assert!(c.source.contains("return (uint32_t)v"), "{}", c.source);
        replay_returning_bytes(code, &c, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from(seed % 2));
            machine
        });
    }

    #[test]
    fn c_partial_write_reads_the_old_parent_only_when_lanes_survive() {
        let setup = [
            0x41, 0xba, 0x78, 0x56, 0x34, 0x12, // mov r10d,12345678h
            0x41, 0xb2, 0xab, // mov r10b,0abh
        ];
        let tails: [(&[u8], bool); 2] = [
            (&[0x41, 0x0f, 0xb6, 0xc2, 0xc3], false), // movzx eax,r10b; ret
            (&[0x44, 0x89, 0xd0, 0xc3], true),        // mov eax,r10d; ret
        ];
        for (tail, old_live) in tails {
            let code = [setup.as_slice(), tail].concat();
            let c = render_c_code(&code);
            assert_eq!(
                c.dialect,
                Some(render::Dialect::C),
                "{:?}\n{}",
                c.warnings,
                c.source
            );
            assert_eq!(c.source.contains("0x12345678"), old_live, "{}", c.source);
            assert_eq!(c.source.contains(" & 0x"), old_live, "{}", c.source);
            let ast = c.ast.as_ref().unwrap();
            assert_eq!(
                ast.elided
                    .iter()
                    .any(|entry| entry.va == ENTRY
                        && entry.reason == ast::ElisionReason::DeadRegister),
                !old_live
            );
            replay_returning_bytes(&code, &c, seeded_machine);
        }
    }

    #[test]
    fn c_preserves_the_other_bits_of_a_high_byte_write() {
        let code = [0x8b, 0xc1, 0xb4, 0x80, 0x01, 0xd0, 0xc3]; // mov eax,ecx; mov ah,80h; add eax,edx; ret
        let c = render_c_code(&code);
        assert_eq!(
            c.dialect,
            Some(render::Dialect::C),
            "{:?}\n{}",
            c.warnings,
            c.source
        );
        assert!(c.source.contains("0xffffffffffff00ffULL"), "{}", c.source);
        assert!(c.source.contains("<< 8"), "{}", c.source);
        replay_returning_bytes(&code, &c, seeded_machine);
    }

    #[test]
    fn ast_only_folds_seh_branches_within_an_unchanged_scope() {
        use crate::pe::seh::{Action, HandlerImport, Scope, Table};

        let code = [0x8b, 0xc1, 0x85, 0xc9, 0x74, 3, 0x83, 0xc0, 1, 0xc3];
        let (mut ir, decoded) = lift_bytes(&code, &[ENTRY], Vec::new());
        for (end, landing, gotos) in [
            (0x100a, 0x1010, 0),
            (0x1009, 0x1010, 1), // taken branch crosses the protected range
            (0x100a, 0x1006, 1), // exception can enter the branch arm
        ] {
            ir.seh = Some(Table {
                unwind_rva: 0x2000,
                handler_rva: 0x1050,
                import: HandlerImport {
                    library: "vcruntime140.dll".into(),
                    symbol: "__C_specific_handler".into(),
                    slot_rva: 0x3000,
                },
                table_rva: 0x200c,
                file_offset: 0,
                scopes: vec![Scope {
                    begin_rva: 0x1002,
                    end_rva: end,
                    record_rva: 0x2010,
                    bytes: [0; 16],
                    action: Action::Except {
                        filter_rva: None,
                        landing_rva: landing,
                    },
                }],
            });
            let (frame, stack) =
                crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
            let evidence = render_with_imports(
                "func_1000",
                &ir,
                (&frame, &stack),
                &decoded,
                None,
                (&ImportSlots::default(), Some(Renderer::Ast), None),
                Cancellation::NEVER,
            )
            .unwrap()
            .0;
            assert_eq!(
                evidence.control_flow.unwrap().gotos,
                gotos,
                "{}",
                evidence.source
            );
            assert_seeded_execution(
                &ir,
                &evidence,
                |seed| {
                    let mut state = seeded_machine(seed);
                    state.set_register(Gpr::Rcx, u64::from(seed % 8));
                    state
                },
                |_| ReplayEnd::Return,
            );
        }
    }

    #[test]
    fn exception_metadata_fences_loop_bodies_and_exceptional_entries() {
        use crate::pe::{cxx_eh, seh};

        let code = [
            0x31, 0xc0, 0x85, 0xc9, 0x74, 0x0f, // header at 2, return at 21
            0xff, 0xc9, 0x39, 0xd1, 0x74, 0x09, // break at 10
            0xf6, 0xc1, 0x01, 0x75, 0xf1, // continue at 15
            0x01, 0xc8, 0xeb, 0xed, 0xc3,
        ];
        let import = |symbol: &str| seh::HandlerImport {
            library: "vcruntime140.dll".into(),
            symbol: symbol.into(),
            slot_rva: 0x3000,
        };
        for cxx in [false, true] {
            for (begin, end, target, structured) in [
                (0x1000, 0x1002, 0x1050, true),
                (0x1006, 0x1013, 0x1050, false),
                // An exceptional entry inside an ordinary block is still an entry.
                (0x1000, 0x1002, 0x1008, false),
                // A structured break would land in a protected block.
                (0x1015, 0x1016, 0x1050, false),
            ] {
                let (mut ir, decoded) = lift_bytes(&code, &[ENTRY], Vec::new());
                if cxx {
                    ir.cxx_eh = Some(cxx_eh::Table {
                        format: cxx_eh::Format::FrameHandler4,
                        unwind_rva: 0x2000,
                        handler_rva: 0x1060,
                        import: import("__CxxFrameHandler4"),
                        info_rva: 0x2010,
                        unwind_map: Vec::new(),
                        try_blocks: vec![cxx_eh::TryBlock {
                            record_rva: 0x2020,
                            low_state: 0,
                            high_state: 0,
                            catch_high_state: 1,
                            handlers: vec![cxx_eh::Catch {
                                record_rva: 0x2030,
                                target_rva: 0x1050,
                                adjectives: 0,
                                type_descriptor_rva: None,
                                continuation_rvas: vec![target],
                            }],
                        }],
                        ip_states: vec![
                            cxx_eh::IpState {
                                record_rva: 0x2040,
                                ip_rva: begin,
                                state: 0,
                            },
                            cxx_eh::IpState {
                                record_rva: 0x2044,
                                ip_rva: end,
                                state: -1,
                            },
                        ],
                        // The proof also uses states omitted from the display.
                        regions: Vec::new(),
                    });
                } else {
                    ir.seh = Some(seh::Table {
                        unwind_rva: 0x2000,
                        handler_rva: 0x1060,
                        import: import("__C_specific_handler"),
                        table_rva: 0x200c,
                        file_offset: 0,
                        scopes: vec![seh::Scope {
                            begin_rva: begin,
                            end_rva: end,
                            record_rva: 0x2010,
                            bytes: [0; 16],
                            action: seh::Action::Except {
                                filter_rva: None,
                                landing_rva: target,
                            },
                        }],
                    });
                }
                let (frame, stack) =
                    crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
                let (evidence, _) = render_with_imports(
                    "func_1000",
                    &ir,
                    (&frame, &stack),
                    &decoded,
                    None,
                    (&ImportSlots::default(), Some(Renderer::Ast), None),
                    Cancellation::NEVER,
                )
                .unwrap();
                assert_eq!(
                    evidence.source.contains("while ("),
                    structured,
                    "{}",
                    evidence.source
                );
                if structured {
                    assert!(evidence.source.contains("break;"), "{}", evidence.source);
                    assert!(evidence.source.contains("continue;"), "{}", evidence.source);
                }
                assert_seeded_execution(&ir, &evidence, nested_loop_input, |_| ReplayEnd::Return);
            }
        }
    }

    #[test]
    fn ast_structures_a_rotated_pretest_loop_without_alternate_entries() {
        let code = [
            0x31, 0xc0, 0xeb, 2, // initial jump to the test at 6
            0xff, 0xc9, // decrement at 4
            0x85, 0xc9, 0x74, 8, // first test, exit at 18
            0x39, 0xd1, 0x74, 4, // second test, same exit
            0x01, 0xc8, 0xeb, 0xf2, // body and jump to the decrement
            0xc3,
        ];
        let inputs = |seed| {
            let mut machine = nested_loop_input(seed);
            machine.set_register(Gpr::Rdx, u64::from(seed % 5));
            machine.set_register(Gpr::R8, u64::from(seed % 2));
            machine
        };
        let (_, evidence, _) = render_pair(&code);
        assert_eq!(
            evidence.control_flow.unwrap().gotos,
            0,
            "{}",
            evidence.source
        );
        assert!(evidence.source.contains("while (true) {"));
        replay_returning_bytes(&code, &evidence, inputs);

        let mut alternate = vec![0x45, 0x85, 0xc0, 0x74, 4]; // branch to the update
        alternate.extend(code);
        let (_, evidence, _) = render_pair(&alternate);
        assert!(!evidence.source.contains("while ("), "{}", evidence.source);
        replay_returning_bytes(&alternate, &evidence, inputs);
    }

    #[test]
    fn loop_controls_keep_the_actual_resume_point() {
        let pretest = [
            0x31, 0xc0, 0x85, 0xc9, 0x74, 0x0f, // test at 2, exit at 21
            0xff, 0xc9, 0x39, 0xd1, 0x74, 0x09, // break at 10
            0xf6, 0xc1, 0x01, 0x75, 0xf1, // continue at 15 to pre-test
            0x01, 0xc8, 0xeb, 0xed, 0xc3,
        ];
        let posttest = [
            0x31, 0xc0, 0xff, 0xc9, 0x39, 0xd1, 0x74, 0x0c, // body at 2, break at 6
            0x83, 0xf9, 1, 0x74, 5, // continue at 11 to condition at 18
            0x01, 0xc8, 0x83, 0xf9, 1, 0x77, 0xee, 0xc3,
        ];
        for (code, break_at, continue_at, loop_start) in [
            (pretest.as_slice(), 10, 15, "while (true) {"),
            (posttest.as_slice(), 6, 11, "do {"),
        ] {
            let (view, evidence, decoded) = render_pair(code);
            replay_returning_bytes(code, &evidence, nested_loop_input);
            assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
            assert!(view.source.contains(loop_start), "{}", view.source);
            for (offset, keyword) in [(break_at, "break;"), (continue_at, "continue;")] {
                let row = view
                    .source_locations
                    .iter()
                    .find(|row| row.address == ENTRY + offset)
                    .unwrap();
                assert!(
                    view.source
                        .lines()
                        .nth(row.line - 1)
                        .unwrap()
                        .ends_with(keyword),
                    "{}",
                    view.source
                );
            }
            assert_eq!(view.source_locations.len(), decoded.len());
        }

        let mut bypass = vec![0x74, 0x06]; // Alternate entry into the pre-tested body.
        bypass.extend_from_slice(&pretest);
        let (view, evidence, _) = render_pair(&bypass);
        replay_returning_bytes(&bypass, &evidence, nested_loop_input);
        assert!(view.control_flow.unwrap().gotos > 0);
        assert!(!view.source.contains("continue;"));

        let mut skip_test = posttest;
        skip_test[12] = 0xf5; // Jumps to the body instead of checking the latch.
        let (view, evidence, _) = render_pair(&skip_test);
        replay_returning_bytes(&skip_test, &evidence, nested_loop_input);
        assert!(view.control_flow.unwrap().gotos > 0);
        assert!(!view.source.contains("continue;"));
    }

    #[test]
    fn short_circuit_preserves_lazy_memory_comparisons_and_branch_links() {
        let and = [
            0x85, 0xc9, 0x74, 11, 0x83, 0x3a, 7, 0x75, 6, // test and guarded cmp [rdx], 7
            0xb8, 42, 0, 0, 0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3,
        ];
        let or = [
            0x83, 0xf9, 3, 0x74, 5, 0x83, 0xfa, 7, 0x75, 6, // a == 3 || b == 7
            0xb8, 42, 0, 0, 0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3,
        ];
        let memory_input = |seed| {
            let mut machine = seeded_machine(seed);
            if seed == 0 {
                machine.set_register(Gpr::Rdx, 0);
            } else {
                const DATA: u64 = 0xa000;
                let value = if seed.is_multiple_of(2) { 7u32 } else { 9 };
                machine
                    .map_memory(DATA, value.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.set_register(Gpr::Rdx, DATA);
            }
            machine
        };
        for (code, branch, comparison, operator) in [
            (and.as_slice(), 2, 4, "&& (flags = cmp32("),
            (or.as_slice(), 3, 5, "|| (flags = cmp32("),
        ] {
            let (view, evidence, decoded) = render_pair(code);
            if branch == 2 {
                replay_returning_bytes(code, &evidence, memory_input);
            } else {
                replay_returning_bytes(code, &evidence, seeded_machine);
            }
            assert_eq!(view.control_flow.unwrap().gotos, 0, "{}", view.source);
            assert!(view.source.contains(operator), "{}", view.source);
            assert_eq!(
                evidence.control_flow.unwrap().gotos,
                0,
                "{}",
                evidence.source
            );
            assert!(evidence.source.contains(operator), "{}", evidence.source);
            let ast = evidence.ast.as_ref().unwrap();
            assert!(ast.exprs.iter().any(|node| {
                let ast::ExprKind::Binary {
                    op: ast::BinaryOperator::LogicalAnd | ast::BinaryOperator::LogicalOr,
                    b,
                    ..
                } = node.kind
                else {
                    return false;
                };
                let ast::ExprKind::Comma(ref effects) = ast.exprs[b.0 as usize].kind else {
                    return false;
                };
                ast.exprs[effects[0].0 as usize]
                    .origins
                    .iter()
                    .any(|origin| origin.va == ENTRY + comparison)
            }));
            let mapped = |offset| {
                view.source_locations
                    .iter()
                    .find(|site| site.address == ENTRY + offset)
                    .unwrap()
                    .line
            };
            assert!(
                view.source
                    .lines()
                    .nth(mapped(branch) - 1)
                    .unwrap()
                    .trim()
                    .starts_with("if (")
            );
            assert!(
                view.source
                    .lines()
                    .nth(mapped(comparison) - 1)
                    .unwrap()
                    .contains(operator)
            );
            assert_eq!(view.source_locations.len(), decoded.len());
        }
        let (view, _) = render_code(&and);
        assert_eq!(view.source.matches("mem32(").count(), 1, "{}", view.source);
        assert!(view.source.contains("(flags.ZF)))"), "{}", view.source);

        let mut bypass = vec![0x74, 4]; // Independent entry at the guarded comparison.
        bypass.extend_from_slice(&and);
        let (view, evidence, _) = render_pair(&bypass);
        replay_returning_bytes(&bypass, &evidence, memory_input);
        assert!(view.control_flow.unwrap().gotos > 0);
        assert!(!view.source.contains("&& (flags ="));
        let comparison = evidence
            .source_locations
            .iter()
            .find(|entry| entry.address == ENTRY + 6)
            .unwrap();
        let line = evidence
            .source
            .lines()
            .nth(comparison.line - 1)
            .unwrap()
            .trim();
        assert!(line.contains("flags = cmp32(mem32(rdx), 0x7)"));
        assert_bypass_condition(&evidence.ast.unwrap());
    }

    fn assert_bypass_condition(ast: &ast::FunctionAst) {
        fn evaluate(
            ast: &ast::FunctionAst,
            index: ast::ExprId,
            branches: [bool; 3],
            effects: &mut Vec<u64>,
        ) -> bool {
            let expr = &ast.exprs[index.0 as usize];
            match &expr.kind {
                ast::ExprKind::Intrinsic { name, .. } => {
                    let offset = expr.origins[0].va - ENTRY;
                    match (name.as_str(), offset) {
                        ("win64_effect", 2 | 6) => {
                            effects.push(offset);
                            false
                        }
                        ("win64_condition", 0) => branches[0],
                        ("win64_condition", 4) => branches[1],
                        ("win64_condition", 9) => branches[2],
                        _ => panic!("unexpected fixture expression: {expr:?}"),
                    }
                }
                ast::ExprKind::Unary {
                    op: ast::UnaryOperator::LogicalNot,
                    a,
                } => !evaluate(ast, *a, branches, effects),
                ast::ExprKind::Binary {
                    op: ast::BinaryOperator::LogicalAnd,
                    a,
                    b,
                } => evaluate(ast, *a, branches, effects) && evaluate(ast, *b, branches, effects),
                ast::ExprKind::Binary {
                    op: ast::BinaryOperator::LogicalOr,
                    a,
                    b,
                } => evaluate(ast, *a, branches, effects) || evaluate(ast, *b, branches, effects),
                ast::ExprKind::Comma(items) => {
                    let (result, prefix) = items.split_last().unwrap();
                    for &item in prefix {
                        evaluate(ast, item, branches, effects);
                    }
                    evaluate(ast, *result, branches, effects)
                }
                _ => panic!("unexpected fixture expression: {expr:?}"),
            }
        }
        let mut pending = vec![ast.body];
        let cond = loop {
            match &ast.stmts[pending.pop().expect("reachable condition").0 as usize].kind {
                ast::StmtKind::Block(items) => pending.extend(items.iter().rev()),
                ast::StmtKind::If { cond, .. } => break *cond,
                _ => {}
            }
        };
        for flags_zero in [false, true] {
            for ecx_zero in [false, true] {
                for memory_matches in [false, true] {
                    let mut effects = Vec::new();
                    let actual = evaluate(
                        ast,
                        cond,
                        [flags_zero, ecx_zero, !memory_matches],
                        &mut effects,
                    );
                    let compare_memory = flags_zero || !ecx_zero;
                    assert_eq!(actual, compare_memory && memory_matches);
                    let expected: Vec<_> =
                        [(!flags_zero).then_some(2), compare_memory.then_some(6)]
                            .into_iter()
                            .flatten()
                            .collect();
                    assert_eq!(effects, expected);
                }
            }
        }
    }

    #[test]
    fn ast_short_circuits_a_memory_comparison_inside_a_loop() {
        let code = [
            0x31, 0xc0, // xor eax, eax
            0x85, 0xc9, // head: test ecx, ecx
            0x74, 0x10, // je exit
            0x85, 0xd2, // test edx, edx
            0x74, 0x08, // je latch
            0x41, 0x83, 0x39, 0x07, // cmp dword ptr [r9], 7
            0x75, 0x02, // jne latch
            0xff, 0xc0, // inc eax
            0xff, 0xc9, // latch: dec ecx
            0xeb, 0xec, // jmp head
            0xc3, // exit: ret
        ];
        let (_, evidence, _) = render_pair(&code);
        assert!(predicate_at(&evidence, ENTRY + 8).is_some());
        assert!(predicate_at(&evidence, ENTRY + 14).is_none());
        const DATA: u64 = 0xa000;
        let input = |seed: u32| {
            let mut machine = seeded_machine(seed);
            if seed.is_multiple_of(17) {
                machine.set_register(Gpr::R9, 0);
            } else {
                let value = if seed.is_multiple_of(2) { 7u32 } else { 9 };
                machine
                    .map_memory(DATA, value.to_le_bytes().to_vec(), false)
                    .unwrap();
                machine.set_register(Gpr::R9, DATA);
            }
            machine
        };
        replay_returning_bytes(&code, &evidence, input);
        for seed in 0..64u32 {
            let run = crate::decompile::eval::run(
                evidence.ast.as_ref().unwrap(),
                input(seed).watch_memory_reads(DATA),
                4096,
                Cancellation::NEVER,
            )
            .unwrap();
            let expected = if seed.is_multiple_of(17) { 0 } else { seed };
            assert_eq!(run.machine.watched_memory_read_count(), expected);
        }
        assert_eq!(
            evidence.control_flow.unwrap().gotos,
            0,
            "{}",
            evidence.source
        );
        assert!(evidence.source.contains("while ("));
        assert_eq!(
            evidence.source.matches("mem32(").count(),
            1,
            "{}",
            evidence.source
        );
        let row = evidence
            .source_locations
            .iter()
            .find(|entry| entry.address == ENTRY + 10)
            .unwrap();
        assert!(
            evidence
                .source
                .lines()
                .nth(row.line - 1)
                .unwrap()
                .contains("&& (flags = cmp32(mem32(r9)")
        );
    }

    #[test]
    fn ast_limits_compound_conditions_to_sixteen_clauses() {
        let mut code = Vec::new();
        let failure = 17 * 4 + 6;
        for _ in 0..17 {
            let distance = u8::try_from(failure - code.len() - 4).unwrap();
            code.extend([0x85, 0xc9, 0x74, distance]);
        }
        code.extend([0xb8, 42, 0, 0, 0, 0xc3, 0xb8, 5, 0, 0, 0, 0xc3]);
        let (_, view, _) = render_pair(&code);
        replay_returning_bytes(&code, &view, seeded_machine);
        assert_eq!(
            view.source.matches("&& (flags =").count(),
            15,
            "{}",
            view.source
        );
        assert_eq!(view.source.matches("flags = test32(").count(), 17);
    }

    #[test]
    fn ast_records_typed_branch_predicates_and_their_comparison_sources() {
        use ast::{CompareOperator, PredicateOperation};

        // Both outcomes return a defined integer from different instructions.
        let arms = [0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3];
        for (compare, opcode, operation, relation, signed) in [
            (
                [0x39, 0xd1],
                0x7c,
                PredicateOperation::Compare,
                CompareOperator::Less,
                true,
            ),
            (
                [0x39, 0xd1],
                0x72,
                PredicateOperation::Compare,
                CompareOperator::Less,
                false,
            ),
            (
                [0x85, 0xc9],
                0x78,
                PredicateOperation::BitTest,
                CompareOperator::Less,
                true,
            ),
            (
                [0x85, 0xd1],
                0x75,
                PredicateOperation::BitTest,
                CompareOperator::NotEqual,
                false,
            ),
            (
                [0x85, 0xd1],
                0x7c,
                PredicateOperation::BitTest,
                CompareOperator::Less,
                true,
            ),
            (
                [0x85, 0xd1],
                0x7d,
                PredicateOperation::BitTest,
                CompareOperator::GreaterOrEqual,
                true,
            ),
            (
                [0x85, 0xd1],
                0x7e,
                PredicateOperation::BitTest,
                CompareOperator::LessOrEqual,
                true,
            ),
            (
                [0x85, 0xd1],
                0x7f,
                PredicateOperation::BitTest,
                CompareOperator::Greater,
                true,
            ),
            (
                [0x85, 0xd1],
                0x76,
                PredicateOperation::BitTest,
                CompareOperator::Equal,
                false,
            ),
            (
                [0x85, 0xd1],
                0x77,
                PredicateOperation::BitTest,
                CompareOperator::NotEqual,
                false,
            ),
        ] {
            let mut code = Vec::from(compare);
            code.extend([opcode, 6]);
            code.extend(arms);
            let (_, view, _) = render_pair(&code);
            let predicate = predicate_at(&view, ENTRY + 2).unwrap();
            assert_eq!(predicate.source.va, ENTRY);
            assert_eq!(predicate.source.byte_len, 2);
            assert_eq!(predicate.left.width(), Width::W32);
            assert_eq!(predicate.right.width(), Width::W32);
            assert_eq!(predicate.operation, operation);
            assert_eq!(predicate.comparison, relation);
            assert_eq!(predicate.signed, signed);
            let (function, _) = lift_bytes(&code, &[ENTRY], Vec::new());
            let values = [
                0,
                1,
                0x7fff_ffff,
                0x8000_0000,
                u32::MAX,
                0x55aa_55aa,
                0xaa55_aa55,
                7,
            ];
            let state = |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_register(Gpr::Rcx, u64::from(values[(seed % 8) as usize]));
                machine.set_register(Gpr::Rdx, u64::from(values[(seed / 8) as usize]));
                machine
            };
            for seed in 0..64 {
                let input = state(seed);
                let read = |operand| {
                    let Value::Read {
                        location: Location::Register { register },
                    } = operand
                    else {
                        unreachable!("fixture uses only register operands")
                    };
                    assert_eq!(register.part, RegisterPart::Low32);
                    input.register(register.parent) as u32
                };
                let left = read(predicate.left);
                let right = read(predicate.right);
                let expected = match (predicate.operation, predicate.comparison, predicate.signed) {
                    (PredicateOperation::Compare, CompareOperator::Less, true) => {
                        (left as i32) < (right as i32)
                    }
                    (PredicateOperation::Compare, CompareOperator::Less, false) => left < right,
                    (PredicateOperation::BitTest, CompareOperator::Less, true) => {
                        ((left & right) as i32) < 0
                    }
                    (PredicateOperation::BitTest, CompareOperator::GreaterOrEqual, true) => {
                        ((left & right) as i32) >= 0
                    }
                    (PredicateOperation::BitTest, CompareOperator::LessOrEqual, true) => {
                        ((left & right) as i32) <= 0
                    }
                    (PredicateOperation::BitTest, CompareOperator::Greater, true) => {
                        ((left & right) as i32) > 0
                    }
                    (PredicateOperation::BitTest, CompareOperator::Equal, false) => {
                        (left & right) == 0
                    }
                    (PredicateOperation::BitTest, CompareOperator::NotEqual, false) => {
                        (left & right) != 0
                    }
                    other => panic!("unexpected typed predicate {other:?}"),
                };
                assert_eq!(
                    input.run(&function, 20).unwrap().branches[0].taken,
                    expected
                );
            }
            replay_returning_bytes(&code, &view, state);
        }

        // AST reports written before predicates were introduced still deserialize.
        let branch = serde_json::to_value(ast::NativeIntrinsic::Branch {
            condition: Condition::Equal,
            target_va: ENTRY + 12,
            fallthrough_va: ENTRY + 4,
            predicate: None,
        })
        .unwrap();
        assert!(branch.get("predicate").is_none());
        let native: ast::NativeIntrinsic = serde_json::from_value(branch).unwrap();
        assert!(matches!(
            native,
            ast::NativeIntrinsic::Branch {
                predicate: None,
                ..
            }
        ));
    }

    #[test]
    fn c_branches_use_the_exact_width_of_an_alu_write() {
        let arms = [0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3];
        for (update, branch, width) in [
            (&[0x48, 0x83, 0xe9, 1][..], 0x75, Width::W64), // sub rcx,1; jne
            (&[0x83, 0xc1, 5], 0x78, Width::W32),           // add ecx,5; js
            (&[0x66, 0xff, 0xc9], 0x75, Width::W16),        // dec cx; jne
            (&[0x80, 0xe9, 1], 0x75, Width::W8),            // sub cl,1; jne
            (&[0x21, 0xd1], 0x7e, Width::W32),              // and ecx,edx; jle
        ] {
            let code = [update, &[branch, 6], &arms].concat();
            let view = render_c_code(&code);
            assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
            let predicate = predicate_at(&view, ENTRY + update.len() as u64).unwrap();
            assert_eq!(predicate.operation, ast::PredicateOperation::Result);
            assert_eq!(predicate.source.va, ENTRY);
            assert_eq!(predicate.left.width(), width);
            let ast = view.ast.as_ref().unwrap();
            let variable = ast
                .register_flow
                .as_ref()
                .unwrap()
                .accesses
                .iter()
                .find(|access| access.va == ENTRY && access.register == Gpr::Rcx)
                .and_then(|access| access.write)
                .unwrap();
            let test = format!(
                "(uint{}_t){}",
                width.bits(),
                ast.variables[variable.0 as usize].name
            );
            assert!(
                view.source
                    .lines()
                    .any(|line| line.contains("if (") && line.contains(&test)),
                "{}",
                view.source
            );
            replay_returning_bytes(&code, &view, seeded_machine);
        }
    }

    #[test]
    fn c_branches_use_the_selected_register_bit_for_carry() {
        let arms = [0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3];
        for (bt, branch, width) in [
            (&[0x66, 0x0f, 0xa3, 0xd1][..], 0x72, Width::W16), // bt cx,dx; jb
            (&[0x0f, 0xba, 0xe1, 0xff], 0x73, Width::W32),     // bt ecx,255; jae
            (&[0x48, 0x0f, 0xa3, 0xd1], 0x72, Width::W64),     // bt rcx,rdx; jb
        ] {
            let code = [bt, &[branch, 6], &arms].concat();
            let view = render_c_code(&code);
            assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
            let predicate = predicate_at(&view, ENTRY + bt.len() as u64).unwrap();
            assert_eq!(predicate.operation, ast::PredicateOperation::SelectedBit);
            assert_eq!(predicate.source.va, ENTRY);
            assert_eq!(predicate.left.width(), width);
            assert_eq!(
                predicate.comparison,
                if branch == 0x72 {
                    ast::CompareOperator::NotEqual
                } else {
                    ast::CompareOperator::Equal
                }
            );
            replay_returning_bytes(&code, &view, |seed| {
                let mut state = seeded_machine(seed);
                let index = u64::from(width.bits() - 1);
                state.set_register(Gpr::Rdx, index | !width.mask() | u64::from(width.bits()));
                state.set_register(Gpr::Rcx, u64::from(seed % 2) << index);
                state
            });
        }
    }

    #[test]
    fn c_keeps_unproved_bit_test_consumers_in_evidence() {
        let arms = [0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3];
        for (bt, branch) in [
            (&[0x48, 0x0f, 0xa3, 0xd1][..], 0x74),      // bt rcx,rdx; jz
            (&[0x48, 0x0f, 0xa3, 0xd1], 0x76),          // bt rcx,rdx; jbe
            (&[0x48, 0x0f, 0xa3, 0xd1, 0xb1, 0], 0x72), // bt rcx,rdx; mov cl,0; jb
            (&[0x48, 0x0f, 0xa3, 0x11], 0x72),          // bt [rcx],rdx; jb
        ] {
            let code = [bt, &[branch, 6], &arms].concat();
            let view = render_c_code(&code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{}",
                view.source
            );
            assert!(predicate_at(&view, ENTRY + bt.len() as u64).is_none());
        }
    }

    #[test]
    fn c_packed_stores_require_defined_bytes_and_preserve_nonvolatiles() {
        let store = [
            0xc5, 0xfe, 0x7f, 0x02, // vmovdqu [rdx],ymm0
            0xc5, 0xf8, 0x77, 0xc3, // vzeroupper; ret
        ];
        for (load, expected) in [
            (&[0xc5, 0xfa, 0x6f, 0x01][..], render::Dialect::C), // vmovdqu xmm0,[rcx]
            (&[0xf3, 0x0f, 0x6f, 0x01], render::Dialect::Evidence), // movdqu keeps unknown high lanes
        ] {
            let view = render_c_code(&[load, &store].concat());
            assert_eq!(view.dialect, Some(expected), "{}", view.source);
        }
        let missing_load = [
            0x45, 0x85, 0xc0, 0x74, 4, // test r8d,r8d; je store
            0xc5, 0xfe, 0x6f, 0x01, // vmovdqu ymm0,[rcx] on one path
        ];
        let view = render_c_code(&[missing_load.as_slice(), &store].concat());
        assert_eq!(view.dialect, Some(render::Dialect::Evidence));
        let nonvolatile = [
            0xf3, 0x0f, 0x6f, 0x31, // movdqu xmm6,[rcx]
            0xc3,
        ];
        assert_eq!(
            render_c_code(&nonvolatile).dialect,
            Some(render::Dialect::Evidence)
        );
    }

    #[test]
    fn c_vector_saves_preserve_the_full_private_slot_on_every_return() {
        let enter = [0x48, 0x83, 0xec, 24]; // sub rsp,24
        let save = [0xf3, 0x0f, 0x7f, 0x34, 0x24]; // movdqu [rsp],xmm6
        let body = [
            0xf3, 0x0f, 0x6f, 0x32, // movdqu xmm6,[rdx]
            0xf3, 0x0f, 0x7f, 0x31, // movdqu [rcx],xmm6
        ];
        let restore = [0xf3, 0x0f, 0x6f, 0x34, 0x24]; // movdqu xmm6,[rsp]
        let exit = [0x48, 0x83, 0xc4, 24, 0xc3]; // add rsp,24; ret
        let complete = [enter.as_slice(), &save, &body, &restore, &exit].concat();
        let view = render_c_code(&complete);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(view.source.contains("store_v128("));

        for code in [
            [enter.as_slice(), &save, &body, &exit].concat(),
            [
                enter.as_slice(),
                &[0x45, 0x85, 0xc0, 0x74, save.len() as u8], // test r8d,r8d; je body
                &save,
                &body,
                &restore,
                &exit,
            ]
            .concat(),
            [
                enter.as_slice(),
                &save,
                &body,
                &[0x45, 0x85, 0xc0, 0x74, restore.len() as u8], // test r8d,r8d; je exit
                &restore,
                &exit,
            ]
            .concat(),
            [
                enter.as_slice(),
                &save,
                &[0xf3, 0x0f, 0x7f, 0x7c, 0x24, 8], // movdqu [rsp+8],xmm7
                &body,
                &restore,
                &exit,
            ]
            .concat(),
            [
                enter.as_slice(),
                &save,
                &body,
                &[0x89, 0x4c, 0x24, 8], // mov [rsp+8],ecx
                &restore,
                &exit,
            ]
            .concat(),
            [
                enter.as_slice(),
                &save,
                &body,
                &exit[..4],
                &enter,
                &restore,
                &exit,
            ]
            .concat(), // Reallocating a slot does not restore its proof.
            [
                enter.as_slice(),
                &save,
                &body,
                &restore,
                &body[4..], // An observation of the restored caller value is unknown.
                &exit,
            ]
            .concat(),
        ] {
            let view = render_c_code(&code);
            assert_eq!(view.dialect, Some(render::Dialect::Evidence), "{code:02x?}");
        }
    }

    #[test]
    fn c_packed_float_requires_defined_exception_inputs() {
        let add = [0xc5, 0xf8, 0x58, 0x09]; // vaddps xmm1,xmm0,[rcx]
        let load = [0xc5, 0xfa, 0x6f, 0x02]; // vmovdqu xmm0,[rdx]
        let uninitialized = render_c_code(&[add.as_slice(), &[0xc3]].concat());
        assert_eq!(uninitialized.dialect, Some(render::Dialect::Evidence));
        let initialized = render_c_code(&[load.as_slice(), &add, &[0xc3]].concat());
        assert_eq!(
            initialized.dialect,
            Some(render::Dialect::C),
            "{}",
            initialized.source
        );
        assert!(
            initialized
                .source
                .contains("aletheia_avx_add_ps128(packed_1, packed_0, packed_rhs)")
        );
    }

    #[test]
    fn c_float_mask_replays_predicate_and_requires_defined_comparison_inputs() {
        let compare = [0xc5, 0xf8, 0xc2, 0x09, 27]; // vcmpps xmm1,xmm0,[rcx],27
        let load = [0xc5, 0xfa, 0x6f, 0x02]; // vmovdqu xmm0,[rdx]
        let unknown = render_c_code(&[compare.as_slice(), &[0xc3]].concat());
        assert_eq!(unknown.dialect, Some(render::Dialect::Evidence));
        let known = render_c_code(&[load.as_slice(), &compare, &[0xc3]].concat());
        assert_eq!(known.dialect, Some(render::Dialect::C), "{}", known.source);
        assert!(
            known
                .source
                .contains("aletheia_vcmp_mask_ps128(packed_1, packed_0, packed_rhs, 27u)")
        );
    }

    #[test]
    fn c_avx_scalar_reads_only_the_lanes_the_instruction_observes() {
        let right = [0xc5, 0xfa, 0x10, 0x0a]; // vmovss xmm1,[rdx]
        let merge = [0xc5, 0xfa, 0x10, 0x02]; // vmovss xmm0,[rdx]
        let sqrt = [0xc5, 0xfa, 0x51, 0xd1]; // vsqrtss xmm2,xmm0,xmm1
        let add = [0xc5, 0xfa, 0x58, 0xd1]; // vaddss xmm2,xmm0,xmm1
        let scalar = [0xc5, 0xfa, 0x11, 0x11, 0xc3]; // vmovss [rcx],xmm2; ret
        let vector = [0xc5, 0xfe, 0x7f, 0x11, 0xc3]; // vmovdqu [rcx],ymm2; ret
        for (code, expected) in [
            (
                [right.as_slice(), &sqrt, &scalar].concat(),
                render::Dialect::C,
            ),
            (
                [right.as_slice(), &sqrt, &vector].concat(),
                render::Dialect::Evidence,
            ),
            (
                [right.as_slice(), &add, &scalar].concat(),
                render::Dialect::Evidence,
            ),
            (
                [right.as_slice(), &merge, &sqrt, &vector].concat(),
                render::Dialect::C,
            ),
        ] {
            let preview = render_c_code(&code);
            assert_eq!(
                preview.dialect,
                Some(expected),
                "{code:02x?}\n{}",
                preview.source
            );
        }
    }

    #[test]
    fn c_bit_scans_require_the_undefined_lanes_to_be_unobserved() {
        for opcode in [0xbc, 0xbd] {
            let scan = [0x48, 0x0f, opcode, 0xc1]; // BSF or BSR RAX,RCX
            let guarded = [
                0x75, 6, // jnz found
                0xb8, 1, 0, 0, 0, 0xc3, // mov eax,1; ret
                0xc3, // found: ret
            ];
            for (between, condition, expected) in [
                (&[][..], 0x75, render::Dialect::C),
                (&[0x41, 0xb1, 1], 0x75, render::Dialect::C), // mov r9b,1 preserves ZF
                (&[0x85, 0xd2], 0x75, render::Dialect::Evidence), // test edx,edx replaces ZF
                (&[], 0x74, render::Dialect::Evidence),       // jz reaches the undefined result
                (&[], 0x72, render::Dialect::Evidence),       // jb needs undefined CF
            ] {
                let code = [scan.as_slice(), between, &[condition], &guarded[1..]].concat();
                let view = render_c_code(&code);
                assert_eq!(view.dialect, Some(expected), "{}", view.source);
            }

            let returned = [scan.as_slice(), &[0xc3]].concat();
            assert_eq!(
                render_c_code(&returned).dialect,
                Some(render::Dialect::Evidence)
            );
            let high_on_zero = [
                0x0f, opcode, 0xc1, // BSF or BSR EAX,ECX
                0x75, 5, // jnz found
                0x48, 0xc1, 0xe8, 0x20, 0xc3, // shr rax,32; ret
                0xc3,
            ];
            assert_eq!(
                render_c_code(&high_on_zero).dialect,
                Some(render::Dialect::Evidence)
            );
        }
    }

    #[test]
    fn bit_scans_use_nonzero_facts_at_the_operand_width() {
        let input = [0x8b, 0xc1]; // mov eax,ecx
        let low_bit = [0x83, 0xc8, 1]; // or eax,1
        let high_bit = [0x0d, 0, 0, 1, 0]; // or eax,0x10000
        let scan = [0x66, 0x0f, 0xbd, 0xc0, 0xc3]; // bsr ax,ax; ret
        for (setup, expected) in [
            (low_bit.as_slice(), render::Dialect::C),
            (high_bit.as_slice(), render::Dialect::Evidence),
            (
                &[0x85, 0xd2, 0x74, 3, 0x83, 0xc8, 1],
                render::Dialect::Evidence,
            ),
            (&[0x83, 0xc8, 1, 0x8b, 0xc2], render::Dialect::Evidence),
        ] {
            let code = [input.as_slice(), setup, &scan].concat();
            let preview = render_c_code(&code);
            assert_eq!(
                preview.dialect,
                Some(expected),
                "{code:02x?}: {}",
                preview.source
            );
        }
    }

    #[test]
    fn c_wide_multiply_conditions_require_a_product_on_every_path() {
        let mut joined = [
            0x45, 0x85, 0xc0, 0x74, 6, // test r8d,r8d; je signed
            0x8b, 0xc1, 0xf7, 0xe2, 0xeb, 4, // mov eax,ecx; mul edx; jmp join
            0x8b, 0xc1, 0xf7, 0xea, // signed: mov eax,ecx; imul edx
            0x0f, 0x90, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3, // join: seto al; movzx eax,al; ret
        ];
        let view = render_c_code(&joined);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert_eq!(view.source.matches("wide_multiply_overflow =").count(), 2);
        joined[13..15].copy_from_slice(&[0x85, 0xd2]); // test edx,edx replaces the signed product
        assert_eq!(
            render_c_code(&joined).dialect,
            Some(render::Dialect::Evidence)
        );

        for (opcode, expected) in [
            (0x90, render::Dialect::C),        // seto al
            (0x93, render::Dialect::C),        // setae al
            (0x94, render::Dialect::Evidence), // sete al reads undefined ZF
        ] {
            let code = [
                0x8b, 0xc1, 0xf7, 0xe2, // mov eax,ecx; mul edx
                0x0f, opcode, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3,
            ];
            let view = render_c_code(&code);
            assert_eq!(view.dialect, Some(expected), "{}", view.source);
        }

        let cmovno = [
            0x8b, 0xc1, 0xf7, 0xe2, // mov eax,ecx; mul edx
            0x0f, 0x41, 0xc1, 0xc3, // cmovno eax,ecx; ret
        ];
        let view = render_c_code(&cmovno);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(
            view.source.contains("!wide_multiply_overflow"),
            "{}",
            view.source
        );
    }

    #[test]
    fn c_branches_capture_subtraction_borrow() {
        let code = [
            0x83, 0xe9, 1, 0x72, 6, // sub ecx,1; jb
            0xb8, 1, 0, 0, 0, 0xc3, // no borrow -> 1
            0xb8, 2, 0, 0, 0, 0xc3, // borrow -> 2
        ];
        let view = render_c_code(&code);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(
            view.source
                .contains("integer_carry = (carry_left < carry_right)")
        );
        replay_returning_bytes(&code, &view, |seed| {
            let mut state = seeded_machine(seed);
            let values = [0, 1, 2, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff];
            state.set_register(
                Gpr::Rcx,
                0xa5a5_a5a5_0000_0000 | values[seed as usize % values.len()],
            );
            state
        });
    }

    #[test]
    fn c_branches_keep_unproved_alu_predicates_in_evidence() {
        let arms = [0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3];
        for (update, branch) in [
            (&[0x83, 0xe9, 1][..], 0x7c),               // sub ecx,1; jl
            (&[0x83, 0xe9, 1], 0x7a),                   // sub ecx,1; jp
            (&[0xff, 0xc1], 0x76),                      // inc ecx; jbe
            (&[0x80, 0xed, 1], 0x75),                   // sub ch,1; jne
            (&[0x83, 0x29, 1], 0x75),                   // sub dword ptr [rcx],1; jne
            (&[0x83, 0xe9, 1, 0xb1, 0], 0x75),          // sub ecx,1; mov cl,0; jne
            (&[0xd1, 0xf9], 0x76),                      // sar ecx,1; jbe
            (&[0xc1, 0xf9, 2], 0x75),                   // sar ecx,2; jne
            (&[0xc1, 0xf9, 0], 0x75),                   // sar ecx,0; jne
            (&[0xd3, 0xf9], 0x75),                      // sar ecx,cl; jne
            (&[0xd1, 0xf9, 0x89, 0xca, 0xb2, 0], 0x75), // sar ecx,1; mov edx,ecx; mov dl,0; jne
        ] {
            let code = [update, &[branch, 6], &arms].concat();
            let view = render_c_code(&code);
            assert_eq!(
                view.dialect,
                Some(render::Dialect::Evidence),
                "{}",
                view.source
            );
            assert!(predicate_at(&view, ENTRY + update.len() as u64).is_none());
        }
    }

    #[test]
    fn c_branches_use_the_zero_flag_of_adjacent_arithmetic_shifts() {
        let arms = [0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3];
        for (shift, width) in [
            (&[0xd1, 0xf9][..], Width::W32),
            (&[0x48, 0xd1, 0xf9], Width::W64),
        ] {
            for branch in [0x74, 0x75] {
                let code = [shift, &[branch, 6], &arms].concat();
                let view = render_c_code(&code);
                assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
                let predicate = predicate_at(&view, ENTRY + shift.len() as u64).unwrap();
                assert_eq!(predicate.operation, ast::PredicateOperation::Result);
                assert_eq!(predicate.source.va, ENTRY);
                assert_eq!(predicate.left.width(), width);
                replay_returning_bytes(&code, &view, |seed| {
                    let mut state = seeded_machine(seed);
                    let sign = 1u64 << (width.bits() - 1);
                    let values = [0, 1, 2, 3, sign - 1, sign, width.mask()];
                    let upper = if width == Width::W32 {
                        0xa5a5a5a5_00000000
                    } else {
                        0
                    };
                    state.set_register(Gpr::Rcx, upper | values[seed as usize % values.len()]);
                    state
                });
            }
        }

        let code = [
            0x31, 0xc0, // xor eax,eax
            0x48, 0x85, 0xc9, 0x74, 7, // test rcx,rcx; je done
            0xff, 0xc0, // loop: inc eax
            0x48, 0xd1, 0xf9, 0x75, 0xf9, // sar rcx,1; jne loop
            0xc3, // done: ret
        ];
        let view = render_c_code(&code);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        replay_returning_bytes(&code, &view, |seed| {
            let mut state = seeded_machine(seed);
            state.set_register(Gpr::Rcx, u64::from(seed));
            state
        });
    }

    #[test]
    fn c_branch_reuses_a_test_across_the_single_predecessor_edge() {
        let code = [
            0x85, 0xc9, 0x7e, 6, // test ecx,ecx; jle nonpositive
            0xb8, 1, 0, 0, 0, 0xc3, // positive -> 1
            0x79, 6, // nonpositive: jns zero
            0xb8, 2, 0, 0, 0, 0xc3, // negative -> 2
            0xb8, 3, 0, 0, 0, 0xc3, // zero -> 3
        ];
        let view = render_c_code(&code);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        let predicate = predicate_at(&view, ENTRY + 10).unwrap();
        assert_eq!(predicate.operation, ast::PredicateOperation::BitTest);
        assert_eq!(predicate.source.va, ENTRY);
        assert_eq!(predicate.comparison, ast::CompareOperator::GreaterOrEqual);
        replay_returning_bytes(&code, &view, |seed| {
            let mut machine = seeded_machine(seed);
            machine.set_register(Gpr::Rcx, u64::from((seed % 3).wrapping_sub(1)));
            machine
        });
    }

    #[test]
    fn rejected_c_idiom_keeps_the_evidence_ast() {
        let code = [
            0x85, 0xc9, 0x74, 10, // test ecx,ecx; je return without defining RAX
            0x48, 0x89, 0xd0, // mov rax,rdx
            0x48, 0xd1, 0xe8, // shr rax,1
            0x49, 0x89, 0x00, // mov [r8],rax
            0xc3, 0xc3,
        ];
        let view = render_c_code(&code);
        assert_eq!(
            view.dialect,
            Some(render::Dialect::Evidence),
            "{}",
            view.source
        );
        let ast = view.ast.unwrap();
        assert!(ast.signature.unresolved_result);
        assert!(
            ast.exprs
                .iter()
                .all(|expr| !matches!(expr.kind, ast::ExprKind::Idiom { .. })),
            "{}",
            view.source
        );
    }

    #[test]
    fn c_preview_refuses_to_absorb_an_earlier_target_at_the_entry_jump() {
        let code = [
            0xb8, 7, 0, 0, 0, 0xc3, // earlier leaf
            0xeb, 0xf8, // selected entry: jmp to the earlier leaf
        ];
        let tail = ENTRY + 6;
        let (mut ir, decoded) = lift_bytes(&code, &[tail], Vec::new());
        ir.entry_va = tail;
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let (view, refusal) = render_with_imports(
            "forwarder",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::C), None),
            Cancellation::NEVER,
        )
        .unwrap();
        assert_eq!(
            view.dialect,
            Some(render::Dialect::Evidence),
            "{}",
            view.source
        );
        assert_eq!(
            refusal,
            Some(CRefusal::UnprovenTailTransfer {
                address: tail,
                target: ENTRY
            })
        );
    }

    fn predicate_at(view: &DecompiledFunction, at: u64) -> Option<&ast::BranchPredicate> {
        view.ast.as_ref()?.exprs.iter().find_map(|expr| {
            if let ast::ExprKind::Intrinsic {
                native: Some(ast::NativeIntrinsic::Branch { predicate, .. }),
                ..
            } = &expr.kind
                && expr.origins.first().is_some_and(|origin| origin.va == at)
            {
                return predicate.as_deref();
            }
            None
        })
    }

    #[test]
    fn writes_between_compare_and_branch_block_expression_propagation() {
        let code = [0x83, 0xf9, 1, 0xb9, 2, 0, 0, 0, 0x74, 2, 0x90, 0x90, 0xc3];
        let (function, view, _) = render_pair(&code);
        replay_returning_bytes(&code, &view, seeded_machine);
        assert!(predicate_at(&view, ENTRY + 8).is_none());
        assert!(function.source.contains("flags = cmp32(ecx, 0x1);"));
        assert!(function.source.contains("if (!flags.ZF) {"));
        assert!(!function.source.contains("if (ecx"));
    }

    #[test]
    fn alternate_entries_and_missing_targets_stay_explicit() {
        let code = [0x74, 6, 0x85, 0xc9, 0x74, 4, 0x90, 0x90, 0x90, 0x90, 0xc3];
        let (function, view, _) = render_pair(&code);
        replay_returning_bytes(&code, &view, seeded_machine);
        assert!(predicate_at(&view, ENTRY).is_none());
        assert!(function.source.contains("goto L_140001008;"));
        assert!(function.source.contains("L_140001008:"));
        assert!(function.source.contains("goto L_14000100a;"));
        let flow = function.control_flow.unwrap();
        assert_eq!(flow.gotos, function.source.matches("goto L_").count());
        assert_eq!(flow.unresolved_transfers, 0);
        let code = [0xe9, 0xfb, 0x0f, 0, 0];
        let (function, view, _) = render_pair(&code);
        replay_bytes(&code, &view, seeded_machine, |_| ReplayEnd::Unavailable {
            ir: EvalError::MissingInstruction(ENTRY + 0x1000),
            at: ENTRY,
        });
        assert!(function.source.contains("unresolved_target(0x140002000);"));
        assert_eq!(function.control_flow.unwrap().unresolved_transfers, 1);
        let code = [0x0f, 0xa2, 0xc3];
        let (function, view, _) = render_pair(&code);
        replay_bytes(&code, &view, seeded_machine, |_| ReplayEnd::Unavailable {
            ir: EvalError::Unsupported(ENTRY),
            at: ENTRY,
        });
        assert!(function.source.contains("__asm(\"cpuid "));
        assert!(function.source.contains("unresolved_continuation();"));
        assert_eq!(function.control_flow.unwrap().unresolved_transfers, 1);
    }

    #[test]
    fn terminal_assembly_stops_execution_without_an_unresolved_continuation() {
        let code = [
            0x85, 0xc9, 0x74, 1,    // test ecx, ecx; je return_value
            0xcc, // int3
            0xb8, 7, 0, 0, 0, 0xc3, // return_value: mov eax, 7; ret
        ];
        let (mut ir, decoded) = lift_bytes(&code, &[ENTRY], Vec::new());
        let trap = ENTRY + 4;
        ir.call_effects.push(crate::ir::CallEffect {
            va: trap,
            kind: CallEffectKind::Terminator,
            evidence: Some("int3".to_owned()),
        });
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let [legacy, evidence, c] =
            [Renderer::Legacy, Renderer::Ast, Renderer::C].map(|renderer| {
                render_with_imports(
                    "func_1000",
                    &ir,
                    (&frame, &stack),
                    &decoded,
                    None,
                    (&ImportSlots::default(), Some(renderer), None),
                    Cancellation::NEVER,
                )
                .unwrap()
                .0
            });
        for view in [&legacy, &evidence] {
            assert_eq!(view.control_flow.unwrap().unresolved_transfers, 0);
            assert!(view.source.contains("trap terminates this path"));
        }
        assert_eq!(c.dialect, Some(render::Dialect::Evidence));
        assert_seeded_execution(
            &ir,
            &evidence,
            |seed| {
                let mut machine = seeded_machine(seed);
                machine.set_register(Gpr::Rcx, u64::from(seed & 1));
                machine
            },
            |seed| {
                if seed & 1 == 0 {
                    ReplayEnd::Return
                } else {
                    ReplayEnd::Unavailable {
                        ir: EvalError::Unsupported(trap),
                        at: trap,
                    }
                }
            },
        );
    }
}
