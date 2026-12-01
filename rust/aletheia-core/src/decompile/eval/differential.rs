//! Compare structured AST execution with lifted IR on identical inputs.

use super::{Error, Execution, Prepared};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{ExprKind, FunctionAst, NativeIntrinsic, Signature};
use crate::ir::deobf::{Input, MemoryInput};
use crate::ir::evaluate::differential::{
    DEFAULT_STACK_ARGUMENTS, InputPlan, MAX_PAGE_BYTES, MAX_STACK_ARGUMENTS, PlanConfig, PlanError,
};
use crate::ir::evaluate::{EvalError, Machine, RunOptions, RunOutcome, StopKind};
use crate::ir::{Function, Gpr, Operation, Target, Width, Xmm};
use crate::win32_api::ImportCall;
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Debug;

mod imports;
pub use imports::SyntheticImport;

#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Ast(Error),
    #[error("invalid or conflicting jump-table bytes at {0:#x}")]
    TableMemory(u64),
    #[error("invalid or conflicting indirect pointer bytes at {0:#x}")]
    IndirectMemory(u64),
    #[error("import evidence does not match the lifted call at {0:#x}")]
    ImportSite(u64),
    #[error("local tail evidence does not match the lifted jump at {0:#x}")]
    TailSite(u64),
    #[error("invalid or conflicting modeled import bytes at {0:#x}")]
    ImportMemory(u64),
    #[error("the synthetic import address range was exhausted")]
    ImportTargetBudget,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    pub seed: u64,
    pub requested_inputs: u32,
    pub matched_inputs: u32,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub synthetic_imports: Vec<SyntheticImport>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Matched,
    Diverged {
        input: u32,
        difference: Difference,
    },
    Inconclusive {
        input: u32,
        evaluator: Evaluator,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evaluator {
    Input,
    Ir,
    Ast,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Difference {
    pub observable: Observable,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<usize>,
    pub ir: String,
    pub ast: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Observable {
    ReturnValue,
    ReturnAddress,
    Register { register: Gpr },
    Xmm0,
    Mxcsr,
    DirectionFlag,
    Branch,
    Switch,
    MemoryWrite,
    Call,
}

/// Validate a native AST on a bounded, reproducible input plan.
/// External calls use the IR evaluator's synthetic call model. The report
/// gives the first difference or unsupported run and the number that matched.
pub fn validate(
    ast: &FunctionAst,
    ir: &Function,
    inputs: u32,
    cancel: Cancellation<'_>,
) -> Result<Report, ValidationError> {
    validate_with_imports(ast, ir, inputs, &[], cancel)
}

pub(crate) fn validate_with_imports(
    ast: &FunctionAst,
    ir: &Function,
    inputs: u32,
    imports: &[ImportCall],
    cancel: Cancellation<'_>,
) -> Result<Report, ValidationError> {
    let mut bindings = imports::bind(ir, imports, cancel)?;
    bind_local_tails(ast, ir, &mut bindings.tails, cancel)?;
    let parameter_count = imports
        .iter()
        .map(|import| import.prototype.parameters.len())
        .fold(ast.signature.parameters.len(), usize::max);
    let plan = InputPlan::generate(
        &[ir],
        &PlanConfig {
            inputs,
            pages: evidence_pages(ir, &bindings.slots, cancel)?,
            stack_arguments: stack_argument_slots(parameter_count),
            ..PlanConfig::default()
        },
    )?;
    let mut report = compare_plan(ast, ir, &plan, &bindings.tails, cancel)?;
    report.synthetic_imports = bindings.slots;
    Ok(report)
}

/// Replay caller-supplied inputs under the same call and stack model as
/// [`validate`]. Additional read-only pages describe memory referenced by
/// the inputs. They must not overlap the automatically mapped IR evidence.
/// Per-input memory may also initialize the writable caller area at
/// [`super::ARGUMENT_AREA`], which contains 32 bytes of home space followed
/// by at least four 8-byte stack-argument slots. A larger recovered signature
/// extends that area within the evaluator's existing limit.
pub fn validate_inputs(
    ast: &FunctionAst,
    ir: &Function,
    inputs: Vec<Input>,
    mut pages: Vec<MemoryInput>,
    cancel: Cancellation<'_>,
) -> Result<Report, ValidationError> {
    pages.extend(evidence_pages(ir, &[], cancel)?);
    let plan = InputPlan::from_inputs(
        inputs,
        &PlanConfig {
            pages,
            stack_arguments: stack_argument_slots(ast.signature.parameters.len()),
            ..PlanConfig::default()
        },
    )?;
    let mut tails = BTreeMap::new();
    bind_local_tails(ast, ir, &mut tails, cancel)?;
    compare_plan(ast, ir, &plan, &tails, cancel)
}

fn bind_local_tails(
    ast: &FunctionAst,
    ir: &Function,
    tails: &mut BTreeMap<u64, u64>,
    cancel: Cancellation<'_>,
) -> Result<(), ValidationError> {
    for expr in &ast.exprs {
        cancel.check()?;
        let ExprKind::Intrinsic {
            native: Some(NativeIntrinsic::LocalTailCall { source, .. }),
            ..
        } = &expr.kind
        else {
            continue;
        };
        let index = ir
            .instructions
            .binary_search_by_key(&source.va, |instruction| instruction.source.va)
            .map_err(|_| ValidationError::TailSite(source.va))?;
        let instruction = &ir.instructions[index];
        let Operation::Jump {
            target: Target::Direct { va },
        } = instruction.operation
        else {
            return Err(ValidationError::TailSite(source.va));
        };
        if *source != instruction.source
            || ir
                .instructions
                .binary_search_by_key(&va, |instruction| instruction.source.va)
                .is_ok()
            || tails.insert(source.va, va).is_some_and(|prior| prior != va)
        {
            return Err(ValidationError::TailSite(source.va));
        }
    }
    Ok(())
}

fn stack_argument_slots(parameter_count: usize) -> u8 {
    const REGISTER_ARGUMENTS: usize = 4;
    let recovered = parameter_count
        .saturating_sub(REGISTER_ARGUMENTS)
        .min(usize::from(MAX_STACK_ARGUMENTS)) as u8;
    DEFAULT_STACK_ARGUMENTS.max(recovered)
}

fn compare_plan(
    ast: &FunctionAst,
    ir: &Function,
    plan: &InputPlan,
    tail_calls: &BTreeMap<u64, u64>,
    cancel: Cancellation<'_>,
) -> Result<Report, ValidationError> {
    let prepared = Prepared::new(ast, Some(ir), cancel).map_err(|error| match error {
        Error::Cancelled(cancelled) => ValidationError::Cancelled(cancelled),
        other => ValidationError::Ast(other),
    })?;
    let inputs = plan.inputs().len() as u32;
    for input in plan.inputs() {
        cancel.check()?;
        let outcome = compare_input(&prepared, ir, plan, input, tail_calls, cancel)?;
        if outcome != Outcome::Matched {
            return Ok(Report {
                seed: plan.seed(),
                requested_inputs: inputs,
                matched_inputs: input.index,
                outcome,
                synthetic_imports: Vec::new(),
            });
        }
    }
    Ok(Report {
        seed: plan.seed(),
        requested_inputs: inputs,
        matched_inputs: inputs,
        outcome: Outcome::Matched,
        synthetic_imports: Vec::new(),
    })
}

fn evidence_pages(
    ir: &Function,
    imports: &[SyntheticImport],
    cancel: Cancellation<'_>,
) -> Result<Vec<MemoryInput>, ValidationError> {
    cancel.check()?;
    let mut bytes = BTreeMap::new();
    let mut remaining = crate::switches::MAX_CASES_PER_REQUEST;
    for table in &ir.jump_tables {
        cancel.check()?;
        remaining = remaining
            .checked_sub(table.cases.len())
            .ok_or(PlanError::PageBudget)?;
        for case in &table.cases {
            cancel.check()?;
            let entries = std::iter::once((case.entry_va, case.bytes.as_slice())).chain(
                case.remap
                    .as_ref()
                    .map(|entry| (entry.entry_va, entry.bytes.as_slice())),
            );
            for (va, entry) in entries {
                if !matches!(entry.len(), 1 | 2 | 4 | 8) {
                    return Err(ValidationError::TableMemory(va));
                }
                record_bytes(&mut bytes, va, entry, ValidationError::TableMemory)?;
            }
        }
    }
    if ir.indirect_targets.len() > crate::indirect::MAX_TARGETS {
        return Err(PlanError::PageBudget.into());
    }
    let mut remaining = MAX_PAGE_BYTES / size_of::<u64>();
    for target in &ir.indirect_targets {
        remaining = remaining
            .checked_sub(target.pointer_slots.len())
            .ok_or(PlanError::PageBudget)?;
        for slot in &target.pointer_slots {
            cancel.check()?;
            record_bytes(
                &mut bytes,
                slot.va,
                &slot.bytes,
                ValidationError::IndirectMemory,
            )?;
        }
    }
    for import in imports {
        cancel.check()?;
        let start = import.slot_va;
        let target = import.target.to_le_bytes();
        let end = start
            .checked_add(target.len() as u64)
            .ok_or(ValidationError::ImportMemory(start))?;
        if bytes.range(start..end).next().is_some() {
            return Err(ValidationError::ImportMemory(start));
        }
        record_bytes(&mut bytes, start, &target, ValidationError::ImportMemory)?;
    }

    let mut pages: Vec<MemoryInput> = Vec::new();
    for (va, byte) in bytes {
        if let Some(page) = pages
            .last_mut()
            .filter(|page| page.va + page.bytes.len() as u64 == va)
        {
            page.bytes.push(byte);
        } else {
            pages.push(MemoryInput {
                va,
                bytes: vec![byte],
            });
        }
    }
    Ok(pages)
}

fn record_bytes(
    bytes: &mut BTreeMap<u64, u8>,
    va: u64,
    entry: &[u8],
    error: fn(u64) -> ValidationError,
) -> Result<(), ValidationError> {
    va.checked_add(entry.len() as u64)
        .ok_or_else(|| error(va))?;
    for (offset, &byte) in entry.iter().enumerate() {
        let address = va + offset as u64;
        if bytes
            .insert(address, byte)
            .is_some_and(|prior| prior != byte)
        {
            return Err(error(address));
        }
    }
    Ok(())
}

fn compare_input(
    ast: &Prepared<'_>,
    ir: &Function,
    plan: &InputPlan,
    input: &Input,
    tail_calls: &BTreeMap<u64, u64>,
    cancel: Cancellation<'_>,
) -> Result<Outcome, Cancelled> {
    let inconclusive = |evaluator, message| Outcome::Inconclusive {
        input: input.index,
        evaluator,
        message,
    };
    let machine = || {
        plan.machine(input)?
            .with_memory_write_trace()
            .with_external_call_memory()
    };
    let (ir_machine, ast_machine) = match (machine(), machine()) {
        (Ok(ir), Ok(ast)) => (ir, ast),
        (Err(error), _) | (_, Err(error)) => {
            return Ok(inconclusive(Evaluator::Input, error.to_string()));
        }
    };
    let calls = plan.external_calls(input);
    let options = RunOptions {
        external_calls: Some(calls),
        external_tail_calls: Some(tail_calls),
        ..RunOptions::default()
    };
    let reference = match ir_machine.run_with_hooks(ir, plan.max_steps(), options, None, cancel) {
        Ok(result) if result.stop == StopKind::Returned => result,
        Ok(result) => {
            return Ok(inconclusive(
                Evaluator::Ir,
                format!("{:?} at {:#x}", result.stop, result.stop_va),
            ));
        }
        Err(EvalError::Cancelled) => return Err(Cancelled),
        Err(error) => return Ok(inconclusive(Evaluator::Ir, error.to_string())),
    };
    let actual = match ast.run(ast_machine, plan.max_steps(), Some(calls), cancel) {
        Ok(result) => result,
        Err(Error::Cancelled(cancelled)) => return Err(cancelled),
        Err(error) => return Ok(inconclusive(Evaluator::Ast, error.to_string())),
    };
    Ok(
        first_difference(&reference, &actual, &ast.ast.signature).map_or(
            Outcome::Matched,
            |difference| Outcome::Diverged {
                input: input.index,
                difference,
            },
        ),
    )
}

fn first_difference(ir: &RunOutcome, ast: &Execution, signature: &Signature) -> Option<Difference> {
    sequence(Observable::Branch, &ir.branches, &ast.branches)
        .or_else(|| sequence(Observable::Switch, &ir.switches, &ast.switches))
        .or_else(|| sequence(Observable::Call, &ir.calls, &ast.calls))
        .or_else(|| {
            sequence(
                Observable::MemoryWrite,
                ir.machine
                    .memory_writes()
                    .expect("write tracing is enabled"),
                ast.machine
                    .memory_writes()
                    .expect("write tracing is enabled"),
            )
        })
        .or_else(|| {
            scalar(
                Observable::ReturnAddress,
                ir.return_address,
                ast.return_address,
            )
        })
        .or_else(|| {
            [Gpr::Rsp, Gpr::Rax].into_iter().find_map(|register| {
                scalar(
                    Observable::Register { register },
                    ir.machine.known_register(register).ok(),
                    ast.machine.known_register(register).ok(),
                )
            })
        })
        .or_else(|| {
            let value = match signature.scalar_result {
                Some(width) => ir.machine.scalar_return_bits(width).ok(),
                None if signature.result.is_some() => ir
                    .machine
                    .integer_return_bits(signature.integer_result.unwrap_or(Width::W64))
                    .ok(),
                None => None,
            };
            scalar(Observable::ReturnValue, value, ast.return_value)
        })
        .or_else(|| {
            let xmm0 = |machine: &Machine| {
                let known = machine.xmm_known(Xmm::Xmm0);
                (machine.xmm(Xmm::Xmm0) & known, known)
            };
            scalar(Observable::Xmm0, xmm0(&ir.machine), xmm0(&ast.machine))
        })
        .or_else(|| scalar(Observable::Mxcsr, ir.machine.mxcsr(), ast.machine.mxcsr()))
        .or_else(|| {
            scalar(
                Observable::DirectionFlag,
                ir.machine.direction_flag(),
                ast.machine.direction_flag(),
            )
        })
}

fn scalar<T: Debug + Eq>(observable: Observable, ir: T, ast: T) -> Option<Difference> {
    (ir != ast).then(|| Difference {
        observable,
        event: None,
        ir: format!("{ir:?}"),
        ast: format!("{ast:?}"),
    })
}

fn sequence<T: Debug + Eq>(observable: Observable, ir: &[T], ast: &[T]) -> Option<Difference> {
    let event = ir
        .iter()
        .zip(ast)
        .position(|(ir, ast)| ir != ast)
        .or_else(|| (ir.len() != ast.len()).then_some(ir.len().min(ast.len())))?;
    Some(Difference {
        observable,
        event: Some(event),
        ir: format!("{:?}", ir.get(event)),
        ast: format!("{:?}", ast.get(event)),
    })
}
