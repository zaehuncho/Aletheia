//! Evaluate native AST bodies over the IR evaluator's modeled machine.

mod control;
mod differential;

use super::ast::{
    BinaryOperator, ExprId, ExprKind, FunctionAst, LabelId, NativeIntrinsic, StmtId, UnaryOperator,
    check,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::evaluate::{
    BranchOutcome, CallEvent, EvalError, ExternalCalls, MAX_CALL_VISITS, MAX_STEPS, Machine,
    ReturnSlot, SwitchOutcome,
};
use crate::ir::{Function, Width};
use control::{Program, Step};
use std::collections::BTreeMap;

pub use crate::ir::evaluate::differential::ARGUMENT_AREA;
pub(crate) use differential::validate_with_imports;
pub use differential::{
    Difference, Evaluator, Observable, Outcome, Report, SyntheticImport, ValidationError, validate,
    validate_inputs,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Machine(#[from] EvalError),
    #[error("invalid AST: {0:?}")]
    InvalidAst(Vec<check::Violation>),
    #[error("unsupported AST statement {0:?}")]
    Statement(StmtId),
    #[error("AST tail transfer {statement:?} to {target_va:#x} has no execution model")]
    TailTransfer { statement: StmtId, target_va: u64 },
    #[error("AST jump {statement:?} leaves the procedure for {target_va:#x}")]
    ProcedureJump { statement: StmtId, target_va: u64 },
    #[error(
        "AST tail transfer {statement:?} through import slot {slot_va:#x} has no execution model"
    )]
    ImportTailTransfer { statement: StmtId, slot_va: u64 },
    #[error("AST stack tail dispatch at {address:#x} observed an unproved target {target:#x}")]
    StackTailTarget { address: u64, target: u64 },
    #[error("unsupported AST expression {0:?}")]
    Expression(ExprId),
    #[error("AST branch expression {0:?} is missing its native origin")]
    MissingBranchOrigin(ExprId),
    #[error("AST return statement {0:?} is missing its native origin")]
    MissingReturnOrigin(StmtId),
    #[error("AST label {0:?} has more than one definition")]
    DuplicateLabel(LabelId),
    #[error("AST jump has no executable definition for label {0:?}")]
    UndefinedLabel(LabelId),
    #[error("AST call expression {0:?} requires the external call model")]
    MissingCallModel(ExprId),
    #[error("AST execution exceeded {0} node visits")]
    StepBudget(u32),
    #[error("AST control-flow compilation exceeded its statement visit budget")]
    ControlBudget,
    #[error("AST execution left the function body without a return")]
    MissingReturn,
}

pub struct Execution {
    pub machine: Machine,
    pub branches: Vec<BranchOutcome>,
    pub switches: Vec<SwitchOutcome>,
    /// Floating-point results contain the raw bits of the declared scalar width.
    pub return_value: Option<u64>,
    pub return_address: Option<u64>,
    pub steps: u32,
    calls: Vec<CallEvent>,
}

/// Execute a native leaf. The budget counts statement and
/// expression visits. Native returns check the caller's return slot and model
/// the stack adjustment. Unsupported nodes return an error.
pub fn run(
    ast: &FunctionAst,
    machine: Machine,
    max_steps: u32,
    cancel: Cancellation<'_>,
) -> Result<Execution, Error> {
    Prepared::new(ast, None, cancel)?.run(machine, max_steps, None, cancel)
}

struct Prepared<'ast> {
    ast: &'ast FunctionAst,
    program: Program,
}

impl<'ast> Prepared<'ast> {
    fn new(
        ast: &'ast FunctionAst,
        ir: Option<&Function>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Error> {
        let violations = check::validate_with_limits(ast, ir, check::Limits::default(), cancel)?;
        if !violations.is_empty() {
            return Err(Error::InvalidAst(violations));
        }
        Ok(Self {
            ast,
            program: Program::compile(ast, cancel)?,
        })
    }

    fn run(
        &self,
        mut machine: Machine,
        max_steps: u32,
        call_model: Option<ExternalCalls>,
        cancel: Cancellation<'_>,
    ) -> Result<Execution, Error> {
        machine.reset_repeat_budget();
        Interpreter {
            ast: self.ast,
            return_slot: machine.return_slot().ok(),
            machine,
            branches: Vec::new(),
            switches: Vec::new(),
            selectors: BTreeMap::new(),
            call_model,
            calls: Vec::new(),
            steps: 0,
            limit: max_steps.min(MAX_STEPS),
            cancel,
        }
        .execute(&self.program)
    }
}

struct Interpreter<'ast, 'cancel> {
    ast: &'ast FunctionAst,
    machine: Machine,
    return_slot: Option<ReturnSlot>,
    branches: Vec<BranchOutcome>,
    switches: Vec<SwitchOutcome>,
    selectors: BTreeMap<u64, u64>,
    call_model: Option<ExternalCalls>,
    calls: Vec<CallEvent>,
    steps: u32,
    limit: u32,
    cancel: Cancellation<'cancel>,
}

impl Interpreter<'_, '_> {
    fn tick(&mut self) -> Result<(), Error> {
        self.cancel.check()?;
        if self.steps == self.limit {
            return Err(Error::StepBudget(self.limit));
        }
        self.steps += 1;
        Ok(())
    }

    fn execute(mut self, program: &Program) -> Result<Execution, Error> {
        let mut pc = program.entry;
        loop {
            let step = program.steps[pc];
            if !matches!(step, Step::End | Step::Test { .. }) {
                self.tick()?;
            }
            pc = match step {
                Step::End => return Err(Error::MissingReturn),
                Step::Pass(next) => next,
                Step::Eval(expr, next) => {
                    self.expression(expr)?;
                    next
                }
                Step::Test { condition, yes, no } => {
                    if self.expression(condition)? != 0 {
                        yes
                    } else {
                        no
                    }
                }
                Step::Switch(index) => {
                    let switch = &program.switches[index];
                    switch.target(self.expression(switch.selector)?)
                }
                Step::Goto(label) => *program
                    .labels
                    .get(&label)
                    .ok_or(Error::UndefinedLabel(label))?,
                Step::Return(id, value) => return self.finish_return(id, value),
                Step::Unsupported(id) => return Err(Error::Statement(id)),
                Step::ImportTailTransfer(statement, slot_va) => {
                    return Err(Error::ImportTailTransfer { statement, slot_va });
                }
                Step::TailTransfer(statement, target_va) => {
                    return Err(Error::TailTransfer {
                        statement,
                        target_va,
                    });
                }
                Step::ProcedureJump(statement, target_va) => {
                    return Err(Error::ProcedureJump {
                        statement,
                        target_va,
                    });
                }
                Step::CallbackTailTransfer(statement, register) => {
                    return Err(Error::TailTransfer {
                        statement,
                        target_va: self.machine.read_register(register)?,
                    });
                }
            };
        }
    }

    fn finish_return(mut self, id: StmtId, value: Option<ExprId>) -> Result<Execution, Error> {
        let return_value = value.map(|expr| self.expression(expr)).transpose()?;
        let node = &self.ast.stmts[id.0 as usize];
        let return_address = if let Some(adjust) = node.native_stack_adjust {
            let origin = node.origins.first().ok_or(Error::MissingReturnOrigin(id))?;
            Some(
                self.machine
                    .complete_root_return(self.return_slot, origin.va, adjust)?,
            )
        } else {
            None
        };
        Ok(Execution {
            machine: self.machine,
            branches: self.branches,
            switches: self.switches,
            return_value,
            return_address,
            steps: self.steps,
            calls: self.calls,
        })
    }

    fn expression(&mut self, mut id: ExprId) -> Result<u64, Error> {
        // Idioms are presentation overlays. They keep the original native
        // effects for the evaluator, including writes to flags and registers.
        while let ExprKind::Idiom { original, .. } = &self.ast.exprs[id.0 as usize].kind {
            self.cancel.check()?;
            id = *original;
        }
        self.tick()?;
        let node = &self.ast.exprs[id.0 as usize];
        let value = match &node.kind {
            ExprKind::Const { bits, .. } => *bits,
            ExprKind::Load { address, width } => {
                let address = self.expression(*address)?;
                self.machine.read_memory(address, *width)?
            }
            ExprKind::Unary {
                op: UnaryOperator::LogicalNot,
                a,
            } => u64::from(self.expression(*a)? == 0),
            ExprKind::Binary {
                op: BinaryOperator::LogicalAnd,
                a,
                b,
            } => u64::from(self.expression(*a)? != 0 && self.expression(*b)? != 0),
            ExprKind::Binary {
                op: BinaryOperator::LogicalOr,
                a,
                b,
            } => u64::from(self.expression(*a)? != 0 || self.expression(*b)? != 0),
            ExprKind::Comma(items) if !items.is_empty() => {
                let mut value = 0;
                for &item in items {
                    value = self.expression(item)?;
                }
                value
            }
            ExprKind::Intrinsic {
                args,
                native: Some(native),
                ..
            } => self.intrinsic(id, native, args)?,
            ExprKind::Intrinsic {
                args,
                name,
                native: None,
                ..
            } if args.is_empty() && name == "win64_declaration" => 0,
            _ => return Err(Error::Expression(id)),
        };
        Ok(value & node.width.map_or(u64::MAX, Width::mask))
    }

    fn intrinsic(
        &mut self,
        id: ExprId,
        native: &NativeIntrinsic,
        args: &[ExprId],
    ) -> Result<u64, Error> {
        if !args.is_empty() && !matches!(native, NativeIntrinsic::ComparisonSwitch { .. }) {
            return Err(Error::Expression(id));
        }
        match native {
            NativeIntrinsic::IntegerEffect { source, operation }
            | NativeIntrinsic::VectorEffect { source, operation } => {
                self.machine
                    .apply_ast_effect(*source, operation, self.cancel)?;
                Ok(0)
            }
            NativeIntrinsic::Branch {
                condition,
                target_va,
                fallthrough_va,
                ..
            } => {
                let origin = self.ast.exprs[id.0 as usize]
                    .origins
                    .first()
                    .ok_or(Error::MissingBranchOrigin(id))?;
                let taken = self.machine.flags.test(*condition)?;
                self.branches.push(BranchOutcome {
                    source_va: origin.va,
                    taken,
                    next_va: if taken { *target_va } else { *fallthrough_va },
                });
                Ok(u64::from(taken))
            }
            NativeIntrinsic::ReturnValue { width } => {
                Ok(self.machine.integer_return_bits(*width)?)
            }
            NativeIntrinsic::ScalarReturnValue { width } => {
                Ok(self.machine.scalar_return_bits(*width)?)
            }
            NativeIntrinsic::ComparisonSwitch { register } => {
                let (probes, remainder) = args.as_chunks::<2>();
                if probes.len() < 2 || !remainder.is_empty() {
                    return Err(Error::Expression(id));
                }
                let value = self.machine.read_register(*register)?;
                for &[compare, branch] in probes {
                    self.expression(compare)?;
                    if self.expression(branch)? != 0 {
                        break;
                    }
                }
                Ok(value)
            }
            NativeIntrinsic::StackTailTarget {
                source,
                register,
                targets,
                ..
            } => {
                let target = self.machine.read_register(*register)?;
                if !targets.contains(&target) {
                    return Err(Error::StackTailTarget {
                        address: source.va,
                        target,
                    });
                }
                Ok(target)
            }
            NativeIntrinsic::CaptureSwitch {
                dispatch_va,
                register,
            } => {
                self.selectors
                    .insert(*dispatch_va, self.machine.read_register(*register)?);
                Ok(0)
            }
            NativeIntrinsic::JumpTable { table, destination } => {
                let index = self.selectors.remove(&table.dispatch_va);
                let outcome = self.machine.resolve_switch(table, *destination, index)?;
                let result = u64::from(outcome.case_index);
                self.switches.push(outcome);
                Ok(result)
            }
            NativeIntrinsic::Call {
                source,
                target,
                return_va,
            } => {
                let model = self.call_model.ok_or(Error::MissingCallModel(id))?;
                if source.next_va() != Some(*return_va) {
                    return Err(EvalError::InstructionSpan(source.va).into());
                }
                if self.calls.len() == MAX_CALL_VISITS {
                    return Err(EvalError::CallBudget(source.va).into());
                }
                let target = self.machine.resolve_call_target(*target)?;
                if target == *return_va {
                    return Err(EvalError::Unsupported(source.va).into());
                }
                let event = self
                    .machine
                    .external_call(*source, target, model, self.calls.len());
                self.calls.push(event);
                Ok(0)
            }
            NativeIntrinsic::ImportTailCall {
                source,
                slot_va,
                width,
                register,
            } => {
                let model = self.call_model.ok_or(Error::MissingCallModel(id))?;
                if self.calls.len() == MAX_CALL_VISITS {
                    return Err(EvalError::CallBudget(source.va).into());
                }
                let target = match register {
                    Some(register) => self.machine.read_register(*register)?,
                    None => self.machine.read_memory(*slot_va, Width::W64)?,
                };
                let event = self.machine.external_tail_call(
                    *source,
                    target,
                    model,
                    self.calls.len(),
                    self.return_slot,
                )?;
                self.calls.push(event);
                match width {
                    Some(width) => Ok(self.machine.integer_return_bits(*width)?),
                    None => Ok(0),
                }
            }
            NativeIntrinsic::LocalTailCall {
                source,
                target_va,
                width,
            } => {
                let model = self.call_model.ok_or(Error::MissingCallModel(id))?;
                if self.calls.len() == MAX_CALL_VISITS {
                    return Err(EvalError::CallBudget(source.va).into());
                }
                let event = self.machine.external_tail_call(
                    *source,
                    *target_va,
                    model,
                    self.calls.len(),
                    self.return_slot,
                )?;
                self.calls.push(event);
                Ok(self.machine.integer_return_bits(*width)?)
            }
            NativeIntrinsic::Annotation => Ok(0),
            NativeIntrinsic::Always | NativeIntrinsic::LoopProgress => Ok(1),
        }
    }
}
