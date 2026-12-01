//! Compile statement continuations and labels for the AST interpreter.

use super::Error;
use crate::cancellation::Cancellation;
use crate::decompile::ast::{
    Case, ExprId, ExprKind, FunctionAst, LabelId, NativeIntrinsic, Role, StmtId, StmtKind,
    SwitchGuard, check,
};
use std::collections::HashMap;

pub(super) type Pc = usize;

#[derive(Clone, Copy)]
pub(super) enum Step {
    End,
    Pass(Pc),
    Eval(ExprId, Pc),
    Test { condition: ExprId, yes: Pc, no: Pc },
    Switch(usize),
    Goto(LabelId),
    Return(StmtId, Option<ExprId>),
    TailTransfer(StmtId, u64),
    ProcedureJump(StmtId, u64),
    CallbackTailTransfer(StmtId, crate::ir::Register),
    ImportTailTransfer(StmtId, u64),
    Unsupported(StmtId),
}

pub(super) struct Program {
    pub(super) entry: Pc,
    pub(super) steps: Vec<Step>,
    pub(super) labels: HashMap<LabelId, Pc>,
    pub(super) switches: Vec<Switch>,
}

struct Arm {
    first: u64,
    last: u64,
    target: Pc,
}

pub(super) struct Switch {
    pub(super) selector: ExprId,
    arms: Vec<Arm>,
    default: Pc,
}

impl Switch {
    pub(super) fn target(&self, value: u64) -> Pc {
        let end = self.arms.partition_point(|arm| arm.first <= value);
        self.arms[..end]
            .last()
            .filter(|arm| value <= arm.last)
            .map_or(self.default, |arm| arm.target)
    }
}

impl Program {
    /// The caller has validated the tree and its nesting depth.
    pub(super) fn compile(ast: &FunctionAst, cancel: Cancellation<'_>) -> Result<Self, Error> {
        let mut compiler = Compiler {
            ast,
            cancel,
            program: Self {
                entry: 0,
                steps: vec![Step::End],
                labels: HashMap::new(),
                switches: Vec::new(),
            },
            transfers: Vec::new(),
            remaining: check::Limits::default().max_nodes,
        };
        compiler.program.entry = compiler.statement(ast.body, 0)?;
        Ok(compiler.program)
    }
}

struct TransferTarget {
    label: Option<LabelId>,
    resume: Option<Pc>,
    leave: Pc,
}

struct Compiler<'ast, 'cancel> {
    ast: &'ast FunctionAst,
    cancel: Cancellation<'cancel>,
    program: Program,
    transfers: Vec<TransferTarget>,
    remaining: usize,
}

impl Compiler<'_, '_> {
    fn emit(&mut self, step: Step) -> Pc {
        let pc = self.program.steps.len();
        self.program.steps.push(step);
        pc
    }

    fn charge_statement(&mut self) -> Result<(), Error> {
        self.cancel.check()?;
        // Explicitly duplicated subtrees can have more visits than arena rows.
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::ControlBudget)?;
        Ok(())
    }

    fn statement(&mut self, id: StmtId, next: Pc) -> Result<Pc, Error> {
        self.charge_statement()?;
        let step = match &self.ast.stmts[id.0 as usize].kind {
            StmtKind::Block(items) => {
                let mut first = next;
                for &item in items.iter().rev() {
                    first = self.statement(item, first)?;
                }
                Step::Pass(first)
            }
            // Native exception dispatch is outside the ordinary execution model.
            StmtKind::Try { body, .. } => return self.statement(*body, next),
            StmtKind::Eval(expr) => Step::Eval(*expr, next),
            StmtKind::If {
                cond,
                then,
                otherwise,
            } => {
                let yes = self.statement(*then, next)?;
                let no = self.optional_statement(*otherwise, next)?;
                Step::Pass(self.emit(Step::Test {
                    condition: *cond,
                    yes,
                    no,
                }))
            }
            StmtKind::While { label, cond, body } => {
                let test = self.emit(Step::End);
                let yes = self.loop_body(*label, *body, test, next)?;
                self.program.steps[test] = Step::Test {
                    condition: *cond,
                    yes,
                    no: next,
                };
                Step::Pass(test)
            }
            StmtKind::DoWhile {
                label,
                body,
                condition_effects,
                cond,
            } => {
                let test = self.emit(Step::End);
                let resume = self.optional_statement(*condition_effects, test)?;
                let yes = self.loop_body(*label, *body, resume, next)?;
                self.program.steps[test] = Step::Test {
                    condition: *cond,
                    yes,
                    no: next,
                };
                Step::Pass(yes)
            }
            StmtKind::Switch {
                selector,
                cases,
                default,
                guard,
            } => self.switch(id, *selector, cases, *default, guard.as_ref(), next)?,
            kind @ (StmtKind::Break { label } | StmtKind::Continue { label }) => self
                .transfers
                .iter()
                .rev()
                .filter(|entry| label.is_none() || entry.label == *label)
                .find_map(|entry| match kind {
                    StmtKind::Continue { .. } => entry.resume,
                    _ => Some(entry.leave),
                })
                .map_or(Step::Unsupported(id), Step::Pass),
            StmtKind::Goto { label, .. } => Step::Goto(*label),
            StmtKind::Label(label) => {
                let pc = self.emit(Step::Pass(next));
                if self.program.labels.insert(*label, pc).is_some() {
                    return Err(Error::DuplicateLabel(*label));
                }
                return Ok(pc);
            }
            StmtKind::Return(value) => Step::Return(id, *value),
            StmtKind::TailTransfer { target_va } => Step::TailTransfer(id, *target_va),
            StmtKind::ProcedureJump { target_va } => Step::ProcedureJump(id, *target_va),
            StmtKind::CallbackTailTransfer { register, .. } => {
                Step::CallbackTailTransfer(id, *register)
            }
            StmtKind::ImportTailTransfer { slot_va, .. } => Step::ImportTailTransfer(id, *slot_va),
            StmtKind::Comment(_) => Step::Pass(next),
            _ => Step::Unsupported(id),
        };
        Ok(self.emit(step))
    }

    fn optional_statement(&mut self, id: Option<StmtId>, next: Pc) -> Result<Pc, Error> {
        match id {
            Some(id) => self.statement(id, next),
            None => Ok(next),
        }
    }

    fn loop_body(
        &mut self,
        label: Option<LabelId>,
        body: StmtId,
        resume: Pc,
        leave: Pc,
    ) -> Result<Pc, Error> {
        self.transfers.push(TransferTarget {
            label,
            resume: Some(resume),
            leave,
        });
        let result = self.statement(body, resume);
        self.transfers.pop();
        result
    }

    fn switch(
        &mut self,
        id: StmtId,
        selector: ExprId,
        cases: &[Case],
        default: Option<StmtId>,
        guard: Option<&SwitchGuard>,
        next: Pc,
    ) -> Result<Step, Error> {
        self.transfers.push(TransferTarget {
            label: None,
            resume: None,
            leave: next,
        });
        let default = self.optional_statement(default, next)?;
        let missing = match guard {
            Some(guard) => self.statement(guard.unresolved, next)?,
            None => default,
        };
        let mut fallthrough = missing;
        let dispatch = match &self.ast.exprs[selector.0 as usize].kind {
            ExprKind::Intrinsic {
                native: Some(NativeIntrinsic::JumpTable { table, .. }),
                ..
            } => Some(table.dispatch_va),
            _ => None,
        };
        let mut shared_dispatch = false;
        let mut arms = Vec::with_capacity(cases.len().min(self.remaining));
        for case in cases.iter().rev() {
            let last = case.last.unwrap_or(case.first);
            if last < case.first {
                return Err(Error::Statement(id));
            }
            let body = &self.ast.stmts[case.body.0 as usize];
            let at_dispatch = matches!(body.origins.as_slice(), [origin]
                if Some(origin.va) == dispatch && origin.role == Role::Controls);
            if shared_dispatch
                && at_dispatch
                && body.duplicate_of.is_none()
                && body.native_stack_adjust.is_none()
                && matches!(&body.kind, StmtKind::Block(items) if items.is_empty())
            {
                // A grouped label selects the same native branch directly.
                // Charge the AST node without adding a runtime pass per label.
                self.charge_statement()?;
            } else {
                shared_dispatch = at_dispatch
                    && match &body.kind {
                        StmtKind::Goto { .. } => true,
                        StmtKind::Block(items) => !items.is_empty(),
                        _ => false,
                    };
                fallthrough = self.statement(case.body, fallthrough)?;
            }
            arms.push(Arm {
                first: case.first,
                last,
                target: fallthrough,
            });
        }
        self.transfers.pop();
        arms.sort_unstable_by_key(|arm| arm.first);
        if arms.windows(2).any(|pair| pair[0].last >= pair[1].first) {
            return Err(Error::Statement(id));
        }
        let index = self.program.switches.len();
        self.program.switches.push(Switch {
            selector,
            arms,
            default: missing,
        });
        if let Some(guard) = guard {
            let dispatch = self.emit(Step::Switch(index));
            let setup = self.optional_statement(guard.setup, dispatch)?;
            let test = self.emit(Step::Test {
                condition: guard.condition,
                yes: setup,
                no: default,
            });
            Ok(Step::Pass(test))
        } else {
            Ok(Step::Switch(index))
        }
    }
}
